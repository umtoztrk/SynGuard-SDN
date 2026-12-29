"""Which rows was xgboost_model.json trained with, and what do the published numbers measure? Nothing is trained here.

training_forensics.py <TCP-SYNC DATASET.csv> <xgboost_model.json>

XGBoost stores for every node of every tree the sum of the hessians p(1-p) of the training rows that reached it. So for a
suspected training set this number can be calculated again from the finished model alone, and compared node by node.
"""
import json
import sys

import numpy as np
import pandas as pd
import xgboost as xgb
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import train_test_split

FEATURES = ["Flow Pkts/s", "Flow Byts/s", "Pkt Size Avg", "Flow IAT Mean"]


def load(path):
    data = pd.read_csv(path)
    data.columns = data.columns.str.strip()
    data = data[FEATURES + ["Label"]].replace([np.inf, -np.inf], np.nan).dropna()
    data["Label"] = data["Label"].str.upper().str.contains("DDOS").astype(int)
    return data


def node_differences(model, rows):
    """Largest relative difference between the stored and the recalculated sum of hessians, over all nodes."""
    booster = model.get_booster()
    trees = json.loads(booster.save_raw("json"))["learner"]["gradient_booster"]["model"]["trees"]
    matrix = xgb.DMatrix(rows[FEATURES])
    leaves = booster.predict(matrix, pred_leaf=True).astype(int)
    worst, nodes, exact = 0.0, 0, 0
    for number, tree in enumerate(trees):
        # The probabilities before this tree. Tree 0 starts from base_score.
        p = (booster.predict(matrix, iteration_range=(0, number)) if number else
             np.full(len(rows), float(json.loads(booster.save_config())["learner"]["learner_model_param"]["base_score"].strip("[]"))))
        cover = np.zeros(len(tree["left_children"]))
        np.add.at(cover, leaves[:, number], p * (1 - p))
        for node in range(len(cover) - 1, -1, -1):  # Children have higher numbers than their parent
            if tree["left_children"][node] != -1:
                cover[node] = cover[tree["left_children"][node]] + cover[tree["right_children"][node]]
        stored = np.array(tree["sum_hessian"], dtype=float)
        difference = np.abs(cover - stored) / np.maximum(stored, 1e-9)
        worst, nodes, exact = max(worst, difference.max()), nodes + len(cover), exact + int((difference < 1e-3).sum())
    return worst, exact, nodes


def measures(model, rows):
    p = model.predict_proba(rows[FEATURES])[:, 1]
    y, guess = rows["Label"], (p > 0.5).astype(int)
    wrong = pd.crosstab(y, guess)
    return (f"rows {len(rows)}, accuracy {accuracy_score(y, guess):.4%}, precision {precision_score(y, guess):.4%}, recall {recall_score(y, guess):.4%}, "
            f"F1 {f1_score(y, guess):.4%}, ROC-AUC {roc_auc_score(y, p):.5f}, wrong: {int(wrong.loc[0].get(1, 0))} normal as attack, {int(wrong.loc[1].get(0, 0))} attacks as normal")


def main():
    data = load(sys.argv[1])
    model = xgb.XGBClassifier()
    model.load_model(sys.argv[2])
    print(f"usable rows {len(data)}: {int(data.Label.sum())} attacks, {int((1 - data.Label).sum())} normal")
    split = {}
    for share in (0.20, 0.15):
        for stratify in (True, False):
            split[share, stratify] = train_test_split(data, test_size=share, random_state=42, stratify=data["Label"] if stratify else None)
    print("\n1. Training set: stored and recalculated node weights")
    for name, rows in (("80 %, random_state=42, stratified (the notebook)", split[0.20, True][0]), ("80 %, random_state=42, not stratified", split[0.20, False][0]),
                       ("85 %, random_state=42, stratified", split[0.15, True][0]), ("all rows", data)):
        worst, exact, nodes = node_differences(model, rows)
        print(f"   {name}: {len(rows)} rows, {exact} of {nodes} nodes agree within 0.1 %, largest difference {worst:.2%}")
    train, test = split[0.20, True]
    print("\n2. The published measures")
    print("   training rows (80 %):       ", measures(model, train))
    print("   held out in the notebook 20%:", measures(model, test))
    for stratify in (True, False):
        rows = split[0.15, stratify][1]
        inside = rows.index.isin(train.index)
        print(f"   README, 15 %, stratify={stratify}: {measures(model, rows)}\n      of these rows, {inside.sum()} ({inside.mean():.1%}) were training rows, {(~inside).sum()} were not")
        print("      only the rows that were not in training:", measures(model, rows[~inside]))
    print("\n3. Duplicates of the four values")
    seen = set(map(tuple, train[FEATURES].to_numpy()))
    known = np.array([tuple(row) in seen for row in test[FEATURES].to_numpy()])
    for label, name in ((1, "attack"), (0, "normal")):
        rows = data[data.Label == label]
        mask = (test.Label == label).to_numpy()
        print(f"   {name}: {len(rows)} rows, {len(rows[FEATURES].drop_duplicates())} different. Of the {mask.sum()} held-out rows, {known[mask].mean():.1%} are also in the training set")
    print("   held-out rows that are not in the training set:", measures(model, test[~known]))
    both = data.groupby(FEATURES)["Label"].nunique()
    print(f"   combinations of values that occur with both labels: {(both > 1).sum()}")


if __name__ == "__main__":
    main()
