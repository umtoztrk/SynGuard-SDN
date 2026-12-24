"""Which inputs does xgboost_model.json use, and which simple statements separate the classes of the data set as well?
Nothing is trained: the model is only asked, and every rule below was written down before it was measured.

feature_use.py <TCP-SYNC DATASET.csv> <xgboost_model.json>
"""
import sys

import numpy as np
import pandas as pd
import xgboost as xgb
from sklearn.metrics import accuracy_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import train_test_split

from training_forensics import FEATURES, load


def main():
    data = load(sys.argv[1])
    model = xgb.XGBClassifier()
    model.load_model(sys.argv[2])
    _, test = train_test_split(data, test_size=0.20, random_state=42, stratify=data["Label"])  # The held-out rows of the notebook
    x, y = test[FEATURES], test["Label"]
    base = accuracy_score(y, model.predict(x))
    print(f"held-out rows {len(test)}, accuracy {base:.2%}")
    booster = model.get_booster()
    gain, weight = booster.get_score(importance_type="total_gain"), booster.get_score(importance_type="weight")
    shap = booster.predict(xgb.DMatrix(x), pred_contribs=True)[:, :4]  # Exact TreeSHAP, in log-odds
    random = np.random.default_rng(0)
    print("\nfeature          share of gain  splits  mean |SHAP|  accuracy after shuffling (mean of 20)  ROC-AUC of the value alone")
    for number, name in enumerate(FEATURES):
        shuffled = []
        for _ in range(20):
            mixed = x.copy()
            mixed[name] = random.permutation(mixed[name].to_numpy())
            shuffled.append(accuracy_score(y, model.predict(mixed)))
        alone = roc_auc_score(y, x[name])
        print(f"{name:<16} {gain.get(name, 0) / sum(gain.values()):>12.1%} {int(weight.get(name, 0)):>7} {np.abs(shap[:, number]).mean():>12.2f} {np.mean(shuffled):>15.2%} (+- {np.std(shuffled):.2%}) {max(alone, 1 - alone):>25.4f}")

    print("\nSimple statements on the same held-out rows (attack if ...)")
    full = pd.read_csv(sys.argv[1])
    full.columns = full.columns.str.strip()
    full = full.loc[test.index]
    payload = full["TotLen Fwd Pkts"] + full["TotLen Bwd Pkts"]
    port = pd.to_numeric(full["Dst Port"])
    rules = {
        "always attack": np.ones(len(test), bool),
        "the flow has no content": (payload == 0).to_numpy(),
        "no content and TCP (protocol 6)": ((payload == 0) & (full["Protocol"] == 6)).to_numpy(),
        "no content and more than 16,529 packets/s (what the running system does)": ((payload == 0) & (full["Flow Pkts/s"] > 16529)).to_numpy(),
        "a SYN packet and no ACK packet counted": ((full["SYN Flag Cnt"] == 1) & (full["ACK Flag Cnt"] == 0)).to_numpy(),
        "target port 5566": (port == 5566).to_numpy(),
        "recorded on 25 December 2021": full["Timestamp"].str.startswith("25-12-2021").to_numpy(),
    }
    for name, guess in rules.items():
        print(f"   {name}: accuracy {accuracy_score(y, guess):.2%}, precision {precision_score(y, guess):.2%}, recall {recall_score(y, guess):.2%}")

    print("\nThe same rows with the values that the controller would measure if each flow were one direction with one rate:")
    print("   packets/s x time between packets = 1,000,000 always. In the data set:")
    product = data["Flow Pkts/s"] * data["Flow IAT Mean"] / 1e6
    for label, name in ((1, "attack"), (0, "normal")):
        part = product[data.Label == label]
        print(f"   {name}: median {part.median():.2f}, 5 % to 95 %: {part.quantile(.05):.2f} to {part.quantile(.95):.2f}")
    live = x.copy()
    live["Flow IAT Mean"] = 1e6 / live["Flow Pkts/s"]
    print(f"   accuracy on the held-out rows if only this value is replaced by the one of the controller: {accuracy_score(y, model.predict(live)):.2%}")


if __name__ == "__main__":
    main()
