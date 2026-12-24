"""Would xgboost_model.json know the same attack in a network with another speed? Nothing is trained.

latency_shift.py <TCP-SYNC DATASET.csv> <xgboost_model.json> [recall.csv]

An attack in the data set is three packets: one sent and two returned, probably an attempt and its answers. How long they take
depends on the network and not on the attacker. So the durations of the attacks are multiplied by a factor, and everything else stays: with twice the time,
Flow Pkts/s is half and Flow IAT Mean is double.
"""
import sys

import numpy as np
import xgboost as xgb

from training_forensics import FEATURES, load


def main():
    data = load(sys.argv[1])
    model = xgb.XGBClassifier()
    model.load_model(sys.argv[2])
    attacks = data[data.Label == 1][FEATURES]
    short = attacks[attacks["Flow IAT Mean"] < 1000]  # The attempts with three packets, 92 % of all
    middle = 2 * short["Flow IAT Mean"].median()
    print(f"{len(short)} attempts with three packets, which take {middle:.0f} microseconds (median)")
    print("factor   three packets take   Flow Pkts/s (median)   still called an attack")
    rows = []
    for factor in (0.5, 1, 1.5, 2, 2.2, 2.4, 2.6, 3, 5, 10, 50, 100, 500):
        moved = short.copy()
        moved["Flow Pkts/s"] /= factor
        moved["Flow IAT Mean"] *= factor
        found = (model.predict_proba(moved)[:, 1] > 0.5).mean()
        rows.append((factor, middle * factor, found))
        print(f"{factor:>6} {middle * factor / 1000:>17.2f} ms {moved['Flow Pkts/s'].median():>22,.0f} {found:>24.1%}")
    if len(sys.argv) > 3:
        np.savetxt(sys.argv[3], rows, delimiter=",", header="factor,microseconds,recall", comments="", fmt="%.6g")


if __name__ == "__main__":
    main()
