"""What does xgboost_model.json decide for every value that the controller can send? No sampling: all cells of the trees.

decision_surface.py <xgboost_model.json> [curve.csv]

The controller measures only two independent values of a flow: its rate r (packets/s) and its average packet size s (bytes).
control_channel.py and inference_api.py make four inputs of them: (r, r*s, s, 1e6/r), and (r, 0, 0, 1e6/r) if s < 128.
A tree compares each input with fixed thresholds only. So between two neighbouring thresholds the answer is constant, and one
point in each cell is enough to know all of them.
"""
import json
import sys

import numpy as np
import xgboost as xgb

SMALL = 128
NAMES = ["rate", "bytes/s", "size", "time between packets"]


def middle(edges):
    """One value in each interval between these thresholds, on a logarithmic scale."""
    edges = np.unique(np.concatenate([[1e-4], edges[edges > 1e-4], [1e12]]))
    return edges, np.sqrt(edges[:-1] * edges[1:])


def main():
    booster = xgb.Booster()
    booster.load_model(sys.argv[1])
    trees = json.loads(booster.save_raw("json"))["learner"]["gradient_booster"]["model"]["trees"]
    cuts = {number: set() for number in range(4)}
    for tree in trees:
        for left, feature, value in zip(tree["left_children"], tree["split_indices"], tree["split_conditions"]):
            if left != -1:
                cuts[feature].add(value)
    cuts = {number: np.array(sorted(values)) for number, values in cuts.items()}
    print(f"{len(trees)} trees, {sum(len(t['left_children']) for t in trees)} nodes, {sum(t['left_children'].count(-1) for t in trees)} leaves, deepest path 5")
    print("different thresholds:", {NAMES[number]: len(values) for number, values in cuts.items()})
    names = booster.feature_names

    def attack(rows):
        return booster.predict(xgb.DMatrix(np.asarray(rows, dtype=np.float32), feature_names=names))

    # Both the rate and the time between packets depend on r only
    edges, rates = middle(np.concatenate([cuts[0], 1e6 / cuts[3][cuts[3] > 0]]))
    small = attack(np.column_stack([rates, 0 * rates, 0 * rates, 1e6 / rates]))
    print(f"\nSmall packets (below {SMALL} bytes): {len(rates)} cells")
    start = 0
    for end in range(1, len(rates) + 1):
        if end == len(rates) or (small[end] > 0.5) != (small[start] > 0.5):
            values = small[start:end]
            print(f"   {edges[start]:>14,.4f} to {edges[end]:>20,.4f} packets/s: {'ATTACK' if values[0] > 0.5 else 'normal'}, probability {values.min():.4f} to {values.max():.4f}, {end - start} cells")
            start = end

    size_edges, sizes = middle(np.concatenate([[SMALL], cuts[2][cuts[2] > SMALL]]))
    size_edges, sizes = size_edges[1:], sizes[1:]  # From 128 bytes on
    byte_edges, volumes = middle(cuts[1])
    rows = []
    for number, rate in enumerate(rates):
        for place, size in enumerate(sizes):
            low, high = edges[number] * size_edges[place], edges[number + 1] * size_edges[place + 1]
            first, last = np.searchsorted(byte_edges, low, "right") - 1, np.searchsorted(byte_edges, high, "left")
            rows += [(rate, volume, size, 1e6 / rate) for volume in volumes[max(first, 0):last]]
    rows = np.array(rows)
    large = attack(rows)
    print(f"\nLarger packets: {len(rows)} cells that can exist, highest probability {large.max():.4f}, cells with an attack: {(large > 0.5).sum()}")
    if (large > 0.5).any():
        found = rows[large > 0.5]
        print("   rates", found[:, 0].min(), "to", found[:, 0].max(), " sizes", found[:, 2].min(), "to", found[:, 2].max())
    if len(sys.argv) > 2:
        with open(sys.argv[2], "w", newline="\n") as file:
            file.write("from_packets_per_s,to_packets_per_s,probability_small_packets\n")
            file.writelines(f"{edges[n]:.6g},{edges[n + 1]:.6g},{small[n]:.6f}\n" for n in range(len(rates)))


if __name__ == "__main__":
    main()
