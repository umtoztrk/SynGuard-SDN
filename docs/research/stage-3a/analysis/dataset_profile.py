"""What is in TCP-SYNC DATASET.csv? Sessions, definitions of the four values, and what the controller would see of the same attack.

dataset_profile.py <TCP-SYNC DATASET.csv>
"""
import hashlib
import sys

import numpy as np
import pandas as pd

PUBLISHED = "b24bf115c226025a476e1d65efca23e8c43186932ea484881983f26dc9128d59"  # SHA-256 on Mendeley Data, 236bd4cjmk version 2


def main():
    content = open(sys.argv[1], "rb").read()
    same = hashlib.sha256(content).hexdigest() == PUBLISHED
    print(f"file: {len(content):,} bytes, the same as the published one (SHA-256): {same}")
    print(f"last line: {content.rstrip(b',' + bytes([13, 10]))[-1:]!r} and commas. This is the end-of-file sign of DOS, no record")
    data = pd.read_csv(sys.argv[1])
    data.columns = data.columns.str.strip()
    data = data.dropna(subset=["Label"])
    print(f"records: {len(data)}")
    packets, duration = data["Tot Fwd Pkts"] + data["Tot Bwd Pkts"], data["Flow Duration"]
    content_bytes = data["TotLen Fwd Pkts"] + data["TotLen Bwd Pkts"]
    print("\n1. How the values are calculated (share of rows that fit within 0.1 %)")
    for name, value in {"Flow Pkts/s = packets of both directions / duration": np.isclose(data["Flow Pkts/s"], packets / duration * 1e6, rtol=1e-3),
                        "Flow Byts/s = content without headers / duration": np.isclose(data["Flow Byts/s"], content_bytes / duration * 1e6, rtol=1e-3),
                        "Flow IAT Mean = duration / (packets - 1), in microseconds": np.isclose(data["Flow IAT Mean"], duration / (packets - 1), rtol=2e-2),
                        "Pkt Size Avg = Pkt Len Mean x (packets + 1) / packets": np.isclose(data["Pkt Size Avg"], data["Pkt Len Mean"] * (packets + 1) / packets, rtol=1e-3, atol=1e-6)}.items():
        print(f"   {name}: {value.mean():.2%}")
    print("\n2. Recordings")
    for label, rows in data.groupby("Label"):
        print(f"   {label}: {len(rows)} flows, days {rows['Timestamp'].str[:10].unique().tolist()}, {rows['Timestamp'].min()[11:]} to {rows['Timestamp'].max()[11:]}, "
              f"{rows['Src IP'].nunique()} senders, {rows['Dst IP'].nunique()} targets, {rows['Dst Port'].nunique()} target ports, protocols {rows['Protocol'].value_counts().to_dict()}")
        print(f"      largest sender: {rows['Src IP'].value_counts(normalize=True).iloc[0]:.1%} of the flows, {rows['Src IP'].value_counts().index[0]}. Without content: {(content_bytes[rows.index] == 0).mean():.1%}")
    attack = data[data.Label == "DDOS"]
    minutes = attack.groupby("Timestamp").size().iloc[1:-1]  # Without the first and the last one, which are not complete
    short = packets[attack.index] == 3
    print("\n3. The attack")
    print(f"   {short.mean():.1%} of the flows have exactly three packets, which take {duration[attack.index][short].median():.0f} microseconds (median)")
    print(f"   so Flow Pkts/s is 3 / {duration[attack.index][short].median():.0f} microseconds = {attack['Flow Pkts/s'][short].median():,.0f}. This is the speed of one answer, not of the attack")
    print(f"   new connections: {minutes.min()} to {minutes.max()} per minute, {minutes.mean() / 60:.1f} per second")
    print(f"   packets of the sender in the short flows: {minutes.mean() / 60:.1f} per second. This is what a rule of the controller for these two hosts would count")
    fast = data[(data.Label == "Normal") & (data["Flow Pkts/s"] > 16529)]
    print(f"\n4. Normal flows above 16,529 'packets per second': {len(fast)}, with {packets[fast.index].min():.0f} to {packets[fast.index].max():.0f} packets each")


if __name__ == "__main__":
    main()
