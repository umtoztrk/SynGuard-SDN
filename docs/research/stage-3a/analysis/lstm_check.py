"""What does production_model.keras decide? Its forward pass in NumPy, so TensorFlow is not needed. Nothing is trained.

lstm_check.py <TCP-SYNC DATASET.csv> <production_model.keras> <scaler.pkl>

The scaler is a pickle file, and loading one runs code. So only the file of this repository is accepted, like in api_server_lstm.py.
"""
import hashlib
import io
import pickle
import sys
import warnings
import zipfile

import h5py
import numpy as np
from sklearn.metrics import confusion_matrix
from sklearn.model_selection import train_test_split

from training_forensics import FEATURES, load

STEPS, THRESHOLD = 10, 0.88
SCALER_SHA256 = "696ebfa090f916824af31426a69bde7c16a23743c2466bbcec1a5be2824d43f8"


def sigmoid(x):
    return 1 / (1 + np.exp(-np.clip(x, -60, 60)))


class Lstm:
    def __init__(self, path):
        file = h5py.File(io.BytesIO(zipfile.ZipFile(path).read("model.weights.h5")))
        self.w = {}
        file["layers"].visititems(lambda name, item: self.w.__setitem__(name, np.array(item, dtype=np.float64)) if isinstance(item, h5py.Dataset) else None)

    def layer(self, name, x):
        kernel, recurrent, bias = (self.w[f"{name}/cell/vars/{n}"] for n in range(3))
        units = len(bias) // 4
        h, c, out = np.zeros((len(x), units)), np.zeros((len(x), units)), []
        for step in range(x.shape[1]):
            i, f, new, o = np.split(x[:, step] @ kernel + h @ recurrent + bias, 4, axis=1)
            c = sigmoid(f) * c + sigmoid(i) * np.tanh(new)
            h = sigmoid(o) * np.tanh(c)
            out.append(h)
        return np.stack(out, axis=1)

    def normalise(self, name, x):
        gamma, beta, mean, variance = (self.w[f"{name}/vars/{n}"] for n in range(4))
        return gamma * (x - mean) / np.sqrt(variance + 1e-3) + beta

    def predict(self, x):
        x = self.normalise("batch_normalization", self.layer("lstm", x))
        x = self.normalise("batch_normalization_1", self.layer("lstm_1", x)[:, -1])
        x = np.maximum(x @ self.w["dense/vars/0"] + self.w["dense/vars/1"], 0)
        return sigmoid(x @ self.w["dense_1/vars/0"] + self.w["dense_1/vars/1"])[:, 0]


def intervals(values, attack):
    start = 0
    for end in range(1, len(values) + 1):
        if end == len(values) or attack[end] != attack[start]:
            yield values[start], values[end - 1], attack[start]
            start = end


def main():
    data, model = load(sys.argv[1]), Lstm(sys.argv[2])
    with open(sys.argv[3], "rb") as file:
        content = file.read()
    if hashlib.sha256(content).hexdigest() != SCALER_SHA256:
        raise SystemExit("not the scaler of this repository")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")  # Another version of scikit-learn. Only four minima and maxima are read
        scaler = pickle.loads(content)
    low, high = scaler.data_min_, scaler.data_max_

    def scale(x):
        return (np.asarray(x, dtype=float) - low) / (high - low)
    print(f"scaler: fitted with {scaler.n_samples_seen_} rows, so with the test rows too. Maxima: {dict(zip(FEATURES, high.tolist()))}")

    x, y = scale(data[FEATURES].to_numpy()), data["Label"].to_numpy()
    windows = np.stack([x[n:n + STEPS] for n in range(len(x) - STEPS)])
    last = np.array([y[n + STEPS - 1] for n in range(len(x) - STEPS)])
    place = np.arange(len(windows))
    train, rest, _, y_rest = train_test_split(place, last, test_size=0.30, random_state=42, stratify=last)
    _, test = train_test_split(rest, test_size=0.50, random_state=42, stratify=y_rest)
    p = model.predict(windows[test])
    print(f"\n1. The test of the notebook again: {confusion_matrix(last[test], p >= 0.5).tolist()} (the notebook shows [[394, 7], [3, 530]])")
    known = set(train.tolist())
    near = np.mean([(n - 1 in known) or (n + 1 in known) for n in test])
    rows = {row for n in train for row in range(n, n + STEPS)}
    print(f"   test windows whose neighbour with 9 of 10 equal rows is a training window: {near:.1%}")
    print(f"   test windows whose last row, which gives the label, is part of a training window: {np.mean([n + STEPS - 1 in rows for n in test]):.1%}")
    mixed = np.array([len(set(y[n:n + STEPS])) > 1 for n in place])
    print(f"   windows with rows of both classes: {mixed.sum()} of {len(windows)}. All other windows show ten different flows of one class")
    print(f"   accuracy at the threshold of the service ({THRESHOLD}): {np.mean((p > THRESHOLD) == last[test]):.2%}")

    print("\n2. Live: the same flow ten times, as the service fills its memory at the first measurement")
    rates = np.logspace(1, 6, 4000)

    def live(rate, size):
        small = size < 128
        return scale(np.column_stack([rate, np.zeros_like(rate) if small else rate * size, np.full_like(rate, 0 if small else size), 1e6 / rate]))
    for size in (60, 128, 200, 400, 600, 1000, 1500):
        p = model.predict(np.repeat(live(rates, size)[:, None], STEPS, axis=1))
        found = [f"{a:,.0f} to {b:,.0f}" for a, b, attack in intervals(rates, p > THRESHOLD) if attack]
        print(f"   {size} bytes, 10 to 1,000,000 packets/s: attack {found or 'never'}, highest probability {p.max():.4f}")

    print("\n3. A flow with 100 packets/s becomes a flood of small packets: measurements until the answer is attack")
    calm = live(np.array([100.0]), 60)[0]
    for rate in (17000, 20000, 30000, 49000, 100000):
        flood, first = live(np.array([float(rate)]), 60)[0], None
        for seconds in range(1, STEPS + 1):
            if model.predict(np.array([[calm] * (STEPS - seconds) + [flood] * seconds]))[0] > THRESHOLD:
                first = seconds
                break
        print(f"   {rate:,} packets/s: {first or 'never'}")

    print("\n4. Does the order of the ten rows matter? Test windows with their first nine rows in random order")
    random = np.random.default_rng(0)
    shuffled = windows[test].copy()
    for window in shuffled:
        window[:9] = window[random.permutation(9)]
    alone = np.repeat(windows[test][:, -1:], STEPS, axis=1)
    base = model.predict(windows[test]) >= 0.5
    print(f"   same decision after shuffling: {np.mean((model.predict(shuffled) >= 0.5) == base):.2%}, with ten copies of the last row: {np.mean((model.predict(alone) >= 0.5) == base):.2%}")


if __name__ == "__main__":
    main()
