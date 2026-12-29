"""Draws the figures of the reports from the files in results/ and from the finished models. Nothing is trained.

figures.py <production_model.keras> <scaler.pkl>
"""
import csv
from pathlib import Path
import re
import sys
import warnings

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

from lstm_check import STEPS, THRESHOLD, Lstm, SCALER_SHA256

HERE = Path(__file__).resolve().parent
RESULTS, OUT = HERE / "results", HERE.parent / "figures"
BLUE, ORANGE, INK, MUTED, GRID = "#257de0", "#f47230", "#191919", "#666666", "#e6e6e6"
PLAIN = {"facecolor": "white", "edgecolor": "none", "pad": 1}
plt.rcParams.update({"font.size": 10, "text.color": INK, "axes.edgecolor": GRID, "axes.labelcolor": MUTED, "xtick.color": MUTED, "ytick.color": INK,
                     "axes.spines.top": False, "axes.spines.right": False, "axes.spines.left": False, "axes.grid": True, "grid.color": GRID, "grid.linewidth": 0.8,
                     "axes.axisbelow": True, "figure.facecolor": "white", "axes.titlesize": 11, "axes.titleweight": "bold", "axes.titlelocation": "left"})


def number(value, digits=1):
    text = f"{value:,.{digits}f}"
    return text.replace(",", " ").replace(".", ",").replace(" ", ".")


def bars(axis, names, values, labels, colors):
    places = np.arange(len(names))[::-1]
    axis.barh(places, values, height=0.5, color=colors)
    axis.set_yticks(places, names)
    axis.tick_params(length=0)
    axis.grid(axis="y", visible=False)
    for place, value, label in zip(places, values, labels):
        axis.annotate(label, (value, place), xytext=(5, 0), textcoords="offset points", va="center", color=INK, bbox=PLAIN)


def save(figure, name):
    figure.savefig(OUT / name, dpi=150, bbox_inches="tight")
    plt.close(figure)


def decisions():
    with open(RESULTS / "xgboost_small_packets.csv", encoding="utf-8") as file:
        rows = [(float(a), float(b), float(p)) for a, b, p in list(csv.reader(file))[1:]]
    edges, trees = [r[0] for r in rows] + [rows[-1][1]], [r[2] for r in rows]
    import hashlib
    import pickle
    content = open(sys.argv[2], "rb").read()
    if hashlib.sha256(content).hexdigest() != SCALER_SHA256:
        raise SystemExit("not the scaler of this repository")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        scaler = pickle.loads(content)
    rate = np.logspace(0, 6, 3000)
    inputs = (np.column_stack([rate, 0 * rate, 0 * rate, 1e6 / rate]) - scaler.data_min_) / (scaler.data_max_ - scaler.data_min_)
    memory = Lstm(sys.argv[1]).predict(np.repeat(inputs[:, None], STEPS, axis=1))
    figure, axes = plt.subplots(2, 1, figsize=(8.6, 5.6), sharex=True, gridspec_kw={"hspace": 0.42})
    axes[0].stairs(trees, edges, color=BLUE, linewidth=2, baseline=None)
    axes[1].plot(rate, memory, color=BLUE, linewidth=2)
    for axis, title, limit in ((axes[0], "XGBoost: tek geçiş noktası var, 16.529 paket/sn", 0.5), (axes[1], "LSTM: 10 paket/sn üstünde yalnızca 23.353 ile 318.879 arasında alarm", THRESHOLD)):
        axis.set_xscale("log")
        axis.set_xlim(1, 1e6)
        axis.set_ylim(-0.03, 1.08)
        axis.set_title(title)
        axis.set_ylabel("Saldırı olasılığı")
        axis.tick_params(length=0)
        axis.axhline(limit, color=MUTED, linewidth=1.5, linestyle=(0, (6, 4)))
        axis.annotate(f"karar sınırı {number(limit, 2)}", (1.15, limit), xytext=(0, 4), textcoords="offset points", color=MUTED)
        axis.set_yticks([0, 0.25, 0.5, 0.75, 1], ["0", "0,25", "0,5", "0,75", "1"])
        for place, text in ((10, "10 altı: sabit kural normal der"), (50000, "50.000 üstü: sabit kural")):
            axis.axvline(place, color=MUTED, linewidth=1)
            axis.annotate(text, (place, 0.17), xytext=(5, 0), textcoords="offset points", color=MUTED, bbox=PLAIN)
    axes[1].set_xlabel("Bir akışın paket hızı (paket/sn, 128 bayttan küçük paketler)")
    axes[1].set_xticks([1, 10, 100, 1000, 10000, 100000, 1000000], ["1", "10", "100", "1.000", "10.000", "100.000", "1.000.000"])
    save(figure, "karar_egrileri.png")


def rules():
    text = (RESULTS / "feature_use.txt").read_text(encoding="utf-8")
    share = {name: float(value) for name, value in re.findall(r"^   ([^:\n]+): accuracy ([\d.]+)%", text, re.M)}
    model = float(re.search(r"held-out rows 1247, accuracy ([\d.]+)%", text)[1])
    wanted = [("Hep \"saldırı\" de", "always attack"), ("Akışta içerik yok", "the flow has no content"),
              ("İçerik yok ve 16.529 üstü (canlı sistemin yaptığı)", "no content and more than 16,529 packets/s (what the running system does)"),
              ("SYN var, ACK yok", "a SYN packet and no ACK packet counted"), ("XGBoost modeli", None), ("Hedef port 5566", "target port 5566"),
              ("Kayıt tarihi 25 Aralık 2021", "recorded on 25 December 2021")]
    values = [model if key is None else share[key] for _, key in wanted]
    figure, axis = plt.subplots(figsize=(8.6, 3.3))
    bars(axis, [name for name, _ in wanted], values, [f"%{number(v)}" for v in values], [ORANGE if key is None else BLUE for _, key in wanted])
    axis.set_xlim(0, 112)
    axis.set_xticks([0, 25, 50, 75, 100], ["%0", "%25", "%50", "%75", "%100"])
    axis.set_title("Eğitimde kullanılmayan 1.247 satırda doğruluk")
    handles = [plt.Rectangle((0, 0), 1, 1, color=c) for c in (BLUE, ORANGE)]
    axis.legend(handles, ["Tek cümlelik kural", "Eğitilmiş model"], frameon=False, loc="upper left", bbox_to_anchor=(0, -0.1), ncols=2)
    save(figure, "basit_kurallar.png")


def costs():
    text = (RESULTS / "telemetry_cost.txt").read_text(encoding="utf-8")
    read, rate, between, entry = map(float, re.search(r"^ +5000 +([\d.]+) +([\d.]+) +([\d.]+) +([\d.]+)$", text, re.M).groups())
    extra = {name.strip(): float(value) for name, value in re.findall(r"^   (.+?) +([\d.]+) ms", text, re.M)}
    names = {"moving averages of the rate (3 values)": "Hareketli ortalama ve sapma", "window of 10 rates: mean, deviation, maximum, slope": "Son 10 ölçümün penceresi",
             "cumulative sum above the usual rate": "Birikimli toplam (CUSUM)", "ratio of both directions": "Gelen/giden oranı", "sums per port: rules, packets, bytes": "Port toplamları",
             "per target: senders, packets, small packets": "Hedef başına toplamlar", "per sender: number of targets": "Göndericinin hedef sayısı",
             "entropy of the senders per target": "Gönderici entropisi", "new conversations per target": "Yeni konuşma sayısı"}
    rows = [("Yanıtı okuma", read, BLUE), ("Hızları hesaplama", rate, BLUE), ("Karar (yönlendirici arkası)", entry, BLUE)] + [(names[k], extra[k], ORANGE) for k in names]
    figure, axis = plt.subplots(figsize=(8.6, 4.6))
    bars(axis, [r[0] for r in rows], [r[1] for r in rows], [number(r[1]) for r in rows], [r[2] for r in rows])
    axis.set_xlim(0, max(r[1] for r in rows) * 1.12)
    axis.set_xlabel("Milisaniye, 5.000 etkin kuralı olan bir switch'in tek ölçümü için")
    axis.set_title("Bugünkü adımlar ve aday özelliklerin eklediği süre")
    handles = [plt.Rectangle((0, 0), 1, 1, color=c) for c in (BLUE, ORANGE)]
    axis.legend(handles, ["Denetleyicinin bugünkü adımı", "Aday özellik"], frameon=True, facecolor="white", framealpha=1, edgecolor="white", loc="lower right")
    save(figure, "ozellik_maliyeti.png")


def answers():
    text = (RESULTS / "inference_cost.txt").read_text(encoding="utf-8")
    p50 = {name.strip(): float(value) for name, value in re.findall(r"^   (.+?) +500 +([\d.]+) ", text, re.M)}
    rows = [("Tek eşik kuralı", p50["the rule: small and more than 16,529 packets/s"]), ("XGBoost, doğrudan, tek iş parçacığı", p50["XGBoost directly, one thread"]),
            ("XGBoost, servisteki çağrı biçimi", p50["XGBoost as in the service (DataFrame)"]), ("Servisin tamamı (HTTP, denetim, model)", p50["the whole service: HTTP, checks, XGBoost"]),
            ("LSTM (kendi NumPy sürümüm)", p50["LSTM, own NumPy version, not TensorFlow"])]
    figure, axis = plt.subplots(figsize=(8.6, 2.5))
    bars(axis, [r[0] for r in rows], [r[1] for r in rows], [number(r[1], 2 if r[1] < 1 else 1) for r in rows], BLUE)
    axis.set_xlim(0, max(r[1] for r in rows) * 1.12)
    axis.set_xlabel("Milisaniye (ortanca)")
    axis.set_title("500 akış için bir yanıtın süresi")
    save(figure, "tahmin_suresi.png")


if __name__ == "__main__":
    OUT.mkdir(exist_ok=True)
    decisions()
    rules()
    costs()
    answers()
