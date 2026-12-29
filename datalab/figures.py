"""Draws the figures of the reports (in Turkish) from the tables of analyse.py."""
import matplotlib
matplotlib.use("Agg")
from matplotlib.colors import LinearSegmentedColormap
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

from telemetry.schema import PORT, S1, S2

BLUE, ORANGE, AQUA, GRAY, INK, MUTED, GRID = "#257de0", "#f47230", "#00b894", "#9c9c9c", "#191919", "#666666", "#e6e6e6"
COLORS = {"benign": BLUE, "attack": ORANGE, "answer": AQUA, "uncertain": GRAY}
TURKISH = {"benign": "normal", "attack": "saldırı", "answer": "saldırıya yanıt", "uncertain": "belirsiz"}
NAMES = {
    "rate": "Paket hızı (paket/sn)", "mean_size": "Ortalama boyut (bayt)", "small_share": "Küçük paket oranı", "flows": "Etkin akış sayısı", "new_flows": "Yeni akış (1/sn)", "senders": "Gönderen sayısı",
    "answered_share": "Yanıtlanma oranı", "syn_share": "SYN oranı", "refused_share": "Ret oranı", "acceleration": "Hızlanma", "excess": "Birikimli fazlalık (paket)", "pulse_share": "Atım oranı",
    "target_share": "Hedefin payı", "targets": "Hedef sayısı", "sender_entropy": "Gönderen entropisi", "completed_share": "Tamamlanan bağlantı", "unmeasured_share": "Ölçülmeyen pay", "untracked_rate": "Kuralsız paket hızı (paket/sn)"}
PLAIN = {"facecolor": "white", "edgecolor": "none", "pad": 1}
DIVERGING = LinearSegmentedColormap.from_list("d", [BLUE, "#f0f0f0", ORANGE])
SEQUENTIAL = LinearSegmentedColormap.from_list("s", ["#f4f8fe", BLUE, "#0d3b73"])
STYLE = {"font.size": 10, "text.color": INK, "axes.edgecolor": GRID, "axes.labelcolor": MUTED, "xtick.color": MUTED, "ytick.color": INK, "axes.spines.top": False, "axes.spines.right": False,
         "axes.spines.left": False, "axes.grid": True, "grid.color": GRID, "grid.linewidth": 0.8, "axes.axisbelow": True, "figure.facecolor": "white", "axes.titlesize": 11, "axes.titleweight": "bold",
         "axes.titlelocation": "left"}


def number(value, digits=0):
    return f"{value:,.{digits}f}".replace(",", " ").replace(".", ",").replace(" ", ".")


def rows_of(axis, names):
    places = np.arange(len(names))[::-1]
    axis.set_yticks(places, names)
    axis.tick_params(length=0)
    axis.grid(axis="y", visible=False)
    axis.set_ylim(-0.6, len(names) - 0.4)
    return places


def labels(tables, save):
    table = tables["sessions"]
    figure, (left, right) = plt.subplots(1, 2, figsize=(10.5, 5), gridspec_kw={"width_ratios": [1, 1.4], "wspace": 0.12})
    places = rows_of(left, table.session + np.where(table.accepted, "", " (dışlandı)"))
    left.barh(places, table.benign, height=0.55, color=BLUE)
    for place, value in zip(places, table.benign):
        left.annotate(number(value), (value, place), xytext=(4, 0), textcoords="offset points", va="center", fontsize=9)
    left.set_xlim(0, table.benign.max() * 1.18)
    left.set_title("Normal pencere sayısı")
    rows_of(right, [""] * len(table))
    begin = np.zeros(len(table))
    for name in ("attack", "answer", "uncertain"):
        right.barh(places, table[name], left=begin, height=0.55, color=COLORS[name], edgecolor="white", linewidth=1, label=TURKISH[name])
        begin += table[name].to_numpy()
    for place, attack, whole, kinds in zip(places, table.attack, begin, table.attacks):
        right.annotate(f"saldırı {number(attack)}" if attack else "saldırı var, kesin penceresi yok" if kinds else "saldırısız oturum", (whole, place), xytext=(4, 0), textcoords="offset points", va="center", fontsize=9)
    right.set_xlim(0, begin.max() * 1.32)
    right.set_title("Saldırıyla ilgili pencere sayısı")
    right.legend(frameon=False, loc="upper center", bbox_to_anchor=(0.5, -0.07), ncols=3)
    save(figure, "etiketler.png")


def distributions(data, save):
    data = data[data.is_warm]
    figure, axes = plt.subplots(4, 3, figsize=(10.5, 7.6), gridspec_kw={"hspace": 0.85, "wspace": 0.12})
    for n, (axis, name) in enumerate(zip(axes.flat, S1)):
        places = rows_of(axis, [TURKISH[label] for label in ("benign", "attack", "answer")] if n % 3 == 0 else [""] * 3)
        for place, label in zip(places, ("benign", "attack", "answer")):
            values = data.loc[data.label == label, name].dropna()
            low, a, middle, b, high = values.quantile([0.05, 0.25, 0.5, 0.75, 0.95])
            axis.plot([low, high], [place, place], color=COLORS[label], linewidth=2, solid_capstyle="round")
            axis.plot([a, b], [place, place], color=COLORS[label], linewidth=7, solid_capstyle="butt", alpha=0.45)
            axis.plot(middle, place, "o", color=COLORS[label], markersize=8, markeredgecolor="white", markeredgewidth=1.5)
        if name in ("rate", "excess"):
            axis.set_xscale("symlog", linthresh=1)
        axis.set_title(NAMES[name], fontsize=10)
        axis.tick_params(axis="x", labelsize=8)
    figure.text(0.125, 0.045, "Nokta: ortanca. Kalın çizgi: pencerelerin yarısı. İnce çizgi: %5 ile %95 arası.", color=MUTED, fontsize=9)
    save(figure, "ozellik_dagilimlari.png")


def heatmap(axis, values, rows, columns, colors, low, high, text):
    image = axis.imshow(values, cmap=colors, vmin=low, vmax=high, aspect="auto")
    axis.set_xticks(range(len(columns)), columns, rotation=40, ha="right")
    axis.set_yticks(range(len(rows)), rows)
    axis.tick_params(length=0)
    axis.grid(False)
    middle = (low + high) / 2 if low >= 0 else 0
    for (row, column), value in np.ndenumerate(values):
        if not np.isnan(value) and text(row, column, value):
            strong = abs(value - middle) > 0.62 * (high - low) / 2 if low < 0 else value > 0.45 * high
            axis.text(column, row, number(value, 2), ha="center", va="center", fontsize=8, color="white" if strong else INK)
    return image


def correlation(tables, save):
    values = tables["correlation"].set_index("feature").loc[list(S1), list(S1)].to_numpy()
    names = [NAMES[name].split(" (")[0] for name in S1]
    figure, axis = plt.subplots(figsize=(8.6, 6.8))
    heatmap(axis, np.where(np.triu(np.ones_like(values), 1) == 1, np.nan, values), names, names, DIVERGING, -1, 1, lambda row, column, _: column < row)
    axis.set_title("Özellikler arasındaki sıra korelasyonu (Spearman)")
    save(figure, "korelasyon.png")


def separation(tables, save):
    table = tables["auc"]
    whole = table[table.part == "all"].set_index("feature").auc
    names = sorted([name for name in (*S1, *S2, *PORT) if not np.isnan(whole[name])], key=lambda name: -max(whole[name], 1 - whole[name]))
    figure, axis = plt.subplots(figsize=(8.6, 6))
    places = rows_of(axis, [NAMES[name].split(" (")[0] + ("" if name in S1 else " *") for name in names])
    for place, name in zip(places, names):
        parts = table[table.part.str.startswith("network") & (table.feature == name)].auc.dropna()
        flip = whole[name] < 0.5
        parts, value = (1 - parts if flip else parts), max(whole[name], 1 - whole[name])
        axis.plot([parts.min(), parts.max()], [place, place], color=GRID, linewidth=6, solid_capstyle="round")
        axis.plot(value, place, "o", color=BLUE, markersize=9, markeredgecolor="white", markeredgewidth=1.5)
        axis.annotate(number(value, 3), (value, place), xytext=(0, 8), textcoords="offset points", ha="center", fontsize=8.5)
    axis.axvline(0.99, color=ORANGE, linewidth=1.5)
    axis.annotate("inceleme sınırı 0,99", (0.99, 0), xytext=(-5, 0), textcoords="offset points", ha="right", va="center", fontsize=9, color=MUTED, bbox=PLAIN)
    axis.set_xlim(0.35, 1.02)
    axis.set_xlabel("Tek başına ROC-AUC. Gri çizgi: dört ağdaki en düşük ve en yüksek değer. *: aday özellik")
    save(figure, "tek_ozellik_auc.png")


def errors(tables, save):
    table = tables["accuracy"]
    figure, axis = plt.subplots(figsize=(8.6, 2.6))
    places = rows_of(axis, [f"{row.answers} ölçümün toplamı" if row.answers > 1 else "Tek ölçüm (1 sn)" for row in table.itertuples()])
    for place, row in zip(places, table.to_dict("records")):
        axis.plot([100 * row["5%"], 100 * row["95%"]], [place, place], color=BLUE, linewidth=5, solid_capstyle="round", alpha=0.5)
        axis.plot(100 * row["50%"], place, "o", color=BLUE, markersize=8, markeredgecolor="white", markeredgewidth=1.5)
        axis.annotate(f"%{number(100 * row['5%'], 1)} … %{number(100 * row['95%'], 1)}", (100 * row["95%"], place), xytext=(8, 0), textcoords="offset points", va="center", fontsize=9)
    axis.set_xlabel("Switch sayacının ağ kartına göre farkı, yüzde. Çizgi: ölçümlerin %90'ı")
    axis.margins(x=0.18)
    save(figure, "olcum_dogrulugu.png")


def example(data, sessions, save, name):
    """One session: what enters at the port of the attackers, what honest users get, and what is labelled."""
    about = sessions[name]
    mine, folder = data[data.session == name], about["folder"]
    attacks, clients = pd.read_csv(folder / "labels.csv"), pd.read_csv(folder / "clients.csv")
    figure, axes = plt.subplots(3, 1, figsize=(10.5, 6.6), sharex=True, gridspec_kw={"hspace": 0.4})
    for label in ("benign", "answer", "uncertain", "attack"):
        part = mine[mine.label == label]
        axes[0].plot(part.offset, part.rate, "o", color=COLORS[label], markersize=3.5 if label == "benign" else 4.5, alpha=0.35 if label == "benign" else 0.9, markeredgewidth=0, label=TURKISH[label])
    axes[0].set_yscale("log")
    axes[0].set_title("Her pencerenin paket hızı (paket/sn)")
    axes[0].legend(frameon=False, ncols=4, loc="lower center", bbox_to_anchor=(0.5, 1.1), markerscale=2)
    attack = mine[mine.label == "attack"]
    for feature, color, text in (("syn_share", BLUE, "SYN oranı"), ("pulse_share", ORANGE, "Atım oranı"), ("answered_share", AQUA, "Yanıtlanma oranı")):
        axes[1].plot(attack.offset, attack[feature], "o", color=color, markersize=4.5, markeredgewidth=0, label=text)
    axes[1].set_title("Yalnızca saldırı pencereleri: üç özellik")
    axes[1].legend(frameon=False, ncols=3, loc="upper right", bbox_to_anchor=(1, 1.28))
    share = clients.groupby("second").apply(lambda part: part.answered.sum() / (part.asked * part.expected).sum(), include_groups=False)
    axes[2].plot(share.index, 100 * share.clip(upper=1), color=BLUE, linewidth=1.8)
    axes[2].set_title("Dürüst istemcilerin yanıtlanan istekleri (%), savunma kapalı")
    axes[2].set_ylim(0, 105)
    axes[2].set_xlabel("Oturumun saniyesi")
    for axis in axes:
        for row in attacks[attacks.sent > 0].groupby("attack").first().itertuples():
            axis.axvspan(row.start, row.end, color=ORANGE, alpha=0.08, linewidth=0)
    for one in about["plan"]["failures"]:
        axes[2].annotate(f"{one['host']} kablosu çekildi", (one["start"] + one["seconds"] + 3, 45), fontsize=8.5, color=MUTED)
    for row in attacks[attacks.sent > 0].groupby("attack").first().itertuples():
        axes[2].annotate(row.kind, ((row.start + row.end) / 2, 6), ha="center", fontsize=8.5, color=MUTED)
    save(figure, "ornek_oturum.png")


def shift(tables, save):
    table = tables["shift"]
    figure, axis = plt.subplots(figsize=(10, 4.8))
    heatmap(axis, table[list(S1)].to_numpy(), table.session, [NAMES[name].split(" (")[0] for name in S1], SEQUENTIAL, 0, 1, lambda *_: True)
    axis.set_title("Bir oturumun normal trafiği diğerlerinden ne kadar farklı? (Kolmogorov-Smirnov, 0: aynı, 1: tamamen ayrı)")
    save(figure, "oturum_farklari.png")


def draw(data, sessions, tables, folder):
    folder.mkdir(parents=True, exist_ok=True)

    def save(figure, name):
        figure.savefig(folder / name, dpi=140, bbox_inches="tight")
        plt.close(figure)
    with plt.rc_context(STYLE):
        labels(tables, save)
        distributions(data, save)
        correlation(tables, save)
        separation(tables, save)
        errors(tables, save)
        shift(tables, save)
        mixed = [name for name, about in sessions.items() if about["plan"]["mix"] == "mixed"]
        if mixed:
            example(data, sessions, save, "tree-mixed-103" if "tree-mixed-103" in mixed else mixed[0])
