"""Describes the recorded sessions: numbers, distributions, relations between the features, and signs of leakage or of a biased lab.
Nothing is trained here. A feature is only compared with the labels one at a time (ROC-AUC, which needs no model and no threshold).

    python -m datalab.analyse <folder with the sessions> <folder for the results> [<folder for the figures>]
"""
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
import json
from pathlib import Path
import re
import sys

import numpy as np
import pandas as pd

from datalab import coverage
from datalab.networks import NETWORKS
from telemetry.schema import FEATURES, PORT, S1, S1_PORT, S2

LABELS = ("benign", "attack", "answer", "uncertain")
SUSPICIOUS_AUC = 0.99            # From the plan: a single feature that is better needs an explanation
SAME = 0.95                      # Features with a higher rank correlation tell nearly the same
KEYS = ["session", "switch", "port", "target", "group"]
LAGS = [round(0.05 * n, 2) for n in range(13)]   # Seconds that a counter can be late


def port_features(folder):
    """The features since version 1.2.0 for a session that was recorded before. Everything that they need is in its tables, and the tables
    themselves stay as they are."""
    from datalab import build  # Late, because it needs OS-Ken
    about = json.loads((folder / "session.json").read_text(encoding="utf-8"))
    windows, _ = build.features(folder / "counters.parquet", {"policy": about["policy"]}, pd.read_parquet(folder / "ports.parquet").to_dict("records"))
    return pd.DataFrame(windows, columns=[*KEYS[1:], "received", *PORT])


def load(folder, only_accepted=True):
    """Returns the windows of all sessions, and the content of session.json and quality_report.json of each."""
    windows, sessions, older = [], {}, {}
    for path in sorted(Path(folder).glob("*/quality_report.json")):
        report, about = json.loads(path.read_text(encoding="utf-8")), json.loads((path.parent / "session.json").read_text(encoding="utf-8"))
        sessions[report["session"]] = about | {"quality": report, "folder": path.parent}
        if report["accepted"] or not only_accepted:
            rows = pd.read_parquet(path.parent / "windows.parquet")
            sessions[report["session"]]["reclassified"] = coverage.audit_recorded(rows, path.parent / "counters.parquet")
            if not set(PORT) <= set(rows.columns):
                older[len(windows)] = path.parent
            windows.append(rows.assign(network=about["plan"]["network"], mix=about["plan"]["mix"]))
    if older:
        with ProcessPoolExecutor(min(6, len(older))) as pool:
            for number, values in zip(older, pool.map(port_features, older.values())):
                rows, same = windows[number], [*KEYS[1:], "received"]
                if len(rows) != len(values) or any((rows[name].astype(str).to_numpy() != values[name].astype(str).to_numpy()).any() for name in same):
                    raise ValueError(f"{older[number]}: the windows do not belong to the counters")
                windows[number] = rows.assign(**{name: values[name].to_numpy() for name in PORT})
    data = pd.concat(windows, ignore_index=True)
    for name in ("session", "target", "group", "label", "attack", "attack_kind", "why", "port_kind"):
        data[name] = data[name].astype(str)
    return data, sessions


def auc(positive, negative):
    """The probability that a random attack has a higher value than a random honest window. Ties count half."""
    positive, negative = np.asarray(positive), np.asarray(negative)
    positive, negative = positive[~np.isnan(positive)], negative[~np.isnan(negative)]
    if not len(positive) or not len(negative):
        return np.nan
    ranks = pd.Series(np.concatenate([positive, negative])).rank().to_numpy()
    return (ranks[:len(positive)].sum() - len(positive) * (len(positive) + 1) / 2) / len(positive) / len(negative)


def binned_auc(positive, negative, bins=50):
    """The same for a feature that is neither always higher nor always lower in attacks: each of 50 equally full ranges is ranked by its share of
    attacks. It looks at the labels, so it is an upper limit for what this feature alone can tell, not a result."""
    positive, negative = (np.asarray(values)[~np.isnan(values)] for values in (positive, negative))
    if not len(positive) or not len(negative):
        return np.nan
    edges = np.unique(np.quantile(np.concatenate([positive, negative]), np.linspace(0, 1, bins + 1)))
    places = [np.searchsorted(edges, values, "right") for values in (positive, negative)]
    counts = [np.bincount(place, minlength=len(edges) + 1) / len(place) for place in places]
    share = counts[0] / np.maximum(counts[0] + counts[1], 1e-12)
    return auc(share[places[0]], share[places[1]])


def either_way(value):
    """A feature that is always lower in an attack separates as well as one that is always higher."""
    return max(value, 1 - value)


def distance(a, b):
    """Kolmogorov-Smirnov: the largest difference between two distributions, from 0 to 1."""
    a, b = np.sort(a[~np.isnan(a)]), np.sort(b[~np.isnan(b)])
    if not len(a) or not len(b):
        return np.nan
    both = np.concatenate([a, b])
    return np.abs(np.searchsorted(a, both, "right") / len(a) - np.searchsorted(b, both, "right") / len(b)).max()


def overview(data, sessions):
    rows = []
    for name, about in sessions.items():
        mine, plan, folder = data[data.session == name], about["plan"], about["folder"]
        size = sum(path.stat().st_size for path in folder.iterdir() if path.is_file())
        counters = pd.read_parquet(folder / "counters.parquet", columns=["answer"])
        failed = [one["check"] for one in about["quality"]["checks"] if one["required"] and not one["passed"]]
        rows.append({"session": name, "accepted": about["quality"]["accepted"], "bandwidth": plan["conditions"]["bandwidth"], "delay": plan["conditions"]["delay"], "loss": plan["conditions"]["loss"],
                     "nat": plan["has_nat"], "windows": len(mine), **{label: int((mine.label == label).sum()) for label in LABELS}, "units": mine.groupby(KEYS[1:]).ngroups,
                     "answers_of_switches": counters.answer.nunique(), "counters": len(counters), "mb": round(size / 2 ** 20, 2), "honest_jobs": len(plan["jobs"]),
                     "attacks": " ".join(one["kind"] for one in plan["attacks"]), "cpu_median": about["processor_share"].get("median"), "cpu_most": about["processor_share"].get("most"),
                     "parallel": about["sessions_at_the_same_time"], "failed": "; ".join(failed)})
    return pd.DataFrame(rows)


def describe(data):
    """One row per feature and label."""
    rows = []
    for feature in FEATURES:
        for label in ("benign", "attack", "answer"):
            values = data.loc[data.label == label, feature.name]
            known = values.dropna()
            common = Counter(known.round(9)).most_common(1)
            rows.append({"feature": feature.name, "group": feature.group, "label": label, "windows": len(values), "missing": int(values.isna().sum()), "infinite": int(np.isinf(known).sum()),
                         "different": known.nunique(), "minimum": known.min(), "p5": known.quantile(0.05), "median": known.median(), "p95": known.quantile(0.95), "maximum": known.max(),
                         "most_common": common[0][0] if common else np.nan, "share_of_most_common": round(common[0][1] / len(known), 4) if common else np.nan})
    return pd.DataFrame(rows)


def usable(data):
    """What a model could be trained with: honest windows and attacks, with enough history."""
    return data[data.is_warm & data.label.isin(["benign", "attack"])]


def separations(data):
    """ROC-AUC of every single feature, for everything, and for parts of the data."""
    rows, data = [], usable(data)
    benign = data[data.label == "benign"]

    def add(part, attacks, honest, name):
        rows.append({"part": part, "feature": name, "auc": auc(attacks[name], honest[name]), "auc_of_ranges": binned_auc(attacks[name], honest[name]), "attacks": len(attacks), "honest": len(honest)})
    for feature in FEATURES:
        attacks = data[data.label == "attack"]
        add("all", attacks, benign, feature.name)
        for group, part in data.groupby("group"):
            if (part.label == "attack").any():
                add(f"protocol {group}", part[part.label == "attack"], part[part.label == "benign"], feature.name)
        for session, part in data.groupby("session"):  # The session is the independent unit, not the row
            if (part.label == "attack").any():
                add(f"session {session}", part[part.label == "attack"], part[part.label == "benign"], feature.name)
        for network, part in data.groupby("network"):
            add(f"network {network}", part[part.label == "attack"], part[part.label == "benign"], feature.name)
        for kind, part in attacks.groupby("attack_kind"):
            add(f"kind {kind}", part, benign, feature.name)
    return pd.DataFrame(rows)


def relations(data):
    """Rank correlation of every pair of features (Spearman)."""
    return usable(data)[[*S1, *S2, *PORT]].rank().corr()


def repeated(data):
    """Rows with the same twelve values. In the old data set, 93 % of the attacks of the test were also in the training."""
    data = usable(data)
    values = data[list(S1)].round(9).astype(str).agg("|".join, axis=1)
    result = {}
    for label, part in data.groupby("label"):
        mine = values[part.index]
        elsewhere = pd.DataFrame({"values": mine, "session": part.session}).groupby("values").session.nunique()
        result[label] = {"windows": len(part), "with_the_same_values_as_another": int(mine.duplicated(keep=False).sum()), "with_the_same_values_in_another_session": int(mine.isin(elsewhere[elsewhere > 1].index).sum())}
    both = pd.DataFrame({"values": values, "label": data.label}).groupby("values").label.nunique()
    result["values_with_both_labels"] = int((both > 1).sum())
    return result


def shifts(data):
    """How different the honest traffic of a session is from that of all others."""
    honest = usable(data)
    honest = honest[honest.label == "benign"]
    return pd.DataFrame([{"session": name, **{feature: distance(part[feature].to_numpy(), honest.loc[honest.session != name, feature].to_numpy()) for feature in S1}} for name, part in honest.groupby("session")])


def fingerprints(data):
    """Can the tools of the lab be recognised? Exact sizes that only occur in attacks would be learned by heart."""
    data, rows = usable(data), []
    for name in ("mean_size", "rate", "small_share", "answered_share"):
        honest, attacks = set(data.loc[data.label == "benign", name].round(3)), data[data.label == "attack"]
        known = attacks[name].round(3).isin(honest)
        rows.append({"feature": name, "attack_windows": len(attacks), "with_a_value_that_honest_windows_have_too": round(known.mean(), 4), "different_values_in_attacks": attacks[name].round(3).nunique()})
    return pd.DataFrame(rows)


def counted_and_sent(about):
    """For each computer that is alone at its port: the packets that the switch has counted since its last answer, and those that have left the
    network card in the same time, for every lag in LAGS."""
    net, folder, begin = NETWORKS[about["plan"]["network"]], about["folder"], about["clock_at_start"]
    links, windows = pd.read_parquet(folder / "links.parquet"), pd.read_parquet(folder / "windows.parquet", columns=["switch", "port", "received", "interval", "rate", "unmeasured_share"])
    for host in net.hosts:
        if host.kind != "host":
            continue
        card, mine = links[links.computer == host.name], windows[(windows.switch == host.switch) & (windows.port == host.port)]
        mine = mine.assign(packets=mine.rate * mine.interval / (1 - mine.unmeasured_share)).groupby("received").agg(packets=("packets", "sum"), interval=("interval", "first")).reset_index()
        if len(mine) < 30:
            continue
        for lag in LAGS:
            mine[lag] = np.interp(mine.received - lag, card["at"], card.tx_packets) - np.interp(mine.received - mine.interval - lag, card["at"], card.tx_packets)
        yield mine.assign(host=host.name, switch=host.switch, part=((mine.received - begin) // 30).astype(int))


def accuracy(sessions):
    """Compares the packets that the switches have counted with those that have left the network cards. Open vSwitch collects its counters
    every half second, so they are late by a time that is different for each switch and drifts slowly. Without looking for it, a comparison
    shows its own error. Returns the relative errors for one answer and for several together, and the lags that were found."""
    rows, lags = [], []
    for name, about in sessions.items():
        load = pd.read_csv(about["folder"] / "load.csv")
        busy = np.diff(load.cpu_busy) / np.diff(load["at"]) / load.cpu_count[0]
        hosts = list(counted_and_sent(about))
        found = {}
        for place, group in pd.concat(hosts).groupby(["switch", "part"]):
            group = group[group[LAGS[len(LAGS) // 2]] > 50]
            if len(group) >= 8:
                found[place] = LAGS[np.argmin([(group.packets - group[lag]).abs().sum() for lag in LAGS])]
        lags += [{"session": name, "switch": switch, "part": part, "lag": lag} for (switch, part), lag in found.items()]
        for mine in hosts:
            lag = [found.get(place, np.nan) for place in zip(mine.switch, mine.part)]
            sent = np.array([row[value] if value == value else np.nan for row, value in zip(mine[LAGS].to_dict("records"), lag)])
            for count in (1, 3, 5, 10):
                a, b = (pd.Series(values).rolling(count).sum()[count - 1::count] for values in (mine.packets, sent))
                error = ((a - b) / b)[b > 50 * count]
                rows += [{"session": name, "host": mine.host.iloc[0], "answers": count, "error": value, "rate": rate / count, "cpu": np.interp(at, load["at"][1:], busy)}
                         for value, rate, at in zip(error, b[b > 50 * count], mine.received.iloc[error.index])]
    return pd.DataFrame(rows), pd.DataFrame(lags)


def steady(sessions, data):
    """Attacks with a constant rate are the best test: here the record of the attacker says how many packets there were in each second."""
    rows = []
    for name, about in sessions.items():
        windows, attacks = data[data.session == name], pd.read_csv(about["folder"] / "labels.csv")
        for one in attacks[(attacks.sent > 0) & ~attacks.kind.isin(["pulse", "ramp", "hidden", "syn-random"])].itertuples():
            mine = windows[(windows.label == "attack") & (windows.attack == one.attack) & (windows.switch == one.switch) & (windows.port == one.port) & (windows.why == "only the attacker sends here")]
            alone = len(attacks[(attacks.attack == one.attack) & (attacks.switch == one.switch) & (attacks.port == one.port)]) == 1
            if len(mine) >= 10 and alone:
                error = mine.rate / mine.rate.median() - 1
                rows.append({"session": name, "attack": one.attack, "kind": one.kind, "tool": one.tool, "windows": len(mine), "rate": round(mine.rate.median()),
                             "p5": round(error.quantile(0.05), 4), "p95": round(error.quantile(0.95), 4), "largest": round(error.abs().max(), 4)})
    return pd.DataFrame(rows)


def timing(data, sessions):
    """The time between two answers, the delay of the answers, and whether a busy computer changes them."""
    seconds = data.groupby(["session", "switch", "received"]).agg(interval=("interval", "first"), delay=("delay", "first")).reset_index()
    parts = []
    for name, part in seconds.groupby("session"):
        load = pd.read_csv(sessions[name]["folder"] / "load.csv")
        busy = np.diff(load.cpu_busy) / np.diff(load["at"]) / load.cpu_count[0]
        parts.append(part.assign(cpu=np.interp(part.received, load["at"][1:], busy)))
    seconds = pd.concat(parts)
    ranks = seconds[["cpu", "interval", "delay"]].assign(deviation=(seconds.interval - 1).abs()).rank().corr()
    return {"answers": len(seconds), "interval": seconds.interval.quantile([0.001, 0.01, 0.5, 0.99, 0.999]).round(4).to_dict() | {"most": round(seconds.interval.max(), 4)},
            "delay_ms": (seconds.delay * 1000).quantile([0.5, 0.95, 0.99, 0.999]).round(2).to_dict() | {"most": round(seconds.delay.max() * 1000, 2)},
            "rank_correlation_with_cpu": {"deviation of the interval": round(ranks.loc["cpu", "deviation"], 3), "delay": round(ranks.loc["cpu", "delay"], 3)}}


def service(sessions):
    """What honest clients got while nothing happened, and during attacks. In monitor mode nobody is protected."""
    rows = []
    for name, about in sessions.items():
        clients, attacks = pd.read_csv(about["folder"] / "clients.csv"), pd.read_csv(about["folder"] / "labels.csv")
        spans = [(row.start, row.end, row.kind) for row in attacks.itertuples() if row.sent]
        clients["during"] = [next((kind for start, end, kind in spans if start <= second <= end), "") for second in clients.second]
        for during, part in clients.groupby("during"):
            shares = part.groupby("job").agg(answered=("answered", "sum"), wanted=("asked", "sum"), expected=("expected", "first"))
            shares = shares.answered / (shares.wanted * shares.expected)
            rows.append({"session": name, "during": during or "no attack", "clients": len(shares), "mean": round(shares.mean(), 4), "worst": round(shares.min(), 4)})
    return pd.DataFrame(rows)


def _matches_participant(report, row, begin):
    """Compare evidence for one participant. Neither a free-text reason nor a missing IP is a wildcard."""
    def card(host):
        return "00:00:00:00:00:fa" if host[0] == "u" else f"00:00:00:00:00:{int(host[1:]):02x}"

    if not row.start <= report.at - begin <= row.end + 3:
        return False
    # decisions.csv serialises a list of decimal switch IDs. Require the actual
    # ingress switch, even when a flow has been observed at several switches.
    if not re.fullmatch(r"\['\d+'(?:, '\d+')*\]", str(report.switches)):
        return False
    switches = re.findall(r"\d+", report.switches)
    if str(int(row.switch)) not in switches:
        return False
    port = getattr(report, "ingress_port", None)
    if pd.notna(port) and port != row.port:
        return False
    # A router's MAC alone cannot identify a client behind it. If both
    # identifiers are present, they must describe the same participant.
    has_ip, has_mac = pd.notna(report.src_ip), pd.notna(report.src_mac)
    if has_ip and report.src_ip not in str(row.sources).split():
        return False
    if has_mac and report.src_mac != card(row.host):
        return False
    scope = getattr(report, "target_scope", None)
    if scope == "destination_mac":
        return (report.kind == "port" and len(switches) == 1 and port == row.port
                and pd.isna(report.dst_ip) and not row.target_host.startswith("u")
                and getattr(report, "dst_mac", None) == card(row.target_host))
    if pd.notna(scope) or pd.isna(report.dst_ip) or report.dst_ip != row.target:
        return False
    return has_ip or (has_mac and not row.host.startswith("u")) or (report.kind == "port" and port == row.port)


def found_by_the_rules(sessions):
    """Match alerts, including deferred ones. A controller confirmation does not prove delivery to the panel or packet loss."""
    rows = []
    for name, about in sessions.items():
        begin, folder = about["clock_at_start"], about["folder"]
        attacks, decisions = pd.read_csv(folder / "labels.csv"), pd.read_csv(folder / "decisions.csv")

        # Capacity and identity warnings remain in the archive but cannot
        # identify a flood, even when they occur at the same time and port.
        real, used = decisions[decisions.kind.isin(["flood", "distributed", "port"]) & (decisions["at"] > begin)], set()
        for attack, part in attacks[attacks.sent > 0].groupby("attack"):
            start, end = part.start.min(), part.end.max()
            during = real[(real["at"] - begin >= start) & (real["at"] - begin <= end + 3)]
            participants = list(part.itertuples())
            during = during[np.array([any(_matches_participant(report, row, begin) for row in participants)
                                      for report in during.itertuples()], dtype=bool)]
            used |= set(during.id)
            quality = during.get("counter_quality")
            without_skew = during[quality != "skew"] if quality is not None else None
            # A deferred warning and a subsequent intervention can have different
            # IDs. Keep both for the raw report count, but score the event once.
            has_marker = "counter_deferred" in during
            deferred = during.get("counter_deferred", pd.Series(False, index=during.index)).eq(True)
            state = during.get("block", pd.Series("", index=during.index))
            # Only a port's meter-based limit follows the switch barrier ack.
            confirmed = state.isin(["installed", "dropping"]) | ((state == "limited") & (during.kind == "port"))
            acknowledged = during[confirmed & ~deferred & (about.get("mitigation") != "monitor")]
            rows.append({"session": name, "attack": attack, "kind": part.kind.iloc[0], "packets_per_second": round(part.sent.sum() / (end - start)), "reports": during.id.nunique(),
                         "deferred_reports": during[deferred].id.nunique() if has_marker else None,
                         "event_with_intervention": int(not acknowledged.empty),
                         "seconds_to_controller_confirmation": round(acknowledged["at"].min() - begin - start, 1) if len(acknowledged) else None,
                         "skewed_updates": int((quality == "skew").sum()) if quality is not None else None,
                         "unknown_quality_updates": int((quality == "unknown").sum()) if quality is not None else None,
                         "reports_without_skew": without_skew.id.nunique() if quality is not None else None,
                         "seconds_without_skew": round(without_skew["at"].min() - begin - start, 1) if quality is not None and len(without_skew) else None,
                         "seconds_until_the_first": round(during["at"].min() - begin - start, 1) if len(during) else None, "kinds_of_reports": " ".join(sorted(during.kind.unique()))})
        outside = real[~real.id.isin(used)]
        rows.append({"session": name, "attack": "not about an attack", "kind": "", "packets_per_second": None, "reports": outside.id.nunique(), "seconds_until_the_first": None,
                     "kinds_of_reports": " ".join(sorted(outside.kind.unique()))})
    return pd.DataFrame(rows)


def not_built(folder, sessions):
    """Sessions that have failed before their quality could be checked. They count as rejected."""
    return sorted(path.name for path in Path(folder).iterdir() if path.is_dir() and path.name not in sessions)


def main():
    folder, output = sys.argv[1], Path(sys.argv[2])
    output.mkdir(parents=True, exist_ok=True)
    everything, sessions = load(folder, only_accepted=False)
    accepted = {name: about for name, about in sessions.items() if about["quality"]["accepted"]}
    data = everything[everything.session.isin(accepted)]
    tables = {"sessions": overview(everything, sessions), "features": describe(data), "auc": separations(data), "correlation": relations(data).round(4).reset_index(names="feature"), "shift": shifts(data),
              "fingerprints": fingerprints(data), "service": service(accepted), "rules": found_by_the_rules(accepted)}
    errors, tables["lags"] = accuracy(accepted)
    tables["accuracy"] = errors.groupby("answers").error.describe(percentiles=[0.05, 0.25, 0.5, 0.75, 0.95]).reset_index()
    tables["steady"] = steady(accepted, data)
    tables["checks"] = pd.DataFrame([{"session": name, **{key: str(value) if isinstance(value, list) else value for key, value in one.items()}} for name, about in sessions.items() for one in about["quality"]["checks"]])
    for name, table in tables.items():
        table.to_csv(output / f"{name}.csv", index=False, lineterminator="\n")
    pairs = [(a, b, round(tables["correlation"].set_index("feature").loc[a, b], 3)) for n, a in enumerate(S1) for b in S1[n + 1:]]
    whole = tables["auc"][tables["auc"].part == "all"].set_index("feature").auc
    summary = {
        "reclassified_as_uncertain": {name: s["reclassified"] for name, s in accepted.items() if s["reclassified"]},
        "sessions": len(sessions), "failed_before_the_checks": not_built(folder, sessions), "accepted": len(accepted), "windows": len(data), "labels": data.label.value_counts().to_dict(), "usable_for_training": usable(data).label.value_counts().to_dict(),
        "attacks_by_kind": data[data.label == "attack"].attack_kind.value_counts().to_dict(), "by_protocol": data.groupby("group").label.value_counts().unstack(fill_value=0).to_dict("index"),
        "by_port_kind": data.groupby("port_kind").label.value_counts().unstack(fill_value=0).to_dict("index"),
        "windows_that_exist_twice": int(data.duplicated([*KEYS, "received"]).sum()), "repeated": repeated(data), "nearly_the_same_features": [pair for pair in pairs if abs(pair[2]) >= SAME],
        "identical_flows_and_senders": round(float((data.flows == data.senders).mean()), 5), "auc": {name: round(float(whole[name]), 4) for name in (*S1, *S2, *PORT)},
        "suspicious": {name: round(float(whole[name]), 4) for name in S1_PORT if either_way(whole[name]) >= SUSPICIOUS_AUC},
        "suspicious_in_a_part": [f"{row.part}: {row.feature} {max(either_way(row.auc), row.auc_of_ranges):.3f}" for row in tables["auc"].itertuples()
                                 if row.feature in S1_PORT and row.part.startswith(("protocol", "network")) and max(either_way(row.auc), row.auc_of_ranges) >= SUSPICIOUS_AUC],
        "auc_of_ranges": tables["auc"][tables["auc"].part == "all"].set_index("feature").auc_of_ranges.round(4).to_dict(), "timing": timing(data, accepted),
        "error_and_cpu": round(float(errors[errors.answers == 1][["cpu", "error"]].assign(error=lambda t: t.error.abs()).rank().corr().iloc[0, 1]), 3), "lag_of_the_counters": tables["lags"].lag.quantile([0.05, 0.25, 0.5, 0.75, 0.95]).round(2).to_dict(), "megabytes": round(float(tables["sessions"].mb.sum()), 1)}
    (output / "summary.json").write_text(json.dumps(summary, indent=1, default=float), encoding="utf-8")
    if len(sys.argv) > 3:
        from datalab import figures
        figures.draw(data, accepted, tables, Path(sys.argv[3]))
    print(json.dumps(summary, indent=1, default=float))


if __name__ == "__main__":
    main()
