"""Read-only diagnostics for an accepted cohort and explicit repeat runs.

    python -B -m datalab.dataset_audit datasets/pilot datasets/check-1.2.0 datasets/check-3b datasets/pilot-run1-superseded

Only the first folder supplies windows and events. Repeats are peers for
backup comparison only. The observations never change acceptance or labels.
"""
import argparse
from collections import Counter, defaultdict
from decimal import Decimal, InvalidOperation
import json
from pathlib import Path
from statistics import median

import pandas as pd

from datalab import coverage

# Diagnostic only. Never feed the repeat-run comparison back into quality.py.
LOW_VOLUME_SHARE = 0.75


def _accepted(root):
    seen = set()
    for path in sorted(root.glob("*/quality_report.json")):
        report = json.loads(path.read_text(encoding="utf-8"))
        if report["accepted"] is True:
            about = json.loads((path.parent / "session.json").read_text(encoding="utf-8"))
            if report["session"] != about["session"] or about["session"] in seen:
                raise ValueError(f"Duplicate or mismatched session in {path}")
            seen.add(about["session"])
            yield path.parent, about


def backup_comparison(roots):
    """Compare identical plans, jobs and mitigation modes. A low relative volume
    is a review prompt, not evidence of the cause. Missing jobs are not zeroes.
    With just two valid runs report the symmetric ratio separately, without
    applying a threshold or changing the existing median-based review.
    """
    groups = defaultdict(list)
    for root in dict.fromkeys(path.resolve() for path in roots):
        for folder, about in _accepted(root):
            plan = about["plan"]
            jobs = [job for job in plan["jobs"] if job["profile"] == "backup"]
            if not jobs:
                continue
            try:
                clients = pd.read_csv(folder / "clients.csv")
            except (FileNotFoundError, pd.errors.EmptyDataError):
                clients = pd.DataFrame(columns=["job", "profile", "host", "server", "second", "bytes"])
            # A repeat may carry a new session ID. Keep seed, job settings and duration.
            design = json.dumps({k: v for k, v in plan.items() if k != "session"}, sort_keys=True)
            if len({job["id"] for job in jobs}) != len(jobs):
                raise ValueError(f"Duplicate backup job in {folder}")
            for job in jobs:
                rows = clients[clients.job == job["id"]]
                second = pd.to_numeric(rows.second, errors="coerce")
                volume = pd.to_numeric(rows.bytes, errors="coerce")
                valid = (len(rows) > 0 and rows.profile.eq("backup").all() and rows.host.eq(job["host"]).all()
                         and rows.server.eq(job["server"]).all() and second.is_unique
                         and all(s.notna().all() and (s.ge(0) & s.mod(1).eq(0)).all() for s in (volume, second)))
                # A shared RNG and independent user streams imply different offered work.
                key = (design, about["mitigation"], about.get("crowd_rng"), job["id"])
                groups[key].append(dict(run=root.name, session=about["session"], job=job["id"],
                                        seconds=len(rows), bytes=sum(map(int, volume)) if valid else None))
    results = []
    for runs in groups.values():
        for run in runs:
            peers = [other["bytes"] for other in runs if other is not run and other["bytes"] is not None]
            baseline = median(peers) if len(peers) >= 2 else None
            ratio = run["bytes"] / baseline if baseline and run["bytes"] is not None else None
            pair = None
            if len(peers) == 1 and run["bytes"] is not None:
                high = max(run["bytes"], peers[0])
                pair = min(run["bytes"], peers[0]) / high if high else None
            status = ("missing_or_invalid" if run["bytes"] is None else "insufficient_peers" if ratio is None
                      else "review_low_volume" if ratio < LOW_VOLUME_SHARE else "no_low_volume_signal")
            results.append(dict(run, peers=len(peers), peer_median_bytes=baseline, ratio=ratio,
                                pair_low_over_high=pair, status=status))
    return results


def window_diagnostics(data, events, planned=None):
    """Descriptive cutoffs from reports 13–14, chosen after viewing the pilot.
    Never use them as decision rules, training features or acceptance gates.
    """
    rows = data[data.is_warm & data.label.isin(["attack", "benign"])].reset_index(drop=True)
    cue = (((rows.group == "tcp") & (rows.mean_size < 66))
           | ((rows.group == "udp") & (rows.rate > 2400))
           | ((rows.group == "icmp") & (rows.rate > 100)))
    protocols = {}
    for protocol in sorted(set(rows.group) | {"tcp", "udp", "icmp"}):
        group = rows[rows.group == protocol]
        summary = {}
        for label in ("benign", "attack"):
            sample = group[group.label == label]
            summary[label] = dict(windows=len(sample), sessions=int(sample.session.nunique()),
                                  cue_windows=int(cue.loc[sample.index].sum()),
                                  min_size=float(sample.mean_size.min()) if len(sample) else None,
                                  max_size=float(sample.mean_size.max()) if len(sample) else None,
                                  min_rate=float(sample.rate.min()) if len(sample) else None,
                                  max_rate=float(sample.rate.max()) if len(sample) else None)
        a, b = summary["attack"], summary["benign"]
        for field in ("rate", "size"):
            lo, hi = "min_" + field, "max_" + field
            summary[field + "_ranges_overlap"] = (max(a[lo], b[lo]) <= min(a[hi], b[hi])
                                                  if a["windows"] and b["windows"] else None)
        protocols[protocol] = summary
    counts = rows[rows.label == "attack"].groupby(["session", "attack"], observed=True).size()
    planned = {} if planned is None else planned
    evidence, by_kind = [], defaultdict(Counter)
    for key in sorted(set(planned) | events | set(counts.index)):
        name, event = key
        count, kind = int(counts.get(key, 0)), planned.get(key)
        evidence.append(dict(session=name, event=event, kind=kind, observed=key in events, positives=count))
        if kind is not None:
            by_kind[kind].update(planned=1, observed=int(key in events),
                                 with_warm_positive=int(key in events and count > 0))
    sessions = {name: dict(benign=0, attack=0) for name in data.session.unique()}
    for name, group in rows.groupby("session", observed=True):
        sessions[name] = dict(benign=int(group.label.eq("benign").sum()), attack=int(group.label.eq("attack").sum()))
    return dict(protocols=protocols, cue_windows=rows[cue].label.value_counts().to_dict(),
                event_evidence=evidence, event_kinds=dict(by_kind), session_windows=sessions,
                planned_without_observation=sorted(set(planned) - events),
                positives_without_observation=sorted(set(counts.index) - events),
                events=len(events), events_without_warm_positive=sorted(events - set(counts.index)),
                top_two_event_share=float(counts.nlargest(2).sum() / counts.sum()) if counts.sum() else None)


def audit(root, repeats=()):
    windows, events, reclassified = [], set(), 0
    planned, missing_labels, unexpected_labels, invalid_sent = {}, [], [], []
    for folder, about in _accepted(root):
        name = about["session"]
        data = pd.read_parquet(folder / "windows.parquet")
        if data.empty or data.session.isna().any() or not (data.session == name).all():
            raise ValueError(f"Empty or mismatched windows in {folder}")
        # Same in-memory coverage correction as analyse.load, without rebuilding features.
        reclassified += coverage.audit_recorded(data, folder / "counters.parquet")
        windows.append(data[["session", "attack", "label", "group", "is_warm", "mean_size", "rate"]])
        labels = pd.read_csv(folder / "labels.csv", dtype={"sent": str})
        expected = set()
        for event in about["plan"]["attacks"]:
            key = (name, event["id"])
            if key in planned:
                raise ValueError(f"Duplicate planned event in {folder}")
            planned[key] = event["kind"]
            expected.update((name, event["id"], host) for host in event["attackers"])
        if labels.duplicated(["attack", "host"]).any() or labels[["attack", "host"]].isna().any().any():
            raise ValueError(f"Missing or duplicate event participant in {folder}")
        actual = {(name, row.attack, row.host) for row in labels.itertuples()}
        missing_labels.extend(sorted(expected - actual))
        unexpected_labels.extend(sorted(actual - expected))
        for row in labels.itertuples():
            participant = (name, row.attack, row.host)
            if participant not in expected:
                continue
            # Parse the text directly so a rounded fractional value cannot become evidence.
            try:
                sent = Decimal(row.sent)
            except InvalidOperation:
                sent = Decimal("NaN")
            if not sent.is_finite() or sent < 0 or sent != sent.to_integral_value():
                invalid_sent.append(participant)
            elif sent > 0:
                events.add((name, row.attack))
    if not windows:
        raise ValueError(f"No accepted sessions in {root}")
    return dict(sessions=len(windows), reclassified_windows=reclassified,
                missing_labels=missing_labels, unexpected_labels=unexpected_labels, invalid_sent=invalid_sent,
                **window_diagnostics(pd.concat(windows, ignore_index=True), events, planned),
                backups=backup_comparison([root, *repeats]))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cohort", type=Path)
    parser.add_argument("repeats", nargs="*", type=Path)
    args = parser.parse_args()
    print(json.dumps(audit(args.cohort, args.repeats), indent=2, allow_nan=False))
