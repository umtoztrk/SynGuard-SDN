"""Read-only diagnostics for an accepted cohort and explicit repeat runs.

    python -B -m datalab.dataset_audit datasets/pilot datasets/check-1.2.0 datasets/check-3b datasets/pilot-run1-superseded

Only the first folder supplies windows and events. Repeats are peers for
backup comparison only. The observations never change acceptance or labels.
"""
import argparse
from collections import defaultdict
import json
from pathlib import Path
from statistics import median

import pandas as pd

from datalab import coverage

# Diagnostic only. Never feed the repeat-run comparison back into quality.py.
LOW_VOLUME_SHARE = 0.75


def _accepted(root):
    for path in sorted(root.glob("*/quality_report.json")):
        report = json.loads(path.read_text(encoding="utf-8"))
        if report["accepted"]:
            about = json.loads((path.parent / "session.json").read_text(encoding="utf-8"))
            if report["session"] != about["session"]:
                raise ValueError(f"Session mismatch in {path}")
            yield path.parent, about


def backup_comparison(roots):
    """Compare identical plans, jobs and mitigation modes. A low relative volume
    is a review prompt, not evidence of the cause. Missing jobs are not zeroes.
    """
    groups = defaultdict(list)
    for root in dict.fromkeys(path.resolve() for path in roots):
        for folder, about in _accepted(root):
            plan = about["plan"]
            jobs = [job for job in plan["jobs"] if job["profile"] == "backup"]
            if not jobs:
                continue
            clients = pd.read_csv(folder / "clients.csv")
            for job in jobs:
                rows = clients[(clients.job == job["id"]) & (clients.profile == "backup")
                               & (clients.host == job["host"]) & (clients.server == job["server"])]
                valid = (len(rows) > 0 and rows.second.is_unique and rows.bytes.notna().all() and (rows.bytes >= 0).all())
                key = (json.dumps(plan, sort_keys=True), about["mitigation"], job["id"])
                groups[key].append(dict(run=root.name, session=about["session"], job=job["id"],
                                        seconds=len(rows), bytes=int(rows.bytes.sum()) if valid else None))
    results = []
    for runs in groups.values():
        for run in runs:
            peers = [other["bytes"] for other in runs if other is not run and other["bytes"] is not None]
            baseline = median(peers) if len(peers) >= 2 else None
            ratio = run["bytes"] / baseline if baseline and run["bytes"] is not None else None
            status = ("missing_or_invalid" if run["bytes"] is None else "insufficient_peers" if ratio is None
                      else "review_low_volume" if ratio < LOW_VOLUME_SHARE else "no_low_volume_signal")
            results.append(dict(run, peers=len(peers), peer_median_bytes=baseline, ratio=ratio, status=status))
    return results


def window_diagnostics(data, events):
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
                                  min_rate=float(sample.rate.min()) if len(sample) else None,
                                  max_rate=float(sample.rate.max()) if len(sample) else None)
        a, b = summary["attack"], summary["benign"]
        summary["rate_ranges_overlap"] = (max(a["min_rate"], b["min_rate"]) <= min(a["max_rate"], b["max_rate"])
                                          if a["windows"] and b["windows"] else None)
        protocols[protocol] = summary
    counts = rows[rows.label == "attack"].groupby(["session", "attack"], observed=True).size()
    return dict(protocols=protocols, cue_windows=rows[cue].label.value_counts().to_dict(),
                events=len(events), events_without_warm_positive=sorted(events - set(counts.index)),
                top_two_event_share=float(counts.nlargest(2).sum() / counts.sum()) if counts.sum() else None)


def audit(root, repeats=()):
    windows, events, reclassified, sessions = [], set(), 0, set()
    for folder, about in _accepted(root):
        name = about["session"]
        data = pd.read_parquet(folder / "windows.parquet")
        if name in sessions or not (data.session == name).all():
            raise ValueError(f"Duplicate or mismatched session in {folder}")
        sessions.add(name)
        # Same in-memory coverage correction as analyse.load, without rebuilding features.
        reclassified += coverage.audit_recorded(data, folder / "counters.parquet")
        windows.append(data[["session", "attack", "label", "group", "is_warm", "mean_size", "rate"]])
        labels = pd.read_csv(folder / "labels.csv")
        events.update((name, event) for event in labels.loc[labels.sent > 0, "attack"])
    if not windows:
        raise ValueError(f"No accepted sessions in {root}")
    return dict(sessions=len(sessions), reclassified_windows=reclassified,
                **window_diagnostics(pd.concat(windows, ignore_index=True), events),
                backups=backup_comparison([root, *repeats]))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cohort", type=Path)
    parser.add_argument("repeats", nargs="*", type=Path)
    args = parser.parse_args()
    print(json.dumps(audit(args.cohort, args.repeats), indent=2, allow_nan=False))
