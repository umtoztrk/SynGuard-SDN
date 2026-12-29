"""Offline review of reported preflight summaries (stage 3B, reports 20 and 26).

No record is collected or accepted here.
"""
import argparse
import json
import math
import re
from collections import defaultdict
from pathlib import Path

from .preflight import validate_catalog


CHECKS = ("required_ok", "source_verified", "clock_verified", "files_verified", "plan_verified",
          "events_complete", "participants_ok", "uncertain_excluded")
STOPS = ("victim_blocks", "stale_accusations", "wrong_target_successes")
JOB = ("bytes", "completed", "failures", "latency_ms")
EVENT = ("kind", "planned_load", "observed_load", "label_and_roles_ok", "positives")
CUES = ("size_overlap", "rate_overlap", "no_single_cue", "late_benign",
        "true_positive", "false_positive", "true_negative", "false_negative")


def template(catalog):
    """Only slot and job names are copied. No observations or digests."""
    validate_catalog(catalog)
    sessions = {}
    for plan in catalog["sessions"]:
        sessions[plan["id"]] = {
            "plan_sha256": None,
            **dict.fromkeys((*CHECKS, *STOPS, "source_revision", "manifest_sha256",
                             "mode", "table_version", "feature_version", "seconds", "wall_seconds", "disk_bytes",
                             "labels_checked", "mismatches", "unverified")),
            "jobs": {job: dict.fromkeys(JOB) for job in plan["job_ids"]},
            "events": {} if plan["mix"] == "calm" else {"EVENT_ID": dict.fromkeys(EVENT)},
        }
    return {"sessions": sessions, "controls": dict.fromkeys(f"T{i}" for i in range(1, 13)),
            "protocols": {p: dict.fromkeys(CUES) for p in ("tcp", "udp", "icmp")}}


def _count(value):
    return type(value) is int and value >= 0


def _number(value):
    return _count(value) or type(value) is float and math.isfinite(value) and value >= 0


def _text(value):
    return isinstance(value, str) and bool(value.strip()) and value == value.strip()


def _keys(obj, expected, path):
    if not isinstance(obj, dict) or obj.keys() != set(expected):
        raise ValueError(f"{path}: expected object with keys {sorted(expected)}")


def _events(events, mixed, path, result, classes):
    if not isinstance(events, dict) or bool(events) != mixed:
        result["reject"].append(f"{path}: event roster conflicts with mix")
        return
    for name, event in events.items():
        key = f"{path}.events.{name}"
        _keys(event, EVENT, key)
        if not _text(name) or name == "EVENT_ID" or not _text(event["kind"]):
            result["missing"].append(key + ": event identity or class")
            continue
        kind = classes[event["kind"]]
        kind["planned"] += 1
        planned, observed, positives = (event[k] for k in ("planned_load", "observed_load", "positives"))
        if not all(map(_count, (planned, observed, positives))) or not planned:
            result["missing"].append(key + ": load or coverage")
            continue
        result["loads"][key] = {"planned": planned, "observed": observed}
        if observed * 10 < planned * 9:
            result["review"].append(key + ": load below 90%")
        if not observed:
            result["reject"].append(key + ": no observation")
            continue
        kind["observed"] += 1
        if event["label_and_roles_ok"] is not True:
            result["reject"].append(key + ": event label or roles")
        if positives:
            kind["covered"] += 1
        else:
            result["review"].append(key + ": no reliable positives")


def _session(catalog, plan, row, result, classes):
    path = plan["id"]
    missing, reject, review = result["missing"], result["reject"], result["review"]
    if row["plan_sha256"] != plan["plan_sha256"]:
        (missing if row["plan_sha256"] is None else reject).append(path + ".plan_sha256")
    for check in CHECKS:
        if row[check] is not True:
            (missing if row[check] is None else reject).append(f"{path}.{check}")
    for stop in STOPS:
        if not _count(row[stop]):
            missing.append(f"{path}.{stop}")
        elif row[stop]:
            reject.append(f"{path}.{stop}")
    for field, pattern in (("source_revision", "[0-9a-f]{40}"), ("manifest_sha256", "[0-9a-f]{64}")):
        if not _text(row[field]) or not re.fullmatch(pattern, row[field]):
            missing.append(f"{path}.{field}")
    for field in ("mode", "table_version", "feature_version"):
        if row[field] != catalog["mitigation" if field == "mode" else field]:
            (missing if row[field] is None else reject).append(f"{path}.{field}")
    if not _count(row["seconds"]) or row["seconds"] != plan["seconds"]:
        (missing if row["seconds"] is None else reject).append(path + ".seconds")
    if not _number(row["wall_seconds"]) or row["wall_seconds"] < plan["seconds"]:
        missing.append(path + ".wall_seconds")
    if not _count(row["disk_bytes"]) or not row["disk_bytes"]:
        missing.append(path + ".disk_bytes")
    checked, mismatches, unknown = (row[k] for k in ("labels_checked", "mismatches", "unverified"))
    if not all(map(_count, (checked, mismatches, unknown))) or checked == 0:
        missing.append(path + ": packet label counts")
    elif mismatches > checked:
        reject.append(path + ": mismatches exceed denominator")
    elif mismatches or unknown:
        review.append(path + ": packet labels")
    _keys(row["jobs"], plan["job_ids"], path + ".jobs")
    one_way = {j["id"] for j in catalog["ordinary_plans"][plan["network"]]["jobs"]
               if j["profile"] in ("stream", "syslog")}
    for job, stats in row["jobs"].items():
        _keys(stats, JOB, f"{path}.jobs.{job}")
        for field in JOB:
            if field == "latency_ms" and job in one_way and stats[field] is None:
                # These jobs have no application reply. Never substitute a zero RTT.
                result["no_reply_latency"].append(f"{path}.{job}")
                continue
            valid = _number if field == "latency_ms" else _count
            if not valid(stats[field]):
                missing.append(f"{path}.jobs.{job}.{field}")
        if stats["completed"] == 0 or stats["failures"]:
            review.append(f"{path}.jobs.{job}: service")
    _events(row["events"], plan["mix"] == "mixed", path, result, classes)


def _compare(network, pair, result):
    a, b = pair[1], pair[2]
    if not _text(a["mode"]) or a["mode"] != b["mode"] or a["seconds"] != b["seconds"]:
        result["missing"].append(network + ": incomparable repeats")
        return
    _keys(a["jobs"], b["jobs"], network)
    comparisons = result["pairs"][network] = {}
    for job, left in a["jobs"].items():
        right = b["jobs"][job]
        x, y = left["bytes"], right["bytes"]
        ratio = None
        if _count(x) and _count(y) and max(x, y):
            ratio = min(x, y) / max(x, y)
            if min(x, y) * 4 < max(x, y) * 3:
                result["review"].append(f"{network}.{job}: volume below 75%")
        else:
            result["missing"].append(f"{network}.{job}: volume ratio")
        comparisons[job] = {"pair_low_over_high": ratio, "repeat_1": left, "repeat_2": right}


def _protocols(protocols, result):
    for protocol, row in protocols.items():
        _keys(row, CUES, protocol)
        if not all(_count(row[k]) for k in CUES[3:]) or not all(type(row[k]) is bool for k in CUES[:3]):
            result["missing"].append(protocol + ": cue checks")
            continue
        pos = row["true_positive"] + row["false_negative"]
        neg = row["true_negative"] + row["false_positive"]
        if not pos or not neg:
            result["missing"].append(protocol + ": empty class")
        elif (not all(row[k] for k in CUES[:3]) or not row["late_benign"]
              or not (row["false_positive"] + row["false_negative"])
              or not (row["true_positive"] + row["true_negative"])):
            result["review"].append(protocol + ": possible shortcut")


def evaluate(catalog, evidence=None):
    """Evaluate one complete roster against the PF1 catalog. Never decide G1."""
    result = {"g1": "open", "status": "missing", "missing": [], "reject": [], "review": [],
                "pairs": {}, "loads": {}, "classes": {}, "no_reply_latency": []}
    expected = template(catalog)
    if evidence is None:
        result["missing"] = list(expected["sessions"])
        return result
    _keys(evidence, expected, "evidence")
    for key in expected:
        _keys(evidence[key], expected[key], key)
    for key, ok in evidence["controls"].items():
        if ok is not True:
            result["review" if ok is False else "missing"].append(key)
    _protocols(evidence["protocols"], result)
    pairs = defaultdict(dict)
    classes = defaultdict(lambda: {"planned": 0, "observed": 0, "covered": 0})
    manifests, revisions = set(), set()
    for plan in catalog["sessions"]:
        name = plan["id"]
        row = evidence["sessions"][name]
        _keys(row, expected["sessions"][name], name)
        _session(catalog, plan, row, result, classes)
        digest = row["manifest_sha256"]
        if _text(digest):
            if digest in manifests:
                result["reject"].append(name + ": reused manifest")
            manifests.add(digest)
        if _text(row["source_revision"]):
            revisions.add(row["source_revision"])
        if plan["mix"] == "calm":
            pairs[plan["network"]][plan["repeat"]] = row
    if len(revisions) > 1:
        result["review"].append("different source revisions")
    for network, pair in pairs.items():
        _compare(network, pair, result)
    result["classes"] = dict(classes)
    for kind, counts in classes.items():
        if not counts["covered"]:
            result["review"].append(kind + ": class without coverage, revise plan")
    result["status"] = next((s for s in ("reject", "missing", "review") if result[s]), "summary_ok")
    return result


def _unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate JSON key")
    return obj


def _finite(value):
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("non-finite JSON number")
    return number


def _load(path):
    return json.loads(path.read_text(encoding="utf-8-sig"), object_pairs_hook=_unique,
                      parse_constant=_finite, parse_float=_finite)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("catalog", type=Path)
    parser.add_argument("evidence", type=Path, nargs="?")
    parser.add_argument("--template", action="store_true")
    args = parser.parse_args(argv)
    if args.template and args.evidence:
        parser.error("--template takes only a catalog")
    try:
        catalog = _load(args.catalog)
        if args.template:
            print(json.dumps(template(catalog), indent=2))
            return 0
        report = evaluate(catalog, _load(args.evidence) if args.evidence else None)
    except (OSError, ValueError, RecursionError) as exc:
        print(json.dumps({"status": "invalid", "g1": "open", "error": str(exc)}))
        return 2
    print(json.dumps(report, indent=2, allow_nan=False))
    return 0 if report["status"] == "summary_ok" else 1


if __name__ == "__main__":
    raise SystemExit(main())
