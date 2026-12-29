"""Review a JSON list of existing plan metadata, without recording or accepting anything.

    python -B -m datalab.plan_quality catalog.json

Each item has a plan (session.json format), family, split, optional development
fold and optional windows_sha256. Holdout items declare their axis. The suggested
order contains existing development IDs only. No data set is opened.
"""
import argparse
from collections import Counter, defaultdict
import hashlib
import json
import math
from pathlib import Path
import random
import re

from datalab.labels import GROUP_OF
from datalab.networks import NETWORKS, RESERVED
from datalab.plan import BANDWIDTHS, DELAYS, LOSSES, MIXES, TOOLS


def _normalise_numbers(value):
    """JSON 1.0 and 1 denote the same plan setting, even inside lists."""
    if isinstance(value, dict):
        return {k: _normalise_numbers(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_normalise_numbers(v) for v in value]
    if isinstance(value, float) and value.is_integer():
        return int(value)
    return value


def _canonical(value):
    return json.dumps(_normalise_numbers(value), sort_keys=True, separators=(",", ":"), allow_nan=False)


def _signature(plan, jobs_only=False):
    """Match renamed copies, including reordered jobs and renumbered local IDs."""
    keys = ("network", "seconds", "conditions", "has_nat", "servers", "clients")
    payload = {k: plan.get(k) for k in keys}
    for key in ("servers", "clients"):
        if payload[key] is not None:
            payload[key] = sorted(payload[key])
    for key in (("jobs",) if jobs_only else ("jobs", "attacks", "failures")):
        payload[key] = sorted(_canonical({k: v for k, v in item.items() if k != "id"})
                              for item in plan.get(key, ()))
    return hashlib.sha256(_canonical(payload).encode()).hexdigest()


def _axis_issues(plan, axis):
    """Compare declarations to the existing allowlists. Unknown is not known."""
    novel, issues = set(), []
    factors = [("networks", plan["network"], NETWORKS, "network")]
    for key, allowed in (("bandwidth", BANDWIDTHS), ("delay", DELAYS), ("loss", LOSSES)):
        factors.append((key, plan["conditions"][key], allowed, "condition"))
    factors.extend(("tools", event["tool"], TOOLS, "tool") for event in plan["attacks"])
    for key, value, allowed, dimension in factors:
        if value in RESERVED[key]:
            novel.add(dimension)
        elif value not in allowed:
            issues.append(f"unrecognised_{key}")
    expected = set() if axis == "known" else {axis}
    if axis == "tool" and not plan["attacks"]:
        # A calm control can accompany this arm but cannot show tool novelty.
        expected.clear()
        issues.append("tool_not_observable")
    if novel != expected:
        issues.append("axis_mismatch")
    return sorted(set(issues))


def development_blocks(strata, seed):
    """One existing ID per nonempty network × mix cell each round.

    Full rounds give equal representation at the 120/180/240 checkpoints
    when all twelve cells have enough IDs. Never pad short cells by reuse.
    """
    rng = random.Random(seed)
    pending = {key: sorted(strata[key]) for key in sorted(strata) if strata[key]}
    for names in pending.values():
        rng.shuffle(names)
    blocks = []
    while pending:
        keys = list(pending)
        rng.shuffle(keys)
        blocks.append([pending[k].pop() for k in keys])
        pending = {k: v for k, v in pending.items() if v}
    return blocks


def audit_catalog(entries, seed=0):
    """Descriptive diagnostics. Family is declared upstream, never inferred from seed."""
    if not isinstance(entries, list) or not entries:
        raise ValueError("Expected a nonempty list of plan metadata")
    sessions, fingerprints, issues = set(), defaultdict(list), {}
    strata = defaultdict(list)
    profiles, kinds = defaultdict(Counter), defaultdict(Counter)
    starts = defaultdict(lambda: defaultdict(list))
    missing_hashes, missing_folds = [], []
    for entry in entries:
        plan, split, family = entry["plan"], entry["split"], entry["family"]
        name, network, mix = plan["session"], plan["network"], plan["mix"]
        if any(not isinstance(v, str) or not v.strip() or v.strip() != v for v in (name, family)):
            raise ValueError("Expected explicit session and family identifiers")
        if name in sessions:
            raise ValueError(f"Duplicate session: {name}")
        sessions.add(name)
        if split not in ("archive", "preflight", "development", "holdout") or mix not in MIXES:
            raise ValueError(f"Unknown split or mix: {name}")
        axis = entry.get("axis", None if split == "holdout" else "known")
        if axis not in ("known", "network", "condition", "tool") or (split != "holdout" and axis != "known"):
            raise ValueError(f"Unknown holdout axis: {name}")
        fold = entry.get("fold")
        if fold is not None and (split != "development" or not isinstance(fold, str)
                                 or not fold.strip() or fold.strip() != fold):
            raise ValueError(f"Invalid development fold: {name}")
        if type(plan["seed"]) is not int:
            raise ValueError(f"Invalid seed: {name}")
        if split == "development" and fold is None:
            missing_folds.append(name)
        boundary = (split, axis, fold)
        for key, value in (("family", family), ("plan", _signature(plan)), ("jobs", _signature(plan, True)),
                           ("seed", plan["seed"]), ("windows_sha256", entry.get("windows_sha256"))):
            if key == "windows_sha256":
                if value is None:
                    missing_hashes.append(name)
                    continue
                if not isinstance(value, str) or not re.fullmatch("[0-9a-fA-F]{64}", value):
                    raise ValueError(f"Invalid windows digest: {name}")
                value = value.lower()
            fingerprints[key, value].append((name, boundary))
        problems = _axis_issues(plan, axis)
        n = len(plan["attacks"])
        if (mix == "calm" and n) or (mix == "single" and n != 1) or (mix == "mixed" and n < 2):
            problems.append("mix_mismatch")
        if not plan["jobs"]:
            problems.append("no_ordinary_jobs")
        if problems:
            issues[name] = problems
        cell = (split, axis, network, mix)
        strata[cell].append(name)
        kinds[cell].update(event["kind"] for event in plan["attacks"])
        per_session = set()
        if not math.isfinite(plan["seconds"]) or plan["seconds"] <= 0:
            raise ValueError(f"Invalid duration: {name}")
        for job in plan["jobs"]:
            profile, start = job["profile"], job["start"]
            if profile not in GROUP_OF or not 0 <= start < plan["seconds"]:
                raise ValueError(f"Invalid ordinary profile or start: {name}")
            per_session.add(profile)
            starts[cell][profile].append(start)
        profiles[cell].update(per_session)

    crossed = []
    for (key, _), copies in fingerprints.items():
        if len({boundary for _, boundary in copies}) > 1:
            crossed.append(dict(field=key, sessions=sorted(name for name, _ in copies)))
    dev = {(network, mix): strata.get(("development", "known", network, mix), [])
           for network in NETWORKS for mix in MIXES}
    omitted = sorted(name for (split, _, network, _), names in strata.items()
                     if split == "development" and network not in NETWORKS for name in names)
    cells = []
    for cell in sorted(strata):
        split, axis, network, mix = cell
        ordinary = {profile: dict(sessions=profiles[cell][profile], jobs=len(times),
                                  first=min(times), last=max(times))
                    for profile, times in sorted(starts[cell].items())}
        cells.append(dict(split=split, axis=axis, network=network, mix=mix, sessions=len(strata[cell]),
                          event_kinds=dict(kinds[cell]), ordinary=ordinary,
                          missing_profiles=sorted(set(GROUP_OF) - profiles[cell].keys())))
    return dict(sessions=len(sessions), issues=issues, cross_partition=crossed,
                missing_window_hashes=sorted(missing_hashes), missing_development_folds=sorted(missing_folds),
                cells=cells, missing_development_cells=[key for key, names in dev.items() if not names],
                order_seed=seed, unknown_network_omissions=omitted, development_blocks=development_blocks(dev, seed))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("catalog", type=Path)
    parser.add_argument("--seed", type=int, default=0)
    args = parser.parse_args()
    entries = json.loads(args.catalog.read_text(encoding="utf-8"))
    print(json.dumps(audit_catalog(entries, args.seed), indent=2, allow_nan=False))
