"""Offline PF1 catalog. Only ordinary observation plans can be materialized."""
import argparse
import hashlib
import json
from pathlib import Path
import random
import shutil

from datalab.networks import NETWORKS
from datalab.plan import PROFILES, job


SECONDS = 600
NETWORK_ORDER = ("tree", "chain", "single", "routed")
CATALOG = Path(__file__).with_name("preflight_catalog.json")


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def digest(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def ordinary(network):
    """No session ID in the random stream. Both observations use the same jobs."""
    net = NETWORKS[network]
    seed = 29001 + NETWORK_ORDER.index(network)
    rng = random.Random(seed)
    servers = ["h2", "h3"]
    clients = [h.name for h in net.hosts if h.name not in servers]
    conditions = {"bandwidth": 100, "delay": 1, "loss": 0}
    jobs = []
    for i, profile in enumerate(PROFILES):
        task = job(rng, profile, clients[i % len(clients)], servers[i % 2], conditions, True)
        # Keep an ordinary baseline, then add later starts across protocols.
        if profile in ("segments", "resolver", "syslog"):
            task["start"] = round(rng.uniform(320, 455), 1)
        jobs.append(task)
    jobs.append(dict(host=clients[-1], profile="backup", server=servers[0],
                     start=round(rng.uniform(160, 235), 1), seconds=30, settings={}))
    # A second ordinary ping job gives both early and late ICMP observations.
    ping = job(rng, "ping", clients[0], servers[1], conditions, True)
    ping["start"] = round(rng.uniform(365, 475), 1)
    jobs.append(ping)
    for host in clients:
        jobs.append(dict(host=host, profile="crowd", server=servers[1],
                         start=round(490 + rng.uniform(0, 3), 1), seconds=30,
                         settings={"users": 4, "think": 0.6, "size": 5000}))
    for i, task in enumerate(jobs, 1):
        task["id"] = f"c{i}"
    return dict(plan_version=1, scenario=f"{network}/calm", seed=seed, network=network,
                mix="calm", seconds=SECONDS, conditions=conditions, has_nat=False,
                servers=servers, clients=clients, jobs=jobs, attacks=[], failures=[],
                client_seed=f"pf1-{network}")


def client_seed(plan, task):
    return f"{plan.get('client_seed', plan['session'])}/{task['id']}"


def catalog():
    rows, plans = [], {}
    for network in NETWORK_ORDER:
        plans[network] = ordinary(network)
    # Every third of the schedule spans the four networks. Interleave the
    # observations so that neither repeat nor mixed status predicts time.
    order = (("tree", "chain", "single", "routed"),
             ("chain", "routed", "tree", "single"),
             ("routed", "single", "chain", "tree"))
    mixed_block = {"tree": 1, "chain": 0, "single": 2, "routed": 1}
    repeats = dict.fromkeys(NETWORK_ORDER, 0)
    for block, names in enumerate(order):
        for network in names:
            plan = plans[network]
            mixed = block == mixed_block[network]
            if not mixed:
                repeats[network] += 1
            repeat = None if mixed else repeats[network]
            kind = "mixed" if mixed else "calm"
            family = f"pf1-{network}-{kind}"
            identity = family if mixed else f"{family}-{repeat}"
            scope = {"ordinary_plan": plan, "mix": kind}
            rows.append(dict(id=identity, network=network, mix=kind, family=family, repeat=repeat,
                             seconds=SECONDS, split="preflight", seed=plan["seed"],
                             plan_sha256=digest(scope), job_ids=[t["id"] for t in plan["jobs"]],
                             status="evidence_only" if mixed else "ordinary_plan"))
    return dict(version="PF1", mitigation="monitor", table_version="1.4.0",
                feature_version="1.2.1", seconds=SECONDS, sessions=rows,
                ordinary_plans=plans, collection_started=False, g1="open")


def validate_catalog(document):
    if canonical(document) != canonical(catalog()):
        raise ValueError("PF1 catalog differs from its versioned design")


def check_environment(env):
    expected = {"MITIGATION": "monitor", "SECONDS_OF_SESSION": str(SECONDS), "PARALLEL": "1",
                "TELEMETRY": "counters,record,features", "SWITCH_SETTINGS": "on"}
    for key, value in expected.items():
        if env.get(key, value) != value:
            raise ValueError(f"PF1 requires {key}={value}")


def inventory(doc, root):
    """Check local inputs without starting any service or creating an output folder."""
    from datalab.versions import TABLE_VERSION
    from telemetry.schema import FEATURE_VERSION, fingerprint
    validate_catalog(doc)
    if FEATURE_VERSION != doc["feature_version"]:
        raise ValueError("PF1 feature version mismatch")
    folder = root / "datasets" / "preflight"
    occupied = [r["id"] for r in doc["sessions"]
                if (folder / r["id"]).exists() or (folder / r["id"]).is_symlink()]
    inputs = ["xgboost_model.json", "constraints.txt", "requirements-dataset.txt", "Dockerfile",
              "datalab/Dockerfile", "datalab/run.sh", "datalab/preflight_catalog.json"]
    # Bind the exact controller and analysis sources, including uncommitted changes.
    for pattern in ("*.py", "telemetry/*.py", "datalab/*.py"):
        inputs.extend(p.relative_to(root).as_posix() for p in sorted(root.glob(pattern)))
    hashes = {}
    for name in inputs:
        with (root / name).open("rb") as stream:
            hashes[name] = hashlib.file_digest(stream, "sha256").hexdigest()
    free = shutil.disk_usage(root).free
    return dict(g1="open", session_count=len(doc["sessions"]), planned_seconds=sum(r["seconds"] for r in doc["sessions"]),
                catalog_digest=digest(doc), feature_fingerprint=fingerprint(), hashes=hashes,
                free_bytes=free, minimum_free_bytes=20 * 2**30, occupied=occupied,
                catalog_table_version=doc["table_version"], writer_table_version=TABLE_VERSION,
                writer_compatible=TABLE_VERSION == doc["table_version"],
                runtime="not_checked", collection_started=False)


def ordinary_session(name):
    doc = json.loads(CATALOG.read_text(encoding="utf8"))
    validate_catalog(doc)
    for row in doc["sessions"]:
        if row["id"] == name and row["mix"] == "calm":
            return dict(doc["ordinary_plans"][row["network"]], session=name)
    raise ValueError("PF1 reserves mixed IDs for evidence only")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--export", action="store_true", help="Print the frozen design as JSON")
    action.add_argument("--inventory", action="store_true", help="Check the default PF1 workspace offline")
    parser.add_argument("--catalog", type=Path, default=CATALOG)
    args = parser.parse_args()
    if args.export:
        print(json.dumps(catalog(), indent=2, allow_nan=False))
        return
    doc = json.loads(args.catalog.read_text(encoding="utf8"))
    validate_catalog(doc)
    if args.inventory:
        info = inventory(doc, Path(__file__).resolve().parents[1])
        print(json.dumps(info, indent=2))
        if not info["writer_compatible"] or info["occupied"] or info["free_bytes"] < info["minimum_free_bytes"]:
            raise SystemExit(1)
        return
    from datalab.plan_quality import audit_catalog
    entries = [dict(split="preflight", family=r["family"], plan=ordinary_session(r["id"]))
               for r in doc["sessions"] if r["mix"] == "calm"]
    result = audit_catalog(entries)
    if result["issues"] or result["cross_partition"]:
        raise SystemExit("PF1 ordinary plan checks failed")
    print("PF1 design checked: 8 ordinary sessions, 4 evidence-only slots, 7200 planned seconds.")
    print("No recordings evaluated. G1 open.")


if __name__ == "__main__":
    main()
