"""Optional observation channels. All joins use local monotonic time, never UTC."""
from bisect import bisect_right
from collections import Counter, defaultdict
import csv
import json
import math
import subprocess
import time


STEP_NS = 250_000_000  # Same diagnostic threshold as report 32.
MAX_GAP = 2.0         # The observer normally polls once a second.
CLOCK = "observation-clock.csv"
QUEUE = "observation-queues.csv"
SUMMARY = "observation-summary.json"
CONTEXT = "observation-context.csv"


def clock_sample(previous=None):
    before = time.monotonic_ns()
    wall = time.time_ns()
    after = time.monotonic_ns()
    mid = (before + after) // 2
    offset = wall - mid
    delta = None if previous is None else offset - previous
    return offset, (mid, wall, after - before, delta,
                    None if delta is None else int(abs(delta) >= STEP_NS))


def record_clock(folder, ticks):
    with (folder / CLOCK).open("x", encoding="ascii", newline="") as stream:
        out = csv.writer(stream)
        out.writerow(("mono_ns", "unix_ns", "read_span_ns", "offset_change_ns", "step"))
        previous = None
        for _ in ticks:
            previous, row = clock_sample(previous)
            out.writerow(row)
            stream.flush()


def return_interfaces(net, computers):
    """The peer of each client veth, including ports on the shared bridge."""
    result = {}
    for name in computers:
        interface = net.get(name).defaultIntf()
        link = getattr(interface, "link", None)
        if link:
            peer = link.intf2 if link.intf1 is interface else link.intf1
            result[peer.name] = name
    return result


def queue_sample(interfaces):
    """One read-only dump across all switch ports. Counters are per qdisc."""
    try:
        data = subprocess.run(["tc", "-j", "-s", "qdisc", "show"], timeout=0.5,
                              check=True, capture_output=True).stdout
        records = json.loads(data)
        if not isinstance(records, list):
            return [], "invalid"
    except (OSError, subprocess.SubprocessError, ValueError):
        return [], "unavailable"
    rows = []
    for record in records:
        if not isinstance(record, dict) or not isinstance(record.get("dev"), str) or record["dev"] not in interfaces:
            continue
        if not all(isinstance(record.get(k), str) for k in ("kind", "handle")):
            continue
        def count(key):
            value = record.get(key)
            return value if type(value) is int and value >= 0 else None
        dev = record["dev"]
        rows.append((interfaces[dev], dev, record["kind"], record["handle"],
                     str(record.get("parent", "root")), count("drops"), count("qlen"),
                     count("backlog"), count("overlimits"), count("packets")))
    return rows, "ok" if rows else "unavailable"


def record_queues(folder, interfaces, ticks):
    with (folder / QUEUE).open("x", encoding="ascii", newline="") as stream:
        out = csv.writer(stream)
        out.writerow(("at", "query_ms", "status", "host", "device", "kind", "handle",
                      "parent", "drops", "qlen", "backlog_bytes", "overlimits", "packets"))
        for _ in ticks:
            start = time.monotonic()
            rows, status = queue_sample(interfaces)
            end = time.monotonic()
            prefix = (end, round((end - start) * 1000, 3), status)
            for row in rows or [(None,) * 10]:
                out.writerow(prefix + row)
            stream.flush()


def read_rows(path):
    if path.exists():
        with path.open(encoding="utf8", newline="") as stream:
            yield from csv.DictReader(stream)


def queue_intervals(rows, begin):
    """Keep adjacent valid deltas only. Never sum parent and child drops."""
    samples = defaultdict(dict)
    for row in rows:
        at = float(row["at"]) - begin
        snapshot = samples[at]
        if row["status"] == "ok" and row["drops"] and row["kind"] != "noqueue":
            key = tuple(row[k] for k in ("host", "device", "kind", "handle", "parent"))
            snapshot[key] = (int(row["drops"]), int(row["qlen"]) if row["qlen"] else None,
                             int(row["packets"]) if row["packets"] else None)
    index = defaultdict(list)
    previous = {}
    last = None
    for at, current in sorted(samples.items()):
        if last is not None and 0 < at - last <= MAX_GAP:
            for key in current.keys() & previous.keys():
                drops, queued, packets = current[key]
                old, prior, sent = previous[key]
                if drops < old or (sent is not None and packets is not None and packets < sent):
                    continue
                peak = max((q for q in (prior, queued) if q is not None), default=None)
                index[key[0]].append((last, at, drops - old, peak, key[1:]))
        previous, last = current, at
    return {host: ([x[1] for x in intervals], intervals) for host, intervals in index.items()}


def context(index, host, start, stop):
    """Temporal association only. Even a confirmed drop is not a packet ID."""
    ends, rows = index.get(host, ([], []))
    peak, covered, drops = None, start, set()
    if not (math.isfinite(start) and math.isfinite(stop) and stop >= start):
        return "unknown", None
    for i in range(bisect_right(ends, start), len(rows)):
        a, b, delta, size, key = rows[i]
        if a > stop:
            break
        if a <= covered:
            covered = max(covered, b)
        if delta:
            drops.add("/".join(key))
        if size is not None:
            peak = max(peak or 0, size)
    if drops:
        return ";".join(sorted(drops)), peak
    return ("no_drop_observed" if covered >= stop and covered > start else "unknown"), peak


def clock_summary(rows, begin):
    first = previous = None
    steps = []
    delta_ns = samples = gaps = 0
    for row in rows:
        now = int(row["mono_ns"])
        if first is None:
            first = now
        if previous is not None:
            gaps += not 0 < now - previous <= MAX_GAP * 1e9
            delta_ns += int(row["offset_change_ns"])
            if int(row["step"]) == 1:
                steps.append(dict(start_s=previous / 1e9 - begin, end_s=now / 1e9 - begin,
                                  change_ms=int(row["offset_change_ns"]) / 1e6))
        previous = now
        samples += 1
    return dict(samples=samples, gaps=gaps, steps=steps, threshold_ms=STEP_NS / 1e6,
                first_s=first / 1e9 - begin if samples else None,
                last_s=previous / 1e9 - begin if samples else None,
                net_change_ms=delta_ns / 1e6 if samples > 1 else None)


def queue_summary(rows):
    """Report each layer separately, with gaps and the time range covered."""
    result = {}
    for host, (_, intervals) in rows.items():
        per_queue = {}
        for start, stop, drops, size, key in intervals:
            q = per_queue.setdefault("/".join(key), dict(first_s=start, last_s=start, gaps=0,
                                                           intervals=0, drops=0, peak_qlen=None))
            q["gaps"] += q["last_s"] != start
            q["last_s"] = stop
            q["intervals"] += 1
            q["drops"] += drops
            if size is not None:
                q["peak_qlen"] = max(size, q["peak_qlen"] or 0)
        result[host] = per_queue
    return result


def summarize(folder, run, clients, *, output=None):
    """Post-processing only. Old recordings have no timing or queue evidence."""
    output = folder if output is None else output
    if "observation_version" not in run:
        return None
    from datalab.client_observation import CROWD_RNG, FIELDS
    begin = run["begin"]
    clock = clock_summary(read_rows(folder / CLOCK), begin)
    index = queue_intervals(read_rows(folder / QUEUE), begin)
    duration = run["plan"]["seconds"]
    result = dict(version=run["observation_version"], crowd_rng=CROWD_RNG, clock=clock, queues=queue_summary(index),
                  monotonic_seconds=run["elapsed_monotonic"], jobs={}, incomplete=[])
    if clock["samples"] < 2 or clock["gaps"] or clock["first_s"] > 0 or clock["last_s"] < duration:
        result["incomplete"].append("clock")
    expected = defaultdict(Counter)
    for row in clients:
        expected[row["job"]].update(asked=row["asked"], answered=row["answered"])
    with (output / CONTEXT).open("x", newline="", encoding="utf8") as stream:
        writer = csv.writer(stream)
        writer.writerow((*FIELDS, "host", "return_queue", "sampled_peak_qlen"))
        for job in run["plan"]["jobs"]:
            if job["profile"] not in ("voice", "ping", "crowd"):
                continue
            key, host = job["id"], job["host"]
            users = defaultdict(Counter)
            for row in read_rows(folder / f"observation-{key}.csv"):
                if row["role"] != job["profile"] or row["job"] != key:
                    raise ValueError(f"Observation does not match job {key}")
                answered = int(row["answered"])
                users[row["user"]].update(asked=1, answered=answered, requested_bytes=int(row["requested_bytes"]),
                                          received_bytes=int(row["received_bytes"] or 0))
                users[row["user"]][row["status"]] += 1
                if row["status"] != "ok" or not answered:
                    queue, peak = context(index, host, float(row["sent_s"]), float(row["observed_s"]))
                    writer.writerow([row[k] for k in FIELDS] + [host, queue, peak])
            totals = {field: sum(user[field] for user in users.values()) for field in ("asked", "answered")}
            settings = job.get("settings", {})
            user_count = settings.get("users", settings.get("calls", 1))
            if (set(users) != {str(n) for n in range(1, user_count + 1)}
                    or totals != dict(expected[key]) or any(user["cutoff"] for user in users.values())):
                result["incomplete"].append(key)
            if not any(q["first_s"] <= 0 and q["last_s"] >= duration and not q["gaps"]
                       for q in result["queues"].get(host, {}).values()):
                result["incomplete"].append(f"{key}.return_queue")
            result["jobs"][key] = dict(profile=job["profile"], host=host, users=dict(users))
    with (output / SUMMARY).open("x", encoding="utf8") as stream:
        json.dump(result, stream, indent=2, allow_nan=False)
    return result
