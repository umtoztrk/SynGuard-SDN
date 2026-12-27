"""Makes the tables of the data set from what session.py has recorded, checks them, and removes what is not needed any more.

    python -m datalab.build <folder of the session>            KEEP_RAW=1 keeps the original recording

session.json         who, when, with which plan, conditions, programs and versions
counters.parquet     every rule in every answer of every switch. Everything else about the switches can be calculated from it
ports.parquet        the counters of the ports of the switches
windows.parquet      one row per window with features, audit columns and labels, calculated from counters.parquet
labels.csv           the attacks as they really were
clients.csv          what every honest client got in every second
links.parquet        packets at the network cards of the computers, counted without the switches
load.csv             processor and memory of the controller, its telemetry, the switches and the computer
decisions.csv        what the present rules and the present model have reported. For audits only, never a label
quality_report.json  all checks, and whether the session belongs to the data set
"""
from collections import deque
import csv
import gzip
from itertools import groupby
import json
import math
import os
from pathlib import Path
import sys

import pyarrow as pa
import pyarrow.csv
import pyarrow.parquet as pq

from datalab import coverage, diagnostics, labels, quality
from datalab.networks import NETWORKS
from telemetry import frames, openflow, schema
from telemetry.counters import FLAGS, SYN, Counter, Sample, counts
from telemetry.worker import Calculator

TABLE_VERSION = "1.4.0"                # Of the files and their columns. The features have a version of their own
OUTSIDE = "10.0.0.250"                 # See session.py
EMPTY = "empty"                        # A switch without any rule has answered as well
NAMES = pa.dictionary(pa.int32(), pa.string())
COUNTER_COLUMNS = pa.schema([
    ("answer", pa.int32()), ("switch", pa.int64()), ("connection", pa.int32()), ("requested", pa.float64()), ("received", pa.float64()),
    ("table", pa.int16()), ("priority", pa.int32()), ("cookie", pa.uint64()), ("kind", NAMES), ("port", pa.int64()), ("eth_src", NAMES), ("eth_dst", NAMES),
    ("ipv4_src", NAMES), ("ipv4_dst", NAMES), ("ip_proto", pa.int16()), ("tcp_flags", NAMES), ("packets", pa.uint64()), ("bytes", pa.uint64()),
    ("age", pa.float64()), ("idle_timeout", pa.int32()), ("hard_timeout", pa.int32())])


def ports_table(rows):
    """A counter that the switch does not support is the largest number of 64 bits, so the columns need the full range."""
    return pa.Table.from_pylist(rows, pa.schema([(name, pa.float64() if name == "at" else pa.int64() if name in ("switch", "port") else pa.uint64()) for name in rows[0]]))


def write(table, path):
    pq.write_table(table, path, compression="zstd", compression_level=9)


def counters_table(recording):
    """Reads the recording. Returns its first frame, all rules, the counters of the ports, and the decisions of the controller."""
    start, columns, ports, decisions = None, {name: [] for name in COUNTER_COLUMNS.names}, [], []
    answer = lost = 0
    for kind, content in frames.read_file(recording):
        if kind == frames.START:
            start = content
        elif kind == frames.EVENT:
            decisions.append(content)
        elif kind == frames.LOST:
            lost += content["frames"]
        elif kind == frames.PORTS:
            ports += [{"at": content.received, "switch": content.switch, **port} for message in content.messages for port in openflow.ports(message)]
        elif kind == frames.COUNTERS:
            rules = openflow.rules(content.messages)
            for rule in rules or [None]:
                values = answer, content.switch, content.connection, content.requested, content.received
                if rule is None:
                    values += (0, 0, 0, EMPTY, *[None] * 7, 0, 0, 0.0, 0, 0)
                else:
                    match, (kind_of_rule, _) = rule.match, openflow.kind_of(rule)
                    target, flags = match.get("eth_dst"), match.get("tcp_flags")
                    values += (rule.table_id, rule.priority, rule.cookie, kind_of_rule, match.get("in_port"), match.get("eth_src"),
                               target[0] if isinstance(target, tuple) else target, match.get("ipv4_src"), match.get("ipv4_dst"), match.get("ip_proto"),
                               f"{flags[0]}/{flags[1]}" if isinstance(flags, tuple) else None, rule.packet_count, rule.byte_count,
                               rule.duration_sec + rule.duration_nsec / 1e9, rule.idle_timeout, rule.hard_timeout)
                for name, value in zip(COUNTER_COLUMNS.names, values, strict=True):
                    columns[name].append(value)
            answer += 1
    return start, pa.table({name: pa.array(values, COUNTER_COLUMNS.field(name).type) for name, values in columns.items()}, COUNTER_COLUMNS), ports, decisions, lost


def samples(path):
    """The answers of the switches in counters.parquet, as the features need them. This is all that somebody needs to calculate new ones."""
    names = ["answer", "switch", "connection", "requested", "received", "table", "priority", "kind", "port", "eth_src", "eth_dst", "ipv4_src", "ipv4_dst", "ip_proto", "packets", "bytes", "age"]
    current, rows, head = None, [], None
    used = {openflow.FLOW, openflow.WIDE, openflow.UNMEASURED, openflow.LIMITED, openflow.DEFAULT, *FLAGS}
    for batch in pq.ParquetFile(path).iter_batches(columns=names):
        for number, switch, connection, requested, received, table, priority, kind, port, source_card, target_card, source, target, protocol, packets, size, age in zip(
                *(batch.column(name).to_pylist() for name in names)):
            if number != current:
                if head:
                    yield Sample(*head, rows, counts(rows))
                current, rows, head = number, [], (switch, connection, requested, received)
            if kind == openflow.OTHER:  # Tables before version 1.1.0
                kind = openflow.kind_of_rest(table, priority, port)
            if kind in used:
                key = None
                if kind in (openflow.FLOW, openflow.WIDE):
                    key = source_card, target_card, source, target, protocol
                elif source:
                    key = source, target
                rows.append(Counter(kind, port, key, packets, size, age))
    if head:
        yield Sample(*head, rows, counts(rows))


def readings(ports):
    """ports: rows of ports.parquet. Yields the switch, the time and the counters of each answer, in the order of time."""
    for (at, switch), rows in groupby(sorted(ports, key=lambda row: (row["at"], row["switch"])), lambda row: (row["at"], row["switch"])):
        yield switch, at, {row["port"]: (row["rx_packets"], row["duration_sec"] + row["duration_nsec"] / 1e9) for row in rows}


def features(path, start, ports=()):
    """ports: rows of ports.parquet. Returns the windows, and for each answer when it was requested and received, the interval, and the connection attempts per port."""
    calculator, windows, answers = Calculator(), [], []
    calculator.start(start)
    waiting = deque(readings(ports))
    for sample in samples(path):
        while waiting and waiting[0][1] <= sample.received:  # As in the live system: what comes later is not known yet
            calculator.ports_of(*waiting.popleft())
        if not sample.is_counting:  # As in Calculator.rows_of
            continue
        measured = calculator.meter.read(sample)
        windows += calculator.windows.add(measured)
        answers.append({"switch": sample.switch, "requested": sample.requested, "received": sample.received, "interval": measured.interval,
                        "syn": {port: rate for (kind, port), rate in measured.flags.items() if kind == SYN}})
    return windows, answers


def differences(windows, live):
    """Compares with what the worker has calculated while the controller was running. Returns the number of values, and those that differ."""
    names, compared, different = [column.name for column in schema.WINDOW_COLUMNS], 0, []
    with gzip.open(live, "rt", encoding="utf-8", newline="") as file:
        rows = csv.reader(file)
        assert next(rows) == names
        count = 0
        for count, row in enumerate(rows, 1):
            if count > len(windows):
                break
            for name, value in zip(names, row, strict=True):
                compared += 1
                if value != str(windows[count - 1][name]):
                    different.append((count, name, value, str(windows[count - 1][name])))
    if count != len(windows):
        different.append(("rows", "", count, len(windows)))
    return compared, different


def read_csv(path):
    with open(path, encoding="utf-8", newline="") as file:
        return list(csv.DictReader(file))


def write_decisions(path, decisions, windows, ports):
    from telemetry.counter_consistency import flag_decisions
    flag_decisions(decisions, windows, ports)
    write_csv(path, decisions, ["at", "id", "kind", "reason", "src_mac", "src_ip", "dst_ip",
                                "packets_per_second", "probability", "block", "switches",
                                "target_scope", "ingress_port", "dst_mac", "counter_quality", "card_policy",
                                "counter_deferred"])


def write_csv(path, rows, names):
    with open(path, "w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(file, names, extrasaction="ignore", lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def attacks_of(folder, run, net):
    """What every attacker has really sent."""
    plan, begin, result = run["plan"], run["begin"], []
    router = OUTSIDE if plan["has_nat"] else None
    for one in plan["attacks"]:
        for host in one["attackers"]:
            path = folder / f"attack-{one['id']}-{host}.json"
            record = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {"sent": 0}
            if "counts" in record:
                steps = [(begin + step * record["step"], record["step"], count) for step, count in record["counts"]]
            else:
                steps = [(record["from"], max(0.001, record["until"] - record["from"]), record["sent"])] if record["sent"] else []
            if steps:
                result.append(labels.Attack(one, host, net, labels.Record(steps), router, plan["conditions"]["loss"]))
            else:
                result.append((one, host))
    return result


def planned_rate(one):
    """The mean over the whole attack."""
    if one["kind"] == "pulse":
        cycle, seconds = one["on"] + one["off"], one["seconds"]
        return one["rate"] * (seconds // cycle * one["on"] + min(seconds % cycle, one["on"])) / seconds
    if one["kind"] == "ramp":
        return (one["rate"] - one["from_rate"]) / math.log(one["rate"] / one["from_rate"])
    return one["rate"]


def between(rows, begin, end, name):
    """How much a counter of links.csv has grown."""
    inside = [int(row[name]) for row in rows if begin <= float(row["at"]) <= end]
    return inside[-1] - inside[0] if inside else 0


def seen_at_the_card(attack, links):
    """What the network card of the attacker says about the attack: seconds in which less than half of the recorded packets have left it, the
    seconds compared, the usual rate shortly before and after, and how many packets there were above that."""
    record, unseen, seconds = attack.record, 0, 0
    for second in range(math.ceil(record.first), math.floor(record.last)):
        said = record.between(second, second + 1)
        if said >= 5:
            seconds += 1
            unseen += between(links, second - 0.25, second + 1.4, "tx_packets") < 0.5 * said
    around = [between(links, start, start + 3.5, "tx_packets") / 3.5 for start in (record.first - 4, record.last + 0.5)]
    usual = sum(around) / 2
    return {"unseen_seconds": unseen, "seconds": seconds, "usual_rate": round(usual, 1),
            "extra": round(between(links, record.first, record.last, "tx_packets") - usual * (record.last - record.first))}


def labels_table(run, attacks, windows, answers, links):
    plan, begin, rows = run["plan"], run["begin"], []
    loss = plan["conditions"]["loss"] / 100
    earliest = min((attack.record.first for attack in attacks if isinstance(attack, labels.Attack)), default=0)
    for attack in attacks:
        one, host = (next(one for one in plan["attacks"] if one["id"] == attack.name), attack.host) if isinstance(attack, labels.Attack) else attack
        row = {"attack": one["id"], "kind": one["kind"], "tool": one["tool"], "group": one["group"], "host": host, "target_host": one["target"], "target_port": one["port"],
               "size": one["size"], "planned_start": one["start"], "planned_seconds": one["seconds"], "planned_rate": round(planned_rate(one), 1), "peak_rate": one["rate"], "loss": loss}
        if isinstance(attack, labels.Attack):
            first, last = attack.record.first, attack.record.last
            mine = [w for w in windows if attack.is_at(w) and w["attack"] == attack.name]
            if attack.is_syn:  # The counter for connection attempts also sees what has no rule of its own
                quiet = [a["syn"].get(attack.here[1], 0) for a in answers if a["switch"] == attack.here[0] and begin < a["received"] < earliest]
                usual = sum(quiet) / len(quiet) if quiet else 0
                counted = sum((a["syn"].get(attack.here[1], 0) - usual) * a["interval"] for a in answers
                              if a["switch"] == attack.here[0] and a["interval"] and first < a["received"] < last + 2)
            else:
                counted = sum(w["rate"] * w["interval"] for w in mine)
            at_entry = [other for other in attacks if isinstance(other, labels.Attack) and other.name == attack.name and other.here == attack.here]
            row |= {"switch": attack.here[0], "port": attack.here[1], "target": attack.target, "sources": " ".join(sorted(attack.sources)) + (" and others" if one["kind"] in ("syn-random", "rotate") else ""),
                    "start": round(first - begin, 3), "end": round(last - begin, 3), "sent": attack.record.sent, "sent_rate": round(attack.record.sent / one["seconds"], 1),  # Over the planned time, so a late start or a pause counts as well
                   
                    "counted": round(counted / len(at_entry)), "seen": between([r for r in links if r["computer"] == host], first - 0.3, last + 0.3, "tx_packets"),
                    **seen_at_the_card(attack, [r for r in links if r["computer"] == host]), "in_windows": round(sum(w["rate"] * w["interval"] for w in mine) / len(at_entry)),
                    "windows": sum(w["label"] == labels.ATTACK for w in mine),
                    "is_alone": attack.is_syn or not any(w["why"] in (labels.MIXED, labels.INCOMPLETE) for w in mine)}
        else:
            row |= {"switch": "", "port": "", "target": "", "sources": "", "start": "", "end": "", "sent": 0, "sent_rate": 0, "counted": 0, "seen": 0, "windows": 0, "is_alone": True, "unseen_seconds": 0, "seconds": 0, "usual_rate": 0, "extra": 0, "in_windows": 0}
        rows.append(row)
    return rows


def clients_table(folder, run):
    """What every honest client got. For streams that nobody answers, the receiver knows it."""
    plan, received = run["plan"], {}
    passing = 1 - plan["conditions"]["loss"] / 100
    for path in folder.glob("sink-*.csv"):
        for row in read_csv(path):
            received[(row["job"], int(row["second"]))] = int(row["received"])
    rows = []
    for job in plan["jobs"]:
        path, is_one_way = folder / f"client-{job['id']}.csv", job["profile"] in ("stream", "syslog")
        for row in read_csv(path) if path.exists() else ():
            second, asked = int(row["second"]), int(row["asked"])
            # Programs that ask again get everything in the end. Without that, what the link loses is lost.
            expected = passing if is_one_way else passing ** 2 if job["profile"] in ("voice", "ping") else 1.0
            rows.append({"job": job["id"], "host": job["host"], "profile": job["profile"], "server": job["server"], "second": second, "asked": asked,
                         "answered": received.get((job["id"], second), 0) if is_one_way else int(row["answered"]), "bytes": int(row["bytes"]),
                         "median_ms": row["median_ms"], "p95_ms": row["p95_ms"], "expected": round(expected, 6)})
    return rows


def label_all(windows, answers, attacks, run, net, seconds, missing):
    plan, begin = run["plan"], run["begin"]
    real = [attack for attack in attacks if isinstance(attack, labels.Attack)]
    honest = labels.honest_pairs(plan, net, OUTSIDE if plan["has_nat"] else None)
    before, last = {}, {}
    for answer in answers:
        switch = answer["switch"]
        before[(switch, answer["received"])] = last.get(switch, (answer["requested"], answer["received"]))
        last[switch] = answer["requested"], answer["received"]
    delay = plan["conditions"]["delay"] / 1000
    for window in windows:
        window |= {"session": plan["session"], "offset": window["received"] - begin}
        key = window["switch"], window["received"]
        unseen = missing.get(key, math.inf) if window["unmeasured_share"] == 0 else math.inf
        window |= labels.label(window, before[key], real, honest, delay, missing=unseen)
        if window["offset"] < window["interval"] or window["offset"] > seconds:  # The lab is being prepared, or everybody is stopping
            window |= {"label": labels.UNCERTAIN, "why": "not completely inside of the session"}


def windows_table(windows):
    types = {"string": NAMES, "float64": pa.float64(), "int64": pa.int64(), "int32": pa.int32(), "bool": pa.bool_()}
    columns = (*schema.LABEL_COLUMNS[:2], *schema.WINDOW_COLUMNS, *schema.LABEL_COLUMNS[2:])
    fields = pa.schema([pa.field(column.name, types[column.type], metadata={"role": column.role, "meaning": column.meaning}) for column in columns],
                       metadata={"table_version": TABLE_VERSION, "feature_version": schema.FEATURE_VERSION, "fingerprint": schema.fingerprint()})
    return pa.table({column.name: pa.array([window[column.name] for window in windows], types[column.type]) for column in columns}, schema=fields)


def is_quiet(run, attacks):
    """Tells whether nothing disturbs a second: no attack anywhere, and no cable that somebody has pulled out."""
    begin, busy = run["begin"], [(0, 0)]
    busy += [(attack.record.first - run["begin"], attack.record.last - run["begin"] + quality.RECOVERY_SECONDS) for attack in attacks if isinstance(attack, labels.Attack)]
    cables = [(one["start"], one["start"] + one["seconds"] + quality.RECOVERY_SECONDS, one["host"]) for one in run["plan"]["failures"]]
    seconds, servers = run["plan"]["seconds"], run["plan"]["servers"]

    def quiet(second, host):
        # The last seconds do not count, because an answer can come after the end
        return second < seconds - 5 and not any(start - 2 <= second <= end for start, end in busy[1:]) \
            and not any(start - quality.EARLIER_SECONDS <= second <= end and (host == other or other in servers) for start, end, other in cables)
    return quiet if begin else lambda *_: False


def build(folder):
    run = json.loads((folder / "run.json").read_text(encoding="utf-8"))
    plan, net = run["plan"], NETWORKS[run["plan"]["network"]]
    end = run["begin"] + float(os.environ.get("SECONDS_OF_SESSION", plan["seconds"]))
    start, counters, ports, decisions, lost = counters_table(folder / "recording.gz")
    write(counters, folder / "counters.parquet")
    if ports:
        write(ports_table(ports), folder / "ports.parquet")
    windows, answers = features(folder / "counters.parquet", start, ports)
    compared, different = differences(windows, folder / "features.csv.gz")
    attacks, links, clients = attacks_of(folder, run, net), read_csv(folder / "links.csv"), clients_table(folder, run)
    label_all(windows, answers, attacks, run, net, end - run["begin"], coverage.missing_packets(folder / "counters.parquet"))
    write(windows_table(windows), folder / "windows.parquet")
    attack_rows = labels_table(run, attacks, windows, answers, links)
    write_csv(folder / "labels.csv", attack_rows, ["attack", "kind", "tool", "group", "host", "switch", "port", "target_host", "target", "target_port", "sources", "size", "planned_start", "planned_seconds",
              "planned_rate", "peak_rate", "start", "end", "sent", "sent_rate", "seen", "extra", "usual_rate", "unseen_seconds", "counted", "in_windows", "windows", "is_alone"])
    write_csv(folder / "clients.csv", clients, ["job", "host", "profile", "server", "second", "asked", "answered", "bytes", "median_ms", "p95_ms", "expected"])
    write(pyarrow.csv.read_csv(folder / "links.csv"), folder / "links.parquet")
    write_decisions(folder / "decisions.csv", decisions, windows, ports)
    worker = json.loads((folder / "worker.json").read_text(encoding="utf-8"))
    log = (folder / "controller.log").read_text(encoding="utf-8", errors="replace")

    checks = [quality.check("recorded without an error", run["error"] or run["problems"] or "", "", not run["error"] and not run["problems"]),
              quality.check("the controller has worked without an error", log.count("[!]") + log.count("Traceback"), 0, "[!]" not in log and "Traceback" not in log,
                            "; ".join([line for line in log.splitlines() if "[!]" in line or "Error" in line][:5]))]
    checks += quality.answers(answers, run["begin"], end, net.switches)
    checks += [quality.check("live and recorded features are the same", len(different), 0, not different, f"{compared} values compared. {different[:3] if different else ''}"),
               quality.check("nothing was lost on the way to the recording", lost + worker["lost_frames"] + worker["errors"], 0, not (lost or worker["lost_frames"] or worker["errors"] or worker["stopped"]), worker["stopped"])]
    spans = [(attack.record.first - run["begin"], attack.record.last - run["begin"]) for attack in attacks if isinstance(attack, labels.Attack)]
    # A pause of the copies lasts ten seconds, so it can go on after the flood that has caused it
    checks += quality.unmeasured(windows, lambda offset: offset > 0 and not any(start <= offset <= end + 12 for start, end in spans))
    checks += quality.attack_rates(attack_rows) + quality.honest_answers(clients, is_quiet(run, attacks)) + quality.labels_and_counters(attack_rows)
    checks += quality.everybody_worked(plan["jobs"], clients, end - run["begin"])
    checks += quality.values(windows, schema.FEATURES, {"completed_share"})
    observation = diagnostics.summarize(folder, run, clients)
    if observation is not None:
        checks.append(quality.check("service observations complete", len(observation["incomplete"]), 0,
                                    not observation["incomplete"], ", ".join(observation["incomplete"]), is_required=False))
    accepted = quality.is_accepted(checks)
    load = read_csv(folder / "load.csv")
    (folder / "session.json").write_text(json.dumps({
        **({"observation_version": observation["version"], "elapsed_monotonic": observation["monotonic_seconds"],
            "crowd_rng": observation["crowd_rng"]} if observation is not None else {}),
        "session": plan["session"], "scenario": plan["scenario"], "seed": plan["seed"], "table_version": TABLE_VERSION, "feature_version": schema.FEATURE_VERSION,
        "feature_fingerprint": schema.fingerprint(), "commit": run["commit"], "code_was_changed": bool(run["is_changed"]), "clock_at_start": run["begin"], "started": run["started"], "ended": run["ended"],
        "mitigation": start["mitigation"], "telemetry": start["telemetry"], "policy": start["policy"], "plan": plan, "happened": run["happened"], "sessions_at_the_same_time": run["parallel"],
        "versions": run["versions"], "computer": run["computer"], "switch_settings": run.get("switch_settings", {}), "worker": worker, "processor_share": processor_share(load)}, indent=1), encoding="utf-8")
    (folder / "quality_report.json").write_text(json.dumps({"session": plan["session"], "accepted": accepted, "checks": checks}, indent=1), encoding="utf-8")
    tidy(folder, is_all_right=not different)
    size = sum(path.stat().st_size for path in folder.iterdir() if path.is_file())
    failed = [one["check"] for one in checks if one["required"] and not one["passed"]]
    print(f"{'accepted' if accepted else 'REJECTED: ' + '; '.join(failed)}. {len(windows)} windows, {counters.num_rows} counters, {size / 2 ** 20:.1f} MB")


def processor_share(load):
    """How busy the whole computer was, from 0 to 1. One value per second."""
    values = [(float(row["at"]), float(row["cpu_busy"]), int(row["cpu_count"])) for row in load]
    shares = sorted((b[1] - a[1]) / (b[0] - a[0]) / a[2] for a, b in zip(values, values[1:]) if b[0] > a[0])
    return {"median": round(shares[len(shares) // 2], 3), "p95": round(shares[int(len(shares) * 0.95)], 3), "most": round(shares[-1], 3)} if shares else {}


def tidy(folder, is_all_right):
    """Everything of the deleted files is in the tables. The logs stay, and what the attackers have sent, to make the labels again."""
    logs = folder / "logs"
    logs.mkdir(exist_ok=True)
    for name in ("controller.log", "run.json", "worker.json", *(path.name for path in folder.glob("attack-*.json"))):
        (folder / name).replace(logs / name)
    for path in (*folder.glob("client-*.csv"), *folder.glob("sink-*.csv"), *folder.glob("ready-*"), *folder.glob("events.db*"),
                 folder / "links.csv", folder / "policy.json"):
        path.unlink()
    for name in ("recording.gz", "features.csv.gz"):
        if is_all_right and not os.environ.get("KEEP_RAW"):
            (folder / name).unlink()
        else:
            (folder / name).replace(logs / name)


if __name__ == "__main__":
    build(Path(sys.argv[1]))
