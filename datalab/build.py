"""Build a fresh derivative from a sealed, read-only raw directory.

    python -m datalab.build <raw> <new build directory> <raw manifest digest>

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

from datalab import archive, coverage, diagnostics, labels, manifest, quality, versions
from telemetry.archive_paths import check_directory, exclusive_json
from datalab.networks import NETWORKS
from telemetry import frames, openflow, recording as protocol, schema
from telemetry.counters import FLAGS, SYN, Counter, Sample, counts
from telemetry.worker import Calculator

TABLE_VERSION = versions.TABLE_VERSION                # Of the files and their columns. The features have a version of their own
OUTSIDE = "10.0.0.250"                 # See session.py
EMPTY = "empty"                        # A switch without any rule has answered as well
NAMES = pa.dictionary(pa.int32(), pa.string())
U64, U32, U8 = pa.uint64(), pa.uint32(), pa.uint8()
POLL_KEY = [("switch_id", U64), ("connection_id", U64), ("poll_id", U64), ("xid", U32), ("request_kind", U8)]
PART_COLUMNS = pa.schema([*POLL_KEY, ("frame_seq", U64), ("part_index", U32)])
POLL_COLUMNS = pa.schema([*POLL_KEY, ("poll_seq", U64), ("frame_seq", U64), ("requested_ns", U64),
                          ("first_reply_ns", U64), ("first_reply_ns_reason", U8), ("last_reply_ns", U64),
                          ("last_reply_ns_reason", U8), ("part_count", U32), ("reply_status", U8)])
V2_ONLY = ("poll_id", "xid", "frame_seq", "requested_ns", "first_reply_ns", "last_reply_ns")
ANSWER_COLUMNS = [*POLL_KEY, ("frame_seq", U64), ("requested_ns", U64), ("first_reply_ns", U64),
                  ("last_reply_ns", U64), ("part_index", U32), *((name + "_reason", U8) for name in V2_ONLY)]
COUNTER_COLUMNS = pa.schema([
    ("answer", pa.int32()), ("switch", U64), ("connection", U64), ("requested", pa.float64()), ("received", pa.float64()),
    ("table", pa.int16()), ("priority", pa.int32()), ("cookie", pa.uint64()), ("kind", NAMES), ("port", pa.int64()), ("eth_src", NAMES), ("eth_dst", NAMES),
    ("ipv4_src", NAMES), ("ipv4_dst", NAMES), ("ip_proto", pa.int16()), ("tcp_flags", NAMES), ("packets", pa.uint64()), ("bytes", pa.uint64()),
    ("age", pa.float64()), ("idle_timeout", pa.int32()), ("hard_timeout", pa.int32()), *ANSWER_COLUMNS])


def ports_table(rows):
    """A counter that the switch does not support is the largest number of 64 bits, so the columns need the full range."""
    types = dict(ANSWER_COLUMNS, at=pa.float64(), requested=pa.float64())
    return pa.Table.from_pylist(rows, pa.schema([(name, types.get(name, U64)) for name in rows[0]]))


def _correlation(answer, request_kind):
    # The v1 port request field was a duplicate of reception, not a timestamp.
    info = dict(getattr(answer, "meta", {}), switch_id=answer.switch,
                connection_id=answer.connection, request_kind=request_kind)
    info.update({name + "_reason": 0 if name in info else 6 for name in V2_ONLY})
    return info


def _poll_row(content):
    row = dict(content, request_kind=protocol.KINDS.index(content["request_kind"]))
    if "reply_status" in content:
        status = content["reply_status"]
        row["reply_status"] = protocol.STATUS.index(status)
        reason = {"complete": 0, "partial": 5, "timeout": 3, "reset": 4, "send_error": 2}[status]
        for name in ("first_reply_ns", "last_reply_ns"):
            row[name + "_reason"] = reason if row[name] is None else 0
    return row


def write(table, path):
    with path.open("xb") as output:
        pq.write_table(table, output, compression="zstd", compression_level=9)


def counters_table(recording, *, polls=None, parts=None):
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
        elif kind == frames.POLL_END and polls is not None:
            polls.append(_poll_row(content))
        elif kind == frames.PART and parts is not None:
            parts.append(_poll_row(content))
        elif kind == frames.PORTS:
            identity = _correlation(content, 1)
            for index, message in enumerate(content.messages):
                for port in openflow.ports(message):
                    ports.append(dict(at=content.received, switch=content.switch, connection=content.connection,
                                      requested=content.requested if hasattr(content, "meta") else None,
                                      **{name: identity.get(name) for name, _ in ANSWER_COLUMNS if name != "part_index"},
                                      part_index=index, **port))
        elif kind == frames.COUNTERS:
            identity = _correlation(content, 0)
            rules = [(i, rule) for i, message in enumerate(content.messages) for rule in openflow.rules([message])]
            for index, rule in rules or [(0, None)]:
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
                identity["part_index"] = index
                values += tuple(identity.get(name) for name, _ in ANSWER_COLUMNS)
                for name, value in zip(COUNTER_COLUMNS.names, values, strict=True):
                    columns[name].append(value)
            answer += 1
    return start, pa.table({name: pa.array(values, COUNTER_COLUMNS.field(name).type) for name, values in columns.items()}, COUNTER_COLUMNS), ports, decisions, lost


def samples(path, *, with_seq=False):
    """The answers of the switches in counters.parquet, as the features need them. This is all that somebody needs to calculate new ones."""
    names = ["answer", "switch", "connection", "requested", "received", "table", "priority", "kind", "port", "eth_src", "eth_dst", "ipv4_src", "ipv4_dst", "ip_proto", "packets", "bytes", "age"]
    current, rows, head, seq = None, [], None, None
    if with_seq:
        names.append("frame_seq")
    used = {openflow.FLOW, openflow.WIDE, openflow.UNMEASURED, openflow.LIMITED, openflow.DEFAULT, *FLAGS}
    for batch in pq.ParquetFile(path).iter_batches(columns=names):
        for number, switch, connection, requested, received, table, priority, kind, port, source_card, target_card, source, target, protocol, packets, size, age, *order in zip(
                *(batch.column(name).to_pylist() for name in names)):
            if number != current:
                if head:
                    result = Sample(*head, rows, counts(rows))
                    yield (seq, result) if with_seq else result
                seq = order[0] if with_seq else None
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
        result = Sample(*head, rows, counts(rows))
        yield (seq, result) if with_seq else result


def readings(ports):
    """ports: rows of ports.parquet. Yields the switch, the time and the counters of each answer, in the order of time."""
    for (at, switch), rows in groupby(sorted(ports, key=lambda row: (row["at"], row["switch"])), lambda row: (row["at"], row["switch"])):
        yield switch, at, {row["port"]: (row["rx_packets"], row["duration_sec"] + row["duration_nsec"] / 1e9) for row in rows}


def features(path, start, ports=()):
    """ports: rows of ports.parquet. Returns the windows, and for each answer when it was requested and received, the interval, and the connection attempts per port."""
    calculator, windows, answers = Calculator(), [], []
    calculator.start(start)
    # v2 must respect arrival order, even for equal clocks or a late port.
    # In v1 only the order of the recorded monotonic times was available.
    v2 = start.get("recording_version") == 2
    if v2:
        waiting = deque()
        for seq, group in groupby(sorted(ports, key=lambda row: row["frame_seq"]), key=lambda row: row["frame_seq"]):
            first, *rest = group
            values = {row["port"]: (row["rx_packets"], row["duration_sec"] + row["duration_nsec"] / 1e9)
                      for row in (first, *rest)}
            if len(values) != len(rest) + 1:
                raise ValueError("Duplicate port in one answer")
            waiting.append((seq, first["switch"], first["at"], values, first["connection_id"]))
        ordered = samples(path, with_seq=True)
    else:
        waiting = deque((at, switch, at, values) for switch, at, values in readings(ports))
        ordered = ((item.received, item) for item in samples(path))
    for position, sample in ordered:
        while waiting and waiting[0][0] <= position:
            calculator.ports_of(*waiting.popleft()[1:])
        if not sample.is_counting:
            continue
        measured = calculator.measure(sample)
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
    with open(path, "x", encoding="utf-8", newline="") as file:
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


def build(raw, folder, expected):
    from uuid import UUID
    raw = check_directory(raw)
    check_directory(folder.parent)
    if (raw.name != "raw" or folder.parent.name != "derived" or
            any(os.path.lexists(parent / "manifest.jsonl") for parent in folder.absolute().parents) or
            str(UUID(folder.name)) != folder.name or folder.absolute().is_relative_to(raw)):
        raise ValueError("Expected a separate, new derived/<UUID> directory")
    manifest.verify(raw, expected)
    context = archive.validate_raw(raw, os.environ["SYNGUARD_ATTEMPT_ID"])
    builder = versions.build_metadata(Path(__file__).resolve().parents[1])
    folder.mkdir(mode=0o700)
    exclusive_json(folder / "source.json", {"raw_manifest": expected, "build_id": folder.name,
                                              "recorded": versions.validate(context), "builder": builder})
    accepted = _tables(raw, folder)
    manifest.verify(raw, expected)
    return accepted


def _tables(raw, folder):
    run = json.loads((raw / "run.json").read_text(encoding="utf-8"))
    plan, net = run["plan"], NETWORKS[run["plan"]["network"]]
    end = run["begin"] + plan["seconds"]
    polls, parts = [], []
    start, counters, ports, decisions, lost = counters_table(raw / "recording.gz", polls=polls, parts=parts)
    identity = {"attempt_id": start["attempt_id"], "clock_id": start["clock_id"], "table_version": TABLE_VERSION,
                "telemetry_version": start["telemetry_version"], "request_kind": ",".join(protocol.KINDS),
                "reply_status": ",".join(protocol.STATUS)}
    write(pa.Table.from_pylist(polls, POLL_COLUMNS.with_metadata(identity)), folder / "polls.parquet")
    write(pa.Table.from_pylist(parts, PART_COLUMNS.with_metadata(identity)), folder / "poll_parts.parquet")
    counters = counters.replace_schema_metadata(identity)
    write(counters, folder / "counters.parquet")
    if ports:
        write(ports_table(ports).replace_schema_metadata(identity), folder / "ports.parquet")
    windows, answers = features(folder / "counters.parquet", start, ports)
    compared, different = differences(windows, raw / "features.csv.gz")
    attacks, links, clients = attacks_of(raw, run, net), read_csv(raw / "links.csv"), clients_table(raw, run)
    label_all(windows, answers, attacks, run, net, end - run["begin"], coverage.missing_packets(folder / "counters.parquet"))
    write(windows_table(windows), folder / "windows.parquet")
    attack_rows = labels_table(run, attacks, windows, answers, links)
    write_csv(folder / "labels.csv", attack_rows, ["attack", "kind", "tool", "group", "host", "switch", "port", "target_host", "target", "target_port", "sources", "size", "planned_start", "planned_seconds",
              "planned_rate", "peak_rate", "start", "end", "sent", "sent_rate", "seen", "extra", "usual_rate", "unseen_seconds", "counted", "in_windows", "windows", "is_alone"])
    write_csv(folder / "clients.csv", clients, ["job", "host", "profile", "server", "second", "asked", "answered", "bytes", "median_ms", "p95_ms", "expected"])
    write(pyarrow.csv.read_csv(raw / "links.csv"), folder / "links.parquet")
    write_decisions(folder / "decisions.csv", decisions, windows, ports)
    worker = json.loads((raw / "worker.json").read_text(encoding="utf-8"))
    log = (raw / "controller.log").read_text(encoding="utf-8", errors="replace")

    checks = [quality.check("recorded without an error", run["error"] or run["problems"] or "", "", not run["error"] and not run["problems"]),
              quality.check("the controller has worked without an error", log.count("[!]") + log.count("Traceback"), 0, "[!]" not in log and "Traceback" not in log,
                            "; ".join([line for line in log.splitlines() if "[!]" in line or "Error" in line][:5]))]
    checks += quality.answers(answers, run["begin"], end, net.switches)
    checks += [quality.check("live and recorded features are the same", len(different), 0, not different, f"{compared} values compared. {different[:3] if different else ''}"),
               quality.recording_loss(lost, worker, archive.read(raw / "producer.json"))]
    spans = [(attack.record.first - run["begin"], attack.record.last - run["begin"]) for attack in attacks if isinstance(attack, labels.Attack)]
    # A pause of the copies lasts ten seconds, so it can go on after the flood that has caused it
    checks += quality.unmeasured(windows, lambda offset: offset > 0 and not any(start <= offset <= end + 12 for start, end in spans))
    checks += quality.attack_rates(attack_rows) + quality.honest_answers(clients, is_quiet(run, attacks)) + quality.labels_and_counters(attack_rows)
    checks += quality.everybody_worked(plan["jobs"], clients, end - run["begin"])
    checks += quality.values(windows, schema.FEATURES, {"completed_share"})
    observation = diagnostics.summarize(raw, run, clients, output=folder)
    if observation is not None:
        checks.append(quality.check("service observations complete", len(observation["incomplete"]), 0,
                                    not observation["incomplete"], ", ".join(observation["incomplete"]), is_required=False))
    accepted = quality.is_accepted(checks)
    load = read_csv(raw / "load.csv")
    exclusive_json(folder / "session.json", {
        "attempt_id": run["attempt_id"], "versions_recorded": versions.validate(start),
        "clock_id": start["clock_id"], "start_mono_ns": start["start_mono_ns"], "start_utc_ns": start["start_utc_ns"],
        **({"observation_version": observation["version"], "elapsed_monotonic": observation["monotonic_seconds"],
            "crowd_rng": observation["crowd_rng"]} if observation is not None else {}),
        "session": plan["session"], "scenario": plan["scenario"], "seed": plan["seed"], "table_version": TABLE_VERSION, "feature_version": schema.FEATURE_VERSION,
        "feature_fingerprint": schema.fingerprint(), "commit": run["commit"], "code_was_changed": bool(run["is_changed"]), "clock_at_start": run["begin"], "started": run["started"], "ended": run["ended"],
        "mitigation": start["mitigation"], "telemetry": start["telemetry"], "policy": start["policy"], "plan": plan, "happened": run["happened"], "sessions_at_the_same_time": run["parallel"],
        "versions": run["versions"], "computer": run["computer"], "switch_settings": run.get("switch_settings", {}), "worker": worker, "processor_share": processor_share(load)})
    exclusive_json(folder / "quality_report.json", {"session": plan["session"], "accepted": accepted, "checks": checks})
    # Preserve the existing tabular interface without moving any source files.
    import shutil
    for source in [raw / "load.csv", *raw.glob("observation-*.csv")]:
        with source.open("rb") as src, (folder / source.name).open("xb") as dst:
            shutil.copyfileobj(src, dst)
    size = sum(path.stat().st_size for path in folder.iterdir() if path.is_file())
    failed = [one["check"] for one in checks if one["required"] and not one["passed"]]
    print(f"{'accepted' if accepted else 'REJECTED: ' + '; '.join(failed)}. {len(windows)} windows, {counters.num_rows} counters, {size / 2 ** 20:.1f} MB")
    return accepted


def processor_share(load):
    """How busy the whole computer was, from 0 to 1. One value per second."""
    values = [(float(row["at"]), float(row["cpu_busy"]), int(row["cpu_count"])) for row in load]
    shares = sorted((b[1] - a[1]) / (b[0] - a[0]) / a[2] for a, b in zip(values, values[1:]) if b[0] > a[0])
    return {"median": round(shares[len(shares) // 2], 3), "p95": round(shares[int(len(shares) * 0.95)], 3), "most": round(shares[-1], 3)} if shares else {}


if __name__ == "__main__":
    sys.exit(0 if build(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]) else 3)
