"""Slow floods over UDP, tried on recordings. Nothing here runs in the controller, sends a packet or trains a model.

    python -m datalab.slow_floods datasets/preflight/* datasets/pilot/*

The present limits start at 16,500 small packets per second. This rule looks for less, with two signs that honest traffic does not show:
MANY    suddenly many more packets than usual to one target, small ones, and nobody answers them
CLOSED  the target says with ICMP that nobody listens at this port, and the sender goes on"""
import argparse
from collections import defaultdict, deque
from concurrent.futures import ProcessPoolExecutor
import csv
from dataclasses import dataclass
import json
import math
from pathlib import Path

ICMP, UDP = 1, 17
MANY, CLOSED = "many small packets that nobody answers", "the target refuses them"


@dataclass(frozen=True)
class Limits:
    many: float = 1000         # Packets per second above the usual rate. A slower conversation is never blamed for TCP flags either
    small: float = 512         # Average bytes of the packets that were added. Video and backups fill their packets
    closed: float = 500        # Packets per second that a target refuses
    refusals: float = 2        # More ICMP packets than this within the time below, beyond two for each ping of the sender
    outage: float = 3          # If a server fails, its clients ask again. So many times the questions that it has answered lately are no flood
    answered_seconds: float = 10  # Noted this fast. Forgotten as slowly as what is usual, because a failure can last
    hits: int = 2              # Measurements with a sign within this time. One alone can be a counter that was late
    within: float = 10
    usual_seconds: float = 120


@dataclass
class Window:
    """UDP from one port to one target, as one answer of the switch shows it."""
    rate: float = 0
    bytes: float = 0           # Per second
    answered: float = 0        # Packets per second that come back
    refusals: float = 0        # ICMP packets per second that come back
    pings: float = 0           # ICMP packets per second to the target


class Rule:
    """The answers of a switch have to come in the order in which they were received."""
    def __init__(self, limits=Limits()):
        self.limits = limits
        self.usual = {}                  # Per window: when it was measured last, its usual rate, bytes and unanswered packets, and what was answered lately
        self.signs = defaultdict(deque)  # Per window: when there was a sign
        self.icmp = defaultdict(deque)   # Per window: when, ICMP packets that came back, and those that did not ask for any

    def add(self, now, windows):
        """windows: per name. Yields the name, the reason and the unanswered packets per second of each flood."""
        limits = self.limits
        for name, window in windows.items():
            if not window.rate:
                continue
            last, rate, size, silent, answered = self.usual.get(name, (now, 0, 0, 0, 0))
            unanswered, icmp, signs = max(0, window.rate - window.answered), self.icmp[name], self.signs[name]
            icmp.append((now, window.refusals - 2 * window.pings))  # The answer to a ping can be counted one measurement later
            for notes in icmp, signs:
                while notes and notes[0][0] < now - limits.within:
                    notes.popleft()
            is_refused = sum(packets for _, packets in icmp) > limits.refusals
            sign = self._sign(window, unanswered, is_refused, rate, size, silent, answered)
            if sign is None:  # A flood must not become usual
                passed = min(max(now - last, 1), 30)
                part, fast = (1 - math.exp(-passed / seconds) for seconds in (limits.usual_seconds, limits.answered_seconds))
                rate, size, silent = (old + (new - old) * part for old, new in ((rate, window.rate), (size, window.bytes), (silent, unanswered)))
                more = min(window.rate, window.answered) - answered
                answered += more * (fast if more > 0 else part)
            self.usual[name] = now, rate, size, silent, answered
            if sign:
                signs.append((now, sign))
                if len(signs) >= limits.hits:
                    yield name, sign, unanswered

    def _sign(self, window, unanswered, is_refused, rate, size, silent, answered):
        limits = self.limits
        more, more_unanswered = window.rate - rate, unanswered - silent - limits.outage * answered
        if more >= limits.many and more_unanswered >= max(limits.many, more / 2) and (window.bytes - size) / more < limits.small:
            return MANY
        if is_refused and unanswered - limits.outage * answered >= max(limits.closed, window.rate / 2):
            return CLOSED
        return None


def windows_of(measured, is_entry):
    """measured: telemetry.counters.Measured. Returns the windows by switch, port and target."""
    flows = [flow for flow in measured.flows if not flow.is_history and not flow.is_wide]
    towards = defaultdict(float)
    for flow in flows:
        towards[flow.key[2:]] += flow.rate
    result, seen = defaultdict(Window), set()
    for flow in flows:
        _, _, source, target, protocol = flow.key
        if protocol != UDP or not is_entry(measured.switch, flow.port):
            continue
        name = measured.switch, flow.port, target
        window = result[name]
        window.rate += flow.rate
        window.bytes += flow.rate * flow.size
        if (name, source) not in seen:  # The same address can be at several network cards
            seen.add((name, source))
            window.answered += towards[target, source, UDP]
            window.refusals += towards[target, source, ICMP]
            window.pings += towards[source, target, ICMP]
    return result


def read(folder):
    """Returns the time and the windows of every answer, the attacks, and the detections of the controller at that time."""
    from datalab.build import samples
    from telemetry.counters import Meter
    run = json.loads((folder / "session.json").read_text(encoding="utf-8"))
    switches, begin, meter = run["policy"]["switches"], run["clock_at_start"], Meter()

    def is_entry(switch, port):
        kind = switches.get(str(switch), {}).get(str(port), "switch")
        return (kind["type"] if isinstance(kind, dict) else kind) != "switch"

    answers = [(sample.received - begin, windows_of(meter.read(sample), is_entry)) for sample in samples(folder / "counters.parquet") if sample.is_counting]
    rows = {}
    for name in ("labels.csv", "decisions.csv"):
        with open(folder / name, encoding="utf-8", newline="") as file:
            rows[name] = list(csv.DictReader(file))
    return answers, rows["labels.csv"], [float(row["at"]) - begin for row in rows["decisions.csv"]]


def check(answers, attacks, limits=Limits()):
    """Returns the first detection of each attack, and every one that no attack explains."""
    rule, found, wrong = Rule(limits), {}, []
    for now, windows in answers:
        for (switch, port, target), reason, rate in rule.add(now, windows):
            for attack in attacks:
                if (int(attack["switch"]), int(attack["port"]), attack["target"]) == (switch, port, target) and float(attack["start"]) - 0.5 <= now <= float(attack["end"]) + 3:
                    found.setdefault(attack["attack"], (round(now - float(attack["start"]), 1), reason, round(rate)))
                    break
            else:
                wrong.append((round(now, 1), switch, port, target, reason, round(rate)))
    return found, wrong


def _check(folder):
    answers, attacks, decisions = read(folder)
    return folder.name, attacks, len(decisions), check(answers, attacks)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("folders", nargs="+", type=Path)
    folders = [folder for folder in parser.parse_args().folders if (folder / "counters.parquet").exists()]
    total = count = errors = 0
    with ProcessPoolExecutor(8) as pool:
        for name, attacks, decisions, (found, wrong) in pool.map(_check, folders):
            print(f"{name}: {decisions} decisions of the controller, {len(wrong)} wrong detections of the rule {wrong[:3] or ''}")
            errors += len(wrong)
            for attack in {row["attack"]: row for row in attacks if row["group"] == "udp"}.values():
                count += 1
                total += attack["attack"] in found and found[attack["attack"]][0] <= 10
                print(f"    {attack['attack']} {attack['kind']}, {attack['planned_rate']} packets/s:", *found.get(attack["attack"], ("not found",)))
    print(f"UDP floods found within 10 seconds: {total} of {count}. Wrong detections: {errors}, in {len(folders)} recordings")


if __name__ == "__main__":
    main()
