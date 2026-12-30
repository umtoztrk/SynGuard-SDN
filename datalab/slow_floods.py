"""Tries the rules of slow_floods.py on recordings. Sends no packet and trains no model.

    python -m datalab.slow_floods datasets/preflight/* datasets/pilot/*"""
import argparse
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
import csv
import json
from pathlib import Path
from typing import NamedTuple

from slow_floods import TCP, UDP, Attempts, AttemptLimits, Limits, Rule, back_of, windows_of

GRACE = 3  # Seconds after the end of an attack in which a detection still belongs to it


class Answer(NamedTuple):
    """What one answer of a switch shows at the ports where packets enter the network."""
    now: float
    switch: int
    windows: dict = {}   # UDP, see windows_of
    attempts: dict = {}  # Per port: connections per second that it opens, ends and refuses
    tcp: tuple = ()      # All flows
    udp: tuple = ()      # All flows
    others: dict = {}    # Per port: its other TCP packets per second. Empty in recordings of before 30 December 2026, which did not count them


def read(folder):
    """Returns the answers, the attacks, and how often the controller has decided something."""
    from datalab.build import samples
    from telemetry.counters import FINISHED, OTHER_TCP, RST, SYN, Meter
    run = json.loads((folder / "session.json").read_text(encoding="utf-8"))
    switches, begin, meter, answers = run["policy"]["switches"], run["clock_at_start"], Meter(), []

    def is_entry(switch, port):
        kind = switches.get(str(switch), {}).get(str(port), "switch")
        return (kind["type"] if isinstance(kind, dict) else kind) != "switch"

    for sample in samples(folder / "counters.parquet"):
        if not sample.is_counting:
            continue
        measured, switch = meter.read(sample), sample.switch
        flags = measured.flags
        attempts = {port: (flags.get((SYN, port), 0), ended, flags.get((RST, port), 0)) for (kind, port), ended in flags.items() if kind == FINISHED and is_entry(switch, port)}
        answers.append(Answer(sample.received - begin, switch, dict(windows_of(switch, measured.flows, lambda flow, switch=switch: is_entry(switch, flow.port))), attempts, tuple(flow for flow in measured.flows if flow.key[4] == TCP), tuple(flow for flow in measured.flows if flow.key[4] == UDP),
                              {port: rate for (kind, port), rate in flags.items() if kind == OTHER_TCP and is_entry(switch, port)}))
    rows = {}
    for name in ("labels.csv", "decisions.csv"):
        with open(folder / name, encoding="utf-8", newline="") as file:
            rows[name] = list(csv.DictReader(file))
    return answers, rows["labels.csv"], len(rows["decisions.csv"])


def detections(answers, limits=Limits(), attempt_limits=AttemptLimits()):
    """Yields the time, switch, port, group, target, sender and rate of everything that the two rules find."""
    udp, tcp = Rule(limits), Attempts(attempt_limits)
    for answer in answers:
        for (switch, port, target), _, rate, sender in udp.add(answer.now, answer.windows, back_of(answer.switch, answer.udp)):
            yield answer.now, switch, port, "udp", target, sender and sender.flow.key[2], rate
        for port, rate, flow, target in tcp.add(answer.now, answer.switch, answer.attempts, answer.tcp, answer.others):
            yield answer.now, answer.switch, port, "tcp", target, flow and flow.key[2], rate


def check(answers, attacks, **limits):
    """Returns the first detection of each attack at each of its ports, every one that no attack explains, and how often the target and
    the sender were named: right, wrong, forged (an address that the attacker has invented) or nobody."""
    found, wrong, names = {}, [], Counter()
    for now, switch, port, group, target, sender, rate in detections(answers, **limits):
        for attack in attacks:
            if attack["group"] == group and (int(attack["switch"]), int(attack["port"])) == (switch, port) and (group == "tcp" or attack["target"] == target) \
                    and float(attack["start"]) - 0.5 <= now <= float(attack["end"]) + GRACE:
                found.setdefault((attack["attack"], port), (round(now - float(attack["start"]), 1), round(rate)))
                names[group, "target", "nobody" if target is None else "right" if target == attack["target"] else "wrong"] += 1
                known = attack["sources"].split()  # With "and others" if the attacker has invented addresses
                names[group, "sender", "nobody" if sender is None else "right" if sender in known else "forged" if "others" in known else "wrong"] += 1
                break
        else:
            wrong.append((round(now, 1), switch, port, group, target, round(rate)))
    return found, wrong, names


def _check(folder):
    answers, attacks, decisions = read(folder)
    return folder.name, attacks, decisions, check(answers, attacks)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("folders", nargs="+", type=Path)
    folders = [folder for folder in parser.parse_args().folders if (folder / "counters.parquet").exists()]
    total, errors, names = Counter(), 0, Counter()
    with ProcessPoolExecutor(8) as pool:
        for name, attacks, decisions, (found, wrong, named) in pool.map(_check, folders):
            print(f"{name}: {decisions} decisions of the controller, {len(wrong)} wrong detections of the rules {wrong[:3] or ''}")
            errors += len(wrong)
            names += named
            for attack in {row["attack"]: row for row in attacks}.values():
                first = min((value for (which, _), value in found.items() if which == attack["attack"]), default=None)
                total[attack["group"], first is not None and first[0] <= 10] += 1
                print(f"    {attack['attack']} {attack['group']} {attack['kind']}, {attack['planned_rate']} packets/s:",
                      f"{first[0]} s, {first[1]} per second" if first else "not found")
    for group in sorted({group for group, _ in total}):
        print(f"{group}: {total[group, True]} of {total[group, True] + total[group, False]} found within 10 seconds")
    print(f"Wrong detections: {errors}, in {len(folders)} recordings. Named:", dict(sorted(names.items())))


if __name__ == "__main__":
    main()
