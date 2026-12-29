"""Tries the rule of slow_floods.py on recordings. Sends no packet and trains no model.

    python -m datalab.slow_floods datasets/preflight/* datasets/pilot/*"""
import argparse
from concurrent.futures import ProcessPoolExecutor
import csv
import json
from pathlib import Path

from slow_floods import Limits, Rule, windows_of


def read(folder):
    """Returns the time and the windows of every answer, the attacks, and when the controller has decided something."""
    from datalab.build import samples
    from telemetry.counters import Meter
    run = json.loads((folder / "session.json").read_text(encoding="utf-8"))
    switches, begin, meter = run["policy"]["switches"], run["clock_at_start"], Meter()

    def enters(switch, flow):
        kind = switches.get(str(switch), {}).get(str(flow.port), "switch")
        return (kind["type"] if isinstance(kind, dict) else kind) != "switch"

    answers = []
    for sample in samples(folder / "counters.parquet"):
        if sample.is_counting:
            windows = windows_of(sample.switch, meter.read(sample).flows, lambda flow, switch=sample.switch: enters(switch, flow))
            for window in windows.values():
                window.strongest = None  # Only the controller names somebody
            answers.append((sample.received - begin, dict(windows)))
    rows = {}
    for name in ("labels.csv", "decisions.csv"):
        with open(folder / name, encoding="utf-8", newline="") as file:
            rows[name] = list(csv.DictReader(file))
    return answers, rows["labels.csv"], [float(row["at"]) - begin for row in rows["decisions.csv"]]


def check(answers, attacks, limits=Limits()):
    """Returns the first detection of each attack, and every one that no attack explains."""
    rule, found, wrong = Rule(limits), {}, []
    for now, windows in answers:
        for (switch, port, target), sign, rate in rule.add(now, windows):
            for attack in attacks:
                if (int(attack["switch"]), int(attack["port"]), attack["target"]) == (switch, port, target) and float(attack["start"]) - 0.5 <= now <= float(attack["end"]) + 3:
                    found.setdefault(attack["attack"], (round(now - float(attack["start"]), 1), sign, round(rate)))
                    break
            else:
                wrong.append((round(now, 1), switch, port, target, sign, round(rate)))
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
