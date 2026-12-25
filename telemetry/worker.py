"""Records what the controller hands over, and calculates the features. A program of its own, so that neither the disk nor the
calculation can hold up the controller. feed.py starts it and ends it by closing its input.

recording.gz        the frames as they came, see frames.py
features.csv.gz     one row per window, in the order of schema.WINDOW_COLUMNS
worker.json         how many frames and rows there were, and how long everything took
"""
import argparse
import csv
import gzip
import json
import os
from pathlib import Path
import shutil
import signal
import sys
import time

from network_policy import policy_from
from telemetry import frames
from telemetry.counters import Meter, Sample
from telemetry.schema import WINDOW_COLUMNS
from telemetry.windows import Windows

LEAST_FREE_BYTES = 2 << 30     # Below this, nothing is written any more. A full disk would stop more than the telemetry
CHECK_SECONDS = 5
LEVEL = 1                      # Of the compression. Higher levels take several times as long and save little


class Calculator:
    """Frames in, rows out. Used by the worker, and by everything that reads a recording later."""
    def __init__(self):
        self.meter, self.windows, self.policy = Meter(), None, None

    def start(self, start):
        self.policy = policy_from(start["policy"] or {}, start.get("policy_name"))
        self.windows = Windows(lambda switch, port: self.policy.port(switch, port).kind)

    def rows(self, answer):
        from telemetry import openflow  # Late, because it needs OS-Ken. Whoever has the counters already does not need it.
        return self.rows_of(Sample(answer.switch, answer.connection, answer.requested, answer.received,
                                   *openflow.counters(openflow.rules(answer.messages))))

    def ports(self, answer):
        from telemetry import openflow
        self.ports_of(answer.switch, answer.received, {port["port"]: (port["rx_packets"], port["duration_sec"] + port["duration_nsec"] / 1e9)
                                                       for message in answer.messages for port in openflow.ports(message)})

    def ports_of(self, switch, received, ports):
        self.windows.untracked.add_ports(switch, received, ports)

    def rows_of(self, sample):
        return self.windows.add(self.meter.read(sample)) if sample.is_counting else []


class Output:
    """A compressed file that is on the disk up to the last flush, whatever happens to this program."""
    def __init__(self, path):
        # Only for the owner: it contains the addresses of the network
        self.raw = os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0), 0o600), "wb")
        self.file = gzip.GzipFile(fileobj=self.raw, mode="wb", compresslevel=LEVEL, mtime=0)

    def write(self, data):
        self.file.write(data)

    def flush(self):
        self.file.flush()
        self.raw.flush()

    def close(self):
        self.file.close()
        self.raw.close()


class Lines:
    """What the csv module writes to."""
    def __init__(self, output):
        self.output = output

    def write(self, text):
        self.output.write(text.encode())


def work(stream, folder, record, features, clock=time.monotonic):
    """Reads frames until the stream ends. Returns what happened."""
    recording = Output(folder / "recording.gz") if record else None
    table = Output(folder / "features.csv.gz") if features else None
    names = [column.name for column in WINDOW_COLUMNS]
    writer = csv.writer(Lines(table), lineterminator="\n") if table else None
    if writer:
        writer.writerow(names)
    calculator, checked = Calculator(), float("-inf")
    result = {"frames": 0, "answers": 0, "rows": 0, "lost_frames": 0, "errors": 0, "stopped": "", "latest_seconds": 0.0, "mean_seconds": 0.0}
    late = 0.0
    try:
        for kind, data in frames.read(stream):
            now = clock()
            if now - checked > CHECK_SECONDS and not result["stopped"]:
                checked = now
                for output in filter(None, (recording, table)):
                    output.flush()
                if shutil.disk_usage(folder).free < LEAST_FREE_BYTES:
                    result["stopped"] = "The disk is almost full"
                    print("[!] The telemetry does not write any more: the disk is almost full", file=sys.stderr, flush=True)
            result["frames"] += 1
            if recording and not result["stopped"]:
                recording.write(frames.HEAD.pack(kind, len(data)))
                recording.write(data)
            if kind == frames.LOST:
                result["lost_frames"] += json.loads(data)["frames"]
            if kind == frames.START and writer:
                calculator.start(json.loads(data))
            if kind == frames.PORTS and writer and not result["stopped"]:
                answer = frames.unpack(kind, data)
                try:
                    calculator.ports(answer)
                except Exception as e:
                    result["errors"] += 1
                    print(f"[!] The telemetry cannot use the ports of switch {answer.switch}: {type(e).__name__}: {e}", file=sys.stderr, flush=True)
            if kind != frames.COUNTERS:
                continue
            result["answers"] += 1
            if writer and not result["stopped"]:
                answer = frames.unpack(kind, data)
                try:
                    rows = calculator.rows(answer)
                except Exception as e:  # One broken answer must not end the recording
                    result["errors"] += 1
                    print(f"[!] The telemetry cannot use an answer of switch {answer.switch}: {type(e).__name__}: {e}", file=sys.stderr, flush=True)
                    continue
                writer.writerows([row[name] for name in names] for row in rows)
                result["rows"] += len(rows)
                seconds = clock() - answer.received
                late += seconds
                result["latest_seconds"] = max(result["latest_seconds"], seconds)
    finally:
        for output in filter(None, (recording, table)):
            output.close()
        result["mean_seconds"] = late / max(1, result["answers"])
        (folder / "worker.json").write_text(json.dumps(result | usage(), indent=1), encoding="utf-8")
    return result


def usage():
    """What this program has used so far."""
    result = {"cpu_seconds": round(time.process_time(), 2)}
    try:  # Not getrusage(): its maximum includes the controller, which this program was forked from
        with open("/proc/self/status", encoding="ascii") as file:
            result["most_memory_mb"] = next(round(int(line.split()[1]) / 1024, 1) for line in file if line.startswith("VmHWM"))
    except (OSError, StopIteration):  # Not Linux
        pass
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--folder", type=Path, required=True)
    parser.add_argument("--record", action="store_true")
    parser.add_argument("--features", action="store_true")
    options = parser.parse_args()
    signal.signal(signal.SIGINT, signal.SIG_IGN)  # Ctrl+C is meant for the controller. This program ends when its input ends
    if hasattr(os, "nice"):
        os.nice(5)  # The controller is more important
    work(sys.stdin.buffer, options.folder, options.record, options.features)


if __name__ == "__main__":
    main()
