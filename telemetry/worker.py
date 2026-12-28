"""Records what the controller hands over, and calculates the features. A program of its own, so that neither the disk nor the
calculation can hold up the controller. feed.py starts it and ends it by closing its input.

recording.gz        the frames as they came, see frames.py
features.csv.gz     one row per window, in the order of schema.WINDOW_COLUMNS
worker.json         how many frames and rows there were, and how long everything took
"""
import argparse
from contextlib import ExitStack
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
from telemetry import frames, recording as protocol
from telemetry.archive_paths import check_directory, check_writer, exclusive_json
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
        self.version = start.get("recording_version", 1)
        self.connections = {}
        self.policy = policy_from(start["policy"] or {}, start.get("policy_name"))
        self.windows = Windows(lambda switch, port: self.policy.port(switch, port).kind)

    def rows(self, answer):
        from telemetry import openflow  # Late, because it needs OS-Ken. Whoever has the counters already does not need it.
        return self.rows_of(Sample(answer.switch, answer.connection, answer.requested, answer.received,
                                   *openflow.counters(openflow.rules(answer.messages))))

    def ports(self, answer):
        from telemetry import openflow
        ports = {}
        for message in answer.messages:
            for port in openflow.ports(message):
                if self.version == 2 and port["port"] in ports:
                    raise ValueError("Duplicate port in one answer")
                ports[port["port"]] = port["rx_packets"], port["duration_sec"] + port["duration_nsec"] / 1e9
        self.ports_of(answer.switch, answer.received, ports, answer.connection)

    def _connection(self, switch, connection):
        if self.version != 2:
            return  # Keep v1 replay semantics.
        previous = self.connections.setdefault(switch, connection)
        if previous == connection:
            return
        if connection < previous:
            raise ValueError("Old connection")
        self.connections[switch] = connection
        self.meter.last.pop(switch, None)
        w = self.windows
        for state in (w.since, w.last, w.untracked.readings, w.untracked.totals):
            state.pop(switch, None)
        w.histories = {key: value for key, value in w.histories.items() if key.switch != switch}
        w.homes = {key: value for key, value in w.homes.items() if value[0][0] != switch}
        w.refused = {key: value for key, value in w.refused.items() if key[0] != switch}

    def ports_of(self, switch, received, ports, connection=None):
        self._connection(switch, connection)
        self.windows.untracked.add_ports(switch, received, ports)

    def measure(self, sample):
        self._connection(sample.switch, sample.connection)
        return self.meter.read(sample)

    def rows_of(self, sample):
        return self.windows.add(self.measure(sample)) if sample.is_counting else []


class Output:
    """A compressed file that is on the disk up to the last flush, whatever happens to this program."""
    def __init__(self, path):
        # Only for the owner: it contains the addresses of the network
        check_directory(path.parent)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
        self.raw = os.fdopen(os.open(path, flags, 0o600), "wb")
        try:
            self.file = gzip.GzipFile(fileobj=self.raw, mode="wb", compresslevel=LEVEL, mtime=0)
        except BaseException:
            self.raw.close()
            raise

    def write(self, data):
        self.file.write(data)

    def flush(self):
        self.file.flush()
        self.raw.flush()

    def close(self):
        with self.raw:
            self.file.close()
            self.raw.flush()
            os.fsync(self.raw.fileno())


class Lines:
    """What the csv module writes to."""
    def __init__(self, output):
        self.output = output

    def write(self, text):
        self.output.write(text.encode())


def work(stream, folder, record, features, clock=time.monotonic):
    """Reads frames until the stream ends. Returns what happened."""
    if not (record or features):
        raise ValueError("No telemetry output selected")
    folder = check_writer(folder)
    attempt_id = os.environ["SYNGUARD_ATTEMPT_ID"]
    result = {"frames": 0, "persisted": 0, "write_errors": 0, "answers": 0, "rows": 0, "lost_frames": 0, "errors": 0, "stopped": "", "latest_seconds": 0.0, "mean_seconds": 0.0}
    # The exclusive summary also claims the writer slot across all output modes.
    with (folder / "worker.json").open("x", encoding="utf-8") as summary:
        try:
            with ExitStack() as files:
                recording = Output(folder / "recording.gz") if record else None
                if recording:
                    files.callback(recording.close)
                table = Output(folder / "features.csv.gz") if features else None
                if table:
                    files.callback(table.close)
                _consume(stream, folder, recording, table, clock, result)
            if recording and not result["stopped"]:
                # Count persistence only after the gzip footer and fsync succeeded.
                result["persisted"] = result["frames"]
        except Exception as error:
            if isinstance(error, OSError):
                result["write_errors"] += 1
            result["stopped"] = type(error).__name__
            raise
        finally:
            json.dump(result | usage(), summary, indent=1, allow_nan=False)
            summary.flush()
            os.fsync(summary.fileno())
    if recording and result["frames"] and not result["stopped"]:
        check_directory(folder)
        end = {"attempt_id": attempt_id, "frames": result["frames"]}
        if result.get("recording_version") == 2:
            end.update(persisted=result["persisted"], lost_frames=result["lost_frames"], write_errors=result["write_errors"])
        exclusive_json(folder / "telemetry.end.json", end)
    return result


def _consume(stream, folder, recording, table, clock, result):
    names = [column.name for column in WINDOW_COLUMNS]
    writer = csv.writer(Lines(table), lineterminator="\n") if table else None
    if writer:
        writer.writerow(names)
    calculator, decoder, checked = Calculator(), protocol.Decoder(), float("-inf")
    late = 0.0
    try:
        for kind, data in frames.read(stream, strict=True):
            now = clock()
            if now - checked > CHECK_SECONDS and not result["stopped"]:
                checked = now
                for output in filter(None, (recording, table)):
                    output.flush()
                if shutil.disk_usage(folder).free < LEAST_FREE_BYTES:
                    result["stopped"] = "The disk is almost full"
                    print("[!] The telemetry does not write any more: the disk is almost full", file=sys.stderr, flush=True)
            if recording and not result["stopped"]:
                recording.write(frames.HEAD.pack(kind, len(data)))
                recording.write(data)
            records = decoder.push(kind, data)
            if decoder.version == 1 or kind in (frames.START, frames.DATA):
                result["frames"] += 1
            for logical, content in records:
                if logical == frames.START:
                    result["recording_version"] = decoder.version
                    if decoder.version == 2 and content["attempt_id"] != os.environ["SYNGUARD_ATTEMPT_ID"]:
                        raise ValueError("Wrong recording attempt")
                    if writer:
                        calculator.start(content)
                elif logical == frames.LOST:
                    result["lost_frames"] += content["frames"]
                elif logical in (frames.PORTS, frames.COUNTERS):
                    if logical == frames.COUNTERS:
                        result["answers"] += 1
                    if not writer or result["stopped"]:
                        continue
                    try:
                        if logical == frames.PORTS:
                            calculator.ports(content)
                            continue
                        rows = calculator.rows(content)
                    except Exception as error:
                        result["errors"] += 1
                        print(f"[!] Unusable telemetry for switch {content.switch}: {type(error).__name__}: {error}",
                              file=sys.stderr, flush=True)
                        continue
                    writer.writerows([row[name] for name in names] for row in rows)
                    result["rows"] += len(rows)
                    seconds = clock() - content.received
                    late += seconds
                    result["latest_seconds"] = max(result["latest_seconds"], seconds)
        decoder.finish()
    finally:
        result["mean_seconds"] = late / max(1, result["answers"])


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
