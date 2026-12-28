"""The part of the telemetry inside the controller. It hands copies of what the switches have answered to worker.py, a program of its
own. It never waits: if the worker is too slow or gone, copies are dropped and counted, and the detection goes on as without it.

Off by default. TELEMETRY is a list of these parts, separated by commas:

counters   ask the switches for more: the counters of their ports, and how many TCP connections were accepted and finished
record     write all answers of the switches to a file, so that features can be calculated later
features   calculate the features while the controller runs, and write them to a file

TELEMETRY_FOLDER must be the raw directory prepared for SYNGUARD_ATTEMPT_ID.
Recordings contain the addresses of the network, so keep them as safe as the incidents."""
from collections import deque
import json
import os
from pathlib import Path
from uuid import uuid4
import subprocess
import sys
import threading
import time

from telemetry import frames, recording
from telemetry.archive_paths import check_writer, exclusive_json
from telemetry.schema import FEATURE_VERSION, RECORDING_VERSION, fingerprint

PARTS = ("counters", "record", "features")
MOST_WAITING_BYTES = 1 << 26  # 64 MB. A full table on seven switches is 5 MB per second


def read_parts(text):
    parts = {part.strip() for part in (text or "").split(",")} - {""}
    if not parts <= set(PARTS):
        raise ValueError(f"TELEMETRY must be a list of: {', '.join(PARTS)}")
    return parts


class Feed:
    """describe: what the recording has to know about this controller. say: prints a message."""
    def __init__(self, parts, folder, describe, say):
        self.say, self.asks_for_more = say, "counters" in parts
        self.waiting, self.waiting_bytes = deque(), 0
        self.attempted = self.enqueued = self.lost_ever = self.queue_peak_bytes = 0
        self.records_polls = False
        self.end = None
        self.change, self.is_working, self.is_closing = threading.Condition(), False, False
        self.connections = {}  # Per switch: the connection and its number
        self.process = None
        outputs = [f"--{part}" for part in ("record", "features") if part in parts]
        if not outputs:
            return
        if not folder:
            raise OSError("Recording requires an allocated TELEMETRY_FOLDER")
        folder = Path(folder).absolute()
        try:
            check_writer(folder)
        except ValueError as error:
            # The controller catches OSError so it can continue protecting the network.
            raise OSError(str(error)) from error
        self.folder, self.attempt_id = folder, os.environ["SYNGUARD_ATTEMPT_ID"]
        context = {}
        if os.environ.get("SYNGUARD_DRAIN") == "1" or (folder / "provenance.json").is_file():
            from datalab import versions
            try:
                origin = json.loads((folder / "provenance.json").read_text(encoding="utf-8"))
                if origin["attempt_id"] != self.attempt_id:
                    raise ValueError("Recording reservation mismatch")
                context = versions.validate(origin)
            except (ValueError, KeyError, TypeError) as exc:
                raise OSError("Invalid recording provenance") from exc
        self.records_polls = True
        start = frames.pack_json(frames.START, {
            **describe, **context, "frame_seq": 1, "attempt_id": self.attempt_id,
            "recording_version": RECORDING_VERSION, "feature_version": FEATURE_VERSION, "fingerprint": fingerprint(),
            "clock_id": str(uuid4()), "start_mono_ns": time.monotonic_ns(), "start_utc_ns": time.time_ns(),
            "clock": time.monotonic(), "time": time.time(), "telemetry": sorted(parts)})
        if len(start) > MOST_WAITING_BYTES:
            raise OSError("Telemetry header exceeds queue capacity")
        self.process = subprocess.Popen([sys.executable, "-m", "telemetry.worker", "--folder", str(folder), *outputs],
                                        cwd=Path(__file__).parent.parent, stdin=subprocess.PIPE)
        self.is_working = True
        self._put(start)
        self.thread = threading.Thread(target=self._send, name="telemetry", daemon=True)
        self.thread.start()

    def poll(self, meta):
        self._hand_over(frames.pack_json, frames.POLL, meta)

    def poll_part(self, meta, index, message):
        self._hand_over(recording.pack_part, meta, index, message)

    def poll_end(self, meta, first_reply_ns, last_reply_ns, part_count, reply_status):
        self._hand_over(frames.pack_json, frames.POLL_END, dict(
            meta, first_reply_ns=first_reply_ns, last_reply_ns=last_reply_ns,
            part_count=part_count, reply_status=reply_status))

    def counters(self, datapath, messages, requested, received):
        self._hand_over(self._pack_answer, frames.COUNTERS, datapath, messages, requested, received)

    def ports(self, datapath, message, received):
        self._hand_over(self._pack_answer, frames.PORTS, datapath, [message], received, received)

    def event(self, event):
        """What the controller has decided. The state of an event changes later, so it is copied now."""
        self._hand_over(self._pack_event, event)

    def close(self, seconds=10):
        """Freeze on the shutdown thread only. No fsync, pipe wait or join in callbacks."""
        if not self.process:
            return
        with self.change:
            if self.is_closing:
                return
            self.is_closing = True
            self.end = dict(attempt_id=self.attempt_id, attempted=self.attempted, enqueued=self.enqueued,
                            dropped=self.lost_ever, last_seq=self.attempted, queue_peak_bytes=self.queue_peak_bytes)
            self.change.notify_all()
        try:
            deadline = time.monotonic() + seconds
            self.thread.join(seconds)
            try:
                self.process.wait(max(0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=2)
            self.thread.join(1)
        finally:
            # The worker may still be claiming its exclusive files at close().
            # Keep the independent totals even on an abnormal worker exit.
            exclusive_json(self.folder / "producer.json", self.end)

    def _hand_over(self, pack, *content):
        if self.is_closing or not self.records_polls and not self.is_working:
            return
        try:
            self._put(pack(*content) if self.is_working else None)
        except Exception as e:
            with self.change:
                if self.is_closing:
                    return
                self.is_working = False
                self.attempted += 1
                self.lost_ever += 1
            self.say(f"[!] The telemetry has stopped: {type(e).__name__}: {e}. The detection is not affected.")

    @staticmethod
    def _pack_event(event):
        return frames.pack_json(frames.EVENT, {"at": time.monotonic(), "id": event.id, "started": event.started, **event.as_report()})

    def _pack_answer(self, kind, datapath, messages, requested, received):
        connection, number = self.connections.get(datapath.id, (None, 0))
        if connection is not datapath:  # A new connection. The rules of the switch may be new as well
            number += 1
            self.connections[datapath.id] = datapath, number
        return frames.pack_answer(kind, frames.Answer(datapath.id, number, requested, received, messages))

    def _put(self, frame):
        # Sequence assignment and queue admission must be one atomic operation.
        # The writer generates LOST from gaps, including a trailing gap on close.
        with self.change:
            if self.is_closing:
                return
            self.attempted += 1
            size = (len(frame) if frame else 0) + (recording.ENVELOPE.size if self.attempted > 1 else 0)
            if not self.is_working or not frame or self.waiting_bytes + size > MOST_WAITING_BYTES:
                self.lost_ever += 1
                return
            self.waiting.append((self.attempted, frame))
            self.enqueued += 1
            self.waiting_bytes += size
            self.queue_peak_bytes = max(self.waiting_bytes, self.queue_peak_bytes)
            self.change.notify()

    @staticmethod
    def _gap(first, last):
        return frames.pack_json(frames.LOST, dict(first_seq=first, last_seq=last, frames=last - first + 1))

    def _send(self):
        following = 1
        try:
            with self.process.stdin as pipe:
                while True:
                    with self.change:
                        while not self.waiting and not self.is_closing:
                            self.change.wait()
                        ready, self.waiting, self.waiting_bytes = self.waiting, deque(), 0
                        end = self.end
                    batch = []
                    for seq, frame in ready:
                        if seq > following:
                            batch.append(self._gap(following, seq - 1))
                        if seq != 1:
                            batch.append(recording.envelope(seq, frame))
                        batch.append(frame)
                        following = seq + 1
                    if end is not None:
                        if following <= end["last_seq"]:
                            batch.append(self._gap(following, end["last_seq"]))
                        batch.append(frames.pack_json(frames.END, end))
                    pipe.write(b"".join(batch))
                    pipe.flush()
                    if end is not None:
                        return
        except (OSError, ValueError) as e:
            self.say(f"[!] The telemetry has stopped: {type(e).__name__}. The detection is not affected.")
        finally:
            with self.change:
                self.is_working = False
                self.waiting.clear()
                self.waiting_bytes = 0
