"""The part of the telemetry inside the controller. It hands copies of what the switches have answered to worker.py, a program of its
own. It never waits: if the worker is too slow or gone, copies are dropped and counted, and the detection goes on as without it.

Off by default. TELEMETRY is a list of these parts, separated by commas:

counters   ask the switches for more: the counters of their ports, and how many TCP connections were accepted and finished
record     write all answers of the switches to a file, so that features can be calculated later
features   calculate the features while the controller runs, and write them to a file

TELEMETRY_FOLDER is where the files go. Recordings contain the addresses of the network, so keep them as safe as the incidents."""
from collections import deque
import os
from pathlib import Path
import subprocess
import sys
import threading
import time

from telemetry import frames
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
        self.waiting, self.waiting_bytes, self.lost, self.lost_ever = deque(), 0, 0, 0
        self.change, self.is_working, self.is_closing = threading.Condition(), False, False
        self.connections = {}  # Per switch: the connection and its number
        self.process = None
        outputs = [f"--{part}" for part in ("record", "features") if part in parts]
        if not outputs:
            return
        folder = Path(folder or Path(__file__).parent.parent / "controller_data" / "telemetry")
        folder.mkdir(parents=True, exist_ok=True)
        self.process = subprocess.Popen([sys.executable, "-m", "telemetry.worker", "--folder", str(folder), *outputs],
                                        cwd=Path(__file__).parent.parent, stdin=subprocess.PIPE)
        self.is_working = True
        self._put(frames.pack_json(frames.START, {
            "recording_version": RECORDING_VERSION, "feature_version": FEATURE_VERSION, "fingerprint": fingerprint(),
            "clock": time.monotonic(), "time": time.time(), "telemetry": sorted(parts), **describe}))
        self.thread = threading.Thread(target=self._send, name="telemetry", daemon=True)
        self.thread.start()

    def counters(self, datapath, messages, requested, received):
        self._hand_over(self._pack_answer, frames.COUNTERS, datapath, messages, requested, received)

    def ports(self, datapath, message, received):
        self._hand_over(self._pack_answer, frames.PORTS, datapath, [message], received, received)

    def event(self, event):
        """What the controller has decided. The state of an event changes later, so it is copied now."""
        self._hand_over(self._pack_event, event)

    def close(self, seconds=10):
        """Waits until everything is written."""
        with self.change:
            self.is_closing = True
            self.change.notify_all()
        if self.process:
            self.thread.join(seconds)
            try:
                self.process.wait(seconds)
            except subprocess.TimeoutExpired:
                self.process.kill()

    # Whatever goes wrong here, the caller must not notice it: it is the detection
    def _hand_over(self, pack, *content):
        if self.is_working:
            try:
                self._put(pack(*content))
            except Exception as e:
                self.is_working = False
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
        with self.change:
            if self.waiting_bytes + len(frame) > MOST_WAITING_BYTES:
                self.lost += 1
                self.lost_ever += 1
                return
            if self.lost:
                note, self.lost = frames.pack_json(frames.LOST, {"frames": self.lost}), 0
                self.waiting.append(note)
                self.waiting_bytes += len(note)
            self.waiting.append(frame)
            self.waiting_bytes += len(frame)
            self.change.notify()

    def _send(self):
        try:
            with self.process.stdin as pipe:
                while True:
                    with self.change:
                        while not self.waiting and not self.is_closing:
                            self.change.wait()
                        ready, self.waiting, self.waiting_bytes = self.waiting, deque(), 0
                    if not ready:
                        return
                    data = b"".join(ready)  # Outside, because the controller waits for the lock
                    pipe.write(data)  # Waits for the worker, but nobody else does
                    pipe.flush()
        except (OSError, ValueError) as e:
            self.say(f"[!] The telemetry has stopped: {type(e).__name__}. The detection is not affected.")
        finally:
            with self.change:
                self.is_working = False
                self.waiting.clear()
                self.waiting_bytes = 0
