"""Streaming application observations. Also imported by traffic.py outside the package."""
import asyncio
from collections import OrderedDict
import csv
import time


CROWD_RNG = "crowd-v1"
FIELDS = ("job", "role", "user", "request", "sent_s", "deadline_s", "observed_s", "status",
          "requested_bytes", "received_bytes", "latency_ms", "answered")
GRACE = 1.0
MAX_MISSED = 2048  # More than ten seconds of the largest planned voice job.


class Observations:
    def __init__(self, file, begin, job):
        self.writer = csv.writer(file)
        self.writer.writerow(FIELDS)
        self.begin = begin
        self.job, self.role = job["id"], job["profile"]

    def record(self, user, request, sent, deadline, observed, status, requested, received, answered):
        latency = (observed - sent) * 1000 if status in ("ok", "late") else ""
        self.writer.writerow((self.job, self.role, user, request, sent - self.begin, deadline - self.begin,
                              observed - self.begin, status, requested, received, latency, int(answered)))


class ReplyWindow:
    """One ordered set of outstanding requests and one of recent misses, no per-packet timers.

    Keep the original log's sweep and final wait. A nominal deadline can fall between
    two sweeps, or after the final wait. Record the actual result separately.
    """
    def __init__(self, log, observations, patience, size):
        self.log, self.observations = log, observations
        self.patience, self.size = patience, size
        self.waiting, self.missed = OrderedDict(), OrderedDict()

    def sent(self, key, user, request, when):
        self.waiting[key] = user, request, when

    def send_error(self, key, now):
        user, request, sent = self.waiting.pop(key)
        self.log.add(sent)
        if self.observations:
            self.observations.record(user, request, sent, sent + self.patience, now, "error", self.size, 0, False)

    def _record(self, entry, now, answered=False, size=None):
        user, request, sent = entry
        deadline = sent + self.patience
        if size is None or (not answered and now >= deadline + GRACE):
            status = "cutoff" if now < deadline + GRACE else "unseen"
            now, size = min(now, deadline + GRACE), 0
        else:
            status = "ok" if now <= deadline else "late"
        if self.observations:
            self.observations.record(user, request, sent, deadline, now, status, self.size, size, answered)

    def reply(self, key, now, size, headers=0):
        entry = self.waiting.pop(key, None)
        answered = entry is not None
        if answered:
            self.log.add(entry[2], now - entry[2], size)
        else:
            entry = self.missed.pop(key, None)
        if entry is not None:
            self._record(entry, now, answered, size - headers)

    def sweep(self, now, final=False):
        while self.waiting:
            key, entry = next(iter(self.waiting.items()))
            if not final and now - entry[2] <= self.patience:
                break
            self.log.add(entry[2])
            if len(self.missed) == MAX_MISSED:
                self._record(self.missed.popitem(last=False)[1], now)
            self.missed[key] = self.waiting.pop(key)
        while self.missed:
            key, entry = next(iter(self.missed.items()))
            if now < entry[2] + self.patience + GRACE:
                break
            self._record(self.missed.pop(key), now)

    async def drain(self):
        await asyncio.sleep(1)  # Original last wait, including ping.
        self.sweep(time.monotonic(), final=True)
        if self.missed:
            last = next(reversed(self.missed.values()))[2]
            await asyncio.sleep(max(0, last + self.patience + GRACE - time.monotonic()))

    def close(self):
        now = time.monotonic()
        self.sweep(now, final=True)
        for entry in self.missed.values():
            self._record(entry, now)
        self.missed.clear()
