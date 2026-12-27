"""Timing of the port snapshot at the first actual model cross-check.

All calls run under the controller's stats lock. No wait for either reply.
Keep one incomplete round per switch and one diagnostic example globally.
Stale means an eligible decision exceeded its time budget, irrespective of
port arrival. Late means the port reply followed a timely decision. Rounds
without an observed eligible cross-check remain unmeasured.
"""
from collections import Counter
from dataclasses import dataclass


@dataclass
class Round:
    switch: object
    sequence: int
    xid: int
    requested: float
    port_xid: int = None
    sent: float = None
    flow: float = None
    port: float = None
    cutoff: float = None
    valid: bool = False
    samples: tuple = ()
    paired: float = None

    def pair(self, samples, now):
        # Snapshot tuples are replaced, never mutated. Count only complete histories.
        if self.cutoff is None and self.flow is not None and self.valid:
            self.samples = samples
            if len(samples) == 4:
                self.paired = now


class PollTiming:
    def __init__(self):
        self.active = {}
        self.total = 0
        self.counts = Counter()
        self.last = None

    def begin(self, switch, xid, requested):
        self.close(switch.id)
        self.total += 1
        self.active[switch.id] = Round(switch, self.total, xid, requested)

    def sent(self, switch, xid, port_xid, now):
        r = self.active.get(switch.id)
        if r and r.switch is switch and r.xid == xid:
            r.port_xid, r.sent = port_xid, now

    def flow(self, switch, xid, now, samples=()):
        r = self.active.get(switch.id)
        if r and r.switch is switch and r.xid == xid:
            r.flow = now
            r.pair(samples, now)

    def reply(self, switch, port_xid, now, valid, samples=(), processed=None):
        r = self.active.get(switch.id)
        if r and r.switch is switch and r.port_xid == port_xid:
            r.port, r.valid = now, valid
            r.pair(samples, processed if processed is not None else now)
            if r.cutoff is not None:
                self.close(switch.id, late=True)

    def decision(self, switch, received, now, *, stale=False):
        r = self.active.get(switch.id)
        if r and r.switch is switch and r.flow == received and r.cutoff is None:
            r.cutoff = now
            if stale or r.port is not None:
                self.close(switch.id, stale=stale)

    def close(self, dpid, late=False, stale=False):
        """Next request/disconnect ends the wait for a missing port reply."""
        r = self.active.pop(dpid, None)
        if r is None:
            return
        if r.cutoff is None or r.sent is None:
            outcome = "unmeasured"
        elif stale:
            outcome = "stale"
        elif r.port is None:
            outcome = "missing"
        elif not r.valid:
            outcome = "invalid"
        else:
            outcome = "late" if late else "ready"
        self.counts[outcome] += 1
        if outcome != "unmeasured":
            def ms(value):
                return None if value is None else round(1000 * (value - r.requested), 3)
            self.last = dict(sequence=r.sequence, switch=str(dpid), flow_xid=r.xid, port_xid=r.port_xid,
                             requested=r.requested, port_sent_ms=ms(r.sent), flow_ms=ms(r.flow),
                             port_ms=ms(r.port), paired_ms=ms(r.paired), cutoff_ms=ms(r.cutoff), outcome=outcome)

    def summary(self):
        return dict(total=self.total, pending=len(self.active), last=self.last,
                    **{k: self.counts[k] for k in ("ready", "late", "missing", "invalid", "stale", "unmeasured")})
