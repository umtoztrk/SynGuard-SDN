"""Raw v2 poll correlation, independent of the controller's decision snapshots.

The controller serializes the callbacks under stats_lock. Never hold it while
sending to a switch. Only keep metadata here, not the multipart payloads.
"""
from collections import deque
from dataclasses import dataclass
from itertools import count
import time

from limits import STATS_TIMEOUT_SECONDS


TIMEOUT_NS = STATS_TIMEOUT_SECONDS * 1_000_000_000
# Two requests per one-second tick, including both ends of the timeout.
MAX_PENDING = 2 * (STATS_TIMEOUT_SECONDS + 2)


@dataclass
class Pending:
    meta: dict
    last_activity_ns: int
    first_reply_ns: int = None
    parts: int = 0


class Connection:
    def __init__(self, switch, number, feed, polls):
        self.switch, self.number, self.feed, self.polls = switch, number, feed, polls
        self.pending = {}
        self.recent = deque(maxlen=2 * MAX_PENDING)
        self.closed = False

    def reserve(self, request):
        # A late duplicate cannot be distinguished from a fresh reply with
        # the same XID on the same connection. Skip recently used numbers.
        if request.xid in self.pending or request.xid in self.recent:
            used = set(self.pending).union(self.recent)
            # OS-Ken advances a u32 counter. Bound the retry even for an
            # allocator that keeps returning the same ID.
            for _ in range(len(used)):
                request.xid = None
                self.switch.set_xid(request)
                if request.xid not in used:
                    break
            else:
                while request.xid in used:
                    request.xid = (request.xid + 1) & 0xffffffff
        self.recent.append(request.xid)

    def request(self, request, kind, poll_id=None):
        if self.closed:
            return None
        if len(self.pending) >= MAX_PENDING:
            self._end(next(iter(self.pending)), "reset")
        now = time.monotonic_ns()
        meta = dict(switch_id=self.switch.id, connection_id=self.number,
                    poll_id=next(self.polls) if poll_id is None else poll_id,
                    xid=request.xid, request_kind=kind, requested_ns=now)
        self.pending[request.xid] = Pending(meta, now)
        self.feed.poll(meta)
        return meta

    def send_error(self, meta):
        current = self.pending.get(meta["xid"])
        if current and current.meta is meta:
            self._end(meta["xid"], "send_error")

    def reply(self, msg, kind, now):
        p = self.pending.get(msg.xid)
        if not p or kind != p.meta["request_kind"] or now < p.meta["requested_ns"]:
            return
        if now - p.last_activity_ns > TIMEOUT_NS:
            self._end(msg.xid, "partial" if p.parts else "timeout")
            return
        if not p.parts:
            p.first_reply_ns = now
        p.last_activity_ns = now
        self.feed.poll_part(p.meta, p.parts, msg.buf)
        p.parts += 1
        if not getattr(msg, "flags", 0) & self.switch.ofproto.OFPMPF_REPLY_MORE:
            self._end(msg.xid, "complete", now)

    def expire(self):
        now = time.monotonic_ns()
        for xid, p in list(self.pending.items()):
            if now - p.last_activity_ns > TIMEOUT_NS:
                self._end(xid, "partial" if p.parts else "timeout")

    def close(self):
        self.closed = True
        for xid in list(self.pending):
            self._end(xid, "reset")

    def _end(self, xid, status, last=None):
        p = self.pending.pop(xid)
        self.feed.poll_end(p.meta, p.first_reply_ns, last, p.parts, status)


class PollTrace:
    def __init__(self):
        self.connections = {}
        self.numbers, self.polls = count(1), count(1)
        self.closed = False

    def begin(self, switch, feed):
        if self.closed or not getattr(feed, "records_polls", False):
            return None
        connection = self.connections.get(switch.id)
        if connection is None or connection.switch is not switch:
            self.disconnect(switch.id)
            connection = Connection(switch, next(self.numbers), feed, self.polls)
            self.connections[switch.id] = connection
        connection.expire()
        return connection

    def reply(self, msg, kind, now):
        connection = self.connections.get(msg.datapath.id)
        if connection and connection.switch is msg.datapath:
            connection.reply(msg, kind, now)

    def expire(self, dpid):
        connection = self.connections.get(dpid)
        if connection:
            connection.expire()

    def disconnect(self, dpid):
        connection = self.connections.pop(dpid, None)
        if connection:
            connection.close()

    def finish(self):
        self.closed = True
        for dpid in list(self.connections):
            self.disconnect(dpid)
