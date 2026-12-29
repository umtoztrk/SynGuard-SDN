"""Versioned stream decoding shared by the writer, archive admission and replay.

START has sequence 1. An attempt to enqueue a DATA frame consumes one number.
LOST describes gaps, END closes the stream. Neither control consumes a number.
After a gap only structural evidence is trustworthy: preserve and count the
remaining records but never construct a counter sample across the gap.
"""
import json
import struct
from typing import NamedTuple

from telemetry import frames

ENVELOPE = struct.Struct("!BIQ")
SEQ = struct.Struct("!Q")
PART_HEADER = struct.Struct("!QQQIBI")  # switch, incarnation, poll, xid, request kind, zero-based index
OFP_HEADER = struct.Struct("!BBHIHH4x")
KINDS = ("flow", "port")
STATUS = ("complete", "partial", "timeout", "reset", "send_error")
MAX_PENDING = 4096
MAX_BUFFERED = 128 << 20


class Answer(NamedTuple):
    switch: int
    connection: int
    requested: float
    received: float
    messages: list
    meta: dict


def number(value, bits=64, *, positive=False):
    if type(value) is not int or not int(positive) <= value < 1 << bits:
        raise ValueError("Expected unsigned recording field")
    return value


def envelope(seq, frame):
    """Prefix an already packed frame, without copying the payload under the queue lock."""
    length = SEQ.size + len(frame)
    if length > frames.MOST_BYTES:
        raise ValueError("Oversized telemetry frame")
    return ENVELOPE.pack(frames.DATA, length, seq)


def unwrap(data):
    if len(data) < SEQ.size + frames.HEAD.size:
        raise ValueError("Short data envelope")
    seq, = SEQ.unpack_from(data)
    kind, length = frames.HEAD.unpack_from(data, SEQ.size)
    start = SEQ.size + frames.HEAD.size
    if len(data) != start + length:
        raise ValueError("Bad inner frame length")
    return seq, kind, data[start:]


def key(meta):
    return (number(meta["switch_id"]), number(meta["connection_id"], positive=True),
            number(meta["poll_id"], positive=True), number(meta["xid"], 32), KINDS.index(meta["request_kind"]))


def pack_part(meta, index, message):
    return frames.pack(frames.PART, PART_HEADER.pack(*key(meta), index), message)


class Polls:
    """Retain only pending replies. A fragment by itself is never a sample."""
    def __init__(self):
        self.pending = {}
        self.latest = {}
        self.generations = {}
        self.buffered = 0

    def begin(self, meta):
        k = key(meta)
        switch, generation, poll, xid, kind = k
        number(meta["requested_ns"])
        # Per-kind watermarks allow the two requests to arrive in either order.
        if len(self.pending) >= MAX_PENDING or k in self.pending:
            raise ValueError("Duplicate or excessive pending polls")
        last = self.latest.get((switch, kind))
        if last and (generation < last[0] or (generation == last[0] and poll <= last[1])):
            raise ValueError("Stale poll")
        previous = self.generations.get(switch)
        if previous is not None and previous != generation:
            if previous > generation or any(old[0] == switch for old in self.pending):
                raise ValueError("Stale connection or missing connection reset")
        self.generations[switch] = generation
        if any(old[:2] == k[:2] and old[3] == xid for old in self.pending):
            raise ValueError("Reused outstanding transaction")
        self.latest[switch, kind] = generation, poll
        self.pending[k] = meta, []

    def part(self, data, seq):
        if len(data) < PART_HEADER.size + OFP_HEADER.size:
            raise ValueError("Short reply fragment")
        *identity, index = PART_HEADER.unpack_from(data)
        k = tuple(identity)
        if k not in self.pending:
            raise ValueError("Orphan reply fragment")
        meta, messages = self.pending[k]
        if index != len(messages):
            raise ValueError("Out of order reply fragment")
        message = data[PART_HEADER.size:]
        version, reply, length, xid, kind, flags = OFP_HEADER.unpack_from(message)
        # OpenFlow 1.3 multipart reply, OFPMP_FLOW or OFPMP_PORT_STATS.
        if (version != 4 or reply != 19 or length != len(message) or xid != k[3]
                or kind != (1, 4)[k[4]] or flags & ~1):
            raise ValueError("Reply does not match its request")
        if k[4] == 1 and (length - OFP_HEADER.size) % 112:
            raise ValueError("Truncated port counters")
        if messages and not OFP_HEADER.unpack_from(messages[-1])[-1] & 1:
            raise ValueError("Reply after final fragment")
        self.buffered += len(message)
        if self.buffered > MAX_BUFFERED:
            raise ValueError("Too much incomplete telemetry")
        messages.append(message)
        return dict(meta, frame_seq=seq, part_index=index)

    def finish(self, end, seq):
        k = key(end)
        if k not in self.pending:
            raise ValueError("Unmatched poll end")
        meta, messages = self.pending.pop(k)
        self.buffered -= sum(map(len, messages))
        requested = number(end["requested_ns"])
        status, first, last = end["reply_status"], end["first_reply_ns"], end["last_reply_ns"]
        if (requested != meta["requested_ns"] or status not in STATUS
                or number(end["part_count"], 32) != len(messages)):
            raise ValueError("Inconsistent poll end")
        if (first is None) != (not messages) or (first is not None and number(first) < requested):
            raise ValueError("Invalid first reply time")
        complete = status == "complete"
        if (complete != (last is not None) or (complete and (not messages or number(last) < first))
                or (complete and len(messages) == 1 and first != last)
                or (status == "partial" and not messages) or (status == "timeout" and messages)
                or (messages and bool(OFP_HEADER.unpack_from(messages[-1])[-1] & 1) == complete)):
            raise ValueError("Invalid completion status or time")
        row = dict(end, frame_seq=seq, poll_seq=meta["frame_seq"])
        if not complete:
            return row, None
        return row, Answer(k[0], k[1], requested / 1e9, last / 1e9, messages, row)


class Decoder:
    """One state per stream. The legacy path remains available for historical analysis."""
    def __init__(self):
        self.version = None
        self.start = self.end = None
        self.seq = self.dropped = self.delivered = 0
        self.polls = Polls()

    def push(self, kind, data):
        if self.end is not None:
            raise ValueError("Frame after END")
        if kind == frames.START:
            if self.version is not None:
                raise ValueError("Duplicate START")
            self.start = json.loads(data)
            self.version = number(self.start.get("recording_version", 1))
            if self.version not in (1, 2):
                raise ValueError("Unsupported telemetry version")
            if "telemetry_version" in self.start:
                from datalab import versions
                if self.version != 2 or versions.validate(self.start)["telemetry_version"] != str(self.version):
                    raise ValueError("Inconsistent telemetry version")
            if self.version == 2:
                if number(self.start["frame_seq"]) != 1 or not self.start["attempt_id"]:
                    raise ValueError("Invalid START")
                self.seq = self.delivered = 1
            return [(kind, self.start)]
        if self.version is None:
            # Legacy prefix recovery can start with an answer. Archive admission
            # separately requires a versioned START and an independent producer.
            self.version = 1
        if self.version == 1:
            if kind not in (frames.COUNTERS, frames.PORTS, frames.LOST, frames.EVENT):
                raise ValueError("Unknown v1 frame")
            return [(kind, frames.unpack(kind, data))]
        if kind == frames.LOST:
            note = json.loads(data)
            lost = number(note["frames"], positive=True)
            if number(note["first_seq"]) != self.seq + 1 or number(note["last_seq"]) != self.seq + lost:
                raise ValueError("Unaccounted or repeated gap")
            self.seq += lost
            self.dropped += lost
            self.polls = Polls()
            return [(kind, note)]
        if kind == frames.END:
            end = json.loads(data)
            if self.polls.pending or end["attempt_id"] != self.start["attempt_id"]:
                raise ValueError("Unfinished or mismatched recording")
            for field, expected in (("attempted", self.seq), ("last_seq", self.seq),
                                    ("enqueued", self.delivered), ("dropped", self.dropped)):
                if number(end[field]) != expected:
                    raise ValueError(f"Producer {field} mismatch")
            number(end["queue_peak_bytes"])
            self.end = end
            return [(kind, end)]
        if kind != frames.DATA:
            raise ValueError("Unsequenced v2 data")
        seq, logical, payload = unwrap(data)
        if seq != self.seq + 1:
            raise ValueError("Missing, duplicate or reordered frame")
        self.seq = seq
        self.delivered += 1
        if self.dropped:
            return []
        if logical == frames.PART:
            return [(logical, self.polls.part(payload, seq))]
        if logical not in (frames.POLL, frames.POLL_END, frames.EVENT):
            raise ValueError("Unknown v2 payload")
        meta = json.loads(payload)
        meta["frame_seq"] = seq
        if logical == frames.POLL:
            self.polls.begin(meta)
        elif logical == frames.POLL_END:
            row, answer = self.polls.finish(meta, seq)
            records = [(logical, row)]
            if answer is not None:
                records.append((frames.PORTS if row["request_kind"] == "port" else frames.COUNTERS, answer))
            return records
        return [(logical, meta)]

    def finish(self):
        if self.version == 2 and self.end is None:
            raise ValueError("Missing producer END")
