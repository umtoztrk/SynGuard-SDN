"""The format of a recording: one frame after the other, each with its kind and its length. It holds the answers of the switches as
they were sent, so everything that can be calculated from them can also be calculated later.

A recording that ends in the middle, because the computer or the controller has stopped, can be read up to there."""
import gzip
import json
import struct
from typing import NamedTuple
import zlib

HEAD = struct.Struct("!BI")          # Kind and length
MOST_BYTES = 1 << 28                 # Of one frame. More than this is a broken file
START = 1     # JSON: versions, settings and the network policy of the controller, and the time on both clocks
COUNTERS = 2  # An answer with the counters of all rules
PORTS = 3     # An answer with the counters of all ports
EVENT = 4     # JSON: what the rules and the model of the controller have decided. Only for audits, never a label
LOST = 5      # JSON: how many frames had to be dropped here, because the worker was too slow
POLL = 6      # v2: one particular flow or port request
POLL_END = 7  # v2: complete, partial, timeout, reset or send_error
PART = 8      # v2: correlation header followed by one unmodified reply fragment
DATA = 9      # v2 envelope: uint64 sequence and one intact inner frame
END = 10      # v2: producer totals, required even if no data followed START
ANSWER = struct.Struct("!QIddH")     # Switch, connection, when it was requested and received, number of messages
SIZE = struct.Struct("!I")


class Answer(NamedTuple):
    switch: int
    connection: int
    requested: float
    received: float
    messages: list


def pack(kind, *parts):
    return b"".join((HEAD.pack(kind, sum(map(len, parts))), *parts))


def pack_json(kind, content):
    return pack(kind, json.dumps(content, ensure_ascii=False, separators=(",", ":")).encode())


def pack_answer(kind, answer):
    parts = [ANSWER.pack(answer.switch, answer.connection, answer.requested, answer.received, len(answer.messages))]
    for message in answer.messages:
        parts += SIZE.pack(len(message)), message
    return pack(kind, *parts)


def unpack(kind, data):
    """Returns the content of a frame: an Answer, or what was written as JSON."""
    if kind not in (COUNTERS, PORTS):
        return json.loads(data)
    switch, connection, requested, received, count = ANSWER.unpack_from(data)
    messages, at = [], ANSWER.size
    for _ in range(count):
        size, = SIZE.unpack_from(data, at)
        at += SIZE.size
        messages.append(data[at:at + size])
        at += size
    if at != len(data):
        raise ValueError("Broken frame")
    return Answer(switch, connection, requested, received, messages)


def read(stream, *, strict=False):
    """Yield complete frames. In strict mode only EOF between frames is valid."""
    while True:
        head = stream.read(HEAD.size)
        if len(head) < HEAD.size:
            if strict and head:
                raise EOFError("Incomplete frame header")
            return
        kind, size = HEAD.unpack(head)
        if size > MOST_BYTES:
            raise ValueError("Not a recording")
        data = stream.read(size)
        if len(data) < size:
            if strict:
                raise EOFError("Incomplete frame payload")
            return
        yield kind, data


def read_file(path):
    """Read old recordings or a complete v2 stream. Only v1 allows prefix recovery."""
    from telemetry.recording import Decoder
    decoder = Decoder()
    with gzip.open(path, "rb") as file:
        try:
            for kind, data in read(file, strict=True):
                yield from decoder.push(kind, data)
            decoder.finish()
        except (EOFError, zlib.error):
            if decoder.version == 2:
                raise
            return
