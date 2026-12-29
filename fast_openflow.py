"""Replaces three slow parts of OS-Ken 5.0. The measurements are in docs/security/performance.

* OS-Ken turns every field of every rule into text again each second. With 4,000 rules on a switch, that took more than half
  of all the time of the controller, and new conversations had to wait for it. The same rules come back every second, so here
  each match is only read once.
* It wakes a thread for each message to a switch. Here the thread takes all messages that wait, in the same order.
* It asks the system twice for each message of a switch. Here it reads what is there at once."""
import contextlib
import struct
import threading
import time

import os_ken.base.app_manager  # First, because the next module needs it and imports it in a circle
from os_ken.controller import controller
from os_ken.ofproto import ofproto_v1_3 as ofp, ofproto_v1_3_parser as parser

HEAD = struct.Struct(ofp.OFP_FLOW_STATS_0_PACK_STR)
MAX_REMEMBERED = 50000  # Matches of each of two generations
GENERATION_SECONDS = 60  # A rule that still exists is read every second, so what nobody has needed for this long is gone


def read_mac(data):
    return data.hex(":")


def read_ip(data):
    return "%d.%d.%d.%d" % tuple(data)


def read_number(data):
    return int.from_bytes(data, "big")


def write_mac(value):
    return bytes.fromhex(value.replace(":", ""))


def write_ip(value):
    return bytes(map(int, value.split(".")))


# The first two bytes of a field are its class, then come 7 bits for the field and one that says whether it has a mask, and its size
KNOWN = ((0, "in_port", 4, read_number, None), (3, "eth_dst", 6, read_mac, write_mac), (4, "eth_src", 6, read_mac, write_mac),
         (5, "eth_type", 2, read_number, None), (10, "ip_proto", 1, read_number, None), (11, "ipv4_src", 4, read_ip, write_ip),
         (12, "ipv4_dst", 4, read_ip, write_ip))
FIELDS = {number: (name, read) for number, name, _, read, _ in KNOWN}
WRITERS = {name: (struct.pack("!HBB", ofp.OFPXMC_OPENFLOW_BASIC, number << 1, size), size, write) for number, name, size, _, write in KNOWN}
ORDER = {name: number for number, name, *_ in KNOWN}


def read_match(data):
    """data: the match as it was sent. Returns the fields as a dictionary, like OS-Ken names them."""
    kind, size = struct.unpack_from("!HH", data)
    fields, at = {}, 4
    while at < size:
        a_class, field, length = struct.unpack_from("!HBB", data, at)
        if a_class != ofp.OFPXMC_OPENFLOW_BASIC or field & 1 or field >> 1 not in FIELDS or kind != ofp.OFPMT_OXM:
            return dict(parser.OFPMatch.parser(data, 0).items())  # Rare, such as the rules that count TCP flags
        name, read = FIELDS[field >> 1]
        fields[name] = read(data[at + 4:at + 4 + length])
        at += 4 + length
    return fields


class Matches:
    """Remembers what has been read. What nobody has needed for a whole generation is forgotten."""
    def __init__(self, limit=MAX_REMEMBERED):
        self.limit, self.lock = limit, threading.Lock()  # Each switch has a thread of its own
        self.new, self.old, self.since = {}, {}, time.monotonic()

    def get(self, data):
        match = self.new.get(data)
        if match is None:
            match = self.old.get(data) or read_match(data)
            with self.lock:
                now = time.monotonic()
                if len(self.new) >= self.limit or now - self.since > GENERATION_SECONDS:
                    self.old, self.new, self.since = self.new, {}, now
                self.new[data] = match
        return match


class FlowCounters:
    """One rule in the answer of a switch. Has the attributes of OFPFlowStats that this controller needs, in a fifth of the memory."""
    __slots__ = ("length", "table_id", "duration_sec", "duration_nsec", "priority", "idle_timeout", "hard_timeout", "flags", "cookie",
                 "packet_count", "byte_count", "match")
    matches = Matches()

    @classmethod
    def parser(cls, buf, offset):
        rule = cls()
        (rule.length, rule.table_id, rule.duration_sec, rule.duration_nsec, rule.priority, rule.idle_timeout, rule.hard_timeout,
         rule.flags, rule.cookie, rule.packet_count, rule.byte_count) = HEAD.unpack_from(buf, offset)
        start = offset + HEAD.size
        size = int.from_bytes(buf[start + 2:start + 4], "big")
        if rule.length < HEAD.size + size or offset + rule.length > len(buf):
            raise struct.error("A rule is longer than its message")  # Like OS-Ken. Otherwise a length of zero would never end.
        rule.match = cls.matches.get(bytes(buf[start:start + (size + 7) // 8 * 8]))
        return rule


class BufferedSocket:
    """A socket that reads as much as there is, and hands it out in the small pieces that OS-Ken asks for."""
    SIZE = 1 << 16

    def __init__(self, inner):
        self.inner, self.data, self.at = inner, b"", 0

    def __getattr__(self, name):
        return getattr(self.inner, name)

    def recv(self, size):
        if self.at == len(self.data):
            self.data, self.at = self.inner.recv(self.SIZE), 0
        piece = self.data[self.at:self.at + size]
        self.at += len(piece)
        return piece


class Datapath(controller.Datapath):
    """The connection to a switch. Messages leave in the order of send(), whichever thread calls it."""
    MAX_WAITING_BYTES = 1 << 18  # Whoever sends more has to wait, as with the 16 messages of OS-Ken
    BYTES_AT_ONCE = 1 << 14

    def __init__(self, connection, address):
        self.outgoing, self.outgoing_size, self.is_closing = [], 0, False
        self.change = threading.Condition()
        super().__init__(BufferedSocket(connection), address)

    def send(self, buf, close_socket=False):
        with self.change:
            while self.outgoing_size > self.MAX_WAITING_BYTES and self.send_q:
                self.change.wait()
            if not self.send_q:  # OS-Ken uses this to tell whether the connection still works
                return False
            self.outgoing.append(buf)
            self.outgoing_size += len(buf)
            self.is_closing = self.is_closing or close_socket
            if len(self.outgoing) == 1:
                self.change.notify_all()
            return True

    def _send_loop(self):
        try:
            while True:
                with self.change:
                    while not self.outgoing and not self.is_closing:
                        self.change.wait()
                    # Not everything at once: the time limit of the socket is for the whole call, and a switch can be far away
                    count = size = 0
                    while count < len(self.outgoing) and size < self.BYTES_AT_ONCE:
                        size += len(self.outgoing[count])
                        count += 1
                    data, self.outgoing = b"".join(self.outgoing[:count]), self.outgoing[count:]
                    self.outgoing_size -= size
                    is_last = self.is_closing and not self.outgoing
                    self.change.notify_all()
                self.socket.sendall(data)
                if is_last:
                    break
        except OSError as e:  # Also if the switch does not take anything for too long
            controller.LOG.debug("The connection to %s has ended: %s", self.address, e)
        finally:
            with self.change:
                self.send_q, self.outgoing = None, []
                self.change.notify_all()
            self._close_write()

    # The thread that sends would wait for ever for a connection that is gone
    def _recv_loop(self):
        try:
            super()._recv_loop()
        finally:
            with self.change:
                self.is_closing = True
                self.change.notify_all()


def serve_switch(connection, address):
    with contextlib.closing(Datapath(connection, address)) as datapath:
        try:
            datapath.serve()
        except Exception:  # A broken message must only end this connection
            controller.LOG.error("Error in the connection of switch %s from %s", datapath.id, address)
            raise


def install():
    """From now on, OS-Ken uses this."""
    parser.OFPFlowStatsReply.cls_stats_body_cls = FlowCounters
    controller.datapath_connection_factory = serve_switch


class Match(parser.OFPMatch):
    def serialize(self, buf, offset):
        parts = []
        for name, value in self.items():
            head, size, write = WRITERS[name]
            data = write(value) if write else value.to_bytes(size, "big")
            if len(data) != size:
                raise ValueError(f"{value!r} is no value for {name}")
            parts += head, data
        data = b"".join(parts)
        self.length = 4 + len(data)
        buf[offset:] = struct.pack("!HH", ofp.OFPMT_OXM, self.length) + data + bytes(-self.length % 8)
        return len(buf) - offset


def match(**fields):
    """The same as OFPMatch(**fields), which converts every value four times until it is sent."""
    if not ORDER.keys() >= fields.keys() or any(isinstance(value, tuple) for value in fields.values()):
        return parser.OFPMatch(**fields)  # Rare: TCP flags and masks
    return Match(_ordered_fields=sorted(fields.items(), key=lambda field: ORDER[field[0]]))
