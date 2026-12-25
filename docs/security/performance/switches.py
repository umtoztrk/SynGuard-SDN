"""Measures how many new conversations per second the real controller handles. Seven switches in this process connect to
it over the local OpenFlow port, like those of start.sh. They keep the rules they get, and answer questions about their
counters. No packet leaves this computer.

switches.py <seconds> <conversations per second, 0: as many as possible> [conversations that wait at most]

Every conversation is a SYN packet from another address behind h4 to h2, over five switches with links between them. It is
done when the switch gets the packet back. Meanwhile h1 looks for h5 with ARP ten times per second, which shows how long
others have to wait. STEADY=<number> in the environment: so many honest conversations go on all the time at switch 7, where nobody else is, each
to another target (steady_rules.py of docs/research/stage-3b/analysis has to lie beside this file). Start the controller with policies/benchmark.json next to this file. See run.sh.
"""
import collections
import os
import selectors
import socket
import statistics
import struct
import sys
import time

SECONDS, RATE = float(sys.argv[1]), float(sys.argv[2])
WINDOW = int(sys.argv[3]) if len(sys.argv) > 3 else 64
IDLE_SECONDS = 30
STEADY = int(os.environ.get("STEADY", 0))
if STEADY:
    from steady_rules import Steady
HELLO, ERROR, ECHO, ECHO_REPLY, FEATURES, FEATURES_REPLY = 0, 1, 2, 3, 5, 6
PACKET_IN, PACKET_OUT, FLOW_MOD, MULTIPART, MULTIPART_REPLY, BARRIER, BARRIER_REPLY = 10, 13, 14, 18, 19, 20, 21
FORWARD = 3  # The table with a rule for each conversation
PORTS = {1: 2, 2: 3, 3: 3, 4: 3, 5: 3, 6: 3, 7: 3}
# How the packets of a host reach each switch
TOWARDS = {"h1": {3: 1, 2: 1, 4: 3, 1: 1, 5: 3, 6: 3, 7: 3}, "h2": {3: 2, 2: 1, 4: 3, 1: 1, 5: 3, 6: 3, 7: 3},
           "h4": {4: 2, 2: 2, 3: 3, 1: 1, 5: 3, 6: 3, 7: 3}, "h5": {6: 1, 5: 1, 7: 3, 1: 2, 2: 3, 3: 3, 4: 3}}


def mac(host):
    return bytes([0, 0, 0, 0, 0, int(host[1:])])


def arp(sender, target, question=True):
    return ((b"\xff" * 6 if question else mac(target)) + mac(sender) + struct.pack("!HHHBBH", 0x0806, 1, 0x0800, 6, 4, 1 if question else 2)
            + mac(sender) + bytes([10, 0, 0, int(sender[1:])]) + (bytes(6) if question else mac(target)) + bytes([10, 0, 0, int(target[1:])]) + bytes(18))


def syn(number):
    source = struct.pack("!I", (20 << 24) + number)
    return (mac("h2") + mac("h4") + b"\x08\x00" + struct.pack("!BBHHHBBH", 69, 0, 40, 1, 0, 64, 6, 0) + source + bytes([10, 0, 0, 2])
            + struct.pack("!HHIIBBHHH", 1234, 80, 1, 0, 80, 2, 512, 0, 0))


class Switch:
    def __init__(self, dpid):
        self.dpid, self.buffer, self.xid = dpid, bytearray(), 1
        self.rules = collections.OrderedDict()  # Match: the parts of an answer about its counters, and when it was installed
        self.received = collections.Counter()
        self.most_rules, self.reads, self.born = 0, [], time.monotonic() - 60
        self.steady = Steady((1, 2), STEADY, dpid << 16) if STEADY and dpid == 7 else None
        self.socket = socket.create_connection(("127.0.0.1", 6653), 10)
        self.socket.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.send(HELLO)

    def send(self, kind, body=b"", xid=None):
        if xid is None:
            xid = self.xid = self.xid + 1
        self.socket.sendall(struct.pack("!BBHI", 4, kind, 8 + len(body), xid) + body)

    def packet_in(self, port, packet):
        match = struct.pack("!HHII", 1, 12, 0x80000004, port) + bytes(4)
        self.send(PACKET_IN, struct.pack("!IHBBQ", 0xFFFFFFFF, len(packet), 0, FORWARD, 0x5D1) + match + b"\0\0" + packet)

    def read(self):
        data = self.socket.recv(1 << 18)
        if not data:
            raise SystemExit(f"The controller has closed the connection of switch {self.dpid}")
        self.buffer += data
        at = 0
        while len(self.buffer) - at >= 8:
            _, kind, size, xid = struct.unpack_from("!BBHI", self.buffer, at)
            if len(self.buffer) - at < size:
                break
            yield from self.handle(kind, xid, bytes(self.buffer[at + 8:at + size]))
            at += size
        del self.buffer[:at]

    # Yields the packets that the controller sends back
    def handle(self, kind, xid, body):
        self.received[kind] += 1
        if kind == ECHO:
            self.send(ECHO_REPLY, body, xid)
        elif kind == FEATURES:
            self.send(FEATURES_REPLY, struct.pack("!QIBBHII", self.dpid, 256, 254, 0, 0, 0x4F, 0), xid)
        elif kind == BARRIER:
            self.send(BARRIER_REPLY, xid=xid)
        elif kind == ERROR:
            raise SystemExit(f"The controller reports an error: {body!r}")
        elif kind == FLOW_MOD:
            self.change(body)
        elif kind == MULTIPART:
            what = struct.unpack_from("!H", body)[0]
            if what == 13:  # Description of the ports
                ports = b"".join(struct.pack("!I4x6s2x16sIIIIIIII", n, bytes([2, 0, 0, 0, self.dpid, n]), b"port%d" % n, 0, 4, 0, 0, 0, 0, 0, 0)
                                 for n in range(1, PORTS[self.dpid] + 1))
                self.send(MULTIPART_REPLY, struct.pack("!HH4x", 13, 0) + ports, xid)
            elif what == 1:
                self.show_rules(xid)
            else:
                self.send(MULTIPART_REPLY, struct.pack("!HH4x", what, 0) + (b"".join(self.steady.port_counters(time.monotonic() - self.born)) if self.steady and what == 4 else b""), xid)
        elif kind == PACKET_OUT:
            _, _, actions = struct.unpack_from("!IIH", body)
            yield body[16 + actions:]

    def change(self, body):
        cookie, _, table, command, idle, hard, priority, _, _, _, flags = struct.unpack_from("!QQBBHHHIIIH", body)
        size = struct.unpack_from("!H", body, 42)[0]
        end = 40 + (size + 7) // 8 * 8
        if command == 0 and table == FORWARD and idle:
            now = time.monotonic()
            rest = struct.pack("!HHHH4xQ", priority, idle, hard, flags, cookie), body[40:end] + body[end:]
            self.rules.pop(body[40:end], None)
            self.rules[body[40:end]] = (*rest, now)
            while self.rules:  # The oldest ones are idle, because each address sends only once
                first = next(iter(self.rules))
                if now - self.rules[first][2] <= IDLE_SECONDS:
                    break
                del self.rules[first]
            self.most_rules = max(self.most_rules, len(self.rules))

    def show_rules(self, xid):
        now, parts, size = time.monotonic(), [], 0
        self.reads.append(now)
        for entry in self.steady.entries(now - self.born) if self.steady else ():
            if size + len(entry) > 60000:
                self.send(MULTIPART_REPLY, struct.pack("!HH4x", 1, 1) + b"".join(parts), xid)
                parts, size = [], 0
            parts.append(entry)
            size += len(entry)
        for head, rest, since in self.rules.values():
            age = now - since
            entry = struct.pack("!HBxII", 56 + 8 - 8 + len(rest) - 8 + 0, FORWARD, int(age), int(age % 1 * 1e9))
            entry = struct.pack("!HBxII", 48 + len(rest), FORWARD, int(age), int(age % 1 * 1e9)) + head + struct.pack("!QQ", 1, 60) + rest
            if size + len(entry) > 60000:
                self.send(MULTIPART_REPLY, struct.pack("!HH4x", 1, 1) + b"".join(parts), xid)
                parts, size = [], 0
            parts.append(entry)
            size += len(entry)
        self.send(MULTIPART_REPLY, struct.pack("!HH4x", 1, 0) + b"".join(parts), xid)


switches = {dpid: Switch(dpid) for dpid in PORTS}
selector = selectors.DefaultSelector()
for switch in switches.values():
    selector.register(switch.socket, selectors.EVENT_READ, switch)


def serve(seconds, seen=lambda switch, packet: None):
    for key, _ in selector.select(seconds):
        for packet in key.data.read():
            seen(key.data, packet)


end = time.monotonic() + 3
while time.monotonic() < end:
    serve(0.1)
for host, ports in TOWARDS.items():  # Every switch learns where the hosts are, the one next to the host first
    for dpid, port in ports.items():
        switches[dpid].packet_in(port, arp(host, "h2" if host != "h2" else "h1"))
        serve(0.02)
end = time.monotonic() + 1
while time.monotonic() < end:
    serve(0.1)

sent, waiting, done, delays, questions, answers = 0, {}, 0, [], {}, []
per_second = collections.Counter()


def seen(switch, packet):
    global done
    now = time.monotonic()
    if packet[12:14] == b"\x08\x00" and switch.dpid == 4:
        started = waiting.pop(packet[26:30], None)
        if started is not None:
            done += 1
            delays.append(now - started)
            per_second[int(now - begin)] += 1
    elif packet[12:14] == b"\x08\x06" and switch.dpid == 3 and questions:
        answers.append(now - questions.popitem()[1])


begin = time.monotonic()
next_question = begin
while (now := time.monotonic()) - begin < SECONDS:
    if RATE:
        while sent < (now - begin) * RATE:
            waiting[struct.pack("!I", (20 << 24) + sent)] = time.monotonic()
            switches[4].packet_in(2, syn(sent))
            sent += 1
    else:
        while len(waiting) < WINDOW:
            waiting[struct.pack("!I", (20 << 24) + sent)] = time.monotonic()
            switches[4].packet_in(2, syn(sent))
            sent += 1
    if now >= next_question:
        next_question += 0.1
        questions["h1"] = now
        switches[3].packet_in(1, arp("h1", "h5", question=False))
    serve(0.002, seen)
elapsed = time.monotonic() - begin


def show(values):
    values = sorted(values)
    return f"{statistics.median(values) * 1000:.1f} ms, 99 %: {values[int(len(values) * 0.99)] * 1000:.1f} ms, most: {values[-1] * 1000:.1f} ms" if values else "none"


whole = [per_second[n] for n in range(1, int(elapsed))]
print(f"{sent} new conversations sent in {elapsed:.1f} s, {done} done: {done / elapsed:.0f} per second (slowest second {min(whole, default=0)}, fastest {max(whole, default=0)})")
print(f"time until one is done: {show(delays)}")
print(f"ARP of another host: {len(answers)} passed on, {show(answers)}")
gaps = [b - a for switch in switches.values() for a, b in zip(switch.reads, switch.reads[1:])]
print(f"counters read every {statistics.mean(gaps) if gaps else 0:.2f} s, at most {max(gaps, default=0):.2f} s, most rules on a switch: {max(s.most_rules for s in switches.values())}")
print(f"steady conversations: {STEADY}")
print(f"rules sent: {sum(s.received[FLOW_MOD] for s in switches.values())}")
