"""The network of start.sh in the memory: seven switches with real rule tables, counters, meters and timeouts, eight
hosts, and the real controller. A simulated clock makes a minute pass in a second or two.

Packets travel in bursts: one Packet and how many of them. It does not know delays, loss or full links, so it proves what
the rules do, not how fast something is. The Mininet lab in docs/security/mininet measures that."""
from collections import Counter, defaultdict
import ipaddress
import os
from pathlib import Path
import random
import struct
import sys
import time
from types import SimpleNamespace
from typing import NamedTuple
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from os_ken.controller.handler import DEAD_DISPATCHER, MAIN_DISPATCHER
from os_ken.ofproto import ofproto_v1_3 as ofp, ofproto_v1_3_parser as parser
import requests

import fast_openflow
import sdn_controller
import switch_rules
from control_channel import SMALL_PACKET_BYTES, apply_limits

POLICY = Path(__file__).parent.parent / "policies" / "start-topology.json"
TCP, UDP, ICMP = 6, 17, 1
FIN, SYN, RST, ACK = 1, 2, 4, 16
ARP = 0x0806
PING, PONG = 8, 0  # In the field "flags", for ICMP
EVERYONE = "ff:ff:ff:ff:ff:ff"
# Where the hosts are connected, and the links between the switches, as in policies/start-topology.json
HOSTS = {1: (3, 1), 2: (3, 2), 3: (4, 1), 4: (4, 2), 5: (6, 1), 6: (6, 2), 7: (7, 1), 8: (7, 2)}
LINKS = {(1, 1): (2, 3), (1, 2): (5, 3), (2, 1): (3, 3), (2, 2): (4, 3), (5, 1): (6, 3), (5, 2): (7, 3)}
LINKS |= {there: here for here, there in LINKS.items()}
STEP = 0.1
LATENCY = 0.002  # So long a switch goes on asking the controller before a new rule works


def mac(n):
    return f"00:00:00:00:00:{n:02x}"


def ip(n):
    return f"10.0.0.{n}"


class Packet(NamedTuple):
    src: str
    dst: str
    src_ip: str
    dst_ip: str
    protocol: int = TCP
    flags: int = ACK
    size: int = 54
    kind: int = 0x0800

    def frame(self):
        def address(text, separator, base):
            return bytes(int(part, base) for part in text.split(separator))
        start = address(self.dst, ":", 16) + address(self.src, ":", 16) + struct.pack("!H", self.kind)
        if self.kind == 0x0800:
            return start + struct.pack("!BBHHHBBH", 0x45, 0, 40, 1, 0, 64, self.protocol, 0) + address(self.src_ip, ".", 10) \
                + address(self.dst_ip, ".", 10) + bytes(20)
        if self.kind == 0x0806:
            return start + struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1) + address(self.src, ":", 16) + address(self.src_ip, ".", 10) \
                + bytes(6) + address(self.dst_ip, ".", 10)
        return start + bytes(46)

    def fields(self, port):
        fields = {"in_port": port, "eth_type": self.kind, "eth_src": self.src, "eth_dst": self.dst}
        if self.kind == 0x0800:
            fields |= {"ipv4_src": self.src_ip, "ipv4_dst": self.dst_ip, "ip_proto": self.protocol}
            if self.protocol == TCP:
                fields["tcp_flags"] = self.flags
        return fields


def packet_of(data):
    def read(part, separator, form):
        return separator.join(form.format(byte) for byte in part)
    dst, src, kind = read(data[:6], ":", "{:02x}"), read(data[6:12], ":", "{:02x}"), struct.unpack("!H", data[12:14])[0]
    if kind == 0x0800:
        return Packet(src, dst, read(data[26:30], ".", "{}"), read(data[30:34], ".", "{}"), data[23], kind=kind)
    if kind == 0x0806:
        return Packet(src, dst, read(data[28:32], ".", "{}"), read(data[38:42], ".", "{}"), None, kind=kind)
    return Packet(src, dst, None, None, None, kind=kind)


def as_message(kind, body, xid=1, flags=0):
    """An answer of a switch (OFPMultipartReply) as it is sent."""
    return struct.pack("!BBHI", ofp.OFP_VERSION, ofp.OFPT_MULTIPART_REPLY, 16 + len(body), xid) + struct.pack("!HH4x", kind, flags) + body


def rule_as_bytes(rule):
    """rule: has the attributes of OFPFlowStats, with the match as a dictionary."""
    match = bytearray()
    fast_openflow.match(**rule.match).serialize(match, 0)
    return struct.pack(ofp.OFP_FLOW_STATS_0_PACK_STR, 48 + len(match), rule.table_id, rule.duration_sec, rule.duration_nsec, rule.priority, 0, 0, 0,
                       rule.cookie, rule.packet_count, rule.byte_count) + match


CONVERSATION = ("in_port", "eth_src", "eth_dst", "ipv4_src", "ipv4_dst", "ip_proto")


class Rule:
    def __init__(self, message):
        self.message, self.match = message, dict(message.match.items())
        self.installed = self.used = time.monotonic()
        self.packets = self.bytes = 0
        # One conversation. There can be thousands of them, so they are found through an index.
        self.is_exact = set(self.match) == {*CONVERSATION, "eth_type"}

    @property
    def index(self):
        return tuple(self.match[name] for name in CONVERSATION)

    def fits(self, fields):
        for name, wanted in self.match.items():
            value = fields.get(name)
            if isinstance(wanted, tuple):  # Value and mask
                if value is not None and isinstance(value, str):
                    value, *wanted = (int(ipaddress.IPv4Address(address)) if "." in address else int(address.replace(":", ""), 16) for address in (value, *wanted))
                if value is None or value & wanted[1] != wanted[0]:
                    return False
            elif value != wanted:
                return False
        return True


class Switch:
    """What the controller sees as a datapath."""
    def __init__(self, network, number, without=()):
        self.network, self.id, self.without = network, number, without
        self.ofproto, self.ofproto_parser = ofp, parser
        self.ports = {port: None for (switch, port) in [*LINKS, *HOSTS.values()] if switch == number}
        self.exact, self.rules = defaultdict(dict), defaultdict(list)
        self.meters = {}  # Per number: rate, tokens, time, dropped packets and bytes
        self.addresses = {}  # What the switch itself has learned, for packets that it forwards without the controller
        self.xid, self.is_connected = 0, True
        self.packet_ins = Counter()
        self.passed = defaultdict(Counter)  # Per port: packets and bytes in both directions

    def all_rules(self):
        return [rule for table in self.exact.values() for rule in table.values()] + [rule for table in self.rules.values() for rule in table]

    # ---- messages of the controller ----
    def set_xid(self, message):
        self.xid += 1
        message.set_xid(self.xid)

    def send_msg(self, message):
        if message.xid is None:
            self.set_xid(message)
        message.serialize()  # A wrong argument is noticed only here
        handler = {parser.OFPFlowMod: self.change, parser.OFPMeterMod: self.change_meter, parser.OFPPacketOut: self.send_packet,
                   parser.OFPBarrierRequest: lambda m: self.answer("_barrier_reply_handler", m), parser.OFPFlowStatsRequest: self.show_rules,
                   parser.OFPMeterStatsRequest: self.show_meters, parser.OFPPortStatsRequest: self.show_ports}[type(message)]
        handler(message)
        return True

    # Answers arrive later, as in reality
    def answer(self, handler, request, **content):
        if not self.is_connected:
            return
        message = SimpleNamespace(datapath=self, xid=request.xid, **content)
        self.network.later.append(lambda: getattr(self.network.controller, handler)(SimpleNamespace(msg=message)))

    def refuse(self, message, kind, code):
        self.answer("_error_handler", message, type=kind, code=code, data=bytes(message.buf[:64]))  # With the refused message

    def change(self, message):
        rule = Rule(message)
        if message.command == ofp.OFPFC_DELETE:
            for old in self.all_rules():
                if message.table_id in (ofp.OFPTT_ALL, old.message.table_id) and all(old.match.get(k) == v for k, v in rule.match.items()) \
                        and (old.message.cookie ^ message.cookie) & message.cookie_mask == 0 \
                        and (message.out_port == ofp.OFPP_ANY or message.out_port in self.outputs(old)):
                    self.remove(old, ofp.OFPRR_DELETE)
            return
        outputs = self.outputs(rule)
        if ofp.OFPP_NORMAL in outputs and "normal" in self.without:
            return self.refuse(message, ofp.OFPET_BAD_ACTION, ofp.OFPBAC_BAD_OUT_PORT)
        if "tcp_flags" in rule.match and ("flags" in self.without or "ends" in self.without and rule.match["tcp_flags"] == switch_rules.FIN
                                          or "other tcp" in self.without and rule.match["tcp_flags"] == switch_rules.OTHER_TCP) \
                or "all udp" in self.without and message.cookie == switch_rules.UDP_COOKIE:
            return self.refuse(message, ofp.OFPET_BAD_MATCH, ofp.OFPBMC_BAD_FIELD)
        meter = self.meter_of(rule)
        if meter is not None and meter not in self.meters:
            return self.refuse(message, ofp.OFPET_METER_MOD_FAILED, ofp.OFPMMFC_INVALID_METER)  # The answer of Open vSwitch
        old = self.find_same(rule)
        if old:
            if not message.flags & ofp.OFPFF_RESET_COUNTS:
                rule.packets, rule.bytes = old.packets, old.bytes
            self.remove(old, None)
        if rule.is_exact:
            self.exact[message.table_id][rule.index] = rule
        else:
            self.rules[message.table_id].append(rule)
            self.rules[message.table_id].sort(key=lambda r: -r.message.priority)
        return None

    def find_same(self, rule):
        table = rule.message.table_id
        if rule.is_exact:
            return self.exact[table].get(rule.index)
        return next((old for old in self.rules[table] if old.message.priority == rule.message.priority and old.match == rule.match), None)

    @staticmethod
    def outputs(rule):
        return [action.port for step in rule.message.instructions if isinstance(step, parser.OFPInstructionActions) for action in step.actions]

    @staticmethod
    def meter_of(rule):
        return next((step.meter_id for step in rule.message.instructions if isinstance(step, parser.OFPInstructionMeter)), None)

    def remove(self, rule, reason):
        table = rule.message.table_id
        if rule.is_exact:
            del self.exact[table][rule.index]
        else:
            self.rules[table].remove(rule)
        if reason is not None and rule.message.flags & ofp.OFPFF_SEND_FLOW_REM:
            self.answer("_flow_removed_handler", rule.message, cookie=rule.message.cookie, reason=reason, packet_count=rule.packets,
                        byte_count=rule.bytes)

    def change_meter(self, message):
        if "meters" in self.without:
            self.refuse(message, ofp.OFPET_METER_MOD_FAILED, ofp.OFPMMFC_OUT_OF_METERS)
        elif message.command == ofp.OFPMC_DELETE:
            for rule in self.all_rules() if self.meters.pop(message.meter_id, None) else ():
                if self.meter_of(rule) == message.meter_id:
                    self.remove(rule, ofp.OFPRR_DELETE)
        elif message.command == ofp.OFPMC_ADD and message.meter_id in self.meters:
            self.refuse(message, ofp.OFPET_METER_MOD_FAILED, ofp.OFPMMFC_METER_EXISTS)
        else:
            rate = message.bands[0].rate
            self.meters[message.meter_id] = [rate, message.bands[0].burst_size, time.monotonic(), 0, 0]

    def pass_meter(self, number, count, size):
        meter = self.meters[number]
        now = time.monotonic()
        tokens = min(meter[0], meter[1] + (now - meter[2]) * meter[0])
        passed = min(count, int(tokens))
        meter[1:] = [tokens - passed, now, meter[3] + count - passed, meter[4] + (count - passed) * size]
        return passed

    def show_rules(self, message):
        now = time.monotonic()
        body = [SimpleNamespace(table_id=rule.message.table_id, priority=rule.message.priority, cookie=rule.message.cookie, match=rule.match,
                                packet_count=rule.packets, byte_count=rule.bytes, duration_sec=int(now - rule.installed),
                                duration_nsec=int((now - rule.installed) % 1 * 1e9)) for rule in self.all_rules()]
        if self.network.controller.telemetry is None:
            return self.answer("_flow_stats_reply_handler", message, body=body, flags=0)
        size = 400  # A real switch splits its answer, because a message has 64 KB at most
        for at in range(0, max(len(body), 1), size):
            part, flags = body[at:at + size], ofp.OFPMPF_REPLY_MORE if at + size < len(body) else 0
            self.answer("_flow_stats_reply_handler", message, body=part, flags=flags, buf=as_message(ofp.OFPMP_FLOW, b"".join(map(rule_as_bytes, part)), message.xid, flags))

    def show_ports(self, message):
        body = b"".join(struct.pack(ofp.OFP_PORT_STATS_PACK_STR, port, *(self.passed[port][name] for name in ("rx", "tx", "rx_bytes", "tx_bytes")), *[0] * 10)
                        for port in self.ports)
        self.answer("_port_stats_reply_handler", message, buf=as_message(ofp.OFPMP_PORT_STATS, body, message.xid))

    def show_meters(self, message):
        self.answer("_meter_stats_handler", message, flags=0, body=[SimpleNamespace(meter_id=number, band_stats=[
            SimpleNamespace(packet_band_count=meter[3], byte_band_count=meter[4])]) for number, meter in self.meters.items()])

    def expire(self):
        now = time.monotonic()
        for rule in self.all_rules():
            message = rule.message
            if message.hard_timeout and now - rule.installed >= message.hard_timeout:
                self.remove(rule, ofp.OFPRR_HARD_TIMEOUT)
            elif message.idle_timeout and now - rule.used >= message.idle_timeout:
                self.remove(rule, ofp.OFPRR_IDLE_TIMEOUT)

    # ---- packets ----
    def find(self, table, fields):
        exact = self.exact[table].get(tuple(fields.get(name) for name in CONVERSATION)) if fields["eth_type"] == 0x0800 else None
        for rule in self.rules[table]:
            if exact and rule.message.priority < exact.message.priority:
                break
            if rule.fits(fields):
                return rule
        return exact

    def receive(self, port, packet, count):
        fields = packet.fields(port)
        self.passed[port].update(rx=count, rx_bytes=count * packet.size)
        while count > 0:
            path, meters, targets, table = [], [], [], 0
            while table is not None:
                rule = self.find(table, fields)
                if rule is None:
                    break
                path.append(rule)
                table = None
                for step in rule.message.instructions:
                    if isinstance(step, parser.OFPInstructionMeter):
                        meters.append(step.meter_id)
                    elif isinstance(step, parser.OFPInstructionGotoTable):
                        table = step.table_id
                    else:
                        targets += [action.port for action in step.actions]
            asks = ofp.OFPP_CONTROLLER in targets
            # Until a new rule works, the switch goes on with the old one
            now = min(count, max(1, int(count / STEP * LATENCY))) if asks else count
            count -= now
            for rule in path:  # Open vSwitch also counts the packets that a meter drops
                rule.packets, rule.bytes, rule.used = rule.packets + now, rule.bytes + now * packet.size, time.monotonic()
            for meter in meters:
                now = self.pass_meter(meter, now, packet.size)
            if now == 0:
                if asks:
                    return  # The meter lets nothing more through in this moment
                continue
            others = [target for target in targets if target != ofp.OFPP_CONTROLLER]
            if others:
                self.output(port, others, packet, now)
            if asks and self.is_connected:
                if ofp.OFPM_CONTROLLER in self.meters:  # Limits what the controller gets, but not what is forwarded
                    now = self.pass_meter(ofp.OFPM_CONTROLLER, now, packet.size)
                self.packet_ins[port] += now
                message = SimpleNamespace(datapath=self, match={"in_port": port}, data=packet.frame(), buffer_id=ofp.OFP_NO_BUFFER, cookie=path[-1].message.cookie)
                for _ in range(now):
                    self.network.controller._packet_in_handler(SimpleNamespace(msg=message))

    def send_packet(self, message):
        packet = packet_of(message.data)
        self.output(message.in_port, [action.port for action in message.actions], self.network.original(packet), 1)

    def output(self, in_port, targets, packet, count):
        for target in targets:
            if target == ofp.OFPP_NORMAL:
                if int(packet.src[:2], 16) & 1 == 0:
                    self.addresses[packet.src] = in_port
                target = self.addresses.get(packet.dst, ofp.OFPP_FLOOD)
            for port in [p for p in self.ports if target in (p, ofp.OFPP_FLOOD)]:
                if port != in_port:
                    self.passed[port].update(tx=count, tx_bytes=count * packet.size)
                    self.network.deliver((self.id, port), packet, count)


class Host:
    """A computer that answers like Linux: a listening server answers connection attempts with SYN/ACK, others with RST. It
    refuses every SYN/ACK that it has not asked for, also from a server that it is talking to, and it answers pings.

    is_raw: its attempts come from a tool such as hping3. Its system knows nothing about them and refuses all answers."""
    def __init__(self, network, number, listens=False):
        self.network, self.number, self.listens = network, number, listens
        self.mac, self.ip = mac(number), ip(number)
        self.received = Counter()  # Per packet
        self.opened = Counter()  # Per IP address: connection attempts without an answer yet
        self.is_raw = False

    def send(self, to, count=1, **change):
        packet = Packet(self.mac, mac(to), self.ip, ip(to))._replace(**change)
        if packet.kind == 0x0800 and packet.src_ip == self.ip and packet.protocol == TCP and packet.flags & (SYN | ACK) == SYN and not self.is_raw:
            self.opened[packet.dst_ip] += count
        self.network.send(self.number, packet, count)

    def receive(self, packet, count):
        self.received[packet] += count
        if packet.kind != 0x0800 or packet.dst_ip != self.ip:
            return
        answer = Packet(self.mac, self.network.owner_of(packet.src_ip) or packet.src, self.ip, packet.src_ip)
        if packet.protocol == ICMP and packet.flags == PING:  # Linux also answers one that was sent to everybody
            self.network.reactions.append((self.number, answer._replace(protocol=ICMP, flags=PONG, size=packet.size), count))
        if packet.dst != self.mac or packet.protocol != TCP or packet.flags & RST or not packet.flags & SYN:
            return
        if not packet.flags & ACK:
            self.network.reactions.append((self.number, answer._replace(flags=SYN | ACK if self.listens else RST), count))
            return
        expected = min(count, self.opened[packet.src_ip])
        self.opened[packet.src_ip] -= expected
        if count > expected:
            self.network.reactions.append((self.number, answer._replace(flags=RST), count - expected))


class Network:
    def __init__(self, test, policy=POLICY, without=(), settles=True, **settings):
        """test: the TestCase, to end the simulated clock with it."""
        self.time, self.test = 1000.0, test
        self.order, self.late, self.waiting = random.Random(1), 0, []  # late: seconds until the counters are evaluated
        self.is_mixed = True  # Who sends first is different in every step
        # Plain functions. A Mock would remember every call, and there are hundreds of thousands.
        for patch in (mock.patch.object(time, "monotonic", lambda: self.time), mock.patch("builtins.print", lambda *args, **options: None)):
            patch.start()
            test.addCleanup(patch.stop)
        self.later, self.reactions, self.sizes = [], [], {}
        self.settings = {"CONTROLLER_API_KEY": "c" * 48, "EVENT_STORE": "", **({"NETWORK_POLICY": str(policy)} if policy else {}), **settings}
        self.start_controller()
        self.events, self.health = {}, None
        self.backend_works, self.is_ai_down = True, False
        self.hosts = {number: Host(self, number, listens=number == 2) for number in HOSTS}
        self.switches = {number: Switch(self, number, without) for number in range(1, 8)}
        for switch in self.switches.values():
            self.connect(switch)
        if settles:  # Otherwise the answers of the switches are still on their way
            self.settle()

    def start_controller(self):
        with mock.patch.object(sdn_controller.hub, "spawn"), mock.patch.dict(os.environ, self.settings, clear=True):
            self.controller = sdn_controller.DDoSDetectionController()
        self.controller.ai_session = SimpleNamespace(post=self.ask_ai)
        self.controller.report_session = SimpleNamespace(post=self.dashboard)

    def restart_controller(self):
        """The switches keep their rules, and everything that the controller knew is gone."""
        self.later.clear()
        self.start_controller()
        for switch in self.switches.values():
            self.connect(switch)
        self.settle()

    @property
    def now(self):
        return self.time - 1000

    def connect(self, switch):
        switch.is_connected = True
        self.controller.switch_features_handler(SimpleNamespace(msg=SimpleNamespace(datapath=switch, n_tables=254)))
        self.controller._state_change_handler(SimpleNamespace(datapath=switch, state=MAIN_DISPATCHER))

    def disconnect(self, switch):
        switch.is_connected = False
        self.controller._state_change_handler(SimpleNamespace(datapath=switch, state=DEAD_DISPATCHER))

    def port_status(self, host, is_up):
        switch, port = HOSTS[host]
        self.controller._port_status_handler(SimpleNamespace(msg=SimpleNamespace(
            datapath=self.switches[switch], reason=ofp.OFPPR_MODIFY, desc=SimpleNamespace(port_no=port, state=0 if is_up else ofp.OFPPS_LINK_DOWN))))

    def ask_ai(self, *args, **options):
        if self.is_ai_down:
            raise requests.ConnectionError("refused")
        return self.model(*args, **options)

    # The same decisions as the real model, see test_the_model_decides_like_this_rule in test_ai_service.py
    @staticmethod
    def model(url, json, timeout, allow_redirects):
        decisions = []
        for flow in json["flows"]:
            rate, size = flow["features"]["Flow_Pkts_per_s"], flow["features"]["Pkt_Size_Avg"]
            is_attack, reason = apply_limits(rate, size < SMALL_PACKET_BYTES and rate > 16529)
            decisions.append({"action": "drop" if is_attack else "allow", "probability": 0.9 if is_attack else 0.1, "reason": reason})
        return SimpleNamespace(status_code=200, json=lambda: {"decisions": decisions})

    def dashboard(self, url, json, timeout, allow_redirects):
        self.health = json["controller"]
        if self.backend_works:
            self.events |= {event["event_id"]: event for event in json["events"]}
        return SimpleNamespace(status_code=200 if self.backend_works else 502)

    @staticmethod
    def owner_of(address):
        return next((mac(n) for n in HOSTS if ip(n) == address), None)

    # The controller sends back a packet without its flags and size, because the headers do not matter to it
    def original(self, packet):
        return self.sizes.get(packet[:5] + (packet.kind,), packet)

    def send(self, host, packet, count):
        self.sizes[packet[:5] + (packet.kind,)] = packet
        switch, port = HOSTS[host]
        self.switches[switch].receive(port, packet, count)

    def deliver(self, here, packet, count):
        if here in LINKS:
            switch, port = LINKS[here]
            self.switches[switch].receive(port, packet, count)
        else:
            self.hosts[next(number for number, place in HOSTS.items() if place == here)].receive(packet, count)

    def settle(self):
        while self.later:
            self.later.pop(0)()

    def measure(self):
        self.controller._request_all_stats()
        self.settle()
        while not self.controller.stats_queue.empty():
            self.waiting.append(self.controller.stats_queue.get())
        due = [answer for answer in self.waiting if self.time - answer[-1] >= self.late]
        self.waiting = [answer for answer in self.waiting if self.time - answer[-1] < self.late]
        self.order.shuffle(due)  # A real network has no fixed order
        for answer in due:
            self.controller.stats_queue.put(answer)
            self.controller._evaluate_next()
        self.settle()
        self.report()

    def report(self):
        self.controller.reports.put([])
        self.controller._store_reports()
        with mock.patch.object(sdn_controller.hub, "sleep"):
            self.controller._send_reports()

    def run(self, seconds, *traffic):
        """traffic: functions that are called ten times per second with the time since the start. They send packets."""
        start = self.now
        for step in range(round(seconds / STEP)):
            reactions, self.reactions = self.reactions, []
            for host, packet, count in reactions:
                self.send(host, packet, count)
            # Nobody is always the first to use what a limit lets through
            for send in self.order.sample(traffic, len(traffic)) if self.is_mixed else traffic:
                send(self.now - start)
            self.settle()
            self.time = round(self.time + STEP, 3)
            for switch in self.switches.values():
                switch.expire()
            self.settle()
            if step % 10 == 9:
                self.measure()

    def meet(self, *pairs):
        """The hosts find each other with ARP, as before every conversation."""
        for a, b in pairs or [(n, 2) for n in HOSTS if n != 2]:
            self.hosts[a].send(b, dst=EVERYONE, kind=0x0806, protocol=None)
            self.hosts[b].send(a, kind=0x0806, protocol=None)

    def arrived(self, host, **wanted):
        return sum(count for packet, count in self.hosts[host].received.items() if all(getattr(packet, name) == value for name, value in wanted.items()))

    def found(self, *names):
        """The incidents, as tuples of these fields."""
        return sorted({tuple(str(value) if isinstance(value, list) else value for value in map(event.get, names))
                       for event in self.events.values()}, key=str)

    def blocked(self):
        """What the rules drop or limit: network card, or port if the rule does not name one."""
        rules = [rule for switch in self.switches.values() for rule in switch.all_rules() if switch_rules.is_block(rule.message.cookie)]
        return {rule.match.get("eth_src") or rule.match["in_port"] for rule in rules}


def constant(host, to, rate, **change):
    """Traffic with the same rate all the time."""
    rest = [0.0]

    def send(_):
        rest[0] += rate * STEP
        count = int(rest[0])
        rest[0] -= count
        if count:
            host.send(to, count, **change)
    return send
