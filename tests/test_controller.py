"""Tests the controller's logic with fake switches. No network and no Mininet needed."""
import itertools
import json
import os
import struct
import sys
import threading
import time
import unittest
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from os_ken.base import app_manager
from os_ken.controller.handler import DEAD_DISPATCHER, MAIN_DISPATCHER
from os_ken.lib.packet import arp, ethernet, ipv4, packet
from os_ken.ofproto import ofproto_v1_3, ofproto_v1_3_parser

import detection
import event_store
import limits
import mitigation
import reporting
import sdn_controller
import switch_rules
from limits import (
    AI_PAUSE_SECONDS, BLOCK_SECONDS, ECHO_BLOCK_SECONDS, ECHO_SECONDS, IDLE_SECONDS, MAX_ECHO_CAUSES, MAX_KNOWN_HOSTS, MAX_NEW_CONVERSATIONS,
    MAX_NEW_HOSTS_PER_PORT, MAX_PACKETS_WITHOUT_RULE, MAX_SOURCES_PER_HOST, MAX_WAITING_PACKETS, SOURCE_WINDOW_SECONDS, STATS_TIMEOUT_SECONDS,
    WAITING_SECONDS,
)
from switch_rules import BLOCK_PRIORITY, FORGED_PRIORITY, FORWARD_PRIORITY, KNOWN_PRIORITY, LIMIT_PRIORITY

MAC = {n: f"00:00:00:00:00:0{n}" for n in range(1, 9)}
SERVER = 2


class FakeSwitch:
    def __init__(self, dpid):
        self.id, self.ofproto, self.ofproto_parser, self.sent = dpid, ofproto_v1_3, ofproto_v1_3_parser, []
        self.last_xid, self.connected = 0, True

    def set_xid(self, msg):
        self.last_xid += 1
        msg.set_xid(self.last_xid)

    def send_msg(self, msg):
        self.sent.append(msg)
        return self.connected

    def rules(self, priority, table=None):
        return [m for m in self.sent if isinstance(m, ofproto_v1_3_parser.OFPFlowMod) and m.priority == priority
                and m.command == ofproto_v1_3.OFPFC_ADD and table in (None, m.table_id)]

    def blocks_in_use(self):
        """The counters of the rules that drop something, as a switch reports them. Nothing has arrived there."""
        return [SimpleNamespace(priority=m.priority, cookie=m.cookie, match=dict(m.match.items()), packet_count=0, byte_count=0, duration_sec=1, duration_nsec=0)
                for m in {m.cookie: m for m in self.sent if isinstance(m, ofproto_v1_3_parser.OFPFlowMod) and switch_rules.is_block(m.cookie)}.values()]

    def deleted(self):
        return [m for m in self.sent if isinstance(m, ofproto_v1_3_parser.OFPFlowMod)
                and m.command == ofproto_v1_3.OFPFC_DELETE]

    def stats_requests(self):
        return [m for m in self.sent if isinstance(m, ofproto_v1_3_parser.OFPFlowStatsRequest)]


def flow(packets, age, src=4, dst=SERVER, size=54, priority=FORWARD_PRIORITY, mac=None, port=None, protocol=6):
    """One flow counter from host h<src> to h<dst>, as a switch reports it. mac: the real sender. Each network card is
    connected to the port with its last number, as in packet_in."""
    match = {"in_port": port or int((mac or MAC[src])[-2:], 16) or src, "eth_type": 0x0800, "eth_src": mac or MAC[src], "eth_dst": MAC[dst],
             "ipv4_src": f"10.0.0.{src}", "ipv4_dst": f"10.0.0.{dst}", "ip_proto": protocol}
    return SimpleNamespace(
        priority=priority, match=match, packet_count=packets, byte_count=packets * size,
        duration_sec=int(age), duration_nsec=int(age % 1 * 1e9),
    )


class ControllerTest(unittest.TestCase):
    def setUp(self):
        quiet = mock.patch("builtins.print")
        quiet.start()
        self.addCleanup(quiet.stop)
        self.start()

    def start(self, **settings):
        with mock.patch.object(sdn_controller.hub, "spawn"), mock.patch.dict(
            os.environ, {"CONTROLLER_API_KEY": "c" * 48, "EVENT_STORE": "", **settings}, clear=True
        ):
            self.controller = sdn_controller.DDoSDetectionController()
        # decision: what the AI says about every flow, or a function that decides per flow
        self.rates, self.decision, self.ai_requests = [], "allow", 0

        def ask_ai(url, json, timeout, allow_redirects):
            self.assertEqual((url, allow_redirects), ("http://127.0.0.1:8000/predict", False))
            self.ai_requests += 1
            decisions = []
            for f in json["flows"]:
                rate = f["features"]["Flow_Pkts_per_s"]
                self.rates.append(round(rate))
                action = self.decision if isinstance(self.decision, str) else self.decision(f)
                decisions.append({"action": action, "probability": 0.9, "reason": "Model"})
            return SimpleNamespace(status_code=200, json=lambda: {"decisions": decisions})

        self.controller.ai_session = SimpleNamespace(post=ask_ai)
        self.reports, self.report_status = [], 200

        def report(url, json, timeout, allow_redirects):
            self.assertEqual((url, allow_redirects), ("http://127.0.0.1:8000/report", False))
            self.reports.append(json)
            return SimpleNamespace(status_code=self.report_status)

        self.controller.report_session = SimpleNamespace(post=report)
        self.switch = self.connect(FakeSwitch(1))

    def connect(self, switch):
        self.controller._state_change_handler(SimpleNamespace(datapath=switch, state=MAIN_DISPATCHER))
        return switch

    def disconnect(self, switch):
        self.controller._state_change_handler(SimpleNamespace(datapath=switch, state=DEAD_DISPATCHER))

    def answer(self, switch, *flows, more=False, evaluate=True, loses_blocks=False):
        if not self.controller.answers.get(switch.id) and self.controller.datapaths.get(switch.id) is switch:
            self.controller._request_stats(switch)
        self.part(switch, self.last_request(switch), *flows, *([] if loses_blocks else switch.blocks_in_use()), more=more)
        if evaluate and not more:
            self.controller._evaluate_next()

    @staticmethod
    def last_request(switch):
        requests = switch.stats_requests()
        return requests[-1].xid if requests else 0

    def part(self, switch, xid, *flows, more=False):
        """One message of an answer."""
        flags = ofproto_v1_3.OFPMPF_REPLY_MORE if more else 0
        self.controller._flow_stats_reply_handler(
            SimpleNamespace(msg=SimpleNamespace(datapath=switch, body=list(flows), flags=flags, xid=xid)))

    def raw_in(self, switch, port, data):
        """Returns the messages that the controller sends to the switch because of this packet."""
        self.controller.limited_ports.add((switch.id, port))  # Has its own tests
        before = len(switch.sent)
        self.controller._packet_in_handler(SimpleNamespace(msg=SimpleNamespace(
            datapath=switch, match={"in_port": port}, data=bytes(data), buffer_id=ofproto_v1_3.OFP_NO_BUFFER)))
        return switch.sent[before:]

    def arp_in(self, switch, src, port=None, mac=None, ip=None):
        pkt = packet.Packet()
        pkt.add_protocol(ethernet.ethernet(src=mac or MAC[src], dst="ff:ff:ff:ff:ff:ff", ethertype=0x0806))
        pkt.add_protocol(arp.arp(src_mac=mac or MAC[src], src_ip=ip or f"10.0.0.{src}", dst_ip="10.0.0.1"))
        pkt.serialize()
        return self.raw_in(switch, port or src, pkt.data)

    def confirm(self, switch, error_for=()):
        """The switch answers all barriers. Rules with one of these priorities are refused."""
        for msg in list(switch.sent):
            if isinstance(msg, ofproto_v1_3_parser.OFPFlowMod) and msg.priority in error_for:
                self.controller._error_handler(SimpleNamespace(msg=SimpleNamespace(datapath=switch, xid=msg.xid, type=5, code=1)))
            if isinstance(msg, ofproto_v1_3_parser.OFPBarrierRequest):
                self.controller._barrier_reply_handler(SimpleNamespace(msg=SimpleNamespace(datapath=switch, xid=msg.xid)))

    def sent_events(self):
        """Sends everything that is waiting and returns the latest state of each event."""
        self.controller.reports.put([])  # so that an empty queue does not wait for something new
        self.controller._store_reports()
        with mock.patch.object(sdn_controller.hub, "sleep"):
            self.controller._send_reports()
        return list({event["event_id"]: event for report in self.reports for event in report["events"]}.values())

    def at(self, second):
        if not hasattr(self, "clock"):
            clock = mock.patch.object(sdn_controller.time, "monotonic")
            self.clock = clock.start()
            self.addCleanup(clock.stop)
        self.clock.return_value = 1000.0 + second

    def packet_in(self, switch, src, ip=None, dst=SERVER, dst_ip=None, mac=None, port=None, dst_mac=None, protocol=6):
        pkt = packet.Packet()
        pkt.add_protocol(ethernet.ethernet(src=mac or MAC[src], dst=dst_mac or MAC[dst]))
        pkt.add_protocol(ipv4.ipv4(src=ip or f"10.0.0.{src}", dst=dst_ip or f"10.0.0.{dst}", proto=protocol))
        pkt.serialize()
        self.controller._packet_in_handler(SimpleNamespace(msg=SimpleNamespace(
            datapath=switch, match={"in_port": port or src}, data=pkt.data, buffer_id=ofproto_v1_3.OFP_NO_BUFFER)))


class Startup(ControllerTest):
    def test_the_names_of_os_ken_are_not_used_for_something_else(self):
        # OS-Ken keeps its event queue in "events". An own attribute with that name stops everything.
        for name, value in vars(app_manager.OSKenApp()).items():
            self.assertEqual(type(vars(self.controller)[name]).__name__, type(value).__name__, name)


class PacketsToTheController(ControllerTest):
    @staticmethod
    def tcp_packet(options, src=4, dst=SERVER):
        options += b"\0" * (-len(options) % 4)
        header = struct.pack("!HHIIBBHHH", 1234, 80, 1, 0, (5 + len(options) // 4) << 4, 2, 512, 0, 0) + options
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(header), 1, 0, 64, 6, 0, bytes([10, 0, 0, src]), bytes([10, 0, 0, dst]))
        return bytes([0, 0, 0, 0, 0, dst, 0, 0, 0, 0, 0, src, 8, 0]) + ip + header

    def test_a_tcp_option_of_length_zero_does_not_stop_the_controller(self):
        self.packet_in(self.switch, src=SERVER, dst=4)
        done = threading.Event()

        def handle():
            for options in (bytes([99, 0, 0, 0]), bytes([2, 0]), bytes([5, 0, 1]), b""):
                self.assertEqual(len(self.raw_in(self.switch, 4, self.tcp_packet(options))), 2, "a rule and the packet")
            done.set()
        threading.Thread(target=handle, daemon=True).start()
        self.assertTrue(done.wait(2))

    def test_broken_headers_are_survived(self):
        whole = self.tcp_packet(b"")
        for length in range(len(whole)):
            self.raw_in(self.switch, 4, whole[:length])
        for kind in (b"\x08\x00", b"\x08\x06", b"\x81\x00", b"\x88\xa8", b"\x12\x34"):
            for rest in (b"", b"\0" * 3, b"\xff" * 60):
                self.raw_in(self.switch, 4, whole[:12] + kind + rest)

    def test_headers_behind_one_vlan_tag_are_read(self):
        """Open vSwitch does not look behind a second tag, so a rule for IPv4 would never match such a packet. In the
        lab, 10 of 10 packets with one tag matched, and none of 100 with two."""
        whole = self.tcp_packet(b"")
        self.packet_in(self.switch, src=SERVER, dst=4)
        for tag in (b"\x81\x00\x00\x05", b"\x88\xa8\x00\x05"):
            sent = self.raw_in(self.switch, 4, whole[:12] + tag + whole[12:])
            self.assertEqual(sent[0].match["ipv4_src"], "10.0.0.4")
        for _ in range(MAX_WAITING_PACKETS + 30):  # All of them are passed on, like other unknown protocols
            sent = self.raw_in(self.switch, 4, whole[:12] + b"\x88\xa8\x00\x05\x81\x00\x00\x06" + whole[12:])
            self.assertEqual([type(message).__name__ for message in sent], ["OFPPacketOut"])

    def test_ipv6_can_be_dropped_by_the_switch_itself(self):
        self.start(IPV6="drop")
        self.controller.switch_features_handler(SimpleNamespace(msg=SimpleNamespace(datapath=self.switch)))
        (rule,) = self.switch.rules(switch_rules.IPV6_PRIORITY)
        self.assertEqual((dict(rule.match.items()), rule.table_id, rule.instructions[0].actions), ({"eth_type": 0x86DD}, switch_rules.SECURITY, []))
        whole = self.tcp_packet(b"")
        self.assertEqual(self.raw_in(self.switch, 4, whole[:12] + b"\x86\xdd" + b"\0" * 40), [])

    def limits(self, switch):
        """The ports with a limited rate, and the messages for them in the order they were sent."""
        parser = ofproto_v1_3_parser
        messages = [m for m in switch.sent if isinstance(m, (parser.OFPMeterMod, parser.OFPBarrierRequest))
                    or isinstance(m, parser.OFPFlowMod) and m.priority == LIMIT_PRIORITY]
        return [m.match["in_port"] for m in messages if isinstance(m, parser.OFPFlowMod)], messages

    def test_each_port_gets_a_limit_with_its_first_packet(self):
        for port in (4, 4, 5):
            self.packet_in(self.switch, src=port)
        ports, messages = self.limits(self.switch)
        self.assertEqual(ports, [4, 5])
        add, modify, barrier, rule = messages[:4]
        self.assertEqual([(m.command, m.meter_id, m.bands[0].rate) for m in (add, modify)], [
            (ofproto_v1_3.OFPMC_ADD, 20, 1000), (ofproto_v1_3.OFPMC_MODIFY, 20, 1000)])
        self.assertIsInstance(barrier, ofproto_v1_3_parser.OFPBarrierRequest)
        self.assertEqual(rule.instructions[0].meter_id, 20)
        self.assertEqual(rule.instructions[1].actions[0].port, ofproto_v1_3.OFPP_CONTROLLER)
        for message in messages:  # A wrong argument is noticed only when the message is written
            message.set_xid(1)
            message.serialize()
        self.assertGreater(limits.MAX_PACKETS_PER_SECOND_AND_PORT * SOURCE_WINDOW_SECONDS, MAX_PACKETS_WITHOUT_RULE,
                           "or a flood would never be reported")

    def test_the_limits_are_sent_again_after_a_reconnect(self):
        self.packet_in(self.switch, src=4)
        other = self.connect(FakeSwitch(2))
        self.packet_in(other, src=4)
        again = self.connect(FakeSwitch(1))
        for switch in (again, other):
            self.packet_in(switch, src=4)
        self.assertEqual([self.limits(s)[0] for s in (again, other)], [[4], [4]])
        with mock.patch.object(sdn_controller, "say") as say:
            self.controller._error_handler(SimpleNamespace(msg=SimpleNamespace(
                datapath=again, xid=9, type=ofproto_v1_3.OFPET_METER_MOD_FAILED, code=ofproto_v1_3.OFPMMFC_METER_EXISTS)))
        say.assert_not_called()

    def test_packets_of_an_ended_connection_are_ignored(self):
        """A busy controller still reads packets of the last connection after the switch has connected again. The limits of the
        port were then sent to the old connection, and the new one never got them."""
        old, new = self.switch, FakeSwitch(1)
        self.arp_in(old, src=SERVER)
        self.connect(new)
        self.arp_in(new, src=SERVER)
        self.controller.limited_ports.clear()
        sent = len(old.sent)
        self.packet_in(old, src=4)
        self.assertEqual(old.sent[sent:], [], "Nobody listens there")
        self.packet_in(new, src=4)
        self.assertEqual(self.limits(new)[0], [4])
        self.assertEqual([rule.match["eth_src"] for rule in new.rules(FORWARD_PRIORITY)], [MAC[4]])

    def test_a_lost_meter_does_not_mean_that_the_switch_supports_none(self):
        def refuse(message):
            self.controller._error_handler(SimpleNamespace(msg=SimpleNamespace(
                datapath=self.switch, xid=9, type=ofproto_v1_3.OFPET_METER_MOD_FAILED, code=ofproto_v1_3.OFPMMFC_INVALID_METER,
                data=bytes([ofproto_v1_3.OFP_VERSION, message, 0, 8, 0, 0, 0, 9]))))
        self.packet_in(self.switch, src=4)
        self.controller.limited_ports.add((2, 4))
        refuse(ofproto_v1_3.OFPT_FLOW_MOD)  # A rule names a meter that is not there any more
        self.assertTrue(self.controller._can(1, "meters"))
        self.packet_in(self.switch, src=4)
        self.assertEqual(self.limits(self.switch)[0], [4, 4], "sent again")
        self.assertIn((2, 4), self.controller.limited_ports, "another switch")
        refuse(ofproto_v1_3.OFPT_METER_MOD)  # The switch refuses the meter itself
        self.assertFalse(self.controller._can(1, "meters"))
        refuse(ofproto_v1_3.OFPT_FLOW_MOD)
        self.packet_in(self.switch, src=4)
        self.assertEqual(self.limits(self.switch)[0], [4, 4], "it would refuse them again and again")

    def test_a_switch_without_meters_keeps_the_rules_without_a_limit(self):
        self.controller.switch_features_handler(SimpleNamespace(msg=SimpleNamespace(datapath=self.switch)))
        self.packet_in(self.switch, src=4)
        for n in range(MAX_SOURCES_PER_HOST):
            self.packet_in(self.switch, src=4, ip=f"10.9.0.{n}")

        def metered(rule):
            return any(isinstance(i, ofproto_v1_3_parser.OFPInstructionMeter) for i in rule.instructions)
        self.assertEqual([metered(r) for r in self.switch.rules(0, switch_rules.FORWARD)], [False])
        by_match = {}
        for rule in self.switch.rules(KNOWN_PRIORITY):
            by_match.setdefault(tuple(sorted(rule.match.items())), []).append(metered(rule))
        self.assertTrue(by_match)
        self.assertEqual(set(map(tuple, by_match.values())), {(False, True)}, "the limited rule comes last and replaces the other")

    def test_monitor_mode_does_not_limit_the_ports(self):
        self.start(MITIGATION="monitor")
        self.packet_in(self.switch, src=4)
        self.assertEqual(self.limits(self.switch), ([], []))

    @staticmethod
    def passed_on(switch):
        return sum(isinstance(m, ofproto_v1_3_parser.OFPPacketOut) for m in switch.sent)

    def storm(self, kind, count):
        """Many packets of h4 without a rule. Returns how many the controller has passed on."""
        passed = 0
        for n in range(count):
            if kind == "arp":
                passed += bool(self.arp_in(self.switch, 4))
            elif kind == "unknown target":
                passed += bool(self.raw_in(self.switch, 4, self.tcp_packet(b"", dst=99)))
            else:  # new conversations
                before = self.passed_on(self.switch)
                self.packet_in(self.switch, src=4, dst_ip=f"10.50.{n // 250}.{n % 250}")
                passed += self.passed_on(self.switch) - before
        return passed

    def test_a_storm_of_packets_without_a_rule_is_limited_and_reported(self):
        for kind, limit in (("arp", MAX_PACKETS_WITHOUT_RULE), ("unknown target", MAX_PACKETS_WITHOUT_RULE),
                            ("new conversations", MAX_NEW_CONVERSATIONS)):
            with self.subTest(kind):
                self.start()
                self.packet_in(self.switch, src=SERVER, dst=3)
                self.assertEqual(self.storm(kind, limit + 500), limit)
                self.assertEqual([(e["kind"], e["src_mac"], e["reason"][-16:]) for e in self.sent_events()],
                                 [("overload", None, "switch 1, port 4")], "the MAC address could be forged, the port not")
                self.assertEqual(self.switch.rules(FORGED_PRIORITY) + self.switch.rules(BLOCK_PRIORITY), [],
                                 "nobody is blocked, because the MAC address may belong to somebody else")
                before = self.passed_on(self.switch)
                self.packet_in(self.switch, src=5)
                self.assertEqual(self.passed_on(self.switch), before + 1, "other hosts are still served")

    def test_a_refused_conversation_does_not_get_a_rule_with_its_next_packet(self):
        self.packet_in(self.switch, src=SERVER, dst=3)
        for _ in range(3):
            self.storm("new conversations", MAX_NEW_CONVERSATIONS + 200)
        self.assertEqual(len({r.match["ipv4_dst"] for r in self.switch.rules(FORWARD_PRIORITY)}), MAX_NEW_CONVERSATIONS)

    def test_many_network_cards_on_one_port_share_the_limit(self):
        self.packet_in(self.switch, src=SERVER, dst=3)
        for n in range(2 * MAX_NEW_CONVERSATIONS):
            self.packet_in(self.switch, src=4, port=4, mac=f"02:00:00:00:00:{n % 40:02x}", ip=f"10.40.0.{n % 40}", dst_ip=f"10.50.{n // 250}.{n % 250}")
        self.assertEqual(len(self.switch.rules(FORWARD_PRIORITY)), MAX_NEW_CONVERSATIONS)
        self.assertEqual([e["kind"] for e in self.sent_events()], ["overload"])

    def test_an_attacker_cannot_use_up_the_limit_of_another_host_on_the_next_switch(self):
        """h1 and h4 are connected to switch 1. Both reach switch 2 through its port 9."""
        first, second = self.switch, self.connect(FakeSwitch(2))
        for switch, port in ((first, 9), (second, SERVER)):
            self.packet_in(switch, src=SERVER, dst=3, port=port)

        def new_conversation(port, dst_ip):  # with the addresses of h1. Returns whether it passes both switches.
            for switch, p in ((first, port), (second, 9)):
                before = self.passed_on(switch)
                self.packet_in(switch, src=1, port=p, dst_ip=dst_ip)
                if self.passed_on(switch) == before:
                    return False
            return True
        self.at(0)
        for window in range(3):
            self.at(window * 11)
            stolen = sum(new_conversation(4, f"10.60.{window}.{n % 250}" if n < 250 else f"10.61.{window}.{n % 250}") for n in range(500))
            self.assertEqual(stolen, MAX_NEW_CONVERSATIONS)
            self.at(window * 11 + 3)
            self.assertTrue(all(new_conversation(1, f"10.62.{window}.{n}") for n in range(50)))
        self.assertEqual({e["src_mac"] for e in self.sent_events()}, {None}, "h1 is not accused")

    def test_a_host_that_moves_is_counted_at_its_new_port_only(self):
        other = self.connect(FakeSwitch(2))
        self.at(0)
        self.arp_in(other, 4)
        for second in (5, 6, 7):  # now it is connected to switch 1, and reaches switch 2 through port 9
            self.at(second)
            self.arp_in(self.switch, 4)
            self.arp_in(other, 4, port=9)
        self.assertEqual({key: count for key, (_, count) in self.controller.without_rule.items()}, {(2, 4, sdn_controller.BROADCASTS): 1, (1, 4, sdn_controller.BROADCASTS): 3})

    def test_a_repeated_broadcast_of_another_host_is_counted(self):
        """h7 sends a broadcast on switch 2. h4 hears it on switch 1 and repeats it."""
        other = self.connect(FakeSwitch(2))
        self.at(0)
        self.arp_in(other, 7)
        self.assertEqual(len(self.arp_in(self.switch, 7, port=9)), 1, "the broadcast itself")
        repeated = 0
        for _ in range(MAX_PACKETS_WITHOUT_RULE + 100):
            if self.arp_in(self.switch, 7, port=4):
                repeated += len(self.arp_in(other, 7, port=9))
        self.assertEqual(repeated, MAX_PACKETS_WITHOUT_RULE, "switch 2 passes on what switch 1 has counted")
        self.assertEqual([e["reason"][-16:] for e in self.sent_events()], ["switch 1, port 4"])

    def counted(self, port, is_conversation=False, dpid=1):
        return self.controller.without_rule.get((dpid, port, sdn_controller.CONVERSATIONS if is_conversation else sdn_controller.BROADCASTS), (0, 0))[1]

    def test_a_host_on_the_same_switch_cannot_repeat_packets_uncounted(self):
        for port in [4] * 10 + [5] * 7:
            self.arp_in(self.switch, 4, port=port)
        self.assertEqual((self.counted(4), self.counted(5)), (10, 7))

    def test_a_late_copy_of_a_stream_is_not_counted_again(self):
        other = self.connect(FakeSwitch(2))
        for second in (0, 1.5):
            self.at(second)
            self.arp_in(self.switch, 4)
        self.at(limits.ENTRY_SECONDS + 0.5)
        self.arp_in(other, 4, port=9)
        self.assertEqual((self.counted(4), self.counted(9, dpid=2)), (2, 0))

    def test_packets_behind_a_rule_do_not_enter_at_the_next_switch(self):
        """Switch 1 has a rule after the first packet, so switch 2 sees more packets than the controller."""
        other = self.connect(FakeSwitch(2))
        for switch, port in ((self.switch, 9), (other, SERVER)):
            self.packet_in(switch, src=SERVER, dst=3, port=port)
        self.packet_in(self.switch, src=4)
        for _ in range(5):
            self.packet_in(other, src=4, port=9)
        self.assertNotIn((2, 9, MAC[4]), self.controller.sources)
        self.assertEqual(self.counted(9, True, dpid=2), 0)

    def test_arp_between_two_hosts_with_a_conversation_is_counted(self):
        other = self.connect(FakeSwitch(2))
        self.answer(other, flow(10, 1))
        self.packet_in(self.switch, src=SERVER, dst=3)
        pkt = packet.Packet()
        pkt.add_protocol(ethernet.ethernet(src=MAC[4], dst=MAC[SERVER], ethertype=0x0806))
        pkt.add_protocol(arp.arp(src_mac=MAC[4], src_ip="10.0.0.4", dst_ip="10.0.0.2"))
        pkt.serialize()
        passed = sum(bool(self.raw_in(self.switch, 4, pkt.data)) for _ in range(MAX_PACKETS_WITHOUT_RULE + 50))
        self.assertEqual(passed, MAX_PACKETS_WITHOUT_RULE)

    def test_a_switch_that_has_lost_its_rules_gets_them_back_at_once(self):
        other = self.connect(FakeSwitch(2))
        self.at(0)
        count = 2 * MAX_NEW_CONVERSATIONS
        targets = [f"10.50.{n // 250}.{n % 250}" for n in range(count)]
        for switch, port in ((self.switch, 9), (other, SERVER)):
            self.packet_in(switch, src=SERVER, dst=3, port=port)
        flows = []
        for ip in targets:
            flows.append(flow(10, 1))
            flows[-1].match["ipv4_dst"] = ip
        self.answer(self.switch, *flows)  # switch 1 still has its rules, so it does not report the packets
        self.at(5)
        for ip in targets:
            self.packet_in(other, src=4, port=9, dst_ip=ip)
        self.assertEqual(len({r.match["ipv4_dst"] for r in other.rules(FORWARD_PRIORITY) if r.match["eth_src"] == MAC[4]}), count)
        self.assertEqual(self.sent_events(), [])

    def test_new_hosts_are_counted_only_where_they_enter(self):
        other = self.connect(FakeSwitch(2))
        for n in range(MAX_NEW_HOSTS_PER_PORT + 20):  # a flood of new network cards on switch 1
            mac = f"02:00:00:00:00:{n:02x}"
            if self.arp_in(self.switch, 4, mac=mac, ip=f"10.40.0.{n}"):
                self.arp_in(other, 4, port=9, mac=mac, ip=f"10.40.0.{n}")
        self.assertTrue(self.arp_in(self.switch, 1))
        self.assertTrue(self.arp_in(other, 1, port=9), "a real new host behind the same port of switch 2")
        self.assertEqual([(e["kind"], e["switches"], e["block"]) for e in self.sent_events()], [("new_hosts", ["1"], "limited")])

    def test_addresses_shown_on_another_port_do_not_lock_out_a_new_host(self):
        """h4 uses the network card address of h3 with as many IP addresses as allowed. h3 is new behind switch 2."""
        other = self.connect(FakeSwitch(2))
        self.at(0)
        for n in range(MAX_SOURCES_PER_HOST):
            for switch, port in ((self.switch, 4), (other, 9)):
                self.arp_in(switch, 3, port=port, ip=f"10.40.0.{n}")
        self.at(1)
        for switch, port in ((self.switch, 3), (other, 9)):
            self.assertTrue(self.arp_in(switch, 3, port=port))
        self.assertEqual((other.rules(FORGED_PRIORITY), self.sent_events()), ([], []))

    def test_who_has_started_an_active_conversation_is_not_forgotten(self):
        with mock.patch.object(sdn_controller, "MAX_KNOWN_HOSTS", 50):
            self.packet_in(self.switch, src=SERVER, dst=3)
            self.packet_in(self.switch, src=4)
            for n in range(80):
                self.packet_in(self.switch, src=5, dst_ip=f"10.50.0.{n}")
                self.answer(self.switch, flow(10 * (n + 2), n + 2))
            self.assertEqual(self.controller._opener(detection.Flow((MAC[4], MAC[SERVER], "10.0.0.4", "10.0.0.2", 6), "", 1, 54)), MAC[4])
            self.assertEqual(len(self.controller.openers), 50)

    def test_refused_conversations_do_not_push_out_notes(self):
        self.packet_in(self.switch, src=SERVER, dst=3)
        self.storm("new conversations", MAX_NEW_CONVERSATIONS + 200)
        self.assertEqual(len(self.controller.openers), MAX_NEW_CONVERSATIONS + 1)

    def test_old_notes_are_removed(self):
        self.at(0)
        self.packet_in(self.switch, src=SERVER, dst=3)
        self.packet_in(self.switch, src=SERVER, dst=3, port=6)
        self.packet_in(self.switch, src=1)
        self.answer(self.switch, flow(10, 1, src=1))
        notes = ("installed", "sources", "entries", "moved", "without_rule", "new_hosts")
        self.assertTrue(all(getattr(self.controller, name) for name in notes))
        self.at(IDLE_SECONDS + 1)
        self.packet_in(self.switch, src=5, dst=3)
        left = {name: len(getattr(self.controller, name)) for name in notes}
        self.assertEqual(left, {"installed": 0, "sources": 1, "entries": 1, "moved": 0, "without_rule": 1, "new_hosts": 1}, "only those of h5")
        self.assertEqual(set(self.controller.arrivals), {(1, MAC[1], MAC[SERVER], "10.0.0.1", "10.0.0.2", 6)}, "the rule is still in use")
        self.answer(self.switch)
        self.at(2 * IDLE_SECONDS + 2)
        self.packet_in(self.switch, src=5, dst=3)
        self.assertEqual(self.controller.arrivals, {})

    def test_packets_that_wait_for_a_rule_are_not_new_conversations(self):
        self.packet_in(self.switch, src=SERVER, dst=3)
        for _ in range(MAX_WAITING_PACKETS):
            self.packet_in(self.switch, src=4)
        self.assertEqual(self.controller.without_rule[(1, 4, sdn_controller.CONVERSATIONS)][1], 1)

    def test_a_group_address_cannot_be_a_sender(self):
        for mac in ("ff:ff:ff:ff:ff:ff", "01:00:5e:00:00:01"):
            self.packet_in(self.switch, src=4, mac=mac)
        self.assertEqual(self.controller.mac_to_port.get(1, {}), {})
        (out,) = self.arp_in(self.switch, 5)
        self.assertEqual(out.actions[0].port, ofproto_v1_3.OFPP_FLOOD)

    def test_a_broken_ipv4_header_gets_no_rule(self):
        self.packet_in(self.switch, src=SERVER, dst=4)
        for first_byte in (0x40, 0x44, 0x65):
            data = bytearray(self.tcp_packet(b""))
            data[14] = first_byte
            self.raw_in(self.switch, 4, data)
        self.assertEqual(self.switch.rules(FORWARD_PRIORITY), [])

    def test_the_port_of_the_switch_itself_gets_no_meter(self):
        self.packet_in(self.switch, src=4, port=ofproto_v1_3.OFPP_LOCAL)
        self.assertEqual(self.limits(self.switch), ([], []))
        self.assertEqual(self.passed_on(self.switch), 1)

    def test_nothing_is_sent_back_to_the_port_it_came_from(self):
        self.packet_in(self.switch, src=SERVER, dst=3, port=9)
        before = self.passed_on(self.switch)
        self.packet_in(self.switch, src=4, port=9)
        self.assertEqual((self.passed_on(self.switch), self.switch.rules(FORWARD_PRIORITY)), (before, []))

    def test_rules_to_a_forger_end_when_the_owner_sends_again(self):
        self.packet_in(self.switch, src=SERVER, dst=3)
        self.packet_in(self.switch, src=SERVER, dst=3, port=6)  # h6 uses the addresses of the server
        self.assertEqual(self.switch.deleted(), [], "the forger cannot end the rules of others")
        for _ in range(MAX_WAITING_PACKETS + 5):
            self.packet_in(self.switch, src=1)
        self.packet_in(self.switch, src=SERVER, dst=5)
        (deleted,) = self.switch.deleted()
        self.assertEqual((deleted.match["eth_dst"], deleted.out_port, deleted.cookie), (MAC[SERVER], 6, switch_rules.FORWARD_COOKIE))
        self.packet_in(self.switch, src=1)
        self.assertEqual(self.switch.rules(FORWARD_PRIORITY)[-1].instructions[0].actions[0].port, SERVER)

    def test_many_new_hosts_do_not_push_out_an_active_one(self):
        with mock.patch.object(sdn_controller, "MAX_KNOWN_HOSTS", 20):
            for n in range(40):
                self.packet_in(self.switch, src=SERVER, dst=3)
                self.packet_in(self.switch, src=4, mac=f"02:00:00:00:00:{n:02x}")
        self.assertEqual(self.controller.home_ports[1][MAC[SERVER]], SERVER)
        self.assertEqual({len(self.controller.home_ports[1]), len(self.controller.mac_to_port[1])}, {20})

    def test_several_packets_of_a_forger_do_not_change_the_roles(self):
        self.at(0)
        self.packet_in(self.switch, src=SERVER, dst=3)
        for second in (1, 2, 3):
            self.at(second)
            self.packet_in(self.switch, src=SERVER, dst=4, port=6)
        self.packet_in(self.switch, src=4)
        key = (MAC[4], MAC[SERVER], "10.0.0.4", "10.0.0.2", 6)
        self.assertEqual(self.controller._opener(detection.Flow(key, "", 1, 54)), MAC[4])

    def test_a_multicast_stream_gets_a_rule_that_sends_it_everywhere(self):
        self.packet_in(self.switch, src=4, dst_mac="01:00:5e:01:01:01", dst_ip="239.1.1.1")
        (rule,) = self.switch.rules(FORWARD_PRIORITY)
        self.assertEqual((rule.match["ipv4_dst"], rule.instructions[0].actions[0].port), ("239.1.1.1", ofproto_v1_3.OFPP_FLOOD))
        self.packet_in(self.switch, src=5, dst_mac="ff:ff:ff:ff:ff:ff", dst_ip="255.255.255.255")
        self.assertEqual(len(self.switch.rules(FORWARD_PRIORITY)), 1, "broadcasts stay without a rule")

    def port_status(self, switch, port, reason, state=0):
        self.controller._port_status_handler(SimpleNamespace(msg=SimpleNamespace(
            datapath=switch, reason=reason, desc=SimpleNamespace(port_no=port, state=state))))

    def test_the_rules_to_a_host_end_when_its_port_goes_down(self):
        for reason, state in ((ofproto_v1_3.OFPPR_MODIFY, ofproto_v1_3.OFPPS_LINK_DOWN), (ofproto_v1_3.OFPPR_DELETE, 0)):
            self.start()
            other = self.connect(FakeSwitch(2))
            for switch, port in ((self.switch, 4), (other, 9)):
                self.packet_in(switch, src=4, port=port)
                self.packet_in(switch, src=5, port=5)
            self.port_status(self.switch, 4, ofproto_v1_3.OFPPR_MODIFY)  # still up
            self.assertEqual(self.switch.deleted(), [])
            self.port_status(self.switch, 4, reason, state)
            for switch in (self.switch, other):  # the host may appear behind another switch
                self.assertEqual({r.match.get("eth_dst") for r in switch.deleted()}, {MAC[4]}, "those from the host keep their counters")
                self.assertEqual(set(self.controller.mac_to_port[switch.id]), {MAC[5]})
                self.assertEqual(set(self.controller.home_ports[switch.id]), {MAC[5]})

    def test_a_forger_cannot_have_others_forgotten_by_unplugging_its_cable(self):
        self.packet_in(self.switch, src=SERVER, dst=3)
        self.packet_in(self.switch, src=SERVER, dst=3, port=4)
        self.port_status(self.switch, 4, ofproto_v1_3.OFPPR_MODIFY, ofproto_v1_3.OFPPS_LINK_DOWN)
        self.assertEqual(self.switch.deleted(), [])
        self.assertEqual(self.controller.home_ports[1], {MAC[SERVER]: SERVER})

    def test_a_server_may_answer_many_new_clients(self):
        self.packet_in(self.switch, src=SERVER, dst=3)
        clients = [(f"02:00:00:00:{n:02x}:01", n, f"10.60.{n}.{address}") for n in range(20, 140) for address in range(9)]
        self.assertGreater(len(clients), 3 * MAX_NEW_CONVERSATIONS)
        for mac, port, ip in clients:
            self.packet_in(self.switch, src=4, mac=mac, port=port, ip=ip)
            self.packet_in(self.switch, src=SERVER, dst_mac=mac, dst_ip=ip)
        answered = {r.match["ipv4_dst"] for r in self.switch.rules(FORWARD_PRIORITY) if r.match["eth_src"] == MAC[SERVER]}
        self.assertEqual(len(answered), len(clients))
        self.assertEqual(self.sent_events(), [])

    def test_waiting_packets_of_a_fast_transfer_are_not_a_storm(self):
        self.packet_in(self.switch, src=SERVER, dst=4)
        for _ in range(MAX_PACKETS_WITHOUT_RULE + 500):
            self.packet_in(self.switch, src=4)
        self.assertEqual([e["kind"] for e in self.sent_events()], [])

    def test_monitor_mode_only_reports_a_storm(self):
        for by_itself in (True, False):
            with self.subTest(switch_forwards_by_itself=by_itself):
                self.start(MITIGATION="monitor")
                if by_itself:  # The controller only gets copies, so it passes nothing on. In a storm it asks for no more copies.
                    self.assertEqual(self.passed_on(self.switch), 0)
                    self.storm("arp", MAX_PACKETS_WITHOUT_RULE + 500)
                    self.assertEqual(self.passed_on(self.switch), 0)
                    (rule,) = self.switch.rules(LIMIT_PRIORITY)
                    self.assertEqual([a.port for a in rule.instructions[0].actions], [ofproto_v1_3.OFPP_NORMAL])
                    self.assertEqual(rule.hard_timeout, SOURCE_WINDOW_SECONDS)
                else:
                    self.controller.without.add((1, "forwarding by itself"))
                    self.assertEqual(self.storm("arp", MAX_PACKETS_WITHOUT_RULE + 500), MAX_PACKETS_WITHOUT_RULE + 500)
                self.assertEqual([(e["kind"], e["block"]) for e in self.sent_events()], [("overload", "monitor")])

    def run_together(self, seconds, *works):
        """Runs each function again and again in a thread of its own. Returns the errors."""
        errors, stop = [], threading.Event()

        def run(work):
            try:
                while not stop.is_set():
                    work()
            except Exception as e:
                errors.append(f"{work}: {e!r}")

        interval = sys.getswitchinterval()
        sys.setswitchinterval(1e-5)
        self.addCleanup(sys.setswitchinterval, interval)
        threads = [threading.Thread(target=run, args=(work,)) for work in works]
        for thread in threads:
            thread.start()
        stop.wait(seconds)
        stop.set()
        for thread in threads:
            thread.join()
        return errors

    def evaluate(self):
        try:
            self.controller.stats_queue.put(self.controller.stats_queue.get(timeout=0.01))
            self.controller._evaluate_next()
        except sdn_controller.hub.QueueEmpty:
            pass

    def test_requests_and_answers_from_several_threads(self):
        """The bookkeeping of the statistics is used by three threads at the same time."""
        switches = [self.connect(FakeSwitch(n)) for n in range(1, 6)]

        def answer():
            for switch in switches:
                for request in switch.stats_requests()[-2:]:
                    self.part(switch, request.xid, flow(10, 1))

        errors = self.run_together(1, self.controller._request_all_stats, answer, self.evaluate, lambda: self.packet_in(switches[0], src=4))
        self.assertEqual(errors, [])
        while not self.controller.stats_queue.empty():
            self.controller._evaluate_next()
        self.assertTrue(all(self.controller.stats_requested.get(s.id) != limits.EVALUATING for s in switches))

    def test_attacks_and_reconnects_in_several_threads(self):
        """OS-Ken handles the events in one thread. Requests, evaluation and reports run in three others."""
        self.decision = "drop"
        switches, count = [self.connect(FakeSwitch(n)) for n in range(1, 4)], [0]

        def events():
            count[0] += 1
            switch = switches[count[0] % 3]
            self.packet_in(switch, src=4, ip=f"10.9.{count[0] // 250 % 250}.{count[0] % 250}", mac=MAC[count[0] % 8 + 1])
            for request in switch.stats_requests()[-1:]:
                self.part(switch, request.xid, *[flow(50000 + count[0] * 1000, 1, src=n) for n in (4, 5, 6)])
            self.confirm(switch)
            self.controller.next_cleanup = 0  # clean up with every packet
            if count[0] % 20 == 0:
                self.disconnect(switch)
                switches[count[0] % 3] = self.connect(FakeSwitch(switch.id))

        def report():
            self.controller.reports.put([])
            self.controller._store_reports()
            self.controller._send_reports()

        errors = self.run_together(2, events, self.controller._request_all_stats, self.evaluate, report)
        self.assertEqual(errors, [])
        self.assertGreater(count[0], 50)
        self.assertTrue(any(r["events"] for r in self.reports))


class WatchingSwitches(ControllerTest):
    def test_late_end_of_an_old_connection_does_not_remove_the_new_one(self):
        new = self.connect(FakeSwitch(1))
        self.disconnect(self.switch)
        self.assertIs(self.controller.datapaths[1], new)
        self.disconnect(new)
        self.assertEqual(self.controller.datapaths, {})

    def test_a_replaced_connection_is_closed(self):
        """OS-Ken would keep two threads for it otherwise. Found in a run of 15 minutes, with 18 threads too many."""
        self.switch.send = mock.Mock()
        with mock.patch.object(sdn_controller.hub, "spawn", side_effect=lambda work, *args: work(*args)):
            self.connect(self.switch)
            self.switch.send.assert_not_called()
            new = self.connect(FakeSwitch(1))
        self.switch.send.assert_called_once_with(b"", True)
        self.assertIs(self.controller.datapaths[1], new)

    def test_reconnects_leave_nothing_behind(self):
        """S2-25. Nobody refuses most of the optional rules, so they were remembered for ever."""
        switch, sizes = self.switch, []
        for n in range(30):
            self.disconnect(switch)
            switch = FakeSwitch(1)
            switch.last_xid = 1000 * n
            self.controller.switch_features_handler(SimpleNamespace(msg=SimpleNamespace(datapath=switch, n_tables=254)))
            self.connect(switch)
            sizes.append(len(self.controller.optional))
        self.assertEqual((len(set(sizes)), min(sizes) > 0), (1, True))

    def test_an_incident_has_a_state_when_it_is_written_down(self):
        """F-10. Another thread does that at once, so the state must not come after the report."""
        self.decision = "drop"
        with mock.patch.object(self.controller, "_report", side_effect=lambda event: self.assertTrue(event.states)) as report:
            self.answer(self.switch, flow(100, 10))
            self.answer(self.switch, flow(60000, 11))
        report.assert_called()

    def test_a_reconnect_while_another_thread_adds_counters(self):
        """S3-14. The handler ended half way, so the switch got no counters for its ports."""
        stop, errors = threading.Event(), []

        def add():
            numbers = itertools.count()
            while not stop.is_set():
                self.controller.exact_since[(1, next(numbers) % 500, "a", "b")] = (0,)
        thread = threading.Thread(target=add)
        self.addCleanup(sys.setswitchinterval, sys.getswitchinterval())
        sys.setswitchinterval(1e-6)  # The threads take turns as often as possible
        thread.start()
        try:
            for _ in range(300):
                try:
                    self.connect(FakeSwitch(1))
                except RuntimeError as e:
                    errors.append(e)
        finally:
            stop.set()
            thread.join()
        self.assertEqual(errors, [])

    def test_rules_sent_since_the_question_count_for_the_limit(self):
        """The answer of the switch does not know them yet. The faster the controller, the more were forgotten."""
        flow = ("a", "b", "10.0.0.1", "10.0.0.2", 6)
        old, new = (*flow[:2], "10.0.0.8", *flow[3:]), (*flow[:2], "10.0.0.9", *flow[3:])
        self.connect(FakeSwitch(1))
        self.assertTrue(self.controller._has_room(1, 3, old))
        asked = time.monotonic() + 1  # Long after the first rule, which has ended meanwhile
        with mock.patch("time.monotonic", return_value=asked + 0.1):
            self.assertTrue(self.controller._has_room(1, 3, new))
        self.controller._measure(self.controller.datapaths[1], [], asked + 0.2, asked)
        self.assertEqual((self.controller.active[1], dict(self.controller.rule_counts[1])), ({new}, {3: 1}))

    def test_meters_have_small_numbers_that_never_overlap(self):
        """Open vSwitch announces that it accepts numbers up to 200,000."""
        numbers = [switch_rules.meter_number(kind, n) for kind in switch_rules.METER_KINDS for n in range(1, 30000)]
        self.assertEqual(len(set(numbers)), len(numbers))
        self.assertTrue(0 < min(numbers) and max(numbers) <= 200000)

    def test_a_number_that_is_used_already_is_not_taken_again(self):
        """S2-26. Three threads send messages, and OS-Ken counts them without a lock."""
        self.decision = "drop"
        self.answer(self.switch, flow(100, 10))
        self.answer(self.switch, flow(60000, 11))
        (used,) = self.controller.unconfirmed
        take, tries = self.switch.set_xid, []

        def take_twice(msg):
            is_block = isinstance(msg, ofproto_v1_3_parser.OFPFlowMod) and switch_rules.is_block(msg.cookie) and True not in tries
            tries.append(is_block)
            msg.set_xid(used[1]) if is_block else take(msg)
        self.switch.set_xid = take_twice
        self.answer(self.switch, flow(60000, 12), flow(60000, 1, src=5))
        self.assertIn(True, tries)
        self.assertEqual(len(self.controller.unconfirmed), 2)

    def test_a_switch_is_asked_again_only_after_its_whole_answer_is_evaluated(self):
        ask, requests = self.controller._request_all_stats, self.switch.stats_requests
        ask(), ask()
        self.assertEqual(len(requests()), 1, "no second request while waiting")
        self.answer(self.switch, flow(100, 10), more=True)
        ask()
        self.assertEqual(len(requests()), 1, "the first part is not the whole answer")
        self.answer(self.switch, flow(100, 10, src=3))
        ask()
        self.assertEqual(len(requests()), 2)

    def test_a_slow_evaluation_is_not_mistaken_for_a_lost_answer(self):
        self.controller._request_all_stats()
        self.answer(self.switch, flow(100, 10), evaluate=False)
        with mock.patch.object(sdn_controller.time, "monotonic", return_value=1e9):
            self.controller._request_all_stats()
        self.assertEqual(len(self.switch.stats_requests()), 1)

    def test_a_lost_answer_is_requested_again(self):
        self.controller._request_all_stats()
        with mock.patch.object(sdn_controller.time, "monotonic", return_value=1e9):
            self.controller._request_all_stats()
        self.assertEqual(len(self.switch.stats_requests()), 2)

    def test_a_switch_that_reconnects_during_an_evaluation_is_asked_again(self):
        self.controller._request_all_stats()
        self.answer(self.switch, flow(100, 10), evaluate=False)
        new = self.connect(FakeSwitch(1))
        self.controller._evaluate_next()
        self.controller._request_all_stats()
        self.assertEqual(len(new.stats_requests()), 1)
        self.answer(self.switch, flow(200, 11), evaluate=False)  # late answer from the old connection
        self.assertTrue(self.controller.stats_queue.empty())

    def test_an_answer_without_its_last_part_is_given_up_and_requested_again(self):
        with mock.patch.object(sdn_controller.time, "monotonic", return_value=1000.0) as now:
            self.controller._request_all_stats()
            first = self.last_request(self.switch)
            now.return_value += 9
            self.part(self.switch, first, flow(100, 10, src=3), more=True)
            now.return_value += 9  # 18 seconds after the request, but only 9 after the last sign of life
            self.controller._request_all_stats()
            self.assertEqual(len(self.switch.stats_requests()), 1, "a long answer that still arrives is not interrupted")
            now.return_value += STATS_TIMEOUT_SECONDS
            self.controller._request_all_stats()
            self.assertEqual(len(self.switch.stats_requests()), 2)
            self.part(self.switch, first, flow(100, 10, src=5))  # the lost end of the first answer
            self.assertTrue(self.controller.stats_queue.empty())
            self.answer(self.switch, flow(100, 10, src=4))
        self.assertEqual([key[2:4] for key, port in self.controller.flow_stats[1]], [("10.0.0.4", "10.0.0.2")])

    def test_a_late_but_complete_answer_is_still_used(self):
        with mock.patch.object(sdn_controller.time, "monotonic", return_value=1000.0) as now:
            for _ in range(2):
                self.controller._request_all_stats()
                now.return_value += STATS_TIMEOUT_SECONDS + 1
            self.part(self.switch, self.switch.stats_requests()[0].xid, flow(60000, 1))
            self.controller._evaluate_next()
        self.assertEqual(self.rates, [60000])

    def test_nothing_from_an_old_connection_remains(self):
        self.answer(self.switch, flow(100, 10, src=3), more=True)
        new = self.connect(FakeSwitch(1))
        self.answer(new, flow(100, 10, src=4))
        self.assertEqual(len(self.controller.flow_stats[1]), 1)

    def test_a_failing_terminal_does_not_stop_the_detection(self):
        self.decision = "drop"
        with mock.patch("builtins.print", side_effect=OSError("terminal closed")):
            self.answer(self.switch, flow(60000, 1))
        self.assertEqual(len(self.switch.rules(BLOCK_PRIORITY)), 1)
        self.controller._request_all_stats()
        self.assertEqual(len(self.switch.stats_requests()), 2)

    def test_an_error_in_one_answer_does_not_stop_the_next(self):
        self.answer(self.switch, flow(30000, 1), evaluate=False)
        self.answer(self.switch, flow(60000, 1), evaluate=False)
        with mock.patch.object(self.controller, "_judge", side_effect=[ValueError, KeyboardInterrupt]):
            with self.assertRaises(KeyboardInterrupt):  # only the second answer ends the endless loop
                self.controller._forever(self.controller._evaluate_next)
        self.assertNotIn(1, self.controller.stats_requested)


class MeasuringRates(ControllerTest):
    def test_counters_of_different_switches_are_not_mixed(self):
        other = self.connect(FakeSwitch(2))
        for second in (10, 11, 12):
            self.answer(self.switch, flow(15 * second, second))
            self.answer(other, flow(15 * second + 400, second + 0.02))
        self.assertTrue(all(rate <= 56 for rate in self.rates), self.rates)
        self.assertEqual(self.rates[-2:], [15, 15])

    def test_the_first_second_of_an_attack_after_silence_is_measured_in_full(self):
        for packets, age in ((1000, 10), (1000, 20), (1000, 40), (61000, 41)):
            self.answer(self.switch, flow(packets, age))
        self.assertEqual(self.rates[-1], 60000)

    def test_a_reinstalled_rule_does_not_look_like_an_attack(self):
        # Open vSwitch restarts the age of the rule but keeps its counters
        for packets, age in ((6000, 20), (6300, 21), (6600, 0.5)):
            self.answer(self.switch, flow(packets, age))
        self.assertEqual(self.rates, [300, 300, 300])

    def test_restarted_counters_are_counted_from_zero(self):
        self.answer(self.switch, flow(6000, 20))
        self.answer(self.switch, flow(500, 0.5))
        self.assertEqual(self.rates[-1], 500)
        self.answer(self.switch, flow(6000, 20, size=1500))
        self.answer(self.switch, flow(7000, 1, size=60))  # more packets, but fewer bytes
        self.assertEqual(self.rates[-1], 7000)

    def test_counters_from_before_a_reconnect_are_used_only_for_the_same_rule(self):
        for name, before, after, expected in (
            ("new rule, more packets than before", (30000, 10), (60000, 1), 60000),
            ("new rule of almost the same age", (500, 5), (1090, 5.02), 217),
            ("the switch kept the rule", (1000, 10), (61000, 15), 12000),
        ):
            with self.subTest(name), mock.patch.object(sdn_controller.time, "monotonic", return_value=1000.0) as now:
                self.start()
                self.answer(self.switch, flow(*before))
                new = self.connect(FakeSwitch(1))
                now.return_value += 5
                self.answer(new, flow(*after))
                self.assertEqual(self.rates[-1], expected)

    def test_a_switch_that_cannot_count_packets_does_not_look_flooded(self):
        broken = flow(1, 1)
        broken.packet_count = 2 ** 64 - 1
        self.answer(self.switch, broken, flow(100, 1, src=3))
        self.assertEqual(self.rates, [100])

    def test_block_rules_are_not_measured(self):
        self.answer(self.switch, flow(100000, 1, priority=BLOCK_PRIORITY))
        self.assertEqual(self.rates, [])

    def test_finished_flows_are_forgotten(self):
        self.answer(self.switch, flow(10, 1, src=3), flow(10, 1, src=4))
        self.answer(self.switch, flow(20, 2, src=4))
        self.assertEqual(len(self.controller.flow_stats[1]), 1)


class Blocking(ControllerTest):
    def test_only_the_attacking_conversation_is_blocked_and_not_for_ever(self):
        self.decision = "drop"
        self.answer(self.switch, flow(60000, 1))
        (rule,) = self.switch.rules(BLOCK_PRIORITY)
        self.assertEqual(dict(rule.match.items()), {
            "in_port": 4, "eth_type": 0x0800, "eth_src": MAC[4], "ipv4_src": "10.0.0.4", "ipv4_dst": "10.0.0.2", "ip_proto": 6})
        self.assertEqual((rule.table_id, rule.hard_timeout), (switch_rules.SECURITY, BLOCK_SECONDS))
        self.assertEqual(rule.instructions[0].actions, [], "no action means drop")

    def blocks(self, switch=None):
        """All blocked conversations: sender, and for how long, in the order of the rules."""
        return [(r.match["eth_src"], r.hard_timeout) for r in (switch or self.switch).rules(BLOCK_PRIORITY)]

    def test_the_echoes_of_a_flood_are_let_through_until_they_end(self):
        self.decision = "drop"
        self.at(0)

        # h6 floods the server with the address of h1. The server answers h1, and h1 rejects that.
        def flows(second, packets=1):
            return [flow(40000 * packets, second, src=SERVER, dst=1), flow(39000 * packets, second, src=1),
                    flow(80000 * packets, second, src=1, mac=MAC[6])]

        self.answer(self.switch, *flows(1))
        self.assertEqual(self.blocks(), [(MAC[6], BLOCK_SECONDS)])
        self.assertEqual({(e["kind"], e["src_mac"], e["block"]) for e in self.sent_events()}, {
            ("flood", MAC[6], "pending"), ("echo", MAC[SERVER], "none"), ("echo", MAC[1], "none")})

        # A flow that does not fall silent after the flood was blocked is an attack of its own
        self.at(ECHO_SECONDS)
        self.answer(self.switch, *flows(4, 3)[:2])
        self.assertEqual(self.blocks()[1:], [(MAC[SERVER], BLOCK_SECONDS), (MAC[1], BLOCK_SECONDS)])

    def test_a_second_mac_address_does_not_hide_a_flood(self):
        # Before every new source address, a short burst from another MAC address makes the
        # flood of h6 look like an echo of that burst.
        self.decision = "drop"
        flooded = 0
        for n in range(20):
            for second in range(3):
                self.at(4 * n + second)
                blocked = any(r.match["eth_src"] == MAC[6] and r.match["ipv4_src"] == f"10.9.0.{n}"
                              for r in self.switch.rules(BLOCK_PRIORITY))
                flooded += not blocked
                seed = flow(20000, 1, mac=f"02:00:00:00:00:{n:02x}") if second == 0 else None
                attack = None if blocked else flow(120000 * (second + 1), second + 1, mac=MAC[6])
                for f in filter(None, (seed, attack)):
                    f.match["ipv4_src"] = f"10.9.0.{n}"
                self.answer(self.switch, *filter(None, (seed, attack)))
        self.assertEqual(flooded, 20, "each address is stopped with the first measurement")

    def echo_of(self, n, rate=90000):
        """h1 answers a burst from the n-th forged network card. Returns for how long h1 is blocked."""
        before = len(self.blocks())
        self.start_of_h1 = getattr(self, "start_of_h1", 0) + 40000
        self.answer(self.switch, flow(rate, 1, src=1, mac=f"02:00:00:00:00:{n:02x}"), flow(self.start_of_h1, n + 1, src=1))
        return [seconds for mac, seconds in self.blocks()[before:] if mac == MAC[1]]

    def test_bursts_with_the_address_of_a_host_never_cut_it_off_for_long(self):
        self.decision = "drop"
        blocked = []
        for n in range(12):
            self.at(n * (ECHO_BLOCK_SECONDS + 1))
            blocked += self.echo_of(n) or [0]
        self.assertEqual(blocked[:MAX_ECHO_CAUSES], [0] * MAX_ECHO_CAUSES)
        self.assertEqual(blocked[MAX_ECHO_CAUSES:], [ECHO_BLOCK_SECONDS] * (12 - MAX_ECHO_CAUSES), "it could be a helper")
        self.at(BLOCK_SECONDS * 3)
        self.assertEqual(self.echo_of(20), [], "forgotten after a quiet minute")

    def rule_for(self, switch, port, src, dst=SERVER, mac=None, packets=1):
        for _ in range(packets):
            self.packet_in(switch, src=src, dst=dst, mac=mac, port=port)

    def test_a_flood_is_not_an_echo_of_packets_from_the_same_port(self):
        """h4 sends some packets with another network card address, so that its own flood looks like the echo."""
        helper = "02:00:00:00:00:01"
        for measured in (True, False):
            with self.subTest(measured=measured):
                self.start()
                self.decision = "drop"
                self.at(0)
                other = self.connect(FakeSwitch(2))
                self.packet_in(self.switch, src=SERVER, dst=4)
                self.packet_in(other, src=SERVER, dst=4)
                for switch, port in ((self.switch, 4), (other, 9)):
                    self.rule_for(switch, port, 4)
                    self.rule_for(switch, port, 4, mac=helper, packets=MAX_WAITING_PACKETS + 1)
                if measured:
                    self.answer(self.switch, flow(50000, 1, mac=helper))
                self.answer(self.switch, flow(60000, 1))
                self.assertIn((MAC[4], BLOCK_SECONDS), self.blocks())
                self.assertIn(("flood", MAC[4]), {(e["kind"], e["src_mac"]) for e in self.sent_events()})

    def test_an_echo_is_recognised_behind_the_first_switch_too(self):
        """h4 uses the address of h3. Switch 1 knows both ports. Behind it, both arrive at the same port."""
        self.decision = "drop"
        self.at(0)
        second = self.connect(FakeSwitch(2))
        for switch in (self.switch, second):
            self.packet_in(switch, src=SERVER, dst=3)
        for switch, ports in ((self.switch, (3, 4)), (second, (9, 9))):
            self.rule_for(switch, ports[0], 3)
            self.rule_for(switch, ports[1], 3, mac=MAC[4])
        self.answer(second, flow(60000, 1, src=3, mac=MAC[4]), flow(59000, 1, src=3))
        blocked = [r.match["eth_src"] for r in second.rules(BLOCK_PRIORITY)]
        self.assertEqual(blocked, [MAC[4]])

    def test_a_flood_from_several_forged_cards_does_not_hit_the_owner_of_the_address(self):
        """The answers and their rejections are faster than each single card."""
        cards = [f"02:00:00:00:00:{n:02x}" for n in range(4)]
        for used, rate, size in ((2, 20000, 54), (4, 12000, 154)):
            for order in (1, -1):
                with self.subTest(cards=used, order=order):
                    self.start()
                    self.only_small_packets()
                    self.at(0)
                    self.packet_in(self.switch, src=1)
                    total = used * rate
                    flows = [flow(total, 1, src=SERVER, dst=1), flow(total - 1000, 1, src=1),
                             *[flow(rate, 1, src=1, mac=card, size=size) for card in cards[:used]]]
                    self.answer(self.switch, *flows[::order])
                    self.assertEqual(sorted(self.blocks()), [(card, BLOCK_SECONDS) for card in cards[:used]])
                    self.assertEqual({e["src_mac"] for e in self.sent_events() if e["kind"] == "echo"}, {MAC[1], MAC[SERVER]})

    def test_an_echo_does_not_shorten_a_longer_block(self):
        self.decision = "drop"
        self.at(0)
        self.answer(self.switch, flow(80000, 1))
        for n in range(MAX_ECHO_CAUSES + 2):
            self.at(3 * n + 3)  # h7 helps with the address of h4, so that h4 looks like its echo
            helper = f"02:00:00:00:00:{n:02x}"
            self.answer(self.switch, flow(90000, 1, mac=helper), flow(80000 + 90000 * (n + 1), 3 * n + 4))
            self.assertIn((helper, BLOCK_SECONDS), self.blocks())
        self.assertEqual({seconds for mac, seconds in self.blocks() if mac == MAC[4]}, {BLOCK_SECONDS})

    def test_an_excuse_can_be_used_again_after_a_minute(self):
        self.decision = "drop"
        for second, n in ((0, 0), (30, 1), (BLOCK_SECONDS + 1, 0)):
            self.at(second)
            self.assertEqual(self.echo_of(n), [], second)

    def test_a_server_that_has_answered_a_flood_may_use_another_address(self):
        self.decision = "drop"
        self.packet_in(self.switch, src=SERVER, dst=4)
        self.packet_in(self.switch, src=4)
        self.answer(self.switch, flow(60000, 1), flow(30000, 1, src=SERVER, dst=4))
        self.assertEqual({e["kind"] for e in self.sent_events()}, {"flood", "reply"})
        self.packet_in(self.switch, src=SERVER, dst=3, ip="10.0.0.77")
        self.assertEqual(self.switch.rules(FORGED_PRIORITY), [])

    def test_waiting_packets_excuse_only_one_measurement_and_only_a_few_times(self):
        self.decision = "drop"
        self.packet_in(self.switch, src=SERVER, dst=4)
        excused = []
        for n in range(MAX_ECHO_CAUSES + 2):
            self.at(3 * n)
            ip = f"10.0.7.{n}"  # with a new address of the sender each time
            for _ in range(MAX_WAITING_PACKETS + 1):
                self.packet_in(self.switch, src=6, ip=ip, port=6)
            for second in (0, limits.ARRIVING_SECONDS):
                self.at(3 * n + second)
                f = flow(60000, 1)
                f.key = (MAC[4], MAC[SERVER], ip, "10.0.0.2", 6)
                excused.append(self.controller._echo(1, detection.Flow(f.key, "", 60000, 54)))
        self.assertEqual(excused, [0, None] * MAX_ECHO_CAUSES + [None, None] * 2)

    def test_a_weak_flood_does_not_excuse_a_strong_one(self):
        self.decision = "drop"
        self.at(0)
        self.answer(self.switch, flow(19000, 1, src=1, mac=MAC[6]))
        self.at(1)
        self.answer(self.switch, flow(38000, 2, src=1, mac=MAC[6]), flow(40000, 1, src=1))
        self.assertIn((MAC[1], BLOCK_SECONDS), self.blocks())

    def test_a_block_is_not_sent_again_before_it_takes_effect(self):
        self.decision = "drop"
        self.at(0)
        self.answer(self.switch, flow(60000, 1))
        self.confirm(self.switch)
        self.at(1)
        self.answer(self.switch, flow(90000, 2))  # the last packets from before the block
        self.assertEqual((len(self.blocks()), self.sent_events()[0]["block"]), (1, "installed"))
        self.at(3)
        self.answer(self.switch, flow(190000, 4), loses_blocks=True)  # still arriving, so the rule is missing
        self.assertEqual((len(self.blocks()), self.sent_events()[0]["block"]), (2, "pending"))

    def test_a_blocked_host_cannot_go_on_with_a_new_address(self):
        self.decision = "drop"
        self.at(0)
        self.packet_in(self.switch, src=4)
        self.answer(self.switch, flow(80000, 1))
        self.at(20)
        self.packet_in(self.switch, src=4, dst=3)  # its own address
        self.assertEqual(self.switch.rules(FORGED_PRIORITY), [])
        self.packet_in(self.switch, src=4, ip="10.9.0.1")
        self.assertEqual(len(self.switch.rules(FORGED_PRIORITY)), 1)
        self.assertIn("New IP address after a flood", self.sent_events()[-1]["reason"])
        self.at(BLOCK_SECONDS + 21)
        self.packet_in(self.switch, src=4, ip="10.9.0.2")
        self.assertEqual(len(self.switch.rules(FORGED_PRIORITY)), 1)

    def test_echoes_are_recognised_before_the_switch_counts_the_attack_itself(self):
        self.decision = "drop"
        self.packet_in(self.switch, src=SERVER, dst=6)  # the switch learns where the server is
        for _ in range(MAX_WAITING_PACKETS + 5):
            self.packet_in(self.switch, src=6, ip="10.0.0.1")
        self.answer(self.switch, flow(40000, 1, src=SERVER, dst=1), flow(39000, 1, src=1))
        self.assertEqual(self.blocks(), [])
        self.answer(self.switch, flow(80000, 2, src=1, mac=MAC[6]))
        self.assertEqual(self.blocks()[-1], (MAC[6], BLOCK_SECONDS))

    def test_who_has_started_a_flood(self):
        """h2 is a server. h4 floods it, or h6 does with the address of h4."""
        def role(suspect, others, opener=None):
            flows = [detection.Flow(tuple(f.match[n] for n in ("eth_src", "eth_dst", "ipv4_src", "ipv4_dst", "ip_proto")), str(n), f.packet_count, 54, f.match["in_port"])
                     for n, f in enumerate([suspect, *others])]
            self.controller.openers.clear()
            if opener:
                self.controller._note_opener((MAC[opener], *flows[0].key[1:]))
            return self.controller._role(detection.Seen(1, flows, self.controller._is_same_place), flows[0])
        flood, answer, forged = flow(40000, 1), flow(39000, 1, src=SERVER, dst=4), flow(40000, 1, mac=MAC[6])
        refusal = flow(38000, 1)
        self.assertEqual(role(flood, []), "source", "nobody answers")
        self.assertEqual(role(flood, [flow(9000, 1, src=SERVER, dst=4)], opener=4), "starter", "a service can also send many packets for each question")
        self.assertEqual(role(flood, [answer], opener=4), "starter")
        self.assertEqual(role(answer, [flood], opener=4), "unclear")
        self.assertEqual(role(flood, [answer], opener=SERVER), "unclear", "somebody made the server call first")
        self.assertEqual(role(answer, [forged]), "victim", "h4 never asked")
        self.assertEqual(role(answer, [forged, refusal], opener=SERVER), "victim")
        self.assertEqual(role(refusal, [answer]), "unclear")
        self.controller.shared[flow(1, 1).match["eth_src"], MAC[SERVER], "10.0.0.4", "10.0.0.2", 6] = (40000, 40000, self.controller.clock)
        self.assertEqual(role(refusal, [answer], opener=4), "victim", "another switch has seen somebody else with its address")
        self.assertEqual(role(flow(40000, 1, protocol=17), [answer]), "source", "another protocol is no reason")

    def test_nobody_can_make_somebody_else_the_first(self):
        """h4 writes the address of the server into a packet, or sends one to everybody. It is still the first."""
        def opener():
            return self.controller._opener(detection.Flow((MAC[4], MAC[SERVER], "10.0.0.4", "10.0.0.2", 6), "", 1, 54))
        for trick in (dict(ip="10.0.0.2", dst_ip="10.0.0.4"), dict(dst_mac="ff:ff:ff:ff:ff:ff")):
            self.start()
            self.packet_in(self.switch, src=4, **trick)
            self.packet_in(self.switch, src=SERVER, dst=4)
            self.assertEqual(opener(), MAC[4])

    def test_an_attack_is_blocked_at_once_even_if_the_answers_are_faster(self):
        self.decision = "drop"
        self.answer(self.switch, flow(100000, 1), flow(100050, 1, src=SERVER, dst=4))
        self.assertIn((MAC[4], BLOCK_SECONDS), self.blocks())

    def test_waiting_answers_do_not_hide_the_attack(self):
        self.decision = "drop"
        self.packet_in(self.switch, src=4, dst=3)  # the switch learns where the attacker is
        for _ in range(MAX_WAITING_PACKETS + 5):
            self.packet_in(self.switch, src=SERVER, dst=4)
        self.answer(self.switch, flow(80000, 1))
        self.assertEqual(self.blocks(), [(MAC[4], BLOCK_SECONDS)])

    def test_attackers_cannot_take_turns_to_be_treated_as_echoes(self):
        self.decision = "drop"
        with mock.patch.object(sdn_controller.time, "monotonic") as monotonic:
            blocked_after = None
            for second in range(1, 30):
                monotonic.return_value = 1000.0 + second
                # h6, h7 and h8 forge the address of h4 in turns, while h4 floods the server itself
                helper = MAC[6 + second // 4 % 3]
                self.answer(self.switch, flow(90000 * second, second, mac=helper), flow(80000 * second, second))
                if MAC[4] in [r.match["eth_src"] for r in self.switch.rules(BLOCK_PRIORITY)]:
                    blocked_after = second
                    break
        self.assertLessEqual(blocked_after, ECHO_SECONDS + 5)

    def test_the_attack_is_blocked_on_every_switch(self):
        self.decision = "drop"
        other = self.connect(FakeSwitch(2))
        for switch in (self.switch, other):
            self.answer(switch, flow(60000, 1))
            self.assertEqual(len(switch.rules(BLOCK_PRIORITY)), 1)

    def test_forwarding_rules_name_the_host_and_expire(self):
        self.packet_in(self.switch, src=SERVER, dst=4)  # the switch learns where the server is
        self.packet_in(self.switch, src=4)
        (rule,) = self.switch.rules(FORWARD_PRIORITY)
        self.assertEqual((rule.match["eth_src"], rule.match["eth_dst"]), (MAC[4], MAC[SERVER]))
        self.assertGreater(rule.idle_timeout, 0)

    def forge(self, switch, count, port, mac, net="10.9.0"):
        for n in range(count):
            self.packet_in(switch, src=4, port=port, mac=mac, dst=3, ip=f"{net}.{n + 1}")

    def test_a_host_that_forges_many_addresses_is_blocked(self):
        self.forge(self.switch, MAX_SOURCES_PER_HOST, port=4, mac=MAC[4])
        self.assertEqual(self.switch.rules(FORGED_PRIORITY), [])
        self.packet_in(self.switch, src=4, ip="10.9.1.1")
        (rule,) = self.switch.rules(FORGED_PRIORITY)
        self.assertEqual(dict(rule.match.items()), {"in_port": 4, "eth_type": 0x0800, "eth_src": MAC[4]})
        self.assertEqual((rule.hard_timeout, rule.instructions[0].actions), (BLOCK_SECONDS, []))
        self.assertLess(0, FORGED_PRIORITY)  # stronger than "ask the controller"
        self.assertLess(FORGED_PRIORITY, KNOWN_PRIORITY)
        self.assertLess(KNOWN_PRIORITY, FORWARD_PRIORITY)

        before = len(self.switch.sent)
        self.packet_in(self.switch, src=4, ip="10.9.1.2")
        self.assertEqual(len(self.switch.sent), before, "waiting packets of a blocked host are ignored")
        self.packet_in(self.switch, src=3)
        self.assertGreater(len(self.switch.sent), before, "other hosts are not affected")

    def test_a_forged_mac_address_does_not_cut_off_its_owner(self):
        for age in (1, SOURCE_WINDOW_SECONDS + 1):  # how long the server has been known
            with self.subTest(age=age):
                self.start()
                self.forged_mac_address(age)

    def forged_mac_address(self, age):
        with mock.patch.object(sdn_controller.time, "monotonic", return_value=1000.0) as now:
            other = self.connect(FakeSwitch(2))
            for switch in (self.switch, other):
                self.packet_in(switch, src=SERVER, dst=1)
                self.packet_in(switch, src=1)
            now.return_value += age
            # h1 uses the MAC address of the server. On switch 2 both arrive through the same port.
            self.forge(self.switch, MAX_SOURCES_PER_HOST + 1, port=1, mac=MAC[SERVER])
            self.forge(other, MAX_SOURCES_PER_HOST + 1, port=SERVER, mac=MAC[SERVER])
            self.assertEqual(other.rules(FORGED_PRIORITY), [], "switch 1 has checked these packets already")
            # Another forger is behind the same port as the server, where no other switch can tell them apart
            self.forge(other, MAX_SOURCES_PER_HOST + 1, port=SERVER, mac=MAC[SERVER], net="10.9.1")

            self.assertEqual([r.match["in_port"] for r in self.switch.rules(FORGED_PRIORITY)], [1], "only the port of h1")
            exceptions = [dict(rule.match.items()) for rule in other.rules(KNOWN_PRIORITY)]
            self.assertIn({"in_port": SERVER, "eth_type": 0x0800, "eth_src": MAC[SERVER], "ipv4_src": "10.0.0.2"}, exceptions)
            self.assertLessEqual(len({rule["ipv4_src"] for rule in exceptions}), MAX_SOURCES_PER_HOST)
            for switch in (self.switch, other):
                # What h1 has taught the switches about the server is forgotten, but no block rule is deleted
                self.assertNotIn(MAC[SERVER], self.controller.mac_to_port[switch.id])
                self.assertTrue(all(m.cookie == switch_rules.FORWARD_COOKIE and m.cookie_mask for m in switch.deleted()))
                rules = len(switch.rules(FORWARD_PRIORITY))
                self.packet_in(switch, src=SERVER, dst=1)
                self.assertEqual(len(switch.rules(FORWARD_PRIORITY)), rules + 1, "the server can answer at once")
                self.assertEqual(self.controller.mac_to_port[switch.id][MAC[SERVER]], SERVER)

    def test_a_forger_cannot_be_faster_than_a_server_that_has_just_started(self):
        self.at(0)
        self.arp_in(self.switch, SERVER, port=9)  # the server is there, but has not sent any IP packet
        self.at(1)
        self.packet_in(self.switch, src=4, port=9, mac=MAC[SERVER], dst=3, ip="10.8.0.1")
        self.at(2)
        self.forge(self.switch, MAX_SOURCES_PER_HOST, port=9, mac=MAC[SERVER])
        self.assertIn("10.0.0.2", [r.match["ipv4_src"] for r in self.switch.rules(KNOWN_PRIORITY)])

    def test_a_forger_that_was_first_cannot_cut_off_the_owner(self):
        self.at(0)
        self.arp_in(self.switch, 4, port=9, mac=MAC[SERVER], ip="10.8.0.1")
        self.at(1)
        self.packet_in(self.switch, src=SERVER, dst=3, port=9)
        self.at(2)
        self.forge(self.switch, MAX_SOURCES_PER_HOST, port=9, mac=MAC[SERVER])
        self.assertIn("10.0.0.2", [r.match["ipv4_src"] for r in self.switch.rules(KNOWN_PRIORITY)])

    def test_old_addresses_make_room_but_never_the_first_or_an_active_one(self):
        self.at(0)
        self.packet_in(self.switch, src=SERVER, dst=4)
        self.forge(self.switch, MAX_SOURCES_PER_HOST - 1, port=9, mac=MAC[SERVER])
        self.at(IDLE_SECONDS + 5)
        active = flow(100, 5, src=SERVER, dst=4)
        active.match["ipv4_src"] = "10.9.0.1"  # used all the time, although no packet reaches the controller
        self.answer(self.switch, active)
        for n in range(MAX_SOURCES_PER_HOST - 2):
            self.packet_in(self.switch, src=4, port=9, mac=MAC[SERVER], dst=3, ip=f"10.8.0.{n}")
        known = self.controller.known_addresses[1][MAC[SERVER]]
        self.assertEqual(list(known)[:2], ["10.0.0.2", "10.9.0.1"])
        self.assertEqual(len(known), MAX_SOURCES_PER_HOST)
        # Now all of them are in use, so there is no room for another one
        self.at(IDLE_SECONDS + 5 + SOURCE_WINDOW_SECONDS + 1)
        self.packet_in(self.switch, src=4, port=9, mac=MAC[SERVER], dst=3, ip="10.7.0.1")
        self.assertIn("10.9.0.1", known)
        self.assertNotIn("10.7.0.1", known)

    def test_a_blocked_forger_cannot_go_on_with_arp(self):
        self.packet_in(self.switch, src=SERVER, dst=4)
        self.forge(self.switch, MAX_SOURCES_PER_HOST + 1, port=4, mac=MAC[4])
        self.assertEqual(self.arp_in(self.switch, 4, ip="10.7.0.1"), [])
        for n in range(MAX_SOURCES_PER_HOST + 1):
            self.arp_in(self.switch, 5, ip=f"10.7.1.{n}")
        self.assertEqual(len(self.switch.rules(FORGED_PRIORITY)), 2, "forged addresses in ARP count as well")

    def test_a_host_without_an_address_is_not_a_forger(self):
        self.packet_in(self.switch, src=4, ip="0.0.0.0")  # asks for one with DHCP
        self.packet_in(self.switch, src=4)
        self.assertEqual(list(self.controller.known_addresses[1][MAC[4]]), ["10.0.0.4"])

    def test_a_forger_cannot_use_the_limit_for_new_hosts_against_the_owner(self):
        self.packet_in(self.switch, src=SERVER, dst=1, port=9)  # everything arrives through one port, as between switches
        for n in range(MAX_NEW_HOSTS_PER_PORT + 1):
            self.packet_in(self.switch, src=5, port=9, mac=f"02:00:00:00:00:{n:02x}")
        self.forge(self.switch, MAX_SOURCES_PER_HOST + 1, port=9, mac=MAC[SERVER])
        self.assertNotIn(MAC[SERVER], self.controller.mac_to_port[1])
        self.packet_in(self.switch, src=SERVER, dst=1, port=9)
        self.assertEqual(self.controller.mac_to_port[1][MAC[SERVER]], 9)

    def test_known_clients_behind_a_router_keep_working(self):
        with mock.patch.object(sdn_controller.time, "monotonic", return_value=1000.0) as now:
            self.packet_in(self.switch, src=SERVER, dst=4)
            self.packet_in(self.switch, src=4, ip="192.168.1.1")
            now.return_value += SOURCE_WINDOW_SECONDS + 1
            self.forge(self.switch, MAX_SOURCES_PER_HOST + 1, port=4, mac=MAC[4])
            self.packet_in(self.switch, src=SERVER, dst=4)
            rules = len(self.switch.rules(FORWARD_PRIORITY))
            self.packet_in(self.switch, src=4, ip="192.168.1.1")
            self.assertEqual(len(self.switch.rules(FORWARD_PRIORITY)), rules + 1)

    def test_a_refused_block_of_a_forger_is_tried_again(self):
        self.forge(self.switch, MAX_SOURCES_PER_HOST + 1, port=4, mac=MAC[4])
        self.confirm(self.switch, error_for=[FORGED_PRIORITY])
        self.assertEqual([e["block"] for e in self.sent_events()], ["failed"])
        self.forge(self.switch, MAX_SOURCES_PER_HOST + 1, port=4, mac=MAC[4])
        self.assertEqual(len(self.switch.rules(FORGED_PRIORITY)), 2)

    def test_many_hosts_that_stay_below_the_limit_are_stopped_together(self):
        members = [flow(16400, 1, src=n) for n in (1, 3, 4, 5, 6, 7, 8)] + [flow(200, 1, src=9, mac="00:00:00:00:00:09")]
        self.answer(self.switch, *members)
        blocked = [r.match["ipv4_src"] for r in self.switch.rules(BLOCK_PRIORITY)]
        self.assertEqual(len(blocked), 4, "just enough to get below the limit")
        self.assertNotIn("10.0.0.9", blocked, "a slow client is not one of them")
        self.assertEqual({e["kind"] for e in self.sent_events()}, {"distributed"})

    def test_packets_from_before_a_block_do_not_make_a_second_incident(self):
        self.only_small_packets()
        self.at(0)
        self.answer(self.switch, flow(17000, 1))
        self.at(1)  # the rest from before the block is now part of a flood from several hosts
        self.answer(self.switch, flow(33000, 2), *[flow(12000, 1, src=n) for n in (1, 3, 5, 6, 7)])
        kinds = {(e["src_mac"], e["kind"]) for e in self.sent_events()}
        self.assertIn((MAC[4], "flood"), kinds)
        self.assertNotIn((MAC[4], "distributed"), kinds)
        self.assertIn("distributed", {kind for _, kind in kinds}, "the others are stopped")

    def test_a_flood_to_many_addresses_of_one_network_card_is_found(self):
        flows = [flow(10000, 1, src=n) for n in (4, 5) for _ in range(5)]
        for n, f in enumerate(flows):
            f.match["ipv4_dst"] = f"10.0.7.{n}"
        self.answer(self.switch, *flows)
        self.assertEqual({mac for mac, _ in self.blocks()}, {MAC[4]}, "the rest is below the limit")

    def test_confirmations_above_the_fixed_limit_are_blocked(self):
        self.decision = "drop"
        self.answer(self.switch, flow(55000, 1, src=1), flow(60000, 1, src=SERVER, dst=1, size=1500))
        self.assertIn((MAC[1], BLOCK_SECONDS), self.blocks())

    def test_a_host_with_a_small_share_does_not_cause_the_answers(self):
        self.only_small_packets()
        self.packet_in(self.switch, src=1)
        self.answer(self.switch, flow(20000, 1, src=1, mac=MAC[6], size=200), flow(1500, 1, src=1, mac=MAC[5], size=200),
                    flow(21500, 1, src=SERVER, dst=1))
        self.assertEqual({mac for mac, _ in self.blocks()}, {MAC[6]})

    def test_a_flood_from_several_addresses_of_one_host_counts_as_one(self):
        flows = [flow(5600, 1, size=64) for _ in range(8)]
        for n, f in enumerate(flows):
            f.match["ipv4_src"] = f"10.9.0.{n}"
        self.answer(self.switch, flow(6000, 1, src=3, size=90), *flows)
        self.assertEqual({mac for mac, _ in self.blocks()}, {MAC[4]}, "not the client that is faster than each of them")

    def test_an_upload_is_not_blamed_for_a_flood_with_the_address_of_the_client(self):
        for upload, flood in ((3000, 20000), (16000, 16000)):
            with self.subTest(upload=upload):
                self.start()
                self.only_small_packets()
                self.packet_in(self.switch, src=1)
                self.answer(self.switch, flow(flood, 1, src=1, mac=MAC[6], size=200), flow(upload, 1, src=1, size=1500),
                            flow(flood + upload, 1, src=SERVER, dst=1))
                self.assertEqual(self.blocks(), [(MAC[6], BLOCK_SECONDS)])

    def test_downloads_are_not_a_flood(self):
        # 66 bytes: a packet that only confirms received data. The model takes 20,000 per second for a flood.
        self.only_small_packets()
        clients = (1, 3, 4, 5, 6, 7)
        self.answer(self.switch, *[flow(20000, 1, src=n, size=66) for n in clients],
                    *[flow(40000, 1, src=SERVER, dst=n, size=1514) for n in clients])
        self.assertEqual(self.blocks(), [])

    def test_attackers_cannot_have_a_download_blocked(self):
        self.answer(self.switch, flow(12000, 1, src=3, size=66), flow(24000, 1, src=SERVER, dst=3, size=1514),
                    *[flow(11000, 1, src=n) for n in (4, 5, 6, 7, 8)])
        blocked = [mac for mac, _ in self.blocks()]
        self.assertGreater(len(blocked), 0)
        self.assertNotIn(MAC[3], blocked)

    def only_small_packets(self):
        """The AI reacts like the real model: it knows only floods of small packets."""
        self.decision = lambda f: "drop" if f["features"]["Flow_Pkts_per_s"] > 16500 and f["features"]["Pkt_Size_Avg"] < 128 else "allow"

    def test_a_flood_with_content_is_found_by_its_answers(self):
        self.only_small_packets()
        self.packet_in(self.switch, src=4)
        self.answer(self.switch, flow(40000, 1, size=154), flow(40000, 1, src=SERVER, dst=4))
        self.assertEqual({(e["src_mac"], e["kind"]) for e in self.sent_events()}, {(MAC[4], "flood"), (MAC[SERVER], "reply")})

    def test_a_flood_with_content_and_the_address_of_another_host_is_found_by_its_answers(self):
        self.only_small_packets()
        # h6 uses two network cards, so that each of them stays below every limit
        self.answer(self.switch, *[flow(16000, 1, src=1, mac=mac, size=154) for mac in (MAC[6], MAC[7])],
                    flow(32000, 1, src=SERVER, dst=1), flow(31000, 1, src=1))
        self.assertEqual({(e["src_mac"], e["kind"]) for e in self.sent_events()}, {
            (MAC[6], "flood"), (MAC[7], "flood"), (MAC[SERVER], "echo"), (MAC[1], "echo")})

    def test_a_server_that_answers_a_flood_with_large_packets_is_not_the_cause(self):
        self.only_small_packets()
        self.packet_in(self.switch, src=4)
        self.answer(self.switch, flow(20000, 1, size=80), flow(20000, 1, src=SERVER, dst=4, size=400))
        self.assertEqual({(e["src_mac"], e["kind"]) for e in self.sent_events()}, {(MAC[4], "flood")})

    def test_a_small_transfer_does_not_hide_a_flood(self):
        self.only_small_packets()
        # The answers to the flood (58 bytes) and a download of 24 Mbit/s share one flow
        self.answer(self.switch, flow(40000, 1), flow(42000, 1, src=SERVER, dst=4, size=130))
        self.assertEqual([mac for mac, _ in self.blocks()], [MAC[4]])

    def test_the_largest_floods_are_blocked_without_the_ai(self):
        def refused(*args, **kwargs):
            raise detection.requests.ConnectionError
        for post in (refused, lambda *a, **k: SimpleNamespace(status_code=401), lambda *a, **k: SimpleNamespace(
                status_code=200, json=lambda: {"decisions": []})):
            self.start()
            self.controller.ai_session = SimpleNamespace(post=post)
            self.answer(self.switch, flow(200000, 1), flow(40000, 1, src=3, size=1500))
            self.assertEqual([r.match["ipv4_src"] for r in self.switch.rules(BLOCK_PRIORITY)], ["10.0.0.4"])
            self.sent_events()
            self.assertFalse(self.reports[-1]["controller"]["ai_works"])

    def test_an_ai_that_only_returns_errors_gets_a_pause(self):
        asked = []

        def broken(url, json, timeout, allow_redirects):
            asked.append(url)
            return SimpleNamespace(status_code=503)
        self.controller.ai_session = SimpleNamespace(post=broken)
        for second in (0, 1, AI_PAUSE_SECONDS + 1):
            self.at(second)
            self.answer(self.switch, flow(60000 * (second + 1), second + 1))
        self.assertEqual(len(asked), 2)
        self.assertIn((MAC[4], BLOCK_SECONDS), self.blocks(), "the fixed limit works without the AI")

    def test_a_hanging_ai_does_not_hold_up_every_switch(self):
        self.at(0)
        asked = []

        def hangs(*args, **kwargs):
            asked.append(1)
            raise detection.requests.Timeout
        self.controller.ai_session = SimpleNamespace(post=hangs)
        switches = [self.connect(FakeSwitch(n)) for n in range(1, 8)]
        for switch in switches:
            self.answer(switch, flow(200000, 1))
            self.assertEqual(len(switch.rules(BLOCK_PRIORITY)), 1)
        self.assertEqual(len(asked), 1)
        self.at(AI_PAUSE_SECONDS)
        self.answer(switches[0], flow(300000, 2))
        self.assertEqual(len(asked), 2)

    def test_many_destinations_do_not_need_many_requests(self):
        flows = [flow(20, 1) for _ in range(1200)]
        for n, f in enumerate(flows):
            f.match["ipv4_dst"] = f"10.50.{n // 250}.{n % 250}"
        self.answer(self.switch, *flows)
        self.assertEqual((self.ai_requests, len(self.rates)), (3, 1200))
        self.sent_events()
        self.assertEqual(len(self.reports[0]["measurements"]), limits.CHARTED_FLOWS)

    def test_monitor_mode_reports_but_blocks_nothing(self):
        self.start(MITIGATION="monitor")
        self.decision = "drop"
        self.answer(self.switch, flow(60000, 1))
        self.forge(self.switch, MAX_SOURCES_PER_HOST + 1, port=3, mac=MAC[3])
        self.packet_in(self.switch, src=SERVER, dst=4)
        before = len(self.switch.sent)
        self.packet_in(self.switch, src=3, ip="10.9.1.2")
        self.assertGreater(len(self.switch.sent), before, "even a forger is still served")
        self.assertEqual(self.switch.rules(BLOCK_PRIORITY) + self.switch.rules(FORGED_PRIORITY) + self.switch.deleted(), [])
        self.assertEqual({(e["kind"], e["block"]) for e in self.sent_events()}, {("flood", "monitor"), ("forged", "monitor")})
        with self.assertRaises(ValueError):
            self.start(MITIGATION="off")

    def test_a_server_that_answers_many_addresses_is_not_blocked(self):
        for n in range(100):
            self.packet_in(self.switch, src=SERVER, dst=4, dst_ip=f"10.9.0.{n}")
        self.assertEqual(self.switch.rules(FORGED_PRIORITY), [])

    def test_the_backlog_of_a_flood_is_skipped_but_not_later_packets(self):
        clock = mock.patch.object(sdn_controller.time, "monotonic", return_value=1000.0)
        monotonic = clock.start()
        self.addCleanup(clock.stop)
        self.packet_in(self.switch, src=SERVER, dst=4)
        for _ in range(MAX_WAITING_PACKETS):
            self.packet_in(self.switch, src=4)
        before = len(self.switch.sent)
        for _ in range(1000):
            self.packet_in(self.switch, src=4)
        self.assertEqual(len(self.switch.sent), before)
        self.packet_in(self.switch, src=3)
        self.assertGreater(len(self.switch.sent), before, "other flows are still handled")

        # The rule has been removed after a quiet time, so the next packet needs a new one
        self.assertLess(WAITING_SECONDS, IDLE_SECONDS)
        monotonic.return_value += IDLE_SECONDS
        rules = len(self.switch.rules(FORWARD_PRIORITY))
        self.packet_in(self.switch, src=4)
        self.assertEqual(len(self.switch.rules(FORWARD_PRIORITY)), rules + 1)

    def test_forged_mac_addresses_are_not_learned_and_do_not_hurt_known_hosts(self):
        self.packet_in(self.switch, src=4)  # h4 shares the port with the attacker
        for n in range(5000):
            self.packet_in(self.switch, src=4, ip=f"10.9.{n // 250}.{n % 250}", mac=f"02:00:00:00:{n // 256:02x}:{n % 256:02x}")
        self.assertLessEqual(len(self.controller.mac_to_port[1]), MAX_NEW_HOSTS_PER_PORT + 1)
        self.assertLessEqual(len(self.controller.sources), MAX_NEW_HOSTS_PER_PORT + 1)
        for host in (4, 3):  # a known host on the same port, a new host on another port
            before = len(self.switch.sent)
            self.packet_in(self.switch, src=host)
            self.assertGreater(len(self.switch.sent), before, f"h{host}")

    def test_notes_are_forgotten_when_they_are_too_old(self):
        with mock.patch.object(sdn_controller.time, "monotonic") as monotonic:
            for second in range(0, 600, 20):
                monotonic.return_value = 1000.0 + second
                for n in range(MAX_NEW_HOSTS_PER_PORT):
                    self.packet_in(self.switch, src=4, ip=f"10.9.{second // 20}.{n}", mac=f"02:00:00:00:{second // 20:02x}:{n:02x}")
        for notes in (self.controller.sources, self.controller.installed, self.controller.new_hosts):
            self.assertLessEqual(len(notes), 2 * MAX_NEW_HOSTS_PER_PORT)

    def test_the_quietest_host_is_forgotten_first(self):
        hosts = self.controller.mac_to_port[1] = {MAC[4]: 4, **{f"m{n}": 1 for n in range(MAX_KNOWN_HOSTS - 1)}}
        self.packet_in(self.switch, src=4)  # known for the longest time, but active
        self.packet_in(self.switch, src=3)
        self.assertEqual(len(hosts), MAX_KNOWN_HOSTS)
        self.assertNotIn("m0", hosts)
        self.assertIn(MAC[4], hosts)

    def test_counting_starts_again_after_the_window(self):
        limits = ((MAX_SOURCES_PER_HOST, {}), (MAX_NEW_HOSTS_PER_PORT, {"new": True}))
        for limit, options in limits:
            with self.subTest(limit=limit), mock.patch.object(sdn_controller.time, "monotonic") as monotonic:
                def send(second, n):
                    monotonic.return_value = second
                    mac = f"02:00:00:00:{limit:02x}:{n:02x}" if options else None
                    before = len(self.switch.sent)
                    self.packet_in(self.switch, src=4, ip=f"10.{limit}.0.{n}", mac=mac)
                    return len(self.switch.sent) > before and not self.switch.rules(FORGED_PRIORITY)

                base = 10000.0 * limit
                monotonic.return_value = base
                self.packet_in(self.switch, src=3)  # cleans up now, and next in SOURCE_WINDOW_SECONDS
                for n in range(limit):
                    self.assertTrue(send(base + 5, n))
                monotonic.return_value = base + SOURCE_WINDOW_SECONDS
                self.packet_in(self.switch, src=3)  # too early to remove the notes of 5 seconds ago
                self.assertTrue(send(base + 5 + SOURCE_WINDOW_SECONDS + 1, limit))

    def test_rules_are_installed_again_after_a_switch_reconnects(self):
        self.packet_in(self.switch, src=SERVER, dst=4)
        for _ in range(MAX_WAITING_PACKETS + 5):
            self.packet_in(self.switch, src=4)
        new = self.connect(FakeSwitch(1))
        self.packet_in(new, src=4)
        self.assertEqual(len(new.rules(FORWARD_PRIORITY)), 1)

    def test_address_changes_over_a_long_time_are_allowed(self):
        for n in range(50):
            with mock.patch.object(sdn_controller.time, "monotonic", return_value=1000 + 60.0 * n):
                self.packet_in(self.switch, src=4, ip=f"10.9.0.{n}")
        self.assertEqual(self.switch.rules(FORGED_PRIORITY), [])


class Reporting(ControllerTest):
    def test_card_policy_report_is_distinct_from_an_ip_alert(self):
        self.start(MITIGATION="monitor")
        place = SimpleNamespace(kind="host", macs={MAC[1]}, cards=1)
        self.controller._is_foreign_card(self.switch, 1, place, MAC[2])
        [event] = self.sent_events()
        self.assertEqual((event["kind"], event["src_mac"], event["block"]), ("forged", MAC[2], "monitor"))
        self.assertIn("is not allowed there by the policy", event["reason"])
        self.assertIs(event["card_policy"], True)
        self.assertNotIn("card_policy", reporting.Event("forged", "IP address limit").as_report())

    def test_card_policy_survives_switch_confirmation(self):
        self.start(MITIGATION="block")
        place = SimpleNamespace(kind="host", macs={MAC[1]}, cards=1)
        self.assertTrue(self.controller._is_foreign_card(self.switch, 1, place, MAC[2]))
        [pending] = self.sent_events()
        self.confirm(self.switch)
        [installed] = self.sent_events()
        self.assertEqual(pending["event_id"], installed["event_id"])
        self.assertGreater(installed["revision"], pending["revision"])
        self.assertEqual((pending["block"], installed["block"]), ("pending", "installed"))
        for event in (pending, installed):
            self.assertIs(event["card_policy"], True)

    def test_an_attack_is_one_event_until_its_block_ends(self):
        self.decision = "drop"
        with mock.patch.object(sdn_controller.time, "monotonic", return_value=1000.0) as now:
            other = self.connect(FakeSwitch(2))
            self.answer(self.switch, flow(60000, 1))
            self.answer(other, flow(60000, 1))
            self.confirm(self.switch)
            (event,) = self.sent_events()
            self.assertEqual((event["block"], event["switches"]), ("pending", ["1", "2"]), "one switch has not answered")
            self.confirm(other)
            (event,) = self.sent_events()
            self.assertEqual(event["block"], "installed")
            self.assertEqual((event["src_ip"], event["src_mac"], event["dst_ip"], event["packets_per_second"]),
                             ("10.0.0.4", MAC[4], "10.0.0.2", 60000))
            now.return_value += BLOCK_SECONDS
            self.answer(self.switch, flow(120000, 2))
            self.assertEqual(len(self.sent_events()), 2)

    def test_a_refused_or_lost_block_is_reported_as_failed(self):
        self.decision = "drop"
        self.answer(self.switch, flow(60000, 1))
        self.confirm(self.switch, error_for=[BLOCK_PRIORITY])  # the error comes first, then the barrier
        self.assertEqual([e["block"] for e in self.sent_events()], ["failed"])
        self.start()
        self.decision, self.switch.connected = "drop", False
        self.answer(self.switch, flow(60000, 1))
        self.assertEqual([e["block"] for e in self.sent_events()], ["failed"])

    def test_the_attacked_server_is_not_named_as_the_attacker(self):
        self.decision = "drop"
        self.packet_in(self.switch, src=4)                # h4 speaks first
        self.packet_in(self.switch, src=SERVER, dst=4)
        self.answer(self.switch, flow(60000, 1), flow(60050, 1, src=SERVER, dst=4))
        self.assertEqual({(e["src_ip"], e["kind"]) for e in self.sent_events()}, {("10.0.0.4", "flood"), ("10.0.0.2", "reply")})

    def test_the_first_answer_after_a_long_monologue_does_not_change_the_roles(self):
        self.decision = lambda f: "drop" if f["features"]["Flow_Pkts_per_s"] > 1000 else "allow"
        with mock.patch.object(sdn_controller.time, "monotonic") as now:
            now.return_value = 1000.0
            self.packet_in(self.switch, src=4)
            for second in range(1, IDLE_SECONDS + 10):  # h4 sends, the server is silent
                now.return_value += 1
                self.answer(self.switch, flow(second, second))
            self.packet_in(self.switch, src=SERVER, dst=4)
            self.answer(self.switch, flow(60000, second + 1), flow(59000, 1, src=SERVER, dst=4))
        self.assertEqual({(e["src_ip"], e["kind"]) for e in self.sent_events()}, {("10.0.0.4", "flood"), ("10.0.0.2", "reply")})

    def test_a_flood_with_the_address_of_the_server_is_an_attack(self):
        self.decision = "drop"
        self.packet_in(self.switch, src=6, ip="10.0.0.2", dst=1)
        self.answer(self.switch, flow(60000, 1, src=SERVER, dst=1, mac=MAC[6]))
        self.assertEqual([(e["src_ip"], e["src_mac"], e["kind"]) for e in self.sent_events()], [("10.0.0.2", MAC[6], "flood")])

    def test_blocks_by_mac_address_are_reported(self):
        for n in range(MAX_SOURCES_PER_HOST + 1):
            self.packet_in(self.switch, src=4, ip=f"10.9.0.{n}")
        for n in range(MAX_NEW_HOSTS_PER_PORT + 5):
            self.packet_in(self.switch, src=5, mac=f"02:00:00:00:00:{n:02x}")
        events = self.sent_events()
        self.assertEqual([e["kind"] for e in events], ["forged", "new_hosts"])
        self.assertEqual((events[0]["src_mac"], events[0]["src_ip"]), (MAC[4], None), "none of the forged addresses is named")

    def test_the_faster_side_is_the_attacker_even_if_the_victim_has_spoken_first(self):
        self.decision = "drop"
        self.packet_in(self.switch, src=SERVER, dst=4)
        self.packet_in(self.switch, src=4)
        self.answer(self.switch, flow(60000, 1), flow(30000, 1, src=SERVER, dst=4))
        self.assertEqual({(e["src_ip"], e["kind"]) for e in self.sent_events()}, {("10.0.0.4", "flood"), ("10.0.0.2", "reply")})

    def test_a_forged_first_packet_does_not_change_the_roles(self):
        self.decision = "drop"
        self.packet_in(self.switch, src=SERVER, dst=3)
        self.packet_in(self.switch, src=4, dst=4, mac=MAC[SERVER], ip="10.0.0.2")  # h4 pretends that the server has started
        self.packet_in(self.switch, src=4)
        self.answer(self.switch, flow(45000, 1), flow(45000, 1, src=SERVER, dst=4))
        self.assertEqual({(e["src_ip"], e["kind"]) for e in self.sent_events()}, {("10.0.0.4", "flood"), ("10.0.0.2", "reply")})

    def test_the_highest_rate_of_an_attack_is_reported(self):
        self.decision = "drop"
        for second, packets in ((0, 20000), (1, 110000), (2, 130000)):
            self.at(second)
            self.answer(self.switch, flow(packets, second + 1))
        self.assertEqual([e["packets_per_second"] for e in self.sent_events()], [90000])

    def test_a_reconnected_switch_is_not_reported_as_delayed(self):
        self.at(0)
        self.answer(self.switch, flow(10, 1))
        self.disconnect(self.switch)
        self.at(30)
        self.connect(FakeSwitch(1))
        self.at(31)
        self.sent_events()
        self.assertEqual(self.reports[-1]["controller"]["oldest_measurement"], 1)
        self.controller.measured[1] = (self.controller.datapaths[1], 1031.5)  # another thread was faster
        self.sent_events()
        self.assertEqual(self.reports[-1]["controller"]["oldest_measurement"], 0)

    def test_a_switch_that_never_returns_is_forgotten(self):
        self.at(0)
        for n in range(2, 50):
            switch = self.connect(FakeSwitch(n))
            self.packet_in(switch, src=4)
            self.answer(switch, flow(10, 1))
            self.disconnect(switch)
        self.at(limits.FORGET_SWITCH_SECONDS + 1)
        self.packet_in(self.switch, src=4)
        for notes in ("connected", "measured", "flow_stats", "port_flags", "other_packets", "udp", "mac_to_port", "known_addresses"):
            self.assertLessEqual(set(getattr(self.controller, notes)), {1}, notes)

    def test_a_block_is_not_confirmed_if_the_switch_disconnects(self):
        self.decision = "drop"
        self.answer(self.switch, flow(60000, 1))
        self.disconnect(self.switch)
        self.assertEqual([e["block"] for e in self.sent_events()], ["failed"])

    def test_the_backend_accepts_what_the_controller_sends(self):
        """The backend tests send this file to the real server. To update it after a change of the
        report, delete the file and run this test."""
        self.at(0)
        self.decision = lambda f: "drop" if f["features"]["Flow_Pkts_per_s"] > 16500 else "allow"
        self.packet_in(self.switch, src=4)
        self.connect(FakeSwitch(2 ** 64 - 1))
        self.answer(self.switch, flow(60000, 1), flow(30000, 1, src=SERVER, dst=4), flow(12, 1, src=3, size=700))
        for n in range(MAX_SOURCES_PER_HOST + 1):
            self.packet_in(self.switch, src=5, ip=f"10.9.0.{n}")
        for _ in range(MAX_PACKETS_WITHOUT_RULE + 1):
            self.arp_in(self.switch, 6)
        for n in range(MAX_NEW_HOSTS_PER_PORT + 1):
            self.arp_in(self.switch, 7, mac=f"02:00:00:00:00:{n:02x}", ip=f"10.8.0.{n}")
        self.confirm(self.switch)
        self.at(3)
        self.sent_events()
        report = self.reports[-1]
        self.assertEqual({(e["kind"], e["block"]) for e in report["events"]}, {
            ("flood", "installed"), ("reply", "installed"), ("forged", "installed"), ("overload", "limited"), ("new_hosts", "limited")})
        report["controller"] |= {"memory_mb": 60.5, "uptime": 3, "packets_per_second": 12.5}  # Different in every run
        for n, event in enumerate(report["events"]):
            event["event_id"] = f"{n:032x}"
        path = os.path.join(os.path.dirname(__file__), "example-report.json")
        if not os.path.exists(path):
            with open(path, "w", encoding="utf-8") as f:
                json.dump(report, f, indent=2)
        with open(path, encoding="utf-8") as f:
            self.assertEqual(json.load(f), json.loads(json.dumps(report)))

    def test_a_refused_measurement_does_not_take_an_incident_with_it(self):
        self.controller._report(self.controller._event("new_hosts", (1, 1), {1: "none"}, reason="x"))
        self.controller.reports.put([{"not": "valid"}])
        stored = []

        def report(url, json, timeout, allow_redirects):
            stored.extend([] if json["measurements"] else json["events"])
            return SimpleNamespace(status_code=400 if json["measurements"] else 200)
        self.controller.report_session = SimpleNamespace(post=report)
        for _ in range(2):
            self.sent_events()
        self.assertEqual(([e["kind"] for e in stored], len(self.controller.unsent)), (["new_hosts"], 0))

    def test_one_refused_incident_does_not_take_others_with_it(self):
        events = [self.controller._event("flood", n, reason=str(n)) for n in range(6)]
        for event in events:
            self.controller._report(event)

        def report(url, json, timeout, allow_redirects):
            refused = any(e["reason"] == "3" for e in json["events"])
            if not refused:
                stored.extend(e["reason"] for e in json["events"])
            return SimpleNamespace(status_code=400 if refused else 200)

        stored = []
        self.controller.report_session = SimpleNamespace(post=report)
        for _ in range(12):
            self.sent_events()
        self.assertEqual(sorted(stored), ["0", "1", "2", "4", "5"])
        self.assertEqual(len(self.controller.unsent), 0)
        self.assertGreater(self.controller.events_per_report, 1)

    def test_the_newest_incidents_are_sent_first_and_not_too_many_at_once(self):
        for n in range(150):
            self.controller._report(self.controller._event("flood", n, reason=str(n)))
        self.sent_events()
        self.assertEqual([e["reason"] for e in self.reports[0]["events"]], [str(n) for n in range(50, 150)])
        self.sent_events()
        self.assertEqual(len(self.reports[1]["events"]), 50)

    def test_the_age_of_an_attack_and_its_last_measurement_are_reported(self):
        self.decision = "drop"
        for second in (0, 1, 2, 3):
            self.at(second)
            self.answer(self.switch, flow(60000 * (second + 1), second + 1))
        self.at(8)
        (event,) = self.sent_events()
        self.assertEqual((event["age"], event["seen_ago"]), (8, 5))

    def test_incidents_wait_until_the_dashboard_has_stored_them(self):
        self.decision, self.report_status = "drop", 502
        self.answer(self.switch, flow(60000, 1))
        self.sent_events(), self.sent_events()
        self.assertEqual(len(self.controller.unsent), 1)
        self.confirm(self.switch)
        self.report_status = 200
        (event,) = self.sent_events()
        self.assertEqual(event["block"], "installed", "the latest state is sent, under the same ID")
        self.assertEqual(len(self.controller.unsent), 0)

    def test_the_pauses_between_attempts_grow_and_end_with_the_first_success(self):
        self.report_status = 502
        pauses = []
        with mock.patch.object(reporting.hub, "sleep", side_effect=pauses.append), mock.patch.object(reporting.random, "uniform", return_value=1), \
                mock.patch.object(reporting, "HEARTBEAT_SECONDS", 0.001):
            for _ in range(8):
                self.controller._send_reports()
            self.assertEqual(pauses, [1, 2, 4, 8, 16, 30, 30, 30])
            self.report_status = 200
            self.controller._send_reports()
            self.report_status = 502
            self.controller._send_reports()
        self.assertEqual(pauses[8:], [1])

    def test_a_change_during_the_report_is_sent_later(self):
        self.decision = "drop"
        self.answer(self.switch, flow(60000, 1))
        states = []

        def report(url, json, timeout, allow_redirects):
            for event in json["events"]:
                states.append((event["revision"], event["block"]))
            if len(states) == 1:  # The switch confirms the block while the report is on its way
                self.confirm(self.switch)
                self.controller._store_reports()
            return SimpleNamespace(status_code=200)
        self.controller.report_session = SimpleNamespace(post=report)
        for _ in range(3):
            self.sent_events()
        self.assertEqual(states, [(1, "pending"), (2, "installed")])
        self.assertEqual(len(self.controller.unsent), 0)

    def test_an_answer_from_before_the_block_does_not_mean_that_it_is_missing(self):
        self.decision = "drop"
        self.at(0)
        self.answer(self.switch, flow(60000, 1))
        self.at(0.5)
        self.controller._request_all_stats()
        self.at(1)
        self.confirm(self.switch)
        self.at(1.5)
        self.answer(self.switch, flow(60000, 1), loses_blocks=True)  # The switch was asked before it had the rule
        self.assertEqual(self.sent_events()[0]["block"], "installed")
        self.at(3)
        self.answer(self.switch, flow(60000, 1), loses_blocks=True)
        self.assertEqual(self.sent_events()[0]["block"], "missing")

    def test_the_last_message_of_a_block_has_the_final_number(self):
        self.decision = "drop"
        self.at(0)
        self.answer(self.switch, flow(60000, 1))
        self.confirm(self.switch)
        (rule,) = self.switch.rules(BLOCK_PRIORITY)
        self.at(BLOCK_SECONDS)
        for reason, state in ((ofproto_v1_3.OFPRR_HARD_TIMEOUT, "expired"),):
            self.controller._flow_removed_handler(SimpleNamespace(msg=SimpleNamespace(
                datapath=self.switch, cookie=rule.cookie, reason=reason, packet_count=777, byte_count=777 * 54)))
            (event,) = self.sent_events()
            self.assertEqual((event["block"], event["dropped_packets"], event["dropped_bytes"]), (state, 777, 777 * 54))

    def test_the_worst_state_of_all_switches_is_reported(self):
        event = reporting.Event("flood", "x")
        for states, expected in ((("dropping", "installed"), "dropping"), (("dropping", "failed"), "failed"), (("installed", "missing"), "missing"),
                                 (("dropping", "pending"), "pending"), (("expired", "installed"), "installed"), (("expired", "none"), "expired"), ((), "none")):
            event.states = dict(enumerate(states))
            self.assertEqual(event.as_report()["block"], expected, states)

    def test_the_number_of_blocks_on_a_switch_is_limited(self):
        self.decision = "drop"
        with mock.patch.object(mitigation, "MAX_BLOCKS_PER_SWITCH", 3):
            flows = [flow(60000 - n, 1) for n in range(5)]
            for n, f in enumerate(flows):
                f.match["ipv4_src"] = f"10.9.0.{n}"
            self.answer(self.switch, *flows)
        self.assertEqual(len(self.switch.rules(BLOCK_PRIORITY)), 3)
        self.confirm(self.switch)
        self.assertEqual(sorted(e["block"] for e in self.sent_events()), ["failed", "failed", "installed", "installed", "installed"])

    def test_waiting_incidents_cannot_fill_the_memory(self):
        self.report_status = 502
        with mock.patch.object(event_store, "MAX_IN_MEMORY", 5):
            for n in range(20):
                self.controller._report(self.controller._event("flood", n, reason="x"))
            self.sent_events()
        self.assertEqual(len(self.controller.unsent), 5)

    def test_silence_is_reported_with_the_age_of_the_last_measurement(self):
        with mock.patch.object(sdn_controller.time, "monotonic", return_value=1000.0) as now, \
                mock.patch.object(reporting, "HEARTBEAT_SECONDS", 0.01):
            self.connect(FakeSwitch(2))
            now.return_value += 7
            self.answer(self.switch, flow(100, 1))
            self.reports.clear()
            self.controller._store_reports()
            self.controller._send_reports()  # the measurement
            self.controller._send_reports()  # nothing new
        self.assertEqual(self.reports[-1]["measurements"], [])
        health = self.reports[-1]["controller"]
        self.assertEqual({key: health[key] for key in ("switches", "oldest_measurement", "ai_works", "mitigation")}, {
            "switches": 2, "oldest_measurement": 7, "ai_works": True, "mitigation": "block"})


if __name__ == "__main__":
    unittest.main()
