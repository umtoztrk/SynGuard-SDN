"""Tests the controller's logic with fake switches. No network and no Mininet needed."""
import json
import os
import sys
import unittest
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from os_ken.base import app_manager
from os_ken.controller.handler import DEAD_DISPATCHER, MAIN_DISPATCHER
from os_ken.lib.packet import arp, ethernet, ipv4, packet
from os_ken.ofproto import ofproto_v1_3, ofproto_v1_3_parser

import sdn_controller
from sdn_controller import (
    AI_PAUSE_SECONDS, BLOCK_PRIORITY, BLOCK_SECONDS, ECHO_SECONDS, FORGED_PRIORITY, FORWARD_PRIORITY, IDLE_SECONDS, KNOWN_PRIORITY,
    MAX_KNOWN_HOSTS, MAX_NEW_HOSTS_PER_PORT, MAX_SOURCES_PER_HOST, MAX_WAITING_PACKETS, SOURCE_WINDOW_SECONDS,
    STATS_TIMEOUT_SECONDS, WAITING_SECONDS,
)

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

    def rules(self, priority):
        return [m for m in self.sent if isinstance(m, ofproto_v1_3_parser.OFPFlowMod) and m.priority == priority
                and m.command == ofproto_v1_3.OFPFC_ADD]

    def deleted(self):
        return [m for m in self.sent if isinstance(m, ofproto_v1_3_parser.OFPFlowMod)
                and m.command == ofproto_v1_3.OFPFC_DELETE]

    def stats_requests(self):
        return [m for m in self.sent if isinstance(m, ofproto_v1_3_parser.OFPFlowStatsRequest)]


def flow(packets, age, src=4, dst=SERVER, size=54, priority=FORWARD_PRIORITY, mac=None):
    """One flow counter from host h<src> to h<dst>, as a switch reports it. mac: the real sender."""
    match = {"eth_type": 0x0800, "eth_src": mac or MAC[src], "eth_dst": MAC[dst],
             "ipv4_src": f"10.0.0.{src}", "ipv4_dst": f"10.0.0.{dst}"}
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
            os.environ, {"CONTROLLER_API_KEY": "c" * 48, **settings}, clear=True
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

    def answer(self, switch, *flows, more=False, evaluate=True):
        if not self.controller.answers.get(switch.id) and self.controller.datapaths.get(switch.id) is switch:
            self.controller._request_stats(switch)
        self.part(switch, self.last_request(switch), *flows, more=more)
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

    def arp_in(self, switch, src, port=None):
        pkt = packet.Packet()
        pkt.add_protocol(ethernet.ethernet(src=MAC[src], dst="ff:ff:ff:ff:ff:ff", ethertype=0x0806))
        pkt.add_protocol(arp.arp(src_mac=MAC[src], src_ip=f"10.0.0.{src}", dst_ip="10.0.0.1"))
        pkt.serialize()
        self.controller._packet_in_handler(SimpleNamespace(msg=SimpleNamespace(
            datapath=switch, match={"in_port": port or src}, data=pkt.data, buffer_id=ofproto_v1_3.OFP_NO_BUFFER)))

    def confirm(self, switch, error_for=()):
        """The switch answers all barriers. Rules with one of these priorities are refused."""
        for msg in list(switch.sent):
            if isinstance(msg, ofproto_v1_3_parser.OFPFlowMod) and msg.priority in error_for:
                self.controller._error_handler(SimpleNamespace(msg=SimpleNamespace(datapath=switch, xid=msg.xid, type=5, code=1)))
            if isinstance(msg, ofproto_v1_3_parser.OFPBarrierRequest):
                self.controller._barrier_reply_handler(SimpleNamespace(msg=SimpleNamespace(datapath=switch, xid=msg.xid)))

    def sent_events(self):
        """Sends everything that is waiting and returns the latest state of each event."""
        self.controller.reports.put([])  # so that an empty queue does not wait for the heartbeat
        with mock.patch.object(sdn_controller.hub, "sleep"):
            self.controller._send_reports()
        return list({event["event_id"]: event for report in self.reports for event in report["events"]}.values())

    def at(self, second):
        if not hasattr(self, "clock"):
            clock = mock.patch.object(sdn_controller.time, "monotonic")
            self.clock = clock.start()
            self.addCleanup(clock.stop)
        self.clock.return_value = 1000.0 + second

    def packet_in(self, switch, src, ip=None, dst=SERVER, dst_ip=None, mac=None, port=None):
        pkt = packet.Packet()
        pkt.add_protocol(ethernet.ethernet(src=mac or MAC[src], dst=MAC[dst]))
        pkt.add_protocol(ipv4.ipv4(src=ip or f"10.0.0.{src}", dst=dst_ip or f"10.0.0.{dst}"))
        pkt.serialize()
        self.controller._packet_in_handler(SimpleNamespace(msg=SimpleNamespace(
            datapath=switch, match={"in_port": port or src}, data=pkt.data, buffer_id=ofproto_v1_3.OFP_NO_BUFFER)))


class Startup(ControllerTest):
    def test_the_names_of_os_ken_are_not_used_for_something_else(self):
        # OS-Ken keeps its event queue in "events". An own attribute with that name stops everything.
        for name, value in vars(app_manager.OSKenApp()).items():
            self.assertEqual(type(vars(self.controller)[name]).__name__, type(value).__name__, name)


class WatchingSwitches(ControllerTest):
    def test_late_end_of_an_old_connection_does_not_remove_the_new_one(self):
        new = self.connect(FakeSwitch(1))
        self.disconnect(self.switch)
        self.assertIs(self.controller.datapaths[1], new)
        self.disconnect(new)
        self.assertEqual(self.controller.datapaths, {})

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
        self.assertEqual([key.split(":")[-1] for key in self.controller.flow_stats[1]], ["10.0.0.4-10.0.0.2"])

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
            "eth_type": 0x0800, "eth_src": MAC[4], "ipv4_src": "10.0.0.4", "ipv4_dst": "10.0.0.2"})
        self.assertEqual(rule.hard_timeout, BLOCK_SECONDS)
        self.assertEqual(rule.instructions[0].actions, [], "no action means drop")

    def blocks(self, switch=None):
        """All blocked conversations: sender, and for how long, in the order of the rules."""
        return [(r.match["eth_src"], r.hard_timeout) for r in (switch or self.switch).rules(BLOCK_PRIORITY)]

    def test_the_echoes_of_a_flood_are_stopped_only_briefly(self):
        self.decision = "drop"
        self.at(0)

        # h6 floods the server with the address of h1. The server answers h1, and h1 rejects that.
        def flows(second, packets=1):
            return [flow(40000 * packets, second, src=SERVER, dst=1), flow(39000 * packets, second, src=1),
                    flow(80000 * packets, second, src=1, mac=MAC[6])]

        self.answer(self.switch, *flows(1))
        expected = [(MAC[6], BLOCK_SECONDS), (MAC[SERVER], ECHO_SECONDS), (MAC[1], ECHO_SECONDS)]
        self.assertEqual(self.blocks(), expected)
        self.assertEqual({(e["kind"], e["src_mac"]) for e in self.sent_events()}, {
            ("flood", MAC[6]), ("echo", MAC[SERVER]), ("echo", MAC[1])})

        # The counters show the rest of the flood once more. That must not make the short blocks longer.
        self.at(1)
        self.answer(self.switch, *flows(2, 2))
        self.assertEqual(self.blocks(), [*expected, (MAC[6], BLOCK_SECONDS)])

        # A flow that does not fall silent is an attack of its own
        self.at(ECHO_SECONDS + 3)
        self.answer(self.switch, *flows(9, 3)[:2])
        self.assertEqual(self.blocks()[-2:], [(MAC[SERVER], BLOCK_SECONDS), (MAC[1], BLOCK_SECONDS)])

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

    def test_repeated_echoes_are_stopped_for_longer_each_time(self):
        self.decision = "drop"
        times = []
        for n in range(8):
            second = sum(times) + 3 * n
            self.at(second)
            before = len(self.blocks())
            self.answer(self.switch, flow(300000, 1, mac=f"02:00:00:00:00:{n:02x}"), flow(120000 * (n + 1), second + 1))
            times += [seconds for mac, seconds in self.blocks()[before:] if mac == MAC[4]]
        self.assertEqual(times, [5, 10, 20, 40, 60, 60, 60, 60])

    def test_an_echo_does_not_shorten_a_longer_block(self):
        self.decision = "drop"
        self.at(0)
        self.answer(self.switch, flow(80000, 1))
        self.at(ECHO_SECONDS + 1)  # h7 is an attacker of its own now, and h4 looks like its echo
        self.answer(self.switch, flow(90000, 1, mac=MAC[7]), flow(120000, 7))
        self.assertIn((MAC[7], BLOCK_SECONDS), self.blocks())
        self.assertEqual([seconds for mac, seconds in self.blocks() if mac == MAC[4]], [BLOCK_SECONDS] * 2)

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
        self.assertEqual(self.blocks(), [(MAC[SERVER], ECHO_SECONDS), (MAC[1], ECHO_SECONDS)])
        self.answer(self.switch, flow(80000, 2, src=1, mac=MAC[6]))
        self.assertEqual(self.blocks()[-1], (MAC[6], BLOCK_SECONDS))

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

    def forge(self, switch, count, port, mac):
        for n in range(count):
            self.packet_in(switch, src=4, port=port, mac=mac, dst=3, ip=f"10.9.0.{n + 1}")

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

            self.assertEqual([r.match["in_port"] for r in self.switch.rules(FORGED_PRIORITY)], [1], "only the port of h1")
            (exception,) = other.rules(KNOWN_PRIORITY)
            self.assertEqual(dict(exception.match.items()), {
                "in_port": SERVER, "eth_type": 0x0800, "eth_src": MAC[SERVER], "ipv4_src": "10.0.0.2"})
            for switch in (self.switch, other):
                # What h1 has taught the switches about the server is forgotten, but no block rule is deleted
                self.assertNotIn(MAC[SERVER], self.controller.mac_to_port[switch.id])
                self.assertTrue(all(m.cookie == sdn_controller.FORWARD_COOKIE and m.cookie_mask for m in switch.deleted()))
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
        self.assertEqual([r.match["ipv4_src"] for r in self.switch.rules(KNOWN_PRIORITY)], ["10.0.0.2"])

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
            raise sdn_controller.requests.ConnectionError
        for post in (refused, lambda *a, **k: SimpleNamespace(status_code=401), lambda *a, **k: SimpleNamespace(
                status_code=200, json=lambda: {"decisions": []})):
            self.start()
            self.controller.ai_session = SimpleNamespace(post=post)
            self.answer(self.switch, flow(200000, 1), flow(40000, 1, src=3, size=1500))
            self.assertEqual([r.match["ipv4_src"] for r in self.switch.rules(BLOCK_PRIORITY)], ["10.0.0.4"])
            self.sent_events()
            self.assertFalse(self.reports[-1]["controller"]["ai_works"])

    def test_a_hanging_ai_does_not_hold_up_every_switch(self):
        self.at(0)
        asked = []

        def hangs(*args, **kwargs):
            asked.append(1)
            raise sdn_controller.requests.Timeout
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
        self.assertEqual(len(self.reports[0]["measurements"]), sdn_controller.CHARTED_FLOWS)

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
        self.confirm(self.switch)
        self.at(3)
        self.sent_events()
        report = self.reports[-1]
        for n, event in enumerate(report["events"]):
            event["event_id"] = f"{n:032x}"
        path = os.path.join(os.path.dirname(__file__), "example-report.json")
        if not os.path.exists(path):
            with open(path, "w", encoding="utf-8") as f:
                json.dump(report, f, indent=2)
        with open(path, encoding="utf-8") as f:
            self.assertEqual(json.load(f), json.loads(json.dumps(report)))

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
        self.assertEqual(self.controller.unsent, {})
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
        self.assertEqual(self.controller.unsent, {})

    def test_waiting_incidents_cannot_fill_the_memory(self):
        self.report_status = 502
        with mock.patch.object(sdn_controller, "MAX_UNSENT_EVENTS", 5), mock.patch.object(sdn_controller.hub, "sleep"):
            for n in range(20):
                self.controller._report(self.controller._event("flood", n, reason="x"))
            self.sent_events()
        self.assertEqual(len(self.controller.unsent), 5)

    def test_silence_is_reported_with_the_age_of_the_last_measurement(self):
        with mock.patch.object(sdn_controller.time, "monotonic", return_value=1000.0) as now, \
                mock.patch.object(sdn_controller, "HEARTBEAT_SECONDS", 0.01):
            self.connect(FakeSwitch(2))
            now.return_value += 7
            self.answer(self.switch, flow(100, 1))
            self.reports.clear()
            self.controller._send_reports()  # the measurement
            self.controller._send_reports()  # nothing new
        self.assertEqual(self.reports[-1]["measurements"], [])
        self.assertEqual(self.reports[-1]["controller"], {
            "switches": 2, "oldest_measurement": 7, "ai_works": True, "mitigation": "block"})


if __name__ == "__main__":
    unittest.main()
