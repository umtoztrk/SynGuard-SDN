"""Tests the controller's logic with fake switches. No network and no Mininet needed."""
import os
import sys
import unittest
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from os_ken.controller.handler import DEAD_DISPATCHER, MAIN_DISPATCHER
from os_ken.lib.packet import ethernet, ipv4, packet
from os_ken.ofproto import ofproto_v1_3, ofproto_v1_3_parser

import sdn_controller
from sdn_controller import (
    BLOCK_PRIORITY, BLOCK_SECONDS, ECHO_SECONDS, FORWARD_PRIORITY, IDLE_SECONDS, MAX_KNOWN_HOSTS,
    MAX_NEW_HOSTS_PER_PORT, MAX_SOURCES_PER_HOST, MAX_WAITING_PACKETS, SOURCE_WINDOW_SECONDS, WAITING_SECONDS,
)

MAC = {n: f"00:00:00:00:00:0{n}" for n in range(1, 9)}
SERVER = 2


class FakeSwitch:
    def __init__(self, dpid):
        self.id, self.ofproto, self.ofproto_parser, self.sent = dpid, ofproto_v1_3, ofproto_v1_3_parser, []

    def send_msg(self, msg):
        self.sent.append(msg)

    def rules(self, priority):
        return [m for m in self.sent if isinstance(m, ofproto_v1_3_parser.OFPFlowMod) and m.priority == priority]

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
        with mock.patch.object(sdn_controller.hub, "spawn"), mock.patch.dict(
            os.environ, {"CONTROLLER_API_KEY": "c" * 48}, clear=True
        ), mock.patch("builtins.print"):
            self.controller = sdn_controller.DDoSDetectionController()
        self.rates, self.decision = [], "allow"

        def ask_ai(url, json, timeout, allow_redirects):
            self.assertFalse(allow_redirects)
            self.rates.append(round(json["features"]["Flow_Pkts_per_s"]))
            return SimpleNamespace(status_code=200, json=lambda: {"action": self.decision})

        self.controller.ai_session = SimpleNamespace(post=ask_ai)
        self.switch = self.connect(FakeSwitch(1))
        quiet = mock.patch("builtins.print")
        quiet.start()
        self.addCleanup(quiet.stop)

    def connect(self, switch):
        self.controller._state_change_handler(SimpleNamespace(datapath=switch, state=MAIN_DISPATCHER))
        return switch

    def disconnect(self, switch):
        self.controller._state_change_handler(SimpleNamespace(datapath=switch, state=DEAD_DISPATCHER))

    def answer(self, switch, *flows, more=False, evaluate=True):
        flags = ofproto_v1_3.OFPMPF_REPLY_MORE if more else 0
        self.controller._flow_stats_reply_handler(
            SimpleNamespace(msg=SimpleNamespace(datapath=switch, body=list(flows), flags=flags)))
        if evaluate:
            self.controller._evaluate_next()

    def packet_in(self, switch, src, ip=None, dst=SERVER, dst_ip=None, mac=None):
        pkt = packet.Packet()
        pkt.add_protocol(ethernet.ethernet(src=mac or MAC[src], dst=MAC[dst]))
        pkt.add_protocol(ipv4.ipv4(src=ip or f"10.0.0.{src}", dst=dst_ip or f"10.0.0.{dst}"))
        pkt.serialize()
        self.controller._packet_in_handler(SimpleNamespace(msg=SimpleNamespace(
            datapath=switch, match={"in_port": src}, data=pkt.data, buffer_id=ofproto_v1_3.OFP_NO_BUFFER)))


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

    def test_the_echoes_of_a_flood_are_not_blocked(self):
        self.decision = "drop"
        clock = mock.patch.object(sdn_controller.time, "monotonic", return_value=1000.0)
        monotonic = clock.start()
        self.addCleanup(clock.stop)

        # h6 floods the server with the address of h1. The server answers h1, and h1 rejects that.
        def flows(second, packets=1):
            return [flow(40000 * packets, second, src=SERVER, dst=1), flow(39000 * packets, second, src=1),
                    flow(80000 * packets, second, src=1, mac=MAC[6])]

        self.answer(self.switch, *flows(1))
        self.assertEqual([r.match["eth_src"] for r in self.switch.rules(BLOCK_PRIORITY)], [MAC[6]])
        self.assertEqual(self.rates, [80000], "echoes are not reported to the dashboard either")

        # A flow that does not fall silent is an attack of its own
        monotonic.return_value += ECHO_SECONDS + 1
        self.answer(self.switch, *flows(2, 2)[:2])
        self.assertIn(MAC[SERVER], [r.match["eth_src"] for r in self.switch.rules(BLOCK_PRIORITY)])

    def test_echoes_are_recognised_before_the_switch_counts_the_attack_itself(self):
        self.decision = "drop"
        self.packet_in(self.switch, src=SERVER, dst=6)  # the switch learns where the server is
        for _ in range(MAX_WAITING_PACKETS + 5):
            self.packet_in(self.switch, src=6, ip="10.0.0.1")
        self.answer(self.switch, flow(40000, 1, src=SERVER, dst=1), flow(39000, 1, src=1))
        self.assertEqual(self.switch.rules(BLOCK_PRIORITY), [])
        self.answer(self.switch, flow(80000, 2, src=1, mac=MAC[6]))
        self.assertEqual([r.match["eth_src"] for r in self.switch.rules(BLOCK_PRIORITY)], [MAC[6]])

    def test_an_attack_is_blocked_at_once_even_if_the_answers_are_faster(self):
        self.decision = "drop"
        self.answer(self.switch, flow(100000, 1), flow(100050, 1, src=SERVER, dst=4))
        self.assertIn(MAC[4], [r.match["eth_src"] for r in self.switch.rules(BLOCK_PRIORITY)])

    def test_waiting_answers_do_not_hide_the_attack(self):
        self.decision = "drop"
        self.packet_in(self.switch, src=4, dst=3)  # the switch learns where the attacker is
        for _ in range(MAX_WAITING_PACKETS + 5):
            self.packet_in(self.switch, src=SERVER, dst=4)
        self.answer(self.switch, flow(80000, 1))
        self.assertEqual([r.match["eth_src"] for r in self.switch.rules(BLOCK_PRIORITY)], [MAC[4]])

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

    def test_a_host_that_forges_many_addresses_is_blocked_completely(self):
        for n in range(MAX_SOURCES_PER_HOST):
            self.packet_in(self.switch, src=4, ip=f"10.9.0.{n}")
        self.assertEqual(self.switch.rules(BLOCK_PRIORITY), [])
        self.packet_in(self.switch, src=4, ip="10.9.1.1")
        (rule,) = self.switch.rules(BLOCK_PRIORITY)
        self.assertEqual(dict(rule.match.items()), {"eth_type": 0x0800, "eth_src": MAC[4]})
        self.assertEqual(rule.hard_timeout, BLOCK_SECONDS)

        before = len(self.switch.sent)
        self.packet_in(self.switch, src=4, ip="10.9.1.2")
        self.assertEqual(len(self.switch.sent), before, "waiting packets of a blocked host are ignored")
        self.packet_in(self.switch, src=3)
        self.assertGreater(len(self.switch.sent), before, "other hosts are not affected")

    def test_a_server_that_answers_many_addresses_is_not_blocked(self):
        for n in range(100):
            self.packet_in(self.switch, src=SERVER, dst=4, dst_ip=f"10.9.0.{n}")
        self.assertEqual(self.switch.rules(BLOCK_PRIORITY), [])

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
                    return len(self.switch.sent) > before and not self.switch.rules(BLOCK_PRIORITY)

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
        self.assertEqual(self.switch.rules(BLOCK_PRIORITY), [])


if __name__ == "__main__":
    unittest.main()
