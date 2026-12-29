"""The defence in a whole network with real rule tables, see virtual_network.py.

The names of the risks (SG-H1 and so on) and their limits are those of the risk register in ROADMAP.md. S2-01 and so on
are findings of the reviews of stage 2, see docs/security/SECURITY_REVIEW.md."""
from collections import Counter
import itertools
import json
import math
import os
import random
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))

from virtual_network import ACK, ARP, EVERYONE, FIN, HOSTS, ICMP, PING, PONG, POLICY, RST, STEP, SYN, TCP, UDP, Network, constant, ip, mac, ofp

from control_channel import MAX_NORMAL_PKTS_PER_S
from limits import (
    BLOCK_SECONDS, IPV6_PACKETS_PER_SECOND, MAX_ARP_PER_SECOND, MAX_CARD_BLOCKS, MAX_COPIES_PER_SECOND, MAX_NEW_HOSTS_PER_PORT,
    MAX_PACKETS_WHILE_BUSY, MAX_PACKETS_WITHOUT_RULE, SLOW_PACKETS_PER_SECOND)
import detection
import mitigation
import switch_rules

FULL = 1500  # Bytes of a full packet


class NetworkTest(unittest.TestCase):
    def policy(self, services=(), max_rules=10000, **ports):
        """The policy of start.sh with other ports. h4="router": what is connected to the port of h4."""
        data = json.loads(POLICY.read_text(encoding="utf-8")) | {"services": list(services), "max_rules_per_switch": max_rules}
        for host, port in ports.items():
            switch, number = HOSTS[int(host[1:])]
            data["switches"][str(switch)][str(number)] = port
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump(data, f)
        self.addCleanup(os.remove, f.name)
        return f.name

    def start(self, policy=POLICY, meet=True, **settings):
        self.network = Network(self, policy, **settings)
        self.h = self.network.hosts
        if meet:
            self.network.meet()

    def run_for(self, seconds, *traffic):
        self.network.run(seconds, *traffic)

    def share(self, host, rate, seconds, **packets):
        """Which part of this traffic has reached the host."""
        return self.network.arrived(host, **packets) / rate / seconds

    def replies(self, server, address, to, wanted=lambda packet: True, share=1, **change):
        """The server sends one packet to a host for each one that has arrived with its IP address, whoever has sent it."""
        done = [0]

        def reply(_):
            count = sum(count for packet, count in self.h[server].received.items() if packet.src_ip == address and packet.kind == 0x0800 and wanted(packet))
            count = int(count * share)
            if count > done[0]:
                self.h[server].send(to, count - done[0], **change)
            done[0] = count
        return reply

    def download(self, server, to, rate, patience=0.5):
        """The server stops when nothing has been confirmed for a moment, as TCP does."""
        last = [None, 0]

        def send(t):
            confirmed = self.network.arrived(server, src=mac(to))
            if confirmed != last[1] or last[0] is None:
                last[:] = [t, confirmed]
            if t - last[0] <= patience:
                self.h[server].send(to, int(rate * STEP), size=FULL)
        return send

    def check_quiet(self):
        self.assertEqual((self.network.events, self.network.blocked()), ({}, set()))

    def kinds(self):
        return {event["kind"] for event in self.network.events.values()}


class Attacks(NetworkTest):
    """What an attacker at a protected port can do."""
    def start(self, *args, **options):
        super().start(*args, **options)
        for host in self.h.values():
            host.is_raw = True  # Whoever sends connection attempts here is an attacker with a tool

    def honest(self):  # h1 uploads something small and gets an answer
        return constant(self.h[1], 2, 300), constant(self.h[2], 1, 300, size=FULL)

    def check_honest(self, seconds):
        self.assertGreaterEqual(self.share(2, 300, seconds, src=mac(1), src_ip=ip(1), flags=ACK), 0.95)
        self.assertGreaterEqual(self.share(1, 300, seconds, src=mac(2), size=FULL), 0.95)

    def changing(self, what, every):
        def flood(t):
            n = int(t / every) % 250
            change = {"dst_ip": f"10.0.7.{n}"} if what == "target" else {"src": f"02:00:00:00:01:{n:02x}"}
            self.h[4].send(2, 4000, flags=SYN, **change)
        return flood

    def test_h1_changing_the_target_does_not_help(self):
        for every in (1.0, 0.7, 0.3):
            with self.subTest(every=every):
                self.start()
                self.run_for(60, self.changing("target", every), *self.honest())
                self.assertLessEqual(self.share(2, 40000, 60, src=mac(4)), 0.10)
                self.check_honest(60)
                self.assertIn(("port", "limited"), self.network.found("kind", "block"))
                self.assertLess(len(self.network.events), 10, "not one incident per second")

    def test_h1_changing_the_network_card_does_not_help(self):
        for every in (1.0, 0.7, 0.3):
            with self.subTest(every=every):
                self.start()
                self.run_for(60, self.changing("card", every), *self.honest(), constant(self.h[4], 2, 100))
                self.assertLessEqual(self.share(2, 40000, 60, flags=SYN), 0.01)
                self.assertGreaterEqual(self.share(2, 100, 60, src=mac(4)), 0.95, "the own card of the port still works")
                self.check_honest(60)
                self.assertEqual(self.network.found("kind", "block"), [("forged", "dropping")])

    def test_h2_small_packets_from_several_addresses_are_added_up(self):
        for flags in (SYN, ACK):
            with self.subTest(flags=flags):
                self.start()
                self.run_for(20, *[constant(self.h[4], 2, 16500, src_ip=f"10.0.0.{40 + n}", flags=flags) for n in range(3)], *self.honest())
                self.assertLess(self.network.arrived(2, src=mac(4)), 5 * 49500)
                self.check_honest(20)

    def test_h2_many_addresses_at_the_same_time_get_the_port_limited(self):
        self.start()
        self.run_for(20, *[constant(self.h[4], 2, 5000, src_ip=ip(40 + n)) for n in range(8)], *self.honest())
        self.assertLess(self.network.arrived(2, src=mac(4)), 5 * 40000)
        self.assertEqual(self.network.found("kind", "block"), [("port", "limited")], "one rule instead of eight")
        self.check_honest(20)

    def test_a_crowd_behind_one_port_gets_the_way_to_the_target_limited(self):
        self.start(self.policy(h4="shared"))
        cards = [constant(self.h[4], 2, 1500, src=f"02:00:00:00:02:{n:02x}", src_ip=f"10.0.3.{n}") for n in range(40)]
        self.run_for(15, *cards, constant(self.h[4], 1, 200), constant(self.h[1], 2, 5000, protocol=UDP))
        self.assertLess(self.network.arrived(2) - self.network.arrived(2, src=mac(1)), 5 * 60000)
        self.assertGreaterEqual(self.share(1, 200, 15, src=mac(4)), 0.99, "the way to others stays free")
        self.assertGreaterEqual(self.share(2, 5000, 15, src=mac(1)), 0.999)
        self.assertLessEqual(len(self.network.events), 2)

    def test_h2_a_slow_flood_of_connection_attempts_is_found(self):
        for refuses in (False, True):  # The system of the attacker refuses the answers of the server, as with hping3
            with self.subTest(refuses=refuses):
                self.start()
                refusals = [constant(self.h[4], 2, 3000, flags=RST)] if refuses else []
                self.run_for(3, constant(self.h[4], 2, 3000, flags=SYN), *refusals, *self.honest())
                self.assertEqual(self.network.found("kind", "src_ip"), [("flood", ip(4))], "at once")
                self.run_for(17, constant(self.h[4], 2, 3000, flags=SYN), *self.honest())
                self.assertLess(self.network.arrived(2, src=mac(4), flags=SYN), 5 * 3000)
                self.assertEqual(self.network.found("kind", "src_ip", "block"), [("flood", ip(4), "dropping")])
                self.check_honest(20)

    def test_a_client_that_opens_many_connections_is_no_flood(self):
        """4,000 short connections per second. Each has a SYN, and at least two more packets from the client. The last one ends it."""
        self.start()
        self.run_for(10, constant(self.h[1], 2, 4000, flags=SYN), constant(self.h[1], 2, 4000), constant(self.h[1], 2, 4000, flags=FIN | ACK),
                     constant(self.h[2], 1, 12000, size=400))
        self.assertEqual((self.network.events, self.network.blocked()), ({}, set()))

    def test_h2_large_packets_that_nobody_answers_are_a_flood(self):
        for protocol in (TCP, UDP):
            with self.subTest(protocol=protocol):
                self.start()
                self.run_for(20, constant(self.h[4], 2, 30000, protocol=protocol, size=1400), *self.honest())
                self.assertLess(self.network.arrived(2, src=mac(4)), 5 * 30000)
                self.assertEqual(self.network.found("kind", "src_ip", "block"), [("flood", ip(4), "dropping")])

    def test_h2_large_packets_that_are_refused_are_a_flood(self):
        """The server answers each of them with RST. That is no confirmation, however many there are."""
        # One hides behind a real transfer, and one server does not refuse all of them
        for rate, confirmed, share in ((12000, 0, 1), (60000, 0, 1), (100000, 4000, 1), (100000, 0, 0.05)):
            with self.subTest(rate=rate, share=share):
                self.start()
                refusals = self.replies(2, ip(4), 4, flags=RST) if share == 1 else constant(self.h[2], 4, rate * share, flags=RST)
                self.run_for(20, constant(self.h[4], 2, rate, size=1400), refusals, constant(self.h[2], 4, confirmed))
                self.assertLess(self.network.arrived(2, src=mac(4)), 5 * rate)
                self.assertNotIn(mac(2), self.network.blocked(), "the server is the victim")

    def test_an_accomplice_cannot_make_an_attacker_look_like_a_victim(self):
        """h6 sends packets with the address of the server to h4, slowly enough. But nobody answers by opening connections."""
        self.start()
        self.h[2].listens = True
        self.run_for(10, constant(self.h[4], 2, 30000, flags=SYN), constant(self.h[6], 4, 15000, src_ip=ip(2)))
        self.assertLessEqual(self.network.arrived(2, src=mac(4)), 2 * 30000)

    def test_one_rule_stops_connection_attempts_from_changing_addresses(self):
        """The server answers each of them, but it is certain who has started."""
        self.start()
        self.h[2].listens = True
        self.run_for(40, lambda t: self.h[4].send(2, 4000, flags=SYN, src_ip=ip(20 + int(t / 1.2) % 200)), *self.honest())
        self.assertLessEqual(self.share(2, 40000, 40, src=mac(4)), 0.2)
        self.assertEqual({event["src_mac"] for event in self.network.events.values() if event["block"] != "none"}, {mac(4)})
        self.assertLessEqual(len(self.network.events), 5)
        self.check_honest(40)

    def test_two_cards_with_one_address_are_not_strangers_to_each_other(self):
        self.start(self.policy(h4="shared"))
        cards = [constant(self.h[4], 2, 20000, protocol=ICMP, flags=PING, size=80, src=f"02:00:00:00:07:0{n}", src_ip="10.0.7.7") for n in (1, 2)]
        self.run_for(20, *cards, constant(self.h[1], 2, 300))
        self.assertLessEqual(self.share(2, 40000, 20, protocol=ICMP), 0.25)
        self.assertGreaterEqual(self.share(2, 300, 20, src=mac(1)), 0.999)

    def test_the_cards_of_one_port_are_added_up(self):
        self.start(self.policy(h4={"type": "host", "cards": 3}))
        self.run_for(20, *[constant(self.h[4], 2, 10000, protocol=UDP, src=f"02:00:00:00:07:0{n}", src_ip=ip(70 + n)) for n in range(2)],
                     constant(self.h[4], 2, 10000, protocol=UDP), *self.honest())
        self.assertLessEqual(self.share(2, 30000, 20, src_ip=ip(4), protocol=UDP) + self.share(2, 30000, 20, src_ip=ip(70)) + self.share(2, 30000, 20, src_ip=ip(71)), 0.25)
        self.check_honest(20)

    def test_short_floods_do_not_get_time_again_and_again(self):
        """Two seconds of flood every six seconds. The victim was first, so it is not certain who has started."""
        self.start()
        self.h[2].send(4, protocol=UDP)
        answers = self.replies(2, ip(4), 4, protocol=UDP, size=400)
        self.run_for(120, answers, lambda t: self.h[4].send(2, 3000 if t % 6 < 2 else 0, protocol=UDP))
        self.assertLessEqual(self.share(2, 30000, 40), 0.65)

    def test_an_attacker_cannot_send_the_cause_of_its_flood_itself(self):
        """Behind a router: with the address of the server, to another router. So it looks as if the flood were an answer."""
        self.start(self.policy(h4="router", h6="router"))
        self.run_for(3, constant(self.h[6], 2, 10))
        self.run_for(15, constant(self.h[4], 2, 40000, protocol=UDP, src_ip="192.0.2.1"),
                     constant(self.h[4], 6, 40000, protocol=UDP, src_ip=ip(2), dst_ip="192.0.2.1"))
        self.assertLessEqual(self.share(2, 40000, 15, src=mac(4)), 0.2)

    def test_an_accomplice_cannot_confirm_a_flood(self):
        """h6 sends confirmations with the address of the server. They do not come from its port."""
        self.start()
        self.run_for(15, constant(self.h[4], 2, 100000, size=1400), constant(self.h[6], 4, 5000, src_ip=ip(2)))
        self.assertLessEqual(self.share(2, 100000, 15, src=mac(4)), 0.2)

    def test_answers_over_udp_do_not_allow_any_speed(self):
        self.start()
        self.run_for(15, constant(self.h[4], 2, 60000, protocol=UDP, size=1400), constant(self.h[2], 4, 3000, protocol=UDP))
        self.assertLessEqual(self.share(2, 60000, 15, src=mac(4)), 0.2)
        self.assertNotIn(mac(2), self.network.blocked())

    def test_the_server_is_not_blamed_for_a_client_that_floods_during_its_download(self):
        """The system of h4 refuses the answers to its forged attempts. That says nothing about the download."""
        self.start()
        self.h[2].listens = True
        self.run_for(15, self.download(2, 4, 10000), constant(self.h[4], 2, 5000), constant(self.h[4], 2, 8000, flags=SYN))
        self.assertEqual(self.network.blocked(), {mac(4)})
        self.assertEqual({event["src_mac"] for event in self.network.events.values()}, {mac(4)})

    def test_a_flood_with_content_is_found_by_its_answers_at_another_switch(self):
        self.start()
        self.run_for(10, constant(self.h[4], 2, 40000, size=154), self.replies(2, ip(4), 4))
        self.assertLess(self.network.arrived(2, src=mac(4)), 5 * 40000)
        self.assertEqual(self.network.blocked(), {mac(4)})

    def test_a_flood_with_content_below_every_limit_is_found_by_its_answers(self):
        for attacker, address in ((4, 4), (6, 4), (1, 1)):
            with self.subTest(attacker=attacker, address=address):
                self.start()
                self.run_for(10, constant(self.h[attacker], 2, 19000, protocol=UDP, size=154, src_ip=ip(address)), self.replies(2, ip(address), address, protocol=UDP))
                self.assertLessEqual(self.share(2, 19000, 10, src=mac(attacker)), 0.4)
                self.assertEqual(self.network.blocked(), {mac(attacker)})

    def test_h2_large_packets_from_several_addresses_are_added_up(self):
        for protocol, rate in ((UDP, 6000), (TCP, 2000), (ICMP, 6000)):
            with self.subTest(protocol=protocol):
                self.start()
                self.run_for(15, *[constant(self.h[4], 2, rate, protocol=protocol, size=1400, src_ip=ip(20 + n)) for n in range(9)], *self.honest())
                self.assertLess(self.network.arrived(2, src=mac(4)), 5 * 9 * rate)
                self.check_honest(15)

    def test_h1_many_targets_behind_a_router_are_added_up(self):
        for size in (60, 1400):
            with self.subTest(size=size):
                self.start(self.policy(h4="router"))
                self.run_for(15, *[constant(self.h[1], 4, 2500, protocol=UDP, size=size, dst_ip=f"192.168.1.{n}") for n in range(25)])
                self.assertLess(self.network.arrived(4), 5 * 62500)
                self.assertEqual(self.network.found("kind", "block"), [("port", "limited")])

    def test_h4_packets_without_a_connection_are_found_behind_a_download(self):
        """The server refuses them. Nobody can do the same to a victim by using its address."""
        for by_owner in (True, False):
            with self.subTest(by_owner=by_owner):
                self.start()
                download = self.download(2, 4, 80000), constant(self.h[4], 2, 40000)
                self.run_for(3, *download)
                attacker = self.h[4 if by_owner else 6]
                refusals = self.replies(2, ip(4), 4, lambda packet: packet.size == 60, flags=RST)
                self.run_for(15, *download, constant(attacker, 2, 30000, size=60, src_ip=ip(4)), refusals)
                self.assertLess(self.network.arrived(2, size=60), 5 * 30000)
                self.assertEqual(self.network.blocked(), {attacker.mac})
                if not by_owner:
                    self.assertGreaterEqual(self.share(4, 80000, 18, size=FULL), 0.999)

    def test_h3_many_forged_cards_do_not_get_a_client_blocked(self):
        for kind in ("host", "shared"):
            with self.subTest(kind):
                self.start(self.policy(h4=kind))
                cards = [constant(self.h[4], 2, 1500, flags=SYN, src=f"02:00:00:00:02:{n:02x}", src_ip=f"10.0.3.{n}") for n in range(40)]
                self.run_for(20, *cards, constant(self.h[1], 2, 5000, protocol=UDP))
                self.assertGreaterEqual(self.share(2, 5000, 20, src=mac(1)), 0.999)
                self.assertNotIn(mac(1), self.network.blocked())
                self.assertLess(self.network.arrived(2) - self.network.arrived(2, src=mac(1)), 5 * 60000)

    def test_h4_a_flood_cannot_hide_behind_a_download(self):
        for name, change in (("connection attempts", {"flags": SYN}), ("UDP", {"protocol": UDP, "flags": SYN})):
            with self.subTest(name):
                self.start()
                download = constant(self.h[2], 4, 80000, size=FULL), constant(self.h[4], 2, 40000)
                self.run_for(5, *download)
                self.assertEqual(self.network.events, {})
                self.run_for(15, *download, constant(self.h[4], 2, 30000, size=60, **change))
                self.assertLess(self.network.arrived(2, size=60), 5 * 30000)
                self.assertGreaterEqual(self.share(4, 80000, 20, size=FULL), 0.99)
                self.assertGreaterEqual(self.share(2, 40000, 20, flags=ACK, size=54), 0.99)

    def test_h4_a_very_fast_download_goes_on_while_its_receiver_opens_connections(self):
        """Found in the lab: h4 also refuses the answers to its forged connection attempts, among its confirmations."""
        for server in (2, 7):  # measured before and after h4
            with self.subTest(server=server):
                self.start()
                self.network.meet((4, server))
                download = constant(self.h[server], 4, 400000, size=FULL), constant(self.h[4], server, 60000)
                self.run_for(3, *download)
                attempts = constant(self.h[4], server, 60000, flags=SYN, size=60), constant(self.h[4], 1, 5)
                self.run_for(1, *download, *attempts, constant(self.h[4], server, 55000, flags=RST, size=54))
                self.run_for(11, *download, *attempts)
                self.assertGreaterEqual(self.share(4, 400000, 15, size=FULL), 0.99)
                self.assertGreaterEqual(self.share(server, 60000, 15, flags=ACK, size=54), 0.99)
                self.assertLess(self.network.arrived(server, size=60), 5 * 60000)

    def test_h2_normal_traffic_of_the_same_host_is_not_blocked_with_the_flood(self):
        self.start()
        self.run_for(1, *[constant(self.h[4], 2, 9000, src_ip=ip(n)) for n in (41, 42, 43)], constant(self.h[4], 2, 20, protocol=UDP))
        self.run_for(10, constant(self.h[4], 2, 20, protocol=UDP))
        self.assertGreaterEqual(self.share(2, 20, 11, protocol=UDP), 0.95)
        self.assertEqual({event["src_ip"] for event in self.network.events.values()}, {ip(41), ip(42), ip(43)})
        self.assertNotIn("port", self.kinds(), "one flood with several addresses is not several floods")

    def test_what_is_left_of_a_sum_is_judged_again(self):
        """The fast flow is a flood of its own. Without it, the others are no flood at all."""
        self.start()
        others = [constant(self.h[4], 2, 3000, protocol=UDP, src_ip=ip(n)) for n in (41, 42)]
        self.run_for(15, constant(self.h[4], 2, 40000, flags=SYN), *others)
        self.assertEqual({event["src_ip"] for event in self.network.events.values() if event["block"] != "none"}, {ip(4)})
        for n in (41, 42):
            self.assertGreaterEqual(self.share(2, 3000, 15, src_ip=ip(n)), 0.999)

    def test_m1_a_copied_identity_does_not_hurt_its_owner(self):
        for attacker in (4, 6):  # on the next switch, and far away
            with self.subTest(attacker=attacker):
                self.start()
                self.run_for(3, *self.honest())
                self.run_for(20, *self.honest(), constant(self.h[attacker], 2, 40000, flags=SYN, src=mac(1), src_ip=ip(1)))
                self.check_honest(23)
                self.assertEqual(self.network.arrived(2, flags=SYN), 0)
                self.assertNotIn(mac(1), self.network.blocked())

    def test_a_copied_card_is_refused_also_at_a_shared_port(self):
        self.start(self.policy(h4="shared", h6="shared"))
        self.run_for(3, *self.honest())
        self.run_for(20, *self.honest(), constant(self.h[4], 2, 40000, flags=SYN, src=mac(1), src_ip=ip(1)), constant(self.h[4], 2, 100, protocol=UDP))
        self.check_honest(23)
        self.assertLess(self.network.arrived(2, flags=SYN), 100)
        self.assertGreaterEqual(self.share(2, 100, 20, src=mac(4)), 0.95, "others at the port go on")

    def test_a_forged_address_is_stopped_where_it_enters(self):
        """h6 uses the IP address of h1. The server answers h1, which refuses that."""
        self.start()
        self.run_for(3, *self.honest())
        self.run_for(20, *self.honest(), constant(self.h[6], 2, 40000, flags=SYN, src_ip=ip(1)))
        self.check_honest(23)
        self.assertLess(self.network.arrived(2, src=mac(6)), 5 * 40000)
        rules = {switch.id for switch in self.network.switches.values() for rule in switch.all_rules()
                 if switch_rules.is_block(rule.message.cookie)}
        self.assertEqual((self.network.blocked(), rules), ({mac(6)}, {6}))

    def test_only_the_attacker_is_blocked_wherever_the_victims_are(self):
        """The switches are measured one after the other. The victims can come before the attacker, and the server may
        never have heard of the host whose address is used."""
        for victim, attacker, server in ((3, 8, 2), (3, 8, 7), (5, 4, 2), (1, 8, 7), (8, 3, 7), (5, 6, 7)):
            for listens in (True, False):
                for is_known in (True, False):
                    with self.subTest(victim=victim, attacker=attacker, server=server, listens=listens, is_known=is_known):
                        self.start()
                        self.h[2].listens = self.h[server].listens = listens
                        normal = [constant(self.h[victim], server, 100)] if is_known else []
                        self.run_for(2, *normal)
                        self.run_for(8, *normal, constant(self.h[attacker], server, 40000, flags=SYN, src_ip=ip(victim)))
                        self.assertEqual(self.network.blocked(), {mac(attacker)})
                        self.assertLess(self.network.arrived(server, src=mac(attacker)), 5 * 40000)

    def test_only_the_attacker_is_blocked_if_the_victim_talks_to_the_server(self):
        """S2-06. The computer of the victim refuses every answer that it has not asked for."""
        for attacker, victim in ((6, 1), (1, 5), (1, 3), (4, 3), (4, 1)):
            for seed in range(3):
                with self.subTest(attacker=attacker, victim=victim, seed=seed):
                    self.start()
                    self.network.order.seed(seed)
                    normal = constant(self.h[victim], 2, 300), constant(self.h[2], victim, 300, size=FULL)
                    self.run_for(3, *normal)
                    self.run_for(20, *normal, constant(self.h[attacker], 2, 40000, flags=SYN, src_ip=ip(victim)))
                    self.assertEqual(self.network.blocked(), {mac(attacker)})
                    self.assertGreaterEqual(self.share(2, 300, 23, src=mac(victim), flags=ACK), 0.999)
                    self.assertGreaterEqual(self.share(victim, 300, 23, src=mac(2), size=FULL), 0.999)
                    self.assertLessEqual(self.network.arrived(2, src=mac(attacker)), 3 * 40000)

    def test_it_does_not_help_to_make_the_victim_speak_first(self):
        """S2-01. The victim has sent a ping to the attacker, or the attacker has made it answer to a ping to everybody."""
        def victim_first(attacker, addresses):
            for address in addresses:
                self.h[2].send(attacker, protocol=ICMP, flags=PING, dst_ip=address)

        def forged_first(attacker, addresses):
            for address in addresses:
                self.h[attacker].send(2, dst=EVERYONE, protocol=ICMP, flags=PING, src_ip=address)
        for trick in (victim_first, forged_first):
            for attacker, count, kind in itertools.product((1, 4), (1, 3, 8), ("ping", "udp")):
                with self.subTest(trick=trick.__name__, attacker=attacker, addresses=count, kind=kind):
                    self.start()
                    addresses, rate = [ip(attacker), *[ip(40 + n) for n in range(count - 1)]], 40000 if count < 8 else 16000
                    trick(attacker, addresses)
                    honest = constant(self.h[5], 2, 3000), constant(self.h[2], 5, 3000, size=FULL)
                    self.run_for(1, *honest)
                    change = {"protocol": ICMP, "flags": PING, "size": 98} if kind == "ping" else {"protocol": UDP, "size": 80}
                    answers = [self.replies(2, address, attacker, lambda packet: packet.protocol == UDP, protocol=UDP, size=80, dst_ip=address)
                               for address in addresses] if kind == "udp" else []
                    self.run_for(20, *honest, *answers, *[constant(self.h[attacker], 2, rate, src_ip=address, **change) for address in addresses])
                    self.assertLessEqual(self.share(2, rate * count, 20, src=mac(attacker)), 0.25)
                    self.assertGreaterEqual(self.share(5, 3000, 21, size=FULL), 0.999, "others can still download from the victim")
                    self.assertNotIn("port", {event["kind"] for event in self.network.events.values() if event["src_mac"] != mac(attacker)})
                    before = self.network.arrived(2, src=mac(attacker))
                    self.run_for(5, *honest, *answers, *[constant(self.h[attacker], 2, rate, src_ip=address, **change) for address in addresses])
                    self.assertLessEqual((self.network.arrived(2, src=mac(attacker)) - before) / 5, SLOW_PACKETS_PER_SECOND * 1.01)
                    self.assertNotIn(mac(2), self.network.blocked(), "only for a moment, until it is clear who only answers")

    def test_a_flood_with_few_or_large_answers_is_stopped_although_the_victim_was_first(self):
        """Then only the attacker sends too many small packets, so nobody asks what has caused the answers."""
        for addresses, rate, share, size in ((1, 30000, 0.52, 80), (1, 30000, 1, 400), (8, 16000, 1, 400)):
            for attacker in (1, 4):
                with self.subTest(addresses=addresses, share=share, size=size, attacker=attacker):
                    self.start()
                    names = [ip(attacker), *[ip(40 + n) for n in range(addresses - 1)]]
                    for name in names:
                        self.h[2].send(attacker, protocol=UDP, dst_ip=name)
                    done = Counter()

                    def answer(_):
                        for name in names:
                            count = int(self.network.arrived(2, src_ip=name, protocol=UDP) * share)
                            self.h[2].send(attacker, count - done[name], protocol=UDP, size=size, dst_ip=name)
                            done[name] = count
                    self.run_for(20, answer, *[constant(self.h[attacker], 2, rate, protocol=UDP, src_ip=name) for name in names])
                    self.assertLessEqual(self.share(2, rate * addresses, 20, src=mac(attacker)), 0.25)
                    self.assertNotIn(mac(2), self.network.blocked())

    def test_the_answers_to_a_split_flood_are_not_blocked(self):
        """Its victim can be measured first."""
        for seed in range(4):
            with self.subTest(seed=seed):
                self.start()
                self.network.order.seed(seed)
                names = [ip(40 + n) for n in range(5)]
                self.run_for(10, *[constant(self.h[4], 2, 10000, protocol=ICMP, flags=PING, size=80, src_ip=name) for name in names])
                self.assertEqual({event["block"] for event in self.network.events.values() if event["src_mac"] == mac(2)} - {"none"}, set())
                self.assertLessEqual(self.share(2, 50000, 10, src=mac(4)), 0.4)

    def test_a_flood_that_is_answered_cannot_change_its_address_either(self):
        """The answers are as many as the pings, so it is not certain who has started. Only the way between the two is limited."""
        for kind, is_victim_first in (("host", False), ("shared", False), ("router", False), ("host", True)):
            with self.subTest(kind, is_victim_first=is_victim_first):
                self.start(self.policy(h4=kind))
                for n in range(60) if is_victim_first else ():
                    self.h[2].send(4, protocol=ICMP, flags=PING, dst_ip=ip(20 + n))
                honest = constant(self.h[5], 2, 3000), constant(self.h[2], 5, 3000, size=FULL), constant(self.h[4], 1, 300)
                known = constant(self.h[4], 2, 300), constant(self.h[2], 4, 300, size=FULL)
                self.run_for(12, *honest, *known)
                self.run_for(60, *honest, *known, lambda t: self.h[4].send(2, 4000, protocol=ICMP, flags=PING, size=98, src_ip=ip(20 + int(t / 1.2) % 200)))
                self.assertLessEqual(self.share(2, 40000, 60, protocol=ICMP), 0.15)
                for host, rate, packets in ((2, 3000, {"src": mac(5)}), (5, 3000, {"size": FULL}), (1, 300, {"src": mac(4)}),
                                            (2, 300, {"src": mac(4), "flags": ACK, "protocol": TCP}), (4, 300, {"size": FULL})):
                    self.assertGreaterEqual(self.share(host, rate, 72, **packets), 0.99)
                self.assertLessEqual(len(self.network.events), 12, "not a new incident for each address")

    def test_a_cable_reset_does_not_end_the_limit_of_a_port(self):
        """S2-02"""
        self.start()
        self.run_for(5, self.changing("target", 1.0))
        self.assertIn(("port", "limited"), self.network.found("kind", "block"))
        before = self.network.arrived(2, protocol=UDP)
        for n in range(12):
            self.network.port_status(4, is_up=False)
            self.run_for(5, constant(self.h[4], 2, 100000, protocol=UDP, src=f"02:00:00:00:09:{n:02x}", src_ip=f"10.0.8.{n}"))
        self.assertLessEqual((self.network.arrived(2, protocol=UDP) - before) / 100000 / 60, 0.1)

    def test_the_wrong_one_behind_a_router_is_not_blamed_for_connection_attempts(self):
        self.check_blame("router")

    def test_the_wrong_one_at_a_shared_port_is_not_blamed_for_connection_attempts(self):
        self.check_blame("shared")

    def check_blame(self, kind):
        """S2-10. The switch counts them for the whole port, and here none of them belongs to a flow that is known."""
        for count in (5, 0):
            with self.subTest(others=count):
                self.start(self.policy(h4=kind))
                users = [{"src_ip": f"10.0.4.{n}"} | ({"src": f"02:00:00:00:03:{n:02x}"} if kind == "shared" else {}) for n in range(1, count + 1)]
                normal = [constant(self.h[4], 2, 200 + 20 * n, **who) for n, who in enumerate(users)]
                # One of them downloads. Its confirmations are as many as the connection attempts (found in the lab).
                loader = {"src_ip": "10.0.4.9"} | ({"src": "02:00:00:00:03:09"} if kind == "shared" else {})
                back = {"dst_ip": loader["src_ip"]} | ({"dst": loader["src"]} if kind == "shared" else {})
                normal += [constant(self.h[4], 2, 5000, **loader), constant(self.h[2], 4, 60000, size=FULL, **back), constant(self.h[4], 2, 10, flags=SYN, **loader)]
                opening = [constant(self.h[4], 1, 10, flags=SYN, **who) for who in users]
                self.run_for(5, *normal, *opening)
                numbers = itertools.count()

                def flood(_):
                    for n in itertools.islice(numbers, 500):
                        if kind == "router":
                            self.h[4].send(2, flags=SYN, src_ip=f"{20 + n % 200}.{n // 200 % 250}.{n // 50000 % 250}.7")
                        else:
                            self.h[4].send(2, flags=SYN, dst_ip=f"10.7.{n // 250 % 250}.{n % 250}")
                self.run_for(8, flood, *normal, *opening)
                self.assertIn(("port", "limited"), self.network.found("kind", "block"))
                named = {event["src_ip"] for event in self.network.events.values()} | {event["src_mac"] for event in self.network.events.values()}
                self.assertEqual(named & {value for who in [*users, loader] for value in who.values()}, set())
                self.assertGreaterEqual(self.share(2, 5000, 13, flags=ACK, **loader), 0.999)
                self.assertGreater(self.share(2, 10, 13, flags=SYN, **loader), 0.05, "new connections have to share the limit")
                for n, who in enumerate(users):
                    self.assertGreaterEqual(self.share(2, 200 + 20 * n, 13, flags=ACK, **who), 0.999)
                    self.assertGreaterEqual(self.share(1, 10, 13, flags=SYN, **who), 0.99, "new connections to others")

    def test_known_users_keep_their_connection_when_their_port_is_limited(self):
        """S2-11. Three seconds of flood a minute would otherwise be enough to cut off everybody at the same port."""
        for kind in ("router", "shared"):
            with self.subTest(kind):
                self.start(self.policy(h4=kind))
                users = [{"src_ip": f"10.0.4.{n}"} | ({"src": f"02:00:00:00:03:{n:02x}"} if kind == "shared" else {}) for n in range(4)]
                normal = [constant(self.h[4], 2, 1000, **who) for who in users]
                bad = [{"src_ip": f"10.0.5.{n}"} | ({"src": f"02:00:00:00:05:{n:02x}"} if kind == "shared" else {}) for n in range(30)]
                self.run_for(12, *normal)
                self.run_for(15, *normal, *[lambda t, who=who, n=n: self.h[4].send(2, 1700 if n // 3 == int(t) % 10 else 0, **who) for n, who in enumerate(bad)])
                self.run_for(15, *normal, *[constant(self.h[4], 2, 3000, **who) for who in bad])
                self.assertIn(("port", "limited"), self.network.found("kind", "block"))
                for who in users:
                    self.assertGreaterEqual(self.share(2, 1000, 42, **who), 0.99)

    def test_a_flood_cannot_hide_behind_a_slow_transfer(self):
        """S2-16"""
        self.start()
        self.run_for(15, constant(self.h[4], 2, 200000, size=1400, flags=0), constant(self.h[4], 2, 2200, size=FULL), constant(self.h[2], 4, 1100))
        self.assertLessEqual(self.share(2, 200000, 15, flags=0), 0.2)

    def test_a_late_evaluation_changes_nothing(self):
        """S2-12. If the computer is busy, the counters wait before somebody looks at them."""
        for late in (0, 3.5, 6):
            with self.subTest(late=late):
                self.start()
                self.network.late = late
                self.run_for(20, constant(self.h[4], 2, 6000, flags=SYN), constant(self.h[2], 1, 120000, size=FULL), constant(self.h[1], 2, 60000))
                # Two measurements are needed, and the next one starts when the last one has been looked at
                self.assertLessEqual(self.network.arrived(2, src=mac(4)), 6000 * (2 * (math.ceil(late) + 1) + 1))
                self.assertGreaterEqual(self.share(2, 60000, 20, src=mac(1)), 0.999)
                self.assertGreaterEqual(self.share(1, 120000, 20, size=FULL), 0.999)

    def test_random_network_cards_cost_neither_memory_nor_rules(self):
        """S2-04 and S2-05"""
        for port in ("shared", "router", {"type": "shared", "macs": [mac(4)]}):
            with self.subTest(port=port):
                self.start(self.policy(h4=port))
                numbers, controller = itertools.count(), self.network.controller

                def cards(_):
                    for n in itertools.islice(numbers, 100):
                        self.h[4].send(2, src=f"02:00:{n >> 24:02x}:{n >> 16 & 255:02x}:{n >> 8 & 255:02x}:{n & 255:02x}", src_ip=f"10.8.{n // 250 % 250}.{n % 250}")
                self.run_for(25, cards, constant(self.h[4], 1, 100), constant(self.h[3], 2, 40000, flags=SYN))
                self.assertLessEqual(sum(map(len, controller.cards.values())), 4 * MAX_NEW_HOSTS_PER_PORT)
                self.assertLessEqual(len(controller.homes), 4 * MAX_NEW_HOSTS_PER_PORT)
                self.assertLessEqual(len(controller.rules), 5)
                self.assertLessEqual(len(self.network.events), 6)
                self.assertLessEqual(self.network.arrived(2, src=mac(3)), 3 * 40000, "a flood from another port of the switch")
                if port != "router":
                    self.assertGreaterEqual(self.share(1, 100, 25, src=mac(4)), 0.95)

    def test_copied_cards_cannot_use_up_the_rules(self):
        self.start(self.policy(h4="shared", h5="shared"))
        cards = [f"02:00:00:00:06:{n:02x}" for n in range(45)]
        self.run_for(20, *[constant(self.h[n], 2, 20, src=card, src_ip=f"10.0.6.{i}") for n in (4, 5) for i, card in enumerate(cards)])
        ports = Counter((block.dpid, block.name[1]) for block in self.network.controller.rules.values() if block.name[0] == "card")
        self.assertEqual(max(ports.values()), MAX_CARD_BLOCKS)

        self.start(self.policy(h4="shared", h5="shared"))
        with mock.patch.object(mitigation, "MAX_BLOCKS_PER_SWITCH", MAX_CARD_BLOCKS):  # As if there were many such ports
            self.run_for(20, *[constant(self.h[n], 2, 20, src=card, src_ip=f"10.0.6.{i}") for n in (4, 5) for i, card in enumerate(cards)])
            self.run_for(10, constant(self.h[3], 2, 40000, flags=SYN))
        self.assertLessEqual(self.share(2, 40000, 10, src=mac(3)), 0.2, "there is still room for a block against a flood")

    def test_the_attacked_server_is_never_blocked(self):
        for flags, listens in ((SYN, True), (SYN, False), (ACK, True)):
            for address in (ip(4), ip(1)):
                with self.subTest(flags=flags, listens=listens, address=address):
                    self.start()
                    self.h[2].listens = listens
                    answers = constant(self.h[2], 4 if address == ip(4) else 1, 40000, flags=RST) if flags == ACK else lambda t: None
                    self.run_for(1, constant(self.h[4], 2, 40000, flags=flags, src_ip=address), answers)
                    self.run_for(10, constant(self.h[4], 2, 40000, flags=flags, src_ip=address))
                    self.assertEqual(self.network.blocked(), {mac(4)})

    def test_a_flood_from_many_ports_is_stopped_at_the_strongest(self):
        self.start()
        floods = [constant(self.h[n], 2, 14000) for n in (3, 4, 5, 6, 7)]
        self.run_for(20, *floods, constant(self.h[1], 2, 9000, protocol=UDP))
        self.assertGreaterEqual(self.share(2, 9000, 20, src=mac(1)), 0.999, "the slower client is not stopped")
        self.assertEqual(self.kinds(), {"distributed", "slow_flood"}, "nobody answers the slower client here, so there is a warning")
        self.assertEqual({event["block"] for event in self.network.events.values() if event["kind"] == "slow_flood"}, {"none"})
        self.assertLessEqual(self.network.arrived(2) / 20, 60000)

    def test_a_block_is_renewed_while_the_flood_goes_on(self):
        self.start()
        self.run_for(3 * BLOCK_SECONDS, constant(self.h[4], 2, 40000, flags=SYN))
        self.assertLess(self.share(2, 40000, 1, src=mac(4)), 2, "only the first second got through")
        attacks = [event for event in self.network.events.values() if event["kind"] == "flood"]
        self.assertEqual(len(attacks), 1)

    def test_a_block_has_to_end_sometimes(self):
        """Then everything is judged again, so a wrong block does not last for ever."""
        self.start()
        with mock.patch.object(mitigation, "MAX_RENEWALS", 1):
            self.run_for(3 * BLOCK_SECONDS, constant(self.h[4], 2, 40000, flags=SYN))
        self.assertEqual(len([event for event in self.network.events.values() if event["kind"] == "flood"]), 2)

    def test_a_limited_port_is_free_again_when_only_normal_traffic_is_left(self):
        """Also if that is more than the limit. Otherwise a busy server would stay limited for ten minutes."""
        self.start()
        normal = constant(self.h[4], 2, 3000, size=FULL), constant(self.h[2], 4, 1500)
        self.run_for(10, *normal, self.changing("target", 1.0))
        self.assertIn(("port", "limited"), self.network.found("kind", "block"))
        self.run_for(BLOCK_SECONDS + 5, *normal)
        before = self.network.arrived(2, src=mac(4), size=FULL)
        self.run_for(5, *normal)
        self.assertEqual(self.network.arrived(2, src=mac(4), size=FULL) - before, 5 * 3000)

    def test_a_block_ends_after_the_flood(self):
        self.start()
        self.run_for(5, constant(self.h[4], 2, 40000, flags=SYN))
        self.run_for(BLOCK_SECONDS + 5)
        self.assertEqual(self.network.blocked(), set())
        (state,) = {event["block"] for event in self.network.events.values() if event["kind"] == "flood"}
        self.assertEqual(state, "expired")
        (dropped,) = {event["dropped_packets"] for event in self.network.events.values() if event["kind"] == "flood"}
        ignored = 5 * 40000 - dropped - self.network.arrived(2, src=mac(4))
        self.assertLess(ignored, 100, "those that have reached the controller before the forwarding rule worked")

    def test_ipv6_floods_are_limited(self):
        self.start()
        self.run_for(20, constant(self.h[4], 2, 400000, kind=0x86DD, size=60), constant(self.h[1], 2, 300, kind=0x86DD))
        self.assertLess(self.network.arrived(2, src=mac(4)), 400000 * 2 + 21 * MAX_NORMAL_PKTS_PER_S)
        self.assertGreaterEqual(self.share(2, 300, 20, src=mac(1)), 0.999)
        self.assertEqual(self.network.found("kind", "block"), [("port", "limited")])
        self.assertGreater(max(event["dropped_packets"] for event in self.network.events.values()), 10 * 300000)

    def test_a_fast_download_over_ipv6_goes_on(self):
        """Its confirmations look like a flood, because nobody examines IPv6. So the limit is not below what is normal."""
        self.start()
        self.run_for(20, constant(self.h[2], 1, 110000, kind=0x86DD, size=FULL), constant(self.h[1], 2, 55000, kind=0x86DD, size=86))
        self.assertGreaterEqual(self.share(2, 55000, 20, src=mac(1)), 0.9)


class NormalUsers(NetworkTest):
    """Nobody here attacks, or only somebody else does. Not a single packet of the others may be missing."""
    def test_m2_a_transfer_may_be_as_fast_as_the_line(self):
        for policy in (POLICY, None):
            for sender, receiver in ((1, 2), (2, 1), (2, 5)):  # on the same switch, and far away
                with self.subTest(policy=bool(policy), sender=sender, receiver=receiver):
                    self.start(policy)
                    self.run_for(60, constant(self.h[sender], receiver, 170000, size=FULL), constant(self.h[receiver], sender, 85000))
                    self.assertGreaterEqual(self.share(receiver, 170000, 60), 0.999)
                    self.assertGreaterEqual(self.share(sender, 85000, 60), 0.999)
                    self.check_quiet()

    def test_a_transfer_goes_on_while_the_server_is_attacked(self):
        self.start()
        transfer = constant(self.h[1], 2, 100000, size=FULL), constant(self.h[2], 1, 50000)
        self.run_for(3, *transfer)
        self.run_for(15, *transfer, constant(self.h[4], 2, 40000, flags=SYN))
        self.assertGreaterEqual(self.share(2, 100000, 18, size=FULL), 0.999)
        self.assertGreaterEqual(self.share(1, 50000, 18, src=mac(2)), 0.999)

    def test_random_normal_traffic_is_never_blocked(self):
        """Ten conversations between random hosts at a time: transfers that are confirmed, streams, questions and answers."""
        for seed in range(12):
            with self.subTest(seed=seed):
                choose = random.Random(seed)
                self.start(choose.choice([POLICY, None]))
                self.network.meet(*[(a, b) for a in HOSTS for b in HOSTS if a < b])
                traffic = []
                for _ in range(10):
                    a, b = choose.sample(list(HOSTS), 2)
                    rate, kind = int(10 ** choose.uniform(1, 5)), choose.choice(["transfer", "transfer", "stream", "questions"])
                    if kind == "transfer":
                        traffic += [constant(self.h[a], b, rate, size=FULL), constant(self.h[b], a, max(1, int(rate * choose.uniform(0.03, 0.5))))]
                    elif kind == "stream":
                        traffic.append(constant(self.h[a], b, min(rate, 15000), protocol=UDP, size=1300))
                    else:
                        traffic += [constant(self.h[a], b, min(rate, 3000), protocol=UDP, size=80), constant(self.h[b], a, min(rate, 3000), protocol=UDP, size=300)]
                self.run_for(6, *traffic)
                self.check_quiet()

    def test_a_restarted_controller_does_not_interrupt_anybody(self):
        for policy in (POLICY, None):
            with self.subTest(policy=bool(policy)):
                self.start(policy)
                everybody = constant(self.h[1], 5, 100000, size=FULL), constant(self.h[5], 1, 50000), constant(self.h[3], 2, 200)
                self.run_for(5, *everybody)
                self.network.restart_controller()
                self.run_for(10, *everybody)
                self.assertGreaterEqual(self.share(5, 100000, 15), 0.999)
                self.assertGreaterEqual(self.share(1, 50000, 15), 0.999)
                self.assertGreaterEqual(self.share(2, 200, 15), 0.999)
                self.check_quiet()

    def test_a_transfer_goes_on_while_the_other_switch_is_measured_late(self):
        self.start()
        transfer = constant(self.h[1], 5, 100000, size=FULL), constant(self.h[5], 1, 50000)
        self.run_for(3, *transfer)
        slow = self.network.switches[6]
        show, waiting = slow.show_rules, []
        slow.show_rules = lambda message: waiting.append((self.network.now, message))

        def answer(_):  # 6 seconds later
            while waiting and self.network.now - waiting[0][0] >= 6:
                show(waiting.pop(0)[1])
        self.run_for(30, *transfer, answer)
        self.assertGreaterEqual(self.share(5, 100000, 33), 0.999)
        self.check_quiet()

    def test_nobody_can_have_a_transfer_blocked_by_using_the_address_of_the_sender(self):
        """The attackers send with the IP address of h1. The server h7 refuses that, and its refusals go to h1."""
        for upload, attackers, rate in ((10000, (6,), 10000), (60000, (3, 5, 6), 16000), (100000, (6,), 60000)):
            for server in (2, 7):
                with self.subTest(upload=upload, server=server):
                    self.start()
                    self.network.meet((1, server))
                    transfer = constant(self.h[1], server, upload, size=FULL), constant(self.h[server], 1, upload // 2)
                    self.run_for(3, *transfer)
                    refused = rate * len(attackers)

                    refusals = self.replies(server, ip(1), 1, lambda packet: packet.size == 60, flags=RST)
                    self.run_for(15, *transfer, *[constant(self.h[n], server, rate, src_ip=ip(1), size=60) for n in attackers], refusals)
                    self.assertGreaterEqual(self.share(server, upload, 18, src=mac(1)), 0.999, refused)
                    self.assertNotIn(mac(1), self.network.blocked())
                    self.assertNotIn(mac(server), self.network.blocked())

    def test_nobody_can_have_a_transfer_blocked_with_a_slow_flood_either(self):
        """The packets with the address of the sender are refused, but they are too few to be a flood."""
        for victim, attacker, (rate, forged, size) in itertools.product((1, 5), (4, 6, 7), ((10000, 6000, 80), (60000, 30000, 154))):
            for seed in range(2):
                with self.subTest(victim=victim, attacker=attacker, rate=rate, seed=seed):
                    self.start()
                    self.network.order.seed(seed)
                    upload = constant(self.h[victim], 2, rate, size=FULL), constant(self.h[2], victim, rate // 2)
                    self.run_for(3, *upload)
                    refusals = self.replies(2, ip(victim), victim, lambda packet: packet.size == size, flags=RST)
                    self.run_for(15, *upload, refusals, constant(self.h[attacker], 2, forged, src_ip=ip(victim), size=size))
                    self.assertGreaterEqual(self.share(2, rate, 18, size=FULL), 0.999)
                    self.assertGreaterEqual(self.share(victim, rate // 2, 18, flags=ACK), 0.999)
                    self.assertEqual(self.network.blocked() - {mac(attacker)}, set())

    def test_a_victim_stays_free_however_often_its_address_is_used(self):
        self.start()
        normal = constant(self.h[1], 2, 300), constant(self.h[2], 1, 300, size=FULL)
        for attacker in (3, 4, 5, 6, 7, 8):
            self.run_for(8, *normal, lambda t, n=attacker: self.h[n].send(2, 4000 if t < 4 else 0, flags=SYN, src_ip=ip(1)))
        self.assertGreaterEqual(self.share(2, 300, 48, src=mac(1), flags=ACK), 0.999)
        self.assertGreaterEqual(self.share(1, 300, 48, size=FULL), 0.999)
        self.assertEqual({event["src_mac"] for event in self.network.events.values() if event["block"] != "none"}, {mac(n) for n in range(3, 9)})

    def test_a_client_is_not_blamed_for_a_server_that_sends_too_much(self):
        self.start()
        self.run_for(20, constant(self.h[1], 2, 300, protocol=UDP), constant(self.h[2], 1, 25000, protocol=UDP))
        self.assertGreaterEqual(self.share(2, 300, 20), 0.999)
        self.assertEqual({event["src_mac"] for event in self.network.events.values()}, {mac(2)})

    def test_many_targets_behind_a_router_are_not_one_target(self):
        """A resolver that asks ten servers in the Internet."""
        self.start(self.policy(h4="router"))
        self.run_for(15, *[constant(self.h[1], 4, 2500, protocol=UDP, dst_ip=f"192.0.2.{n}") for n in range(10)],
                     *[constant(self.h[4], 1, 2500, protocol=UDP, size=200, src_ip=f"192.0.2.{n}") for n in range(10)])
        self.assertGreaterEqual(self.share(4, 25000, 15), 0.999)
        self.check_quiet()

    def test_hosts_find_each_other_while_a_server_looks_for_thousands(self):
        self.check_arp(self.policy(h4="router"))

    def test_the_same_without_a_policy(self):
        self.check_arp(None)

    def check_arp(self, policy):
        """Found in the lab. A server answers every forged address of its own network, and asks everybody who has it. Its
        answers to others who look for it got lost among these questions, and after some seconds nobody could reach it."""
        self.start(policy)
        numbers = itertools.count()

        def ask(_):
            for n in itertools.islice(numbers, 500):
                self.h[2].send(1, dst=EVERYONE, kind=ARP, protocol=None, dst_ip=f"10.{n // 62500 + 60}.{n // 250 % 250}.{n % 250}")

        def flood(_):
            for n in itertools.islice(numbers, 500):
                self.h[4].send(2, flags=SYN, src_ip=f"10.{n // 62500 + 60}.{n // 250 % 250}.{n % 250}")
        self.run_for(20, ask, flood, *[constant(self.h[a], b, 2, kind=ARP, protocol=None) for a, b in ((4, 2), (2, 4), (5, 2), (2, 5))])
        for host, sender in ((2, 4), (4, 2), (2, 5), (5, 2)):
            self.assertGreaterEqual(self.share(host, 2, 20, kind=ARP, src=mac(sender), dst=mac(host)), 0.95)

    def test_the_busiest_port_loses_the_most_when_the_controller_cannot_keep_up(self):
        """Found in the lab. Packets waited for 20 seconds behind one flood of new conversations, also those of others."""
        for settings in ({}, {"MITIGATION": "monitor"}, {"MITIGATION": "monitor", "without": ("normal",)}):
            with self.subTest(settings=settings):
                self.start(self.policy(h4="router"), **settings)
                waiting, numbers = SimpleNamespace(qsize=lambda: 0, maxsize=128), itertools.count()

                def flood(_):
                    for n in itertools.islice(numbers, 60):
                        self.h[4].send(2, protocol=UDP, src_ip=f"10.60.{n // 250 % 250}.{n % 250}")

                def others(t):  # Three new conversations per second
                    if round(t * 10) % 10 < 3:
                        self.h[5].send(2, protocol=UDP, dst_ip=f"10.70.{int(t)}.{round(t * 10) % 10}")
                with mock.patch.object(self.network.controller, "events", waiting):
                    self.run_for(3, flood)
                    before = self.network.arrived(2, src=mac(4), protocol=UDP)
                    waiting.qsize = lambda: 128
                    self.run_for(10, flood, others, constant(self.h[4], 2, 20, kind=ARP, protocol=None))
                self.assertEqual(self.network.arrived(2, src=mac(5), protocol=UDP), 30)
                self.assertGreaterEqual(self.network.arrived(2, kind=ARP, src=mac(4), dst=mac(2)), 199)
                arrived = self.network.arrived(2, src=mac(4), protocol=UDP) - before
                if settings:
                    self.assertEqual(arrived, 6000, "monitor mode loses nothing")
                else:
                    self.assertLessEqual(arrived, 11 * MAX_PACKETS_WHILE_BUSY)
                    self.assertIn(("overload", "limited"), self.network.found("kind", "block"))

    def test_the_start_of_fast_streams_is_no_incident(self):
        """Also on a busy computer, where their first packets wait for the controller."""
        self.start()
        with mock.patch.object(self.network.controller, "events", SimpleNamespace(qsize=lambda: 128, maxsize=128)):
            for _ in range(3):
                self.run_for(6, constant(self.h[3], 2, 8000, protocol=UDP, size=FULL), constant(self.h[2], 3, 8000, protocol=UDP, size=FULL))
                self.run_for(40)  # The rules are gone after that
        self.check_quiet()

    def test_a_flood_of_arp_packets_does_not_reach_the_controller(self):
        """At its own switch, and those of others still arrive."""
        self.start()
        self.run_for(20, constant(self.h[4], 2, 20000, kind=ARP, protocol=None), constant(self.h[3], 2, 5, kind=ARP, protocol=None),
                     constant(self.h[2], 3, 5, kind=ARP, protocol=None))
        self.assertLessEqual(self.network.switches[4].packet_ins[2], 21 * MAX_ARP_PER_SECOND + 100)
        self.assertLessEqual(self.network.arrived(2, kind=ARP, src=mac(4)), 2 * MAX_PACKETS_WITHOUT_RULE)
        for host, sender in ((2, 3), (3, 2)):
            self.assertGreaterEqual(self.share(host, 5, 20, kind=ARP, src=mac(sender)), 0.95)

    def test_a_few_refusals_during_a_download_are_normal(self):
        self.start()
        self.run_for(15, constant(self.h[2], 1, 80000, size=FULL), constant(self.h[1], 2, 40000), constant(self.h[2], 1, 1500, flags=RST))
        self.check_quiet()
        self.assertGreaterEqual(self.share(2, 40000, 15), 0.999)

    def test_video_backup_and_dns(self):
        self.start()
        everything = (constant(self.h[2], 3, 5000, protocol=UDP, size=1370),   # 55 Mbit/s of video that nobody answers
                      constant(self.h[5], 2, 40000, size=FULL), constant(self.h[2], 5, 900),  # a backup, with few confirmations
                      constant(self.h[7], 2, 12000, protocol=UDP, size=80), constant(self.h[2], 7, 12000, protocol=UDP, size=120),  # DNS
                      constant(self.h[8], 2, 50, protocol=ICMP, size=98), constant(self.h[2], 8, 50, protocol=ICMP, size=98))
        self.run_for(30, *everything)
        self.check_quiet()
        for host, rate, packets in ((3, 5000, {}), (2, 40000, {"src": mac(5)}), (2, 12000, {"src": mac(7)}), (7, 12000, {})):
            self.assertGreaterEqual(self.share(host, rate, 30, **packets), 0.999)

    def test_a_busy_service_can_be_allowed(self):
        """30,000 DNS questions per second look like a flood. The operator knows better."""
        dns = {"name": "dns", "address": ip(2), "protocol": "udp", "clients": "10.0.0.7/32", "max_packets_per_second": 40000}
        for services, passes in (([], False), ([dns], True)):
            with self.subTest(services=len(services)):
                self.start(self.policy(services=services))
                self.run_for(15, constant(self.h[7], 2, 30000, protocol=UDP, size=80), constant(self.h[2], 7, 30000, protocol=UDP, size=120))
                self.assertEqual(self.share(2, 30000, 15, src=mac(7)) > 0.999, passes)
        everybody = dns | {"clients": "10.0.0.0/24"}
        self.start(self.policy(services=[everybody]))
        self.run_for(15, *[constant(self.h[n], 2, 30000, protocol=UDP, size=80) for n in (6, 7, 8)], *[constant(self.h[2], n, 30000, protocol=UDP, size=120) for n in (6, 7, 8)])
        self.check_quiet()  # The answers of the server to all of them may be faster than one client
        self.start(self.policy(services=[dns]))
        self.run_for(15, constant(self.h[7], 2, 90000, protocol=UDP, size=80), constant(self.h[6], 2, 30000, protocol=UDP, size=80))
        self.assertEqual(self.network.blocked(), {mac(7), mac(6)}, "above its limit, and somebody else")

    def test_nobody_else_can_use_the_rights_of_a_client(self):
        """The service may answer h7 with 40,000 packets/s. The attackers use the address of h7, or many addresses."""
        dns = {"name": "dns", "address": ip(2), "protocol": "udp", "clients": "10.0.0.0/24", "max_packets_per_second": 40000}
        self.start(self.policy(services=[dns]))
        honest = constant(self.h[7], 2, 100, protocol=UDP, size=80), self.replies(2, ip(7), 7, protocol=UDP, size=200)
        self.run_for(3, *honest)
        self.run_for(12, *honest, *[constant(self.h[n], 2, 25000, protocol=UDP, size=80, src_ip=ip(7)) for n in (4, 6)])
        self.assertEqual(self.network.blocked(), {mac(4), mac(6)}, "not the server, and not h7")
        self.assertGreaterEqual(self.share(2, 100, 15, src=mac(7)), 0.99)
        self.start(self.policy(services=[dns]))
        self.run_for(12, *[constant(self.h[4], 2, 15000, protocol=UDP, size=80, src_ip=ip(20 + n)) for n in range(9)])
        self.assertLess(self.network.arrived(2), 5 * 9 * 15000, "the limit is for all addresses of a client together")

    def test_a_client_is_not_blamed_for_somebody_who_uses_its_address(self):
        """h7 asks 12,000 questions per second. Together with 5,000 of h4 the answers look like a flood."""
        self.start()
        questions = constant(self.h[7], 2, 12000, protocol=UDP, size=80), self.replies(2, ip(7), 7, protocol=UDP, size=120)
        self.run_for(3, *questions)
        self.run_for(12, *questions, constant(self.h[4], 2, 5000, protocol=UDP, size=80, src_ip=ip(7)))
        self.assertEqual(self.network.blocked(), {mac(4)})
        self.assertGreaterEqual(self.share(2, 12000, 15, src=mac(7)), 0.999)

    def test_users_behind_nat_keep_their_connections_during_a_flood_from_one_of_them(self):
        """All of them have the address of the router. Only new connections to the attacked server fail."""
        self.start(self.policy(h4="router"))
        users = constant(self.h[4], 2, 4000), constant(self.h[2], 4, 8000, size=FULL), constant(self.h[4], 1, 100, flags=SYN)
        self.run_for(5, *users)
        self.run_for(20, *users, constant(self.h[4], 2, 40000, flags=SYN))
        self.assertGreaterEqual(self.share(2, 4000, 25, flags=ACK), 0.999)
        self.assertGreaterEqual(self.share(4, 8000, 25, size=FULL), 0.999)
        self.assertGreaterEqual(self.share(1, 100, 25, src=mac(4)), 0.999, "new connections to other hosts")
        self.assertLess(self.network.arrived(2, flags=SYN), 5 * 40000)

    def test_a_download_goes_on_while_a_neighbour_with_the_same_address_floods_its_server(self):
        """Found in the lab. The server answers each connection attempt, in the same flow as the download, and a real system
        confirms only every 45th packet. So most of its packets seemed to be unanswered, and it was blocked for some seconds."""
        for rate in (30000, 200000):
            with self.subTest(rate=rate):
                self.start(self.policy(h4="router"))
                self.h[2].listens = self.h[4].is_raw = True
                download = constant(self.h[2], 4, 100000, size=FULL), constant(self.h[4], 2, 2300)
                self.run_for(4, *download)
                self.run_for(12, *download, constant(self.h[4], 2, rate, flags=SYN))
                self.assertGreaterEqual(self.share(4, 100000, 16, size=FULL), 0.999)
                self.assertGreaterEqual(self.share(2, 2300, 16, flags=ACK), 0.999)
                self.assertLessEqual(self.share(2, rate, 12, flags=SYN), 0.3)

    def test_a_flood_behind_nat_that_changes_its_kind_is_stopped_too(self):
        self.start(self.policy(h4="router"))
        self.run_for(5, constant(self.h[4], 2, 40000, flags=SYN))
        self.run_for(15, constant(self.h[4], 2, 40000, flags=ACK))
        self.assertLess(self.network.arrived(2, flags=ACK), 5 * 40000)

    def test_an_upload_may_wait_a_moment_for_its_confirmations(self):
        self.start()
        self.run_for(1, constant(self.h[1], 2, 40000, size=FULL))
        self.run_for(10, constant(self.h[1], 2, 40000, size=FULL), constant(self.h[2], 1, 20000))
        self.assertGreaterEqual(self.share(2, 40000, 11), 0.999)
        self.check_quiet()

    def test_a_stream_does_not_wait_at_every_switch(self):
        """The first packet installs the rules on all five switches of the way."""
        self.start()
        self.network.meet((1, 8), (8, 1))
        before = [sum(switch.packet_ins.values()) for switch in self.network.switches.values()]
        self.h[1].send(8, protocol=UDP)
        asked = [sum(switch.packet_ins.values()) - count for switch, count in zip(self.network.switches.values(), before)]
        self.assertEqual((sum(asked), self.network.arrived(8, protocol=UDP)), (1, 1))

    def test_a_flood_from_before_the_start_is_history(self):
        self.start()
        self.run_for(1, constant(self.h[4], 2, 400000, flags=SYN))
        self.run_for(3)
        self.network.restart_controller()
        self.network.events.clear()
        self.run_for(5, constant(self.h[1], 2, 100))
        self.assertEqual(self.network.events, {})

    def test_blocks_of_the_last_run_are_not_mixed_up_with_new_ones(self):
        self.start()
        self.run_for(5, constant(self.h[4], 2, 40000, flags=SYN))
        self.network.restart_controller()
        self.network.events.clear()
        self.run_for(10, constant(self.h[4], 2, 40000, flags=SYN), constant(self.h[3], 2, 20000, flags=SYN))
        self.run_for(BLOCK_SECONDS + 5)
        (event,) = [event for event in self.network.events.values() if event["kind"] == "flood"]
        self.assertEqual((event["src_ip"], event["block"]), (ip(3), "expired"))
        self.assertAlmostEqual(event["dropped_packets"] + self.network.arrived(2, src=mac(3)), 10 * 20000, delta=3000)

    def test_many_clients_behind_a_router_are_not_forged_addresses(self):
        self.start(self.policy(h4="router"))
        clients = [constant(self.h[4], 2, 50, src_ip=f"192.168.{n // 250}.{n % 250}") for n in range(600)]
        self.run_for(5, *clients)
        self.assertGreaterEqual(self.share(2, 50 * 600, 5), 0.999)
        self.check_quiet()

    def test_one_flood_from_behind_a_router_only_hits_its_own_address(self):
        self.start(self.policy(h4="router"))
        clients = [constant(self.h[4], 2, 50, src_ip=f"192.168.0.{n}", protocol=UDP) for n in range(100)]
        self.run_for(15, *clients, constant(self.h[4], 2, 40000, src_ip="192.168.0.200"))
        self.assertGreaterEqual(self.share(2, 5000, 15, protocol=UDP), 0.999)
        self.assertLess(self.network.arrived(2, src_ip="192.168.0.200"), 5 * 40000)

    def test_one_flood_from_a_shared_port_only_hits_its_sender(self):
        self.start(self.policy(h4="shared"))
        others = [constant(self.h[4], 2, 200, src=f"02:00:00:00:03:{n:02x}", src_ip=f"10.0.4.{n}") for n in range(20)]
        self.run_for(3, *others)
        self.run_for(15, *others, constant(self.h[4], 2, 40000, flags=SYN))
        self.assertGreaterEqual(self.share(2, 4000, 18, flags=ACK), 0.999)
        self.assertEqual(self.network.blocked(), {mac(4)})

    def test_others_at_a_shared_port_do_not_share_the_limit_of_a_flooder(self):
        self.start(self.policy(h4="shared"))
        others = [constant(self.h[4], 2, 200, src=f"02:00:00:00:03:{n:02x}", src_ip=f"10.0.4.{n}") for n in range(10)]
        self.run_for(2, *others)
        self.run_for(20, *others, lambda t: self.h[4].send(2, 4000, dst_ip=f"10.0.7.{int(t)}", flags=SYN))
        self.assertLess(self.network.arrived(2, src=mac(4)), 5 * 40000)
        self.assertGreaterEqual(self.share(2, 2000, 22, flags=ACK), 0.99)
        self.assertIn(("port", "limited"), self.network.found("kind", "block"))

    def test_a_card_that_was_silent_is_not_locked_out_by_a_foreign_one(self):
        self.start(self.policy(h4={"type": "host", "cards": 2}))
        second = {"src": "02:00:00:00:00:44", "src_ip": "10.0.0.44"}
        self.run_for(2, constant(self.h[4], 2, 50), constant(self.h[1], 2, 50))
        self.run_for(1, constant(self.h[4], 2, 50), constant(self.h[4], 2, 50, src=mac(1), src_ip=ip(1)))
        self.run_for(5, constant(self.h[4], 2, 50), constant(self.h[4], 2, 50, **second))
        self.assertGreaterEqual(self.share(2, 50, 5, src=second["src"]), 0.99)
        self.run_for(5, constant(self.h[4], 2, 50, **second), constant(self.h[4], 2, 5000, src="02:00:00:00:00:45", flags=SYN))
        self.assertEqual(self.network.arrived(2, src="02:00:00:00:00:45"), 0, "a third one")

    def test_a_new_computer_behind_the_same_socket_works_after_a_minute(self):
        self.start()
        self.run_for(3, constant(self.h[4], 2, 100))
        new = constant(self.h[4], 2, 100, src="02:00:00:00:04:02", src_ip="10.0.5.2")
        self.run_for(10, new)
        self.assertEqual(self.network.arrived(2, src_ip="10.0.5.2"), 0, "it could still be a flood that changes its card")
        self.run_for(BLOCK_SECONDS + 5, new)
        before = self.network.arrived(2, src_ip="10.0.5.2")
        self.run_for(5, new)
        self.assertEqual(self.network.arrived(2, src_ip="10.0.5.2") - before, 500)

    def test_a_phone_can_change_between_access_points(self):
        """S2-08. It was cut off for a minute each time, and called a forger."""
        self.start(self.policy(h3="shared", h4="shared", h5="shared"))
        phone = {"src": "02:00:00:00:04:01", "src_ip": "10.0.5.1"}
        self.run_for(5, constant(self.h[4], 2, 100, **phone))
        for host in (5, 4, 3, 5):
            before = self.network.arrived(2, **phone)
            self.run_for(10, constant(self.h[host], 2, 100, **phone), constant(self.h[2], host, 100, dst=phone["src"], dst_ip=phone["src_ip"], size=FULL))
            self.assertGreaterEqual(self.network.arrived(2, **phone) - before, 100 * 7, "at most three seconds")
        self.check_quiet()

    def test_whoever_was_there_first_gets_its_card_back_at_once(self):
        """If a phone says nothing for some seconds, somebody else can use its address at another access point."""
        self.start(self.policy(h4="shared", h5="shared"))
        phone = {"src": "02:00:00:00:04:01", "src_ip": "10.0.5.1"}
        self.run_for(5, constant(self.h[4], 2, 100, **phone))
        self.run_for(10, constant(self.h[5], 2, 100, protocol=UDP, **phone))
        self.run_for(20, constant(self.h[4], 2, 100, **phone), constant(self.h[5], 2, 100, protocol=UDP, **phone))
        self.assertGreaterEqual(self.share(2, 100, 25, flags=ACK, protocol=TCP, **phone), 0.95)
        self.assertEqual(self.kinds(), {"forged"})

    def test_counters_from_before_a_cable_was_pulled(self):
        """S2-07. They were evaluated later, and the device was locked out at its new place for eleven minutes."""
        for new in ({"src": mac(4), "src_ip": ip(4)}, {"src": "02:00:00:00:0a:01", "src_ip": "10.0.0.77"}):
            for is_late in (False, True):
                with self.subTest(new=new, is_late=is_late):
                    self.start()
                    network, place = self.network, 5 if new["src"] == mac(4) else 4
                    self.run_for(3, constant(self.h[4], 2, 100))
                    self.h[4].send(2, 10)
                    network.time += 0.5
                    if is_late:
                        network.controller._request_all_stats()
                        network.settle()  # The answers wait
                    network.port_status(4, is_up=False)
                    if place == 5:
                        network.port_status(5, is_up=False)
                    network.measure()
                    before = network.arrived(2, **new)
                    self.run_for(10, constant(self.h[place], 2, 100, **new))
                    self.assertGreaterEqual(network.arrived(2, **new) - before, 100 * 9)
                    self.check_quiet()

    def test_a_gateway_may_answer_from_another_network_card(self):
        """S2-09. With VRRP or HSRP, the address that everybody sends to is not the one that the router sends from."""
        for second, rate in ((None, 8000), (None, 100000), (6, 8000)):  # The answers can also come from a second router
            with self.subTest(second=second, rate=rate):
                self.start(self.policy(h4="router", h6="router"))
                gateway = {"dst": "00:00:5e:00:01:01", "dst_ip": "203.0.113.5"}

                def announce(t):
                    if round(t * 10) % 10 == 0:
                        self.h[4].send(1, src=gateway["dst"], dst=EVERYONE, kind=0x0806, protocol=None, src_ip="10.0.0.254")
                self.run_for(1, announce)
                self.run_for(20, announce, constant(self.h[1], 4, rate, size=FULL, **gateway),
                             constant(self.h[second or 4], 1, rate // 2, src_ip=gateway["dst_ip"]))
                self.assertGreaterEqual(self.share(4, rate, 20, src=mac(1)), 0.999)
                self.check_quiet()

    def test_many_short_connections_behind_nat(self):
        """S2-17. Everybody there has the same address, and each connection has only a few small packets."""
        for rate in (5000, 6000, 10000):
            with self.subTest(rate=rate):
                self.start(self.policy(h4="router"))
                self.run_for(15, constant(self.h[4], 2, rate, flags=SYN), constant(self.h[4], 2, rate), constant(self.h[4], 2, rate, flags=FIN | ACK),
                             constant(self.h[2], 4, 3 * rate, size=400))
                self.assertGreaterEqual(self.share(2, rate, 15, flags=ACK), 0.999)
                self.check_quiet()
        self.start(self.policy(h4="router"))
        self.run_for(15, constant(self.h[4], 2, 40000, flags=SYN))
        self.assertLessEqual(self.share(2, 40000, 15, flags=SYN), 0.2, "but no flood")
        self.start(self.policy(h4="router"))
        self.run_for(15, constant(self.h[4], 2, 30000), self.replies(2, ip(4), 4, share=0.54, flags=RST))
        self.assertLessEqual(self.share(2, 30000, 15), 0.25, "nor packets that the server refuses")
        self.assertNotIn(mac(2), self.network.blocked())

    def test_a_device_that_is_plugged_in_somewhere_else_works_at_once(self):
        self.start()
        self.run_for(3, constant(self.h[4], 2, 100))
        self.network.port_status(4, is_up=False)
        self.network.port_status(5, is_up=False)
        self.run_for(3, constant(self.h[5], 2, 100, src=mac(4), src_ip=ip(4)), constant(self.h[2], 4, 100, size=FULL))
        self.assertGreaterEqual(self.share(2, 100, 6, src=mac(4)), 0.99)
        self.assertGreaterEqual(self.share(5, 100, 3, size=FULL), 0.95, "the answers find the new place")
        self.check_quiet()

    def test_m3_more_clients_than_rules_are_all_served(self):
        self.start(self.policy(max_rules=1000, h4={"type": "router", "new_conversations": 100000}))
        clients = [(f"172.16.{n // 250}.{n % 250}", n) for n in range(3000)]

        def talk(t):
            for address, n in clients[round(t * 10) % 10::10]:
                self.h[4].send(2, 1, src_ip=address)
                self.h[2].send(4, 1, dst_ip=address)
        most = 0
        for _ in range(4):
            self.run_for(5, talk)
            most = max(most, *[len(switch.all_rules()) for switch in self.network.switches.values()])
        self.assertLess(most, 1000 + 40, "with the permanent rules")
        self.assertGreaterEqual(self.share(2, 3000, 20), 0.999)
        self.assertGreaterEqual(self.share(4, 3000, 20), 0.999)
        self.assertEqual(self.network.found("kind", "block"), [("overload", "none")])
        self.assertLessEqual(self.network.health["rules"], 1000 + 40)

    def test_many_clients_behind_a_router_may_share_a_rule(self):
        """Together they send more small packets to one server than one client may."""
        self.start(self.policy(max_rules=400, h4={"type": "router", "new_conversations": 100000}))
        clients = [f"172.16.{n // 250}.{n % 250}" for n in range(1000)]

        def talk(t):
            for address in clients[round(t * 10) % 2::2]:
                self.h[4].send(2, 5, src_ip=address, protocol=UDP)
        self.run_for(20, talk)
        self.assertGreaterEqual(self.share(2, 25000, 20), 0.999)
        self.assertEqual(self.kinds() - {"overload"}, {"slow_flood"}, "only a warning, because the server does not answer in this test")
        self.assertEqual({event["block"] for event in self.network.events.values() if event["kind"] == "slow_flood"}, {"none"})

    def test_a_flood_through_a_shared_rule_is_still_found(self):
        self.start(self.policy(max_rules=100, h4={"type": "host", "new_conversations": 100000}))

        def fill(t):
            for n in range(80):
                self.h[4].send(2, 1, dst_ip=f"10.0.8.{n}")
        self.run_for(3, fill)
        self.run_for(15, constant(self.h[4], 2, 40000, dst_ip="10.0.9.1"), constant(self.h[1], 2, 300))
        self.assertLess(self.network.arrived(2, dst_ip="10.0.9.1"), 5 * 40000)
        self.assertGreaterEqual(self.share(2, 300, 15, src=mac(1)), 0.999)


class SecondReview(NetworkTest):
    """The findings of the second review of stage 2: R1 to R20 of Opus and F-01 to F-19 of Gemini, see SECURITY_REVIEW.md."""
    def named(self):
        """Who is called the sender of something that was blocked or limited."""
        return {event["src_mac"] for event in self.network.events.values() if event["block"] != "none" and event["kind"] != "reply"} - {None}

    def test_an_attacker_cannot_have_its_own_block_removed(self):
        """R1. It sends the other direction itself, so that it looks like somebody who has only answered. Or a helper does."""
        for helper in (4, 6):
            with self.subTest(helper=helper):
                self.start()
                self.network.meet((4, 3), (6, 4))
                other = constant(self.h[helper], 3 if helper == 4 else 4, 20000, protocol=UDP, src_ip=ip(2), dst_ip=ip(4))
                self.run_for(5, other)
                self.run_for(60, other, lambda t: self.h[4].send(2, 40000 if t % 4 < 1 else 0, protocol=UDP))
                self.assertLessEqual(self.network.arrived(2, src=mac(4)) / (400000 * 15), 0.2)

    def test_a_victim_that_floods_later_is_an_attacker(self):
        """R17. The incident of its answers was used again, so the flood was called a reply."""
        self.start()
        self.h[2].send(4, protocol=ICMP, flags=PING)
        self.run_for(8, constant(self.h[4], 2, 40000, protocol=ICMP, flags=PING, size=80))
        self.run_for(10)
        self.run_for(10, constant(self.h[2], 4, 60000, protocol=ICMP, size=80))
        self.assertIn(("flood", mac(2), "dropping"), self.network.found("kind", "src_mac", "block"))

    def test_refusals_inside_a_download_are_not_charged_to_others(self):
        """R2 and F-05. The switch counts them for the whole port of the server. h4 causes them, and h1 was blocked."""
        for rate in (8000, 60000):
            with self.subTest(rate=rate):
                self.start()
                normal = (self.download(2, 4, 80000), constant(self.h[4], 2, 40000), constant(self.h[1], 2, rate, size=FULL), constant(self.h[2], 1, rate // 2),
                          constant(self.h[7], 2, 12000, protocol=UDP, size=80), constant(self.h[2], 7, 12000, protocol=UDP, size=100))
                self.run_for(3, *normal)
                self.run_for(12, *normal, constant(self.h[4], 2, 30000, size=60), self.replies(2, ip(4), 4, lambda packet: packet.size == 60, flags=RST))
                self.assertEqual(self.named(), {mac(4)})
                self.assertGreaterEqual(self.share(2, rate, 15, src=mac(1), size=FULL), 0.999)
                self.assertGreaterEqual(self.share(2, 12000, 15, src=mac(7)), 0.999)
                self.assertLessEqual(self.share(2, 30000, 12, size=60), 0.4)

    def test_whoever_refuses_forged_connections_does_not_harm_its_other_clients(self):
        """R2. h4 opens connections to h5 with the address of h8. h8 refuses the answers, inside a backup between the two."""
        self.start()
        self.network.meet((5, 8), (1, 8), (3, 8), (4, 5))
        self.h[5].listens = True
        normal = [constant(self.h[5], 8, 5000), constant(self.h[8], 5, 10000, size=FULL)]
        for n in (1, 3):
            normal += [constant(self.h[n], 8, 5000), constant(self.h[8], n, 10000, size=FULL)]
        self.run_for(4, *normal)
        # At first so slowly that nobody notices the attempts
        self.run_for(10, *normal, constant(self.h[4], 5, 3000, flags=SYN, src_ip=ip(8)), constant(self.h[4], 5, 4000))
        self.assertLessEqual(self.named(), {mac(4)})
        self.run_for(10, *normal, constant(self.h[4], 5, 20000, flags=SYN, src_ip=ip(8)))
        self.assertEqual(self.named(), {mac(4)})
        for n in (1, 3, 5):
            self.assertGreaterEqual(self.share(8, 5000, 24, src=mac(n), flags=ACK), 0.999)
            self.assertGreaterEqual(self.share(n, 10000, 24, size=FULL), 0.999)

    def test_a_service_that_answers_forged_questions_is_no_attacker(self):
        """R3. Three large packets for each question. The port of the server was limited, and h4 was never named."""
        self.start()
        normal = constant(self.h[8], 2, 1500), constant(self.h[2], 8, 3000, size=FULL)
        for victim in (1, 5, 7):
            self.run_for(5, *normal, constant(self.h[4], 2, 7000, protocol=UDP, size=80, src_ip=ip(victim)),
                         self.replies(2, ip(victim), victim, lambda packet: packet.protocol == UDP, share=3, protocol=UDP, size=1400))
        self.assertGreaterEqual(self.share(8, 3000, 15, size=FULL), 0.999)
        self.assertIn(mac(4), self.named())
        self.assertNotIn(2, {block.name[1] for block in self.network.controller.rules.values() if block.dpid == 3 and block.name[0] == "slow"})

    def use_up_the_rules(self, host, **change):
        """So many conversations that new ones between two network cards share one rule."""
        def fill(t):
            for n in range(round(t * 10) % 5, 600, 5):
                self.h[host].send(2, protocol=UDP, **{"dst_ip" if host != 4 else "src_ip": f"10.1.{n // 250}.{n % 250}"}, **change)
        return fill

    def test_large_packets_through_a_shared_rule_have_a_limit(self):
        """R4. Nobody judged them, however many there were."""
        for kind in ("host", "router"):
            with self.subTest(kind):
                self.start(self.policy(max_rules=1000, h4="router", h1={"type": kind, "new_conversations": 100000}))
                fill = self.use_up_the_rules(1)
                self.run_for(3, fill)
                self.run_for(15, fill, constant(self.h[1], 2, 200000, protocol=ICMP, size=1400), constant(self.h[5], 2, 300))
                self.assertLessEqual(self.share(2, 200000, 15, size=1400), 0.2)
                self.assertGreaterEqual(self.share(2, 300, 15, src=mac(5)), 0.999)

    def test_downloads_go_on_while_conversations_share_rules(self):
        """R5. Without IP addresses, the questions did not belong to the answers. So the server was blocked."""
        self.start(self.policy(max_rules=1000, h4={"type": "router", "new_conversations": 100000}))
        fill = self.use_up_the_rules(4)
        self.run_for(3, fill)
        clients = [f"192.168.9.{n}" for n in (1, 2, 3)]
        self.run_for(12, fill, *[constant(self.h[4], 2, 4000, src_ip=address) for address in clients], *[constant(self.h[2], 4, 8000, size=FULL, dst_ip=address) for address in clients])
        self.assertGreaterEqual(self.share(4, 24000, 12, size=FULL), 0.999)
        self.assertEqual(self.kinds(), {"overload"})

        self.start(self.policy(max_rules=300, h4={"type": "router", "new_conversations": 100000}))  # Now both directions share rules
        fill = self.use_up_the_rules(4)
        self.run_for(3, fill)
        self.run_for(12, fill, constant(self.h[5], 2, 15000), constant(self.h[2], 5, 30000, size=FULL))
        self.assertGreaterEqual(self.share(5, 30000, 12, size=FULL), 0.999)
        self.assertEqual(self.kinds(), {"overload"})

    def test_large_packets_from_many_addresses_are_added_up(self):
        """R6"""
        for kind in ("router", "shared"):
            with self.subTest(kind):
                self.start(self.policy(h4=kind))
                who = [{"src_ip": f"192.0.2.{n}"} | ({"src": f"02:00:00:00:44:{n:02x}"} if kind == "shared" else {}) for n in range(20)]
                known = constant(self.h[4], 2, 500, src_ip="192.0.2.99"), constant(self.h[2], 4, 500, dst_ip="192.0.2.99", size=FULL)
                self.run_for(12, *known)
                self.run_for(12, *known, *[constant(self.h[4], 2, 15000, protocol=UDP, size=1400, **one) for one in who])
                self.assertLessEqual(self.share(2, 300000, 12, size=1400), 0.2)
                self.assertGreaterEqual(self.share(2, 500, 24, src_ip="192.0.2.99"), 0.99)

    def test_a_new_address_every_second_behind_a_router_does_not_help(self):
        """Found with random networks. Each address was new, and got the time in which its answers could still arrive."""
        self.start(self.policy(h4="router"))
        self.run_for(30, lambda t: self.h[4].send(2, 3000, size=1400, src_ip=f"192.0.2.{int(t) % 200}"))
        self.assertLessEqual(self.share(2, 30000, 30), 0.35)

    def test_floods_to_group_addresses(self):
        """R7. They reach everybody."""
        def group(n):
            return {"dst": f"01:00:5e:01:01:{n:02x}", "dst_ip": f"239.1.1.{n}", "protocol": UDP}
        for count, rate, size in ((3, 45000, 1400), (5, 16000, 80), (12, 9000, 80)):
            with self.subTest(count=count, size=size):
                self.start()
                self.run_for(12, *[constant(self.h[4], 2, rate, size=size, **group(n)) for n in range(count)], constant(self.h[1], 2, 300))
                self.assertLessEqual(self.network.arrived(5, protocol=UDP) / (count * rate * 12), 0.25)
                self.assertGreaterEqual(self.share(2, 300, 12, src=mac(1)), 0.999)
        self.start()
        self.run_for(12, constant(self.h[4], 2, 10000, size=1400, **group(1)))
        self.assertGreaterEqual(self.share(5, 10000, 12, protocol=UDP), 0.999, "one video for all")
        self.check_quiet()

    def test_two_hosts_together_cannot_make_a_flood_look_like_an_answer(self):
        """R8. h6 sends large packets with the address of the server to h4, which seems to confirm them."""
        for protocol in (TCP, UDP, ICMP):
            for size, rate in ((60, 120000), (1400, 45000)):
                with self.subTest(protocol=protocol, size=size):
                    self.start()
                    self.run_for(20, constant(self.h[4], 2, rate, protocol=protocol, size=size), constant(self.h[6], 4, rate, protocol=protocol, size=FULL, src_ip=ip(2)))
                    self.assertLessEqual(self.share(2, rate, 20, src=mac(4)), 0.4)
                    self.assertNotIn(mac(2), self.network.blocked())

    def test_the_last_answers_of_a_server_do_not_get_its_port_limited(self):
        """R9. They are measured when the flood has been stopped already, so they seem to have no cause."""
        self.start(self.policy(h4="router"))
        self.h[2].listens = self.h[4].is_raw = True
        normal = constant(self.h[5], 2, 1500), constant(self.h[2], 5, 3000, size=FULL), constant(self.h[4], 2, 300, src_ip="192.0.2.200"), constant(self.h[2], 4, 300, size=FULL, dst_ip="192.0.2.200")
        self.run_for(12, *normal)
        self.run_for(15, *normal, lambda t: self.h[4].send(2, 20000, flags=SYN, src_ip=f"192.0.2.{int(t)}"))
        self.assertGreaterEqual(self.share(5, 3000, 27, size=FULL), 0.999)
        self.assertGreaterEqual(self.share(2, 300, 27, src_ip="192.0.2.200", flags=ACK), 0.99)
        self.assertNotIn(2, {block.name[1] for block in self.network.controller.rules.values() if block.dpid == 3 and block.name[0] == "slow"})

    def test_the_limit_of_a_victim_is_removed_too(self):
        """Found with random networks. Several floods from changing addresses had the way back limited as well."""
        self.start(self.policy(h2="router", h4="router"))
        normal = constant(self.h[2], 4, 3000, size=FULL, src_ip="192.0.2.7"), constant(self.h[4], 2, 1500, dst_ip="192.0.2.7")
        self.run_for(12, *normal)
        self.run_for(25, *normal, lambda t: self.h[4].send(2, 10000, protocol=ICMP, flags=PING, size=98, src_ip=f"10.9.0.{int(t) % 8}"))
        self.assertEqual([block.name for block in self.network.controller.rules.values() if block.dpid == 3], [])
        self.assertGreaterEqual(self.share(4, 3000, 37, size=FULL), 0.99)

    def test_an_incident_has_a_state_when_it_is_reported(self):
        """F-10. Another thread writes it down at once."""
        self.start()
        stateless = []
        report = self.network.controller._report
        with mock.patch.object(self.network.controller, "_report", side_effect=lambda event: (event.states or stateless.append(event.reason), report(event))):
            self.run_for(5, constant(self.h[4], 2, 40000, protocol=UDP), *[constant(self.h[5], 2, 9000, protocol=UDP, src_ip=ip(30 + n)) for n in range(3)])
        self.assertEqual(stateless, [])
        self.assertTrue(self.network.events)

    def test_the_fastest_honest_client_is_not_the_first_to_be_stopped(self):
        """R10. Three slower attackers got it blocked, and went on themselves."""
        self.start()
        honest = constant(self.h[1], 2, 15500, protocol=UDP, size=80), self.replies(2, ip(1), 1, lambda packet: packet.protocol == UDP, protocol=UDP, size=200)
        self.run_for(15, *honest)
        self.run_for(15, *honest, *[constant(self.h[n], 2, 14000, protocol=UDP, size=80) for n in (4, 6, 8)])
        self.assertGreaterEqual(self.share(2, 15500, 30, src=mac(1)), 0.999)
        self.assertTrue(self.named() and self.named() <= {mac(4), mac(6), mac(8)})

    def test_a_server_with_many_viewers_behind_a_router(self):
        """R11. They have asked for the video. If nobody has asked, only the way to the router is limited."""
        for ask in (True, False):
            with self.subTest(ask=ask):
                self.start(self.policy(h4="router"))
                viewers = [f"203.0.113.{n}" for n in range(60)]
                for viewer in viewers if ask else ():
                    self.h[4].send(2, protocol=UDP, src_ip=viewer)
                self.run_for(12, constant(self.h[5], 2, 1500), constant(self.h[2], 5, 3000, size=FULL), *[constant(self.h[2], 4, 1000, protocol=UDP, size=1370, dst_ip=viewer) for viewer in viewers])
                self.assertGreaterEqual(self.share(5, 3000, 12, size=FULL), 0.999)
                if ask:
                    self.assertGreaterEqual(self.share(4, 60000, 12, size=1370), 0.999)

    def test_a_server_with_two_network_cards(self):
        """R12. It sends from another one than the one that receives."""
        for rate, policy in ((8000, {}), (100000, {n: {"type": "host", "device": "server"} for n in ("h5", "h6")})):
            with self.subTest(rate=rate):
                self.start(self.policy(**policy))
                self.run_for(12, constant(self.h[1], 5, rate, size=FULL), constant(self.h[6], 1, rate // 2, src_ip=ip(5)))
                self.assertGreaterEqual(self.share(5, rate, 12, size=FULL), 0.999)
                self.assertGreaterEqual(self.share(1, rate // 2, 12, src=mac(6)), 0.999)
                self.assertEqual(self.network.blocked(), set())

    def test_a_fast_transfer_does_not_need_the_switch_of_its_receiver(self):
        """R13"""
        for is_known in (False, True):
            with self.subTest(is_known=is_known):
                self.start(self.policy(**({} if is_known else {"h5": "unknown"})))
                transfer = constant(self.h[1], 5, 170000, size=FULL), constant(self.h[5], 1, 80000)
                self.run_for(4, *transfer)
                if is_known:
                    self.network.disconnect(self.network.switches[6])
                self.run_for(20, *transfer)
                self.assertGreaterEqual(self.share(5, 170000, 24, size=FULL), 0.999)
                self.assertGreaterEqual(self.share(1, 80000, 24, src=mac(5)), 0.999)

    def test_interrupting_the_link_does_not_hide_a_flood(self):
        """R14. The counters were deleted with the rules, each time before somebody could read them twice."""
        for every in (0.5, 0.2, 0.1):
            with self.subTest(every=every):
                self.start()

                def flood(t):
                    if round(t * 10) % round(every * 10) == 0:
                        self.network.port_status(4, is_up=False)
                    self.h[4].send(2, 6000)
                self.run_for(10, flood)
                self.assertLessEqual(self.share(2, 60000, 10), 0.3)

    def test_many_cards_with_one_address_do_not_keep_the_evaluation_busy(self):
        """R15. The effort grew with the square of their number: 6 seconds for 4,000 cards."""
        self.start()
        flows = [detection.Flow((f"02:00:00:{n >> 16:02x}:{n >> 8 & 255:02x}:{n & 255:02x}", mac(2), ip(9), ip(2), UDP), str(n), 10, 80, 2) for n in range(4000)]
        seen = detection.Seen(3, flows, self.network.controller._is_same_place)
        start = time.perf_counter()
        self.network.controller._note_shared_addresses(seen)
        self.assertLess(time.perf_counter() - start, 1)
        self.assertEqual(self.network.controller.shared[flows[0].key][0], 39990)

    def test_a_few_packets_with_the_address_of_a_client_do_not_make_it_guilty(self):
        """R16. h7 is just below the limit, and h4 adds less than a tenth, or very much. Then the last answers to h4 arrive late."""
        for rate, forged in ((15600, 1300), (15000, 60000)):
            with self.subTest(forged=forged):
                self.start()
                self.network.is_mixed = False
                honest = constant(self.h[7], 2, rate, protocol=UDP, size=80), self.replies(2, ip(7), 7, protocol=UDP, size=120)
                self.run_for(4, *honest)
                self.run_for(12, *honest, constant(self.h[4], 2, forged, protocol=UDP, size=80, src_ip=ip(7)))
                self.assertEqual(self.named(), {mac(4)})
                self.assertGreaterEqual(self.share(2, rate, 16, src=mac(7)), 0.99)

    def test_a_helper_that_speaks_first_does_not_hide_a_crowd(self):
        """F-01. So the first packet of each conversation came from another card at the same port, or at another one."""
        for helper in (4, 6):
            with self.subTest(helper=helper):
                self.start(self.policy(h4="shared"))
                cards = [{"src": f"02:00:00:00:99:{n:02x}", "src_ip": f"10.0.9.{n}"} for n in range(1, 11)]
                done = Counter()
                for card in cards:
                    self.h[helper].send(2, protocol=UDP, src_ip=card["src_ip"], **({"src": "02:00:00:00:99:00"} if helper == 4 else {}))

                def answer(_):
                    for card in cards:
                        count = self.network.arrived(2, protocol=UDP, **card)
                        self.h[2].send(4, count - done[card["src"]], protocol=UDP, dst=card["src"], dst_ip=card["src_ip"])
                        done[card["src"]] = count
                self.run_for(12, answer, *[constant(self.h[4], 2, 16000, protocol=UDP, **card) for card in cards])
                self.assertLessEqual(self.share(2, 160000, 12, protocol=UDP), 0.4)
                self.assertNotIn(mac(2), self.network.blocked())

    def test_the_last_access_point_cannot_take_a_phone_back(self):
        """F-02. Somebody there used its card twenty minutes later, and the phone was refused at its new place."""
        self.start(self.policy(h4="shared", h5="shared"))
        phone = {"src": "02:00:00:00:04:01", "src_ip": "10.0.5.1"}
        self.run_for(5, constant(self.h[4], 2, 100, **phone))
        self.run_for(BLOCK_SECONDS + 5, constant(self.h[5], 2, 100, **phone))
        before = self.network.arrived(2, protocol=TCP, **phone)
        self.run_for(15, constant(self.h[5], 2, 100, **phone), constant(self.h[4], 2, 100, protocol=UDP, **phone))
        self.assertGreaterEqual(self.network.arrived(2, protocol=TCP, **phone) - before, 1490)

    def test_one_packet_does_not_take_the_rights_of_a_client_of_a_service(self):
        """F-03"""
        dns = {"name": "dns", "address": ip(2), "protocol": "udp", "clients": "0.0.0.0/0", "max_packets_per_second": 40000}
        self.start(self.policy(h4="router", h6="shared", services=[dns]))
        self.h[6].send(2, protocol=UDP, src="02:00:00:00:66:66", src_ip="192.168.1.5")
        self.run_for(10, constant(self.h[4], 2, 30000, protocol=UDP, src_ip="192.168.1.5", size=80), constant(self.h[2], 4, 30000, protocol=UDP, dst_ip="192.168.1.5", size=120))
        self.assertGreaterEqual(self.share(2, 30000, 10), 0.999)
        self.start(self.policy(h4="router", services=[dns | {"address": "192.0.2.53"}]))
        self.run_for(10, constant(self.h[6], 1, 30000, protocol=UDP, src_ip="192.0.2.53", size=80), self.replies(1, "192.0.2.53", 6, protocol=UDP, dst_ip="192.0.2.53"))
        self.assertLessEqual(self.share(1, 30000, 10, src=mac(6)), 0.3, "nobody else can use the address of the service")

    def test_monitor_mode_does_not_send_everything_to_everybody(self):
        """F-04. Also with a switch that cannot forward by itself, and before it has said so."""
        self.start(meet=False, MITIGATION="monitor", without=("normal",))
        self.run_for(1, constant(self.h[1], 2, 20))
        self.run_for(5, constant(self.h[1], 2, 100), constant(self.h[2], 1, 100))
        self.assertEqual(self.network.arrived(2, src=mac(1)), 520)
        self.assertLessEqual(self.network.arrived(3, src=mac(1), dst=mac(2)), 40)
        network = Network(self, POLICY, without=("normal",), MITIGATION="monitor", settles=False)
        network.hosts[1].send(2)
        network.settle()
        self.assertEqual(network.arrived(2), 1)

    def test_other_ways_to_split_a_flood(self):
        """F-06. To many targets behind a router from a shared port, and over many protocols."""
        self.start(self.policy(h4="router", h1="shared"))
        self.run_for(10, *[constant(self.h[1], 4, 12000, protocol=UDP, dst_ip=f"192.168.1.{n}") for n in range(20)])
        self.assertLessEqual(self.share(4, 240000, 10), 0.3)
        self.start()
        self.run_for(10, *[constant(self.h[4], 2, 9000, protocol=protocol, size=1400) for protocol in (1, 17, 47, 50, 2)])
        self.assertLessEqual(self.share(2, 45000, 10), 0.3)

    def test_the_exceptions_of_a_block_last_as_long_as_the_block(self):
        """F-07"""
        self.start(None)
        numbers = itertools.count()

        def forge(_):
            for n in itertools.islice(numbers, 200):
                self.h[1].send(3, flags=SYN, src=mac(2), src_ip=f"10.60.{n // 250 % 250}.{n % 250}")
        self.run_for(BLOCK_SECONDS + 15, forge, constant(self.h[2], 3, 50, size=300))
        self.assertTrue([rule for rule in self.network.switches[3].all_rules() if rule.message.priority == switch_rules.KNOWN_PRIORITY and rule.match["ipv4_src"] == ip(2)])

    def test_known_users_stay_also_without_meters(self):
        """F-09. The rule that replaces a limit came before their exceptions."""
        for kind in ("router", "shared"):
            with self.subTest(kind):
                self.start(self.policy(h4=kind), without=("meters",))
                user = {"src_ip": "10.0.4.1"} | ({"src": "02:00:00:00:03:01"} if kind == "shared" else {})
                bad = [{"src_ip": f"10.0.5.{n}"} | ({"src": f"02:00:00:00:05:{n:02x}"} if kind == "shared" else {}) for n in range(30)]
                self.run_for(12, constant(self.h[4], 2, 1000, **user))
                self.run_for(12, constant(self.h[4], 2, 1000, **user), *[constant(self.h[4], 2, 5000, **who) for who in bad])
                self.assertGreaterEqual(self.share(2, 1000, 24, **user), 0.99)
                self.assertLessEqual(self.network.arrived(2) - self.network.arrived(2, **user), 150000 * 5)
                self.assertIn("Switch 4 does not support meters", self.network.health["problems"])

    def test_groups_cannot_fill_the_table(self):
        """F-11. There was one rule for each address, also when the table was full."""
        self.start(self.policy(max_rules=200, h4={"type": "router", "new_conversations": 10000}))
        numbers = itertools.count()
        self.run_for(12, lambda t: [self.h[4].send(2, protocol=UDP, dst=f"01:00:5e:{n >> 16 & 127:02x}:{n >> 8 & 255:02x}:{n & 255:02x}", dst_ip=f"232.0.{n // 250}.{n % 250}")
                                    for n in itertools.islice(numbers, 60)])
        self.assertLessEqual(max(len(switch.all_rules()) for switch in self.network.switches.values()), 200)

    def test_connection_attempts_are_no_echo(self):
        """F-12. At a port that nobody has described, an accomplice made them look like the answers to its own flood."""
        self.start(None)
        self.h[4].is_raw = True
        self.run_for(20, constant(self.h[4], 2, 30000, flags=SYN), constant(self.h[6], 2, 30000, flags=SYN, src_ip=ip(4)))
        self.assertLessEqual(self.share(2, 30000, 20, src=mac(4)), 0.3)

    def test_a_limit_ends_when_only_normal_traffic_is_left(self):
        """F-14. Also after a slow flood. Then the normal traffic alone was enough to renew the limit for ten minutes."""
        self.start()
        normal = constant(self.h[4], 2, 3000, size=FULL), constant(self.h[2], 4, 1500)
        self.run_for(5, *normal, lambda t: self.h[4].send(2, 600, flags=SYN, dst_ip=f"10.0.7.{int(t)}"))
        self.assertIn(("port", "limited"), self.network.found("kind", "block"))
        self.run_for(BLOCK_SECONDS + 5, *normal)
        before = self.network.arrived(2, src=mac(4), size=FULL)
        self.run_for(5, *normal)
        self.assertEqual(self.network.arrived(2, src=mac(4), size=FULL) - before, 15000)

    def test_a_flood_that_goes_on_is_limited_again_at_once(self):
        self.start()
        self.run_for(BLOCK_SECONDS * 2 + 10, lambda t: self.h[4].send(2, 4000, flags=SYN, dst_ip=f"10.0.7.{int(t / 0.3) % 250}"))
        self.assertLessEqual(self.share(2, 40000, BLOCK_SECONDS * 2 + 10), 0.1)

    def test_a_replaced_device_works_somewhere_else(self):
        """F-15. Without a sign that the cable was pulled, it was refused everywhere for ten minutes."""
        self.start()
        self.run_for(3, constant(self.h[4], 2, 100))
        self.run_for(BLOCK_SECONDS)
        self.network.port_status(5, is_up=False)
        new = {"src": "02:00:00:00:04:02", "src_ip": "10.0.5.2"}
        before = self.network.arrived(2, src=mac(4))
        self.run_for(10, constant(self.h[4], 2, 100, **new), constant(self.h[5], 2, 100, src=mac(4), src_ip=ip(4)))
        self.assertGreaterEqual(self.share(2, 100, 10, **new), 0.99)
        self.assertGreaterEqual(self.network.arrived(2, src=mac(4)) - before, 990)


class ThirdReview(NetworkTest):
    """The findings of the third review of stage 2, by Opus: S3-01 to S3-16, see SECURITY_REVIEW.md."""
    def rate(self, host, before, seconds, **packets):
        return (self.network.arrived(host, **packets) - before) / seconds

    def test_flooders_that_were_quiet_users_are_no_known_users(self):
        """S3-01. The limit was made for them, and they were the first ones to be exempt from it."""
        for kind, count in (("router", 6), ("router", 100), ("shared", 20)):
            with self.subTest(kind, count=count):
                self.start(self.policy(h4=kind))
                who = [{"src_ip": f"10.0.5.{n}"} | ({"src": f"02:00:00:00:05:{n:02x}"} if kind == "shared" else {}) for n in range(count)]
                self.run_for(12, *[constant(self.h[4], 2, 20, protocol=UDP, **one) for one in who])
                flood = [constant(self.h[4], 2, 200000 / count, protocol=UDP, **one) for one in who]
                self.run_for(4, *flood)
                before = self.network.arrived(2)
                self.run_for(8, *flood)
                self.assertLessEqual(self.rate(2, before, 8), 55000)

    def test_a_few_forged_questions_do_not_make_a_flood_an_answer(self):
        """S3-02. About one for each hundred packets was enough, and victims were left out of all sums."""
        for count, rate, protocol, size in ((8, 16000, UDP, 80), (9, 19500, TCP, 60), (9, 19500, ICMP, 1400)):
            for attackers in ((4,), (4, 1, 3)):
                with self.subTest(rate=rate, protocol=protocol, attackers=attackers):
                    self.start()
                    names = {n: [f"10.0.{n}.{50 + i}" for i in range(count)] for n in attackers}
                    self.run_for(10, *[constant(self.h[n], 2, rate, protocol=protocol, size=size, src_ip=name) for n in attackers for name in names[n]],
                                 *[constant(self.h[6], n, rate * 0.011, protocol=protocol, src_ip=ip(2), dst_ip=name) for n in attackers for name in names[n]])
                    self.assertLessEqual(self.share(2, rate * count * len(attackers), 10, protocol=protocol), 0.4)
                    self.assertTrue(self.kinds() & {"flood", "distributed", "port"}, "a real incident")

    def test_an_exception_ends_with_its_limit(self):
        """S3-03. It stayed for eleven minutes, and the next limit did not know it."""
        self.start(self.policy(h4="router"))
        quiet = constant(self.h[4], 2, 5, protocol=UDP, src_ip="10.9.9.9")
        self.run_for(12, quiet)
        self.run_for(6, quiet, lambda t: self.h[4].send(2, 4000, protocol=UDP, src_ip=f"10.9.8.{int(t / 2)}"))
        self.assertIn(("port", "limited"), self.network.found("kind", "block"))
        self.run_for(BLOCK_SECONDS + 5, quiet)
        self.assertEqual([rule for rule in self.network.switches[4].all_rules() if rule.message.priority == switch_rules.FREE_PRIORITY], [])
        self.run_for(3, lambda t: self.h[4].send(2, 4000, protocol=UDP, src_ip="10.9.8.77"))
        before = self.network.arrived(2)
        self.run_for(15, constant(self.h[4], 2, 400000, protocol=UDP, src_ip="10.9.9.9"))
        self.assertLessEqual(self.rate(2, before, 15), 400000 * 0.2)

    def test_whoever_is_exempt_from_one_limit_is_judged_as_usual(self):
        """S3-03. The limit for the whole port did not count the exception from the one between two hosts."""
        self.start()
        ping = {"protocol": ICMP, "flags": PING, "size": 98}
        names = [ip(4), *[ip(40 + n) for n in range(4)]]
        quiet = [constant(self.h[4], 2, 20, src_ip=name, **ping) for name in names]
        self.run_for(12, *quiet)
        for name in names[1:4]:
            self.run_for(3, *quiet, constant(self.h[4], 2, 40000, src_ip=name, **ping))
        for n in range(4):
            self.run_for(3, constant(self.h[4], 1, 40000, protocol=UDP, dst_ip=f"10.0.7.{n}"))
        limits = [block for block in self.network.controller.rules.values() if block.name[0] == "slow"]
        self.assertEqual(sorted(bool(block.free) for block in limits), [False, True], "both limits, and only one of them has exceptions")
        before = self.network.arrived(2)
        self.run_for(5, constant(self.h[4], 2, 400000, **ping))
        self.assertLessEqual(self.rate(2, before, 5), 400000 * 0.4)

    def test_nobody_can_use_up_the_exact_counters(self):
        """S3-04. A hundred conversations with some refusals were enough. After that, nobody knew who refuses what."""
        self.start()
        self.h[1].is_raw = True

        def decoys(t):
            for n in range(14):
                self.h[1].send(2, 105, protocol=TCP, flags=ACK, dst_ip=f"10.0.9.{int(t) * 14 + n}")
                self.h[1].send(2, 2, flags=SYN, dst_ip=f"10.0.9.{int(t) * 14 + n}")
        self.run_for(9, decoys)
        honest = constant(self.h[5], 2, 170000, size=FULL), constant(self.h[2], 5, 80000)
        self.run_for(15, decoys, *honest, constant(self.h[1], 2, 200000, size=1400), self.replies(2, ip(1), 1, lambda packet: packet.size == 1400, share=0.1, flags=RST))
        self.assertLessEqual(self.share(2, 200000, 15, src=mac(1), size=1400), 0.35)
        self.assertGreaterEqual(self.share(2, 170000, 15, src=mac(5)), 0.999)

    def test_a_new_client_is_not_stopped_for_a_flood_below_the_limit(self):
        """S3-05. The flood was usual after some seconds, and the client was the one whose rate had grown."""
        for rate, seconds in ((150, 20), (2000, 20), (2000, 200)):
            with self.subTest(rate=rate, seconds=seconds):
                self.start()
                flood = [constant(self.h[n], 2, 12475, protocol=UDP) for n in (4, 5, 6, 7)]
                self.run_for(seconds, *flood)
                self.run_for(12, *flood, constant(self.h[1], 2, rate, protocol=UDP))
                self.assertGreaterEqual(self.share(2, rate, 12, src=mac(1)), 0.99)

    def test_the_owner_of_an_address_is_no_stranger(self):
        """S3-06. The server has learned the network card of h4 for the address of h1, so its answers went there."""
        for protocol in (TCP, UDP):
            with self.subTest(protocol=protocol):
                self.start()
                honest = constant(self.h[1], 2, 300, protocol=protocol, size=80), constant(self.h[1], 8, 20000, size=FULL), constant(self.h[8], 1, 10000)
                self.run_for(3, *honest)
                answers = self.replies(2, ip(1), 4, lambda packet: packet.protocol == protocol, protocol=protocol, dst_ip=ip(1))
                self.run_for(12, *honest, answers, constant(self.h[4], 2, 40000, protocol=protocol, size=60, src_ip=ip(1)))
                self.assertGreaterEqual(self.share(2, 300, 15, src=mac(1)), 0.99)
                self.assertGreaterEqual(self.share(8, 20000, 15, src=mac(1)), 0.999)
                self.assertEqual(self.network.blocked(), {mac(4)})

    def test_a_neighbour_with_the_address_of_a_client_does_not_harm_it(self):
        """S3-07. At the same access point, or behind another router."""
        for ports, places in (({"h4": "shared"}, (4, 4)), ({"h4": "router", "h6": "router"}, (4, 6))):
            for rate, change, upload in ((3000, {"flags": ACK}, 0), (10000, {"flags": ACK}, 0), (10000, {"flags": ACK}, 4000), (40000, {"flags": ACK}, 60000), (20000, {"flags": SYN}, 0)):
                with self.subTest(ports=ports, rate=rate, upload=upload):
                    self.start(self.policy(**ports))
                    self.h[4].is_raw = self.h[6].is_raw = True
                    client = {"src_ip": "10.0.4.77"} | ({"src": "02:00:00:00:0a:0a"} if len(ports) == 1 else {})
                    other = {"src_ip": "10.0.4.77"} | ({"src": "02:00:00:00:0b:0b"} if len(ports) == 1 else {})
                    back = {"dst_ip": "10.0.4.77", "dst": client.get("src", mac(4))}
                    sent, size = upload or 4000, FULL if upload else 54
                    honest = constant(self.h[4], 2, sent, size=size, **client), constant(self.h[2], 4, upload / 2 or 8000, size=54 if upload else FULL, **back)
                    self.run_for(4, *honest)
                    self.run_for(10, *honest, constant(self.h[places[1]], 2, rate, size=80, **other, **change),
                                 self.replies(2, "10.0.4.77", 4, lambda packet: packet.size == 80, flags=RST, **back))
                    self.assertGreaterEqual(self.share(2, sent, 14, size=size, **client), 0.99)

    def test_floods_are_found_also_if_the_switches_are_measured_rarely(self):
        """S3-08. Everything was new every time, because the last measurement was too long ago."""
        for late in (1.5, 2.5, 3.5):
            for name, change, answers in (("nobody answers", {"protocol": UDP}, ()), ("no answer", {"protocol": TCP}, ()), ("refused", {"protocol": TCP}, (RST,))):
                with self.subTest(late=late, name=name):
                    self.start()
                    self.network.late = late
                    rate = 200000 if answers else 45000
                    self.run_for(40, constant(self.h[4], 2, rate, size=1400, **change), *[self.replies(2, ip(4), 4, flags=flag) for flag in answers])
                    self.assertLessEqual(self.share(2, rate, 40), 0.6)
                    self.assertTrue([problem for problem in self.network.health["problems"] if "busy" in problem])

    def test_a_late_measurement_does_not_make_the_victim_guilty(self):
        """S3-08. h4 uses the address of a client that downloads."""
        for kind in ("host", "router"):
            for seed in range(4):
                with self.subTest(kind, seed=seed):
                    self.start(self.policy(h1=kind))
                    self.network.order.seed(seed)
                    self.network.late, self.h[2].listens, self.h[4].is_raw = 1.5, True, True
                    honest = constant(self.h[2], 1, 300, size=FULL), constant(self.h[1], 2, 150)
                    self.run_for(6, *honest)
                    self.run_for(15, *honest, constant(self.h[4], 2, 40000, flags=SYN, src_ip=ip(1)))
                    self.assertGreaterEqual(self.share(1, 300, 21, size=FULL), 0.98)

    def test_new_addresses_every_second_with_a_helper(self):
        """S3-09"""
        self.start(self.policy(h4="router", h6="shared"))
        known = set()

        def helper(t):  # Half a second earlier, always with another network card
            second = int(t + 0.5)
            if second not in known:
                known.add(second)
                for i in range(10):
                    self.h[6].send(2, protocol=ICMP, flags=PING, src_ip=f"10.66.{second}.{i}", src=f"02:00:00:00:66:{second:02x}")

        def flood(t):
            for i in range(10):
                self.h[4].send(2, 1600, protocol=ICMP, flags=PING, size=98, src_ip=f"10.66.{int(t)}.{i}")
        self.run_for(6, helper, flood)
        before = self.network.arrived(2, src=mac(4))
        self.run_for(8, helper, flood)
        self.assertLessEqual(self.rate(2, before, 8, src=mac(4)), 55000)

    def test_pulses_are_not_new_for_ever(self):
        """S3-10. Refused packets for a second, then a pause. Each time it could have been the end of something normal."""
        for period in (4.5, 5, 6):
            with self.subTest(period=period):
                self.start()
                self.run_for(120, lambda t: self.h[4].send(2, 40000 if t % period < 0.95 else 0, size=1400), self.replies(2, ip(4), 4, flags=RST))
                self.assertLessEqual(self.network.arrived(2) / (400000 * 120 / period), 0.5)

    def test_more_addresses_do_not_raise_the_fixed_limit(self):
        """S3-11. Each conversation with large answered packets had the whole limit of 50,000."""
        for size in (130, 1400):
            with self.subTest(size=size):
                self.start()
                flood = [constant(self.h[4], 2, 49000, protocol=ICMP, flags=PING, size=size, src_ip=ip(40 + n)) for n in range(9)]
                self.run_for(4, *flood)
                before = self.network.arrived(2)
                self.run_for(8, *flood)
                self.assertLessEqual(self.rate(2, before, 8), 55000)

    def test_connection_attempts_to_two_targets(self):
        """S3-12. The limit named only one of them."""
        for kind in ("host", "router"):
            with self.subTest(kind):
                self.start(self.policy(h4=kind))
                self.network.meet((4, 1))
                flood = [constant(self.h[4], target, rate, flags=SYN, src_ip=ip(4) if kind == "host" else f"10.4.4.{n}", dst_ip=ip(target) if kind == "router" else f"10.0.{target + 20}.{n}")
                         for target, rate in ((2, 3300), (1, 3200)) for n in range(8)]
                self.run_for(6, *flood)
                before = {host: self.network.arrived(host, flags=SYN) for host in (1, 2)}
                self.run_for(8, *flood)
                for host in (1, 2):
                    self.assertLessEqual(self.rate(host, before[host], 8, flags=SYN), 5000)

    def test_television_for_everybody_does_not_limit_its_server(self):
        """S3-15. Only the way to the groups has a limit."""
        self.start()
        channels = [constant(self.h[2], 1, 500, protocol=UDP, size=1370, dst=f"01:00:5e:01:01:{n:02x}", dst_ip=f"239.1.1.{n}") for n in range(45)]
        self.run_for(12, *channels, constant(self.h[5], 2, 1500), constant(self.h[2], 5, 3000, size=FULL))
        self.assertGreaterEqual(self.share(5, 3000, 12, size=FULL), 0.999)


class OneLayerAtATime(NetworkTest):
    """Protections that another one covered in all other tests, so that nobody would have noticed their loss."""
    def test_a_limit_has_no_exceptions_for_the_flood(self):
        """If it has, the flood is only stopped by the blocks that come later."""
        self.start(self.policy(h4="router"))
        who = [{"src_ip": f"10.0.5.{n}"} for n in range(20)]
        self.run_for(12, *[constant(self.h[4], 2, 20, protocol=UDP, **one) for one in who])
        self.run_for(3, *[constant(self.h[4], 2, 10000, protocol=UDP, **one) for one in who])
        spared = [key for block in self.network.controller.rules.values() for key in block.free]
        self.assertIn(("port", "limited"), self.network.found("kind", "block"))
        self.assertLessEqual(len(spared), MAX_NORMAL_PKTS_PER_S / 10000)

    def test_an_old_flood_comes_before_a_new_client(self):
        """The flood stays below the limit until it is usual. Then only its strength tells it from the client."""
        self.start()
        flood = [constant(self.h[n], 2, 12475, protocol=UDP) for n in (4, 5, 6, 7)]
        with mock.patch("described.USUAL_SECONDS", 10):
            self.run_for(60, *flood)
            self.run_for(12, *flood, constant(self.h[1], 2, 2000, protocol=UDP))
        self.assertGreaterEqual(self.share(2, 2000, 12, src=mac(1)), 0.99)

    def test_a_flood_does_not_become_usual_within_seconds(self):
        """The new client is more than half as strong as each attacker, so only the growth tells them apart."""
        self.start()
        flood = [constant(self.h[n], 2, 12475, protocol=UDP) for n in (4, 5, 6, 7)]
        self.run_for(20, *flood)
        self.run_for(12, *flood, constant(self.h[1], 2, 7000, protocol=UDP))
        self.assertGreaterEqual(self.share(2, 7000, 12, src=mac(1)), 0.99)

    def test_neighbours_behind_other_routers_again_and_again(self):
        """Refusals are excused three times within ten minutes. After that, only the neighbours with the same address explain them."""
        self.start(self.policy(h4="router", h6="router", h7="router", h8="router"))
        user, back = {"src_ip": "10.0.4.77"}, {"dst_ip": "10.0.4.77", "dst": mac(4)}
        honest = constant(self.h[4], 2, 60000, size=FULL, **user), constant(self.h[2], 4, 30000, **back)
        self.run_for(4, *honest)

        def flood(t):
            neighbour = (6, 7, 8)[int(t / 22) % 3]
            self.h[neighbour].is_raw = True
            self.h[neighbour].send(2, 4900 if t % 22 < 3 else 0, size=1400, **user)
        self.run_for(300, *honest, flood, self.replies(2, "10.0.4.77", 4, lambda packet: packet.size == 1400, flags=RST, **back))
        self.assertGreaterEqual(self.share(2, 60000, 304, size=FULL, src=mac(4)), 0.99)

    def test_a_flood_that_is_limited_is_not_judged_again(self):
        """All sums find this flood. One incident is enough."""
        self.start()
        self.run_for(3, *[constant(self.h[4], 2, 6000, protocol=UDP, src_ip=f"10.0.6.{n}") for n in range(9)])
        self.assertEqual([(event["kind"], event["src_mac"]) for event in self.network.events.values()], [("port", mac(4))])


class RandomAttackers(NetworkTest):
    """A client and another host talk to a server while one or two attackers flood it, often with the address of the client.
    The idea and the way to choose come from the third review. Each seed has found a mistake in one of the versions since."""
    SEEDS = (51022, 51030, 51042, 51050, 51116, 51128, 52012, 52026, 52028, 52108, 53095, 53126, 55039, 56103, 58097, 56120, 57006, 57063, 57103, 58021, 58123)

    def losses(self, seed):
        """Which honest packets have not arrived. Everything depends on the seed only."""
        choose = random.Random(seed)
        self.start(self.policy(**{f"h{n}": choose.choice(["host", "host", "host", "shared", "router"]) for n in HOSTS}))
        network, h = self.network, self.h
        network.order.seed(seed)
        network.late, network.is_mixed = choose.choice([0, 0, 0.5, 1.5]), choose.random() < 0.7
        client, server, *attackers, other = choose.sample(range(1, 9), 5)
        attackers = attackers[:choose.choice([1, 1, 2])]
        network.meet(*[(a, b) for a in HOSTS for b in HOSTS if a < b])
        h[server].listens = choose.random() < 0.5
        rate, kind = int(10 ** choose.uniform(2, 5)), choose.choice(["upload", "download", "voice", "web"])
        if kind in ("upload", "download"):
            a, b = (client, server) if kind == "upload" else (server, client)
            honest = [(a, b, rate, {"size": FULL}), (b, a, max(5, rate * choose.uniform(0.03, 0.5)), {})]
        elif kind == "voice":
            honest = [(a, b, min(rate, 9000), {"size": 100, "protocol": UDP}) for a, b in ((server, client), (client, server))]
        else:
            rate = min(rate, 900)
            honest = [(client, server, rate, {"size": 60, "flags": SYN}), (client, server, 2 * rate, {"size": 300}), (server, client, 3 * rate, {"size": 900})]
        honest += [(other, server, 1000, {"size": 901}), (server, other, 1000, {"size": 902})]
        traffic = [constant(h[a], b, packets, **what) for a, b, packets, what in honest]
        self.run_for(choose.choice([1, 4, 12]), *traffic)
        before = [network.arrived(b, src=mac(a), **what) for a, b, _, what in honest]
        for attacker in attackers:
            traffic += self.attack(choose, attacker, server, client)
        self.run_for(24, *traffic)
        arrived = [(network.arrived(b, src=mac(a), **what) - was) / packets / 24 for (a, b, packets, what), was in zip(honest, before)]
        return {(a, b, what["size"]): round(share, 3) for (a, b, _, what), share in zip(honest, arrived) if share < 0.98 and what.get("size", 0) >= 100}

    def attack(self, choose, attacker, server, client):
        h, network = self.h, self.network
        h[attacker].is_raw = True
        spoof = choose.choice(["client", "client", "client", "own", "changing"])
        what = choose.choice(["syn", "ack", "udp", "ping", "large udp", "large tcp"])
        change = {"syn": {"flags": SYN, "size": 61}, "ack": {"size": 62}, "udp": {"protocol": UDP, "size": 81}, "ping": {"protocol": ICMP, "flags": PING, "size": 99},
                  "large udp": {"protocol": UDP, "size": 1401}, "large tcp": {"size": 1402}}[what]
        rate, seconds = int(10 ** choose.uniform(2.3, 5.3)), choose.choice([99, 99, choose.uniform(0.5, 4)])
        period, size, done = seconds + choose.uniform(0.5, 6), choose.choice([60, 200, 1000]), {}
        is_refused = what in ("ack", "large tcp")
        is_answered = is_refused or what in ("udp", "large udp") and choose.random() < 0.6

        def flood(t):
            address = {"client": ip(client), "own": ip(attacker), "changing": f"10.77.0.{int(t) % 9}"}[spoof]
            h[attacker].send(server, max(1, int(rate * STEP)) if t % period < seconds else 0, src_ip=address, **change)

        def answer(_):
            for packet, count in list(h[server].received.items()):
                if packet.src == mac(attacker) and packet.size == change["size"] and count > done.get(packet, 0):
                    h[server].send(attacker, count - done.get(packet, 0), dst=network.owner_of(packet.src_ip) or mac(attacker), dst_ip=packet.src_ip,
                                   **({"flags": RST} if is_refused else {"protocol": UDP, "size": size}))
                    done[packet] = count
        return [flood, answer] if is_answered else [flood]

    def check(self, seeds):
        for seed in seeds:
            with self.subTest(seed=seed):
                self.assertEqual(self.losses(seed), {})

    def test_honest_users_keep_their_connections(self):
        self.check(self.SEEDS[::2])

    def test_honest_users_keep_their_connections_in_other_networks(self):
        self.check(self.SEEDS[1::2])


class TwoAttackersTogether(NetworkTest):
    """The findings of the review of the last corrections, C1 to C6 in SECURITY_REVIEW.md. A helper sends packets with the
    address of the server to the attacker, so that its flood looks like an answer, or packets with the address of the attacker."""
    def meet_all(self):
        self.network.meet(*[(a, b) for a in HOSTS for b in HOSTS if a < b])

    def check_pairs(self, pairs, rate, size, questions, decoys, allowed=0.3):
        for seed in (1, 2, 3):
            with self.subTest(pairs=pairs, rate=rate, size=size, seed=seed):
                self.start()
                self.network.order.seed(seed)
                self.meet_all()
                prepare = [constant(self.h[helper], 2, decoys, protocol=UDP, size=90, src_ip=ip(attacker)) for attacker, helper in pairs]
                prepare += [constant(self.h[helper], attacker, questions, protocol=UDP, src_ip=ip(2)) for attacker, helper in pairs]
                self.run_for(4, *prepare, *[constant(self.h[attacker], 2, 20, protocol=UDP, size=size) for attacker, _ in pairs])
                before = {attacker: self.network.arrived(2, src=mac(attacker)) for attacker, _ in pairs}
                self.run_for(20, *prepare, *[constant(self.h[attacker], 2, rate, protocol=UDP, size=size) for attacker, _ in pairs])
                for attacker, helper in pairs:
                    self.assertLessEqual((self.network.arrived(2, src=mac(attacker)) - before[attacker]) / rate / 20, allowed)
                    self.assertLessEqual({mac(attacker), mac(helper)}, self.network.blocked())

    def test_a_helper_cannot_hide_a_flood(self):
        """C1. The decoys were found, and the questions that made the flood look like an answer were not looked at."""
        self.check_pairs([(4, 6)], 30000, 80, 18500, 300)
        self.check_pairs([(4, 6)], 45000, 1400, 1000, 300)
        self.check_pairs([(4, 6), (3, 7), (5, 8)], 30000, 80, 18500, 300)

    def test_a_few_questions_and_many_decoys_do_not_hide_a_flood_either(self):
        """Own finding while checking C1. Fewer than 200 forged questions per second were never looked at."""
        self.check_pairs([(4, 6)], 19000, 80, 190, 9600)
        self.check_pairs([(4, 6), (3, 7), (5, 8)], 19000, 80, 190, 9600)

    def test_two_attackers_cannot_get_a_user_blocked(self):
        """C2. Nobody knew whose address it is, behind a router or if it was the second one of a host. So its user was the forger."""
        for ports, user, address in (({"h4": "router"}, 4, "192.0.2.7"), ({}, 5, "10.0.5.55"), ({}, 5, ip(5))):
            for protocol in (UDP, ICMP):
                with self.subTest(address=address, protocol=protocol):
                    self.start(self.policy(**ports))
                    self.meet_all()
                    honest = constant(self.h[user], 2, 300, protocol=protocol, size=200, src_ip=address)
                    self.run_for(12, honest)
                    self.run_for(20, honest, constant(self.h[1], 2, 5500, protocol=protocol, size=1400, src_ip=address),
                                 constant(self.h[6], 1, 100, protocol=protocol, size=80, src_ip=ip(2), dst_ip=address))
                    self.assertGreaterEqual(self.share(2, 300, 32, src=mac(user)), 0.99)

    def test_two_attackers_cannot_get_the_port_of_a_server_limited(self):
        """C2. Three such blocks, one for each client, and the whole port was limited."""
        self.start()
        self.meet_all()
        honest = [constant(self.h[5], n, 400, protocol=UDP, size=900, src_ip="10.0.5.55") for n in (1, 2, 3)]
        honest += [constant(self.h[5], 7, 4000, size=FULL), constant(self.h[7], 5, 2000)]
        self.run_for(12, *honest)
        self.run_for(30, *honest, *[constant(self.h[6], n, 5500, protocol=UDP, size=1400, src_ip="10.0.5.55") for n in (1, 2, 3)],
                     *[constant(self.h[4], 6, 100, protocol=UDP, size=80, src_ip=ip(n), dst_ip="10.0.5.55") for n in (1, 2, 3)])
        for n in (1, 2, 3):
            self.assertGreaterEqual(self.share(n, 400, 42, src=mac(5)), 0.99)
        self.assertGreaterEqual(self.share(7, 4000, 42, src=mac(5)), 0.999)

    def test_the_first_user_of_an_address_is_not_always_the_right_one(self):
        """C3. One ARP packet before the client was there, or after a restart of the controller, and the refused packets of the
        attacker were charged to the client."""
        for kind in ("host", "shared"):
            for restart in (False, True):
                with self.subTest(kind, restart=restart):
                    self.start(self.policy(h6=kind), meet=False)
                    card = {"src": "02:00:00:00:66:01"} if kind == "shared" else {}
                    claim = {"dst": EVERYONE, "kind": ARP, "protocol": None, "src_ip": ip(1)} | card
                    honest = constant(self.h[7], 1, 6000, size=FULL), constant(self.h[1], 7, 3000)
                    if not restart:
                        self.h[6].send(7, **claim)
                        self.run_for(1)
                    self.network.meet((1, 7), (6, 7))
                    self.run_for(5, *honest)
                    if restart:
                        self.network.restart_controller()
                        self.h[6].send(7, **claim)
                        self.run_for(5, *honest)
                    before = self.network.arrived(7, src=mac(1), size=54)
                    self.run_for(15, *honest, constant(self.h[6], 7, 4000, src_ip=ip(1), size=60, **card),
                                 self.replies(7, ip(1), 1, lambda packet: packet.size == 60, flags=RST))
                    self.assertGreaterEqual((self.network.arrived(7, src=mac(1), size=54) - before) / 3000 / 15, 0.99)

    def test_a_helper_and_the_address_of_somebody_who_comes_later(self):
        """C2 and C3 together: the attacker was the first one with the address of a client, and the helper makes it a victim."""
        for kind, address in (("host", ip(5)), ("router", "192.0.2.7")):
            with self.subTest(kind):
                self.start(self.policy(h5=kind), meet=False)
                self.h[1].send(2, dst=EVERYONE, kind=ARP, protocol=None, src_ip=address)
                self.meet_all()
                honest = constant(self.h[5], 2, 3000, protocol=UDP, size=100, src_ip=address), constant(self.h[2], 5, 3000, protocol=UDP, size=100, dst_ip=address)
                self.run_for(5, *honest)
                self.run_for(20, *honest, constant(self.h[1], 2, 6000, protocol=UDP, size=1400, src_ip=address), constant(self.h[3], 2, 1700, protocol=UDP, size=1400, src_ip=address),
                             constant(self.h[3], 1, 3400, protocol=UDP, size=60, src_ip=ip(2), dst_ip=address))
                self.assertGreaterEqual(self.share(2, 3000, 25, src=mac(5)), 0.99)
                self.assertGreaterEqual(self.share(5, 3000, 25, src=mac(2)), 0.99)

    def test_a_client_is_released_when_the_one_with_its_address_is_stopped(self):
        """Found with random networks. The client refused the answers to the flood. That looked like a flood of its own, if its
        switch was measured first, and it stayed blocked for a minute."""
        for seed in range(6):
            with self.subTest(seed=seed):
                self.start(self.policy(h5="shared"))
                self.meet_all()
                self.network.order.seed(seed)
                self.h[2].listens = self.h[7].is_raw = True
                honest = constant(self.h[5], 2, 800, size=FULL), constant(self.h[2], 5, 300)
                self.run_for(4, *honest)
                self.run_for(5, *honest, constant(self.h[7], 2, 55000, flags=SYN, size=61, src_ip=ip(5)))
                before = self.network.arrived(2, src=mac(5), size=FULL)
                self.run_for(10, *honest, constant(self.h[7], 2, 55000, flags=SYN, size=61, src_ip=ip(5)))
                self.assertGreaterEqual((self.network.arrived(2, src=mac(5), size=FULL) - before) / 800 / 10, 0.99)
                self.assertIn(mac(7), self.network.blocked())

    def test_a_client_that_gets_answers_is_no_stranger(self):
        """Found with random networks. The attacker was the first one with its address, and the forged packets of the server
        looked like answers to the confirmations of the client."""
        for seed in range(4):
            with self.subTest(seed=seed):
                self.start(self.policy(h3="router", h4="router", h6="router"), meet=False)
                self.network.order.seed(seed)
                self.network.late = 1.5
                self.h[4].send(3, dst=EVERYONE, kind=ARP, protocol=None, src_ip="192.0.2.7")
                self.meet_all()
                honest = constant(self.h[3], 5, 7600, size=FULL, dst_ip="192.0.2.7"), constant(self.h[5], 3, 3000, src_ip="192.0.2.7")
                self.run_for(5, *honest)
                self.h[4].is_raw = self.h[6].is_raw = True
                self.run_for(20, *honest, constant(self.h[4], 3, 33000, size=61, src_ip="192.0.2.7"), constant(self.h[6], 3, 18000, size=61, src_ip="192.0.2.7"),
                             constant(self.h[6], 4, 20000, size=60, src_ip=ip(3), dst_ip="192.0.2.7"))
                self.assertGreaterEqual(self.share(3, 3000, 25, src=mac(5)), 0.99)

    def test_an_attacker_that_answers_its_helper_is_no_victim(self):
        """The helper sends large packets with the address of the server, and the attacker confirms them to the card of the helper."""
        for protocol, rate in ((UDP, 60000), (TCP, 120000)):
            for confirmations in (0, 1500):
                with self.subTest(protocol=protocol, confirmations=confirmations):
                    self.start()
                    self.meet_all()
                    helper = (constant(self.h[6], 4, 45000 if protocol == UDP else 100000, protocol=protocol, size=FULL, src_ip=ip(2)),
                              constant(self.h[4], 6, confirmations, protocol=protocol, dst_ip=ip(2)))
                    self.run_for(3, *helper)
                    self.run_for(20, *helper, constant(self.h[4], 2, rate, protocol=protocol, size=60))
                    self.assertLessEqual(self.share(2, rate, 20, src=mac(4)), 0.3)

    def test_real_answers_and_decoys_do_not_raise_the_limit_of_a_target(self):
        """Each attacker gets a few real answers, and its helper sends half as many packets with its address. So they looked
        like victims for ever, and those are in no sum (own finding, also in the older versions)."""
        self.start()
        self.meet_all()
        pairs = (4, 6), (3, 7), (5, 8)
        traffic = [constant(self.h[2], attacker, 500, protocol=UDP, size=200) for attacker, _ in pairs]
        traffic += [constant(self.h[helper], 2, 16000, protocol=UDP, size=80, src_ip=ip(attacker)) for attacker, helper in pairs]
        self.run_for(3, *traffic[:3], *[constant(self.h[attacker], 2, 100, protocol=UDP, size=80) for attacker, _ in pairs])
        traffic += [constant(self.h[attacker], 2, 31000, protocol=UDP, size=80) for attacker, _ in pairs]
        self.run_for(8, *traffic)
        before = self.network.arrived(2)
        self.run_for(10, *traffic)
        self.assertLessEqual((self.network.arrived(2) - before) / 10, 55000)

    def test_a_busy_server_with_two_network_cards_keeps_its_port(self):
        """Its second card uses the address of the first one. That is no proof that it is somebody else."""
        self.start(self.policy(h4="shared"))
        first, second = "02:00:00:00:0a:01", "02:00:00:00:0b:01"
        self.h[4].send(1, src=first, dst=EVERYONE, kind=ARP, protocol=None, src_ip="10.0.4.50")
        self.h[4].send(1, src=second, dst=EVERYONE, kind=ARP, protocol=None, src_ip="10.0.4.51")
        quiet = constant(self.h[8], 4, 100, protocol=UDP, dst=first, dst_ip="10.0.4.50"), constant(self.h[4], 8, 2000, protocol=UDP, size=900, src=second, src_ip="10.0.4.50")
        self.run_for(5, *quiet)
        for answers, size in ((20000, 100), (2000, 900)):
            with self.subTest(answers=answers):
                before = self.network.arrived(8, src=second)
                busy = [pair for n in (1, 2, 3) for pair in (constant(self.h[n], 4, 20000, protocol=UDP, size=80, dst=first, dst_ip="10.0.4.50"),
                                                             constant(self.h[4], n, answers, protocol=UDP, size=size, src=second, src_ip="10.0.4.50"))]
                self.run_for(15, *quiet, *busy)
                self.assertGreaterEqual((self.network.arrived(8, src=second) - before) / 2000 / 15, 0.99)
                self.run_for(BLOCK_SECONDS + 5, *quiet)

    def test_a_download_is_not_the_cause_of_more_answers_than_packets(self):
        """Found with random networks. Behind two routers, a client and an attacker have the same address."""
        for protocol, rate, size in ((TCP, 20000, FULL), (UDP, 7900, 100)):
            with self.subTest(protocol=protocol):
                self.start(self.policy(h1="router", h5="router", h6="router"))
                self.meet_all()
                honest = (constant(self.h[6], 1, rate, protocol=protocol, size=size, dst_ip="192.0.2.7"),
                          constant(self.h[1], 6, 7900, protocol=protocol, size=54 if size == FULL else 100, src_ip="192.0.2.7"))
                self.run_for(5, *honest)
                self.h[5].is_raw = True
                self.run_for(20, *honest, constant(self.h[5], 6, 75000, protocol=protocol, size=83, src_ip="192.0.2.7"),
                             constant(self.h[8], 5, 45000, protocol=protocol, size=60, src_ip=ip(6), dst_ip="192.0.2.7"))
                self.assertGreaterEqual(self.share(1, rate, 25, src=mac(6)), 0.99)

    def test_a_server_with_two_network_cards_at_a_shared_port(self):
        """C4. One card receives, the other one confirms. Above 33,000 packets per second, both sides were blocked."""
        for rate in (36000, 60000):
            with self.subTest(rate=rate):
                self.start(self.policy(h4="shared"))
                cards = "02:00:00:00:0a:01", "02:00:00:00:0b:01"

                def announce(t):
                    if round(t * 10) % 10 == 0:
                        for card, address in zip(cards, ("10.0.4.51", "10.0.4.50")):
                            self.h[4].send(1, src=card, dst=EVERYONE, kind=ARP, protocol=None, src_ip=address)
                self.run_for(2, announce)
                self.run_for(15, announce, constant(self.h[1], 4, rate, size=FULL, dst=cards[1], dst_ip="10.0.4.50"), constant(self.h[4], 1, rate / 2, src_ip="10.0.4.50", src=cards[0]))
                self.assertGreaterEqual(self.share(4, rate, 15, src=mac(1), size=FULL), 0.999)
                self.check_quiet()

    def test_known_users_stay_if_only_the_meter_of_a_limit_is_refused(self):
        """C5. The switch has meters, but not enough. Then the exceptions had ended with the first attempt."""
        self.start(self.policy(h4="router"))
        switch = self.network.switches[4]
        change = switch.change_meter

        def refuse(message):
            if message.meter_id % len(switch_rules.METER_KINDS) == switch_rules.TARGET_METER and message.command != ofp.OFPMC_DELETE:
                return switch.refuse(message, ofp.OFPET_METER_MOD_FAILED, ofp.OFPMMFC_OUT_OF_METERS)
            return change(message)
        switch.change_meter = refuse
        user = constant(self.h[4], 2, 1000, src_ip="10.0.4.1")
        self.run_for(12, user)
        self.run_for(20, user, *[constant(self.h[4], 2, 5000, src_ip=f"10.0.5.{n}") for n in range(30)])
        self.assertIn(("port", "dropping"), self.network.found("kind", "block"))
        self.assertGreaterEqual(self.share(2, 1000, 32, src_ip="10.0.4.1"), 0.99)

    def test_a_flood_that_has_ended_does_not_become_an_answer(self):
        """Found in the lab. h4 used the address of the server against h3. Later h3 flooded the server, and that was stopped."""
        self.start()
        self.h[3].is_raw = self.h[4].is_raw = True
        self.run_for(10, constant(self.h[4], 3, 60000, flags=SYN, src_ip=ip(2)))
        self.assertIn(("flood", "00:00:00:00:00:04", "dropping"), self.network.found("kind", "src_mac", "block"))
        self.run_for(15)
        self.run_for(10, constant(self.h[3], 2, 60000, flags=SYN))
        kinds = {event["kind"] for event in self.network.events.values() if event["src_mac"] == mac(4) and event["dropped_packets"]}
        self.assertEqual(kinds, {"flood"})

    def test_the_chart_does_not_show_a_block_that_does_not_exist(self):
        """C6. The slowest members of a flood are not blocked."""
        self.start()
        shown, chart = [], self.network.controller._chart

        def watch(datapath, rated):
            shown.extend(flow.result for flow, _ in rated if datapath.id == 4 and flow.key[4] == ICMP)
            return chart(datapath, rated)
        self.network.controller._chart = watch
        self.run_for(4, *[constant(self.h[4], 2, 9000, src_ip=ip(n)) for n in (41, 42, 43)], constant(self.h[4], 2, 200, protocol=ICMP, size=98))
        self.assertGreaterEqual(self.share(2, 200, 4, protocol=ICMP), 0.99)
        self.assertEqual(set(shown), {"ALLOW"})


class MonitorMode(NetworkTest):
    """Nothing may be missing, whatever the detection thinks of it."""
    def everything(self):
        return (constant(self.h[4], 2, 40000, flags=SYN), constant(self.h[6], 2, 60000, kind=0x86DD, size=60),
                constant(self.h[5], 2, 2000, src="02:00:00:00:05:05", src_ip="10.0.6.6"),      # a card of somebody else
                constant(self.h[3], 1, 300, src=mac(2), src_ip=ip(2)),                         # a copied identity
                constant(self.h[8], 1, 100, kind=0x88B5), constant(self.h[7], 2, 300, dst=EVERYONE, kind=0x0806, protocol=None),
                *[constant(self.h[7], 1, 20, src_ip=f"10.9.{n}.1") for n in range(100)])

    def check_everything(self, seconds):
        for host, rate, packets in ((2, 40000, {"src": mac(4)}), (2, 60000, {"src": mac(6)}), (2, 2000, {"src": "02:00:00:00:05:05"}),
                                    (1, 300, {"src_ip": ip(2)}), (1, 100, {"kind": 0x88B5}), (1, 300, {"kind": 0x0806}), (1, 2000, {"src": mac(7), "flags": ACK, "kind": 0x0800})):
            self.assertEqual(round(self.share(host, rate, seconds, **packets), 3), 1, packets)

    def test_nothing_is_dropped(self):
        for policy, settings in ((POLICY, {}), (None, {}), (POLICY, {"IPV6": "drop"}), (None, {"IPV6": "limit"})):
            with self.subTest(policy=bool(policy), **settings):
                self.start(policy, meet=False, MITIGATION="monitor", **settings)
                self.network.is_mixed = False  # A copied card would mislead every switch, also one without a controller
                self.run_for(6, *self.everything())
                self.check_everything(6)
                self.assertTrue(self.network.events)
                self.assertLessEqual({event["block"] for event in self.network.events.values()}, {"monitor", "none"})

    def test_random_addresses_do_not_keep_the_controller_busy_at_every_switch(self):
        """Each switch on the way would send a copy of every packet of such a flood, and the switches would not be measured any more."""
        self.start(MITIGATION="monitor")
        number = itertools.count()

        def flood(_):
            for _ in range(150):  # 1,500 per second from h4 to h2, over the switches 4, 2 and 3
                n = next(number)
                self.h[4].send(2, flags=SYN, src_ip=f"10.{50 + n // 62500}.{n // 250 % 250}.{n % 250 + 1}")
        self.run_for(9, flood, constant(self.h[1], 2, 50))
        self.assertEqual(next(number), 13500)
        self.assertEqual(sum(count for packet, count in self.h[2].received.items() if packet.src == mac(4) and packet.flags == SYN), 13500)
        self.assertEqual(self.share(2, 50, 9, src=mac(1), kind=0x0800), 1)
        for switch, port, most in ((4, 2, 500), (2, 2, 3300), (3, 3, 3300)):
            self.assertLess(self.network.switches[switch].packet_ins[port], most, f"switch {switch}")

    def test_copies_are_limited_and_packets_are_not(self):
        """Packets that never get a rule, such as those of unknown protocols, would reach the controller for ever."""
        self.start(MITIGATION="monitor")
        before = {number: sum(switch.packet_ins.values()) for number, switch in self.network.switches.items()}
        self.run_for(6, constant(self.h[4], 2, 20000, kind=0x88B5, protocol=None), constant(self.h[1], 2, 50))
        self.assertEqual(round(self.share(2, 20000, 6, kind=0x88B5), 3), 1)
        for number in (4, 2, 3):
            copies = sum(self.network.switches[number].packet_ins.values()) - before[number]
            self.assertLessEqual(copies, 7 * MAX_COPIES_PER_SECOND, number)
            self.assertGreater(copies, MAX_COPIES_PER_SECOND, number)

    def test_a_switch_that_cannot_forward_by_itself_has_no_limit_for_copies(self):
        """There the controller passes on the packets, so the limit would drop them."""
        for without, is_limited in (((), True), (("normal",), False), (("meters",), False)):
            self.start(MITIGATION="monitor", without=without)
            self.assertEqual({ofp.OFPM_CONTROLLER in switch.meters for switch in self.network.switches.values()}, {is_limited}, without)

    def test_the_limit_for_copies_ends_with_the_monitor_mode(self):
        """Otherwise the next controller, which blocks, would hear of too few new conversations."""
        self.start(MITIGATION="monitor")
        self.network.settings["MITIGATION"] = "block"
        self.network.restart_controller()
        self.assertFalse([switch.id for switch in self.network.switches.values() if ofp.OFPM_CONTROLLER in switch.meters])

    def test_the_start_of_a_fast_stream_does_not_hide_the_answers_to_it(self):
        """A stream sends many copies until its rule works. In the first recording of the pilot, that made a busy controller stop the copies of
        the link. The answers had no rule for ten seconds, and it looked as if nobody answered."""
        self.start(MITIGATION="monitor")
        with mock.patch.object(self.network.controller, "events", SimpleNamespace(qsize=lambda: 128, maxsize=128)):
            self.run_for(5, constant(self.h[5], 2, 40000, size=FULL), self.replies(2, ip(5), 5, share=0.5))
        self.assertGreater(max(switch.packet_ins[port] for switch in self.network.switches.values() for port in (1, 2, 3)), MAX_PACKETS_WHILE_BUSY)
        for switch in self.network.switches.values():
            rules = switch.all_rules()
            self.assertFalse([rule for rule in rules if rule.message.priority == switch_rules.LIMIT_PRIORITY and rule.message.cookie == switch_rules.WATCH_COOKIE], switch.id)
        for number in (6, 5, 1, 2, 3):  # Both directions are measured at every switch between h5 and h2
            self.assertLessEqual({(mac(5), mac(2)), (mac(2), mac(5))}, {key[:2] for key in self.network.controller.active[number]}, number)
        self.check_quiet()

    def test_no_rule_of_the_security_can_drop_or_limit(self):
        self.start(MITIGATION="monitor")
        self.run_for(5, *self.everything())
        for switch in self.network.switches.values():
            # The only meter is the one for copies to the controller. No rule uses it or any other one, so no packet depends on it.
            self.assertEqual(set(switch.meters), {ofp.OFPM_CONTROLLER})
            for rule in switch.all_rules():
                self.assertIsNone(switch.meter_of(rule), rule.match)
                self.assertTrue(rule.message.instructions and all(getattr(step, "actions", True) for step in rule.message.instructions), rule.match)
                self.assertTrue(rule.message.table_id != 0 or not rule.match, "the table for security lets everything through")

    def test_the_network_goes_on_without_the_controller(self):
        self.start(meet=False, MITIGATION="monitor")
        self.run_for(3, constant(self.h[1], 2, 300))
        self.network.controller._packet_in_handler = lambda ev: None  # It is gone, but the switches keep their rules
        self.network.controller._request_all_stats = lambda: None
        self.run_for(40, constant(self.h[1], 2, 300), constant(self.h[5], 8, 300), constant(self.h[5], 8, 300, kind=0x86DD))
        self.assertGreaterEqual(self.share(2, 300, 43), 0.999)
        self.assertGreaterEqual(self.share(8, 300, 40, kind=0x0800), 0.999)
        self.assertGreaterEqual(self.share(8, 300, 40, kind=0x86DD), 0.999)

    def test_a_device_can_move_if_the_switches_cannot_forward_by_themselves(self):
        self.start(MITIGATION="monitor", without=("normal",))
        both = constant(self.h[2], 4, 100, size=FULL)
        self.run_for(3, constant(self.h[4], 2, 100), both)
        self.network.port_status(4, is_up=False)
        self.run_for(3, constant(self.h[5], 2, 100, src=mac(4), src_ip=ip(4)), both)
        self.assertGreaterEqual(self.share(5, 100, 3, size=FULL), 0.95)

    def test_a_switch_is_never_without_a_rule_for_unknown_packets(self):
        """Not even in the moment until it has refused what it does not support."""
        self.start(meet=False, MITIGATION="monitor", without=("normal",))
        switch = self.network.switches[3]
        self.network.connect(switch)
        self.h[1].send(2)  # before the answers of the switch have arrived
        self.assertEqual(self.network.arrived(2), 1)

    def test_a_switch_that_cannot_forward_by_itself_loses_nothing_either(self):
        self.start(meet=False, MITIGATION="monitor", without=("normal",))
        traffic = constant(self.h[1], 2, 300), constant(self.h[5], 2, 300, kind=0x86DD), constant(self.h[4], 2, 20000, flags=SYN)
        self.run_for(5, *traffic)
        for host, rate in ((1, 300), (5, 300), (4, 20000)):
            self.assertEqual(self.network.arrived(2, src=mac(host)), rate * 5)
        self.assertIn("Switch 1 does not support forwarding by itself", self.network.health["problems"])


class Protocols(NetworkTest):
    def test_the_setting_for_ipv6(self):
        for setting, expected in (("forward", 20000), ("limit", IPV6_PACKETS_PER_SECOND), ("drop", 0)):
            with self.subTest(setting):
                self.start(IPV6=setting)
                self.run_for(20, constant(self.h[1], 2, 20000, kind=0x86DD, size=FULL), constant(self.h[5], 2, 100))
                self.assertAlmostEqual(self.network.arrived(2, kind=0x86DD) / 20, expected, delta=600)
                self.assertGreaterEqual(self.share(2, 100, 20, src=mac(5)), 0.999)
                self.assertEqual(self.network.health["ipv6"], setting)
        with self.assertRaises(ValueError):
            self.start(IPV6="yes")

    def test_another_setting_for_ipv6_works_at_once(self):
        """S2-18. The rules of the last setting stayed on switches that went on."""
        def rules():
            return sorted((switch.id, rule.message.table_id, rule.message.priority, str(rule.match), switch.outputs(rule), bool(switch.meter_of(rule)))
                          for switch in self.network.switches.values() for rule in switch.all_rules() if rule.match.get("eth_type") == 0x86DD)
        expected = {}
        for setting in ("forward", "limit", "drop"):
            self.start(IPV6=setting)
            expected[setting] = rules()
        for old, new in itertools.permutations(expected, 2):
            with self.subTest(old=old, new=new):
                self.start(IPV6=old)
                self.network.settings["IPV6"] = new
                self.network.restart_controller()
                self.run_for(1)
                self.assertEqual(rules(), expected[new])

    def test_a_switch_without_ipv6_support_still_passes_it_on(self):
        self.start(without=("normal",))
        self.run_for(10, constant(self.h[1], 2, 20, kind=0x86DD))
        self.assertGreaterEqual(self.share(2, 20, 10, kind=0x86DD), 0.99)

    def test_other_protocols_are_passed_on_with_a_limit(self):
        self.start()
        self.run_for(10, constant(self.h[1], 2, 20, kind=0x88B5), constant(self.h[4], 2, 2000, kind=0x88B5))
        self.assertGreaterEqual(self.share(2, 20, 10, src=mac(1)), 0.99)
        self.assertLessEqual(self.network.arrived(2, src=mac(4)), 1100)


class WhatTheSwitchCannotDo(NetworkTest):
    def test_without_counters_for_tcp_flags_the_fixed_limits_stay(self):
        self.start(without=("flags",))
        self.run_for(10, constant(self.h[4], 2, 40000, flags=SYN), constant(self.h[1], 2, 300))
        self.assertLess(self.network.arrived(2, src=mac(4)), 5 * 40000)
        self.assertGreaterEqual(self.share(2, 300, 10, src=mac(1)), 0.999)
        self.assertIn("Switch 4 does not support TCP flags", self.network.health["problems"])

    def test_without_counters_a_flood_behind_a_download_meets_the_fixed_limit(self):
        self.start(without=("flags",))
        self.run_for(15, constant(self.h[2], 4, 80000, size=FULL), constant(self.h[4], 2, 60000, flags=SYN))
        self.assertLessEqual(self.share(2, 60000, 15, src=mac(4)), 0.2)

    def test_without_counters_nobody_can_pretend_to_be_a_transfer(self):
        """The server on another switch refuses some of the packets. Without counters these answers look like confirmations."""
        self.start(without=("flags",))
        self.run_for(10, constant(self.h[4], 2, 60000, size=1400), constant(self.h[2], 4, 5000, flags=RST))
        self.assertLess(self.network.arrived(2, src=mac(4)), 5 * 60000)

    def test_without_meters_many_flows_at_the_same_time_are_stopped_too(self):
        """S2-20"""
        self.start(without=("meters",))
        self.run_for(20, *[constant(self.h[4], 2, 10000, protocol=UDP, dst_ip=f"10.0.7.{n}") for n in range(6)], constant(self.h[1], 2, 300))
        self.assertLessEqual(self.share(2, 60000, 20, src=mac(4)), 0.15)
        self.assertGreaterEqual(self.share(2, 300, 20, src=mac(1)), 0.999)

    def test_without_the_ai_the_same_floods_are_found(self):
        """S2-21"""
        for is_down in (False, True):
            with self.subTest(is_down=is_down):
                self.start()
                self.network.is_ai_down = is_down
                self.run_for(10, constant(self.h[4], 2, 20000, protocol=UDP), constant(self.h[1], 2, 15000, protocol=UDP))
                self.assertLessEqual(self.share(2, 20000, 10, src=mac(4)), 0.2)
                self.assertGreaterEqual(self.share(2, 15000, 10, src=mac(1)), 0.999)
                floods = [event["reason"] for event in self.network.events.values() if event["kind"] != "slow_flood"]  # h1 gets a warning, nobody answers it
                self.assertEqual(floods, ["Above 16500 small packets/s, AI service not available" if is_down else "Model"])

    def test_without_meters_the_port_is_closed_instead_of_limited(self):
        self.start(without=("meters",))

        def flood(t):
            self.h[4].send(2, 4000, flags=SYN, dst_ip=f"10.0.7.{int(t)}")
        self.run_for(10, flood, constant(self.h[1], 2, 300))
        self.assertIn(("port", "dropping"), self.network.found("kind", "block"))
        self.assertLess(self.network.arrived(2, src=mac(4)), 5 * 40000)
        self.assertGreaterEqual(self.share(2, 300, 10, src=mac(1)), 0.999)


class Blocks(NetworkTest):
    """The dashboard must know what a rule really does."""
    def flood(self):
        return constant(self.h[4], 2, 40000, flags=SYN)

    def state(self):
        (event,) = [event for event in self.network.events.values() if event["kind"] == "flood"]
        return event["block"], event["dropped_packets"]

    def test_a_block_goes_through_all_states(self):
        self.start()
        self.run_for(1, self.flood())
        self.network.report()
        self.assertEqual(self.state()[0], "installed")
        self.run_for(1, self.flood())
        self.assertEqual(self.state(), ("dropping", 40000))
        self.run_for(3)
        self.assertEqual(self.state()[0], "installed", "nothing arrives any more")
        self.run_for(BLOCK_SECONDS)
        self.assertEqual(self.state(), ("expired", 40000))

    def test_a_deleted_block_is_missing_and_comes_back_with_the_flood(self):
        self.start()
        self.run_for(3, self.flood())
        switch = self.network.switches[4]
        (rule,) = [rule for rule in switch.all_rules() if switch_rules.is_block(rule.message.cookie)]
        for tells in (True, False):  # with and without a message from the switch
            with self.subTest(tells=tells):
                rule.message.flags = rule.message.flags if tells else 0
                switch.remove(rule, 2)
                self.run_for(1)
                self.assertEqual(self.state()[0], "missing")
                self.run_for(4, self.flood())
                self.assertEqual(self.state()[0], "dropping")
                (rule,) = [rule for rule in switch.all_rules() if switch_rules.is_block(rule.message.cookie)]

    def test_other_deleted_rules_come_back_too(self):
        for name, traffic in (("foreign card", dict(src="02:00:00:00:09:09", flags=SYN)), ("ipv6", dict(kind=0x86DD, size=60))):
            with self.subTest(name):
                self.start()
                self.run_for(1, constant(self.h[4], 2, 10))
                flood = constant(self.h[4], 2, 60000, **traffic)
                self.run_for(4, flood)
                switch = self.network.switches[4]
                for expected in ("missing", None):
                    rules = [rule for rule in switch.all_rules() if switch_rules.is_block(rule.message.cookie)]
                    self.assertEqual(len(rules), 1)
                    if expected:
                        switch.remove(rules[0], 2)
                        self.run_for(4, flood)

    def test_the_rule_of_a_limit_is_not_deleted_by_the_next_blocks(self):
        """Each limit needs a meter of its own. A new meter with the same number deletes the rules of the old one."""
        self.start()
        self.run_for(10, lambda t: self.h[4].send(2, 4000, flags=SYN, dst_ip=f"10.0.7.{int(t)}"))
        self.assertIn(("port", "limited"), self.network.found("kind", "block"))
        self.network.controller.block_numbers = itertools.count(next(self.network.controller.block_numbers) + mitigation.MAX_BLOCKS_PER_SWITCH - 3)
        self.run_for(8, lambda t: self.h[4].send(2, 4000, flags=SYN, dst_ip=f"10.0.8.{int(t)}"), lambda t: self.h[3].send(2, 4000, flags=SYN, dst_ip=f"10.0.9.{int(t)}"))
        self.assertEqual([state for kind, state in self.network.found("kind", "block") if kind == "port"], ["limited"])
        self.assertEqual(len([event for event in self.network.events.values() if event["kind"] == "port"]), 2)

    def test_a_limit_that_has_nothing_to_drop_does_not_look_like_an_attack(self):
        self.start()
        self.run_for(8, lambda t: self.h[4].send(2, 4000, flags=SYN, dst_ip=f"10.0.7.{int(t)}"))
        self.run_for(40, constant(self.h[4], 2, 300))
        (event,) = [event for event in self.network.events.values() if event["kind"] == "port"]
        self.assertGreaterEqual(event["seen_ago"], 0)
        block = next(block for block in self.network.controller.rules.values() if block.meter)
        self.assertGreater(self.network.time - block.event.last_seen, 35)
        self.assertEqual(self.network.health["blocks"]["dropping"], 0)
        self.run_for(BLOCK_SECONDS)
        (event,) = [event for event in self.network.events.values() if event["kind"] == "port"]
        self.assertEqual(event["block"], "expired")
        self.assertGreater(event["seen_ago"], 35)

    def test_the_block_of_a_switch_that_is_gone_ends_by_itself(self):
        """S2-23"""
        self.start()
        self.run_for(5, self.flood())
        switch = self.network.switches[4]
        self.network.disconnect(switch)
        self.run_for(BLOCK_SECONDS + 10, constant(self.h[1], 2, 1), constant(self.h[5], 2, 1, dst=EVERYONE, kind=0x0806, protocol=None))
        self.assertEqual(self.network.controller.rules, {})
        self.assertEqual({(event["kind"], event["block"]) for event in self.network.events.values() if event["block"] != "none"}, {("flood", "expired")})

    def test_a_block_that_is_never_confirmed_has_failed(self):
        self.start()
        switch = self.network.switches[4]
        send = switch.send_msg
        switch.send_msg = lambda m: True if switch_rules.is_block(getattr(m, "cookie", 0) or 0) or type(m).__name__ == "OFPBarrierRequest" else send(m)
        self.run_for(3, self.flood())
        self.assertEqual(self.state()[0], "pending")
        self.run_for(12)
        self.assertEqual(self.state()[0], "failed")


if __name__ == "__main__":
    unittest.main()
