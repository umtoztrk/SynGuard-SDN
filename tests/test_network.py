"""The defence in a whole network with real rule tables, see virtual_network.py.

The names of the risks (SG-H1 and so on) and their limits are those of the risk register in ROADMAP.md."""
import itertools
import json
import os
import random
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))

from virtual_network import ACK, EVERYONE, HOSTS, ICMP, POLICY, RST, SYN, TCP, UDP, Network, constant, ip, mac

from limits import BLOCK_SECONDS, IPV6_PACKETS_PER_SECOND, SLOW_PACKETS_PER_SECOND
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

    def replies(self, server, address, to, wanted=lambda packet: True, **change):
        """The server sends one packet to a host for each one that has arrived with its IP address, whoever has sent it."""
        done = [0]

        def reply(_):
            count = sum(count for packet, count in self.h[server].received.items() if packet.src_ip == address and packet.kind == 0x0800 and wanted(packet))
            if count > done[0]:
                self.h[server].send(to, count - done[0], **change)
            done[0] = count
        return reply

    def kinds(self):
        return {event["kind"] for event in self.network.events.values()}


class Attacks(NetworkTest):
    """What an attacker at a protected port can do."""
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
        """4,000 short connections per second. Each has a SYN, and at least two more packets from the client."""
        self.start()
        self.run_for(10, constant(self.h[1], 2, 4000, flags=SYN), constant(self.h[1], 2, 8000), constant(self.h[2], 1, 12000, size=400))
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
        for rate, confirmed in ((12000, 0), (60000, 0), (100000, 4000)):  # The last one hides behind a real transfer
            with self.subTest(rate=rate):
                self.start()
                self.run_for(20, constant(self.h[4], 2, rate, size=1400), constant(self.h[2], 4, rate, flags=RST), constant(self.h[2], 4, confirmed))
                self.assertLess(self.network.arrived(2, src=mac(4)), 5 * rate)
                self.assertNotIn(mac(2), self.network.blocked(), "the server is the victim")

    def test_a_flood_with_content_is_found_by_its_answers_at_another_switch(self):
        self.start()
        self.run_for(10, constant(self.h[4], 2, 40000, size=154), constant(self.h[2], 4, 40000))
        self.assertLess(self.network.arrived(2, src=mac(4)), 5 * 40000)
        self.assertEqual(self.network.blocked(), {mac(4)})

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
                download = constant(self.h[2], 4, 80000, size=FULL), constant(self.h[4], 2, 40000)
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
        self.assertEqual(self.kinds(), {"distributed"})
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
        self.run_for(20, constant(self.h[4], 2, 60000, kind=0x86DD, size=60), constant(self.h[1], 2, 300, kind=0x86DD))
        self.assertLess(self.network.arrived(2, src=mac(4)), 60000 * 2 + 20 * SLOW_PACKETS_PER_SECOND)
        self.assertGreaterEqual(self.share(2, 300, 20, src=mac(1)), 0.999)
        self.assertEqual(self.network.found("kind", "block"), [("port", "limited")])
        self.assertGreater(max(event["dropped_packets"] for event in self.network.events.values()), 10 * 50000)


class NormalUsers(NetworkTest):
    """Nobody here attacks, or only somebody else does. Not a single packet of the others may be missing."""
    def check_quiet(self):
        self.assertEqual((self.network.events, self.network.blocked()), ({}, set()))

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

    def test_a_device_can_move_to_another_port(self):
        self.start(self.policy(h3="shared", h4="shared", h5="shared"))
        phone = {"src": "02:00:00:00:04:01", "src_ip": "10.0.5.1"}
        self.run_for(5, constant(self.h[4], 2, 100, **phone))
        self.run_for(12, constant(self.h[5], 2, 100, **phone))  # the old access point says nothing
        before = self.network.arrived(2, **phone)
        self.run_for(BLOCK_SECONDS + 5, constant(self.h[5], 2, 100, **phone))
        self.assertGreater(self.network.arrived(2, **phone) - before, 100 * 5, "works after a while at the latest")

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

    def test_a_flood_through_a_shared_rule_is_still_found(self):
        self.start(self.policy(max_rules=100, h4={"type": "host", "new_conversations": 100000}))

        def fill(t):
            for n in range(80):
                self.h[4].send(2, 1, dst_ip=f"10.0.8.{n}")
        self.run_for(3, fill)
        self.run_for(15, constant(self.h[4], 2, 40000, dst_ip="10.0.9.1"), constant(self.h[1], 2, 300))
        self.assertLess(self.network.arrived(2, dst_ip="10.0.9.1"), 5 * 40000)
        self.assertGreaterEqual(self.share(2, 300, 15, src=mac(1)), 0.999)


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
                self.run_for(6, *self.everything())
                self.check_everything(6)
                self.assertTrue(self.network.events)
                self.assertLessEqual({event["block"] for event in self.network.events.values()}, {"monitor", "none"})

    def test_no_rule_of_the_security_can_drop_or_limit(self):
        self.start(MITIGATION="monitor")
        self.run_for(5, *self.everything())
        for switch in self.network.switches.values():
            self.assertEqual(switch.meters, {})
            for rule in switch.all_rules():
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

    def test_without_counters_nobody_can_pretend_to_be_a_transfer(self):
        """The server on another switch refuses some of the packets. Without counters these answers look like confirmations."""
        self.start(without=("flags",))
        self.run_for(10, constant(self.h[4], 2, 60000, size=1400), constant(self.h[2], 4, 5000, flags=RST))
        self.assertLess(self.network.arrived(2, src=mac(4)), 5 * 60000)

    def test_without_meters_a_limit_is_reported_as_failed(self):
        self.start(without=("meters",))

        def flood(t):
            self.h[4].send(2, 4000, flags=SYN, dst_ip=f"10.0.7.{int(t)}")
        self.run_for(10, flood, constant(self.h[1], 2, 300))
        self.assertIn(("port", "failed"), self.network.found("kind", "block"))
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
