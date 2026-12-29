"""The controller warns of slow SYN floods. It must do nothing else about them. In a simulated network with real rule tables."""
import itertools
import time
import unittest
from unittest import mock

import switch_rules
from test_network import NetworkTest
from virtual_network import ACK, FIN, RST, STEP, SYN, constant, ip, mac


class SlowSynWarning(NetworkTest):
    def attacker(self, number=4):
        self.h[number].is_raw = True  # Its system refuses the answers of the target
        return self.h[number]

    def browser(self, host, connections, ends=True):
        """Connections with content in both directions. h2 is the server."""
        return [constant(self.h[host], 2, connections, flags=SYN, size=74), constant(self.h[host], 2, 4 * connections, size=200),
                constant(self.h[2], host, 4 * connections, size=900), *([constant(self.h[host], 2, connections, flags=FIN | ACK)] if ends else [])]

    def warnings(self):
        return [event for event in self.network.events.values() if event["kind"] == "slow_flood"]

    def test_it_names_the_sender_and_the_target_and_does_nothing(self):
        for mode in ("block", "monitor"):
            with self.subTest(mode=mode):
                self.start(MITIGATION=mode)
                self.run_for(10, constant(self.attacker(), 2, 150, flags=SYN), constant(self.h[1], 2, 300))
                [event] = self.network.events.values()
                self.assertEqual((event["kind"], event["block"], event["probability"], event["switches"]), ("slow_flood", "none", None, ["4"]))
                self.assertEqual((event["src_ip"], event["src_mac"], event["dst_ip"]), (ip(4), mac(4), ip(2)))
                self.assertIn("SYN flood from switch 4, port 2: 150 connections/s are opened and do not end. Only a warning", event["reason"])
                self.assertEqual(self.network.blocked(), set())
                self.assertGreaterEqual(self.share(2, 150, 10, flags=SYN), 0.99)
                for notes in (self.network.controller.rules, self.network.controller.floods, self.network.controller.caught, self.network.controller.attackers):
                    self.assertFalse(notes)

    def test_the_network_works_the_same_with_and_without_it(self):
        """A slow flood that becomes a fast one, and honest traffic beside it."""
        def run(is_on):
            self.start()
            if not is_on:
                self.network.controller._warn = lambda *args: None
            attacker = self.attacker()
            honest = [*self.browser(1, 200), constant(self.h[6], 8, 500, size=1400)]
            self.run_for(10, constant(attacker, 2, 500, flags=SYN), *honest)
            self.run_for(10, constant(attacker, 2, 9000, flags=SYN), *honest)
            events = [(e["kind"], e["reason"], e["block"], e["src_ip"], e["dropped_packets"]) for e in self.network.events.values()]
            return events, self.network.blocked(), {number: dict(host.received) for number, host in self.h.items()}
        (events, *rest), (old_events, *old_rest) = run(True), run(False)
        self.assertEqual(rest, old_rest)
        self.assertEqual([event for event in events if event[0] != "slow_flood"], old_events)
        self.assertEqual({event[0] for event in old_events}, {"flood"}, "The fast one is still blocked")
        self.assertEqual(len(events), len(old_events) + 1)

    def test_a_flood_beside_an_upload_shows_itself_by_the_refusals(self):
        """The upload fills the same conversation, so nobody can see that the connections are empty."""
        self.start()
        upload = constant(self.h[4], 2, 3000, size=1500), constant(self.h[2], 4, 1500)
        self.run_for(10, *upload)
        self.assertEqual(self.network.events, {})
        self.run_for(6, *upload, constant(self.attacker(), 2, 150, flags=SYN))
        [event] = self.network.events.values()
        self.assertEqual((event["kind"], event["src_ip"], event["dst_ip"]), ("slow_flood", None, None), "It could also be somebody else behind the port")

    def new_clients(self, number, rate, *packets, target=2):
        """Each connection comes from a new address, for example behind a router. packets: what each one sends."""
        numbers, rest = itertools.count(), [0.0]

        def send(_):
            rest[0] += rate * STEP
            for _ in range(int(rest[0])):
                n = next(numbers)
                for packet in packets:
                    self.h[number].send(target, 1, src_ip=f"172.17.{n // 250 % 250}.{n % 250 + 1}", **packet)
            rest[0] %= 1
        return send

    def test_attempts_with_content_are_found(self):
        """Nobody refuses anything here, and the packets are too large for empty connections."""
        self.start()
        self.run_for(10, constant(self.h[4], 2, 150, flags=SYN, size=174))
        [event] = self.network.events.values()
        self.assertEqual((event["kind"], event["block"], event["src_ip"], event["dst_ip"]), ("slow_flood", "none", None, None))

    def test_attempts_from_new_addresses_are_found_and_nobody_is_named(self):
        for size in (54, 174):
            with self.subTest(size=size):
                self.start(self.policy(h4="router"))
                self.run_for(4, self.new_clients(4, 150, {"flags": SYN, "size": size}))
                [event] = self.warnings()
                self.assertEqual((event["src_ip"], event["src_mac"], event["dst_ip"], event["block"]), (None, None, None, "none"))

    def test_an_honest_upload_beside_forged_attempts_is_not_named(self):
        """The first packets of new conversations are not in the flows. So the upload looks as if it could be the attempts."""
        for mode, server in (("block", 2), ("monitor", 6)):
            with self.subTest(mode=mode, server=server):
                self.start(self.policy(h4="router"), MITIGATION=mode)
                upload = constant(self.h[4], server, 300, src_ip="172.16.0.5", size=1400), constant(self.h[server], 4, 150, dst_ip="172.16.0.5", size=66)
                self.run_for(5, self.new_clients(4, 300, {"flags": SYN, "size": 54}), *upload)
                for event in self.warnings():
                    self.assertEqual((event["src_ip"], event["src_mac"], event["dst_ip"]), (None, None, None))

    def test_an_honest_neighbour_that_refuses_something_is_not_named(self):
        """The refusals are in its flow, but they are no attempts."""
        self.start(self.policy(h4="router"))
        here, there = {"src_ip": "172.16.0.5"}, {"dst_ip": "172.16.0.5"}
        self.run_for(4, self.new_clients(4, 300, {"flags": SYN, "size": 54}), constant(self.h[4], 6, 60, size=1400, **here), constant(self.h[6], 4, 30, size=66, **there),
                     constant(self.h[6], 4, 300, flags=SYN, size=74, **there), constant(self.h[4], 6, 300, flags=RST | ACK, size=54, **here))
        [event] = self.warnings()
        self.assertEqual((event["src_ip"], event["src_mac"], event["dst_ip"]), (None, None, None))

    def test_a_port_whose_new_conversations_are_ignored_is_quiet(self):
        """Then honest clients can only try again, and the controller itself is the reason that nothing follows."""
        self.start()
        controller = self.network.controller
        self.run_for(3, constant(self.h[4], 2, 150, flags=SYN, size=174), lambda now: controller.ignored.update({(4, 2): (time.monotonic(),)}))
        self.assertEqual(self.warnings(), [])
        self.run_for(9, constant(self.h[4], 2, 150, flags=SYN, size=174))
        self.assertEqual(self.warnings(), [], "For ten seconds, because clients wait before they try again")
        self.run_for(5, constant(self.h[4], 2, 150, flags=SYN, size=174))
        self.assertEqual(len(self.warnings()), 1)

    def test_too_many_new_conversations_are_noted(self):
        for mode in ("block", "monitor"):
            with self.subTest(mode=mode):
                self.start(self.policy(h2="router"), MITIGATION=mode)
                targets = itertools.count()
                self.run_for(4, lambda now: [self.h[4].send(2, 1, dst_ip=f"172.18.{n // 250}.{n % 250 + 1}", flags=SYN, size=74) for n in itertools.islice(targets, 10)])
                self.assertIn("overload", self.kinds())
                self.assertEqual((4, 2) in self.network.controller.ignored, mode == "block")

    def test_other_packets_that_are_ignored_say_nothing_about_connections(self):
        self.start()
        controller = self.network.controller
        self.assertTrue([controller._keeps_the_controller_busy(self.network.switches[4], 2, "ARP packets") for _ in range(1000)][-1])
        self.assertEqual(controller.ignored, {})

    def test_an_older_version_ignores_the_new_counter(self):
        """With the cookie of the other counters, it would take it for the one of IPv6 packets, and limit the port."""
        self.start()
        cookies = {rule.message.cookie for rule in self.network.switches[4].all_rules() if rule.match.get("tcp_flags") == switch_rules.OTHER_TCP}
        self.assertEqual(cookies, {switch_rules.WARNING_COOKIE})
        self.assertNotIn(switch_rules.WARNING_COOKIE, (switch_rules.COUNT_COOKIE, switch_rules.TELEMETRY_COOKIE))

    def test_many_new_clients_are_quiet(self):
        """Their connections stay open, and the server only confirms."""
        for mode in ("block", "monitor"):
            with self.subTest(mode=mode):
                self.start(self.policy(h4="router"), MITIGATION=mode)
                self.run_for(5, self.new_clients(4, 150, {"flags": SYN, "size": 74}, {"flags": ACK, "size": 400}))
                self.assertEqual(self.warnings(), [])

    def test_an_upload_whose_connections_stay_open_is_quiet(self):
        self.start()
        self.run_for(20, constant(self.h[4], 2, 400, flags=SYN, size=74), constant(self.h[4], 2, 800, size=700), constant(self.h[2], 4, 400))
        self.assertEqual(self.network.events, {})

    def test_a_switch_that_cannot_count_the_other_packets(self):
        self.start(without=("other tcp",))
        self.run_for(6, constant(self.h[4], 2, 150, flags=SYN, size=174))
        self.assertEqual(self.network.events, {}, "Nobody can say whether it sends more than attempts")
        self.assertIn("Switch 4 does not support counters for other TCP packets", self.network.health["problems"])
        self.run_for(6, constant(self.attacker(), 2, 150, flags=SYN))
        self.assertEqual(self.kinds(), {"slow_flood"}, "The other signs still work")

    def test_ports_without_a_description_are_not_judged(self):
        """They can lead to another switch, and then the same connections would be counted again."""
        self.start(None)
        self.run_for(10, constant(self.attacker(), 2, 150, flags=SYN))
        self.assertEqual(self.warnings(), [])

    def test_honest_connections_are_quiet(self):
        for ends, connections in ((True, 1500), (False, 400)):  # The second one is a crowd whose connections stay open
            with self.subTest(ends=ends):
                self.start()
                self.run_for(20, *self.browser(1, connections, ends))
                self.assertEqual(self.warnings(), [])

    def test_a_flood_that_is_stopped_gets_no_warning(self):
        for mode in ("block", "monitor"):
            with self.subTest(mode=mode):
                for rate in (5000, 20000):  # Found by different rules
                    self.start(MITIGATION=mode)
                    self.run_for(20, constant(self.attacker(), 2, rate, flags=SYN))
                    self.assertEqual((self.warnings(), "flood" in self.kinds()), ([], True), rate)

    def test_a_warning_is_possible_again_after_a_stopped_flood(self):
        self.start(MITIGATION="monitor")
        attacker = self.attacker()
        self.run_for(5, constant(attacker, 2, 5000, flags=SYN))
        self.run_for(50, constant(attacker, 2, 300, flags=SYN))
        self.assertEqual(self.warnings(), [])
        self.run_for(20, constant(attacker, 2, 300, flags=SYN))
        self.assertEqual(len(self.warnings()), 1)

    def test_the_owner_of_a_forged_address_is_not_named(self):
        self.start()
        self.run_for(3, constant(self.h[1], 2, 10))
        for name, address in (("x", ip(1)), ("y", "10.0.9.9")):
            self.network.controller._warn(4, name, mock.Mock(key=(mac(4), mac(2), address, ip(2), 6)), ip(2), 150, "SYN flood")
        self.run_for(3)
        self.assertEqual({(event["src_mac"], event["src_ip"]) for event in self.warnings()}, {(mac(4), None), (mac(4), "10.0.9.9")})

    def test_a_service_of_the_policy_is_no_target(self):
        service = {"name": "monitoring", "address": ip(2), "protocol": "tcp", "max_packets_per_second": 60000}
        for services, count in (((), 1), ((service,), 0)):
            self.start(self.policy(services=services))
            self.run_for(6, constant(self.attacker(), 2, 150, flags=SYN))
            self.assertEqual(len(self.warnings()), count)

    def test_nobody_is_named_in_doubt(self):
        self.start(self.policy(h4="router"))
        self.run_for(6, *[constant(self.attacker(), 2, 100, flags=SYN, src_ip=f"172.16.0.{n}") for n in range(1, 4)])
        [event] = self.warnings()
        self.assertEqual((event["src_ip"], event["src_mac"], event["dst_ip"], event["packets_per_second"]), (None, None, ip(2), 300))

    def test_a_switch_that_cannot_count_the_ends(self):
        self.start(without=("ends",))
        self.run_for(6, constant(self.attacker(), 2, 150, flags=SYN))
        self.assertEqual(self.network.events, {}, "Without the ends every connection would look unfinished")
        self.assertIn("Switch 4 does not support counters for the end of connections", self.network.health["problems"])
        self.run_for(10, constant(self.h[4], 2, 5000, flags=SYN))
        self.assertEqual(self.kinds(), {"flood"}, "The other counters still work")

    def test_the_new_counter_is_not_taken_for_another_one(self):
        """As the counter of IPv6 packets, this would limit the port. As an attempt or a refusal, somebody would be blamed."""
        self.start(IPV6="limit")
        self.run_for(10, constant(self.h[4], 2, 15000, flags=FIN | ACK), constant(self.h[2], 4, 15000))
        controller = self.network.controller
        self.assertEqual(self.network.events, {})
        self.assertEqual(controller._flags((4, 2)), (0, 0))
        self.assertEqual(controller.port_flags[4][2], (0, 15000, 0))

    def test_a_counter_of_ends_alone_says_nothing(self):
        self.start()
        rules = self.network.switches[4].rules
        rules[switch_rules.COUNT] = [rule for rule in rules[switch_rules.COUNT] if rule.match.get("tcp_flags") in (None, switch_rules.FIN, switch_rules.OTHER_TCP)]
        self.network.controller.flags.clear()
        self.run_for(3, constant(self.h[4], 2, 10, flags=FIN | ACK))
        self.assertIsNone(self.network.controller._flags((4, 2)), "Not zero attempts, but nobody has counted them")
        self.assertEqual(self.network.controller.port_flags[4], {})

    def test_there_is_one_counter_for_each_flag_at_every_entry(self):
        self.start()
        for number, switch in self.network.switches.items():
            rules = [(rule.match["in_port"], rule.match["tcp_flags"]) for rule in switch.all_rules() if "tcp_flags" in rule.match]
            ports = [port for (where, port) in ((3, 1), (3, 2), (4, 1), (4, 2), (6, 1), (6, 2), (7, 1), (7, 2)) if where == number]
            self.assertEqual(sorted(rules), sorted((port, flag) for port in ports for flag in (switch_rules.SYN, switch_rules.RST, switch_rules.FIN, switch_rules.OTHER_TCP)))


if __name__ == "__main__":
    unittest.main()
