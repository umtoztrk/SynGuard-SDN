"""UDP floods that use a new address for each packet, below the fixed limits, behind a router. The controller only warns of them and names only the port."""
import itertools
import unittest
from types import MappingProxyType, SimpleNamespace
from unittest import mock

import switch_rules
from detection import UDP_COUNTERS
from limits import FORGET_SWITCH_SECONDS, MAX_ROUTER_CARDS, NOT_COUNTED, SOURCE_WINDOW_SECONDS
from test_network import NetworkTest
from virtual_network import EVERYONE, STEP, UDP, constant, ip, mac


class NewUdpAddresses(NetworkTest):
    def new_addresses(self, number, rate, target=2, begin=0, size=64, net=16, again=False):
        """One packet from each address, or another one a moment later."""
        numbers, rest, waiting = itertools.count(), [0.0], []

        def send(now):
            for n in waiting:
                self.h[number].send(target, 1, src_ip=f"172.{net}.{n // 250}.{n % 250 + 1}", protocol=UDP, size=size, flags=0)
            waiting.clear()
            rest[0] += rate * STEP * (now >= begin)
            for _ in range(int(rest[0])):
                n = next(numbers)
                self.h[number].send(target, 1, src_ip=f"172.{net}.{n // 250}.{n % 250 + 1}", protocol=UDP, size=size, flags=0)
                waiting.extend([n] if again else ())
            rest[0] %= 1
        return send

    def let_answer(self, number, size=200, card=None):
        """The host answers each UDP packet, like a DNS server. card: where the answers go, if not back to the sender."""
        host, old = self.h[number], self.h[number].receive

        def receive(packet, count):
            old(packet, count)
            if packet.protocol == UDP and packet.dst_ip == host.ip:
                back = packet._replace(src=host.mac, dst=card or packet.src, src_ip=host.ip, dst_ip=packet.src_ip, size=size)
                self.network.reactions.append((number, back, count))
        host.receive = receive

    def warnings(self):
        return [event for event in self.network.events.values() if event["kind"] == "slow_flood"]

    def test_a_flood_is_found_and_only_the_port_is_named(self):
        for mode in ("block", "monitor"):
            with self.subTest(mode=mode):
                self.start(self.policy(h4="router"), MITIGATION=mode)
                self.run_for(4, self.new_addresses(4, 1300), constant(self.h[4], 2, 200, src_ip="172.30.0.1", protocol=UDP, size=90))
                [event] = self.warnings()
                self.assertEqual((event["src_ip"], event["src_mac"], event["dst_ip"], event["block"]), (None, None, None, "none"))
                self.assertIn("switch 4, port 2", event["reason"])
                self.assertIn("packets/s from new addresses, small and not answered. Only a warning, nothing is blocked.", event["reason"])

    def test_clients_that_are_answered_are_quiet(self):
        """In block mode the controller soon ignores the rest of them. What it does not pass on cannot be answered."""
        for mode in ("block", "monitor"):
            with self.subTest(mode=mode):
                self.start(self.policy(h4="router"), MITIGATION=mode)
                self.let_answer(2)
                self.run_for(5, self.new_addresses(4, 1300))
                self.assertEqual(self.warnings(), [])

    def test_questions_just_before_the_counters_are_read(self):
        """Their answers are in the next reading. At the same time, 100 clients that always go on do the same."""
        for mode in ("block", "monitor"):
            with self.subTest(mode=mode):
                self.start(self.policy(h4="router"), MITIGATION=mode)
                self.let_answer(2)
                numbers = itertools.count()

                def send(now):
                    if round(now / STEP) % 40 == 39:
                        for n in itertools.islice(numbers, 2500):
                            self.h[4].send(2, src_ip=f"172.16.{n // 250}.{n % 250 + 1}", protocol=UDP, size=64)
                    for n in range(100):
                        self.h[4].send(2, 15 if round(now / STEP) % 40 == 39 else 1, src_ip=f"172.30.0.{n + 1}", protocol=UDP, size=64)
                self.run_for(13, send)
                self.assertEqual(self.warnings(), [])

    def test_clients_that_ask_twice_are_quiet(self):
        """The rule for the answers is there before the first answer, because the server is at another switch."""
        for mode in ("block", "monitor"):
            with self.subTest(mode=mode):
                self.start(self.policy(h4="router"), MITIGATION=mode)
                self.let_answer(2)
                self.run_for(5, self.new_addresses(4, 1300, again=True))
                self.assertEqual(self.warnings(), [])

    def test_answers_that_leave_through_another_router_are_quiet(self):
        """At the same switch and at another one. The switch of the port does not even see the second kind."""
        for other in (3, 8):
            with self.subTest(other=other):
                self.start(self.policy(**{"h4": "router", f"h{other}": "router"}), MITIGATION="monitor")
                self.let_answer(2, card=mac(other))
                self.run_for(5, self.new_addresses(4, 1300))
                self.assertEqual(self.warnings(), [])

    def test_a_network_card_that_only_receives_is_quiet(self):
        """Two routers that share one card for what they receive. A new controller has never heard of it."""
        self.start(self.policy(h4="router"), MITIGATION="monitor")
        self.h[4].send(2, src="00:00:5e:00:01:01", dst=EVERYONE, kind=0x0806, protocol=None)
        self.let_answer(2, card="00:00:5e:00:01:01")
        self.run_for(3, self.new_addresses(4, 20))
        self.network.restart_controller()
        self.run_for(5, self.new_addresses(4, 1300, net=17), self.new_addresses(4, 20, net=18))
        self.assertEqual(self.warnings(), [])

    def test_large_packets_are_quiet(self):
        self.start(self.policy(h4="router"))
        self.run_for(4, self.new_addresses(4, 1300, size=1200))
        self.assertEqual(self.warnings(), [])

    def test_a_switch_that_cannot_count_them(self):
        self.start(self.policy(h4="router"), without=("all udp",))
        self.run_for(4, self.new_addresses(4, 1300))
        self.assertEqual(self.warnings(), [])
        self.assertIn(f"Switch 4 does not support {UDP_COUNTERS}", self.network.health["problems"])

    def test_answers_through_another_router_or_a_shared_rule_are_seen(self):
        """The clients of one router ask a server behind another one. Then calls with fixed addresses, when the table of rules is full."""
        self.start(self.policy(h4="router", h3="router"), MITIGATION="monitor")
        self.let_answer(3)
        self.run_for(4, self.new_addresses(4, 1300, target=3))
        self.assertEqual(self.warnings(), [])
        self.start(self.policy(max_rules=100, h4="router"))
        for number in (2, 6):
            self.let_answer(number)
        calls = [constant(self.h[4], 2 + 4 * (n % 2), 60, src_ip=f"172.30.0.{n + 1}", protocol=UDP, size=200) for n in range(40)]
        self.run_for(4, self.new_addresses(4, 40), self.new_addresses(4, 40, target=6, net=17))
        self.run_for(5, *calls)
        self.assertEqual(self.warnings(), [])

    def test_a_flood_in_a_shared_rule_is_found(self):
        self.start(self.policy(max_rules=100, h4="router"))
        self.let_answer(6)
        web = constant(self.h[4], 2, 900, src_ip="172.30.0.1", size=1400), constant(self.h[2], 4, 500, dst_ip="172.30.0.1")
        self.run_for(4, self.new_addresses(4, 60, target=6), *web)
        self.assertEqual(self.warnings(), [])
        self.run_for(4, self.new_addresses(4, 1300, net=17), *web)
        self.assertEqual([event["dst_ip"] for event in self.warnings()], [None])

    def test_a_service_of_the_policy_may_be_fast(self):
        """Sensors that nobody answers. Their rules end between two reports, so each report looks like a new conversation."""
        services = [{"name": "sensors", "address": ip(2), "protocol": "udp", "clients": "172.16.0.0/16", "max_packets_per_second": 100000}]
        for mode, net, expected in (("block", 16, 0), ("block", 17, 1), ("monitor", 16, 0), ("monitor", 17, 1)):
            with self.subTest(mode=mode, net=net):  # The others are no clients of the service. Each starts anew, because a port may only begin so many conversations
                self.start(self.policy(services, h4="router"), MITIGATION=mode)
                self.run_for(4, self.new_addresses(4, 1300, net=net))
                self.assertEqual(len(self.warnings()), expected)

    def test_the_answers_of_a_service_hide_no_flood(self):
        services = [{"name": "sensors", "address": ip(2), "protocol": "udp", "clients": "172.16.0.0/16", "max_packets_per_second": 100000}]
        self.start(self.policy(services, h4="router"), MITIGATION="monitor")
        self.let_answer(2)
        self.run_for(4, self.new_addresses(4, 900), self.new_addresses(4, 1300, target=6, net=17))
        self.assertEqual([event["dst_ip"] for event in self.warnings()], [None])

    def counters(self, number):
        """Of a switch, as port and network card."""
        rules = [rule for rule in self.network.switches[number].all_rules() if rule.message.cookie == switch_rules.UDP_COOKIE]
        self.assertTrue(all(rule.match["ip_proto"] == UDP and rule.message.table_id == switch_rules.COUNT for rule in rules))
        return sorted((rule.match.get("in_port", 0), rule.match.get("eth_dst", "")) for rule in rules)

    def test_only_router_ports_have_counters(self):
        self.start(self.policy(h4="router", h3="router"))
        everything = [(0, mac(3)), (0, mac(4)), (1, ""), (1, mac(4)), (2, ""), (2, mac(3))]
        self.assertEqual((self.counters(4), self.counters(3)), (everything, []))
        switch = self.network.switches[4]
        self.network.disconnect(switch)
        switch.exact.clear()
        switch.rules.clear()
        self.network.connect(switch)
        self.network.settle()
        self.assertEqual(self.counters(4), everything, "Also after the switch has lost its rules")

    def test_a_new_router_port_also_counts_what_goes_to_the_other_one(self):
        self.start(self.policy(h4="router", h3="router"))
        controller, switch = self.network.controller, self.network.switches[4]
        switch.exact.clear()
        switch.rules.clear()
        controller.router_cards = {4: {1: {mac(3)}}}
        controller._count_udp(switch, 2)
        self.assertEqual(self.counters(4), [(2, ""), (2, mac(3))])

    def test_services_that_are_no_longer_in_the_policy_are_counted_again(self):
        services = [{"name": "sensors", "address": ip(2), "protocol": "udp", "clients": "172.16.0.0/16", "max_packets_per_second": 100000}]
        self.start(self.policy(services, h4="router"))
        self.assertEqual(self.counters(4).count((0, "")), 2)
        self.network.settings["NETWORK_POLICY"] = self.policy(h4="router")
        self.network.restart_controller()
        self.assertEqual(self.counters(4).count((0, "")), 0)

    def test_the_next_device_does_not_inherit_the_network_cards(self):
        self.start(self.policy(h4="router"))
        cards = self.network.controller.router_cards[4]
        self.assertEqual((cards, self.counters(4)), ({2: {mac(4)}}, [(0, mac(4)), (2, "")]))
        self.network.port_status(4, is_up=False)
        self.assertEqual((cards, self.counters(4)), ({2: set()}, [(2, "")]))
        self.h[4].send(2, src_ip="172.30.0.1", protocol=UDP)
        self.assertEqual(self.counters(4), [(0, mac(4)), (2, "")])

    def test_a_switch_that_never_returns_is_forgotten(self):
        self.start(self.policy(h4="router"))
        self.run_for(1)
        self.assertIn(4, self.network.controller.router_packets)
        self.network.disconnect(self.network.switches[4])
        self.network.time += FORGET_SWITCH_SECONDS + SOURCE_WINDOW_SECONDS + 1
        self.network.meet((1, 2))
        self.assertNotIn(4, self.network.controller.router_cards)
        self.assertNotIn(4, self.network.controller.router_packets)

    def test_what_was_passed_on_is_counted_until_the_answer_of_the_switch(self):
        """Its counters can wait before they are judged. What the controller passes on meanwhile is not in them."""
        self.start(self.policy(h4="router"))
        controller, packets = self.network.controller, self.new_addresses(4, 50)
        packets(0)
        self.network.settle()
        controller._request_all_stats()
        self.network.settle()
        packets(0)
        self.network.settle()
        self.assertGreater(controller.stats_queue.qsize(), 1)
        while not controller.stats_queue.empty():
            controller._evaluate_next()
        passed, came = controller.router_packets[4][2]
        self.assertEqual(passed, 5)
        self.assertEqual(controller.router_counts[4, 2], [10, came + 5])

    def test_only_packets_that_the_switch_counts_as_well_were_passed_on(self):
        services = [{"name": "sensors", "address": ip(2), "protocol": "udp", "clients": "172.16.0.0/16", "max_packets_per_second": 100000}]
        self.start(self.policy(services, h4="router"))
        for packet in ({"src_ip": "172.17.0.1", "protocol": UDP}, {"src_ip": "172.17.0.2", "protocol": UDP}, {"src_ip": "172.17.0.3", "protocol": 6}, {"src_ip": "172.16.0.1", "protocol": UDP}):
            self.h[4].send(2, **packet)
        self.network.settle()
        self.assertEqual(self.network.controller.router_counts[4, 2][0], 2)

    def test_many_network_cards_do_not_fill_the_table(self):
        self.start(self.policy(h4="router"))
        for n in range(20):
            self.network.controller._count_udp(self.network.switches[4], 2, f"02:00:00:00:00:{n:02x}")
        self.assertEqual(len([card for _, card in self.counters(4) if card]), MAX_ROUTER_CARDS)

    def test_older_versions_ignore_the_counters(self):
        self.assertNotIn(switch_rules.UDP_COOKIE, (switch_rules.COUNT_COOKIE, switch_rules.TELEMETRY_COOKIE, switch_rules.WARNING_COOKIE))


class Measured(NetworkTest):
    """The calculation alone, with counters that are given. Port 2 of switch 4 is the router, and its network card is "r"."""
    def setUp(self):
        super().setUp()
        self.start(self.policy([{"name": "dns", "address": "10.0.0.7", "protocol": "udp", "max_packets_per_second": 9000}], h4="router"))
        self.controller, self.switch, self.time = self.network.controller, self.network.switches[4], self.network.time + 100
        self.controller.flow_stats.pop(4, None)
        self.controller.router_cards = {4: {2: {"r"}}}
        self.age, self.total, self.passed, self.came = 50, {}, 0, 0

    def stat(self, name, packets, size, new=False):
        """name: port and network card, or cards, addresses, protocol and port of a conversation."""
        old = (0, 0) if new else self.total.get(name, (0, 0))
        self.total[name] = total = old[0] + packets, old[1] + packets * size
        if len(name) == 2:
            match = {"in_port": name[0], "eth_dst": name[1]}
        else:
            match = dict(zip(("eth_src", "eth_dst", "ipv4_src", "ipv4_dst", "ip_proto", "in_port"), name))
        match = {"eth_type": 0x800, "ip_proto": UDP} | {key: value for key, value in match.items() if value}
        return SimpleNamespace(match=match, cookie=switch_rules.UDP_COOKIE if len(name) == 2 else switch_rules.FORWARD_COOKIE,
                               priority=switch_rules.FORWARD_PRIORITY if len(name) > 2 else 1, packet_count=total[0], byte_count=total[1], duration_sec=1 if new else self.age, duration_nsec=0)

    def windows(self, *counts, passed=1e9, came=0, seconds=1, switch=None, shared=0, shared_at=2, new=(), first=True):
        """counts: name, packets since the last reading, and bytes of each. Returns what is judged: packets, bytes and answers per second."""
        if first:  # So that the next reading has something to compare with
            self.controller._measure(self.switch, [self.stat(name, 0, 0) for name, *_ in counts if name not in new], self.time)
        self.time, self.age = self.time + seconds, self.age + seconds
        flows = self.controller._measure(switch or self.switch, [self.stat(name, packets, size, name in new) for name, packets, size in counts], self.time)
        self.passed, self.came = self.passed + passed, self.came + came
        self.controller.router_packets = MappingProxyType({4: {2: (self.passed, self.came)}})  # Another thread writes it, so this one may only read it
        flows += [SimpleNamespace(key=("r", "s", None, None, None), port=shared_at, rate=shared, is_wide=True)] if shared else []
        return {name[1:]: (round(w.rate), round(w.bytes), round(w.answered)) for name, w in self.controller._new_conversations(4, SimpleNamespace(flows=flows)).items()}

    ASKED, BACK = (2, None), (None, "r")
    QUESTION, ANSWER = ("r", "s", "172.16.0.1", "10.0.0.2", UDP, 2), ("s", "r", "10.0.0.2", "172.16.0.1", UDP, 3)

    def test_conversations_with_a_rule_are_left_out(self):
        self.assertEqual(self.windows((self.ASKED, 3000, 64), (self.BACK, 100, 64)), {(2, None): (3000, 192000, 100)})
        self.assertEqual(self.windows((self.ASKED, 3000, 64), (self.BACK, 900, 64), (self.QUESTION, 1000, 64), (self.ANSWER, 800, 64)), {(2, None): (2000, 128000, 100)})

    def test_answers_to_a_conversation_whose_rule_is_new_count(self):
        """The rule came late. Most of its questions had none, and all of them were answered."""
        found = self.windows((self.ASKED, 3001, 64), (self.BACK, 3001, 64), (self.QUESTION, 1, 64), (self.ANSWER, 3001, 64), new=(self.QUESTION,))
        self.assertEqual(found, {(2, None): (3000, 192000, 3000)})

    def test_a_young_conversation_can_still_get_the_answer_to_its_first_question(self):
        counts = (self.ASKED, 3000, 64), (self.BACK, 900, 64), (self.QUESTION, 1000, 64), (self.ANSWER, 800, 64)
        for age, answered in ((1, 900), (2, 100)):
            self.age, self.total = age, {}
            self.controller.flow_stats.pop(4, None)
            self.assertEqual(self.windows(*counts), {(2, None): (2000, 128000, answered)})

    def test_where_the_answers_go(self):
        """Most conversations decide. Those of other ports and other protocols say nothing, and neither does what the router itself sends."""
        def rules(*names):
            return {name: (0, 0, 0) for name in names}

        def question(n, port=2, protocol=UDP, sender="r"):
            return (sender, "s", f"172.16.0.{n}", "10.0.0.2", protocol), port

        def answer(n, card, sender="s"):
            return (sender, card, "10.0.0.2", f"172.16.0.{n}", UDP), 3
        others = (("udp", 2, None), ("syn", 2, None, None), (("r", "s", None, None, None), 2))
        asked = [question(n) for n in range(5)]
        for expected, here, there in (
                (False, (), ()), (True, (*asked, answer(1, "x")), ()), (True, asked, (answer(1, "x"),)), (False, (*asked, answer(1, "r"), answer(2, "x")), ()),
                (True, (*asked, answer(1, "r"), answer(2, "x")), (answer(3, "x"),)), (False, (*asked, answer(1, "r")), (answer(1, "x"), answer(2, "x"))),
                (False, (question(1, port=3), answer(1, "x")), ()), (False, (question(1, protocol=6), answer(1, "x")), ()), (False, (*asked, answer(1, "x", sender="r")), ())):
            with self.subTest(here=here, there=there):
                self.controller.flow_stats = {4: rules(*others, *here), 5: rules(*there)}
                self.assertIs(self.controller._answers_go_elsewhere(4, 2, {"r"}), expected)

    def test_counters_that_begin_anew_say_nothing(self):
        """The cable was out for a moment, and the same network card has a new counter."""
        for name in self.ASKED, self.BACK:
            counts = (self.ASKED, 3000, 64), (self.BACK, 2900, 64)
            self.assertEqual(self.windows(*counts), {(2, None): (3000, 192000, 2900)})
            for packets, new in (10, ()), (90000, (name,)):  # Fewer packets than before, or more, but in a shorter time
                self.total[name] = 0, 0
                self.assertEqual(self.windows(*((one[0], packets, 64) if one[0] == name else one for one in counts), new=new, first=False), {})
                self.assertIsNone(self.controller.udp[4][0][name])
            self.windows(*counts)
            self.age -= 0.9  # It has begun anew just after the last reading, and that one had been just after the first beginning
            self.assertEqual(self.windows(*counts, first=False), {})

    def test_a_sign_does_not_stay_if_nobody_knows_what_came_back_after_it(self):
        def judge(*counts, first=False):
            with mock.patch.object(self.controller, "_new_conversations", return_value={}):
                self.windows(*counts, first=first)
            self.controller._warn_of_slow_floods(self.switch, SimpleNamespace(flows=[]), [], self.time)
            return len(self.controller.slow_floods.notes[4, 2, None].signs)
        asked, back = (self.ASKED, 3000, 64), (self.BACK, 0, 0)
        self.assertEqual((judge(asked, back, first=True), judge(asked, back)), (1, 2))
        self.assertEqual(judge(asked), 1)

    def test_a_counter_that_the_switch_cannot_read_says_nothing(self):
        counts = (self.ASKED, 3000, 64), (self.BACK, 0, 0), ((1, "r"), 1300, 64)
        self.assertEqual(self.windows(*counts), {(2, None): (3000, 192000, 1300)})
        self.age += 1
        stats = [self.stat(*one) for one in counts]
        stats[2].packet_count = NOT_COUNTED
        self.controller._measure(self.switch, stats, self.time + 1)
        self.controller.router_packets = {4: {2: (self.passed + 1e9, 0)}}
        self.assertEqual(self.controller._new_conversations(4, SimpleNamespace(flows=[])), {})

    def test_without_the_general_counter_for_the_answers_nobody_is_judged(self):
        """The table of the switch was full, and only the counter for the answers of the other router is there."""
        self.assertEqual(self.windows((self.ASKED, 3000, 64), ((1, "r"), 0, 0)), {})
        self.assertEqual(self.windows(((2, "x"), 3000, 64), (self.BACK, 0, 0)), {})
        self.assertNotEqual(self.windows((self.ASKED, 3000, 64), (self.BACK, 0, 0)), {})
        self.controller.without.add((4, UDP_COUNTERS))
        self.assertEqual(self.windows((self.ASKED, 3000, 64), (self.BACK, 0, 0)), {}, "The switch has refused one, for example for a service")

    def test_answers_to_questions_without_a_rule_count(self):
        """The first question went to the controller, or many questions share a rule."""
        self.assertEqual(self.windows((self.ASKED, 3000, 64), (self.BACK, 900, 64), (self.ANSWER, 800, 64)), {(2, None): (3000, 192000, 900)})

    def test_from_one_router_to_another(self):
        """Such packets are in a counter of their own."""
        self.assertEqual(self.windows((self.ASKED, 1000, 64), ((2, "x"), 2000, 64), (self.BACK, 100, 64), ((1, "r"), 500, 64)), {(2, None): (3000, 192000, 600)})

    def test_services_are_left_out(self):
        """The switch has not counted them, so their rules must not be subtracted either. How long their own counters exist says nothing."""
        dns = ("r", "s", "172.16.0.1", "10.0.0.7", UDP, 2), ("s", "r", "10.0.0.7", "172.16.0.1", UDP, 3)
        self.assertEqual(self.windows((self.ASKED, 3000, 64), (self.BACK, 100, 64), (dns[0], 1000, 64), (dns[1], 1000, 64)), {(2, None): (3000, 192000, 100)})
        stat = self.stat((None, None), 5000, 64, new=True)
        stat.match |= {"ipv4_src": "172.16.0.1", "ipv4_dst": "10.0.0.7"}
        stat.duration_sec = 900
        self.controller._measure(self.switch, [self.stat(self.ASKED, 0, 0), stat], self.time + 1)
        self.assertEqual(self.controller.udp[4][0].keys(), {self.ASKED})
        self.assertLess(self.controller.udp[4][2], 10)

    def test_answers_that_go_to_another_network_card_are_not_subtracted(self):
        """The counter for the card of the router has not seen them. And another host, or another card of the router, can use the same IP address."""
        self.controller.router_cards = {4: {2: {"r", "r2"}}}
        self.assertEqual(self.windows((self.ASKED, 4000, 64), ((None, "r2"), 900, 64), (self.BACK, 0, 0), (self.QUESTION, 1000, 64), ((self.ANSWER[0], "r2", *self.ANSWER[2:]), 800, 64)), {(2, None): (3000, 192000, 900)})
        self.controller.router_cards = {4: {2: {"r"}}}
        self.assertEqual(self.windows((self.ASKED, 4000, 64), (self.BACK, 900, 64), (self.QUESTION, 1000, 64), (("s2", *self.ANSWER[1:]), 800, 64)), {(2, None): (3000, 192000, 900)})
        other, usual = ("s", "x", "10.0.0.2", "172.16.0.1", UDP, 3), [(("r", "s", "172.16.0.2", "10.0.0.2", UDP, 2), 100, 64), (("s", "r", "10.0.0.2", "172.16.0.2", UDP, 3), 100, 64)]
        self.assertEqual(self.windows((self.ASKED, 4100, 64), (self.BACK, 1000, 64), (self.QUESTION, 1000, 64), (other, 800, 64), *usual), {(2, None): (3000, 192000, 900)})
        self.assertEqual(self.windows((self.ASKED, 4000, 64), (self.BACK, 900, 64), (self.QUESTION, 1000, 64), (other, 800, 64)), {}, "Most answers go there")

    def test_other_protocols_are_not_subtracted(self):
        self.assertEqual(self.windows((self.ASKED, 3000, 64), (self.BACK, 0, 0), ((*self.QUESTION[:4], 6, 2), 900, 64)), {(2, None): (3000, 192000, 0)})

    def test_nothing_is_negative(self):
        self.assertEqual(self.windows((self.ASKED, 400, 64), (self.BACK, 0, 0), (self.QUESTION, 500, 64)), {})
        self.assertEqual(self.windows((self.ASKED, 4000, 64), (self.BACK, 700, 64), (self.QUESTION, 1000, 64), (self.ANSWER, 800, 64)), {(2, None): (3000, 192000, 0)})

    def test_the_rate_is_right_if_the_counters_are_read_later(self):
        """Also with a new rule of a conversation, whose rate is about its own shorter life."""
        found = self.windows((self.ASKED, 9000, 64), (self.BACK, 450, 64), (self.QUESTION, 4500, 64), seconds=4.5, new=(self.QUESTION,))
        self.assertEqual(found, {(2, None): (1000, 64000, 100)})

    def test_the_first_reading_and_the_one_after_a_reconnect_say_nothing(self):
        """The counters have not counted for the same time."""
        counts = (self.ASKED, 3000, 64), (self.BACK, 0, 0)
        self.assertEqual(self.windows(*counts, first=False), {})
        self.assertEqual(self.windows(*counts, first=False), {(2, None): (3000, 192000, 0)})
        self.assertEqual(self.windows(*counts, first=False, switch=SimpleNamespace(id=4)), {})

    def test_without_a_counter_for_the_answers_nobody_is_judged(self):
        self.assertEqual(self.windows((self.ASKED, 3000, 64)), {})
        for new in self.BACK, self.ASKED:
            self.assertEqual(self.windows((self.ASKED, 3000, 64), (self.BACK, 0, 0), new=(new,)), {}, "It was not there before")
        many = [f"card {n}" for n in range(MAX_ROUTER_CARDS)]
        for cards in (set(), {"r", "q"}, {"r", *many}):
            self.controller.router_cards = {4: {2: cards}}
            self.assertEqual(self.windows((self.ASKED, 3000, 64), (self.BACK, 0, 0)), {}, "One of its cards has no counter")
        self.assertEqual(self.windows((self.ASKED, 3000, 64), (self.BACK, 0, 0), *(((1, card), 0, 0) for card in many)), {}, "It has too many, and only the other router has a counter for some")

    def test_what_was_not_passed_on_cannot_be_answered(self):
        def answered(back=0, **more):
            return [found[2] for found in self.windows((self.ASKED, 4000, 64), (self.BACK, back, 64), **more).values()]
        self.assertEqual(answered(1000, passed=1000), [4000])
        self.assertEqual(answered(250, passed=1000), [1000])
        self.assertEqual(answered(9000, passed=1000), [4000], "Not more than was asked")
        self.assertEqual(answered(passed=99), [], "Too few to tell")
        self.assertEqual(answered(500, passed=0), [], "It is not known where they are")
        self.assertEqual(answered(500, passed=100, came=300, shared=9000), [500 * 4000 // 3800], "The shared rule has passed on what never came to the controller")
        self.assertEqual(answered(500, passed=100, came=300, shared=900), [2000], "But not more than it has counted")
        self.assertEqual(answered(500, passed=1000, came=300, shared=9000, shared_at=3), [2000], "It belongs to another port")
        self.assertEqual(answered(500, passed=1000, came=4000, shared=9000), [2000], "All of them came to the controller")
        self.assertEqual(answered(500, passed=1000), [2000])
        self.assertEqual(answered(500, passed=1500, seconds=3), [444], "A third of them, in a longer time")
        self.assertEqual(answered(500, passed=500, came=500, shared=9000), [], "The limit of the port may have dropped the others")
        self.assertEqual(answered(500, passed=500, came=499, shared=9000), [], "Also now, because nothing was left of it at the beginning")
        self.assertEqual(answered(500, passed=499, came=499, shared=9000), [500])
        self.assertEqual(answered(1500, passed=1500, came=1499, shared=9000, seconds=3), [], "A burst can reach the limit, although the mean is low")
        self.assertEqual(answered(500), [500])
        self.assertEqual(self.windows((self.ASKED, 5000, 64), (self.BACK, 500, 64), (self.QUESTION, 1000, 64), passed=0), {}, "Rules of conversations share nothing")
        self.controller.monitor_only = True
        self.assertEqual(answered(500, passed=0), [500], "The switch forwards everything by itself")
        self.assertEqual(answered(500, passed=0, came=600, shared=9000), [500])

    def test_packets_that_were_passed_on_count_once(self):
        counts = (self.ASKED, 4000, 64), (self.BACK, 500, 64)
        for _ in range(3):
            self.assertEqual(self.windows(*counts, passed=1000), {(2, None): (4000, 256000, 2000)})
        self.assertEqual(self.controller._new_conversations(4, SimpleNamespace(flows=[])), {}, "Nothing new")

    def test_only_what_the_port_sends_or_gets_counts(self):
        self.assertEqual(self.windows((self.ASKED, 3000, 64), (self.BACK, 100, 64), ((1, None), 7000, 64), ((None, "x"), 7000, 64)), {(2, None): (3000, 192000, 100)})


if __name__ == "__main__":
    unittest.main()
