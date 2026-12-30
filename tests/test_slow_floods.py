"""The rules for slow floods. test_slow_flood_warning.py tests what the controller does with the one for UDP."""
import unittest

from datalab.slow_floods import Answer, check
from slow_floods import CLOSED, MANY, AttemptLimits, Attempts, Limits, Rule, Sender, Window, back_of, parties, windows_of
from telemetry.counters import Flow

HERE = 1, 2, "10.0.0.9"


def small(rate, answered=0.0, size=100, refusals=0, pings=0):
    """All from one sender."""
    return Window(rate, rate * size, answered, {"a": Sender(rate, rate * size, answered, refusals, pings)})


def together(*senders, size=1200):
    """senders: packets, answers, refusals and pings per second of each, and perhaps another size."""
    senders = [Sender(one[0], one[0] * (one[4] if len(one) > 4 else size), *one[1:4], flow=f"flow {n}") for n, one in enumerate(senders)]
    return Window(sum(one.rate for one in senders), sum(one.bytes for one in senders), sum(one.answered for one in senders),
                  {f"sender {n}": one for n, one in enumerate(senders)})


def named(*windows):
    """Returns the rate and the flow of the last detection."""
    rule = Rule()
    found = [flood for second, window in enumerate(windows) for flood in rule.add(float(second), {HERE: window})]
    _, _, rate, sender = found[-1]
    return rate, sender and sender.flow


def run(*windows, limits=Limits()):
    """One window per second. Returns the seconds with a detection and the reasons."""
    rule, result = Rule(limits), []
    for second, window in enumerate(windows):
        result += [(second, reason) for _, reason, *_ in rule.add(float(second), {HERE: window} if window else {})]
    return result


class Floods(unittest.TestCase):
    def test_small_packets_that_nobody_answers_are_found_in_the_second_measurement(self):
        self.assertEqual(run(*[small(2000)] * 3), [(1, MANY), (2, MANY)])

    def test_one_measurement_alone_can_be_a_counter_that_was_late(self):
        self.assertEqual(run(small(10), small(5000), *[small(10)] * 20), [])

    def test_pulses_are_found_although_there_are_pauses(self):
        self.assertEqual(run(small(2000), None, None, None, small(2000)), [(4, MANY)])
        self.assertEqual(run(small(2000), *[None] * 11, small(2000)), [], "Two in ten seconds, not two in all")

    def test_answers_that_come_after_the_reading_take_the_sign_back(self):
        """Questions every five seconds, just before the counters are read. late: what comes back in the next second."""
        def found(late, window=small(2000), switch=1, after=1):
            rule, result = Rule(), []
            for second in range(20):
                result += rule.add(float(second), {} if second % 5 else {HERE: window}, lambda name, senders: late * (second % 5 == after) if (name, senders) == (HERE, {"a"}) and switch == 1 else None)
            return [flood[1] for flood in result]
        self.assertEqual(found(0), [MANY] * 3)
        self.assertEqual((found(2000), found(1000)), ([], []))
        self.assertEqual(found(999), [MANY] * 3, "A flood beside clients that are answered")
        self.assertEqual((found(1150, small(2000, answered=300)), found(1149, small(2000, answered=300))), ([], [MANY] * 3), "What is answered all the time does not count")
        some = Window(2000, 200000, 0, {"a": Sender(2000, 200000)}, reached=(600, 100))
        self.assertEqual((found(350, some), found(349, some)), ([], [MANY] * 3), "The others were not passed on, so nobody can answer them")
        self.assertEqual(found(2000, after=2), [MANY] * 3, "Too late")
        self.assertEqual(found(2000, small(600, refusals=9)), [CLOSED] * 3)
        self.assertEqual(found(2000, switch=2), [MANY] * 3, "The answer of another switch says nothing")

    def test_what_comes_back(self):
        """Only UDP from the target to these senders."""
        flows = [flow(HERE[2], "a", 700, 3), flow(HERE[2], "b", 50, 3), flow(HERE[2], "c", 9, 3), flow("a", HERE[2], 5, 2), flow("d", "a", 3, 3), flow(HERE[2], "a", 40, 3, protocol=1),
                 flow(HERE[2], "b", 6000, 3, is_history=True)]
        self.assertEqual(back_of(1, flows)(HERE, {"a", "b"}), 750)
        self.assertIsNone(back_of(2, flows)(HERE, {"a", "b"}))

    def test_a_flood_beside_a_video_is_found_by_the_packets_that_were_added(self):
        video = [small(1100, size=1070)] * 300
        both = Window(rate=2400, bytes=1100 * 1070 + 1300 * 100)
        self.assertEqual(run(*video, both, both), [(301, MANY)])

    def test_a_flood_does_not_become_usual(self):
        self.assertEqual(len(run(*[small(2000)] * 600)), 599)

    def test_a_target_that_refuses_the_packets_shows_a_flood_of_large_ones(self):
        large = small(1100, size=1157, refusals=2)
        self.assertEqual(run(large, large, large)[0], (2, CLOSED))
        self.assertEqual(run(*[small(1100, size=1157)] * 9), [], "Without the refusals it looks like a video")

    def test_a_refused_flood_beside_a_video_to_the_same_target_is_found(self):
        self.assertEqual(run(*[together((3000, 0, 0, 0), (1100, 0, 2, 0))] * 5)[0], (2, CLOSED))

    def test_a_refused_flood_from_many_addresses_is_found(self):
        """Each of them is refused at most once."""
        self.assertEqual(run(*[together(*[(5, 0, 1, 0)] * 200)] * 3)[0], (1, CLOSED))


class HonestTraffic(unittest.TestCase):
    def test_a_new_video_is_no_flood(self):
        self.assertEqual(run(*[small(2500, size=1200)] * 60), [])

    def test_a_resolver_that_starts_and_is_answered_is_no_flood(self):
        self.assertEqual(run(small(5000), *[small(5000, answered=4900)] * 60), [])

    def test_a_few_messages_that_nobody_answers_are_no_flood(self):
        self.assertEqual(run(*[small(900)] * 60), [])

    def test_the_clients_of_a_server_that_fails_ask_again_and_are_no_flood(self):
        works, fails = [small(1800, answered=1790)] * 60, [small(3 * 1800)] * 20
        self.assertEqual(run(*works, *fails), [])
        self.assertTrue(run(*works, *fails, limits=Limits(outage=0)), "This is what the limit is for")

    def test_a_server_that_stops_answering_does_not_make_the_same_questions_a_flood(self):
        self.assertEqual(run(*[small(1800, answered=1790)] * 600, *[small(1800)] * 20, limits=Limits(outage=0)), [])

    def test_a_service_that_restarts_refuses_for_a_moment(self):
        self.assertEqual(run(*[small(600, answered=600)] * 60, *[small(1200, refusals=3)] * 10), [])

    def test_a_fast_service_that_loses_some_packets_is_no_flood(self):
        self.assertEqual(run(*[small(10000, answered=6000)] * 60), [])
        self.assertEqual(run(*[small(20000, answered=14000, refusals=3)] * 60), [])

    def test_questions_that_are_answered_beside_a_video_are_no_flood(self):
        video, both = small(3000, size=1200), Window(rate=4500, bytes=3000 * 1200 + 1500 * 100, answered=1500)
        self.assertEqual(run(*[video] * 300, *[both] * 60), [])

    def test_a_ping_beside_a_video_is_no_refusal(self):
        def video(refusals, pings):
            return small(1100, size=1100, refusals=refusals, pings=pings)
        for windows in ([video(5, 5)] * 30, [video(0, 5), video(10, 5)] * 15, [video(0, 1), video(1, 0)] * 15):
            self.assertEqual(run(*windows), [])

    def test_a_phone_that_refuses_somebody_else_still_gets_its_video(self):
        """Seen in 5G-NIDD: a server answers a program that has ended already, while another one sends a fast video."""
        both = together((745, 75, 0, 0), (25, 20, 3, 0))
        self.assertEqual(run(both, both, *[together((745, 75, 0, 0), (25, 20, 0, 0))] * 10), [])
        self.assertEqual(run(*[together((3000, 0, 0, 0), (25, 0, 5, 0))] * 30), [])
        self.assertEqual(run(*[together((3000, 0, 0, 0), (25, 0, 5, 0)), together((3000, 0, 0, 0))] * 15), [], "The other one is not there all the time")

    def test_the_pings_of_one_sender_do_not_hide_the_refusals_of_another(self):
        self.assertTrue(run(*[together((10, 0, 5, 50), (1100, 0, 2, 0))] * 5))

    def test_a_few_refused_messages_are_no_flood(self):
        self.assertEqual(run(*[small(100, refusals=5)] * 30), [], "For example a log server that is switched off")


def flow(source, target, rate, port, size=100, protocol=17, **more):
    values = {"is_new": False, "is_history": False, "is_wide": False} | more
    return Flow((f"card of {source}", f"card of {target}", source, target, protocol), port, rate, size, **values)


def windows(*flows, entries=(1, 2)):
    return windows_of(7, list(flows), lambda flow: flow.port in entries)


class Windows(unittest.TestCase):
    def test_the_packets_of_all_senders_to_one_target_are_added_up(self):
        self.assertEqual(windows(flow("a", "t", 600, 1), flow("b", "t", 700, 1, 200))[7, 1, "t"], Window(1300, 200000, 0, {"a": Sender(600, 60000), "b": Sender(700, 140000)}))

    def test_what_comes_back_is_an_answer(self):
        result = windows(flow("a", "t", 600, 1), flow("t", "a", 500, 2), flow("t", "a", 3, 2, protocol=1), flow("a", "t", 1, 1, protocol=1))
        self.assertEqual(result[7, 1, "t"], Window(600, 60000, 500, {"a": Sender(600, 60000, 500, 3, 1)}))
        self.assertEqual(result[7, 2, "a"].answered, 600)

    def test_a_server_that_answers_forged_questions_is_answered(self):
        """Somebody asks the server with the address of a neighbour. It answers the neighbour, who has never asked."""
        forged = flow("neighbour", "server", 3000, 1)._replace(key=("card of attacker", "card of server", "neighbour", "server", 17))
        result = windows(forged, flow("server", "neighbour", 2900, 2))
        self.assertGreaterEqual(result[7, 2, "neighbour"].answered, 2900)

    def test_an_address_at_two_cards_gets_its_answers_once(self):
        other = flow("a", "t", 10, 1)._replace(key=("another card", "card of t", "a", "t", 17))
        window = windows(flow("a", "t", 600, 1), other, flow("t", "a", 50, 2), flow("t", "a", 3, 2, protocol=1))[7, 1, "t"]
        self.assertEqual((window.rate, window.answered, window.senders), (610, 50, {"a": Sender(610, 61000, 50, 3)}))

    def test_an_address_at_two_cards_is_named_with_the_faster_one(self):
        other = flow("a", "t", 900, 1)._replace(key=("another card", "card of t", "a", "t", 17))
        for flows in ((flow("a", "t", 600, 1), other), (other, flow("a", "t", 600, 1))):
            self.assertEqual(windows(*flows)[7, 1, "t"].senders["a"].flow, other)

    def test_only_the_port_where_a_packet_enters_the_network_counts(self):
        self.assertEqual(windows(flow("a", "t", 600, 3)), {})

    def test_the_sender_of_most_unanswered_packets_is_known(self):
        slow, fast, answered = flow("a", "t", 600, 1), flow("b", "t", 700, 1), flow("c", "t", 900, 1)
        window = windows(slow, fast, answered, flow("t", "c", 900, 2))[7, 1, "t"]
        self.assertEqual({name: (sender.silent, sender.flow) for name, sender in window.senders.items()}, {"a": (600, slow), "b": (700, fast), "c": (0, answered)})

    def test_other_protocols_do_not_count(self):
        self.assertEqual(windows(flow("a", "t", 600, 1, protocol=6), flow("a", "t", 600, 1, protocol=1)), {})

    def test_the_average_of_an_unknown_time_does_not_count(self):
        self.assertEqual(windows(flow("a", "t", 600, 1, is_history=True), flow("a", "t", 600, 1, is_wide=True)), {})


class Blame(unittest.TestCase):
    VIDEO = 3000, 0, 0, 0

    def test_the_sender_whose_packets_are_refused_and_not_the_video(self):
        self.assertEqual(named(*[together(self.VIDEO, (1100, 0, 2, 0))] * 5), (1100, "flow 1"))

    def test_the_sender_of_the_small_packets_and_not_the_video(self):
        self.assertEqual(named(*[together(self.VIDEO)] * 300, *[together(self.VIDEO, (1500, 0, 0, 0, 100))] * 2), (1500, "flow 1"))

    def test_what_is_answered_does_not_count_against_a_sender(self):
        self.assertEqual(named(*[together((2100, 100, 0, 0, 100), (2050, 0, 0, 0, 100))] * 2), (4050, "flow 1"))

    def test_nobody_if_no_sender_has_most_of_it(self):
        self.assertEqual(named(*[together((900, 0, 0, 0, 100), (900, 0, 0, 0, 100), (900, 0, 0, 0, 100))] * 2), (2700, None))

    def test_nobody_if_a_video_and_a_flood_have_the_same_address(self):
        """Behind a router. The average size does not fit to a flood any more, although the added packets do."""
        self.assertEqual(named(*[together(self.VIDEO)] * 300, *[together((4500, 0, 0, 0, (3000 * 1200 + 1500 * 100) / 4500))] * 2), (4500, None))


class Memory(unittest.TestCase):
    def test_somebody_who_invents_targets_does_not_fill_it(self):
        rule = Rule(Limits(most_windows=100))
        for second in range(10):
            rule.add(float(second), {(1, 2, f"10.0.{second}.{n}"): small(10) for n in range(100)})
        self.assertEqual({name[2].rsplit(".", 1)[0] for name in rule.notes}, {"10.0.9"})
        self.assertEqual(len(rule.notes), 100)

    def test_what_was_quiet_for_long_is_forgotten(self):
        rule = Rule()
        rule.add(0.0, {HERE: small(10)})
        rule.add(600.0, {})
        self.assertEqual(len(rule.notes), 1)
        rule.add(601.0, {})
        self.assertEqual(rule.notes, {})

    def test_a_window_that_is_still_used_is_not_the_oldest(self):
        rule, other, new = Rule(Limits(most_windows=2)), (1, 2, "10.0.0.8"), (1, 2, "10.0.0.7")
        rule.add(0.0, {HERE: small(10), other: small(10)})
        rule.add(1.0, {HERE: small(10)})
        rule.add(2.0, {new: small(10)})
        self.assertEqual(list(rule.notes), [HERE, new])


def tcp(source, target, rate, port, size, **more):
    return flow(source, target, rate, port, size, protocol=6, **more)


def tool(rate, source="a", target="t", port=1, size=74):
    """Opens connections and never says anything."""
    return [tcp(source, target, rate, port, size), tcp(target, source, rate, 9, 58)]


def browser(rate, source="b", target="t", port=1):
    return [tcp(source, target, 5 * rate, port, 160), tcp(target, source, 5 * rate, 9, 900)]


def download(rate, source="b", target="t", port=1):
    """Only confirmations in one direction."""
    return [tcp(source, target, rate, port, 66), tcp(target, source, 2 * rate, 9, 1500)]


def attempts(*seconds, limits=AttemptLimits(), others=None):
    """seconds: opened, ended and refused connections per second of port 1, and the flows. others: its other TCP packets per second. Returns
    the seconds with a detection."""
    rule, others = Attempts(limits), None if others is None else {1: others}
    return [second for second, (opened, ended, refused, flows) in enumerate(seconds) if rule.add(float(second), 7, {1: (opened, ended, refused)}, flows, others)]


class UnfinishedConnections(unittest.TestCase):
    def test_a_tool_that_only_opens_connections_is_found_in_the_second_measurement(self):
        rule = Attempts()
        self.assertEqual(rule.add(0.0, 7, {1: (150, 0, 0)}, tool(150)), [])
        [(port, rate, sender, target)] = rule.add(1.0, 7, {1: (150, 0, 0)}, tool(150))
        self.assertEqual((port, rate, sender.key[2], target), (1, 150, "a", "t"))

    def test_beside_a_download_to_the_same_target_the_refusals_show_it(self):
        """The system of the attacker does not know these connections, so it refuses the answers. The download fills the same flow."""
        mixed = [tcp("a", "t", 8000, 1, 1460), tcp("t", "a", 2200, 9, 66)]
        self.assertEqual(attempts(*[(140, 0, 139, mixed)] * 3), [1, 2])
        self.assertEqual(attempts(*[(140, 0, 60, mixed)] * 3), [])

    def test_more_than_a_crowd_needs_no_other_sign(self):
        self.assertEqual(attempts(*[(1100, 0, 0, browser(1100))] * 3), [1, 2])

    def test_a_crowd_whose_connections_stay_open_is_no_flood(self):
        self.assertEqual(attempts(*[(400, 0, 0, browser(400))] * 30), [])

    def test_connections_that_end_are_no_flood(self):
        self.assertEqual(attempts(*[(4000, 3950, 0, tool(4000))] * 30), [])

    def test_a_program_that_opens_many_connections_at_once_is_no_flood(self):
        start = (900, 0, 0, tool(900))
        self.assertEqual(attempts((0, 0, 0, []), start, *[(0, 0, 0, [])] * 20), [])
        self.assertEqual(attempts(start, *[(0, 0, 0, [])] * 11, start), [], "Two in ten seconds, not two in all")

    def test_a_server_that_fails_does_not_make_its_clients_attackers(self):
        works, fails = [(300, 300, 0, browser(300))] * 60, [(900, 0, 0, tool(900))] * 300
        self.assertEqual(attempts(*works, *fails), [])
        self.assertTrue(attempts(*works, *fails, limits=AttemptLimits(outage=0)), "This is what the limit is for")

    def test_a_flood_does_not_become_usual(self):
        self.assertEqual(len(attempts(*[(150, 0, 0, tool(150))] * 600)), 599)

    def test_content_in_the_attempts_does_not_hide_a_tool(self):
        """hping3 can add some bytes to each attempt, for example 120 in the recordings of InSDN."""
        for rate, size in ((150, 174), (900, 174), (150, 1500)):
            seconds = [(rate, 0, 0, tool(rate, size=size))] * 3
            self.assertEqual(attempts(*seconds, others=0), [1, 2])
            self.assertEqual(attempts(*seconds), [], "A switch that does not count the other packets cannot tell")

    def test_new_addresses_do_not_hide_a_tool(self):
        """The first packet of each conversation goes to the controller, so there is no flow at all."""
        self.assertEqual(attempts(*[(150, 0, 0, [])] * 3, others=0), [1, 2])
        self.assertEqual(attempts(*[(150, 0, 0, download(20))] * 3, others=20), [1, 2])

    def test_a_port_that_sends_more_than_attempts_is_no_flood(self):
        """Each connection that is answered needs a second packet at the very least."""
        for others in (400, 800, 4000):
            for flows in ([], [tcp("b", "t", others, 1, 700), tcp("t", "b", 400, 9, 66)]):
                self.assertEqual(attempts(*[(400, 0, 0, flows)] * 30, others=others), [])
        self.assertEqual(attempts(*[(800, 90, 0, [])] * 3, others=0), [], "The ends are packets as well")

    def test_clients_whose_server_has_failed_are_no_flood(self):
        """They try again after 1 and 3 seconds, so at least a third of the attempts come from known addresses. A computer whose servers have all
        failed only has known ones."""
        self.assertEqual(attempts(*[(400, 0, 0, tool(200) + tool(200, target="u"))] * 30, others=0), [])
        for rate, again in ((200, 100), (300, 200), (300, 101)):
            clients = [tcp(f"c{number}", "t", 1, 1, 74) for number in range(again)]
            self.assertEqual(attempts(*[(rate, 0, 0, clients)] * 30, others=0), [])

    def test_nobody_is_named_if_the_attempts_are_hidden(self):
        """The flows and the port are not always measured over the same time, and packets are missing in the flows. An honest upload that looks
        like the attempts must not be blamed, whatever its speed is."""
        for rate in range(50, 1000, 50):
            for flows in (tool(rate, size=174), [tcp("b", "u", rate, 1, 1400), tcp("u", "b", rate / 2, 9, 66)]):
                rule = Attempts()
                for second in range(3):
                    found = rule.add(float(second), 7, {1: (400, 0, 0)}, flows, {1: 0})
                self.assertEqual(found, [(1, 400, None, None)])

    def test_sending_ends_without_connections_first_does_not_help(self):
        self.assertTrue(attempts(*[(0, 5000, 0, [])] * 60, *[(500, 0, 0, tool(500))] * 3))

    def test_every_port_is_judged_alone(self):
        rule = Attempts()
        for second in range(3):
            found = rule.add(float(second), 7, {1: (60, 0, 0), 2: (60, 0, 0)}, tool(60) + tool(60, "b", port=2))
            found += rule.add(second + 0.5, 8, {1: (60, 0, 0)}, tool(60))
            self.assertEqual(found, [])


class Parties(unittest.TestCase):
    def names(self, *flows, unfinished=1000):
        sender, target = parties([flow for group in flows for flow in group], 1, unfinished)
        return sender and sender.key[2], target

    def test_the_only_one_that_can_be_it(self):
        self.assertEqual(self.names(tool(1000), browser(5000), download(5000)), ("a", "t"))

    def test_two_attackers_together_do_not_make_an_honest_neighbour_the_sender(self):
        for neighbour in (browser(2000), download(5000)):
            self.assertEqual(self.names(tool(500), tool(500, "c"), neighbour), (None, "t"))

    def test_in_doubt_nobody_is_named(self):
        self.assertEqual(self.names(tool(900), tool(900, "c")), (None, "t"))
        self.assertEqual(self.names(tool(900), tool(900, target="u")), (None, None))
        self.assertEqual(self.names(tool(900), tool(100, "c")), ("a", "t"), "the other one is too slow")

    def test_two_targets(self):
        self.assertEqual(self.names(tool(500), tool(500, target="u"), download(5000, target="v")), (None, None))

    def test_another_port_and_another_protocol(self):
        self.assertEqual(self.names(tool(1000, port=2)), (None, None))
        self.assertEqual(self.names([flow("a", "t", 1000, 1, 74)]), (None, None))

    def test_what_is_not_exact_names_nobody(self):
        for more in ({"is_wide": True}, {"is_history": True}):
            self.assertEqual(self.names([tcp("a", "t", 1000, 1, 74, **more)]), (None, None))

    def test_the_port_and_the_rules_are_read_at_different_moments(self):
        self.assertEqual(self.names(tool(850)), ("a", "t"))
        self.assertEqual(self.names(tool(700)), (None, None))


class Check(unittest.TestCase):
    ATTACK = {"attack": "a1", "group": "udp", "switch": "1", "port": "2", "target": "10.0.0.9", "start": "3", "end": "6", "sources": "a"}

    def test_a_detection_belongs_to_the_attack_at_its_port_target_and_time(self):
        def answers(name, begin=0):
            switch, port, target = name
            return [Answer(float(begin + second), switch, windows_of(switch, [flow("a", target, 2000, port)], lambda flow: True)) for second in range(3, 7)]
        self.assertEqual(check(answers(HERE), [self.ATTACK])[:2], ({("a1", 2): (1.0, 2000)}, []))
        for name in ((2, 2, "10.0.0.9"), (1, 3, "10.0.0.9"), (1, 2, "10.0.0.8")):
            found, wrong, _ = check(answers(name), [self.ATTACK])
            self.assertEqual((found, len(wrong)), ({}, 3))
        for attack, begin in ((self.ATTACK, 100), (self.ATTACK | {"group": "tcp"}, 0)):
            found, wrong, _ = check(answers(HERE, begin), [attack])
            self.assertEqual((found, len(wrong)), ({}, 3))

    def test_who_is_named(self):
        answers = [Answer(float(second), 1, {}, {2: (500, 0, 0)}, tuple(tool(500, port=2, target="10.0.0.9"))) for second in range(3, 7)]
        for change, sender, target in (({}, "right", "right"), ({"sources": "x"}, "wrong", "right"), ({"sources": "x and others"}, "forged", "right"),
                                       ({"target": "10.0.0.1"}, "right", "wrong")):
            found, wrong, names = check(answers, [self.ATTACK | {"group": "tcp"} | change])
            self.assertEqual((found, wrong), ({("a1", 2): (1.0, 500)}, []))
            self.assertEqual(names, {("tcp", "sender", sender): 3, ("tcp", "target", target): 3})


if __name__ == "__main__":
    unittest.main()
