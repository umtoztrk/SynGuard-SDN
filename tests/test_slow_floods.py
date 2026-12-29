"""The rule for slow UDP floods. test_slow_flood_warning.py tests what the controller does with it."""
import unittest

from datalab.slow_floods import check
from slow_floods import CLOSED, MANY, Limits, Rule, Window, windows_of
from telemetry.counters import Flow

HERE = 1, 2, "10.0.0.9"


def small(rate, answered=0.0, size=100, **more):
    return Window(rate=rate, bytes=rate * size, answered=answered, **more)


def run(*windows, limits=Limits()):
    """One window per second. Returns the seconds with a detection and the reasons."""
    rule, result = Rule(limits), []
    for second, window in enumerate(windows):
        result += [(second, reason) for _, reason, _ in rule.add(float(second), {HERE: window} if window else {})]
    return result


class Floods(unittest.TestCase):
    def test_small_packets_that_nobody_answers_are_found_in_the_second_measurement(self):
        self.assertEqual(run(*[small(2000)] * 3), [(1, MANY), (2, MANY)])

    def test_one_measurement_alone_can_be_a_counter_that_was_late(self):
        self.assertEqual(run(small(10), small(5000), *[small(10)] * 20), [])

    def test_pulses_are_found_although_there_are_pauses(self):
        self.assertEqual(run(small(2000), None, None, None, small(2000)), [(4, MANY)])
        self.assertEqual(run(small(2000), *[None] * 11, small(2000)), [], "Two in ten seconds, not two in all")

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
        video = {"rate": 1100, "bytes": 1100 * 1100}
        together = [Window(**video, refusals=5, pings=5)] * 30
        late = [Window(**video, pings=5), Window(**video, refusals=10, pings=5)] * 15
        slow = [Window(**video, pings=1), Window(**video, refusals=1)] * 15
        for windows in (together, late, slow):
            self.assertEqual(run(*windows), [])

    def test_a_few_refused_messages_are_no_flood(self):
        self.assertEqual(run(*[small(100, refusals=5)] * 30), [], "For example a log server that is switched off")


def flow(source, target, rate, port, size=100, protocol=17, **more):
    values = {"is_new": False, "is_history": False, "is_wide": False} | more
    return Flow((f"card of {source}", f"card of {target}", source, target, protocol), port, rate, size, **values)


def windows(*flows, entries=(1, 2)):
    return windows_of(7, list(flows), lambda flow: flow.port in entries)


class Windows(unittest.TestCase):
    def test_the_packets_of_all_senders_to_one_target_are_added_up(self):
        self.assertEqual(windows(flow("a", "t", 600, 1), flow("b", "t", 700, 1, 200))[7, 1, "t"], Window(1300, 200000, 0, 0, 0))

    def test_what_comes_back_is_an_answer(self):
        result = windows(flow("a", "t", 600, 1), flow("t", "a", 500, 2), flow("t", "a", 3, 2, protocol=1), flow("a", "t", 1, 1, protocol=1))
        self.assertEqual(result[7, 1, "t"], Window(600, 60000, 500, 3, 1))
        self.assertEqual(result[7, 2, "a"].answered, 600)

    def test_a_server_that_answers_forged_questions_is_answered(self):
        """Somebody asks the server with the address of a neighbour. It answers the neighbour, who has never asked."""
        forged = flow("neighbour", "server", 3000, 1)._replace(key=("card of attacker", "card of server", "neighbour", "server", 17))
        result = windows(forged, flow("server", "neighbour", 2900, 2))
        self.assertGreaterEqual(result[7, 2, "neighbour"].answered, 2900)

    def test_an_address_at_two_cards_gets_its_answers_once(self):
        other = flow("a", "t", 10, 1)._replace(key=("another card", "card of t", "a", "t", 17))
        self.assertEqual(windows(flow("a", "t", 600, 1), other, flow("t", "a", 50, 2))[7, 1, "t"].answered, 50)

    def test_only_the_port_where_a_packet_enters_the_network_counts(self):
        self.assertEqual(windows(flow("a", "t", 600, 3)), {})

    def test_the_sender_of_most_unanswered_packets_is_known(self):
        slow, fast, answered = flow("a", "t", 600, 1), flow("b", "t", 700, 1), flow("c", "t", 900, 1)
        window = windows(slow, fast, answered, flow("t", "c", 900, 2))[7, 1, "t"]
        self.assertEqual(window.strongest, (fast, 700))

    def test_other_protocols_do_not_count(self):
        self.assertEqual(windows(flow("a", "t", 600, 1, protocol=6), flow("a", "t", 600, 1, protocol=1)), {})

    def test_the_average_of_an_unknown_time_does_not_count(self):
        self.assertEqual(windows(flow("a", "t", 600, 1, is_history=True), flow("a", "t", 600, 1, is_wide=True)), {})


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


class Check(unittest.TestCase):
    ATTACK = {"attack": "a1", "switch": "1", "port": "2", "target": "10.0.0.9", "start": "3", "end": "6"}

    def test_a_detection_belongs_to_the_attack_at_its_port_target_and_time(self):
        def answers(name):
            return [(float(second), {name: small(2000)}) for second in range(3, 7)]
        self.assertEqual(check(answers(HERE), [self.ATTACK]), ({"a1": (1.0, MANY, 2000)}, []))
        for name in ((2, 2, "10.0.0.9"), (1, 3, "10.0.0.9"), (1, 2, "10.0.0.8")):
            found, wrong = check(answers(name), [self.ATTACK])
            self.assertEqual((found, len(wrong)), ({}, 3))
        found, wrong = check([(now + 100, windows) for now, windows in answers(HERE)], [self.ATTACK])
        self.assertEqual((found, len(wrong)), ({}, 3))


if __name__ == "__main__":
    unittest.main()
