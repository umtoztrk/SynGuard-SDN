"""The telemetry: right values, the same values as the controller, never the future, and no influence on the detection."""
from contextlib import contextmanager
import csv
from dataclasses import replace
import gzip
import io
import json
import math
import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
from uuid import uuid4

sys.path.insert(0, os.path.dirname(__file__))

from virtual_network import POLICY, RST, SYN, TCP, UDP, Network, as_message, constant, ofp, rule_as_bytes

from limits import NOT_COUNTED
from network_policy import load_policy, policy_from
import switch_rules
from telemetry import counters, feed, frames, openflow, schema, untracked, windows, worker
from telemetry.archive_paths import new_session
from telemetry.counters import ACCEPTED, DEFAULT, FINISHED, FLOW, LIMITED, UNMEASURED, Counter, Meter, Sample

ROOT = Path(__file__).parent.parent
KINDS = {(1, 1): "host", (1, 2): "host", (1, 3): "switch", (2, 1): "host", (2, 3): "switch", (3, 1): "router"}
A, B, S, T = "10.0.0.1", "10.0.0.2", "10.0.0.9", "10.0.0.8"


@contextmanager
def recording_folder():
    attempt = str(uuid4())
    with tempfile.TemporaryDirectory() as parent, mock.patch.dict(os.environ, SYNGUARD_ATTEMPT_ID=attempt):
        yield new_session(Path(parent) / "raw", attempt)


def card(address):
    return "00:00:00:00:00:" + f"{int(address.split('.')[-1]):02x}"


class Source:
    """A switch that counts. rates: per kind, port and conversation (source, target, protocol): packets per second and bytes per packet."""
    def __init__(self, switch, now=100.0):
        self.switch, self.now, self.connection, self.born, self.total = switch, now, 1, {}, {}

    def answer(self, seconds=1.0, **rates):
        self.now += seconds
        return self._sample(rates.get("rates", {}), seconds)

    def _sample(self, rates, seconds):
        for name, (rate, size) in rates.items():
            self.born.setdefault(name, self.now - seconds)
            packets, total = self.total.get(name, (0, 0))
            self.total[name] = packets + round(rate * seconds), total + round(rate * seconds) * size
        rows = []
        for (kind, port, flow), (packets, size) in self.total.items():
            key = flow and (card(flow[0]), card(flow[1]), *flow)
            rows.append(Counter(kind, port, key, packets, size, self.now - self.born[(kind, port, flow)]))
        return Sample(self.switch, self.connection, self.now - 0.01, self.now, rows)


def calculate(samples, settings=schema.SETTINGS, kinds=KINDS):
    meter, table = Meter(), windows.Windows(lambda *here: kinds.get(here, "unknown"), settings)
    return [table.add(meter.read(sample)) for sample in samples]


def one(rows, **wanted):
    found = [row for row in rows if all(row[name] == value for name, value in wanted.items())]
    assert len(found) == 1, (wanted, rows)
    return found[0]


class SinceLast(unittest.TestCase):
    def test_what_a_rule_has_counted(self):
        cases = {
            "as usual": (((1000, 10, 5.0), (3000, 30, 6.0), False, 1), (20, 2000, 1.0)),
            "an answer is missing": (((1000, 10, 5.0), (3000, 30, 8.0), False, 3), (20, 2000, 3.0)),
            "nothing new": (((1000, 10, 5.0), (1000, 10, 6.0), False, 1), None),
            "a young rule counts as a full second": (((0, 0, 0), (500, 5, 0.3), False, 1), (5, 500, 1.0)),
            "an older one that is seen for the first time": (((0, 0, 0), (500, 5, 2.5), False, 3), (5, 500, 2.5)),
            "the switch has set its counters to zero": (((1000, 10, 50.0), (300, 3, 0.5), False, 1), (3, 300, 1.0)),
            "installed again without a reset": (((1000, 10, 50.0), (1500, 15, 0.5), False, 1), (5, 500, 1.0)),
            "the same rule after a reconnect": (((1000, 10, 50.0), (3000, 30, 55.0), True, 5), (20, 2000, 5.0)),
            "a new rule after a reconnect has counted more than the old one": (((1000, 10, 50.0), (3000, 30, 52.0), True, 5), (30, 3000, 52.0)),
            "the same moment": (((1000, 10, 5.0), (3000, 30, 5.005), False, 0), None),
        }
        for name, (question, expected) in cases.items():
            with self.subTest(name):
                result = counters.since_last(*question)
                self.assertEqual(result and tuple(round(value, 6) for value in result), expected)


class NotCounted(unittest.TestCase):
    """A switch can say of a single counter that it does not support it. Then this counter is unknown, and nothing else changes."""
    def read(self, kind, port, key, missing, seconds=12, rate=1000):
        meter, result = counters.Meter(), []
        for n in range(seconds):
            packets = NOT_COUNTED if n in missing else rate * n
            result.append(meter.read(Sample(1, 1, float(n), float(n), [Counter(kind, port, key, packets, NOT_COUNTED if n in missing else 60 * packets, n + 1.0)])))
        return result

    def test_a_rule_that_comes_back_does_not_bring_its_whole_life(self):
        conversation = card(A), card(S), None, None, None
        for missing in ([5], [5, 6], range(6), [0]):
            with self.subTest(missing=missing):
                for n, one in enumerate(self.read(counters.WIDE, 1, conversation, missing)[1:], 1):
                    self.assertTrue(all(abs(flow.rate - 1000) < 1 and flow.packets <= 1000 * (len(missing) + 1) and not flow.is_new for flow in one.flows if not flow.is_history), (n, one.flows))
                for n, one in enumerate(self.read(UNMEASURED, 1, None, missing)[1:], 1):
                    is_known = n not in missing and (n - 1 not in missing or 0 not in missing)
                    self.assertEqual(one.unmeasured[1] == 1000, is_known, (n, one.unmeasured))
                    self.assertEqual(math.isnan(one.unmeasured[1]), not is_known)
                for n, one in enumerate(self.read("syn", 1, None, missing)[1:], 1):
                    self.assertTrue(one.flags.get(("syn", 1), 1000) == 1000, (n, one.flags))
                    self.assertEqual(("syn", 1) in one.flags, n not in missing and (n - 1 not in missing or 0 not in missing), n)

    def test_without_it_the_answer_does_not_say_how_much_has_no_rule(self):
        for kind, port, key in ((counters.WIDE, 1, (card(A), card(S), None, None, None)), (UNMEASURED, 1, None), (LIMITED, 1, None), (DEFAULT, None, None)):
            meter = counters.Meter()
            for n in range(6):
                rows = [Counter(kind, port, key, NOT_COUNTED if n == 3 else 10 * n, 0, n + 1.0)] + ([] if kind == DEFAULT else [Counter(DEFAULT, None, None, 5 * n, 0, n + 1.0)])
                default = meter.read(Sample(1, 1, float(n), float(n), rows)).default
                self.assertEqual(default is None, n == 3, (kind, n))

    def test_a_rule_that_was_not_counted_before_a_new_connection(self):
        """Nobody knows how long ago its last numbers were, so they say nothing about the new connection."""
        meter, key = counters.Meter(), (card(A), card(S), None, None, None)
        for n in range(110):
            is_counted = n < 100 or n > 103
            one = meter.read(Sample(1, 1 if n < 104 else 2, float(n), float(n), [Counter(counters.WIDE, 1, key, 1000 * n if is_counted else NOT_COUNTED, 60000 * n if is_counted else NOT_COUNTED, n + 1.0)]))
            self.assertTrue(all(flow.packets <= 5000 for flow in one.flows if not flow.is_history), (n, one.flows))

    def test_shares_of_a_port_are_unknown_as_well(self):
        source = Source(1)
        source.answer(rates={})
        rates = {(FLOW, 1, (A, S, TCP)): (100, 60), ("syn", 1, None): (50, 60), ("syn", 1, (A, S)): (500, 60), (UNMEASURED, 1, None): (900, 60)}
        samples = [source.answer(rates=rates) for _ in range(5)]
        for kind, key, names in ((UNMEASURED, None, ("syn_share", "unmeasured_share")), ("syn", (A, S), ("syn_share", "syn_rate"))):
            changed = [counter._replace(packets=NOT_COUNTED) if n == 3 and (counter.kind, counter.key and counter.key[2:4]) == (kind, key) else counter for n, sample in enumerate(samples) for counter in sample.counters]
            size = len(samples[0].counters)
            rows = calculate([sample._replace(counters=changed[n * size:(n + 1) * size]) for n, sample in enumerate(samples)])
            for n in (2, 3, 4):
                for name in names:
                    self.assertEqual(math.isnan(rows[n][0][name]), n == 3, (kind, n, name, rows[n][0][name]))

    def test_a_new_connection_or_a_new_default_rule(self):
        """What the switch has counted in between is lost, so a value would be too low."""
        for change, rate in (("connection", 100), ("rule", 100), ("rule", 2000)):  # The new rule can have more packets than the old one
            meter = counters.Meter()
            for n in range(6):
                since = 3 if n >= 3 else 0
                counter = Counter(DEFAULT, None, None, (rate if since else 100) * (n + 0.5 - (since if change == "rule" else 0)), 0, n + 1.0 - (since if change == "rule" else 0))
                self.assertEqual(meter.read(Sample(1, 2 if n >= 3 and change == "connection" else 1, float(n), float(n), [counter])).default is None, n == 3, (change, n))


class Features(unittest.TestCase):
    """One example that can be calculated by hand."""
    def setUp(self):
        here, there = Source(1), Source(2)
        attack = {(FLOW, 1, (A, S, TCP)): (900, 54), (FLOW, 1, (B, S, TCP)): (100, 1000), (FLOW, 1, (A, T, UDP)): (500, 200),
                  (FLOW, 3, (S, A, TCP)): (450, 60), ("syn", 1, None): (250, 60), ("rst", 1, None): (0, 60), (FINISHED, 1, None): (50, 60), (ACCEPTED, 1, None): (0, 60)}
        server = {(FLOW, 3, (A, S, TCP)): (900, 54), (FLOW, 3, (B, S, TCP)): (100, 1000), (FLOW, 1, (S, A, TCP)): (450, 60), ("rst", 1, None): (300, 54), ("syn", 1, None): (0, 60)}
        empty = {name: (0, 60) for name in attack if name[2] is None}, {name: (0, 60) for name in server if name[2] is None}
        self.samples = [here.answer(rates=empty[0]), there.answer(rates=empty[1]), there.answer(rates=server), here.answer(rates=attack)]
        self.rows = calculate(self.samples)

    def test_all_features(self):
        row = one(self.rows[3], target=S)
        fast, slow = 1 - math.exp(-1 / 3), 1 - math.exp(-1 / 30)
        expected = {
            "switch": 1, "port": 1, "group": "tcp", "rate": 1000, "mean_size": (900 * 60 + 100 * 1000) / 1000, "small_share": 0.9, "flows": 2, "new_flows": 2,
            "senders": 2, "answered_share": 0.45, "syn_share": 0.25, "refused_share": 0.3, "acceleration": fast / slow, "excess": 1000, "pulse_share": 0.1,
            "target_share": 1000 / 1500, "targets": 2, "sender_entropy": -(0.9 * math.log2(0.9) + 0.1 * math.log2(0.1)), "completed_share": 0.2, "unmeasured_share": 0,
            "port_kind": "host", "interval": 1, "delay": 0.01, "history": 1, "is_warm": False, "unmeasured_elsewhere": 0, "back_rate": 450, "port_tcp_rate": 1000, "syn_rate": 250, "own_rst_rate": 0}
        for name, value in expected.items():
            with self.subTest(name):
                self.assertAlmostEqual(row[name], value, 9) if isinstance(value, float) else self.assertEqual(row[name], value)
        self.assertTrue(math.isnan(row["untracked_rate"]))  # Nobody has read the ports, see Untracked
        self.assertEqual({*expected, "target", "received", "untracked_rate"}, {column.name for column in schema.WINDOW_COLUMNS})

    def test_another_protocol_of_the_same_port(self):
        row = one(self.rows[3], target=T)
        self.assertEqual((row["group"], row["rate"], row["syn_share"], row["refused_share"], row["answered_share"]), ("udp", 500, 0, 0, 0))
        self.assertTrue(math.isnan(row["completed_share"]))

    def test_the_answers_have_a_window_at_the_port_of_the_server_only(self):
        self.assertEqual([(row["switch"], row["port"], row["target"]) for row in self.rows[2]], [(2, 1, A)])
        self.assertEqual({row["port"] for row in self.rows[3]}, {1})

    def test_the_first_answer_of_a_switch_gives_no_rows(self):
        self.assertEqual(self.rows[:2], [[], []])

    def test_every_value_is_in_its_range(self):
        for rows in self.rows:
            for row in rows:
                for feature in schema.FEATURES:
                    if not math.isnan(row[feature.name]):
                        self.assertTrue(feature.minimum <= row[feature.name] <= feature.maximum, (feature.name, row[feature.name]))


class Missing(unittest.TestCase):
    def rates(self, protocol=TCP, rate=100, **more):
        return {(FLOW, 1, (A, S, protocol)): (rate, 60)} | {(kind, 1, None): (value, 60) for kind, value in more.items()}

    def last(self, samples, **settings):
        return calculate(samples, replace(schema.SETTINGS, **settings))[-1][0]

    def test_a_switch_that_cannot_count_flags(self):
        for protocol, unknown in ((TCP, True), (UDP, False)):
            source = Source(1)
            row = self.last([source.answer(rates=self.rates(protocol)) for _ in range(2)])
            self.assertEqual(math.isnan(row["syn_share"]), unknown)
            self.assertEqual(row["syn_share"] == 0, not unknown)

    def test_refusals_that_nobody_has_counted_lately(self):
        here, there = Source(1), Source(2)
        server = {(FLOW, 1, (S, A, TCP)): (10, 60), (FLOW, 3, (A, S, TCP)): (100, 60), ("rst", 1, None): (50, 60)}
        samples = [here.answer(rates={}), there.answer(rates={("rst", 1, None): (0, 60)}), there.answer(rates=server), here.answer(rates=self.rates())]
        self.assertEqual(self.last(samples)["refused_share"], 0.5)
        for _ in range(4):  # The other switch does not answer any more
            samples.append(here.answer(rates=self.rates()))
        self.assertTrue(math.isnan(self.last(samples)["refused_share"]))

    def test_a_target_that_has_never_sent_anything_has_refused_nothing(self):
        source = Source(1)
        self.assertEqual(self.last([source.answer(rates=self.rates()) for _ in range(2)])["refused_share"], 0)

    def test_a_switch_that_counts_nothing(self):
        calculator = worker.Calculator()
        calculator.start({"policy": {}})
        self.assertEqual(calculator.rows_of(Sample(1, 1, 1.0, 1.0, [], False)), [])

    def test_two_answers_are_missing(self):
        source = Source(1)
        source.answer(rates={})
        samples = [source.answer(rates={}), source.answer(3.0, rates=self.rates(rate=100))]
        row = self.last(samples)
        self.assertEqual((row["interval"], round(row["rate"], 6), round(row["new_flows"], 6)), (3, 100, round(1 / 3, 6)))
        self.assertAlmostEqual(row["pulse_share"], 0.3)
        self.assertAlmostEqual(row["excess"], 300)

    def test_a_late_answer_does_not_make_new_conversations_faster(self):
        """A sender that takes another address in every second, always with 1000 packets per second."""
        for seconds in (1, 2, 4):
            source = Source(1)
            source.answer(rates={})
            first = source._sample({}, 1)
            source.now += seconds
            rows = [Counter(FLOW, 1, (card(A), card(S), f"10.0.7.{n}", S, UDP), 1000, 60000, n + 0.5) for n in range(seconds)]
            row = calculate([first, Sample(1, 1, source.now, source.now, rows)])[1][0]
            self.assertAlmostEqual(row["rate"], 1000)
            self.assertAlmostEqual(row["excess"], 1000 * seconds)

    def test_packets_without_a_rule_of_their_own(self):
        source = Source(1)
        source.answer(rates={})
        row = self.last([source.answer(rates={}), source.answer(rates=self.rates(rate=200, syn=1000) | {("unmeasured", 1, None): (1000, 60)})])
        self.assertAlmostEqual(row["syn_share"], 1000 / 1200)
        self.assertAlmostEqual(row["unmeasured_share"], 1000 / 1200)

    def test_new_counters_never_look_like_a_flood(self):
        source = Source(1)
        samples = [source.answer(rates=self.rates(rate=1000)) for _ in range(5)]
        for name in list(source.total):  # The switch has started again
            source.total[name], source.born[name] = (0, 0), source.now
        source.connection += 1
        samples += [source.answer(rates=self.rates(rate=1000)) for _ in range(3)]
        for rows in calculate(samples)[1:]:
            self.assertAlmostEqual(rows[0]["rate"], 1000)

    def test_old_rules_after_a_start_say_nothing_about_now(self):
        source = Source(1)
        for _ in range(100):
            source.answer(rates=self.rates(rate=5000))
        rows = calculate([source.answer(rates=self.rates(rate=10)), source.answer(rates=self.rates(rate=10))])
        self.assertEqual(rows[0], [])
        self.assertEqual((round(rows[1][0]["rate"], 6), rows[1][0]["new_flows"], round(rows[1][0]["excess"], 6)), (10, 0, 10))


class Untracked(unittest.TestCase):
    """Packets that the switch forwards without a rule for their conversation. traffic: per second and port, packets with and without one."""
    def answers(self, traffic, lag=0.0, limited=(), order=None, no_default=(), restart=None, no_ports=()):
        """Rules are read every second, ports a moment later. The counters of the rules are lag seconds old."""
        def until(moment, port, part):
            whole = int(moment)
            return sum(second.get(port, (0, 0))[part] for second in traffic[:whole]) + (moment - whole) * (traffic[whole].get(port, (0, 0))[part] if whole < len(traffic) else 0)
        ports, events = sorted({port for second in traffic for port in second}), []
        for n in range(len(traffic) + 1):
            seen = max(0.0, n - lag)
            rows = [Counter(FLOW, port, (card(A), card(S), f"10.0.7.{port}", S, UDP), round(until(seen, port, 0)), 60 * round(until(seen, port, 0)), n + 1.0) for port in ports]
            rows += [Counter(UNMEASURED, port, None, round(until(seen, port, 1)), 0, n + 1.0) for port in limited]
            if n not in no_default:
                rows.append(Counter(DEFAULT, None, None, round(sum(until(seen, port, 1) for port in ports if port not in limited)), 0, n + 1.0))
            events.append(("rules", Sample(1, 1, n - 0.01, float(n), rows)))
            if n not in no_ports:
                since = restart if restart is not None and n >= restart else 0
                events.append(("ports", (1, n + 0.01, {port: (round(sum(until(n, port, part) - until(since, port, part) for part in (0, 1))), n - since + 1.0) for port in ports})))
        return order(events) if order else events

    def rates(self, *question, **options):
        """Per second: what is found for each port."""
        meter, table, result = Meter(), untracked.Untracked(schema.SETTINGS), []
        for kind, content in self.answers(*question, **options):
            if kind == "ports":
                table.add_ports(*content)
            else:
                result.append(table.add(meter.read(content)))
        return result

    def test_the_rate_of_a_flood_at_its_port(self):
        for lag in (0, 0.25, 0.5):
            rates = self.rates([{1: (1000, 5000), 2: (300, 0)}] * 10, lag=lag)
            self.assertEqual(rates[:2], [{}, {}])  # Two readings of the ports are needed
            for found in rates[5:]:
                self.assertAlmostEqual(found[1], 5000, delta=60)
                self.assertLess(found[2], 40)

    def test_busy_ports_without_a_flood_are_always_zero(self):
        """The difference between ports and rules alone would be thousands of packets."""
        rng = random.Random(3)
        traffic = [{port: (rng.choice((0, 50, 20000)), 0) for port in (1, 2, 3)} for _ in range(60)]
        for lag in (0, 0.3, 0.5):
            self.assertEqual({rate for found in self.rates(traffic, lag=lag) for rate in found.values()}, {0})

    def test_it_is_never_more_than_the_default_rule_has_counted(self):
        rng = random.Random(4)
        traffic = [{port: (rng.choice((0, 50, 20000)), 40 if port == 1 else 0) for port in (1, 2, 3)} for _ in range(60)]
        for found in self.rates(traffic, lag=0.4):
            self.assertLessEqual(sum(found.values()), 40.5)

    def test_the_rule_that_takes_over_knows_its_port(self):
        for found in self.rates([{1: (100, 3000), 2: (4000, 0)}] * 8, limited=(1,))[4:]:
            self.assertAlmostEqual(found[1], 3000, delta=1)
            self.assertEqual(found[2], 0)

    def test_the_same_rule_outside_of_monitor_mode(self):
        rule = mock.Mock(cookie=switch_rules.LIMIT_COOKIE, priority=switch_rules.LIMIT_PRIORITY, table_id=switch_rules.FORWARD, match={"in_port": 1})
        self.assertEqual(openflow.kind_of(rule), (LIMITED, None))
        rule.cookie = switch_rules.WATCH_COOKIE
        self.assertEqual(openflow.kind_of(rule), (UNMEASURED, None))
        rule.priority, rule.match = 0, {}
        self.assertEqual(openflow.kind_of(rule), (DEFAULT, None))

    def test_unknown_is_not_zero(self):
        traffic = [{1: (1000, 5000)}] * 12
        with self.subTest("nobody reads the ports any more"):
            rates = self.rates(traffic, no_ports=range(5, 20))
            self.assertIn(1, rates[6])
            self.assertEqual(rates[9:], [{}] * 4)
        with self.subTest("the switch does not count the default rule"):
            self.assertEqual(self.rates(traffic, no_default=range(20)), [{}] * 13)
        with self.subTest("one answer without it"):
            rates = self.rates(traffic, no_default=(6,))
            self.assertEqual(rates[6], {})
            self.assertAlmostEqual(rates[-1][1], 5000, delta=60)

    def test_a_port_that_starts_again(self):
        rates = self.rates([{1: (1000, 5000), 2: (10, 0)}] * 12, restart=6)
        for found in rates[4:]:
            self.assertTrue(1 not in found or abs(found[1] - 5000) < 60, found)
        self.assertNotIn(1, rates[7])
        self.assertIn(1, rates[9])

    def test_a_port_that_starts_again_and_has_more_packets_than_before(self):
        """Only its age tells that. And its packets before are unknown, so they must not count for the other port, which goes on."""
        def again(events):
            before = next(content[2][1][0] for kind, content in events if kind == "ports" and content[1] > 6)
            return [(kind, (content[0], content[1], content[2] | ({1: (content[2][1][0] - before + 50000, content[1] - 5)} if content[1] > 6 else {})) if kind == "ports" else content) for kind, content in events]
        traffic = [{1: (100, 2000), 2: (300, 0)}] * 6 + [{1: (100, 0), 2: (300, 2000)}] * 8
        rates = self.rates(traffic, order=again)
        self.assertEqual(rates[7], {})
        for n in (8, 9, 10):  # Only what was after the restart, for both of them
            self.assertLess(rates[n][1], 20, n)
            self.assertAlmostEqual(rates[n][2], 2000, delta=20, msg=n)

    def test_two_readings_at_nearly_the_same_time_say_nothing(self):
        rates = self.rates([{1: (1000, 5000)}] * 2, order=lambda events: [events[0], *events[2:4], ("ports", (1, 1.02, {1: (6120, 2.02)})), events[4]])
        self.assertEqual(rates[-1], {})

    def test_what_comes_later_changes_nothing(self):
        """The controller can be busy: then readings of the ports arrive before an answer that is older."""
        def late(events):
            ports = [event for event in events if event[0] == "ports"]
            return ports[:6] + [event for event in events if event[0] == "rules"][:6]
        traffic = [{1: (1000 + 100 * n, 500 * n), 2: (30 * n, 0)} for n in range(8)]
        self.assertEqual(self.rates(traffic, order=late), self.rates(traffic)[:6])

    def test_an_answer_is_missing(self):
        for missing in range(3, 11):
            rates = self.rates([{1: (1000, 5000)}] * 14, order=lambda events: [event for n, event in enumerate(events) if n != 2 * missing])
            self.assertEqual(len(rates), 14)
            for found in rates[4:]:
                self.assertAlmostEqual(found[1], 5000, delta=60)

    def test_two_answers_are_missing(self):
        """A made-up value would be wrong by up to two thirds, see port_feature_gaps.py. Then it is unknown until there are two new moments."""
        rates = self.rates([{1: (1000, 5000)}] * 14, order=lambda events: [event for n, event in enumerate(events) if n not in (10, 12)])
        self.assertAlmostEqual(rates[4][1], 5000, delta=60)
        self.assertEqual(rates[5:7], [{}, {}])
        for found in rates[7:]:
            self.assertAlmostEqual(found[1], 5000, delta=60)

    def test_the_switch_itself_is_no_port(self):
        table = untracked.Untracked(schema.SETTINGS)
        table.add_ports(1, 1.0, {ofp.OFPP_LOCAL: (5, 1.0), 1: (5, 1.0)})
        self.assertEqual(set(table.readings[1]), {1})

    def test_the_memory_has_a_limit(self):
        meter, table = Meter(), untracked.Untracked(schema.SETTINGS)
        for n in range(300):
            table.add_ports(1, float(n), {port: (n, float(n)) for port in range(1, 5)})
            table.add(meter.read(Sample(1, 1, float(n), float(n), [Counter(DEFAULT, None, None, n, 0, n + 1.0)])))
        self.assertLess(len(table.totals[1]), 15)
        self.assertLess(max(map(len, table.readings[1].values())), 15)
        for n in range(2000):  # The rules are not read any more
            table.add_ports(2, float(n), {1: (n, float(n))})
        self.assertEqual(len(table.readings[2][1]), untracked.MOST_READINGS)

    def unsupported(self, port, when):
        """The counter of a port has the value that means "not supported" in these readings."""
        def change(events):
            return [(kind, (content[0], content[1], {p: (NOT_COUNTED if p == port and n // 2 in when else packets, age) for p, (packets, age) in content[2].items()})
                     if kind == "ports" else content) for n, (kind, content) in enumerate(events)]
        return change

    def test_a_port_that_is_not_counted_moves_nothing_to_another_one(self):
        """The packets without a rule are divided among the ports, so one wrong port would make all of them wrong."""
        traffic = [{1: (1000, 0), 2: (1000, 100), 3: (50, 0)}] * 16
        right = self.rates(traffic)
        for when in ([7], [7, 8], range(20), range(7, 20), [0, 1, 2]):
            with self.subTest(when=when):
                for n, found in enumerate(self.rates(traffic, order=self.unsupported(1, when))):
                    for port, rate in found.items():
                        self.assertAlmostEqual(rate, {1: 0, 2: 100, 3: 0}[port], delta=5, msg=(n, port))
                    if n - 1 in when:  # The last reading of the ports. Nobody knows whether the packets are from port 1
                        self.assertEqual(found, {}, n)
        self.assertEqual(self.rates(traffic, order=self.unsupported(1, [7]))[13:], right[13:])  # And later everything is as before

    def test_nothing_without_a_rule_is_known_although_a_port_is_not_counted(self):
        for found in self.rates([{1: (1000, 0), 2: (30, 0)}] * 8, order=self.unsupported(1, range(20)))[4:]:
            self.assertEqual(found, {2: 0})
        for found in self.rates([{1: (10, 0), 2: (30, 700)}] * 8, limited=(2,), order=self.unsupported(1, range(20)))[4:]:
            self.assertAlmostEqual(found.pop(2), 700, delta=1)  # The rule that takes over knows its port
            self.assertEqual(found, {})

    def test_the_only_port_is_not_counted(self):
        self.assertEqual(self.rates([{1: (1000, 100)}] * 8, order=self.unsupported(1, range(20))), [{}] * 9)

    def test_a_port_that_disappears(self):
        """It has sent the packets without a rule until second 6, but nobody can read its last ones."""
        def gone(events):
            return [(kind, (content[0], content[1], {p: value for p, value in content[2].items() if p != 1 or n // 2 < 6}) if kind == "ports" else content) for n, (kind, content) in enumerate(events)]
        rates = self.rates([{1: (0, 500), 2: (2000, 0)}] * 6 + [{2: (2000, 0)}] * 8, order=gone)
        for n, found in enumerate(rates):
            self.assertLess(found.get(2, 0), 20, n)
            self.assertTrue(1 not in found or abs(found[1] - 500) < 30, (n, found))
        self.assertIn(2, rates[-1])

    def test_a_long_time_without_an_answer(self):
        """Nobody knows when in the gap the rules have counted. A made-up value in between was 10 packets/s here instead of 33."""
        for gap in (4, 10, 60):
            meter, table, found = Meter(), untracked.Untracked(schema.SETTINGS), {}
            count = lambda second: 100 if second >= gap + 3 else 0  # All of them at once, shortly before the next answer
            for second in range(gap + 12):
                if second <= 4 or second >= gap + 4:
                    found[second] = table.add(meter.read(Sample(1, 1, second - 0.01, float(second), [Counter(DEFAULT, None, None, count(second), 0, second + 1.0)])))
                table.add_ports(1, second + 0.01, {1: (count(second), second + 1.0)})
            self.assertIn(1, found[4])
            self.assertEqual(found[gap + 4], {}, gap)
            for second, values in found.items():
                for rate in values.values():
                    self.assertTrue(min(abs(rate - right) for right in (0, 100 / 3, 50, 100)) < 0.1, (gap, second, rate))
            self.assertIn(1, found[gap + 11])

    def test_a_gap_inside_of_the_time_does_no_harm(self):
        """The counters go on during the gap. Only a moment inside of it is unknown."""
        def without(events):
            return [event for n, event in enumerate(events) if event[0] == "ports" or n // 2 not in (6, 7, 8)]
        rates = self.rates([{1: (1000, 300)}] * 16, order=without)
        for found in rates:
            self.assertTrue(not found or abs(found[1] - 300) < 5, found)
        self.assertEqual([n for n, found in enumerate(rates) if not found], [0, 1, 6, 7])  # Until there are two moments after the gap

    def test_a_rule_that_is_not_counted(self):
        """The switch says that it does not count the rule that takes over. Then its packets look as if they were missing."""
        rules = [mock.Mock(cookie=switch_rules.WATCH_COOKIE, priority=switch_rules.LIMIT_PRIORITY, table_id=switch_rules.FORWARD, match={"in_port": 1}, packet_count=NOT_COUNTED, byte_count=5, duration_sec=1, duration_nsec=0),
                 mock.Mock(cookie=switch_rules.SETUP_COOKIE, priority=0, table_id=switch_rules.FORWARD, match={}, packet_count=5, byte_count=5, duration_sec=1, duration_nsec=0)]
        meter, sample = Meter(), Sample(1, 1, 0.0, 0.0, *openflow.counters(rules))
        self.assertTrue(sample.is_counting)
        self.assertIsNone(meter.read(sample).default)
        rules[0].packet_count = 7
        self.assertIsNone(meter.read(Sample(1, 1, 1.0, 1.0, *openflow.counters(rules))).default)  # Nobody knows which of the 7 are new
        self.assertEqual(meter.read(Sample(1, 1, 2.0, 2.0, *openflow.counters(rules))).default, 0)

    def test_the_first_twelve_do_not_depend_on_it(self):
        def rows(has_ports):
            meter, table, result = Meter(), windows.Windows(lambda *here: "host"), []
            for kind, content in self.answers([{1: (1000, 5000), 2: (300, 0)}] * 8):
                if kind == "rules":
                    result += table.add(meter.read(content))
                elif has_ports:
                    table.untracked.add_ports(*content)
            return result
        with_ports, without = rows(True), rows(False)
        self.assertEqual([[row[name] for name in schema.S1] for row in with_ports], [[row[name] for name in schema.S1] for row in without])
        self.assertTrue(all(math.isnan(row["untracked_rate"]) for row in without))
        self.assertTrue(any(row["untracked_rate"] > 4000 for row in with_ports if row["port"] == 1))


class OverTime(unittest.TestCase):
    def history(self, rates, seconds=1.0, settings=schema.SETTINGS):
        history = windows.History(0.0)
        for n, rate in enumerate(rates):
            if rate:
                history.silent(n * seconds, settings)
                history.add((n + 1) * seconds, rate, settings)
        return history

    def test_seconds_without_packets_count(self):
        """Adding them up when the next packet arrives gives the same as looking at each of them."""
        settings, gap = schema.SETTINGS, 37
        at_once, step_by_step = self.history([500] * 40), self.history([500] * 40)
        at_once.silent(40.0 + gap, settings)
        for second in range(gap):
            step_by_step.silent(41.0 + second, settings)
        for name in ("fast", "slow", "usual", "excess", "until"):
            self.assertAlmostEqual(getattr(at_once, name), getattr(step_by_step, name), 6)

    def test_a_steady_stream_is_no_pulse_and_not_faster_than_usual(self):
        history = self.history([500] * 600)
        self.assertEqual(history.pulse_share(schema.SETTINGS), 1)
        self.assertAlmostEqual(history.acceleration(), 1, 3)
        self.assertEqual(history.excess, 0)

    def test_pulses(self):
        history = self.history(([20000] + [0] * 4) * 20 + [20000])
        self.assertAlmostEqual(history.pulse_share(schema.SETTINGS), 0.2)
        self.assertGreater(history.excess, 0)

    def test_a_start_looks_the_same_at_every_rate(self):
        self.assertAlmostEqual(self.history([10]).acceleration(), self.history([50000]).acceleration())
        self.assertLess(self.history([10]).acceleration(), 10)

    def test_the_future_changes_nothing(self):
        rng, sources = random.Random(5), [Source(1), Source(2), Source(3)]
        samples = []
        for _ in range(120):
            source = rng.choice(sources)
            source.now = max(source.now, samples[-1].received if samples else 0)
            rates = {(FLOW, rng.choice((1, 2, 3)), (f"10.0.0.{rng.randrange(1, 9)}", f"10.0.0.{rng.randrange(1, 9)}", rng.choice((6, 17, 1)))): (rng.randrange(1, 9000), rng.randrange(54, 1500)) for _ in range(6)}
            samples.append(source.answer(rng.choice((0.5, 1.0, 1.02, 3.0)), rates=rates | {(kind, port, None): (rng.randrange(500), 60) for kind in ("syn", "rst") for port in (1, 2)}))
        complete = calculate(samples)
        for length in (10, 50, 119):
            self.assertEqual(repr(calculate(samples[:length])), repr(complete[:length]))

    def test_the_memory_has_a_limit(self):
        settings, source = replace(schema.SETTINGS, most_windows=50), Source(3)
        meter, table = Meter(), windows.Windows(lambda *here: "router", settings)
        for n in range(20):
            table.add(meter.read(source.answer(rates={(FLOW, 1, (f"10.1.{n}.{m}", f"10.2.{n}.{m}", UDP)): (5, 60) for m in range(1, 20)})))
        self.assertLessEqual(len(table.histories), 50)
        self.assertLessEqual(len(table.homes), 50)
        source.now += settings.forget_seconds + 1
        table.add(meter.read(source.answer(rates={})))
        self.assertEqual(len(table.histories), 0)


class Schema(unittest.TestCase):
    # A new definition needs a new version. Then put its fingerprint here.
    KNOWN = {"1.1.0": "1c6c5a57054199a4", "1.2.0": "c04d08bf7efaad21", "1.2.1": "7b6110ba3f28fa61"}

    def test_a_definition_does_not_change_without_a_new_version(self):
        self.assertEqual(schema.fingerprint(), self.KNOWN[schema.FEATURE_VERSION])

    def test_a_model_gets_nothing_that_describes_the_lab(self):
        self.assertEqual(len(schema.S1), 12)
        roles = {column.name: column.role for column in (*schema.WINDOW_COLUMNS, *schema.LABEL_COLUMNS)}
        self.assertEqual({name for name, role in roles.items() if role == schema.INPUT}, set(schema.S1))
        for name in ("switch", "port", "target", "received", "session", "offset", "attack", "attack_share", "port_kind", "interval", "delay"):
            self.assertNotIn(roles[name], (schema.INPUT, schema.CANDIDATE))

    def test_the_input_of_a_model_has_a_fixed_order(self):
        row = {feature.name: float(n) for n, feature in enumerate(schema.FEATURES)}
        self.assertEqual(schema.model_input(row)[:3], [math.log1p(0), 1.0, 2.0])
        self.assertEqual(len(schema.model_input(row, schema.S1 + schema.S2 + schema.PORT)), len(schema.FEATURES))

    def test_the_dictionary_names_every_column(self):
        text = schema.markdown()
        for column in (*schema.WINDOW_COLUMNS, *schema.LABEL_COLUMNS):
            self.assertIn(f"`{column.name}`", text)


class Recordings(unittest.TestCase):
    ANSWER = frames.Answer(7, 2, 1.25, 2.5, [b"first", b"", b"third"])

    def test_what_is_written_can_be_read(self):
        stream = io.BytesIO(frames.pack_json(frames.START, {"a": 1}) + frames.pack_answer(frames.COUNTERS, self.ANSWER))
        self.assertEqual([frames.unpack(*frame) for frame in frames.read(stream)], [{"a": 1}, self.ANSWER])

    def test_a_recording_without_an_end(self):
        with tempfile.TemporaryDirectory() as folder:
            data = frames.pack_answer(frames.COUNTERS, self.ANSWER) * 50
            for cut, whole in ((data[:-3], 49), (data, 50)):
                self.assertEqual(sum(1 for _ in frames.read(io.BytesIO(cut))), whole)
            path = Path(folder) / "r.gz"
            path.write_bytes(gzip.compress(data)[:-12])
            self.assertLessEqual(sum(1 for _ in frames.read_file(path)), 50)

    def test_something_else_is_refused(self):
        with self.assertRaises(ValueError):
            list(frames.read(io.BytesIO(b"\xff" * 50)))
        with self.assertRaises(ValueError):
            openflow.body(b"\x04\x13\x00\x20" + bytes(28), ofp.OFPMP_PORT_STATS)

    def test_the_counters_of_ports(self):
        data = ofp and as_message(ofp.OFPMP_PORT_STATS, b"".join(openflow.PORT.pack(port, *range(10, 22), 5, 6) for port in (1, 2)))
        ports = openflow.ports(data)
        self.assertEqual([port["port"] for port in ports], [1, 2])
        self.assertEqual((ports[0]["rx_packets"], ports[0]["tx_packets"], ports[0]["duration_nsec"]), (10, 11, 6))

    def test_the_policy_is_part_of_a_recording(self):
        policy = load_policy(POLICY)
        self.assertEqual(policy_from(json.loads(json.dumps(policy.content)), policy.source), policy)

    def test_the_extra_counters_take_no_packet_from_those_of_the_detection(self):
        old, new = (switch_rules.SYN, switch_rules.RST, switch_rules.FIN, switch_rules.OTHER_TCP), (switch_rules.SYN_ACK,)
        for flags in range(256):
            fits = [[flags & mask == value for value, mask in values] for values in (old, new)]
            if any(fits[1]):
                self.assertEqual(sum(fits[0]) + sum(fits[1]), 1, flags)

    def test_every_tcp_packet_of_a_port_is_counted_once(self):
        """Otherwise nobody could say how much a port sends. Only the senseless SYN with RST fits to two of them."""
        for flags in range(256):
            fits = sum(flags & mask == value for value, mask in (switch_rules.SYN, switch_rules.RST, switch_rules.SYN_ACK, switch_rules.FIN, switch_rules.OTHER_TCP))
            self.assertEqual(fits, 2 if flags & 0x16 == 0x06 else 1, flags)

    def test_a_full_disk_ends_the_recording_and_nothing_else(self):
        start, answer = frames.pack_json(frames.START, {"policy": {}}), frames.pack_answer(frames.COUNTERS, frames.Answer(1, 1, 0.0, 0.0, []))
        with recording_folder() as folder, mock.patch.object(worker.shutil, "disk_usage", return_value=mock.Mock(free=1000)), mock.patch("sys.stderr"):
            result = worker.work(io.BytesIO(start + answer * 5), Path(folder), True, True)
            self.assertEqual(result["frames"], 6)
            self.assertIn("full", result["stopped"])
            self.assertEqual(list(frames.read_file(Path(folder) / "recording.gz")), [])

    def test_a_broken_answer_does_not_end_the_recording(self):
        start = frames.pack_json(frames.START, {"policy": {}})
        broken, right = (frames.pack_answer(frames.COUNTERS, frames.Answer(1, 1, 0.0, 0.0, [message])) for message in (b"nonsense!", as_message(ofp.OFPMP_FLOW, b"")))
        with recording_folder() as folder, mock.patch("sys.stderr"):
            result = worker.work(io.BytesIO(start + broken + right), Path(folder), True, True)
        self.assertEqual((result["errors"], result["answers"], result["frames"]), (1, 2, 3))


class TestFeed(feed.Feed):
    """Keeps the frames instead of starting a program."""
    __test__ = False

    def __init__(self, controller, parts=("counters", "record", "features")):
        super().__init__(set(parts) & {"counters"}, None, {}, lambda text: None)
        self.frames, self.is_working = [], True
        self._put(frames.pack_json(frames.START, {"policy": controller.policy.content, "policy_name": controller.policy.source}))

    def _put(self, frame):
        self.frames.append(frame)


class InTheController(unittest.TestCase):
    """The real controller in the virtual network."""
    def scenario(self, is_recorded, **settings):
        network = Network(self, settles=False, **settings)
        if is_recorded:
            network.controller.telemetry = TestFeed(network.controller)
        for switch in network.switches.values():  # Once more, because the switches were connected before it was there
            network.connect(switch)
        network.settle()
        network.seen, measure = [], network.controller._measure
        network.sent = 0

        def _measure(datapath, stats, received, requested=float("inf")):
            flows = measure(datapath, stats, received, requested)
            network.seen.append((datapath.id, received, [(flow.key, flow.port, flow.rate, flow.size, flow.is_history) for flow in flows],
                                 {port: network.controller.flags.get((datapath.id, port)) for port in (1, 2)}))
            return flows
        network.controller._measure = _measure
        network.meet()
        h = network.hosts
        normal = [constant(h[1], 2, 200, size=900), constant(h[2], 1, 90, size=60), constant(h[5], 2, 40, protocol=UDP, size=200), constant(h[3], 2, 15, flags=SYN)]
        network.run(4, *normal)
        network.run(3, *normal, constant(h[4], 2, 30000, flags=SYN))
        network.disconnect(network.switches[3])
        network.run(2, *normal)
        network.connect(network.switches[3])
        network.run(3, *normal)
        network.switches[4].exact.clear()  # This one has lost its rules, not only the connection
        network.disconnect(network.switches[4])
        network.connect(network.switches[4])
        network.late = 1.5
        network.run(6, *normal, constant(h[7], 2, 8000, protocol=UDP, size=100), constant(h[8], 2, 3000, flags=RST))
        network.late = 0
        network.run(3, *normal)
        return network

    def rows(self, stream, is_text=True):
        with recording_folder() as folder:
            result = worker.work(io.BytesIO(stream), Path(folder), True, True)
            with gzip.open(Path(folder) / "features.csv.gz", "rt", encoding="utf-8") as file:
                live = list(csv.DictReader(file))
            return result, live, list(frames.read_file(Path(folder) / "recording.gz"))

    def test_the_values_are_those_of_the_controller(self):
        """The rates that decide about blocks, and the rates that the features are made of, for each answer of each switch."""
        network = self.scenario(True)
        meter, seen, compared = Meter(), iter(network.seen), 0
        for kind, data in frames.read(io.BytesIO(b"".join(network.controller.telemetry.frames))):
            if kind != frames.COUNTERS:
                continue
            answer = frames.unpack(kind, data)
            measured = meter.read(Sample(answer.switch, answer.connection, answer.requested, answer.received, *openflow.counters(openflow.rules(answer.messages))))
            switch, received, flows, flags = next(seen)
            self.assertEqual((measured.switch, measured.received), (switch, received))
            self.assertEqual([(flow.key, flow.port, flow.rate, flow.size, flow.is_history) for flow in measured.flows], flows)
            for port, note in flags.items():
                if note and note[2] == received:
                    self.assertEqual((measured.flags.get(("syn", port), 0), measured.flags.get(("rst", port), 0)), note[:2])
            compared += len(flows)
        self.assertIsNone(next(seen, None))
        self.assertGreater(compared, 200)

    def test_a_recording_gives_the_same_features_as_the_live_calculation(self):
        network = self.scenario(True)
        result, live, recorded = self.rows(b"".join(network.controller.telemetry.frames))
        self.assertEqual((result["errors"], result["lost_frames"]), (0, 0))
        calculator, later = worker.Calculator(), []
        for kind, content in recorded:
            if kind == frames.START:
                calculator.start(content)
            elif kind == frames.PORTS:
                calculator.ports(content)
            elif kind == frames.COUNTERS:
                later += calculator.rows(content)
        names = [column.name for column in schema.WINDOW_COLUMNS]
        self.assertEqual([[row[name] for name in names] for row in live], [[str(row[name]) for name in names] for row in later])
        self.assertGreater(len(later), 50)
        flood = [row for row in later if row["port"] == 2 and row["switch"] == 4 and row["syn_rate"] > 10000]
        self.assertTrue(flood)
        self.assertTrue(all(row["syn_share"] > 0.9 and row["small_share"] == 1 for row in flood))
        self.assertTrue(any(kind == frames.PORTS and openflow.ports(content.messages[0])[0]["rx_packets"] for kind, content in recorded))
        self.assertTrue(any(kind == frames.EVENT and content["kind"] == "flood" for kind, content in recorded))

    def test_the_decisions_are_the_same_with_and_without_it(self):
        for mitigation in ("block", "monitor"):
            results = []
            for is_recorded in (False, True):
                network = self.scenario(is_recorded, MITIGATION=mitigation)
                telemetry, rest = switch_rules.TELEMETRY_COOKIE, (switch_rules.COUNT, 0)
                # The rule for the rest of the counting table does not see what the extra ones have counted. Nobody reads its counter.
                rules = {number: sorted((str(rule.match), rule.message.table_id, rule.message.priority, (rule.message.table_id, rule.message.priority) != rest and rule.packets)
                                        for rule in switch.all_rules() if rule.message.cookie != telemetry) for number, switch in network.switches.items()}
                results.append((network.found("kind", "src_mac", "src_ip", "dst_ip", "block", "reason", "packets_per_second", "dropped_packets"), rules, network.blocked(),
                                {number: dict(host.received) for number, host in network.hosts.items()}))
                extra = sum(rule.message.cookie == telemetry for switch in network.switches.values() for rule in switch.all_rules())
                self.assertEqual(extra, 8 if is_recorded else 0)  # One at each of the eight ports with a host
            self.assertEqual(*results)

    def test_the_extra_counters_disappear_when_nobody_wants_them(self):
        network = self.scenario(True)
        network.restart_controller()
        self.assertFalse([rule for switch in network.switches.values() for rule in switch.all_rules() if rule.message.cookie == switch_rules.TELEMETRY_COOKIE])


class Independence(unittest.TestCase):
    """Whatever happens to the telemetry, nobody waits for it."""
    def answer(self, a_feed, size=1000):
        a_feed._hand_over(frames.pack_json, frames.EVENT, {"body": "a" * size})

    def test_it_is_off_by_default(self):
        self.assertIsNone(Network(self).controller.telemetry)
        self.assertEqual(feed.read_parts(None), set())
        self.assertEqual(feed.read_parts("record, features"), {"record", "features"})
        with self.assertRaises(ValueError):
            feed.read_parts("record,feature")

    def test_the_controller_starts_without_it_if_the_folder_cannot_be_used(self):
        with tempfile.NamedTemporaryFile() as file:
            self.assertIsNone(Network(self, TELEMETRY="record", TELEMETRY_FOLDER=str(Path(file.name) / "inside")).controller.telemetry)

    def test_a_worker_that_does_not_read(self):
        gate, said = threading.Event(), []

        class Pipe(io.BytesIO):
            def write(self, data):
                gate.wait(20)
                return super().write(data)

            def close(self):
                self.result = self.getvalue()
                super().close()
        pipe = Pipe()
        with mock.patch.object(feed.subprocess, "Popen", return_value=mock.Mock(stdin=pipe)), mock.patch.object(feed, "MOST_WAITING_BYTES", 5000), \
                recording_folder() as folder:
            a_feed = feed.Feed({"record"}, folder, {}, said.append)
            begin = time.perf_counter()
            for _ in range(200):
                self.answer(a_feed)
            self.assertLess(time.perf_counter() - begin, 2)
            self.assertGreater(a_feed.lost_ever, 100)
            self.assertLessEqual(a_feed.waiting_bytes, 5000)
            gate.set()
            deadline = time.monotonic() + 10
            while a_feed.waiting and time.monotonic() < deadline:
                time.sleep(0.01)
            self.answer(a_feed)
            a_feed.close()
        from telemetry.recording import Decoder
        decoder = Decoder()
        content = []
        for kind, data in frames.read(io.BytesIO(pipe.result), strict=True):
            content.extend(decoder.push(kind, data))
        decoder.finish()
        self.assertEqual(sum(note["frames"] for kind, note in content if kind == frames.LOST), a_feed.lost_ever)
        self.assertEqual(decoder.delivered - 1, 201 - a_feed.lost_ever)
        self.assertEqual(said, [])

    def test_a_worker_that_is_gone(self):
        said = []
        with mock.patch.object(feed.subprocess, "Popen", return_value=mock.Mock(stdin=mock.MagicMock(**{"__enter__.return_value.write.side_effect": BrokenPipeError}))), \
                recording_folder() as folder:
            a_feed = feed.Feed({"record"}, folder, {}, said.append)
            a_feed.thread.join(10)
            self.answer(a_feed)  # Nothing happens
            self.assertFalse(a_feed.waiting)
        self.assertEqual(len(said), 1)
        self.assertIn("not affected", said[0])

    def test_an_error_in_it_is_not_one_of_the_detection(self):
        said = []
        with mock.patch.object(feed.subprocess, "Popen", return_value=mock.Mock(stdin=mock.MagicMock())), recording_folder() as folder:
            a_feed = feed.Feed({"record"}, folder, {}, said.append)
            a_feed.counters(mock.Mock(id="not a number"), [b""], 0.0, 0.0)
            self.assertFalse(a_feed.is_working)
            a_feed.close()
        self.assertEqual(len(said), 1)

    def test_the_real_worker(self):
        with recording_folder() as folder:
            a_feed = feed.Feed({"record", "features"}, folder, {"policy": {}}, self.fail)
            rule = mock.Mock(table_id=3, priority=10, cookie=switch_rules.FORWARD_COOKIE, packet_count=0, byte_count=0, duration_sec=0, duration_nsec=0, match={
                "in_port": 1, "eth_type": 0x0800, "eth_src": card(A), "eth_dst": card(S), "ipv4_src": A, "ipv4_dst": S, "ip_proto": UDP})
            switch = mock.Mock(id=1)
            for second in range(1, 4):
                rule.packet_count, rule.byte_count, rule.duration_sec = 100 * second, 6000 * second, second
                meta = dict(switch_id=switch.id, connection_id=1, requested_ns=(50 + second) * 10**9,
                            poll_id=second, xid=second, request_kind="flow")
                received = meta["requested_ns"] + 100_000_000
                a_feed.poll(meta)
                a_feed.poll_part(meta, 0, as_message(ofp.OFPMP_FLOW, rule_as_bytes(rule), xid=second))
                a_feed.poll_end(meta, received, received, 1, "complete")
            a_feed.close(60)
            result = json.loads((Path(folder) / "worker.json").read_text(encoding="utf-8"))
            self.assertEqual((result["frames"], result["answers"], result["rows"], result["errors"]), (10, 3, 2, 0))
            with gzip.open(Path(folder) / "features.csv.gz", "rt", encoding="utf-8") as file:
                self.assertEqual([(row["rate"], row["mean_size"]) for row in csv.DictReader(file)], [("100.0", "60.0")] * 2)

    def test_the_library_does_not_need_the_controller(self):
        """Whoever has the counters of a data set can calculate features without OS-Ken."""
        code = "import sys; from telemetry import counters, frames, schema, windows, worker; print('os_ken' in sys.modules)"
        self.assertEqual(subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip(), "False")


if __name__ == "__main__":
    unittest.main()
