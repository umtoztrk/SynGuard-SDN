"""Clock, transaction and reconnect regressions for the port timing diagnostic."""
from types import SimpleNamespace
import unittest

from telemetry.poll_timing import PollTiming
import test_live_consistency as fixture


class PortTiming(unittest.TestCase):
    def setUp(self):
        self.test = fixture.LiveConsistency()
        self.addCleanup(self.test.doCleanups)
        self.test.setUp()

    def test_when_the_decision_reads_the_counters(self):
        for order, expected in (("before", "ready"), ("during", "ready"), ("after", "late")):
            self.test.configure()
            self.test.warm()
            self.test.sample(4, 57975, 54479, witness=1843, order=order)
            state = self.test.controller._health()["port_timing"]
            last = state["last"]
            self.assertEqual((state["total"], state["unmeasured"], state[expected]), (4, 3, 1))
            self.assertEqual(last["outcome"], expected)
            self.assertEqual(last["port_ms"], 1.0)
            self.assertEqual(last["flow_ms"], 2.0 if order == "before" else 0.0)
            self.assertEqual(last["cutoff_ms"], {"before": 2.0, "during": 1.0, "after": 0.0}[order])
            self.assertNotEqual(last["flow_xid"], last["port_xid"])

    def test_no_confirmation_wait_and_missing_only_after_next_poll(self):
        self.test.warm()
        [event] = self.test.sample(4, 57975, 54479, witness=1843, order="missing")
        self.assertEqual(event["block"], "pending")
        c = self.test.controller
        self.assertEqual(c._health()["port_timing"]["pending"], 1)
        c._request_stats(self.test.switch)
        state = c._health()["port_timing"]
        self.assertEqual((state["missing"], state["pending"], state["last"]["port_ms"]), (1, 1, None))

    def test_partial_response_is_not_readiness(self):
        self.test.warm()
        self.test.sample(4, 57975, 54479, witness=1843, flags=1)
        state = self.test.controller._health()["port_timing"]
        self.assertEqual((state["ready"], state["invalid"]), (0, 1))

    def test_expired_decision_is_not_a_missing_or_late_reply(self):
        self.test.warm()
        c = self.test.controller
        post = c.ai_session.post

        def delayed(*args, **kwargs):
            response = post(*args, **kwargs)
            self.test.at(4.080)
            return response

        c.ai_session.post = delayed
        [event] = self.test.sample(4, 57975, 54479, witness=1843, skew=0.001)
        self.assertEqual(event["block"], "pending")
        timing = c._health()["port_timing"]
        self.assertEqual((timing["stale"], timing["unmeasured"], timing["pending"]), (1, 3, 0))
        last = timing["last"]
        self.assertEqual((last["outcome"], last["port_ms"], last["cutoff_ms"]), ("stale", 1, 80))

    def test_diagnostic_contention_does_not_delay_a_decision(self):
        self.test.warm()
        c = self.test.controller
        with c.stats_lock:
            received = c.poll_timing.active[1].flow
            self.assertIs(c._decision_snapshot(self.test.switch, received), c.port_samples[1])
            self.assertFalse(c._decision_snapshot(self.test.switch, received - 1))

    def test_old_connection_other_switch_and_old_transactions_cannot_supply_the_sample(self):
        timing = PollTiming()
        old, current, other = (SimpleNamespace(id=n) for n in (1, 1, 2))
        timing.begin(old, 1, 0)
        timing.begin(current, 1, 1)
        timing.sent(current, 1, 2, 1)
        timing.begin(other, 1, 1)
        timing.sent(other, 1, 2, 1)
        timing.flow(current, 0, 1.1)
        timing.decision(current, 1.1, 1.2)
        timing.reply(old, 2, 1.1, True)
        timing.reply(current, 3, 1.1, True)
        timing.reply(other, 2, 1.1, True)
        timing.flow(current, 1, 1.3)
        timing.decision(current, 1.3, 1.4)
        timing.decision(current, 1.3, 1.6)
        timing.reply(current, 2, 1.5, True)
        state = timing.summary()
        self.assertEqual((state["unmeasured"], state["pending"], state["late"], state["ready"]), (1, 1, 1, 0))
        self.assertEqual(state["last"]["cutoff_ms"], 400)
