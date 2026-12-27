"""End-to-end regressions for early scoring and round-scoped counter matching."""
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import described
import test_live_consistency as fixture
from test_controller import flow


def background(count):
    rows = []
    for i in range(count):
        row = flow(20, 1, src=5, size=900)
        row.match.update(ipv4_dst=f"10.100.{i // 250}.{1 + i % 250}",
                         eth_dst=f"02:00:01:00:{i // 256:02x}:{i % 256:02x}")
        rows.append(row)
    return rows


class EarlyCounters(unittest.TestCase):
    def setUp(self):
        self.test = fixture.LiveConsistency()
        self.addCleanup(self.test.doCleanups)
        self.test.setUp()

    def replay(self, count=500, failure=0, priority=True, **sample):
        t = self.test
        t.configure()
        t.warm()
        c = t.controller
        if not priority:
            c._priority_count = lambda *_: 0
        batches = []
        original = c.ai_session.post

        def score(*args, **kwargs):
            batches.append(kwargs["json"]["flows"])
            if len(batches) == failure:
                return SimpleNamespace(status_code=200, json=lambda: {"decisions": []})
            return original(*args, **kwargs)

        c.ai_session.post = score
        [event] = t.sample(4, 57975, sample.pop("received", 54479), witness=1843, additional=background(count), **sample)
        return batches, event

    def test_same_inputs_order_and_alarm_with_one_extra_call(self):
        bulk, previous = self.replay(priority=False)
        early, event = self.replay()
        self.assertEqual([len(batch) for batch in early], [32, 470])
        self.assertEqual(sum(early, []), sum(bulk, []))
        self.assertEqual((previous["block"], event["block"]), ("none", "none"))
        self.assertTrue(self.test.controller.ai_works)

    def test_boundary_and_failure_do_not_retry_bad_batch(self):
        batches, _ = self.replay(126)
        self.assertEqual(len(batches), 1)
        batches, event = self.replay(127, failure=1)
        self.assertEqual([len(b) for b in batches], [32])
        self.assertEqual(event["block"], "pending")
        self.assertFalse(self.test.controller.ai_works)
        batches, event = self.replay(failure=2)
        self.assertEqual(len(batches), 2)
        self.assertEqual(event["block"], "none")
        self.assertFalse(self.test.controller.ai_works)

    def test_early_batch_never_exempts_real_or_unconfirmed_traffic(self):
        for change in (dict(received=57975), dict(order="missing"), dict(order="after"),
                       dict(xid_offset=-1), dict(flags=1), dict(skew=.06)):
            batches, event = self.replay(**change)
            self.assertEqual(len(batches[0]), 32)
            self.assertEqual(event["block"], "pending", change)

    def test_candidate_at_32_but_not_33_splits_the_batch(self):
        t = self.test
        t.warm()
        normal = SimpleNamespace(is_small=False)
        eligible = SimpleNamespace(is_small=True, key=(0, 0, 0, 0, 6), port=7, rate=17175)
        for position, expected in ((32, 32), (33, 0)):
            flows = [normal] * 129
            flows[position-1] = eligible
            self.assertEqual(t.controller._priority_count(t.switch, flows), expected)

    def test_new_poll_between_snapshot_and_return(self):
        t = self.test
        t.warm()
        c = t.controller
        snapshot = c._decision_snapshot

        def renew(*args):
            samples = snapshot(*args)
            self.assertEqual(len(samples), 4)
            c._request_stats(t.switch)
            return samples

        c._decision_snapshot = renew
        [event] = t.sample(4, 57975, 54479, witness=1843)
        self.assertEqual(event["block"], "pending")

    def test_expiry_or_new_request_while_checking_witness(self):
        t = self.test
        original = described.suspect_ports
        for replace in (False, True):
            t.configure()
            t.warm()

            def change(*args):
                matched = original(*args)
                self.assertIn(7, matched)
                if replace:
                    t.controller._request_stats(t.switch)
                else:
                    t.at(4.051)
                return matched

            with patch.object(described, "suspect_ports", change):
                [event] = t.sample(4, 57975, 54479, witness=1843)
            self.assertEqual(event["block"], "pending")
            self.assertFalse(t.controller.deferred_at)

    def test_stale_decision_keeps_only_diagnostic_pair(self):
        t = self.test
        t.warm()
        c = t.controller
        post = c.ai_session.post

        def delayed(*args, **kwargs):
            response = post(*args, **kwargs)
            t.at(4.080)
            return response

        c.ai_session.post = delayed
        [event] = t.sample(4, 57975, 54479, witness=1843)
        last = c.poll_timing.last
        self.assertEqual((last["paired_ms"], last["outcome"], event["block"]), (1, "stale", "pending"))
