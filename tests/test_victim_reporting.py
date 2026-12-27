"""Offline checks for attribution on described ports. Only a fake switch is involved."""
import json
from pathlib import Path
import tempfile
from unittest.mock import patch

from test_controller import BLOCK_PRIORITY, ControllerTest, flow


class PairedICMP(ControllerTest):
    def setUp(self):
        super().setUp()
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "policy.json"
            path.write_text(json.dumps({"switches": {"1": {"2": "host", "4": "host"}}}))
            self.start(MITIGATION="monitor", NETWORK_POLICY=str(path))
        self.at(0)
        self.packet_in(self.switch, src=2, dst=4, protocol=1)
        self.packet_in(self.switch, src=4, dst=2, protocol=1)
        self.decision = lambda f: "drop" if f["features"]["Flow_Pkts_per_s"] > 16500 else "allow"

    def observe(self, step, sent, returned, size=74, reverse_first=False):
        self.at(step)
        pair = [flow(sent, step, src=2, dst=4, size=74, protocol=1),
                flow(returned, step, src=4, dst=2, size=size, protocol=1)]
        self.answer(self.switch, *(pair[::-1] if reverse_first else pair))
        self.sent_events()
        return {e["src_ip"]: (e["kind"], e["block"]) for e in self.reports[-1]["events"]}

    def test_the_responder_stays_a_reply_beyond_the_short_grace_period(self):
        # Equal rates, then a few replies counted one interval later as in pilot 109.
        for step in range(1, 30):
            # The final sample is below threshold, but the previous sample still
            # gives rise to a suspicion in both directions.
            count = step * 20000 - (4500 if step == 29 else 0)
            shown = self.observe(step, count, count - (13 if step == 6 else 0), reverse_first=step % 2 == 0)
            self.assertEqual(shown, {"10.0.0.2": ("flood", "monitor"), "10.0.0.4": ("reply", "none")}, step)

    def test_reverse_traffic_is_judged_again_when_the_opener_stops(self):
        for step in range(1, 5):
            self.observe(step, step * 20000, step * 20000)
        self.assertEqual(self.observe(5, 80000, 100000)["10.0.0.4"], ("flood", "monitor"))

    def test_no_direction_is_exempt_without_a_known_opener(self):
        self.controller.openers.clear()
        for step in range(1, 5):
            shown = self.observe(step, step * 20000, step * 20000)
        self.assertEqual(shown, {"10.0.0.2": ("flood", "monitor"), "10.0.0.4": ("flood", "monitor")})

    def test_no_exemption_if_the_opener_is_allowed(self):
        self.decision = lambda f: "drop" if f["src_ip"] == "10.0.0.4" else "allow"
        with patch.object(self.controller, "_suspicion", return_value=(0, False)):
            for step in range(1, 5):
                shown = self.observe(step, step * 20000, step * 20000)
        self.assertEqual(shown, {"10.0.0.4": ("flood", "monitor")})

    def test_suspicion_caused_by_the_alarm_cannot_cancel_that_alarm(self):
        self.decision = lambda f: "drop" if f["src_ip"] == "10.0.0.4" else "allow"
        for step in range(1, 6):
            shown = self.observe(step, step * 20000, step * 20000, reverse_first=step % 2 == 0)
        self.assertEqual(shown["10.0.0.4"], ("flood", "monitor"))

    def test_past_opener_alarm_cannot_cancel_a_new_direct_alarm(self):
        for step in range(1, 5):
            self.observe(step, step * 20000, step * 20000)
        self.decision = lambda f: "drop" if f["src_ip"] == "10.0.0.4" else "allow"
        shown = self.observe(5, 100000, 100000)
        self.assertEqual(shown["10.0.0.4"], ("flood", "monitor"))

    def test_a_previous_connection_cannot_confirm_a_residual_suspicion(self):
        for step in range(1, 5):
            self.observe(step, step * 20000, step * 20000)
        _, pairs, when = self.controller.icmp_replies[1]
        self.controller.icmp_replies[1] = (object(), pairs, when)
        shown = self.observe(5, 95500, 95500)
        self.assertEqual(shown["10.0.0.4"], ("flood", "monitor"))

    def test_stale_confirmation_cannot_clear_a_residual_suspicion(self):
        for step in range(1, 5):
            self.observe(step, step * 20000, step * 20000)
        connection, pairs, when = self.controller.icmp_replies[1]
        self.controller.icmp_replies[1] = (connection, pairs, when - self.controller.window)
        shown = self.observe(5, 95500, 95500)
        self.assertEqual(shown["10.0.0.4"], ("flood", "monitor"))

    def test_only_the_opener_gets_a_block_rule(self):
        self.controller.monitor_only = False
        for step in range(1, 6):
            self.observe(step, step * 20000, step * 20000, reverse_first=True)
            self.confirm(self.switch)
        self.assertEqual({rule.match["in_port"] for rule in self.switch.rules(BLOCK_PRIORITY)}, {2})

    def test_equal_counts_with_different_sizes_do_not_establish_an_echo(self):
        for step in range(1, 5):
            shown = self.observe(step, step * 20000, step * 20000, size=100)
        self.assertEqual(shown["10.0.0.4"], ("flood", "monitor"))

    def test_a_faster_return_stream_is_not_treated_as_echo_replies(self):
        for step in range(1, 5):
            shown = self.observe(step, step * 20000, step * 30000)
        self.assertEqual(shown["10.0.0.4"], ("flood", "monitor"))
