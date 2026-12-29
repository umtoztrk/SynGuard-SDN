"""Advisory observations use fake counters only. No actual packets are sent."""
from test_controller import BLOCK_PRIORITY, ControllerTest, FakeSwitch, flow
import test_live_consistency


class BurstCandidate(ControllerTest):
    configure = test_live_consistency.LiveConsistency.configure

    def run_rates(self, rates, mode="block", protocol=6, size=54):
        self.configure(mode)
        count = 0
        for step, rate in enumerate(rates, 1):
            self.at(step)
            count += rate
            replies = [flow(count // 2, step, src=3, dst=7)] if size > 1000 else []
            self.answer(self.switch, flow(count, step, src=7, dst=3, size=size, protocol=protocol), *replies)
        return self.sent_events()

    def test_split_rise_reports_only_an_unconfirmed_observation(self):
        for mode in ("monitor", "block"):
            for protocol in (6, 17):
                events = self.run_rates([100]*3 + [9100, 9100], mode, protocol)
                # Two seconds of small UDP packets without an answer are a possible slow flood as well, see test_slow_flood_warning.py
                self.assertEqual([e["kind"] for e in events[1:]], ["slow_flood"] if protocol == 17 else [])
                event = events[0]
                self.assertEqual((event["kind"], event["block"]), ("burst_candidate", "none"))
                self.assertIn("switch 1, port 7", event["reason"])
                self.assertIsNone(event["probability"])
                self.assertIsNone(event["src_ip"])
                self.assertFalse(self.switch.rules(BLOCK_PRIORITY))
                self.assertFalse(self.controller.rules)

    def test_steady_load_low_rise_and_bulk_transfer_are_quiet(self):
        for rates in ([9100]*6, [100]*3 + [6000, 6100], [100]*3 + [12000, 100]):
            self.assertFalse(self.run_rates(rates))
        self.assertFalse(self.run_rates([100]*3 + [9100, 9100], size=1200))

    def test_measured_silence_can_precede_a_split_rise(self):
        for rates in ([100, 100, 0, 9100, 9100], [0, 0, 0, 9100, 9100]):
            with self.subTest(rates=rates):
                [event] = self.run_rates(rates)
                self.assertEqual((event["kind"], event["block"]), ("burst_candidate", "none"))
                self.assertIn("after 0.", event["reason"])
                self.assertFalse(self.switch.rules(BLOCK_PRIORITY))

    def test_absent_or_restarted_rules_are_not_measured_silence(self):
        for change in ("missing", "reset", "reconnect", "timer", "inconsistent"):
            with self.subTest(change=change):
                self.assertFalse(self.run_rates([100, 100]))
                self.at(3)
                quiet = flow(0 if change == "reset" else 200, 1 if change == "timer" else 3, src=7, dst=3)
                if change == "inconsistent":
                    quiet.byte_count += 1
                self.answer(self.switch, *([] if change == "missing" else [quiet]))
                if change == "reconnect":
                    self.switch = self.connect(FakeSwitch(1))
                for step in (4, 5):
                    self.at(step)
                    self.answer(self.switch, flow(quiet.packet_count + (step-3)*9100, step, src=7, dst=3))
                self.assertFalse(self.sent_events())

    def test_no_merge_across_gaps_counter_resets_or_reconnects(self):
        for change in ("gap", "reset", "reconnect", "destination"):
            self.assertFalse(self.run_rates([100]*3 + [9100]))
            if change == "reconnect":
                self.switch = self.connect(FakeSwitch(1))
            end = 6 if change == "gap" else 5
            self.at(end)
            self.answer(self.switch, flow(9100 if change == "reset" else 18500, end,
                                         src=7, dst=2 if change == "destination" else 3))
            self.assertFalse(self.sent_events())

    def test_single_observation_per_port_does_not_suppress_a_later_alarm(self):
        events = self.run_rates([100]*3 + [9100, 9100, 100, 9100, 9100, 18000])
        self.assertCountEqual([(e["kind"], e["block"]) for e in events],
                              [("burst_candidate", "none"), ("flood", "pending")])
        self.assertEqual(len(self.switch.rules(BLOCK_PRIORITY)), 1)
