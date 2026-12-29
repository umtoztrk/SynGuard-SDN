"""The controller warns of slow UDP floods. It must do nothing else about them. Only counters in the memory, no packets."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import mock

from test_controller import BLOCK_PRIORITY, ControllerTest, FakeSwitch, flow

UDP, ICMP = 17, 1


class SlowFloodWarning(ControllerTest):
    def configure(self, mode="block", kind="host", target="host", **policy):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "policy.json"
            path.write_text(json.dumps({"switches": {"1": {"3": target, "6": "host", "7": kind}}, **policy}))
            self.start(MITIGATION=mode, NETWORK_POLICY=str(path))
        self.decision = lambda f: "drop" if f["features"]["Flow_Pkts_per_s"] > 16500 else "allow"

    def second(self, step, *rates, size=100, back=0, icmp=0, **more):
        """rates: packets per second of h7 to h3, or of several senders behind its port."""
        self.at(step)
        flows = [flow(rate * step, step, src=src, dst=3, port=7, protocol=UDP, size=size, **more) for src, rate in zip((7, 4, 5), rates)]
        flows += [flow(back * step, step, src=3, dst=7, protocol=UDP, size=size)] if back else []
        flows += [flow(icmp * step, step, src=3, dst=7, protocol=ICMP)] if icmp else []
        self.answer(self.switch, *flows)

    def warnings(self):
        return [event for event in self.sent_events() if event["kind"] == "slow_flood"]

    def test_it_names_the_sender_and_the_target_and_does_nothing(self):
        for mode in ("block", "monitor"):
            with self.subTest(mode=mode):
                self.configure(mode)
                self.second(1, 5000)
                self.assertFalse(self.warnings(), "One measurement can be wrong")
                for step in range(2, 8):
                    self.second(step, 5000)
                [event] = self.sent_events()
                self.assertEqual((event["kind"], event["block"], event["probability"]), ("slow_flood", "none", None))
                self.assertEqual((event["src_ip"], event["src_mac"], event["dst_ip"]), ("10.0.0.7", "00:00:00:00:00:07", "10.0.0.3"))
                self.assertEqual((event["packets_per_second"], event["switches"]), (5000, ["1"]))
                self.assertIn("switch 1, port 7: 5000 packets/s, small and not answered. Only a warning, nothing is blocked.", event["reason"])
                self.assertFalse(self.switch.rules(BLOCK_PRIORITY))
                for notes in (self.controller.rules, self.controller.floods, self.controller.caught, self.controller.blocks, self.controller.attackers):
                    self.assertFalse(notes)

    def test_the_switch_gets_the_same_messages_with_and_without_it(self):
        """Slow floods, a fast one, and honest traffic in between."""
        def run(is_on):
            self.configure()
            self.switch = self.connect(FakeSwitch(1))
            if not is_on:
                self.controller.slow_floods = mock.Mock(add=lambda now, windows: [])
            before, count = len(self.switch.sent), 0
            for step in range(1, 25):
                count += 5000 if step < 10 else 20000 if step < 14 else 300
                self.at(step)
                self.answer(self.switch, flow(count, step, src=7, dst=3, protocol=UDP), flow(900 * step, step, src=6, dst=3, size=1200))
            messages = [(type(m).__name__, getattr(m, "priority", None), str(getattr(m, "match", None))) for m in self.switch.sent[before:]]
            events = [(e["kind"], e["reason"], e["block"], e["src_ip"]) for e in self.sent_events()]
            return messages, events
        (messages, events), (old_messages, old_events) = run(True), run(False)
        self.assertEqual(messages, old_messages)
        self.assertTrue(any(priority == BLOCK_PRIORITY for _, priority, _ in messages), "The fast one is still blocked")
        self.assertEqual([event for event in events if event[0] != "slow_flood"], old_events)
        self.assertEqual(len(events), len(old_events) + 1)

    def test_honest_traffic_is_quiet(self):
        for what, target in (({"size": 1200}, "host"), ({"back": 4900}, "host"), ({"back": 4900}, "switch")):
            self.configure(target=target)  # The answers can come from another switch
            for step in range(1, 20):
                self.second(step, 5000, **what)
            self.assertFalse(self.warnings(), what)

    def test_a_target_that_refuses(self):
        self.configure()
        for step in range(1, 5):
            self.second(step, 1100, size=1157, icmp=2)
        [event] = self.warnings()
        self.assertIn("refused by the target", event["reason"])

    def test_a_fast_video_to_the_same_target_is_not_blamed(self):
        """h4 and h7 are behind one port. h3 refuses the packets of h7, or a few of h4 that have nothing to do with the video of h7."""
        for flood, icmp_to, count in ((1100, 7, 1), (25, 4, 0)):
            with self.subTest(flood=flood):
                self.configure(kind="shared")
                video, other = (4, 7) if flood > 25 else (7, 4)
                for step in range(1, 6):
                    self.at(step)
                    self.answer(self.switch, flow(3000 * step, step, src=video, dst=3, port=7, protocol=UDP, size=1200),
                                flow(flood * step, step, src=other, dst=3, port=7, protocol=UDP, size=1100), flow(2 * step, step, src=3, dst=icmp_to, protocol=ICMP))
                warnings = self.warnings()
                self.assertEqual([(event["src_ip"], event["packets_per_second"]) for event in warnings], [("10.0.0.7", 1100)] * count)

    def test_a_flood_that_is_stopped_already_gets_no_warning(self):
        for mode in ("block", "monitor"):
            self.configure(mode)
            for step in range(1, 6):
                self.second(step, 20000)
            self.assertEqual({event["kind"] for event in self.sent_events()}, {"flood"})

    def test_a_service_of_the_policy_may_be_fast(self):
        service = {"name": "sensors", "address": "10.0.0.3", "protocol": "udp", "max_packets_per_second": 8000}
        for services, count in (([], 1), ([service], 0)):
            self.configure(services=services)
            for step in range(1, 5):
                self.second(step, 5000)
            self.assertEqual(len(self.warnings()), count)

    def test_nobody_is_named_if_many_take_part(self):
        self.configure(kind="router")
        for step in range(1, 5):
            self.second(step, 900, 900, 900)
        [event] = self.warnings()
        self.assertEqual((event["src_ip"], event["src_mac"], event["dst_ip"], event["packets_per_second"]), (None, None, "10.0.0.3", 2700))

    def test_ports_without_a_description_are_not_judged(self):
        """Between two switches, the same packets would be counted again."""
        for kind in ("switch", "unknown"):
            self.configure(kind=kind)
            for step in range(1, 5):
                self.second(step, 5000)
            self.assertFalse(self.warnings(), kind)

    def test_one_warning_per_minute(self):
        self.configure()
        for step in range(1, 60):
            self.second(step, 5000)
        self.assertEqual(len(self.warnings()), 1)
        for step in range(60, 70):
            self.second(step, 5000)
        self.assertEqual(len(self.warnings()), 2)

    def test_it_is_reported_once_and_is_less_important_than_an_attack(self):
        self.configure()
        with mock.patch.object(self.controller, "_report", wraps=self.controller._report) as report:
            for step in range(1, 30):
                self.second(step, 5000)
        self.assertEqual(report.call_count, 1)
        with mock.patch.object(self.controller.unsent, "put") as put:
            self.controller._store_reports()
        [[(_, _, is_important, *_, about)]] = put.call_args.args
        self.assertEqual((is_important, about["kind"]), (False, "slow_flood"), "If the disk is full, attacks are kept longer")


if __name__ == "__main__":
    import unittest
    unittest.main()
