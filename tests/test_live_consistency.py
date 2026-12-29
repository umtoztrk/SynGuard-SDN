"""Live decision path driven by in-memory OpenFlow summaries only."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from test_controller import BLOCK_PRIORITY, ControllerTest, FakeSwitch, flow, switch_rules


class LiveConsistency(ControllerTest):
    def setUp(self):
        super().setUp()
        self.configure()

    def configure(self, mode="block"):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "policy.json"
            path.write_text(json.dumps({"switches": {"1": {"6": "host", "7": "host", "5": "host"}}}))
            self.start(MITIGATION=mode, NETWORK_POLICY=str(path))
        self.decision = lambda f: "drop" if f["features"]["Flow_Pkts_per_s"] > 16500 else "allow"

    def sample(self, step, counted, received, *, witness=1500, order="during", additional=(), skew=0.001,
               age=None, dst=3, xid_offset=0, flags=0):
        self.at(step)
        c, dp = self.controller, self.switch
        c._request_stats(dp)
        body = [SimpleNamespace(port_no=6, rx_packets=step * 1500), SimpleNamespace(port_no=7, rx_packets=received)]

        def reply():
            self.at(step + skew)
            msg = SimpleNamespace(datapath=dp, body=body, xid=c.port_polls[dp.id][0] + xid_offset, flags=flags)
            c._port_stats_reply_handler(SimpleNamespace(msg=msg))

        if order == "before":
            reply()
            self.at(step + skew + .001)
        self.answer(dp, flow(counted, step if age is None else age, src=7, dst=dst),
                    flow((step-1)*1500 + witness, step, src=6, dst=3),
                    *additional, evaluate=False)
        request = c.ai_session.post

        def predict(*args, **kwargs):
            if order == "during" and dp.id in c.port_polls:
                reply()
            return request(*args, **kwargs)

        c.ai_session.post = predict
        c._evaluate_next()
        c.ai_session.post = request
        if order == "after":
            reply()
        return self.sent_events()

    def warm(self):
        for step in (1, 2, 3):
            self.sample(step, step * 13600, step * 13600)

    def test_both_recorded_109_shifts_keep_the_alarm_without_a_block(self):
        for order in ("before", "during"):
            for high, inbound, other in [(17175, 13679, 1843), (19813, 13687, 2148)]:
                self.configure()
                self.warm()
                [alarm] = self.sample(4, 40800 + high, 40800 + inbound, witness=other, order=order)
                self.assertEqual((alarm["block"], alarm["packets_per_second"]), ("none", high))
                self.assertIn("counter skew", alarm["reason"])
                self.assertFalse(self.switch.rules(BLOCK_PRIORITY))
                self.assertFalse(self.controller.rules)
                self.assertFalse(self.controller.caught)

    def test_next_positive_measurement_cannot_be_deferred_again(self):
        self.warm()
        self.sample(4, 57800, 54400, witness=1900)
        events = self.sample(5, 74800, 68000, witness=2300)
        self.assertEqual({e["block"] for e in events}, {"none", "pending"})
        self.assertEqual(len(self.switch.rules(BLOCK_PRIORITY)), 1)

    def test_deferred_flow_cannot_trigger_a_second_block_via_group(self):
        self.warm()
        extra = flow(100, 1, src=7, dst=3, protocol=17)
        events = self.sample(4, 57800, 54400, witness=1900, additional=[extra])
        self.assertEqual([e["block"] for e in events], ["none"])
        self.assertIs(events[0]["counter_deferred"], True)
        self.assertFalse(self.controller.rules)

    def test_remaining_members_are_rescored_without_the_deferred_flow(self):
        for rate, expected in [(8000, 0), (9000, 2)]:
            self.configure()
            self.warm()
            extra = [flow(rate, 1, src=7, dst=3, protocol=p) for p in (1, 17)]
            events = self.sample(4, 57800, 54400, witness=1900, additional=extra)
            self.assertEqual(self.rates[-1], 2 * rate)
            self.assertEqual(sum(e.get("counter_deferred", False) for e in events), 1)
            rules = self.switch.rules(BLOCK_PRIORITY)
            self.assertEqual(len(rules), expected)
            self.assertTrue(all(rule.match["ip_proto"] != 6 for rule in rules))

    def test_independent_syn_count_still_triggers_its_own_rule(self):
        self.warm()
        flags = SimpleNamespace(cookie=switch_rules.COUNT_COOKIE, match={"in_port": 7, "tcp_flags": switch_rules.SYN},
                                packet_count=13000, byte_count=13000 * 54, duration_sec=1, duration_nsec=0)
        events = self.sample(4, 57800, 54400, witness=1900, additional=[flags])
        independent = [e for e in events if e["block"] == "pending"]
        self.assertEqual(len(independent), 1)
        self.assertIn("TCP connection attempts", independent[0]["reason"])
        self.assertNotIn("counter_deferred", independent[0])

    def test_real_short_event_or_inconclusive_evidence_keeps_the_block(self):
        for change in [dict(received=57800), dict(witness=1500), dict(order="after"), dict(order="missing"),
                       dict(skew=.15), dict(counted=100000), dict(xid_offset=-1), dict(flags=1),
                       dict(age=1, counted=17000), dict(age=1, counted=17000, dst=2)]:
            self.configure()
            self.warm()
            [alarm] = self.sample(4, **(dict(counted=57800, received=54400, witness=1900) | change))
            self.assertEqual(alarm["block"], "pending", change)
            self.assertTrue(self.switch.rules(BLOCK_PRIORITY), change)

    def test_only_four_complete_samples_retained(self):
        for step in range(1, 9):
            self.sample(step, step * 13600, step * 13600)
        self.assertEqual(len(self.controller.port_samples[1]), 4)
        self.assertFalse(self.controller.port_polls)

    def test_other_port_is_not_exempt(self):
        self.warm()
        extra = flow(20000, 1, src=5, dst=3)
        events = self.sample(4, 57800, 54400, witness=1900, additional=[extra])
        self.assertEqual({e["src_ip"]: e["block"] for e in events}, {"10.0.0.7": "none", "10.0.0.5": "pending"})
        self.assertEqual([rule.match["in_port"] for rule in self.switch.rules(BLOCK_PRIORITY)], [5])

    def test_reconnect_forgets_samples_and_rejects_the_old_connection(self):
        self.warm()
        old = self.switch
        self.switch = self.connect(FakeSwitch(1))
        self.assertFalse(self.controller.port_samples)
        self.controller._port_stats_reply_handler(SimpleNamespace(msg=SimpleNamespace(datapath=old)))
        self.assertFalse(self.controller.port_samples)

    def test_monitor_keeps_its_original_alarm_and_does_not_add_polls(self):
        self.configure("monitor")
        [event] = self.sample(1, 17175, 13679, order="missing")
        self.assertEqual((event["reason"], event["block"]), ("Model", "monitor"))
        self.assertFalse(self.controller.port_polls)
