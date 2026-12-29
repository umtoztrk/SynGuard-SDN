"""Only a switch with a local host needs extra ingress corroboration."""
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
from unittest.mock import Mock

from test_controller import ControllerTest, FakeSwitch


class LocalPolls(ControllerTest):
    def configure(self, mode="block", default="unknown"):
        policy = {"other_ports": default, "switches": {
            "1": {"1": "switch", "2": "host", "3": "host"},
            "2": {"1": "switch", "2": "router", "3": "shared"}}}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "policy.json"
            path.write_text(json.dumps(policy), encoding="utf-8")
            self.start(MITIGATION=mode, NETWORK_POLICY=str(path))
        self.transit = self.connect(FakeSwitch(2))
        self.unknown = self.connect(FakeSwitch(3))

    def sizes(self, switch):
        switch.sent.clear()
        self.controller._request_stats(switch)
        for message in switch.sent:
            if message.xid is None:
                switch.set_xid(message)
            message.serialize()
        return [len(message.buf) for message in switch.sent]

    def test_only_one_port_request_for_two_host_ports_and_none_elsewhere(self):
        self.configure()
        c = self.controller
        self.assertEqual(self.sizes(self.switch), [56, 24])
        self.assertEqual(self.sizes(self.transit), [56])
        self.assertEqual(self.sizes(self.unknown), [56])
        self.assertEqual(set(c.port_polls), {1})
        self.assertEqual(set(c.poll_timing.active), {1})
        self.assertEqual(c.poll_timing.total, 1)

    def test_telemetry_still_samples_every_switch_without_creating_extra_timing_rounds(self):
        self.configure()
        c = self.controller
        c.telemetry = SimpleNamespace(asks_for_more=True, ports=Mock())
        for switch in (self.switch, self.transit, self.unknown):
            self.assertEqual(self.sizes(switch), [56, 24])
            msg = SimpleNamespace(datapath=switch, xid=switch.sent[-1].xid, flags=0,
                                  body=[SimpleNamespace(port_no=1, rx_packets=42)], buf=b"sample")
            c._port_stats_reply_handler(SimpleNamespace(msg=msg))
        self.assertEqual(c.telemetry.ports.call_count, 3)
        self.assertEqual(set(c.port_samples), {1})
        self.assertEqual(c.poll_timing.total, 1)

    def test_default_hosts_are_eligible_but_monitoring_never_adds_requests(self):
        self.configure(default="host")
        self.assertEqual(self.sizes(self.unknown), [56, 24])
        self.configure(mode="monitor", default="host")
        self.assertEqual(self.sizes(self.switch), [56])
        self.assertEqual(self.sizes(self.unknown), [56])
        self.controller.telemetry = SimpleNamespace(asks_for_more=True)
        self.assertEqual(self.sizes(self.transit), [56, 24])
        self.assertEqual(self.controller.poll_timing.total, 0)

    def test_reconnection_keeps_policy_and_does_not_reuse_old_samples(self):
        self.configure()
        c = self.controller
        for switch in (self.switch, self.transit):
            self.sizes(switch)
            self.disconnect(switch)
            new = self.connect(FakeSwitch(switch.id))
            self.assertEqual(self.sizes(new), [56, 24] if new.id == 1 else [56])
            c._port_stats_reply_handler(SimpleNamespace(msg=SimpleNamespace(datapath=switch)))
            self.assertNotIn(new.id, c.port_samples)
        self.assertEqual(set(c.port_polls), {1})
        self.assertEqual(set(c.poll_timing.active), {1})
