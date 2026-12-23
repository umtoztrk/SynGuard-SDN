"""The network policy: what it says, and that a mistake in it is not silently ignored."""
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))

from network_policy import PolicyError, load_policy


class PolicyTest(unittest.TestCase):
    def load(self, data):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "lab.json"
            path.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")
            return load_policy(path)

    def test_without_a_file_nothing_is_known(self):
        policy = load_policy(None)
        self.assertEqual((policy.port(1, 1).kind, policy.knows_ports, policy.source), ("unknown", False, None))
        self.assertIsNone(policy.service("10.0.0.1", "10.0.0.2", 6))

    def test_the_policy_of_the_start_script_fits_its_network(self):
        """A tree with three levels: port 3 leads up, ports 1 and 2 lead down."""
        policy = load_policy(ROOT / "policies" / "start-topology.json")
        kinds = {switch: [policy.port(switch, port).kind for port in (1, 2, 3)] for switch in range(1, 8)}
        middle, edge = ["switch"] * 3, ["host", "host", "switch"]
        self.assertEqual(kinds, {1: ["switch", "switch", "unknown"], 2: middle, 3: edge, 4: edge, 5: middle, 6: edge, 7: edge})
        script = (ROOT / "start.sh").read_text(encoding="utf-8")
        self.assertIn("policies/start-topology.json", script)
        self.assertIn("--topo tree,depth=3,fanout=2", script)

    def test_ports_with_details(self):
        policy = self.load({"switches": {"18446744073709551615": {
            "1": {"type": "host", "macs": ["00:00:00:00:00:AA"]}, "2": {"type": "host", "cards": 3}, "3": {"type": "router", "new_conversations": 9000}}},
            "other_ports": "shared", "max_rules_per_switch": 500})
        switch = 2 ** 64 - 1
        self.assertEqual((policy.port(switch, 1).macs, policy.port(switch, 1).cards, policy.port(switch, 2).cards), ({"00:00:00:00:00:aa"}, 1, 3))
        self.assertEqual((policy.port(switch, 3).new_conversations, policy.port(switch, 9).kind, policy.port(5, 1).kind), (9000, "shared", "shared"))
        self.assertEqual((policy.max_rules, policy.source, policy.knows_ports), (500, "lab.json", True))

    def test_a_device_with_several_network_cards(self):
        policy = self.load({"switches": {"1": {"1": {"type": "host", "device": "server"}, "2": {"type": "host", "device": "server"}, "3": "host"}}})
        self.assertEqual([policy.port(1, n).device for n in (1, 2, 3)], ["server", "server", ""])
        for wrong in ({"type": "host", "device": 5}, {"type": "host", "device": "x" * 41}, {"type": "router", "device": "server"}):
            with self.assertRaises(PolicyError):
                self.load({"switches": {"1": {"1": wrong}}})

    def test_services_count_in_both_directions(self):
        policy = self.load({"services": [{"name": "dns", "address": "10.0.0.53", "protocol": "udp", "clients": "10.0.1.0/24", "max_packets_per_second": 5}]})
        for source, target, protocol, expected in (("10.0.1.7", "10.0.0.53", 17, "dns"), ("10.0.0.53", "10.0.1.7", 17, "dns"),
                                                   ("10.0.1.7", "10.0.0.53", 6, None), ("10.0.2.7", "10.0.0.53", 17, None), ("10.0.1.7", "10.0.1.8", 17, None)):
            service = policy.service(source, target, protocol)
            self.assertEqual(service and service.name, expected, (source, target, protocol))

    def test_mistakes_stop_the_start(self):
        service = {"address": "10.0.0.2", "protocol": "udp", "max_packets_per_second": 5}
        for data in ("", "[]", "{", {"switch": {}}, {"switches": []}, {"switches": {"s1": {}}}, {"switches": {"1": {"eth0": "host"}}},
                     {"switches": {"1": {"1": "hosts"}}}, {"switches": {"1": {"1": {"cards": 2}}}}, {"switches": {"1": {"1": {"type": "host", "cards": 0}}}},
                     {"switches": {"1": {"1": {"type": "host", "card": 2}}}}, {"switches": {"1": {"1": {"type": "host", "macs": "aa"}}}},
                     {"switches": {"1": {"1": {"type": "host", "macs": ["00:00:00:00:00"]}}}}, {"switches": {"1": {"1": {"type": "switch", "macs": ["00:00:00:00:00:01"]}}}},
                     {"switches": {"1": {"1": {"type": "router", "cards": 2}}}}, {"switches": {"1": {p: {"type": "host", "macs": ["00:00:00:00:00:01"]} for p in "12"}}},
                     {"max_rules_per_switch": 5}, {"max_rules_per_switch": True}, {"max_rules_per_switch": "many"}, {"services": {}},
                     {"services": [{**service, "address": "::1"}]}, {"services": [{**service, "protocol": "sctp"}]}, {"services": [{**service, "port": 53}]},
                     {"services": [{**service, "max_packets_per_second": None}]}, {"services": [{**service, "clients": "10.0.0.1/8"}]}, {"services": [{**service, "name": "a\nb"}]}):
            with self.subTest(data=data), self.assertRaises(PolicyError):
                self.load(data)
        with self.assertRaises(PolicyError):
            load_policy(os.path.join(tempfile.gettempdir(), "no-such-policy.json"))


if __name__ == "__main__":
    unittest.main()
