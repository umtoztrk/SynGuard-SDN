"""Tests the decisions and the input checks of the XGBoost service with the real model."""
import asyncio
import os
import sys
import unittest
from unittest import mock

from pydantic import ValidationError

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)
os.chdir(ROOT)  # the service loads its model from the current directory
os.environ["SERVICE_API_KEY"] = "only-for-tests"

import api_server_xgboost as service


def payload(packets_per_second, packet_size, src_ip="10.0.0.4"):
    return service.Payload(flow_id="test", src_ip=src_ip, dst_ip="10.0.0.2", features={
        "Flow_Pkts_per_s": packets_per_second,
        "Flow_Byts_per_s": packets_per_second * packet_size,
        "Pkt_Size_Avg": packet_size,
        "Flow_IAT_Mean": 1 / packets_per_second if packets_per_second else 0,
    })


class Decisions(unittest.TestCase):
    def decide(self, *args):
        with mock.patch.object(service, "send_to_dashboard") as dashboard, mock.patch("builtins.print"):
            action = asyncio.run(service.predict(payload(*args)))["action"]
            for _ in range(100):
                if dashboard.called:
                    break
                __import__("time").sleep(0.01)
            self.sent = dashboard.call_args.args
        return action

    def test_normal_traffic_is_allowed(self):
        for rate, size in ((12, 720), (100, 300), (2000, 35000), (21000, 33000)):
            self.assertEqual(self.decide(rate, size), "allow", (rate, size))

    def test_floods_are_blocked_whatever_the_packets_contain(self):
        for rate, size in ((45000, 54), (79000, 54), (144000, 74), (104000, 1042)):
            self.assertEqual(self.decide(rate, size), "drop", (rate, size))

    def test_a_few_empty_packets_are_not_a_flood(self):
        for rate in (0.1, 0.33, 0.5, 0.9, 5):
            self.assertEqual(self.decide(rate, 54), "allow", rate)

    def test_the_dashboard_gets_the_measured_values(self):
        self.decide(45000, 54)
        ip, status, probability, milliseconds, rate = self.sent
        self.assertEqual((ip, status, rate), ("10.0.0.4", "DDoS (DROP)", 45000))
        self.assertTrue(0.5 <= probability <= 1 and milliseconds > 0)


class InputChecks(unittest.TestCase):
    def test_only_ipv4_addresses_are_accepted(self):
        for address in ("not-an-ip", "fe80::1", "fe80::1%\x1b[31mtext", "10.0.0.4\n", ""):
            with self.assertRaises(ValidationError, msg=repr(address)):
                payload(1, 100, src_ip=address)

    def test_every_measurement_must_be_finite_and_not_negative(self):
        good = {"Flow_Pkts_per_s": 1, "Flow_Byts_per_s": 1, "Pkt_Size_Avg": 1, "Flow_IAT_Mean": 1}
        service.FeatureSet(**good)
        for name in good:
            for value in (-1, float("nan"), float("inf")):
                with self.assertRaises(ValidationError, msg=(name, value)):
                    service.FeatureSet(**{**good, name: value})


if __name__ == "__main__":
    unittest.main()
