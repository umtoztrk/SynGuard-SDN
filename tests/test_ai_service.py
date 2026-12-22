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
TEST_KEY = "c" * 48
with mock.patch.dict(os.environ, SERVICE_API_KEY="s" * 48, CONTROLLER_API_KEY=TEST_KEY):
    import api_server_xgboost as service


def payload(packets_per_second, packet_size, src_ip="10.0.0.4"):
    return service.Payload(flow_id="test", src_ip=src_ip, dst_ip="10.0.0.2", features={
        "Flow_Pkts_per_s": packets_per_second,
        "Flow_Byts_per_s": packets_per_second * packet_size,
        "Pkt_Size_Avg": packet_size,
        "Flow_IAT_Mean": 1 / packets_per_second if packets_per_second else 0,
    })


class InferenceAuth(unittest.IsolatedAsyncioTestCase):
    async def request(self, keys):
        # Exercise FastAPI's actual middleware stack without opening a port.
        scope = {
            "type": "http", "asgi": {"spec_version": "2.4"}, "method": "POST",
            "path": "/predict", "query_string": b"", "http_version": "1.1",
            "headers": [(b"content-type", b"application/json")] +
                       [(b"x-controller-key", key.encode()) for key in keys],
        }
        body = payload(12, 720).model_dump_json().encode()
        receive = mock.AsyncMock(return_value={"type": "http.request", "body": body})
        send = mock.AsyncMock()
        await service.app(scope, receive, send)
        return send.await_args_list[0].args[0]["status"], receive.await_count

    async def test_authentication_precedes_body_parsing(self):
        with mock.patch.object(service.model, "predict") as predict:
            for keys in ([], ["wrong"], ["s" * 48], [TEST_KEY, TEST_KEY]):
                self.assertEqual(await self.request(keys), (401, 0))
            predict.assert_not_called()

    async def test_controller_can_request_a_prediction(self):
        with mock.patch.object(service, "send_to_dashboard"), mock.patch("builtins.print"):
            status, _ = await self.request([TEST_KEY])
            self.assertEqual(status, 200)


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
