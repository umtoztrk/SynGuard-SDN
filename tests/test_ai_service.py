"""Tests the decisions, the input checks and the way to the dashboard with the real model."""
import asyncio
import importlib
import json
import os
import sys
from types import SimpleNamespace
import unittest
from unittest import mock

import numpy as np
from pydantic import ValidationError
import requests

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path[:0] = [ROOT, os.path.dirname(os.path.abspath(__file__))]
os.chdir(ROOT)  # the service loads its model from the current directory
TEST_KEY = "c" * 48
KEYS = {"SERVICE_API_KEY": "s" * 48, "CONTROLLER_API_KEY": TEST_KEY}
with mock.patch.dict(os.environ, KEYS), mock.patch("builtins.print"):
    import api_server_xgboost as service
    import inference_api


def flow(packets_per_second, packet_size, src_ip="10.0.0.4", flow_id="test"):
    return {"flow_id": flow_id, "src_ip": src_ip, "dst_ip": "10.0.0.2", "features": {
        "Flow_Pkts_per_s": packets_per_second,
        "Flow_Byts_per_s": packets_per_second * packet_size,
        "Pkt_Size_Avg": packet_size,
        "Flow_IAT_Mean": 1 / packets_per_second if packets_per_second else 0,
    }}


def call(app, path, body, keys=(TEST_KEY,), method="POST"):
    """Exercises FastAPI's actual middleware stack without opening a port."""
    async def run():
        scope = {"type": "http", "asgi": {"spec_version": "2.4"}, "method": method, "path": path, "query_string": b"",
                 "http_version": "1.1", "headers": [(b"content-type", b"application/json")] +
                                                   [(b"x-controller-key", key.encode()) for key in keys]}
        receive = mock.AsyncMock(return_value={"type": "http.request", "body": json.dumps(body).encode()})
        send = mock.AsyncMock()
        with mock.patch("builtins.print"):
            await app(scope, receive, send)
        messages = [c.args[0] for c in send.await_args_list]
        return messages[0]["status"], json.loads(b"".join(m.get("body", b"") for m in messages)), receive.await_count
    return asyncio.run(run())


class Health(unittest.TestCase):
    def test_the_health_check_needs_no_key_and_nothing_else_does_without(self):
        self.assertEqual(call(service.app, "/health", {}, keys=(), method="GET")[:2], (200, {"status": "ok"}))
        for method, path in (("POST", "/health"), ("GET", "/health/"), ("GET", "/predict"), ("GET", "/")):
            self.assertEqual(call(service.app, path, {}, keys=(), method=method)[0], 401, (method, path))


class InferenceAuth(unittest.TestCase):
    def test_authentication_precedes_body_parsing(self):
        with mock.patch.object(service.model, "predict_proba") as predict, \
                mock.patch.object(requests.Session, "post") as dashboard:
            for path in ("/predict", "/report"):
                for keys in ([], ["wrong"], ["s" * 48], [TEST_KEY, TEST_KEY]):
                    status, _, received = call(service.app, path, {"flows": [flow(12, 720)], "controller": {}}, keys)
                    self.assertEqual((status, received), (401, 0))
            predict.assert_not_called()
            dashboard.assert_not_called()


class Decisions(unittest.TestCase):
    def decide(self, *flows):
        status, answer, _ = call(service.app, "/predict", {"flows": [flow(*f) for f in flows]})
        self.assertEqual(status, 200)
        return answer["decisions"]

    def test_normal_traffic_is_allowed(self):
        flows = ((12, 720), (100, 300), (2000, 35000), (21000, 33000), (12000, 66), (40000, 1514))
        self.assertEqual([d["action"] for d in self.decide(*flows)], ["allow"] * len(flows))

    def test_floods_are_blocked_whatever_the_packets_contain(self):
        flows = ((45000, 54), (79000, 54), (144000, 74), (104000, 1042))
        self.assertEqual([d["action"] for d in self.decide(*flows)], ["drop"] * len(flows))

    def test_syn_options_or_a_few_large_packets_do_not_hide_a_flood(self):
        # 74 bytes: a SYN packet as every operating system sends it. The others: SYN packets of 54
        # bytes, mixed with 1.2 % and 4.8 % of packets with 1514 bytes.
        flows = ((20000, 74), (49900, 54 + 0.012 * 1460), (49900, 54 + 0.048 * 1460))
        decisions = self.decide(*flows)
        self.assertEqual([(d["action"], d["reason"]) for d in decisions], [("drop", "Model")] * 3)

    def test_a_few_empty_packets_are_not_a_flood(self):
        flows = [(rate, 54) for rate in (0.1, 0.33, 0.5, 0.9, 5)]
        self.assertEqual([d["action"] for d in self.decide(*flows)], ["allow"] * len(flows))

    def test_a_fixed_limit_is_not_shown_as_the_opinion_of_the_model(self):
        model, limit = self.decide((45000, 54), (104000, 1042))
        self.assertGreater(model["probability"], 0.5)
        self.assertEqual(model["reason"], "Model")
        self.assertLess(limit["probability"], 0.5)
        self.assertIn("50000", limit["reason"])

    def test_the_model_decides_like_this_rule(self):
        """The virtual network of the controller tests uses the rule instead of the model. See SG-A1 in ROADMAP.md."""
        from virtual_network import Network
        values = np.random.default_rng(1)
        flows = [(float(rate), float(size)) for rate, size in zip(10 ** values.uniform(0, 5.5, 3000), values.uniform(20, 1600, 3000))]
        flows += [(float(rate), float(size)) for rate, size in zip(values.uniform(16000, 17000, 500), values.uniform(20, 130, 500))]
        same = Network.model(None, {"flows": [flow(*f) for f in flows]}, None, None).json()["decisions"]
        real = [decision for start in range(0, len(flows), 1000) for decision in self.decide(*flows[start:start + 1000])]
        self.assertEqual([d["action"] for d in real], [d["action"] for d in same])

    def test_flows_rated_together_get_the_same_answer_as_alone(self):
        flows = [(rate, size) for rate in (5, 300, 16000, 17000, 60000) for size in (54, 127, 128, 1500)]
        self.assertEqual(self.decide(*flows), [self.decide(f)[0] for f in flows])
        self.assertEqual(self.decide(), [])


class ReportsToTheDashboard(unittest.TestCase):
    BODY = {"measurements": [{"a": 1}], "events": [{"event_id": "x"}], "controller": {"switches": 7}}

    def report(self, **answer):
        with mock.patch.object(requests.Session, "request", autospec=True, **answer) as post:
            status = call(service.app, "/report", self.BODY)[0]
        return status, post.call_args

    def test_the_controller_learns_whether_the_report_was_stored(self):
        for backend, expected in ((200, 200), (400, 400), (401, 502), (503, 502), (302, 502)):
            status, request = self.report(return_value=SimpleNamespace(status_code=backend, text=""))
            self.assertEqual(status, expected, backend)
        self.assertEqual(self.report(side_effect=requests.Timeout)[0], 502)
        self.assertEqual(request.kwargs["json"], self.BODY)
        self.assertEqual(request.args[2], "http://node-backend:3001/api/traffic-log")
        session = request.args[0]
        self.assertEqual((session.headers["X-Service-Key"], session.trust_env), ("s" * 48, False))
        self.assertFalse(request.kwargs["allow_redirects"])


class Startup(unittest.TestCase):
    def test_a_weak_service_key_stops_the_startup(self):
        for key in (None, "", "s" * 31, "s" * 40 + "\n", "\u0131" * 40):
            keys = {"CONTROLLER_API_KEY": TEST_KEY, **({"SERVICE_API_KEY": key} if key is not None else {})}
            with mock.patch.dict(os.environ, keys, clear=True), self.assertRaises(RuntimeError, msg=repr(key)):
                inference_api.create_app(lambda ids, inputs: [], 0.5, "http://127.0.0.1:1")


class InputChecks(unittest.TestCase):
    def test_only_ipv4_addresses_are_accepted(self):
        for address in ("not-an-ip", "fe80::1", "fe80::1%\x1b[31mtext", "10.0.0.4\n", ""):
            with self.assertRaises(ValidationError, msg=repr(address)):
                inference_api.Flow(**flow(1, 100, src_ip=address))

    def test_every_measurement_must_be_finite_and_not_negative(self):
        good = {"Flow_Pkts_per_s": 1, "Flow_Byts_per_s": 1, "Pkt_Size_Avg": 1, "Flow_IAT_Mean": 1}
        inference_api.FeatureSet(**good)
        for name in good:
            for value in (-1, float("nan"), float("inf")):
                with self.assertRaises(ValidationError, msg=(name, value)):
                    inference_api.FeatureSet(**{**good, name: value})

    def test_the_size_of_a_request_is_limited(self):
        flows = [flow(1, 100)] * (inference_api.MAX_FLOWS_PER_REQUEST + 1)
        self.assertEqual(call(service.app, "/predict", {"flows": flows})[0], 422)


class LstmHistory(unittest.TestCase):
    """TensorFlow is not installed here, so the network is replaced. Everything around it is real."""

    def setUp(self):
        self.seen = []

        def predict(sequences, verbose):
            self.seen.append(sequences)
            return np.where(sequences[:, -1:, 0] > 30000, 0.99, 0.01)  # looks at the last rate only

        network = SimpleNamespace(predict=predict)
        tensorflow = SimpleNamespace(keras=SimpleNamespace(models=SimpleNamespace(load_model=lambda path: network)))
        scaler = SimpleNamespace(transform=np.array)
        with mock.patch.dict(sys.modules, {"tensorflow": tensorflow}), mock.patch.dict(os.environ, KEYS), \
                mock.patch("pickle.loads", return_value=scaler), mock.patch("builtins.print"):
            sys.modules.pop("api_server_lstm", None)
            self.lstm = importlib.import_module("api_server_lstm")
        clock = mock.patch.object(self.lstm.time, "monotonic", return_value=1000.0)
        self.now = clock.start()
        self.addCleanup(clock.stop)

    def rate(self, *rates, flow_id="a"):
        for rate in rates:
            decisions = call(self.lstm.app, "/predict", {"flows": [flow(rate, 500, flow_id=flow_id)]})[1]["decisions"]
            self.now.return_value += 1
        return list(self.seen[-1][0][:, 0]), decisions[0]["action"]

    def test_a_long_silence_starts_a_new_history(self):
        self.assertEqual(self.rate(100, 200)[0], [100] * 9 + [200])
        self.now.return_value += self.lstm.FORGET_SECONDS
        self.assertEqual(self.rate(300)[0], [300] * 10)

    def test_an_attack_starts_a_new_history(self):
        self.assertEqual(self.rate(100, 40000)[1], "drop")
        self.assertEqual(self.rate(100), ([100] * 10, "allow"))

    def test_the_number_of_flows_is_limited(self):
        with mock.patch.object(self.lstm, "MAX_FLOWS", 5):
            for n in range(20):
                self.rate(100, flow_id=str(n))
        self.assertEqual(list(self.lstm.flow_buffer), ["15", "16", "17", "18", "19"])

    def test_only_the_scaler_of_this_repository_is_loaded(self):
        with mock.patch.dict(sys.modules, {"tensorflow": mock.MagicMock()}), mock.patch.dict(os.environ, KEYS), \
                mock.patch("builtins.open", mock.mock_open(read_data=b"something else")), \
                mock.patch("pickle.loads") as loads, mock.patch("builtins.print"):
            sys.modules.pop("api_server_lstm", None)
            with self.assertRaises(RuntimeError):
                importlib.import_module("api_server_lstm")
        loads.assert_not_called()


if __name__ == "__main__":
    unittest.main()
