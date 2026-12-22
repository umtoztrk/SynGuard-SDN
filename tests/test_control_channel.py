"""Check the OS-Ken listener and credentials without opening network ports."""
import os
from pathlib import Path
import ssl
import tempfile
import unittest
from unittest import mock

from control_channel import controller_key
# OS-Ken initializes app_manager before importing its controller.
import sdn_controller
from os_ken.controller import controller as openflow


class ChannelTests(unittest.TestCase):
    def test_host_reads_only_a_single_literal_key_and_environment_wins(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / ".env"
            key = "a" * 48
            path.write_text("ADMIN_PASSWORD=ignored\nCONTROLLER_API_KEY=" + key)
            self.assertEqual(controller_key({}, path), key)
            self.assertEqual(controller_key({"CONTROLLER_API_KEY": "b" * 48}, path), "b" * 48)
            path.write_text(f"CONTROLLER_API_KEY={key}\nCONTROLLER_API_KEY={key}")
            with self.assertRaises(RuntimeError):
                controller_key({}, path)
            path.write_text(f"JWT_SECRET='{key}'\nCONTROLLER_API_KEY={key}")
            with self.assertRaises(RuntimeError):
                controller_key({}, path)

    def test_missing_unsafe_or_shared_key_stops_startup(self):
        for key in ("", "short", " " * 48, "x" * 32 + "\n", "x" * 129):
            with self.assertRaises(RuntimeError):
                controller_key({"CONTROLLER_API_KEY": key})
        for other in ("SERVICE_API_KEY", "JWT_SECRET"):
            with self.assertRaises(RuntimeError):
                controller_key({"CONTROLLER_API_KEY": "x" * 48, other: "x" * 48})

    def test_controller_session_sends_only_its_own_key(self):
        with mock.patch.dict(os.environ, {"CONTROLLER_API_KEY": "c" * 48}, clear=True), \
                mock.patch.object(sdn_controller.hub, "spawn"):
            controller = sdn_controller.DDoSDetectionController()
        with controller.ai_session as session:
            self.assertEqual(session.headers["X-Controller-Key"], "c" * 48)
            self.assertNotIn("X-Service-Key", session.headers)
            self.assertFalse(session.trust_env)

    def listener(self):
        # Exercise OS-Ken's actual default/legacy port selection, replacing only I/O.
        with mock.patch.object(openflow, "StreamServer") as server, \
                mock.patch.object(openflow.hub, "spawn", side_effect=lambda fn, *args: fn(*args)):
            openflow.OpenFlowController()()
            server.assert_called_once()
            return server.call_args

    def test_default_is_one_loopback_listener(self):
        sdn_controller.configure_openflow({})
        call = self.listener()
        self.assertEqual(call.args[0], ("127.0.0.1", 6653))
        self.assertEqual(call.kwargs, {})

    def test_no_wildcard_or_partial_tls(self):
        for config in ({"OPENFLOW_HOST": "0.0.0.0"}, {"OPENFLOW_HOST": "192.0.2.1"},
                       {"OPENFLOW_CERT": "cert"}, {"OPENFLOW_KEY": ""}):
            with self.assertRaises(ValueError):
                sdn_controller.configure_openflow(config)
        with self.assertRaises(OSError):
            sdn_controller.configure_openflow(dict(OPENFLOW_CERT="missing.crt", OPENFLOW_KEY="missing.key",
                                                  OPENFLOW_CA="missing.pem"))

    def test_management_address_requires_client_certificates(self):
        self.addCleanup(sdn_controller.configure_openflow, {})
        with mock.patch.object(ssl, "SSLContext"):
            sdn_controller.configure_openflow(dict(OPENFLOW_HOST="192.0.2.1", OPENFLOW_CERT="server.crt",
                                                   OPENFLOW_KEY="server.key", OPENFLOW_CA="switches.pem"))
        call = self.listener()
        self.assertEqual(call.args[0], ("192.0.2.1", 6653))
        self.assertEqual(call.kwargs["cert_reqs"], ssl.CERT_REQUIRED)
        self.assertEqual(call.kwargs["ca_certs"], "switches.pem")
        self.assertEqual(call.kwargs["keyfile"], "server.key")
        self.assertEqual(call.kwargs["certfile"], "server.crt")
