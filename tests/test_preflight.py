"""Offline checks for the PF1 design. No recording is started."""
from collections import Counter
from copy import deepcopy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from datalab import plan, preflight as pf
from datalab.labels import GROUP_OF, honest_pairs
from datalab.networks import NETWORKS
from datalab.plan_quality import audit_catalog


class Preflight(unittest.TestCase):
    def setUp(self):
        self.doc = json.loads(pf.CATALOG.read_text(encoding="utf8"))
        self.rows = self.doc["sessions"]

    def test_versioned_catalog(self):
        pf.validate_catalog(self.doc)
        for field, value in (("id", "wrong"), ("seconds", 300), ("repeat", True),
                             ("mix", "mixed"), ("plan_sha256", "0"*64)):
            changed = deepcopy(self.doc)
            changed["sessions"][0][field] = value
            with self.assertRaises(ValueError):
                pf.validate_catalog(changed)
        self.doc["ordinary_plans"]["tree"]["jobs"][0]["start"] += 1
        with self.assertRaises(ValueError):
            pf.validate_catalog(self.doc)

    def test_legacy_design_readable_but_not_a_v2_recording(self):
        from datalab import launch
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "datalab").mkdir()
            for name in ("xgboost_model.json", "constraints.txt", "requirements-dataset.txt", "Dockerfile",
                         "datalab/Dockerfile", "datalab/run.sh", "datalab/preflight_catalog.json"):
                (root / name).write_bytes(b"fixture")
            report = pf.inventory(self.doc, root)
        self.assertEqual(report["catalog_table_version"], "1.4.0")
        self.assertEqual(report["writer_table_version"], "2.0.0")
        self.assertFalse(report["writer_compatible"])
        with patch.dict(launch.os.environ, clear=True), patch.object(launch, "roots", side_effect=AssertionError):
            with self.assertRaisesRegex(ValueError, "frozen"):
                launch.settings(["pf1-tree-calm-1"])

    def test_balanced_blocks(self):
        self.assertEqual(len({r["id"] for r in self.rows}), 12)
        self.assertEqual(sum(r["seconds"] for r in self.rows), 7200)
        self.assertEqual(len({r["plan_sha256"] for r in self.rows}), 8)
        for i in range(0, 12, 4):
            self.assertEqual({r["network"] for r in self.rows[i:i+4]}, set(pf.NETWORK_ORDER))
        for net in pf.NETWORK_ORDER:
            group = [r for r in self.rows if r["network"] == net]
            self.assertEqual(Counter(r["mix"] for r in group), {"calm": 2, "mixed": 1})
            self.assertEqual([r["repeat"] for r in group if r["mix"] == "calm"], [1, 2])

    def test_repeats(self):
        entries = []
        for net in pf.NETWORK_ORDER:
            a, b = [r for r in self.rows if r["network"] == net and r["mix"] == "calm"]
            self.assertEqual(a["family"], b["family"])
            self.assertEqual(a["plan_sha256"], b["plan_sha256"])
            first, second = [plan.plan_of(r["id"]) for r in (a, b)]
            self.assertEqual(first | {"session": second["session"]}, second)
            self.assertEqual([pf.client_seed(first, j) for j in first["jobs"]],
                             [pf.client_seed(second, j) for j in second["jobs"]])
            self.assertEqual(pf.digest({"ordinary_plan": self.doc["ordinary_plans"][net], "mix": "calm"}),
                             a["plan_sha256"])
            for p in (first, second):
                entries.append(dict(plan=p, split="preflight", family=a["family"]))
        report = audit_catalog(entries)
        self.assertFalse(report["issues"] or report["cross_partition"] or report["development_blocks"])

    def test_coverage(self):
        for net, p in self.doc["ordinary_plans"].items():
            self.assertEqual(p["seconds"], 600)
            self.assertFalse(p["attacks"] or p["failures"])
            self.assertTrue(honest_pairs(p, NETWORKS[net]))
            self.assertEqual({j["host"] for j in p["jobs"]}, set(p["clients"]))
            self.assertEqual(len({j["id"] for j in p["jobs"]}), len(p["jobs"]))
            self.assertEqual({j["profile"] for j in p["jobs"]}, set(GROUP_OF))
            self.assertEqual({GROUP_OF[j["profile"]] for j in p["jobs"] if j["start"] > 300},
                             {"tcp", "udp", "icmp"})
            for j in p["jobs"]:
                self.assertIn(j["server"], p["servers"])
                self.assertNotIn(j["server"], p["clients"])
                self.assertTrue(0 <= j["start"] < p["seconds"])
                self.assertLessEqual(j["start"] + (j["seconds"] or 0), p["seconds"])

    def test_reserved_slots_never_fall_back_to_a_generator(self):
        with patch.object(plan, "pilot", side_effect=AssertionError("unexpected fallback")):
            for row in self.rows:
                if row["mix"] == "mixed":
                    with self.assertRaises(ValueError):
                        plan.plan_of(row["id"])
                else:
                    self.assertFalse(plan.plan_of(row["id"])["attacks"])
            with self.assertRaises(ValueError):
                plan.plan_of("pf1-tree-calm-3")

    def test_legacy_plans_keep_their_duration_and_seed(self):
        p = plan.plan_of("tree-calm-101")
        self.assertEqual(p["seconds"], 300)
        self.assertEqual(pf.client_seed(p, p["jobs"][0]), "tree-calm-101/c1")

    def test_observation_settings_cannot_be_overridden(self):
        pf.check_environment({})
        pf.check_environment({"SECONDS_OF_SESSION": "600", "MITIGATION": "monitor"})
        for key, val in [("SECONDS_OF_SESSION", "300"), ("MITIGATION", "block"), ("PARALLEL", "2"),
                         ("TELEMETRY", "off"), ("SWITCH_SETTINGS", "off")]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                pf.check_environment({key: val})
