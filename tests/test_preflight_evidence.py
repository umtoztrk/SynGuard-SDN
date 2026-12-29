"""Synthetic summary checks only. No recordings, emulator or network required."""
from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import tempfile
import unittest

from datalab import preflight, preflight_evidence as evidence


class PreflightEvidenceTest(unittest.TestCase):
    def setUp(self):
        self.catalog = json.loads(preflight.CATALOG.read_text(encoding="utf-8"))
        self.data = evidence.template(self.catalog)
        self.data["controls"] = dict.fromkeys(self.data["controls"], True)
        for protocol in self.data["protocols"].values():
            protocol.update(size_overlap=True, rate_overlap=True, no_single_cue=True, late_benign=1,
                            true_positive=2, false_positive=1, true_negative=2, false_negative=1)
        self.calm, self.mixed = [], []
        for index, row in enumerate(self.data["sessions"].values(), 1):
            row.update(dict.fromkeys(evidence.CHECKS, True))
            row.update(dict.fromkeys(evidence.STOPS, 0))
            row.update(plan_sha256=self.catalog["sessions"][index - 1]["plan_sha256"],
                       mode=self.catalog["mitigation"], source_revision="a" * 40,
                       table_version=self.catalog["table_version"], feature_version=self.catalog["feature_version"],
                       seconds=600, wall_seconds=601, disk_bytes=123, manifest_sha256=f"{index:064x}",
                       labels_checked=10, mismatches=0, unverified=0)
            for job in row["jobs"].values():
                job.update(completed=1, failures=0, bytes=100, latency_ms=0.5)
            if row["events"]:
                row["events"] = {"e1": dict(kind="example", planned_load=100, observed_load=90,
                                            label_and_roles_ok=True, positives=1)}
                self.mixed.append(row)
            else:
                self.calm.append(row)
        self.event = self.mixed[0]["events"]["e1"]
        self.job = next(iter(self.calm[0]["jobs"].values()))

    def check_status(self, status):
        report = evidence.evaluate(self.catalog, self.data)
        self.assertEqual(status, report["status"], report["reject"] + report["missing"] + report["review"])
        self.assertEqual("open", report["g1"])
        return report

    def test_full_summary_thresholds_are_inclusive(self):
        self.job["bytes"] = 75
        report = self.check_status("summary_ok")
        self.assertEqual(4, len(report["pairs"]))
        self.assertEqual({"planned": 4, "observed": 4, "covered": 4}, report["classes"]["example"])

    def test_missing_is_not_zero(self):
        self.assertEqual(12, len(evidence.evaluate(self.catalog)["missing"]))
        self.data = evidence.template(self.catalog)
        for row in self.data["sessions"].values():
            self.assertIsNone(row["plan_sha256"])
        self.check_status("missing")

    def test_low_volume_and_load(self):
        self.job["bytes"] = 74
        self.event["observed_load"] = 89
        report = self.check_status("review")
        self.assertEqual(2, len(report["review"]))
        ratios = [j["pair_low_over_high"] for jobs in report["pairs"].values() for j in jobs.values()]
        self.assertEqual(1, ratios.count(.74))

    def test_no_invented_latency_for_one_way_jobs(self):
        slot = self.catalog["sessions"][0]
        tasks = self.catalog["ordinary_plans"][slot["network"]]["jobs"]
        stream = next(j["id"] for j in tasks if j["profile"] == "stream")
        jobs = self.data["sessions"][slot["id"]]["jobs"]
        jobs[stream]["latency_ms"] = None
        result = self.check_status("summary_ok")
        self.assertEqual(result["no_reply_latency"], [slot["id"] + "." + stream])
        self.job["latency_ms"] = None
        self.check_status("missing")

    def test_zero_denominator_and_invalid_measurements(self):
        for row in self.calm:
            next(iter(row["jobs"].values()))["bytes"] = 0
        report = self.check_status("missing")
        self.assertTrue(all(next(iter(jobs.values()))["pair_low_over_high"] is None
                            for jobs in report["pairs"].values()))
        for value in (None, True, -1, 0.5, "100"):
            with self.subTest(value=value):
                self.job["bytes"] = value
                self.check_status("missing")

    def test_invalid_observation_cannot_count_as_coverage(self):
        for value in (False, "90", 90.5, -1):
            with self.subTest(value=value):
                self.event["observed_load"] = value
                self.assertEqual(3, self.check_status("missing")["classes"]["example"]["covered"])
        self.event["observed_load"] = 0
        self.assertEqual(3, self.check_status("reject")["classes"]["example"]["observed"])

    def test_bad_cost_or_reference_is_not_evidence(self):
        row = self.mixed[0]
        for key, value in (("wall_seconds", 599), ("disk_bytes", False), ("source_revision", "a"),
                           ("manifest_sha256", ""), ("plan_sha256", None)):
            with self.subTest(key=key):
                old, row[key] = row[key], value
                self.check_status("missing")
                row[key] = old
        row["events"] = {}
        self.check_status("reject")

    def test_uncovered_events_remain_in_denominator(self):
        for row in self.mixed:
            row["events"]["e1"]["positives"] = 0
        report = self.check_status("review")
        self.assertEqual({"planned": 4, "observed": 4, "covered": 0}, report["classes"]["example"])
        self.assertIn("revise plan", report["review"][-1])

    def test_identity_controls_and_stops(self):
        row = self.calm[0]
        invalid = {"mode": "other", "seconds": 300, "plan_sha256": "0" * 64,
                   "manifest_sha256": self.mixed[0]["manifest_sha256"], "feature_version": "old",
                   **dict.fromkeys(evidence.CHECKS, 1), **dict.fromkeys(evidence.STOPS, 1)}
        for key, value in invalid.items():
            with self.subTest(key=key):
                old, row[key] = row[key], value
                self.check_status("reject")
                row[key] = old
        self.event["label_and_roles_ok"] = False
        self.check_status("reject")

    def test_label_denominator(self):
        row = self.mixed[0]
        row["mismatches"] = 1
        self.check_status("review")
        row["mismatches"] = 11
        self.check_status("reject")
        row.update(labels_checked=0, mismatches=0)
        self.check_status("missing")

    def test_cues_and_controls(self):
        self.data["controls"]["T12"] = False
        self.check_status("review")
        self.data["controls"]["T12"] = True
        row = self.data["protocols"]["icmp"]
        row["rate_overlap"] = False
        self.check_status("review")
        row.update(rate_overlap=True, false_positive=0, false_negative=0)
        self.check_status("review")
        row["true_positive"] = 0
        self.check_status("missing")

    def test_incomplete_and_extra_fields(self):
        for obj in (self.data["sessions"], self.calm[0]["jobs"], self.data["controls"], self.event):
            key, value = obj.popitem()
            with self.assertRaises(ValueError):
                evidence.evaluate(self.catalog, self.data)
            obj[key] = value
        self.catalog["sessions"][0]["seconds"] = 300
        with self.assertRaises(ValueError):
            evidence.template(self.catalog)

    def test_cli(self):
        def run(code, *args):
            out = StringIO()
            with redirect_stdout(out):
                self.assertEqual(code, evidence.main([str(path), *args]))
            return json.loads(out.getvalue())

        with tempfile.TemporaryDirectory() as tmp:
            path, proof = Path(tmp, "catalog.json"), Path(tmp, "evidence.json")
            path.write_text(json.dumps(self.catalog), encoding="utf-8")
            self.assertEqual("missing", run(1)["status"])
            blank = run(0, "--template")
            proof.write_text(json.dumps(blank), encoding="utf-8-sig")
            self.assertEqual("missing", run(1, str(proof))["status"])
            proof.write_text(json.dumps(self.data), encoding="utf-8")
            self.assertEqual("summary_ok", run(0, str(proof))["status"])
            duplicate = json.dumps(self.data).replace('"sessions": {', '"sessions": {"pf1-tree-mixed": {},')
            for invalid in (duplicate, 'NaN', '1e999', '[]', '{bad'):
                proof.write_text(invalid, encoding="utf-8")
                self.assertEqual("invalid", run(2, str(proof))["status"])
