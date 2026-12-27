"""Offline quality checks. Only generated tables in temporary folders are written."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import pandas as pd

from datalab.analyse import found_by_the_rules
from datalab.dataset_audit import audit, backup_comparison, window_diagnostics


class Diagnostics(unittest.TestCase):
    def test_only_eligible_windows_and_distinct_session_event_pairs_count(self):
        data = pd.DataFrame([
            ("one", "a1", "attack", "tcp", True, 65, 10),
            ("one", "a1", "attack", "tcp", True, 66, 11),
            ("one", "", "benign", "tcp", True, 66, 11),
            ("two", "a1", "uncertain", "tcp", True, 60, 10),
            ("two", "a1", "attack", "icmp", False, 70, 200),
            ("two", "", "answer", "udp", True, 90, 3000),
            ("two", "", "benign", "icmp", True, 90, 1),
            ("three", "a1", "attack", "icmp", True, 90, 101),
        ], columns=["session", "attack", "label", "group", "is_warm", "mean_size", "rate"])
        result = window_diagnostics(data, {(name, "a1") for name in ("one", "two", "three")})
        self.assertEqual(result["cue_windows"], {"attack": 2})
        self.assertEqual(result["events_without_warm_positive"], [("two", "a1")])
        modes = result["protocols"]
        self.assertTrue(modes["tcp"]["rate_ranges_overlap"])
        self.assertFalse(modes["icmp"]["rate_ranges_overlap"])
        self.assertIsNone(modes["udp"]["rate_ranges_overlap"])
        self.assertEqual(modes["icmp"]["attack"]["sessions"], 1)
        self.assertEqual(result["top_two_event_share"], 1)
        json.dumps(result, allow_nan=False)

    def test_only_identical_accepted_plans_and_other_runs_form_the_baseline(self):
        with TemporaryDirectory() as tmp:
            roots = []
            for n, volume in enumerate((51, 100, 102, 999, 200, None, 67)):
                root = Path(tmp) / str(n)
                roots.append(root)
                path = root / "s"
                path.mkdir(parents=True)
                job = dict(profile="backup", id="test", host="h1", server="h4")
                about = dict(session="s", mitigation="monitor", plan=dict(jobs=[job], seed=2 if n == 4 else 1))
                if n == 6:
                    about["crowd_rng"] = "crowd-v1"
                (path / "session.json").write_text(json.dumps(about))
                (path / "quality_report.json").write_text(json.dumps(dict(accepted=n != 3, session="s")))
                (path / "clients.csv").write_text("job,host,server,profile,second,bytes\n"
                                                  + (f"test,h1,h4,backup,1,{volume}\n" if volume else ""))
            rows = {r["run"]: r for r in backup_comparison([*roots, roots[0]])}
            self.assertEqual(rows["0"]["peer_median_bytes"], 101)
            self.assertEqual(rows["6"]["peers"], 0)
            self.assertEqual(rows["0"]["status"], "review_low_volume")
            self.assertEqual(rows["1"]["status"], "no_low_volume_signal")
            self.assertNotIn("3", rows)
            self.assertEqual(rows["4"]["status"], "insufficient_peers")
            self.assertEqual(rows["5"]["status"], "missing_or_invalid")

    def test_an_empty_folder_does_not_look_like_a_clean_audit(self):
        with TemporaryDirectory() as tmp, self.assertRaisesRegex(ValueError, "No accepted"):
            audit(Path(tmp))


class Matching(unittest.TestCase):
    def summary(self, changes, mode="block"):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "labels.csv").write_text(
                "attack,kind,sent,start,end,host,port,switch,sources,target_host,target\n"
                "a1,tcp,10,1,10,h1,3,1,10.0.0.1,h2,10.0.0.2\n"
                "a1,tcp,10,6,10,h4,5,2,10.0.0.4,h6,10.0.0.6\n")
            base = dict(kind="flood", switches="['1']", src_ip="10.0.0.1", src_mac="00:00:00:00:00:01",
                        dst_ip="10.0.0.2", at=3, reason="switch 1, port 30")
            pd.DataFrame([dict(base, id=i) | row for i, row in enumerate(changes)]).to_csv(root / "decisions.csv", index=False)
            return found_by_the_rules({"test": dict(folder=root, clock_at_start=0, mitigation=mode)}).iloc[0]

    def check_reports(self, changes):
        return self.summary(changes).reports

    def test_deferred_warning_and_later_confirmation_are_one_intervention(self):
        rows = [dict(id=1, counter_deferred=True, block="none"),
                dict(id=2, at=4, block="pending"), dict(id=2, at=5, block="installed"),
                dict(id=2, at=6, block="dropping")]
        result = self.summary(rows)
        self.assertEqual((result.reports, result.deferred_reports, result.event_with_intervention), (2, 1, 1))
        self.assertEqual((result.seconds_until_the_first, result.seconds_to_controller_confirmation), (2, 4))
        self.assertEqual(self.summary(rows, "monitor").event_with_intervention, 0)

    def test_only_confirmed_interventions_count_even_with_contradictory_deferred_state(self):
        result = self.summary([dict(counter_deferred=True, block="installed"),
                               dict(block="monitor"), dict(block="failed"), dict(block="limited")])
        self.assertEqual(result.event_with_intervention, 0)
        self.assertTrue(pd.isna(result.seconds_to_controller_confirmation))
        legacy = self.summary([dict(kind="port", block="limited")])
        self.assertEqual(legacy.event_with_intervention, 1)
        self.assertTrue(pd.isna(legacy.deferred_reports))

    def test_decision_csv_preserves_the_marker(self):
        from datalab.build import write_decisions
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "decisions.csv"
            write_decisions(path, [dict(at=1, id="alert", kind="flood", counter_deferred=True),
                                   dict(at=2, id="intervention", kind="flood")], [], [])
            data = pd.read_csv(path)
            self.assertEqual(data.counter_deferred.eq(True).tolist(), [True, False])

    def test_no_credit_for_policy_capacity_or_missing_destination(self):
        self.assertEqual(self.check_reports([
            dict(kind="forged", card_policy=True, src_mac="00:00:00:00:00:09", dst_ip=None),
            dict(kind="new_hosts", src_ip=None, src_mac=None, dst_ip=None),
            dict(kind="overload"), dict(kind="reply"), dict(kind="echo"), dict(dst_ip=None),
            dict(kind="port", ingress_port=30), dict(kind="port", src_ip=None, src_mac=None),
            dict(kind="port", target_scope="destination_mac", ingress_port=3, dst_ip=None,
                 dst_mac="00:00:00:00:00:02", src_mac="00:00:00:00:00:09"),
        ]), 0)

    def test_cannot_join_source_target_time_or_switch_from_different_participants(self):
        self.assertEqual(self.check_reports([
            dict(dst_ip="10.0.0.6"), dict(src_ip="10.0.0.4"), dict(src_mac="00:00:00:00:00:04"),
            dict(switches="['2']"), dict(switches="['10']"), dict(switches="not a list 1"),
            dict(switches="['2']", src_ip="10.0.0.4", src_mac=None, dst_ip="10.0.0.6"),
        ]), 0)
        self.assertEqual(self.check_reports([{}, dict(kind="distributed", switches="['1', '2']"),
                                             dict(at=7, switches="['2']", src_ip="10.0.0.4",
                                                  src_mac=None, dst_ip="10.0.0.6")]), 3)
