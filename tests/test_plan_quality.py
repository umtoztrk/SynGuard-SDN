"""Small metadata and table fixtures. Never call the session or traffic planners."""
from copy import deepcopy
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import pandas as pd

from datalab.dataset_audit import audit, backup_comparison, window_diagnostics
from datalab.networks import NETWORKS, RESERVED
from datalab.plan import MIXES
from datalab.plan_quality import audit_catalog, development_blocks


def metadata(name, split="development"):
    return dict(family=name, split=split, plan=dict(
        session=name, seed=7, network="tree", mix="calm", seconds=20,
        conditions=dict(bandwidth=100, loss=0, delay=0), attacks=[],
        jobs=[dict(id="c1", profile="web", start=1), dict(id="c2", profile="web", start=13)]))


class Catalog(unittest.TestCase):
    def test_integral_float_representation_cannot_hide_a_cross_split_copy(self):
        one, two = metadata("a"), metadata("b", "holdout")
        two["axis"] = "known"
        two["plan"]["seed"] += 1
        two["plan"]["jobs"][0]["start"] = 1.0
        two["plan"]["conditions"]["loss"] = 0.0
        one["plan"]["jobs"][1]["settings"] = {"values": [2, 3]}
        two["plan"]["jobs"][1]["settings"] = {"values": [2.0, 3.0]}
        matches = audit_catalog([one, two])["cross_partition"]
        self.assertEqual({r["field"] for r in matches}, {"jobs", "plan"})

    def test_renamed_and_reordered_copies_cross_boundaries(self):
        one, two = metadata("first"), metadata("second", "holdout")
        one.update(fold="1", windows_sha256="a" * 64)
        two.update(family=one["family"], axis="known", windows_sha256="A" * 64)
        two["plan"]["jobs"].reverse()
        two["plan"]["jobs"][0]["id"] = "renamed"
        two["plan"]["seed"] += 1
        before = deepcopy([one, two])
        result = audit_catalog([one, two])
        self.assertEqual([one, two], before)
        self.assertEqual({r["field"] for r in result["cross_partition"]},
                         {"family", "plan", "jobs", "windows_sha256"})
        self.assertEqual(result["missing_window_hashes"], [])
        self.assertEqual(result["development_blocks"], [["first"]])
        json.dumps(result, allow_nan=False)

    def test_repeats_in_one_group_are_not_leakage_but_cross_fold_is(self):
        one, two = metadata("a"), metadata("b")
        one.update(fold="alpha", family="family")
        two.update(fold="alpha", family="family")
        self.assertFalse(audit_catalog([one, two])["cross_partition"])
        two["fold"] = "beta"
        two["plan"]["jobs"][0]["start"] = 2
        result = audit_catalog([one, two])
        self.assertEqual({r["field"] for r in result["cross_partition"]}, {"seed", "family"})
        self.assertEqual(result["missing_window_hashes"], ["a", "b"])

    def test_reserved_axes_and_unobservable_control_are_explicit(self):
        dev, novel, control = metadata("dev"), metadata("new", "holdout"), metadata("control", "holdout")
        dev["plan"]["conditions"]["delay"] = RESERVED["delay"][0]
        novel["axis"] = "network"
        novel["plan"]["network"] = RESERVED["networks"][0]
        control["axis"] = "tool"
        result = audit_catalog([dev, novel, control])
        self.assertEqual(result["issues"], {"dev": ["axis_mismatch"], "control": ["tool_not_observable"]})
        novel["plan"]["conditions"]["loss"] = RESERVED["loss"][0]
        self.assertIn("axis_mismatch", audit_catalog([novel])["issues"]["new"])
        dev["plan"]["network"] = "unknown"
        result = audit_catalog([dev])
        self.assertIn("unrecognised_networks", result["issues"]["dev"])
        self.assertEqual(result["unknown_network_omissions"], ["dev"])
        self.assertEqual(result["development_blocks"], [])

    def test_ordinary_job_frequency_is_distinct_from_session_coverage(self):
        result = audit_catalog([metadata("a")])
        cell, = result["cells"]
        self.assertEqual(cell["ordinary"]["web"], dict(jobs=2, sessions=1, first=1, last=13))
        self.assertIn("backup", cell["missing_profiles"])
        self.assertEqual(len(result["missing_development_cells"]), len(NETWORKS) * len(MIXES) - 1)
        self.assertEqual(result["missing_development_folds"], ["a"])
        self.assertEqual(result["missing_window_hashes"], ["a"])

    def test_equal_blocks_are_reproducible_and_short_cells_never_reused(self):
        strata = {(net, mix): [f"{net}-{mix}-{i}" for i in range(2)]
                  for net in NETWORKS for mix in MIXES}
        blocks = development_blocks(strata, 13)
        self.assertEqual(blocks, development_blocks({k: v[::-1] for k, v in reversed(strata.items())}, 13))
        self.assertEqual(len(blocks), 2)
        for block in blocks:
            self.assertEqual({tuple(name.split("-")[:2]) for name in block}, set(strata))
        strata["tree", "calm"].pop()
        short = development_blocks(strata, 13)
        self.assertEqual([len(group) for group in short], [12, 11])
        self.assertCountEqual(sum(short, []), sum(strata.values(), []))

    def test_invalid_metadata_fails_explicitly(self):
        for entries in ([], [metadata("a"), metadata("a")], [metadata("a") | {"family": " "}],
                        [metadata("a") | {"windows_sha256": "bad"}], [metadata("a", "typo")]):
            with self.subTest(entries=entries), self.assertRaises(ValueError):
                audit_catalog(entries)


def make_run(root, name, plan):
    folder = root / name
    folder.mkdir(parents=True)
    (folder / "quality_report.json").write_text(json.dumps(dict(accepted=True, session=name)))
    (folder / "session.json").write_text(json.dumps(dict(
        session=name, plan=plan | dict(session=name), mitigation="monitor")))
    return folder


class Evidence(unittest.TestCase):
    def test_unexpected_participant_and_invalid_sent_cannot_supply_event_evidence(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            plan = dict(jobs=[], attacks=[dict(id="a1", kind="sample", attackers=["one"])])
            folder = make_run(root, "s", plan)
            pd.DataFrame([dict(session="s", attack="a1", label="attack", why="direct",
                               group="tcp", is_warm=True, mean_size=90, rate=10)]).to_parquet(folder / "windows.parquet")
            for value in (None, "inf", "0.3", "-1", "bad", "", "1.000000000000000000001"):
                with self.subTest(value=value):
                    row = f"a1,one,{value}\n" if value is not None else ""
                    (folder / "labels.csv").write_text("attack,host,sent\na1,other,10\n" + row)
                    result = audit(root)
                    self.assertEqual(result["events"], 0)
                    self.assertEqual(result["event_kinds"]["sample"], dict(planned=1, observed=0, with_warm_positive=0))
                    self.assertEqual(result["positives_without_observation"], [("s", "a1")])
                    self.assertEqual(result["unexpected_labels"], [("s", "a1", "other")])
                    self.assertEqual(result["invalid_sent"], [] if value is None else [("s", "a1", "one")])
                    self.assertEqual(result["missing_labels"], [("s", "a1", "one")] if value is None else [])

    def test_two_valid_volumes_do_not_change_the_median_rule(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, volume in (("first", "0"), ("second", "20"), ("missing", ""), ("broken", "inf")):
                job = dict(id="job", host="client", server="service", profile="backup")
                folder = make_run(root, name, dict(jobs=[job], seed=4))
                (folder / "clients.csv").write_text(
                    "job,host,server,profile,second,bytes\n"
                    f"job,client,service,backup,1,{volume}\n")
            runs = {r["session"]: r for r in backup_comparison([root])}
            for key in ("first", "second"):
                self.assertEqual(runs[key]["pair_low_over_high"], 0)
                self.assertEqual(runs[key]["status"], "insufficient_peers")
                self.assertIsNone(runs[key]["ratio"])
            for key in ("missing", "broken"):
                self.assertEqual(runs[key]["status"], "missing_or_invalid")
                self.assertIsNone(runs[key]["pair_low_over_high"])

    def test_missing_participant_and_zero_positive_event_are_visible(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            plan = dict(jobs=[], attacks=[dict(id="a1", kind="sample", attackers=["one", "two"]),
                                          dict(id="a2", kind="sample", attackers=["three"])])
            folder = make_run(root, "s", plan)
            (folder / "labels.csv").write_text("attack,host,sent\na1,one,1\na2,three,0\n")
            pd.DataFrame([dict(session="s", attack="a1", label="uncertain", why="mixed",
                               group="tcp", is_warm=True, mean_size=90, rate=10)]).to_parquet(folder / "windows.parquet")
            result = audit(root)
            self.assertEqual(result["missing_labels"], [("s", "a1", "two")])
            self.assertEqual(result["events_without_warm_positive"], [("s", "a1")])
            self.assertEqual(result["planned_without_observation"], [("s", "a2")])
            self.assertEqual(result["event_kinds"]["sample"], dict(planned=2, observed=1, with_warm_positive=0))
            self.assertEqual(result["session_windows"]["s"], dict(benign=0, attack=0))
            self.assertIsNone(result["top_two_event_share"])
            self.assertIsNone(result["protocols"]["tcp"]["size_ranges_overlap"])
            json.dumps(result, allow_nan=False)

    def test_missing_clients_file_does_not_turn_into_zero_volume(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            job = dict(id="job", host="client", server="service", profile="backup")
            make_run(root, "s", dict(jobs=[job]))
            row, = backup_comparison([root])
            self.assertIsNone(row["bytes"])
            self.assertIsNone(row["pair_low_over_high"])
            self.assertEqual(row["status"], "missing_or_invalid")

    def test_protocol_overlap_and_orphan_positive_have_separate_diagnostics(self):
        data = pd.DataFrame([
            ("s", "a1", "attack", "tcp", True, 70, 10),
            ("s", "", "benign", "tcp", True, 69, 10),
            ("s", "", "answer", "tcp", True, 70, 10),
        ], columns=["session", "attack", "label", "group", "is_warm", "mean_size", "rate"])
        result = window_diagnostics(data, set())
        self.assertEqual(result["positives_without_observation"], [("s", "a1")])
        self.assertFalse(result["protocols"]["tcp"]["size_ranges_overlap"])
        self.assertTrue(result["protocols"]["tcp"]["rate_ranges_overlap"])
        self.assertEqual(result["session_windows"]["s"], dict(benign=1, attack=1))
