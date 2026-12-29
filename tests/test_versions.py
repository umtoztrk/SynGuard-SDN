"""Z04 acceptance on synthetic files only, without importing any model loader."""
from copy import deepcopy
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from datalab import launch, plan, versions
from datalab.networks import NETWORKS
from telemetry import schema


def stage(base, with_model=False):
    lab = Path(base) / "lab"
    for name in {"sdn_controller.py", *(name for group in versions.FILES.values() for name in group)}:
        path = lab / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(name.encode())
    if with_model:
        for context, names in (("ai", versions.AI_FILES), ("image", versions.IMAGE_FILES)):
            directory = lab.parent / context
            directory.mkdir()
            for name in names:
                (directory / name).write_bytes(name.encode())
    return lab


class Versions(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.lab = stage(self.root, with_model=True)
        self.env = dict(COMMIT="a" * 40, IS_CHANGED="yes", SYNGUARD_AI_IMAGE="sha256:" + "e" * 64,
                        SYNGUARD_LAB_IMAGE="sha256:" + "f" * 64)
        self.name = "tree-calm-101"
        self.resolved = plan.plan_of(self.name)
        self.policy = NETWORKS["tree"].policy()
        self.data = self.prepare()

    def prepare(self):
        self.env["SYNGUARD_STAGE_SHA256"] = versions._digest(versions.staged(self.lab))
        return versions.metadata(self.lab, self.name, self.env)

    def test_eight_producers_and_local_source_change(self):
        for key, path in (("table", "lab/datalab/build.py"), ("feature", "lab/telemetry/windows.py"),
                          ("telemetry", "lab/telemetry/frames.py"), ("label", "lab/datalab/labels.py"),
                          ("plan", "lab/datalab/plan.py"), ("source", "lab/sdn_controller.py"),
                          ("policy", "lab/network_policy.py"), ("model", "ai/xgboost_model.json"),
                          ("model", "ai/api_server_xgboost.py"), ("model", "ai/inference_api.py")):
            with self.subTest(producer=key, path=path):
                before = self.prepare()
                file = self.root / path
                original = file.read_bytes()
                file.write_bytes(b"!" + original[1:])
                after = self.prepare()
                self.assertNotEqual(before[key + "_sha256"], after[key + "_sha256"])
                self.assertNotEqual(before["source_sha256"], after["source_sha256"])
                self.assertEqual(after["source_commit"], before["source_commit"])
                self.assertIs(after["source_dirty"], True)
                self.assertEqual(after["feature_fingerprint"], "7b6110ba3f28fa61")

    def test_model_off_is_explicit_and_readable(self):
        lab = stage(self.root / "offline")
        env = dict(COMMIT="a" * 40, IS_CHANGED="")
        data = versions.metadata(lab, self.name, env)
        versions.verify(data, self.resolved, self.policy, lab)
        self.assertIs(data["source_dirty"], False)
        self.assertEqual(data["model_mode"], "off")
        for field in ("model_version", "model_sha256"):
            self.assertIsNone(data[field])
            self.assertEqual(data[field + "_reason"], 1)
            with self.assertRaises(ValueError):
                versions.validate(data | {field: self.data[field]})
            with self.assertRaises(ValueError):
                versions.validate(data | {field + "_reason": 0})

    def test_unknown_or_missing_versions_and_malformed_hashes(self):
        raw = versions.validate(self.data)
        self.assertEqual(raw["table_version"], "2.0.0")
        self.assertEqual(raw["feature_version"], "1.2.1")
        self.assertEqual(raw["telemetry_version"], "2")
        self.assertEqual(raw, versions.validate(raw))
        for key in raw:
            with self.subTest(key=key), self.assertRaises(ValueError):
                versions.validate({k: v for k, v in raw.items() if k != key})
            with self.subTest(invalid=key), self.assertRaises(ValueError):
                versions.validate(raw | {key: "unknown"})
        for key, value in (("plan_version", True), ("telemetry_version", 2), ("source_commit", "6c53e4d"),
                           ("label_sha256", "z" * 64), ("model_version_reason", False),
                           ("table_version", "1.4.0"), ("model_version", "ş" * 33)):
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                versions.validate(raw | {key: value})

    def test_actual_plan_duration_seed_and_validated_port_roles(self):
        self.env["SECONDS_OF_SESSION"] = "301"
        longer = self.prepare()
        self.assertNotEqual(longer["plan_sha256"], self.data["plan_sha256"])
        versions.verify(longer, dict(self.resolved, seconds=301), self.policy, self.lab)
        with self.assertRaises(ValueError):
            versions.verify(longer, self.resolved, self.policy)
        self.env.pop("SECONDS_OF_SESSION")
        with patch.object(plan, "plan_of", return_value=dict(self.resolved, seed=999)):
            self.assertNotEqual(self.prepare()["plan_sha256"], self.data["plan_sha256"])
        policy = deepcopy(self.policy)
        policy["switches"]["1"]["1"] = "shared"
        with patch.object(type(NETWORKS["tree"]), "policy", return_value=policy):
            self.assertNotEqual(self.prepare()["policy_sha256"], self.data["policy_sha256"])
            policy["switches"]["1"]["1"] = "unsupported"
            with self.assertRaises(ValueError):
                self.prepare()
        for seconds in ("0", "-1", "nan", "inf"):
            with self.assertRaises(ValueError):
                versions.effective_plan(self.resolved, {"SECONDS_OF_SESSION": seconds})

    def test_inventory_and_reservation_must_agree(self):
        versions.verify(self.data, self.resolved, self.policy, self.lab)
        for key in versions.validate(self.data):
            if key.endswith("_sha256"):
                with self.subTest(key=key), self.assertRaises(ValueError):
                    versions.verify(self.data | {key: "0" * 64}, self.resolved, self.policy)
        changed = deepcopy(self.data)
        changed["source_inventory"]["sdn_controller.py"]["bytes"] += 1
        with self.assertRaises(ValueError):
            versions.verify(changed, self.resolved, self.policy)
        (self.lab / "uncommitted.py").write_bytes(b"local")
        with self.assertRaises(ValueError):
            versions.verify(self.data, self.resolved, self.policy, self.lab)
        with self.assertRaises(ValueError):
            versions.metadata(self.lab, self.name, self.env)

    def test_immutable_image_references_and_git_status_required(self):
        for key, value in (("SYNGUARD_AI_IMAGE", "latest"), ("SYNGUARD_LAB_IMAGE", ""),
                           ("IS_CHANGED", "unknown"), ("COMMIT", "1234"), ("MITIGATION", "invalid")):
            with self.subTest(key=key), self.assertRaises(ValueError):
                versions.metadata(self.lab, self.name, self.env | {key: value})
        (self.root / "ai/inference_api.py").write_bytes(b"new preprocessing")
        with self.assertRaises(ValueError):
            versions.metadata(self.lab, self.name, self.env)

    def test_supervisor_passes_snapshot_to_reservation_and_refuses_stale_source(self):
        with patch.dict(launch.os.environ, self.env, clear=True), \
                patch.object(launch.archive, "reserve", side_effect=FileExistsError) as reserve, \
                patch.object(launch.subprocess, "run", side_effect=AssertionError("no external commands")):
            launch.os.environ["LEAST_FREE_GB"] = "0"
            with self.assertRaises(FileExistsError):
                launch.record(self.root, self.root, self.name, self.lab)
            reserve.assert_called_once_with(self.root, self.name, metadata=self.data)
            (self.lab / "telemetry/worker.py").write_bytes(b"changed after staging")
            with self.assertRaises(ValueError):
                launch.record(self.root, self.root, self.name, self.lab)
            self.assertEqual(reserve.call_count, 1)

    def test_worker_implementation_affects_recording_and_features(self):
        (self.lab / "telemetry/worker.py").write_bytes(b"different connection reset")
        changed = self.prepare()
        for key in ("telemetry_sha256", "feature_sha256"):
            self.assertNotEqual(self.data[key], changed[key])

    def test_control_only_and_effective_mitigation(self):
        self.assertEqual(self.data["split"], "control")
        self.assertEqual(self.data["family_id"], self.name)
        self.assertEqual(self.data["mitigation_mode"], "monitor")
        self.assertEqual(self.data["model_mode"], "legacy")
        self.env["MITIGATION"] = "block"
        enforce = self.prepare()
        self.assertEqual(enforce["mitigation_mode"], "enforce")
        self.assertNotEqual(enforce["policy_sha256"], self.data["policy_sha256"])
        versions.verify(enforce, self.resolved, self.policy)
        for change in (dict(split="dev"), dict(family_id="unknown"), dict(mitigation_mode="block"),
                       dict(images={}), dict(images={"ai": "latest"})):
            with self.subTest(change=change), self.assertRaises(ValueError):
                versions.verify(self.data | change, self.resolved, self.policy)

    def test_builder_has_its_own_version_snapshot(self):
        current = versions.build_metadata(self.lab)
        for component in ("table", "label", "feature"):
            self.assertEqual(current[component + "_sha256"], self.data[component + "_sha256"])
        self.assertEqual(current["feature_fingerprint"], schema.fingerprint())
        (self.lab / "datalab/build.py").write_bytes(b"new builder")
        self.assertNotEqual(current["table_sha256"], versions.build_metadata(self.lab)["table_sha256"])

    def test_builder_rejects_unknown_version_or_source_substitution(self):
        builder = versions.build_metadata(self.lab)
        versions.verify_builder(builder, self.data)
        for altered in (dict(table_version="unknown"), dict(label_sha256="a" * 64), dict(source_inventory={})):
            with self.assertRaises(ValueError):
                versions.verify_builder(builder | altered, self.data)

    def test_declared_image_is_not_proof_of_a_successful_load(self):
        root = launch.archive.initialize(self.root / "results", "primary")
        with launch.archive.reserve(root, self.name, metadata=self.data) as attempt, \
                patch.object(launch.subprocess, "run") as run:
            image = self.data["images"]["ai"]
            with self.assertRaises(ValueError):
                launch.confirm_model(attempt, "local", "wrong")
            with self.assertRaises(TimeoutError):
                launch.confirm_model(attempt, "local", image, timeout=0)
            run.assert_not_called()
            run.return_value.stdout = b"[+] Model loaded successfully!\n"
            launch.confirm_model(attempt, "local", image)
            self.assertEqual(run.call_args.args[0][1], "logs")
            report = launch.archive.read(attempt / "audit/model-load.json")
            self.assertEqual(report["model_sha256"], self.data["model_sha256"])
            self.assertEqual(report["attempt_id"], attempt.name)
