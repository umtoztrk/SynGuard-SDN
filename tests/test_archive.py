"""Z01–Z03 acceptance tests. Synthetic bytes only. No lab, Docker or sockets."""
from concurrent.futures import ThreadPoolExecutor
import gzip
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

from datalab import archive, launch, manifest, plan, versions
from datalab.networks import NETWORKS
from test_versions import stage
from telemetry import frames, schema
from telemetry.archive_paths import exclusive_json, new_session


class Attempts(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.primary = archive.initialize(self.base / "primary", "primary")
        self.backup = archive.initialize(self.base / "backup", "backup")
        self.source = stage(self.base)
        self.enterContext(patch.dict(os.environ, LEAST_FREE_GB="0", COMMIT="a" * 40, IS_CHANGED=""))
        self.metadata = versions.metadata(self.source, "tree-calm-101", os.environ)
        self.enterContext(patch.object(launch.subprocess, "run", side_effect=AssertionError("No external commands")))

    def test_never_adopt_existing_roots_or_sessions(self):
        for name in ("pilot", "pf1-tree-calm-1", "special", "empty"):
            folder = self.base / name
            folder.mkdir()
            if name != "empty":
                (folder / "run.json").write_bytes(b"existing")
                with self.assertRaises(ValueError):
                    archive.initialize(folder / "new", "primary")
            before = [(p.read_bytes(), p.stat().st_mtime_ns) for p in folder.iterdir()]
            with self.assertRaises(FileExistsError):
                archive.initialize(folder, "primary")
            with self.assertRaises(OSError):
                with archive.reserve(folder, "test"):
                    self.fail()
            self.assertEqual(before, [(p.read_bytes(), p.stat().st_mtime_ns) for p in folder.iterdir()])

    def test_concurrent_retry_and_uuid_collision(self):
        def other():
            with archive.reserve(self.primary, "pilot"):
                self.fail("Concurrent lock was not exclusive")
        with archive.reserve(self.primary, "pilot") as first, ThreadPoolExecutor(1) as pool:
            with self.assertRaises(OSError):
                pool.submit(other).result()
        with archive.reserve(self.primary, "pilot") as second:
            self.assertNotEqual(first, second)
        with patch.object(archive, "uuid4", return_value=first.name), self.assertRaises(FileExistsError):
            with archive.reserve(self.primary, "pilot"):
                self.fail()
        self.assertTrue((first / "audit/start.json").exists())

    def test_traversal_and_absolute_names_are_not_paths(self):
        for name in ("../outside", "/tmp/name", "a/b", "a\\b", ".", "", str(self.base)):
            with self.assertRaises(ValueError), archive.reserve(self.primary, name):
                self.fail()
        self.assertFalse(list((self.primary / "attempts").iterdir()))

    def test_same_volume_is_not_a_production_backup(self):
        with patch.dict(os.environ, OUTPUT=str(self.primary), ARCHIVE_BACKUP=str(self.backup)):
            with self.assertRaises(ValueError):
                launch.roots()

    @staticmethod
    def synthetic(attempt, name, source, log, codes):
        raw = new_session(attempt / "raw", attempt.name)
        audit = archive.read(attempt / "audit/start.json")
        current = versions.validate(audit)
        policy = NETWORKS["tree"].policy()
        exclusive_json(raw / "policy.json", policy)
        exclusive_json(raw / "provenance.json", audit)
        for key in ("links.csv", "controller.log", "client-1.csv", "sink-2.csv", "events.db"):
            (raw / key).write_bytes(b"original")
        exclusive_json(raw / "run.json", dict(plan=plan.plan_of(name), error="", problems=[], attempt_id=attempt.name,
                                               commit="a" * 40, is_changed="", versions_recorded=current))
        counts = dict(frames=1, persisted=1, lost_frames=0, write_errors=0)
        exclusive_json(raw / "worker.json", dict(counts, recording_version=2, stopped="", errors=0))
        exclusive_json(raw / "telemetry.end.json", dict(counts, attempt_id=attempt.name))
        exclusive_json(raw / "drained.json", {"attempt_id": attempt.name})
        end = dict(attempt_id=attempt.name, attempted=1, last_seq=1, dropped=0, enqueued=1, queue_peak_bytes=1)
        exclusive_json(raw / "producer.json", end)
        start = dict(current, recording_version=2, attempt_id=attempt.name, frame_seq=1, policy=policy,
                     clock_id=str(uuid4()), start_mono_ns=1, start_utc_ns=1,
                     fingerprint=schema.fingerprint(), mitigation="monitor")
        (raw / "recording.gz").write_bytes(gzip.compress(frames.pack_json(frames.START, start)
                                                          + frames.pack_json(frames.END, end)))
        (raw / "features.csv.gz").write_bytes(gzip.compress(b"header\n"))
        codes["session"] = 0

    def tables(self, attempt, source, digest, log, accepted=True):
        target = attempt / "derived" / str(uuid4())
        target.mkdir()
        recorded = versions.validate(archive.read(attempt / "audit/start.json"))
        exclusive_json(target / "source.json", {"build_id": target.name, "raw_manifest": digest,
                                                "recorded": recorded, "builder": versions.build_metadata(source)})
        exclusive_json(target / "session.json", dict(recorded, session="tree-calm-101", attempt_id=attempt.name,
                                                      versions_recorded=recorded))
        exclusive_json(target / "quality_report.json", {"session": "tree-calm-101", "accepted": accepted})
        for name in (*manifest.TABLES, "polls.parquet", "poll_parts.parquet"):
            if name not in ("quality_report.json", "session.json"):
                (target / name).write_bytes(b"derived")
        return 0 if accepted else 3

    def exercise(self, expected, capture=None, derive=None):
        with patch.object(launch, "capture", capture or self.synthetic), patch.object(launch, "derive", derive or self.tables):
            self.assertEqual(launch.record(self.primary, self.backup, "tree-calm-101", self.source), expected == "accepted")
        attempt, = (self.primary / "attempts").iterdir()
        self.assertEqual(archive.verify_pair(self.primary, self.backup, attempt.name), expected)
        for parent in (self.primary, self.backup):
            raw = parent / "attempts" / attempt.name / "raw"
            self.assertEqual(archive.read(raw / "policy.json"), NETWORKS["tree"].policy())
            for name in ("client-1.csv", "sink-2.csv", "events.db", "controller.log", "links.csv"):
                self.assertEqual((raw / name).read_bytes(), b"original")
        return attempt

    def test_success_and_readback_tampering(self):
        attempt = self.exercise("accepted")
        (self.backup / "attempts" / attempt.name / "raw/events.db").write_bytes(b"tampered")
        with self.assertRaises(ValueError):
            archive.verify_pair(self.primary, self.backup, attempt.name)

    def test_rejected_retains_every_original(self):
        self.exercise("rejected", derive=lambda *args: self.tables(*args, accepted=False))

    def test_build_requires_new_target_and_does_not_edit_raw(self):
        from datalab import build
        with archive.reserve(self.primary, "tree-calm-101", metadata=self.metadata) as attempt:
            self.synthetic(attempt, "tree-calm-101", None, None, {})
            raw = attempt / "raw"
            target = attempt / "derived" / str(uuid4())
            digest = manifest.seal(raw)
            with patch.dict(os.environ, SYNGUARD_ATTEMPT_ID=attempt.name), \
                    patch.object(build, "_tables", return_value=False) as tables:
                self.assertFalse(build.build(raw, target, digest))
                with self.assertRaises(FileExistsError):
                    build.build(raw, target, digest)
                with self.assertRaises(ValueError):
                    build.build(raw, raw, digest)
                tables.assert_called_once_with(raw, target)
            manifest.verify(raw, digest)

    def test_container_start_failure_never_takes_over_other_container(self):
        with archive.reserve(self.primary, "pilot") as attempt, \
                patch.dict(os.environ, SYNGUARD_AI_IMAGE="sha256:" + "f" * 64), patch.object(launch.subprocess, "run") as run:
            run.return_value.returncode = 1
            with self.assertRaises(RuntimeError):
                launch.capture(attempt, "pilot", "source", None, {})
            self.assertEqual(run.call_count, 1)
            self.assertEqual(run.call_args.args[0][:2], ["docker", "run"])

    def test_partial_capture_is_retained_without_starting_build(self):
        def crash(attempt, name, source, log, codes):
            self.synthetic(attempt, name, source, log, codes)
            (attempt / "raw/telemetry.end.json").rename(attempt / "raw/partial")
        self.exercise("incomplete", capture=crash, derive=lambda *args: self.fail("No build expected"))

    def test_shutdown_failure_retains_originals_and_status(self):
        def crash(attempt, name, source, log, codes):
            self.synthetic(attempt, name, source, log, codes)
            codes["close_lab"] = 1
            raise OSError("shutdown")
        attempt = self.exercise("failed", capture=crash)
        self.assertEqual(archive.read(attempt / "audit/end.json")["exit_codes"]["close_lab"], 1)

    def test_failed_build_remains_verifiable(self):
        self.exercise("failed", derive=lambda *args: 1)

    def test_false_success_without_tables_is_quarantined(self):
        self.exercise("incomplete", derive=lambda *args: 0)

    def test_failed_copy_is_not_accepted(self):
        with patch.object(launch, "capture", self.synthetic), patch.object(launch, "derive", self.tables), \
                patch.object(manifest.shutil, "copyfileobj", side_effect=OSError("disk full")), self.assertRaises(OSError):
            launch.record(self.primary, self.backup, "tree-calm-101", self.source)
        attempt, = (self.primary / "attempts").iterdir()
        self.assertTrue((self.backup / "attempts" / attempt.name).exists())
        self.assertTrue((attempt / "raw/recording.gz").exists())
        with self.assertRaises(FileNotFoundError):
            archive.verify_pair(self.primary, self.backup, attempt.name)

    def test_missing_end_or_invalid_gzip_cannot_pass(self):
        for mode in ("no_end", "gzip", "short", "duplicate_start"):
            with self.subTest(mode=mode), archive.reserve(self.primary, "tree-calm-101", metadata=self.metadata) as attempt:
                self.synthetic(attempt, "tree-calm-101", None, None, {})
                raw = attempt / "raw"
                data = (raw / "recording.gz").read_bytes()
                if mode == "no_end":
                    (raw / "telemetry.end.json").rename(raw / "unexpected.json")
                elif mode == "gzip":
                    (raw / "recording.gz").write_bytes(data[:-1])
                else:
                    tail = b"X" if mode == "short" else frames.pack_json(frames.START, {})
                    (raw / "recording.gz").write_bytes(gzip.compress(gzip.decompress(data) + tail))
                with self.assertRaises((OSError, ValueError, EOFError)):
                    archive.validate_raw(raw, attempt.name)

    def test_all_job_results_collected(self):
        with patch.object(launch, "settings", return_value=(self.primary, self.backup)), \
                patch.object(launch, "record", side_effect=[False, OSError("partial"), True]) as run, \
                patch.dict(os.environ, PARALLEL="1"):
            self.assertEqual(launch.main("fixture", ["a", "b", "c"]), 1)
            self.assertEqual(run.call_count, 3)
