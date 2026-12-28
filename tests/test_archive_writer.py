"""Synthetic acceptance tests for one-shot recording writers."""
from concurrent.futures import ThreadPoolExecutor
import gzip
import io
import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest import mock
from uuid import uuid4

from telemetry import feed, frames, worker
from telemetry.archive_paths import new_session

START = frames.pack_json(frames.START, {"policy": {}})


class ArchiveWriter(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.attempt = str(uuid4())
        self.enterContext(mock.patch.dict(os.environ, SYNGUARD_ATTEMPT_ID=self.attempt))
        self.raw = new_session(self.root / "raw", self.attempt)

    def reject(self, folder):
        def snapshot():
            return {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in folder.iterdir() if p.is_file()}
        before = snapshot()
        with mock.patch.object(feed.subprocess, "Popen") as launch:
            with self.assertRaises(OSError):
                feed.Feed({"record"}, folder, {}, self.fail)
            launch.assert_not_called()
        with self.assertRaises((OSError, ValueError)):
            worker.work(io.BytesIO(START), folder, True, False)
        self.assertEqual(snapshot(), before)

    def test_unreserved_and_mismatched_directories(self):
        old = self.root / "arbitrary" / "raw"
        old.mkdir(parents=True)
        self.reject(old)
        (old / "notes").write_bytes(b"preserve")
        self.reject(old)
        self.reject(self.root / "raw" / ".." / "raw")
        for attempt in ("", str(uuid4())):
            with mock.patch.dict(os.environ, SYNGUARD_ATTEMPT_ID=attempt):
                self.reject(self.raw)

    def test_even_unrequested_outputs_prevent_restart(self):
        for name in ("features.csv.gz", "worker.json", "recording.gz", "telemetry.end.json", "run.json"):
            with self.subTest(name=name):
                parent = self.root / name
                parent.mkdir()
                raw = new_session(parent / "raw", self.attempt)
                (raw / name).write_bytes(b"old")
                self.reject(raw)

    def test_linked_parent(self):
        target = self.root / "parent"
        target.mkdir()
        new_session(target / "raw", self.attempt)
        link = self.root / "alias"
        if os.name == "nt":
            import _winapi
            try:
                _winapi.CreateJunction(str(target), str(link))
            except PermissionError as error:
                self.skipTest(str(error))
        else:
            link.symlink_to(target, target_is_directory=True)
        self.reject(link / "raw")

    def test_exclusive_output_after_precheck(self):
        path = self.raw / "recording.gz"
        path.write_bytes(b"other writer")
        with self.assertRaises(FileExistsError):
            worker.Output(path)
        self.assertEqual(path.read_bytes(), b"other writer")

    def test_simultaneous_claims_after_both_checks(self):
        gate = threading.Barrier(2)
        check = worker.check_writer

        def sync(folder):
            checked = check(folder)
            gate.wait(timeout=10)
            return checked

        def claim(features):
            try:
                worker.work(io.BytesIO(START), self.raw, True, features)
                return True
            except FileExistsError:
                return False

        with mock.patch.object(worker, "check_writer", sync), ThreadPoolExecutor(2) as pool:
            self.assertCountEqual(pool.map(claim, [False, True]), [True, False])
        self.assertEqual(gzip.decompress((self.raw / "recording.gz").read_bytes()), START)
        end = json.loads((self.raw / "telemetry.end.json").read_text())
        self.assertEqual(end, {"attempt_id": self.attempt, "frames": 1})
        self.reject(self.raw)

    def test_truncated_input_keeps_previous_frames_without_end(self):
        for tail in (START[:2], START[:-1]):
            with self.assertRaises(EOFError):
                list(frames.read(io.BytesIO(tail), strict=True))
            self.assertEqual(list(frames.read(io.BytesIO(tail))), [])
        with self.assertRaises(EOFError):
            worker.work(io.BytesIO(START + START[:-1]), self.raw, True, True)
        self.assertEqual(gzip.decompress((self.raw / "recording.gz").read_bytes()), START)
        self.assertFalse((self.raw / "telemetry.end.json").exists())
        self.reject(self.raw)

    def test_close_failure_preserves_both_outputs_and_reports_failure(self):
        close = worker.Output.close
        closed = []

        def fail_first(output):
            close(output)
            closed.append(output)
            if len(closed) == 1:
                raise OSError("write failed")

        with mock.patch.object(worker.Output, "close", fail_first), self.assertRaises(OSError):
            worker.work(io.BytesIO(START), self.raw, True, True)
        self.assertEqual(len(closed), 2)
        self.assertTrue(all(output.raw.closed for output in closed))
        self.assertEqual(json.loads((self.raw / "worker.json").read_text())["stopped"], "OSError")
        self.assertFalse((self.raw / "telemetry.end.json").exists())
        self.reject(self.raw)
