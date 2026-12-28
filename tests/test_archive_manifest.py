"""Z03 checks use only synthetic archives under a private temporary directory."""
import hashlib
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from datalab.manifest import restore, seal, verify


class ArchiveManifestTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        self.source = self.base / "attempt"
        self.target = self.base / "backup"
        self.manifest = self.source / "manifest.jsonl"
        self.log = self.source / "raw" / "nested" / "işlem.log"
        self.log.parent.mkdir(parents=True)
        self.log.write_bytes(b"source")
        (self.source / "empty").mkdir()
        (self.source / ".hidden").write_bytes(b"")
        (self.source / "raw.log").write_bytes(b"failed")
        self.inner = seal(self.source / "raw")

    def test_sorted_recursive_inventory_and_verified_round_trip(self):
        expected = seal(self.source)
        self.assertEqual(expected, hashlib.sha256(self.manifest.read_bytes()).hexdigest())
        rows = [json.loads(line) for line in self.manifest.read_bytes().splitlines()]
        self.assertEqual([row["relative_path"] for row in rows],
                         [".hidden", "raw.log", "raw/manifest.jsonl", "raw/nested/işlem.log"])
        for row in rows:
            name = row["relative_path"]
            data = (self.source / name).read_bytes()
            self.assertEqual(row, dict(relative_path=name, file_bytes=len(data),
                                       file_sha256=hashlib.sha256(data).hexdigest()))
        restore(self.source, self.target, expected)
        recovered = self.base / "restored"
        restore(self.target, recovered, expected)
        verify(recovered / "raw", self.inner)
        self.assertTrue((recovered / "empty").is_dir())
        for name in ["manifest.jsonl", *(row["relative_path"] for row in rows)]:
            self.assertEqual((recovered / name).read_bytes(), (self.source / name).read_bytes())

    def assert_invalid_source(self, expected):
        with self.assertRaises(ValueError):
            verify(self.source, expected)
        with self.assertRaises(ValueError):
            restore(self.source, self.target, expected)
        self.assertFalse(self.target.exists())

    def test_one_byte_change(self):
        expected = seal(self.source)
        self.log.write_bytes(b"sourcE")
        self.assert_invalid_source(expected)

    def test_missing_file(self):
        expected = seal(self.source)
        self.log.rename(self.base / "withheld")
        self.assert_invalid_source(expected)

    def test_extra_file(self):
        expected = seal(self.source)
        (self.log.parent / "late.log").touch()
        self.assert_invalid_source(expected)

    def test_catalog_and_manifest_are_both_required(self):
        expected = seal(self.source)
        self.assert_invalid_source("0" * 64)
        with self.manifest.open("ab") as stream:
            stream.write(b'{"relative_path":"../escape"}\n')
        self.assert_invalid_source(expected)
        self.assert_invalid_source(hashlib.sha256(self.manifest.read_bytes()).hexdigest())

    def test_no_overwrite_or_restore_into_source(self):
        expected = seal(self.source)
        before = self.manifest.stat().st_mtime_ns
        with self.assertRaises(FileExistsError):
            seal(self.source)
        self.assertEqual(self.manifest.stat().st_mtime_ns, before)
        self.target.mkdir()
        with self.assertRaises(FileExistsError):
            restore(self.source, self.target, expected)
        self.assertEqual(list(self.target.iterdir()), [])
        with self.assertRaises(ValueError):
            restore(self.source, self.source / "empty" / "copy", expected)
        self.assertEqual(list((self.source / "empty").iterdir()), [])
        verify(self.source, expected)

    def test_reject_hard_link_even_when_bytes_are_identical(self):
        try:
            (self.base / "alias").hardlink_to(self.log)
        except PermissionError as error:
            self.skipTest(f"Hard link creation unavailable: {error}")
        with self.assertRaises(ValueError):
            seal(self.source)
        self.assertFalse(self.manifest.exists())

    def test_reject_directory_link_in_tree_and_ancestors(self):
        expected = seal(self.source)
        link = self.base / "alias"
        try:
            if os.name == "nt":
                import _winapi
                _winapi.CreateJunction(str(self.source), str(link))
            else:
                link.symlink_to(self.source, target_is_directory=True)
        except PermissionError as error:
            self.skipTest(f"Directory link creation unavailable: {error}")
        with self.assertRaises(ValueError):
            verify(link / "raw", self.inner)
        with self.assertRaises(ValueError):
            restore(self.source / "raw", link / "empty" / "copy", self.inner)
        self.assertFalse((self.source / "empty" / "copy").exists())
        with self.assertRaises(ValueError):
            seal(self.base)
        verify(self.source, expected)

    def test_interrupted_copy_preserves_partial_target_and_source(self):
        expected = seal(self.source)
        with patch("datalab.manifest.shutil.copyfileobj", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                restore(self.source, self.target, expected)
        self.assertTrue((self.target / ".hidden").is_file())
        self.assertFalse((self.target / "manifest.jsonl").exists())
        with self.assertRaises(FileExistsError):
            restore(self.source, self.target, expected)
        verify(self.source, expected)

    def test_destination_is_read_back_after_copy(self):
        expected = seal(self.source)
        with patch("datalab.manifest.shutil.copyfileobj", return_value=None):
            with self.assertRaises(ValueError):
                restore(self.source, self.target, expected)
        verify(self.source, expected)

    def test_seal_never_reports_success_after_sync_failure(self):
        with patch("datalab.manifest.os.fsync", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                seal(self.source)
        self.assertEqual(self.log.read_bytes(), b"source")
        verify(self.source / "raw", self.inner)
