"""Host-side lifecycle for append-only recording attempts. No network or lab imports."""
from contextlib import contextmanager
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import time
from uuid import UUID, uuid4

from datalab import manifest, quality, versions
from telemetry import frames, recording
from telemetry.archive_paths import check_directory, exclusive_json


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def initialize(path, role):
    """Provision a NEW private root. Never adopt an existing (even empty) directory."""
    path = Path(path).absolute()
    if role not in ("primary", "backup"):
        raise ValueError("Unknown archive role")
    check_directory(path.parent)
    project = Path(__file__).resolve().parents[1]
    if (path.is_relative_to(project) or any(
            os.path.lexists(parent / marker) for parent in path.parents
            for marker in (".synguard.json", "session.json", "run.json", "recording.gz", "manifest.jsonl"))):
        raise ValueError("Choose a dedicated archive outside source and existing recordings")
    path.mkdir(mode=0o700)
    for sub in ("attempts", "locks", "catalog"):
        (path / sub).mkdir(mode=0o700)
    exclusive_json(path / ".synguard.json", {"role": role, "version": 1})
    return path


def root(path, role):
    path = check_directory(path)
    marker = path / ".synguard.json"
    if marker.is_symlink() or read(marker) != {"role": role, "version": 1}:
        raise ValueError("Not an initialized archive")
    for sub in ("attempts", "locks", "catalog"):
        check_directory(path / sub)
    return path


@contextmanager
def plan_lock(directory, key):
    # Persistent lock inode, released by the OS even on abnormal termination.
    path = directory / hashlib.sha256(key.encode()).hexdigest()
    if os.path.lexists(path) and (path.is_symlink() or not path.is_file() or path.stat().st_nlink != 1):
        raise ValueError("Invalid lock")
    with path.open("a+b") as lock:
        lock.seek(0)
        if os.name == "nt":
            import msvcrt
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


@contextmanager
def reserve(primary, name, *, metadata=None):
    primary = root(primary, "primary")
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,95}", name):
        raise ValueError("Invalid session ID")
    with plan_lock(primary / "locks", name):
        attempt = primary / "attempts" / str(uuid4())
        attempt.mkdir(mode=0o700)
        (attempt / "audit").mkdir()
        (attempt / "derived").mkdir()
        exclusive_json(attempt / "audit/start.json", {
            **(metadata or {}), "session_id": name, "attempt_id": attempt.name, "clock_id": str(uuid4()),
            "start_mono_ns": time.monotonic_ns(), "start_utc_ns": time.time_ns()})
        yield attempt


def validate_raw(raw, attempt_id):
    """Only new v2 attempts can be admitted. Historical v1 remains read-only."""
    for name in ("session.start.json", "telemetry.end.json", "drained.json", "producer.json"):
        if read(raw / name)["attempt_id"] != attempt_id:
            raise ValueError("Wrong attempt")
    decoder = recording.Decoder()
    with gzip.open(raw / "recording.gz", "rb") as stream:
        for kind, data in frames.read(stream, strict=True):
            decoder.push(kind, data)
            if decoder.version != 2:
                raise ValueError("Expected v2 START")
    decoder.finish()
    if decoder.version != 2 or decoder.start["attempt_id"] != attempt_id:
        raise ValueError("Missing or foreign stream")
    producer = read(raw / "producer.json")
    if decoder.end != producer:
        raise ValueError("Producer sidecar differs from END")
    worker = read(raw / "worker.json")
    footer = read(raw / "telemetry.end.json")
    if (worker["recording_version"] != 2 or decoder.delivered != worker["frames"] or
            any(footer[field] != worker[field] for field in ("frames", "persisted", "lost_frames", "write_errors"))):
        raise ValueError("Incomplete worker confirmation")
    integrity = quality.recording_loss(decoder.dropped, worker, producer)
    if not integrity["passed"]:
        raise ValueError(integrity["detail"])
    with gzip.open(raw / "features.csv.gz", "rb") as stream:
        if not stream.read(1):
            raise ValueError("Empty features")
        while stream.read(1024 * 1024):
            pass
    context = read(raw / "provenance.json")
    for anchor in (context, decoder.start):
        if str(UUID(anchor["clock_id"])) != anchor["clock_id"]:
            raise ValueError("Invalid clock domain")
        recording.number(anchor["start_mono_ns"])
        recording.number(anchor["start_utc_ns"])
    run, policy = read(raw / "run.json"), read(raw / "policy.json")
    versions.verify(context, run["plan"], policy)
    fields = versions.validate(context)
    if (context["attempt_id"] != attempt_id or run["attempt_id"] != attempt_id or
            run["versions_recorded"] != fields or versions.validate(decoder.start) != fields or
            decoder.start["fingerprint"] != context["feature_fingerprint"] or decoder.start["policy"] != policy or
            context["mitigation_mode"] != versions.mitigation_mode({"MITIGATION": decoder.start["mitigation"]}) or
            run["commit"] != fields["source_commit"] or bool(run["is_changed"]) != fields["source_dirty"]):
        raise ValueError("Inconsistent recording provenance")
    return context


def validate_result(attempt, digest):
    """A process exit alone cannot qualify a missing or rejected table set."""
    raw = attempt / "raw"
    manifest.verify(raw, digest)
    context = validate_raw(raw, attempt.name)
    if read(attempt / "audit/start.json") != context:
        raise ValueError("Archive reservation differs from the recording")
    if context["model_mode"] == "legacy" and read(attempt / "audit/model-load.json") != versions.model_evidence(context):
        raise ValueError("Missing model load evidence")
    run = read(raw / "run.json")
    if run["error"] or run["problems"] or run["plan"]["session"] != read(attempt / "audit/start.json")["session_id"]:
        raise ValueError("Session failed or plan mismatch")
    builds = list((attempt / "derived").iterdir())
    if len(builds) != 1:
        raise ValueError("Expected exactly one completed build")
    tables = check_directory(builds[0])
    source = read(tables / "source.json")
    if (source["raw_manifest"] != digest or source["build_id"] != tables.name
            or source["recorded"] != versions.validate(context)):
        raise ValueError("Wrong raw provenance")
    versions.verify_builder(source["builder"], context)
    for name in (*manifest.TABLES, "polls.parquet", "poll_parts.parquet"):
        if not (tables / name).is_file() or not (tables / name).stat().st_size:
            raise ValueError(f"Missing table: {name}")
    session = read(tables / "session.json")
    if (session["attempt_id"] != attempt.name or session["versions_recorded"] != versions.validate(context)
            or session["session"] != context["session_id"]
            or any(session[field] != source["builder"][field] for field in
                   ("table_version", "feature_version", "feature_fingerprint"))):
        raise ValueError("Inconsistent session table metadata")
    report = read(tables / "quality_report.json")
    if report["session"] != run["plan"]["session"] or report["accepted"] is not True:
        raise ValueError("Quality acceptance missing")


def sync_catalog(path):
    if os.name != "nt":
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def publish(attempt, backup, outcome, codes, raw_digest=None):
    """A failed copy stays where it stopped. Only a matching pair is eligible."""
    if outcome not in ("accepted", "rejected", "failed", "incomplete"):
        raise ValueError("Unknown outcome")
    if outcome == "accepted" and (not raw_digest or codes.get("session") != 0
                                   or codes.get("build") != 0 or any(codes.values())):
        raise ValueError("No valid successful attempt")
    accounting = {}
    if raw_digest:
        raw = attempt / "raw"
        manifest.verify(raw, raw_digest)
        for filename, keys in (("producer.json", ("attempted", "enqueued", "dropped", "last_seq", "queue_peak_bytes")),
                               ("worker.json", ("persisted", "write_errors", "lost_frames"))):
            try:
                data = read(raw / filename)
            except (OSError, ValueError):
                continue  # Preserve incomplete evidence too.
            if isinstance(data, dict):
                if filename == "producer.json":
                    exclusive_json(attempt / "audit/producer.json", data)
                accounting.update({field: data.get(field) for field in keys})
    exclusive_json(attempt / "audit/end.json", {
        **accounting, "outcome": outcome, "exit_codes": codes, "raw_manifest": raw_digest,
        "end_mono_ns": time.monotonic_ns()})
    digest = manifest.seal(attempt)
    sync_catalog(attempt.parent)
    manifest.verify(attempt, digest)
    entry = {"attempt_id": attempt.name, "manifest_sha256": digest, "outcome": outcome}
    primary = attempt.parent.parent
    # One exclusive catalog record per attempt. No interleaved JSONL appends.
    name = attempt.name + ".json"
    destination = backup / "attempts" / attempt.name
    try:
        manifest.restore(attempt, destination, digest)
        manifest.verify(destination, digest)
    except Exception:
        # A successful build is still quarantined until both catalogs agree.
        exclusive_json(primary / "catalog" / name, dict(entry, outcome="incomplete"))
        sync_catalog(primary / "catalog")
        raise
    exclusive_json(backup / "catalog" / name, entry)
    sync_catalog(backup / "catalog")
    exclusive_json(primary / "catalog" / name, entry)
    sync_catalog(primary / "catalog")
    return digest


def verify_pair(primary, backup, attempt_id):
    if str(UUID(attempt_id)) != attempt_id:
        raise ValueError("Invalid attempt ID")
    records = []
    for location, role in ((primary, "primary"), (backup, "backup")):
        directory = root(location, role)
        entry = read(directory / "catalog" / (attempt_id + ".json"))
        if entry["attempt_id"] != attempt_id:
            raise ValueError("Catalog mismatch")
        manifest.verify(directory / "attempts" / attempt_id, entry["manifest_sha256"])
        records.append(entry)
    if records[0] != records[1]:
        raise ValueError("Backup differs")
    return records[0]["outcome"]


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role", choices=("primary", "backup"))
    parser.add_argument("new_directory", type=Path)
    options = parser.parse_args()
    initialize(options.new_directory, options.role)
