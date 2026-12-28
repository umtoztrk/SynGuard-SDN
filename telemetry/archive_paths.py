"""Shared, standard-library-only admission checks for recording writers."""
import json
import os
from pathlib import Path
import stat
from uuid import UUID


def check_directory(folder):
    folder = Path(folder)
    if ".." in folder.parts:
        raise ValueError("Parent traversal is not a recording path")
    folder = folder.absolute()
    for part in (*reversed(folder.parents), folder):
        info = part.lstat()
        if not stat.S_ISDIR(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise ValueError(f"Not a plain directory: {part}")
    return folder


def exclusive_json(path, data):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(data, stream, allow_nan=False, sort_keys=True)
        stream.flush()
        os.fsync(stream.fileno())


def new_session(folder, attempt_id):
    folder = Path(folder)
    if str(UUID(attempt_id)) != attempt_id or folder.name != "raw":
        raise ValueError("Invalid attempt or raw directory")
    check_directory(folder.parent)
    folder.mkdir(mode=0o700)
    exclusive_json(folder / "session.start.json", {"attempt_id": attempt_id})
    return folder


def check_writer(folder):
    folder = check_directory(folder)
    marker = folder / "session.start.json"
    expected = os.environ.get("SYNGUARD_ATTEMPT_ID", "")
    if (folder.name != "raw" or not expected or str(UUID(expected)) != expected
            or not stat.S_ISREG(marker.lstat().st_mode) or marker.stat().st_nlink != 1
            or json.loads(marker.read_text(encoding="utf-8")) != {"attempt_id": expected}):
        raise ValueError("No active raw recording reservation")
    for name in ("recording.gz", "features.csv.gz", "worker.json", "telemetry.end.json", "producer.json", "drained.json",
                 "run.json", "manifest.jsonl", "session.json", "quality_report.json"):
        if os.path.lexists(folder / name):
            raise FileExistsError(folder / name)
    return folder
