"""Recursive archive seals and the legacy table-only command line.

    python -m datalab.manifest <folder>                  writes the list to the output, in the format of sha256sum
    python -m datalab.manifest <folder> <list>           checks the folder against a list
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import sys

# The logs of a session are not a part of the data set
TABLES = ("session.json", "counters.parquet", "ports.parquet", "windows.parquet", "labels.csv", "clients.csv", "links.parquet", "load.csv", "decisions.csv", "quality_report.json")
_SEAL = "manifest.jsonl"


def _entry(path):
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise ValueError(f"Archive links and reparse points are forbidden: {path}")
    if not stat.S_ISDIR(info.st_mode) and (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1):
        raise ValueError(f"Expected a regular file without hard links: {path}")
    return info


def _directory(path):
    # Keep the historical standalone table CLI independent of the recording modules.
    from telemetry.archive_paths import check_directory
    return check_directory(path)


def _scan(root):
    """List actual entries, including hidden files. Propagate enumeration errors."""
    directories, files = [root], []
    for directory in directories:
        for path in directory.iterdir():
            name = path.relative_to(root).as_posix()
            if len(name.encode("utf-8")) > 1024:
                raise ValueError(f"Archive path exceeds 1024 bytes: {name}")
            if stat.S_ISDIR(_entry(path).st_mode):
                directories.append(path)
            elif name != _SEAL:
                files.append(name)
    return directories, sorted(files)


def _read(path):
    _directory(path.parent)
    info = _entry(path)
    if not stat.S_ISREG(info.st_mode):
        raise ValueError(f"Expected an archive file: {path}")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    stream = os.fdopen(os.open(path, flags), "rb")
    if not os.path.samestat(info, os.fstat(stream.fileno())):
        stream.close()
        raise ValueError(f"Archive entry replaced while opening: {path}")
    return stream


def _inventory(root, files, *, sync=False):
    for name in files:
        with _read(root / name) as stream:
            info = os.fstat(stream.fileno())
            value = hashlib.file_digest(stream, "sha256").hexdigest()
            if sync and os.name == "posix":
                os.fsync(stream.fileno())
            after = os.fstat(stream.fileno())
            if after.st_size != info.st_size or after.st_mtime_ns != info.st_mtime_ns:
                raise ValueError(f"Archive changed while hashing: {name}")
        row = dict(relative_path=name, file_bytes=info.st_size, file_sha256=value)
        yield name, (json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")


def _sync_directories(directories):
    if os.name == "posix":
        for path in reversed(directories):
            fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)


def seal(folder: Path) -> str:
    """Seal a closed section once. The caller stores the digest in the external catalog."""
    root = _directory(Path(folder))
    directories, files = _scan(root)
    checksum = hashlib.sha256()
    with (root / _SEAL).open("xb") as output:
        for _, line in _inventory(root, files, sync=True):
            output.write(line)
            checksum.update(line)
        output.flush()
        os.fsync(output.fileno())
    _sync_directories(directories)
    expected = checksum.hexdigest()
    verify(root, expected)
    return expected


def _verified_tree(root, expected):
    directories, files = _scan(root)
    checksum = hashlib.sha256()
    # Compare canonical rows directly. Never interpret paths from an untrusted manifest.
    with _read(root / _SEAL) as source:
        for name, line in _inventory(root, files):
            if source.read(len(line)) != line:
                raise ValueError(f"Archive inventory mismatch at {name}")
            checksum.update(line)
        if source.read(1) or checksum.hexdigest() != expected:
            raise ValueError("Archive manifest differs from the catalog")
    return directories, files


def verify(folder: Path, expected: str) -> None:
    """Require both the complete inventory and the independently stored seal."""
    _verified_tree(_directory(Path(folder)), expected)


def restore(folder: Path, destination: Path, expected: str) -> None:
    """Copy a verified section to a fresh sibling or separate volume. Keep failed copies."""
    root = _directory(Path(folder))
    destination = Path(destination)
    if destination.name in ("", ".."):
        raise ValueError("Expected a new archive directory")
    parent = _directory(destination.parent)
    target = parent / destination.name
    if parent.resolve(strict=True).is_relative_to(root.resolve(strict=True)):
        raise ValueError("Restore destination inside source archive")
    directories, files = _verified_tree(root, expected)
    targets = [target / directory.relative_to(root) for directory in directories]
    for directory in targets:
        _directory(directory.parent)
        directory.mkdir(mode=0o700)
    # Copy the manifest last, then verify the actual destination bytes.
    for name in [*files, _SEAL]:
        _directory((target / name).parent)
        with _read(root / name) as source, (target / name).open("xb") as output:
            shutil.copyfileobj(source, output, length=1024 * 1024)
            output.flush()
            os.fsync(output.fileno())
    _sync_directories([parent, *targets])
    verify(target, expected)


def digest(path):
    with open(path, "rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def manifest(folder):
    """The digest of every table, by its path in the data set."""
    folder = Path(folder)
    return {path.relative_to(folder).as_posix(): digest(path) for path in sorted(folder.glob("*/*"))
            if path.name in TABLES or path.match("observation-*.csv") or path.name == "observation-summary.json"}


def differences(folder, lines):
    """What is changed, missing or new, compared with a list."""
    known = {name: value for value, name in (line.split(maxsplit=1) for line in lines if line.strip())}
    now = manifest(folder)
    return ([f"changed: {name}" for name in known if name in now and now[name] != known[name]] + [f"missing: {name}" for name in known if name not in now]
            + [f"new: {name}" for name in now if name not in known])


def main():
    if len(sys.argv) > 2:
        wrong = differences(sys.argv[1], Path(sys.argv[2]).read_text(encoding="utf-8").splitlines())
        print("\n".join(wrong) or "Everything is as it was recorded")
        sys.exit(1 if wrong else 0)
    sys.stdout.reconfigure(newline="\n")  # Also on Windows, or sha256sum cannot read the list
    print("\n".join(f"{value}  {name}" for name, value in manifest(sys.argv[1]).items()))


if __name__ == "__main__":
    main()
