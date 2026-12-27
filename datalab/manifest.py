"""Proves later that nobody has changed a recorded data set: one SHA-256 for each file.

    python -m datalab.manifest <folder>                  writes the list to the output, in the format of sha256sum
    python -m datalab.manifest <folder> <list>           checks the folder against a list
"""
import hashlib
from pathlib import Path
import sys

# The logs of a session are not a part of the data set
TABLES = ("session.json", "counters.parquet", "ports.parquet", "windows.parquet", "labels.csv", "clients.csv", "links.parquet", "load.csv", "decisions.csv", "quality_report.json")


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
