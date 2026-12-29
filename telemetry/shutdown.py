"""Explicit one-way stop command for the recording lab, never a network service."""
import json
import time

from telemetry.archive_paths import exclusive_json

COMMAND = b"finish-telemetry\n"


def drain(controller, stream, say):
    """Runs on a dedicated thread. An accidental EOF is NOT a clean shutdown."""
    try:
        if stream.readline(len(COMMAND) + 1) != COMMAND:
            return
        controller._finish_poll_trace()
        feed = controller.telemetry
        feed.close(seconds=20)
        if feed.process.returncode != 0 or feed.thread.is_alive():
            raise RuntimeError("Telemetry worker did not shut down cleanly")
        exclusive_json(feed.folder / "drained.json", {"attempt_id": feed.attempt_id})
    except Exception as error:
        say(f"[!] Telemetry shutdown failed: {type(error).__name__}")


def request_close(process, folder, attempt_id, timeout=25):
    """Wait only in the session supervisor, after the session has finished."""
    if process.poll() is not None:
        return False
    try:
        with process.stdin as channel:
            channel.write(COMMAND)
            channel.flush()
    except (OSError, ValueError):
        return False
    deadline = time.monotonic() + timeout
    while process.poll() is None and time.monotonic() < deadline:
        try:
            note = json.loads((folder / "drained.json").read_text(encoding="utf-8"))
            return note == {"attempt_id": attempt_id}
        except (FileNotFoundError, json.JSONDecodeError):
            time.sleep(0.05)
    return False
