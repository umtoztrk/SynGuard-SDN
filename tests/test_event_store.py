"""The incidents that wait for the dashboard: on a real disk, over a restart, and when the disk is full or broken."""
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, ROOT)

import event_store
from event_store import EventStore


def row(n, revision=1, important=True, age=0.0, block="installed", **more):
    now = time.time()
    return f"{n:032x}", revision, important, now - age, now - age, {"kind": "port" if block == "limited" else "flood", "reason": f"attack {n}", "block": block, **more}


class StoreTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "data" / "events.db"
        self.said = []

    def open(self, **limits):
        store = EventStore(self.path, self.said.append, **limits)
        self.addCleanup(store.close)
        return store

    @staticmethod
    def reasons(store, count=1000):
        return [report["reason"] for _, _, report in store.take(count)]


class Restart(StoreTest):
    def test_waiting_incidents_survive_a_restart_with_their_age(self):
        first = self.open()
        first.put([row(1, age=100), row(2, age=50, block="failed")])
        first.close()
        second = self.open()
        reports = {report["reason"]: report for _, _, report in second.take(10)}
        self.assertEqual(list(reports), ["attack 1", "attack 2"])
        self.assertAlmostEqual(reports["attack 1"]["age"], 100, delta=2)
        self.assertEqual(second.state(), {"waiting": 2, "lost": 0, "refused": 0, "on_disk": True})

    def test_a_killed_controller_loses_nothing_that_was_written(self):
        """A process writes without a pause and is killed in the middle, several times."""
        code = """
import sys; sys.path[:0] = sys.argv[2:4]
from event_store import EventStore
from test_event_store import row
store, start = EventStore(sys.argv[1]), int(sys.argv[4])
for n in range(start, start + 100000):
    store.put([row(n)]); sys.stdout.write(f"{n}\\n"); sys.stdout.flush()
"""
        written = set()
        for start in (0, 100000, 200000):
            process = subprocess.Popen([sys.executable, "-c", code, str(self.path), ROOT, os.path.dirname(__file__), str(start)], stdout=subprocess.PIPE)
            for _ in range(30):
                written.add(int(process.stdout.readline()))
            process.kill()
            written |= {int(line) for line in process.stdout.read().splitlines() if line.strip()}
            process.stdout.close()
            process.wait()
        store = self.open()
        stored = {int(name, 16) for name, _, _ in store.take(100000)}
        self.assertGreaterEqual(len(written), 90)
        self.assertLessEqual(written, stored)
        self.assertLessEqual(len(stored - written), 3, "at most the one that was written when the process was killed")
        self.assertEqual(self.said, [], "the file is not damaged")

    def test_blocks_of_the_last_run_are_not_shown_as_working(self):
        first = self.open()
        first.put([row(1, block="pending"), row(2, block="dropping", age=100), row(3, block="installed", age=5),
                   row(4, block="limited", age=100), row(5, block="limited", age=100, kind="overload")])
        first.close()
        states = {report["reason"][-1]: (report["block"], report["revision"]) for _, _, report in self.open().take(10)}
        self.assertEqual(states, {"1": ("failed", 2), "2": ("expired", 2), "3": ("installed", 1), "4": ("expired", 2), "5": ("limited", 1)}, "an overload has no rule on a switch")

    def test_an_incident_that_was_stored_is_not_sent_again_after_a_restart(self):
        first = self.open()
        first.put([row(1), row(2)])
        first.done([(name, revision) for name, revision, _ in first.take(10)][:1])
        first.close()
        self.assertEqual(self.reasons(self.open()), ["attack 2"])


class Sending(StoreTest):
    def test_one_incident_is_one_row_with_its_latest_state(self):
        store = self.open()
        for revision, block in enumerate(("pending", "installed", "dropping"), 1):
            store.put([row(1, revision, block=block)])
        ((_, revision, report),) = store.take(10)
        self.assertEqual((revision, report["block"], report["revision"]), (3, "dropping", 3))

    def test_a_change_while_the_report_is_on_its_way_is_not_lost(self):
        store = self.open()
        store.put([row(1, 1, block="installed")])
        sent = [(name, revision) for name, revision, _ in store.take(10)]
        store.put([row(1, 2, block="expired")])
        store.done(sent)
        self.assertEqual([(r["block"], r["revision"]) for _, _, r in store.take(10)], [("expired", 2)])

    def test_the_newest_are_sent_first(self):
        store = self.open()
        store.put([row(n, age=100 - n) for n in range(30)])
        self.assertEqual(self.reasons(store, 3), ["attack 27", "attack 28", "attack 29"])

    def test_a_refused_incident_is_kept_and_tried_again_after_a_restart(self):
        first = self.open()
        first.put([row(1), row(2)])
        first.refuse(row(1)[0])
        self.assertEqual((self.reasons(first), first.state()["refused"], first.state()["lost"]), (["attack 2"], 1, 0))
        first.close()
        self.assertEqual(len(self.open().take(10)), 2, "the dashboard may have been updated")


class Limits(StoreTest):
    def test_the_least_important_and_oldest_are_given_up_and_counted(self):
        store = self.open(max_events=10)
        store.put([row(n, important=n % 2 == 0, age=100 - n) for n in range(14)])
        self.assertEqual(self.reasons(store), [f"attack {n}" for n in (0, 2, 4, 6, 8, 9, 10, 11, 12, 13)])
        self.assertEqual((store.state()["lost"], len(self.said)), (4, 1))
        store.close()
        self.assertEqual(self.open(max_events=10).state()["lost"], 4, "the count survives as well")

    def test_the_file_never_grows_beyond_its_size(self):
        size = 256 * 1024
        store = self.open(max_bytes=size)
        most = 0
        for n in range(0, 1500, 10):
            store.put([row(k, age=2000 - k, reason2="x" * 500) for k in range(n, n + 10)])
            if n % 100 == 0:
                most = max(most, sum(f.stat().st_size for f in self.path.parent.iterdir()))
        state = store.state()
        self.assertLessEqual(most, 2 * size, "with the journal of the running transaction")
        self.assertEqual(state["waiting"] + state["lost"], 1500)
        self.assertGreater(state["waiting"], 200)
        self.assertTrue(state["on_disk"])
        self.assertEqual(self.reasons(store, 1), ["attack 1499"], "the newest are kept")

    def test_a_full_disk_does_not_lose_what_fits_into_the_memory(self):
        store = self.open()
        store.put([row(1)])
        real, full = store.db, [True]

        class FullDisk:
            def __getattr__(self, name):
                return getattr(real, name)

            def execute(self, sql, *args):
                if full[0] and sql.startswith(("INSERT", "DELETE", "UPDATE", "COMMIT")):
                    raise sqlite3.OperationalError("database or disk is full")
                return real.execute(sql, *args)

            def executemany(self, sql, *args):
                if full[0]:
                    raise sqlite3.OperationalError("database or disk is full")
                return real.executemany(sql, *args)

        with mock.patch.object(event_store.time, "monotonic", return_value=5000.0) as now:
            store.db = FullDisk()
            store.epoch = time.time() - 5000
            store.put([row(2)])
            self.assertEqual((store.state()["on_disk"], sorted(self.reasons(store))), (False, ["attack 1", "attack 2"]), "both can be sent")
            store.put([row(n) for n in range(3, 1200)])
            state = store.state()
            self.assertEqual((state["waiting"], state["lost"]), (event_store.MAX_IN_MEMORY + 1, 198), "the memory has a limit too")
            sent = [(name, revision) for name, revision, _ in store.take(1001)][:101]
            self.assertIn(row(1)[0], [name for name, _ in sent], "the oldest, on the disk")
            store.done(sent)  # The dashboard still gets them
            self.assertEqual((store.state()["waiting"], len(store.take(2000))), (900, 900), "and none of them twice")
            full[0] = False
            now.return_value += event_store.RETRY_SECONDS + 1
            store.put([row(5000)])
        state = store.state()
        self.assertEqual((state["on_disk"], state["waiting"]), (True, 900 + 1), "those that were not sent, and the new one")
        self.assertEqual(store.db.execute("SELECT count(*) FROM events").fetchone()[0], 901)
        self.assertEqual(len([line for line in self.said if "cannot be written" in line]), 1, "not one line per attempt")

    def test_a_disk_that_cannot_delete_does_not_send_the_same_for_ever(self):
        store = self.open()
        store.put([row(1), row(2)])
        with mock.patch.object(store, "_write", return_value=False):
            store.done([(row(1)[0], 1)])
            self.assertEqual((self.reasons(store), len(store)), (["attack 2"], 1))
        store.put([row(3)])  # Now it works, so the old row is removed as well
        self.assertEqual(store.db.execute("SELECT count(*) FROM events").fetchone()[0], 2)


    def test_a_problem_with_the_disk_changes_neither_the_count_nor_the_states(self):
        store = self.open(max_events=3)
        store.put([row(n, block="pending") for n in range(7)])
        for _ in range(5):
            store._fails(OSError("no access"))
            store.next_try = 0
            store.put([])
        self.assertEqual((store.state()["lost"], store.state()["on_disk"]), (4, True))
        self.assertEqual({(report["block"], revision) for _, revision, report in store.take(10)}, {("pending", 1)})


    def test_many_incidents_at_once_find_room_too(self):
        """They need more than the tenth of a small file that is made free in one step."""
        for count in (20, 40):
            with self.subTest(count=count):
                self.path = self.path.with_name(f"{count}.db")
                store = self.open(max_bytes=200 * 1024)
                for n in range(0, 400, count):
                    store.put([row(n + i, age=400 - n - i, text="x" * 1000) for i in range(count)])
                state = store.state()
                self.assertTrue(state["on_disk"], store.problem)
                self.assertEqual(state["waiting"] + state["lost"], 400)
                self.assertIn(f"{399:032x}", [name for name, _, _ in store.take(1000)], "the newest one is there")
                self.assertLessEqual(self.path.stat().st_size, 200 * 1024)


    def test_the_file_is_opened_again_without_a_new_incident(self):
        """R18. Otherwise a crash could lose incidents long after a short problem."""
        store = self.open()
        with mock.patch.object(event_store.sqlite3, "connect", side_effect=sqlite3.OperationalError("locked")):
            store._fails(OSError("locked"))
            store.put([row(1)])
        self.assertFalse(store.state()["on_disk"])
        store.next_try = 0
        self.assertEqual((store.state()["waiting"], store.state()["on_disk"]), (1, True))
        self.assertEqual(self.reasons(self.open()), ["attack 1"])


class BrokenFile(StoreTest):
    def test_a_damaged_file_is_kept_and_replaced(self):
        for damage in (b"this is not a database" * 50, None):
            with self.subTest(damage=bool(damage)):
                store = self.open()
                store.put([row(n, reason2="x" * 300) for n in range(200)])
                store.close()
                data = bytearray(self.path.read_bytes())
                if damage:
                    data = damage
                else:
                    data[8192:40960] = os.urandom(32768)
                self.path.write_bytes(data)
                store = self.open()
                store.put([row(1)])
                self.assertEqual((self.reasons(store), store.state()["on_disk"]), (["attack 1"], True))
                (broken,) = self.path.parent.glob("*.broken-*")
                self.assertEqual(broken.read_bytes(), data)
                self.assertIn("damaged", self.said[-1])
                store.close()
                broken.unlink()

    def test_a_folder_that_cannot_be_used_does_not_stop_the_controller(self):
        self.path.parent.parent.joinpath("data").write_text("a file, not a folder")
        store = self.open()
        store.put([row(1)])
        self.assertEqual((self.reasons(store), store.state()["on_disk"]), (["attack 1"], False))
        store.done([(row(1)[0], 1)])
        self.assertEqual(len(store), 0)

    def test_nobody_else_can_read_the_file(self):
        self.open()
        if os.name == "posix":
            self.assertEqual((self.path.stat().st_mode & 0o777, self.path.parent.stat().st_mode & 0o777), (0o600, 0o700))


if __name__ == "__main__":
    unittest.main()
