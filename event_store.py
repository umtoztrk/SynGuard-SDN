"""The incidents that the dashboard has not stored yet, in a file that survives a restart of the controller.

Only the threads that report use it, never the one that handles packets. It must not stop the detection:
if the disk is full or broken, the incidents wait in the memory, and the dashboard shows that."""
import json
import os
from pathlib import Path
import sqlite3
import threading
import time

PAGE = 4096
MAX_IN_MEMORY = 1000      # While the disk does not work
RETRY_SECONDS = 10        # Between attempts to use a disk that does not work
FINAL_SECONDS = 60        # The switches delete every block after this time by themselves


class EventStore:
    def __init__(self, path, say=print, max_events=10000, max_bytes=64 * 1024 * 1024):
        """path: the file, or None to keep the incidents only in the memory."""
        self.path, self.say, self.max_events, self.max_bytes = path and Path(path), say, max_events, max_bytes
        self.lock = threading.RLock()  # put is also called by the others
        # The time of day, but it goes on evenly if somebody changes the clock while the controller runs
        self.epoch = time.time() - time.monotonic()
        self.db = None
        self.memory = {}          # Per ID: rows that could not be written
        self.sent = {}            # Per ID: revision of rows that are sent, but could not be deleted
        self.lost = self.refused = 0
        self.problem = None if path else "No file is configured"
        self.is_first = True      # Not opened yet in this run
        self.next_try = 0
        with self.lock:
            self._open()

    def now(self):
        return self.epoch + time.monotonic()

    # ---- the file ----
    def _open(self):
        if not self.path or self.db or time.monotonic() < self.next_try:
            return
        try:
            self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            os.close(os.open(self.path, os.O_CREAT | os.O_RDWR, 0o600))  # It names the hosts of the network
            try:
                self._prepare()
            except sqlite3.DatabaseError as e:
                if type(e) is not sqlite3.DatabaseError:
                    raise  # Locked or not writable. The content is fine.
                self._put_aside(e)
                self._prepare()
            self.problem = None
        except (OSError, sqlite3.Error) as e:
            self._fails(e)

    def _prepare(self):
        db = sqlite3.connect(self.path, timeout=1, check_same_thread=False, isolation_level=None)
        try:
            db.execute(f"PRAGMA page_size = {PAGE}")
            db.execute(f"PRAGMA max_page_count = {max(self.max_bytes // PAGE, 16)}")
            db.execute("PRAGMA synchronous = FULL")
            if db.execute("PRAGMA quick_check").fetchone()[0] != "ok":
                raise sqlite3.DatabaseError("damaged")
            db.execute("""CREATE TABLE IF NOT EXISTS events (id TEXT PRIMARY KEY, revision INTEGER, important INTEGER,
                created REAL, seen REAL, refused INTEGER DEFAULT 0, report TEXT)""")
            db.execute("CREATE TABLE IF NOT EXISTS totals (name TEXT PRIMARY KEY, value INTEGER)")
            if self.is_first:  # Not after a problem with the disk, because then we know better than the file
                self.lost += dict(db.execute("SELECT name, value FROM totals")).get("lost", 0)
                # A newer dashboard may accept what an older one has refused
                db.execute("UPDATE events SET refused = 0")
                self._end_old_blocks(db)
                self.is_first = False
        except BaseException:
            db.close()
            raise
        self.db = db

    # Nobody has watched the switches since the last run, but every block has a time limit
    def _end_old_blocks(self, db):
        for name, seen, text in db.execute("SELECT id, seen, report FROM events").fetchall():
            report = json.loads(text)
            if report["block"] == "pending":
                report["block"] = "failed"  # Nobody knows whether the switch has installed it
            elif (report["block"] in ("installed", "dropping") or report["block"] == "limited" and report["kind"] == "port") and self.now() - seen > FINAL_SECONDS:
                report["block"] = "expired"
            else:
                continue
            db.execute("UPDATE events SET report = ?, revision = revision + 1 WHERE id = ?", (json.dumps(report), name))

    def _put_aside(self, error):
        broken = self.path.with_name(f"{self.path.name}.broken-{int(time.time())}")
        os.replace(self.path, broken)
        self.say(f"[!] The file with the waiting incidents is damaged ({error}). It is kept as {broken.name}, and a new one is used.")

    def _fails(self, error):
        if self.db and "full" not in str(error):  # What is on a full disk can still be read and sent
            self.db.close()
            self.db = None
        if self.problem is None or not self.next_try:
            self.say(f"[!] Waiting incidents cannot be written to {self.path}: {error}. They are kept in the memory.")
        self.problem = str(error)[:100]
        self.next_try = time.monotonic() + RETRY_SECONDS

    # Runs a write with everything it needs to be complete. Returns False if the disk does not work.
    # tries: how often a tenth of the rows may be given up to make room
    def _write(self, work, tries=10):
        self._open()
        if not self.db or time.monotonic() < self.next_try:
            return False
        lost = self.lost
        try:
            self.db.execute("BEGIN IMMEDIATE")
            work(self.db)
            self.db.execute("INSERT OR REPLACE INTO totals VALUES ('lost', ?)", (self.lost,))
            self.db.execute("COMMIT")
            self.problem, self.next_try = None, 0
            return True
        except sqlite3.Error as e:
            self.lost = lost
            is_at_its_limit = tries and self._is_at_its_limit()  # Before the rollback, or the pages of this work are missing
            try:
                if self.db.in_transaction:
                    self.db.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            if is_at_its_limit and self._write(lambda db: self._drop(db, None), 0):
                return self._write(work, tries - 1)
            self._fails(e)
            return False

    # Only then do old rows make room for new ones. If the disk itself is full, deleting them would not help.
    def _is_at_its_limit(self):
        try:
            return self.db.execute("PRAGMA page_count").fetchone()[0] >= 0.9 * self.db.execute("PRAGMA max_page_count").fetchone()[0]
        except sqlite3.Error:
            return False

    # Gives up the least important and oldest rows. count: None for a tenth of them
    def _drop(self, db, count):
        count = count or db.execute("SELECT count(*) / 10 + 1 FROM events").fetchone()[0]
        gone = db.execute("DELETE FROM events WHERE id IN (SELECT id FROM events ORDER BY refused DESC, important, created LIMIT ?)", (count,)).rowcount
        self.lost += gone
        self.say(f"[!] Too many incidents are waiting: the {gone} oldest are given up. {self.lost} are lost in total.")

    # ---- what the controller uses ----
    def put(self, rows):
        """rows: (ID, revision, is an attack, first seen, last seen, report). A newer revision replaces the older one."""
        with self.lock:
            for row in rows:
                self.memory[row[0]] = row

            def write(db):
                db.executemany("""INSERT INTO events (id, revision, important, created, seen, report) VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT (id) DO UPDATE SET revision = excluded.revision, seen = excluded.seen, report = excluded.report, refused = 0""",
                               [(*row[:5], json.dumps(row[5])) for row in self.memory.values()])
                too_many = db.execute("SELECT count(*) FROM events").fetchone()[0] - self.max_events
                if too_many > 0:
                    self._drop(db, too_many)

            if self._write(write):
                self.memory = {}
                self._delete_sent()
            while len(self.memory) > MAX_IN_MEMORY:
                least = min(self.memory.values(), key=lambda row: (row[2], row[3]))
                del self.memory[least[0]]
                self.lost += 1

    # Only a new incident writes to the file. So after a problem, somebody has to try again.
    def _try_again(self):
        if self.path and self.memory and time.monotonic() >= self.next_try:
            self.put([])

    def take(self, count):
        """The newest rows: what happens now is more important than what has waited for a long time.
        Returns the ID, the revision, and the report with its age."""
        with self.lock:
            self._try_again()
            rows = list(self.memory.values())
            if self.db:
                try:
                    rows += [(*row[:5], json.loads(row[5])) for row in self.db.execute(
                        "SELECT id, revision, important, created, seen, report FROM events WHERE refused = 0 ORDER BY created DESC LIMIT ?",
                        (count + len(self.sent) + len(self.memory),)) if row[0] not in self.memory]
                except sqlite3.Error as e:
                    self._fails(e)
            now = self.now()
            rows = [row for row in rows if self.sent.get(row[0], -1) < row[1]]
            rows.sort(key=lambda row: row[3])
            # Ages instead of times, because the clocks of two computers differ
            return [(name, revision, {**report, "event_id": name, "revision": revision,
                                      "age": round(max(0, now - created), 1), "seen_ago": round(max(0, now - seen), 1)})
                    for name, revision, _, created, seen, report in rows[-count:]]

    def done(self, sent):
        """sent: (ID, revision) of the rows that the dashboard has stored. Newer ones stay."""
        with self.lock:
            for name, revision in sent:
                if name in self.memory and self.memory[name][1] <= revision:
                    del self.memory[name]
                self.sent[name] = revision
            while len(self.sent) > self.max_events:
                del self.sent[next(iter(self.sent))]  # The dashboard knows it already, so a second copy does no harm
            self._delete_sent()

    # In small steps: SQLite copies everything that changes to a journal first, and a disk that was full a moment ago
    # may not have room for all of it at once.
    def _delete_sent(self):
        if not self.path:
            self.sent = {}
        while self.sent:
            rows = list(self.sent.items())[:50]
            if not self._write(lambda db: db.executemany("DELETE FROM events WHERE id = ? AND revision <= ?", rows)):
                return
            for name, _ in rows:
                del self.sent[name]

    def refuse(self, name):
        """The dashboard does not accept this row. It stays in the file until the next start."""
        with self.lock:
            self.refused += 1
            if not self._write(lambda db: db.execute("UPDATE events SET refused = 1 WHERE id = ?", (name,))) or name in self.memory:
                self.memory.pop(name, None)
                self.lost += 1

    def state(self):
        with self.lock:
            self._try_again()
            waiting = len(self.memory)
            if self.db:
                try:
                    if not self.memory and not self.sent:
                        waiting = self.db.execute("SELECT count(*) FROM events WHERE refused = 0").fetchone()[0]
                    else:
                        waiting += sum(name not in self.memory and self.sent.get(name, -1) < revision for name, revision
                                       in self.db.execute("SELECT id, revision FROM events WHERE refused = 0"))
                except sqlite3.Error as e:
                    self._fails(e)
            return {"waiting": waiting, "lost": self.lost, "refused": self.refused, "on_disk": self.problem is None}

    def __len__(self):
        return self.state()["waiting"]

    def close(self):
        with self.lock:
            if self.db:
                self.db.close()
                self.db = None
