"""Strikes and operator approvals (specs/07-VAL.md, section 6). On disk, so a restart does not reset them.

Every committee deny is a strike on (username, tool, target). Three live strikes in 30 minutes and the committee is
no longer asked: an operator must approve. An approval lets exactly one matching call through.
"""
import sqlite3
import threading
import time
from pathlib import Path

WINDOW = 30 * 60
LIMIT = 3


class Throttle:
    def __init__(self, state_dir, clock=None):
        Path(state_dir).mkdir(parents=True, exist_ok=True)
        self.path, self.clock, self._lock = Path(state_dir) / "val.sqlite", clock or (lambda: time.time()), \
            threading.Lock()
        with self._db() as db:
            db.execute("CREATE TABLE IF NOT EXISTS strikes (username TEXT, tool TEXT, target TEXT, ts REAL)")
            db.execute("CREATE TABLE IF NOT EXISTS approvals (username TEXT, tool TEXT, target TEXT, ts REAL)")

    def _db(self):
        return _Commit(sqlite3.connect(self.path))

    def strike(self, username, tool, target) -> None:
        with self._lock, self._db() as db:
            db.execute("INSERT INTO strikes VALUES (?, ?, ?, ?)", (username, tool, target, self.clock()))

    def count(self, username, tool, target) -> int:
        with self._lock, self._db() as db:
            return db.execute("SELECT COUNT(*) FROM strikes WHERE username = ? AND tool = ? AND target = ? "
                              "AND ts > ?", (username, tool, target, self.clock() - WINDOW)).fetchone()[0]

    def live(self) -> list[dict]:
        with self._lock, self._db() as db:
            rows = db.execute("SELECT username, tool, target, COUNT(*), MAX(ts) FROM strikes WHERE ts > ? "
                              "GROUP BY username, tool, target ORDER BY MAX(ts) DESC", (self.clock() - WINDOW,))
            return [{"username": u, "tool": t, "target": g, "strikes": n, "last": ts, "needs_approval": n >= LIMIT}
                    for u, t, g, n, ts in rows]

    def approve(self, username, tool, target) -> None:
        with self._lock, self._db() as db:
            db.execute("DELETE FROM strikes WHERE username = ? AND tool = ? AND target = ?", (username, tool, target))
            db.execute("INSERT INTO approvals VALUES (?, ?, ?, ?)", (username, tool, target, self.clock()))

    def take_approval(self, username, tool, target) -> bool:
        """True once per approval: the next matching call goes through."""
        with self._lock, self._db() as db:
            row = db.execute("SELECT rowid FROM approvals WHERE username = ? AND tool = ? AND target = ? LIMIT 1",
                             (username, tool, target)).fetchone()
            if row:
                db.execute("DELETE FROM approvals WHERE rowid = ?", row)
            return row is not None


class _Commit:
    """A connection that commits and closes at the end of a with block."""

    def __init__(self, db):
        self.db = db

    def __enter__(self):
        return self.db

    def __exit__(self, *exc):
        if exc[0] is None:
            self.db.commit()
        self.db.close()
