"""Write-ahead journal of twin runs (W10), held actions included. Readable by twin-api only."""
import json
import os
import sqlite3
import threading
import time
from pathlib import Path

KEEP_SECONDS = 24 * 3600
IN_FLIGHT = ("preparing", "sending", "sent")
HELD = "(state = 'held' OR (state IN ('sending', 'sent', 'unknown') AND response != 'null'))"  # or released, unfinished


class Journal:
    """States: preparing -> sending -> sent -> done, or held (blocked), or aborted (nothing left).

    unknown: bytes may have left but no answer came. It waits for a retry of the same request, and is not
    picked up at start-up, because by then a person may have sent the thing another way.

    expired: held for KEEP_SECONDS and never carried out. It cannot be released any more and is never dropped, so that
    the operator gets to see it. Every other run is dropped at that age.
    """

    def __init__(self, path: Path):
        self._lock = threading.Lock()
        os.close(os.open(path, os.O_RDWR | os.O_CREAT, 0o600))  # before SQLite creates it for everyone to read
        os.chmod(path, 0o600)  # and one from an older version; -journal, -wal and -shm take the mode of this file
        self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._db.row_factory = sqlite3.Row
        self._db.execute("""CREATE TABLE IF NOT EXISTS runs (
            run_id TEXT PRIMARY KEY, request_id TEXT, created REAL, state TEXT,
            request TEXT, record TEXT, placeholders TEXT,
            sent TEXT, response TEXT, release TEXT, failure TEXT)""")
        if "failure" not in [c["name"] for c in self._db.execute("PRAGMA table_info(runs)")]:
            self._db.execute("ALTER TABLE runs ADD COLUMN failure TEXT")

    def _query(self, sql, args=()) -> list[sqlite3.Row]:
        with self._lock:
            return self._db.execute(sql, args).fetchall()

    def add(self, run_id, state, request: dict, record: dict, placeholders: dict, response: dict | None = None):
        self.expire()
        self._query("INSERT INTO runs VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                    (run_id, request["request_id"], time.time(), state, json.dumps(request), json.dumps(record),
                     json.dumps(placeholders), None, json.dumps(response), None, None))

    def set(self, run_id, state, **fields):
        """`fields` are column names chosen by this package, never by a request."""
        names = "".join(f", {name} = ?" for name in fields)
        self._query(f"UPDATE runs SET state = ?{names} WHERE run_id = ?",
                    (state, *map(json.dumps, fields.values()), run_id))

    def expire(self):
        """Call this while no run is in progress: one that is being released is not to expire half-way."""
        old = time.time() - KEEP_SECONDS
        for run in self._all(f"{HELD} AND created < ?", old):
            begun = run["state"] != "held"  # its release may have got through, and the operator must know
            self.set(run["run_id"], "expired", failure=(run["failure"] or []) + ["outcome_unknown"] * begun)
        self._query("DELETE FROM runs WHERE created < ? AND state != 'expired'", (old,))

    def release_failed(self, run_id, reasons: list[str]):
        self._query("UPDATE runs SET failure = ? WHERE run_id = ?", (json.dumps(reasons), run_id))

    def get(self, run_id) -> dict | None:
        return self._one("run_id = ?", run_id)

    def by_request(self, request_id) -> dict | None:
        return self._one("request_id = ? AND state != 'aborted' AND created >= ?", request_id, time.time() - KEEP_SECONDS)

    def in_flight(self) -> list[dict]:
        return self._all(f"state IN {IN_FLIGHT} AND created >= ?", time.time() - KEEP_SECONDS)

    def held(self) -> list[dict]:
        """Blocked runs, released ones that did not finish, and those of both that expired."""
        return self._all(f"({HELD} OR state = 'expired')")

    def _one(self, where, *args):
        return next(iter(self._all(where, *args)), None)

    def _all(self, where, *args) -> list[dict]:
        rows = self._query(f"SELECT * FROM runs WHERE {where} ORDER BY created DESC", args)
        raw = ("run_id", "request_id", "created", "state")
        return [{k: r[k] if k in raw else json.loads(r[k] or "null") for k in r.keys()} for r in rows]
