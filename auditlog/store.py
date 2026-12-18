"""SQLite storage and the hash chain. One process, one lock: seq and the chain cannot fork."""
import hashlib
import json
import sqlite3
import threading
import time
import uuid
from pathlib import Path

ZERO = "0" * 64
HEAD_EVERY = 50

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
  seq        INTEGER PRIMARY KEY,
  event_id   TEXT NOT NULL UNIQUE,
  request_id TEXT NOT NULL,
  session_id TEXT NOT NULL,
  layer      TEXT NOT NULL,
  kind       TEXT NOT NULL,
  verdict    TEXT,
  line       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS events_request ON events (request_id);
CREATE INDEX IF NOT EXISTS events_session ON events (session_id);
CREATE TRIGGER IF NOT EXISTS events_no_update BEFORE UPDATE ON events BEGIN SELECT RAISE(ABORT, 'append only'); END;
CREATE TRIGGER IF NOT EXISTS events_no_delete BEFORE DELETE ON events BEGIN SELECT RAISE(ABORT, 'append only'); END;
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
"""

FILTERS = ("request_id", "session_id", "layer", "kind", "verdict")


def canonical(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def entry_hash(entry: dict) -> str:
    return hashlib.sha256(canonical({k: v for k, v in entry.items() if k != "hash"})).hexdigest()


class StoreError(Exception):
    """The entry was not stored."""


class Store:
    def __init__(self, path: Path):
        self.lock = threading.Lock()
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.executescript(SCHEMA)

    def head(self) -> dict:
        with self.lock:
            return self._head()

    def _head(self) -> dict:
        row = self.db.execute("SELECT seq, line FROM events ORDER BY seq DESC LIMIT 1").fetchone()
        return {"seq": row[0], "hash": json.loads(row[1])["hash"]} if row else {"seq": 0, "hash": ZERO}

    def append(self, writer: str, event: dict, switched_off: bool) -> dict:
        """Store `event` as `writer`. Handles the LOG switch (section 8) and repeated event_ids."""
        with self.lock:
            known = self.db.execute("SELECT seq, line FROM events WHERE event_id = ?", (event["event_id"],)).fetchone()
            if known:
                return {"seq": known[0], "hash": json.loads(known[1])["hash"], "stored": True}
            was_off = self._meta("switch") == "off"
            if switched_off and was_off:
                return {"stored": False}
            written = []
            try:
                self.db.execute("BEGIN IMMEDIATE")
                if switched_off:
                    written.append(self._insert("LOG", self._own("log_off")))
                    self._set_meta("switch", "off")
                else:
                    if was_off:
                        written.append(self._insert("LOG", self._own("log_on")))
                        self._set_meta("switch", "on")
                    written.append(self._insert(writer, event))
                self.db.execute("COMMIT")
            except sqlite3.Error as e:
                if self.db.in_transaction:
                    self.db.execute("ROLLBACK")
                raise StoreError(str(e)) from e
            for entry in written:  # a second copy, for the container log collector
                print(canonical(entry).decode("utf-8"), flush=True)
                if entry["seq"] % HEAD_EVERY == 0:
                    print(f"HEAD {entry['seq']} {entry['hash']}", flush=True)
            if switched_off:
                return {"stored": False}
            return {"seq": written[-1]["seq"], "hash": written[-1]["hash"], "stored": True}

    def _own(self, reason: str) -> dict:
        return {"event_id": str(uuid.uuid4()), "kind": "admin", "layer": "LOG", "request_id": "", "session_id": "",
                "reasons": [reason]}

    def _insert(self, writer: str, event: dict) -> dict:
        head = self._head()
        entry = {**event, "seq": head["seq"] + 1, "ts_ms": time.time_ns() // 1_000_000, "writer": writer,
                 "prev_hash": head["hash"]}
        entry["hash"] = entry_hash(entry)
        self.db.execute("INSERT INTO events VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                        (entry["seq"], entry["event_id"], entry.get("request_id", ""), entry.get("session_id", ""),
                         entry["layer"], entry["kind"], entry.get("verdict"), canonical(entry).decode("utf-8")))
        return entry

    def _meta(self, key: str) -> str | None:
        row = self.db.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return row[0] if row else None

    def _set_meta(self, key: str, value: str) -> None:
        self.db.execute("INSERT OR REPLACE INTO meta VALUES (?, ?)", (key, value))

    def lines(self) -> list[str]:
        with self.lock:
            return [r[0] for r in self.db.execute("SELECT line FROM events ORDER BY seq")]

    def query(self, after_seq: int = 0, limit: int = 200, **filters) -> list[dict]:
        where, args = ["seq > ?"], [after_seq]
        for name in FILTERS:
            if filters.get(name) is not None:
                where.append(f"{name} = ?")
                args.append(filters[name])
        sql = f"SELECT line FROM events WHERE {' AND '.join(where)} ORDER BY seq LIMIT ?"
        with self.lock:
            return [json.loads(r[0]) for r in self.db.execute(sql, (*args, limit))]
