"""SQLite storage and the hash chain. One process, one lock: seq and the chain cannot fork."""
import hashlib
import json
import sqlite3
import threading
import time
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

    def append(self, writer: str, event: dict) -> dict:
        """Store `event` as `writer`. A repeated event_id gets the first answer and stores nothing.

        LOG has no switch: it records whatever the layers send, always.
        """
        with self.lock:
            known = self.db.execute("SELECT seq, line FROM events WHERE event_id = ?", (event["event_id"],)).fetchone()
            if known:
                return {"seq": known[0], "hash": json.loads(known[1])["hash"], "stored": True}
            try:
                self.db.execute("BEGIN IMMEDIATE")
                entry = self._insert(writer, event)
                self.db.execute("COMMIT")
            except sqlite3.Error as e:
                if self.db.in_transaction:
                    self.db.execute("ROLLBACK")
                raise StoreError(str(e)) from e
            print(canonical(entry).decode("utf-8"), flush=True)  # a second copy, for the container log collector
            if entry["seq"] % HEAD_EVERY == 0:
                print(f"HEAD {entry['seq']} {entry['hash']}", flush=True)
            return {"seq": entry["seq"], "hash": entry["hash"], "stored": True}

    def _insert(self, writer: str, event: dict) -> dict:
        head = self._head()
        entry = {**event, "seq": head["seq"] + 1, "ts_ms": time.time_ns() // 1_000_000, "writer": writer,
                 "prev_hash": head["hash"]}
        entry["hash"] = entry_hash(entry)
        self.db.execute("INSERT INTO events VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                        (entry["seq"], entry["event_id"], entry.get("request_id", ""), entry.get("session_id", ""),
                         entry["layer"], entry["kind"], entry.get("verdict"), canonical(entry).decode("utf-8")))
        return entry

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
