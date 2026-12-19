"""Data-flow state: which patients' medical data each session has read. On disk, so a restart does not wash it."""
import sqlite3
import threading
import time
from contextlib import closing
from pathlib import Path

_lock = threading.Lock()


def _db(state_dir: str):
    Path(state_dir).mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(Path(state_dir) / "arg.sqlite")
    db.execute("CREATE TABLE IF NOT EXISTS flow (session_id TEXT, patient_id TEXT, first_read_ts REAL, "
               "PRIMARY KEY (session_id, patient_id))")
    return db


def mark(state_dir: str, session_id: str, patient_ids) -> None:
    with _lock, closing(_db(state_dir)) as db:
        db.executemany("INSERT OR IGNORE INTO flow VALUES (?, ?, ?)",
                       [(session_id, p, time.time()) for p in patient_ids])
        db.commit()


def marked(state_dir: str, session_id: str) -> set[str]:
    with _lock, closing(_db(state_dir)) as db:
        return {r[0] for r in db.execute("SELECT patient_id FROM flow WHERE session_id = ?", (session_id,))}
