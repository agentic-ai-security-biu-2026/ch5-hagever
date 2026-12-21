"""Wrapped per-patient data keys in /state/keys.sqlite (specs/02-ENC.md, section 4). Keys never leave the process."""
import os
import sqlite3
import threading
import time
from contextlib import closing
from pathlib import Path

from . import crypto

CACHE = 1000


class KeyStore:
    def __init__(self, path: Path, master: bytes):
        self.path, self._master, self._cache, self._lock = Path(path), master, {}, threading.Lock()
        with closing(self._db()) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS keys (patient_id TEXT PRIMARY KEY, wrapped TEXT NOT NULL, "
                       "created_ts REAL NOT NULL)")
        os.chmod(self.path, 0o600)

    def get(self, patient_id: str, create: bool = False) -> bytes | None:
        """The patient's data key; created once, the first time something is encrypted for them, if `create`."""
        with self._lock:
            if patient_id in self._cache:
                return self._cache[patient_id]
            with closing(self._db()) as db, db:
                if create:  # first writer wins; a second key for the same patient is never made
                    db.execute("INSERT OR IGNORE INTO keys VALUES (?, ?, ?)",
                               (patient_id, crypto.wrap(self._master, patient_id, crypto.new_key()), time.time()))
                row = db.execute("SELECT wrapped FROM keys WHERE patient_id = ?", (patient_id,)).fetchone()
            if row is None:
                return None
            key = crypto.unwrap(self._master, patient_id, row[0])  # wrong master key: BadCiphertext
            if len(self._cache) >= CACHE:
                self._cache.pop(next(iter(self._cache)))
            self._cache[patient_id] = key
            return key

    def _db(self) -> sqlite3.Connection:
        return sqlite3.connect(self.path, timeout=10)
