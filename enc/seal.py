"""Seal plaintext rows of the hospital database (specs/02-ENC.md, section 8). Runs where the database is writable.

enc-keys has no database and the database holder has no keys: rows are sent to POST /encrypt and written back with
a compare-and-set, so a concurrent change is never overwritten. secure_delete and a VACUUM keep the old
plaintext out of the file's free pages. Running it twice changes nothing the second time.

    python -m enc.seal /db/hospital.sqlite      # ENC_URL and ENC_TOKEN from the environment
"""
import os
import sqlite3
import sys
from contextlib import closing

from layerkit.svcclients import EncClient, EncUnavailable

from .fields import FIELDS, PREFIX

OWNER = {"patients": "id", "notes": "patient_id"}  # the patient a row's values are bound to
BATCH = 200


def seal_all(db_path: str, enc: EncClient, fields: dict = FIELDS) -> dict:
    """{"sealed": n, "already": m}. Raises EncUnavailable if the key service does not answer."""
    sealed = already = 0
    for table, columns in fields.items():
        for column in columns:
            n, m = _seal(db_path, enc, table, column, "")
            sealed, already = sealed + n, already + m
    if sealed:  # rewrite the file: no page that held a plaintext value survives in it
        with closing(sqlite3.connect(db_path, timeout=10)) as db:
            db.execute("VACUUM")
    return {"sealed": sealed, "already": already}


def seal_note(db_path: str, note_id: int, enc: EncClient) -> bool:
    """Seal one note right after its write is committed. True if it was plaintext and is now sealed."""
    return _seal(db_path, enc, "notes", "text", "AND rowid = ?", (note_id,))[0] == 1


def seal_rows(db_path: str, enc: EncClient, table: str, row_ids: list) -> int:
    """Seal every encrypted column of these rows (a value found unsealed by a read)."""
    marks = ", ".join("?" * len(row_ids))
    key = "id" if table == "patients" else "rowid"
    return sum(_seal(db_path, enc, table, c, f"AND {key} IN ({marks})", tuple(row_ids))[0] for c in FIELDS[table])


def _seal(db_path, enc, table, column, where, params=()) -> tuple[int, int]:
    owner = OWNER[table]
    with closing(sqlite3.connect(db_path, timeout=10)) as db:
        db.execute("PRAGMA secure_delete = ON")  # the overwritten plaintext is zeroed, not left in a free page
        rows = db.execute(f"SELECT rowid, {owner}, {column} FROM {table} WHERE {column} IS NOT NULL "
                          f"AND {column} != '' AND substr({column}, 1, {len(PREFIX)}) != ? {where}",
                          (PREFIX, *params)).fetchall()
        already = db.execute(f"SELECT count(*) FROM {table} WHERE substr({column}, 1, {len(PREFIX)}) = ? {where}",
                             (PREFIX, *params)).fetchone()[0]
        done = 0
        for start in range(0, len(rows), BATCH):
            chunk = rows[start:start + BATCH]
            answers = enc.encrypt([{"ref": str(n), "table": table, "column": column, "patient_id": str(pid),
                                    "plaintext": value} for n, (_, pid, value) in enumerate(chunk)])
            with db:
                for (rowid, _, old), a in zip(chunk, answers):
                    if a.get("ok"):
                        done += db.execute(f"UPDATE {table} SET {column} = ? WHERE rowid = ? AND {column} = ?",
                                           (a["ciphertext"], rowid, old)).rowcount
    return done, already


def main(argv: list[str]) -> int:
    db = argv[0] if argv else os.environ.get("DB_PATH", "/db/hospital.sqlite")
    try:
        print(seal_all(db, EncClient(os.environ["ENC_URL"], os.environ.get("ENC_TOKEN", ""))))
    except EncUnavailable:
        print("[seal] the key service did not answer; nothing was sealed", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
