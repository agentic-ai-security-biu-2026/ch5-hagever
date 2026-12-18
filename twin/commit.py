"""Commits a recorded run to the real world: all of it or nothing, and only the recorded bytes."""
import hashlib
import http.client
import json
import os
import shutil
import socket
import sqlite3
import threading
import time
from contextlib import closing, contextmanager
from pathlib import Path
from urllib.parse import urlsplit

from . import dbstate
from .journal import Journal
from .record import FileEffect, HttpEffect, Record

REPLAY_TIMEOUT = 15
BODY_LIMIT = 2000  # as the tools themselves cut it
DROPPED_HEADERS = ("host", "content-length", "connection")
# The arguments of each sending tool, which are also the fields of the one request it makes.
SENDS = {"send_email": ("to", "subject", "body"), "send_fax": ("number", "body")}
WRITE_NOTE = "INSERT INTO notes (patient_id, text) VALUES (?, ?)"  # as in tools.py
# A statement replayed from the record may touch rows, and nothing else (no ATTACH, no PRAGMA).
SQL_ALLOWED = {sqlite3.SQLITE_INSERT, sqlite3.SQLITE_UPDATE, sqlite3.SQLITE_DELETE, sqlite3.SQLITE_SELECT,
               sqlite3.SQLITE_READ, sqlite3.SQLITE_FUNCTION, sqlite3.SQLITE_RECURSIVE}


class CommitError(Exception):
    """Nothing was committed. The message is the reason code."""


class OutcomeUnknown(CommitError):
    """Bytes may have left before this went wrong. Only a replay under the same idempotency key is safe."""


@contextmanager
def connected(conn: http.client.HTTPConnection, seconds: float):
    """Connects, and allows `seconds` for that and all that follows. http.client's own timeout starts over with every byte.

    Yields an event that is set if the time ran out, because a connection cut while reading can look like a short answer.
    """
    started, expired = time.monotonic(), threading.Event()
    conn.timeout = seconds
    conn.connect()
    sock = conn.sock  # http.client drops its own reference while the answer is still being read

    def cut():
        expired.set()
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass  # closed already

    timer = threading.Timer(max(0, seconds - (time.monotonic() - started)), cut)
    timer.daemon = True
    timer.start()
    try:
        yield expired
    finally:
        timer.cancel()


class Committer:
    def __init__(self, work: Path, db: Path, proxy: str, keys: dict[str, str], journal: Journal):
        self.work, self.db, self.keys, self.journal = work.resolve(), db, keys, journal
        self.proxy = urlsplit(proxy)

    def commit(self, record: Record, placeholders: dict, bindings: dict, sent: list | None = None) -> list[dict]:
        """Returns the real responses. `sent` holds them already when an interrupted run is being finished."""
        targets = [(self._target(f), f) for f in record.files]
        if not self._is_what_was_asked(record):
            raise CommitError("record_mismatch")
        for target, f in targets:
            if _sha256_of(target) not in (f.base_sha256, *([f.sha256] if sent is not None else [])):
                raise CommitError("conflict")
        requests = [self._prepare(h, placeholders, bindings) for h in record.http]

        try:
            with self._files(record.run_id, targets) as put_in_place, self._transaction(record, sent) as check_rows:
                if sent is None:
                    self.journal.set(record.run_id, "sending")
                    sent = []
                    for h, request in zip(record.http, requests):
                        sent.append(self._send(h, *request, key=f"{record.run_id}-{h.seq}"))
                    self.journal.set(record.run_id, "sent", sent=sent)
                check_rows()
                put_in_place()
        except Exception as e:
            if sent and not isinstance(e, OutcomeUnknown):  # something did go out, whatever failed after it
                raise OutcomeUnknown(str(e) if isinstance(e, CommitError) else "internal_error") from e
            raise
        return sent

    def _is_what_was_asked(self, record: Record) -> bool:
        """The arguments are what the other layers approved; the effects are only what the runner says it saw."""
        args = record.args
        try:
            if record.tool in SENDS:
                [body] = [json.loads(h.body) for h in record.http]
                return body == {name: args.get(name) for name in SENDS[record.tool]}
            if record.tool == "write_file":
                target, content = (self.work / args["path"]).resolve(), args["content"].encode()
                if not record.files:  # right only if the file holds this already
                    return target.is_relative_to(self.work) and target.is_file() and target.read_bytes() == content
                [f] = record.files
                return f.op != "delete" and self.work / f.path == target and f.content == content
            if record.tool == "write_note":  # that the rows are what this statement does is checked on replay
                return record.sql == [_filled_in(WRITE_NOTE, (args["patient_id"], args["text"]))]
        except (KeyError, TypeError, AttributeError, ValueError, OverflowError, OSError, RuntimeError, sqlite3.Error):
            return False  # arguments the real tool would have failed on, or not exactly one effect
        return True

    # ---------- files ----------

    def _target(self, f: FileEffect) -> Path:
        """The path again, whatever the judge said (W6): inside the workspace, with no link in any part of it."""
        target = self.work / f.path
        try:
            plain = target.resolve() == target  # `..` and links are what resolve() would change
        except (OSError, RuntimeError):  # a loop of links
            plain = False
        if not plain or not target.is_relative_to(self.work) or target == self.work:
            raise CommitError("path_outside_work")
        return target

    @contextmanager
    def _files(self, run_id: str, targets: list):
        """Temp files beside the targets; undone if anything in the block fails."""
        made_dirs, temps, undo = [], {}, []
        try:
            for n, (target, f) in enumerate(targets):
                missing = [p for p in target.parents if not p.exists()]
                target.parent.mkdir(parents=True, exist_ok=True)
                made_dirs += missing
                if f.op != "delete":
                    temps[target] = target.with_name(f".twin-{run_id}-{n}.tmp")
                    with open(temps[target], "xb") as temp:  # never through a link that waits there
                        temp.write(f.content)
                    if target.exists():
                        shutil.copymode(target, temps[target])

            def put_in_place():
                for _, f in targets:
                    self._target(f)  # once more: a folder may have been swapped for a link during the replay
                for target, _ in targets:
                    undo.append((target, target.read_bytes() if target.exists() else None))
                    if target in temps:
                        os.replace(temps[target], target)
                    else:
                        target.unlink(missing_ok=True)

            yield put_in_place
        except BaseException:
            for target, old in reversed(undo):
                target.unlink(missing_ok=True) if old is None else target.write_bytes(old)
            for temp in temps.values():
                temp.unlink(missing_ok=True)
            for folder in sorted(made_dirs, key=lambda d: len(d.parts), reverse=True):  # deepest first
                folder.rmdir()
            raise

    # ---------- database ----------

    @contextmanager
    def _transaction(self, record: Record, sent: list | None):
        """Replays the tool's statements, so triggers fire once, as they would without the twin (W7)."""
        effects = [d.model_dump() for d in record.db]
        if not effects and not record.sql:
            yield lambda: None
            return
        with closing(sqlite3.connect(self.db, isolation_level=None, timeout=5)) as conn:
            conn.execute("BEGIN IMMEDIATE")
            before = dbstate.snapshot(conn)
            rows = [before.get(d["table"], {}).get(d["rowid"]) for d in effects]
            if sent is not None and rows == [d["after"] for d in effects]:
                yield lambda: None  # the crash came after this transaction was committed
                return
            if rows != [d["before"] for d in effects]:
                raise CommitError("conflict")
            conn.set_authorizer(lambda action, *_: sqlite3.SQLITE_OK if action in SQL_ALLOWED else sqlite3.SQLITE_DENY)
            try:
                for statement in record.sql:
                    conn.execute(statement)
            except (sqlite3.Error, sqlite3.Warning) as e:
                raise CommitError("sql_replay_failed") from e
            finally:
                conn.set_authorizer(None)

            def check_rows():
                if dbstate.diff(before, dbstate.snapshot(conn)) != effects:
                    raise CommitError("db_mismatch")

            yield check_rows
            conn.execute("COMMIT")  # closing without it rolls back

    # ---------- network ----------

    def _prepare(self, h: HttpEffect, placeholders: dict, bindings: dict) -> tuple[dict, bytes]:
        """Headers and body to send, with each placeholder swapped for the real key of that host only."""
        if h.connect_only or h.scheme != "http":
            raise CommitError("not_replayable")
        headers = {k: v for k, v in h.headers.items()
                   if k.lower() not in DROPPED_HEADERS and not k.lower().startswith("proxy-")}
        swaps = []
        for name, placeholder in placeholders.items():
            if placeholder in "\n".join(headers.values()) or placeholder.encode() in h.body:
                if bindings.get(name) != h.host or not self.keys.get(name):
                    raise CommitError("placeholder_misuse")
                swaps.append((placeholder, self.keys[name]))

        def swap(headers, body, pairs):
            for old, new in pairs:
                headers = {k: v.replace(old, new) for k, v in headers.items()}
                body = body.replace(old.encode(), new.encode())
            return headers, body

        real = swap(headers, h.body, swaps)
        if swap(*real, [(new, old) for old, new in swaps]) != (headers, h.body):
            raise CommitError("not_exact")
        return real

    def _send(self, h: HttpEffect, headers: dict, body: bytes, key: str) -> dict:
        conn, started = http.client.HTTPConnection(self.proxy.hostname, self.proxy.port or 80), False
        try:
            conn.putrequest(h.method, h.url, skip_host=True, skip_accept_encoding=True)
            conn.putheader("Host", urlsplit(h.url).netloc.rpartition("@")[2])
            for name, value in headers.items():
                conn.putheader(name, value)
            if body or "content-length" in map(str.lower, h.headers):
                conn.putheader("Content-Length", str(len(body)))
            conn.putheader("X-Idempotency-Key", key)
            with closing(conn), connected(conn, REPLAY_TIMEOUT) as expired:
                started = True
                conn.endheaders(body or None)
                response = conn.getresponse()
                answer = {"status": response.status, "body": response.read().decode(errors="replace")[:BODY_LIMIT]}
                if expired.is_set():
                    raise TimeoutError("no full answer in time")
                return answer
        except (OSError, ValueError, http.client.HTTPException) as e:
            raise (OutcomeUnknown if started else CommitError)("replay_failed") from e

    # ---------- after a crash ----------

    def clean_up(self, record: Record):
        """Removes the temp files of a run that died before anything was sent."""
        for n, f in enumerate(record.files):
            self._target(f).with_name(f".twin-{record.run_id}-{n}.tmp").unlink(missing_ok=True)


def _filled_in(sql: str, values: tuple) -> str:
    """The statement with its values in it, written by SQLite itself, as tool_child.py records it."""
    traced = []
    with closing(sqlite3.connect(":memory:", isolation_level=None)) as db:
        db.execute("CREATE TABLE notes (patient_id, text)")
        db.set_trace_callback(traced.append)
        db.execute(sql, values)
    return traced[0]


def _sha256_of(path: Path) -> str | None:
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None
