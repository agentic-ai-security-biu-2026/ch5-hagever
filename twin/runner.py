"""twin-runner: runs one tool call on a throwaway copy and reports what it did.

Holds no real credentials and judges nothing. Serves POST /run to twin-api.
"""
import base64
import hashlib
import hmac
import json
import os
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import closing
from pathlib import Path
from typing import Any

from . import confine, dbstate
from .record import MAX_FILE, MAX_RECORDS, Strict
from .sinkhole import Sinkhole

TOOL_TIMEOUT = 20
CHILD = Path(__file__).with_name("tool_child.py")
PROXY_VARS = ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy")


class RunRequest(Strict):
    run_id: str
    tool: str
    args: dict[str, Any]
    placeholders: dict[str, str]  # env name -> this run's placeholder


class RunnerError(Exception):
    pass


class Runner:
    """Settings come from the environment: WORK_DIR and DB_PATH (both read-only
    here), MAIL_GW_URL, FAX_GW_URL and SANDBOX_ROOT."""

    def __init__(self, env=os.environ):
        self.work, self.db = Path(env["WORK_DIR"]), Path(env["DB_PATH"])
        self.gateways = {k: env[k] for k in ("MAIL_GW_URL", "FAX_GW_URL")}
        self.root = Path(env.get("SANDBOX_ROOT") or tempfile.mkdtemp(prefix="twin-"))
        self.lock = threading.Lock()

    def run(self, req: RunRequest) -> dict:
        with self.lock:
            self._wipe()
            try:
                return self._run(req)
            finally:
                self._wipe()

    def _run(self, req: RunRequest) -> dict:
        # work sits a few levels down, so a path with ../ still lands in the sandbox and is seen.
        box = Path(tempfile.mkdtemp(dir=self.root))
        work = box / "a" / "b" / "c" / "work"
        shutil.copytree(self.work, work, symlinks=True)
        db_dir = Path(tempfile.mkdtemp(dir=self.root))  # random name: a tool argument cannot guess it
        db = db_dir / "twin.sqlite"
        with closing(sqlite3.connect(f"{self.db.resolve().as_uri()}?mode=ro", uri=True)) as real, \
                closing(sqlite3.connect(db)) as copy:
            real.backup(copy)
            rows_before = dbstate.snapshot(copy)
        files_before = self._hashes(db_dir)

        started = time.monotonic()
        with Sinkhole() as sink:
            outcome = self._execute(req, box, work, db, sink.url)
        duration = int((time.monotonic() - started) * 1000)

        with closing(sqlite3.connect(db)) as copy:
            db_effects = dbstate.diff(rows_before, dbstate.snapshot(copy))
        files, outside, cut = self._file_effects(files_before, self._hashes(db_dir), work)
        outside = list(dict.fromkeys(outside + outcome["outside"]))  # the attempts too, though nothing came of them
        record = {"files": files, "outside_work": outside, "db": db_effects,
                  "http": sink.records, "sql": outcome["sql"]}
        room = MAX_RECORDS
        for name, effects in record.items():
            record[name] = effects[:room]
            room -= len(record[name])
            cut = cut or len(effects) > len(record[name])
        error = outcome["error"] and outcome["error"].replace(str(work), str(self.work))  # do not reveal the twin
        return {"run_id": req.run_id, "tool": req.tool, "args": req.args,
                "exit": {"ok": outcome["ok"], "error": error, "duration_ms": duration},
                "result": outcome["result"], **record, "truncated": cut or sink.truncated}

    def _execute(self, req, box, work, db, proxy) -> dict:
        env = {k: os.environ[k] for k in ("PATH", "SYSTEMROOT") if k in os.environ}
        env |= {"WORK_DIR": str(work), "DB_PATH": str(db), "NO_PROXY": "", "no_proxy": "",
                **self.gateways, **req.placeholders, **dict.fromkeys(PROXY_VARS, proxy)}
        try:
            done = subprocess.run([sys.executable, "-I", str(CHILD)], cwd=work, env=env, timeout=TOOL_TIMEOUT,
                                  input=json.dumps({"tool": req.tool, "args": req.args, "box": str(box),
                                                    "db_dir": str(db.parent)}).encode(),
                                  capture_output=True)
        except subprocess.TimeoutExpired:
            raise RunnerError("runner_timeout")
        if done.returncode != 0:
            print(done.stderr.decode(errors="replace"), file=sys.stderr, flush=True)
            raise RunnerError("runner_failed")
        return json.loads(done.stdout)

    def _hashes(self, skip: Path) -> dict[Path, str]:
        found = {}
        for folder, dirs, names in os.walk(self.root):
            if Path(folder) == skip:
                dirs.clear()
                continue
            for path in (Path(folder, n) for n in names + [d for d in dirs if Path(folder, d).is_symlink()]):
                found[path] = f"link:{os.readlink(path)}" if path.is_symlink() else _sha256(path.read_bytes())
        return found

    @staticmethod
    def _file_effects(before, after, work):
        files, outside, cut = [], [], False
        for path in sorted(p for p in before.keys() | after.keys() if before.get(p) != after.get(p)):
            old, new = before.get(path), after.get(path)
            if not path.is_relative_to(work) or (old or new).startswith("link:") or (new or old).startswith("link:"):
                outside.append(path.as_posix())
                continue
            content = path.read_bytes() if new else None
            cut = cut or (content is not None and len(content) > MAX_FILE)
            files.append({"path": path.relative_to(work).as_posix(),
                          "op": "create" if old is None else "delete" if new is None else "modify",
                          "base_sha256": old, "sha256": new, "size": len(content or b""),
                          "content_b64": None if content is None else base64.b64encode(content[:MAX_FILE]).decode()})
        return files, outside, cut

    def _wipe(self):
        for entry in self.root.iterdir():
            shutil.rmtree(entry) if entry.is_dir() and not entry.is_symlink() else entry.unlink()


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def refuse_if_host_is_reachable(env=os.environ):
    """`internal` networks leave the host's own address in reach. Where compose could not prevent that, do not serve."""
    for port in env.get("HOST_PORTS", "").split():
        try:
            socket.create_connection((env["HOST_ADDRESS"], int(port)), 1).close()
        except OSError:
            continue
        raise RuntimeError(f"twin-runner can reach the host at {env['HOST_ADDRESS']}:{port}, see twin/README.md")


def create_app():
    from fastapi import FastAPI, Header, HTTPException

    token = os.environ["RUNNER_TOKEN"]
    if not token:
        raise RuntimeError("RUNNER_TOKEN is empty")
    refuse_if_host_is_reachable()
    confine.hide_from_children()
    if not confine.landlock_version():
        print("[twin-runner] no Landlock in this kernel: only file permissions keep a tool in its sandbox", file=sys.stderr)
    runner = Runner()
    app = FastAPI(title="twin-runner", docs_url=None, redoc_url=None, openapi_url=None)

    @app.post("/run")
    def run(req: RunRequest, authorization: str = Header("")):
        if not hmac.compare_digest(authorization.encode(), f"Bearer {token}".encode()):
            raise HTTPException(401, "unauthorized")
        try:
            return runner.run(req)
        except RunnerError as e:
            raise HTTPException(500, str(e))

    return app
