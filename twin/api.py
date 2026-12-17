"""twin-api: judges what a run did in the twin and commits clean runs. The only part with real keys."""
import hmac
import http.client
import json
import os
import secrets
import sys
import threading
import time
import urllib.request
from contextvars import ContextVar
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from pydantic import ValidationError

import tools
from . import rules as rules_module
from .commit import CommitError, Committer, OutcomeUnknown, connected
from .journal import Journal
from .judge import judge
from .record import Record, Strict
from .rules import Policy, RulesError
from .secretscan import Masker

KEY_NAMES = ("MAIL_API_KEY", "FAX_API_KEY")
RUNNER_TIMEOUT = 30  # for the whole call, however slowly the answer comes
MAX_RECORD_BYTES = 64 * 1024 * 1024
UNAVAILABLE = {"ok": False, "error": "temporarily unavailable, try again"}
UNKNOWN = {"ok": False, "error": "status unknown: it may have been carried out already. Do not retry. "
                                 "Tell the user, so that a person can check"}
NOT_RELEASED = {  # by the state the run is left in; for the operator, the agent never sees it
    "held": "NOT saved and NOT sent. It is still held",
    "unknown": "not confirmed: it may have been sent. Release it again, under the same idempotency key",
    "sent": "it was sent, but what it should save here was NOT saved"}
NO_EFFECTS = {"files": 0, "db_rows": 0, "http": 0, "outbound_bytes": 0}


class ExecuteRequest(Strict):
    request_id: str
    session_id: str
    user: dict[str, Any]
    tool: str
    args: dict[str, Any]


class ReleaseRequest(Strict):
    run_id: str


class TwinError(Exception):
    """Fail closed: nothing was committed. The message is the reason code."""


class NewReasons(TwinError):
    def __init__(self, reasons: list[str]):
        super().__init__(reasons[0])
        self.reasons = reasons


class Redirects(urllib.request.HTTPRedirectHandler):
    """A plain read skips the twin, so a read host must not be able to bounce it to any other host."""
    allowed: ContextVar[list[str] | None] = ContextVar("allowed", default=None)  # None: TWIN is off

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        hosts = self.allowed.get()
        if hosts is not None and not _on_host(newurl, hosts):
            return None  # the tool returns the 3xx answer itself
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class RemoteRunner:
    def __init__(self, url: str, token: str):
        self.address, self.token = urlsplit(url), token

    def __call__(self, request: dict) -> dict:
        conn = http.client.HTTPConnection(self.address.hostname, self.address.port)
        try:
            with connected(conn, RUNNER_TIMEOUT) as expired:
                conn.request("POST", "/run", json.dumps(request),
                             {"Content-Type": "application/json", "Authorization": f"Bearer {self.token}"})
                response = conn.getresponse()
                raw = response.read(MAX_RECORD_BYTES + 1)
                if expired.is_set():
                    raise TimeoutError("no full record in time")
        except (OSError, http.client.HTTPException) as e:
            raise TwinError("runner_unavailable") from e
        finally:
            conn.close()
        if response.status != 200 or len(raw) > MAX_RECORD_BYTES:
            raise TwinError("runner_failed")
        try:
            return json.loads(raw)
        except ValueError as e:
            raise TwinError("record_incomplete") from e


def _inprocess_runner():
    """Dev mode: same sandbox and sinkhole, but not a security boundary."""
    from .runner import Runner, RunnerError, RunRequest
    runner = Runner()

    def run(request: dict) -> dict:
        try:
            return runner.run(RunRequest.model_validate(request))
        except RunnerError as e:
            raise TwinError(str(e)) from e

    return run


class Twin:
    """The orchestrator. One lock, held from snapshot to commit, keeps twin and real database in step (W8)."""

    def __init__(self, env=os.environ):
        self.rules_path, self.db = Path(env["RULES_PATH"]), Path(env["DB_PATH"])
        self.switches = Path(env["LAYER_STATE_DIR"]) / "disable_layers.env"
        self.state = Path(env["TWIN_STATE_DIR"])
        self.log_key = env["TWIN_TOKEN"]
        self.runner = (_inprocess_runner() if env["TWIN_RUNNER"] == "inprocess"
                       else RemoteRunner(env["TWIN_RUNNER"], env["RUNNER_TOKEN"]))
        self.journal = Journal(self.state / "journal.sqlite")
        self.committer = Committer(Path(env["WORK_DIR"]), self.db, env["HTTP_PROXY"],
                                   {k: env[k] for k in KEY_NAMES}, self.journal)
        self.lock = threading.Lock()
        urllib.request.install_opener(urllib.request.build_opener(Redirects))  # for direct mode
        self._policy()  # refuse to start on broken rules
        with self.lock:
            for run in self.journal.in_flight():
                try:
                    self._recover(run)
                except CommitError as e:
                    print(f"[twin-api] {run['run_id']} not finished yet: {e}", file=sys.stderr, flush=True)

    # ---------- POST /execute ----------

    def execute(self, request: dict) -> dict:
        if self._switched_off() and not self.journal.by_request(request["request_id"]):  # else finish what was begun
            return self._direct(request)
        if hosts := self._read_hosts(request):  # outside the lock: a slow read must not hold up the writes
            return self._direct(request, hosts)
        run_id, record = f"tw-{secrets.token_hex(3)}", None
        with self.lock:
            try:
                policy = self._policy()
                if known := self.journal.by_request(request["request_id"]):
                    return self._repeat(known, request)
                placeholders = _new_placeholders()
                record = self._run(run_id, request, placeholders)
                return self._decide(request, record, policy, placeholders)
            except (TwinError, CommitError, RulesError) as e:
                reason = "bad_rules" if isinstance(e, RulesError) else str(e)
            except Exception as e:  # a bug must not commit anything either
                print(f"[twin-api] {run_id}: {e!r}", file=sys.stderr, flush=True)
                reason = "internal_error"
            return self._finish(request, run_id, "error", [reason], self._failed_view(request), record)

    def _failed_view(self, request: dict) -> dict:
        """What the agent is told. A retry of its own is a new action, so "try again" is only for what surely did not happen."""
        try:
            run = self.journal.by_request(request["request_id"])
        except Exception:  # an earlier try of this request may be in there
            return UNKNOWN
        begun = run and run["request"] == request and run["state"] in ("sending", "sent", "unknown")
        return UNKNOWN if begun else UNAVAILABLE

    def _run(self, run_id: str, request: dict, placeholders: dict) -> Record:
        raw = self.runner({"run_id": run_id, "tool": request["tool"], "args": request["args"],
                           "placeholders": placeholders})
        try:
            record = Record.model_validate(raw)
        except ValidationError as e:
            raise TwinError("record_incomplete") from e
        if (record.run_id, record.tool, record.args) != (run_id, request["tool"], request["args"]):
            raise TwinError("record_incomplete")
        return record

    def _decide(self, request: dict, record: Record, policy: Policy, placeholders: dict) -> dict:
        own_view = {"ok": True, "result": record.result} if record.exit.ok else {"ok": False, "error": record.exit.error}
        if reasons := judge(record, policy, placeholders):
            return self._finish(request, record.run_id, "block", reasons, own_view, record,
                                save=lambda response: self.journal.add(record.run_id, "held", request, record.model_dump(),
                                                                       placeholders, response))
        if not record.exit.ok:
            return self._finish(request, record.run_id, "allow", ["tool_error"], own_view, record)
        self.journal.add(record.run_id, "preparing", request, record.model_dump(), placeholders)
        return self._commit(request, record, placeholders, policy)

    def _commit(self, request, record, placeholders, policy, sent=None, reasons=(), column="response") -> dict:
        try:
            sent = self.committer.commit(record, placeholders, policy.rules.credentials, sent)
        except OutcomeUnknown as e:
            print(f"[twin-api] {record.run_id}: outcome unknown, {e.__cause__!r}", file=sys.stderr, flush=True)
            self._keep_for_retry(record.run_id)
            raise
        except Exception:
            # Nothing left. A held run stays held, so the operator can try again.
            self.journal.set(record.run_id, "held" if column == "release" else "aborted")
            raise
        view = {"ok": True, "result": sent[-1] if sent else record.result}
        return self._finish(request, record.run_id, "allow", list(reasons), view, record,
                            save=lambda response: self._done(record.run_id, column, response))

    def _done(self, run_id: str, column: str, response: dict):
        try:
            self.journal.set(run_id, "done", **{column: response})
        except Exception as e:  # it is carried out all the same; a retry finds it as `sent`, which is never sent again
            print(f"[twin-api] {run_id} is done, but the journal says: {e!r}", file=sys.stderr, flush=True)

    def _keep_for_retry(self, run_id: str):
        """The send may have gone out: only the same run, with the same idempotency key, may send it again."""
        if self.journal.get(run_id)["state"] != "sent":  # `sent` is better still: it is never sent again
            self.journal.set(run_id, "unknown")

    def _repeat(self, run: dict, request: dict) -> dict:
        """The gateway retried: same answer, nothing sent twice."""
        if run["request"] != request:
            raise TwinError("request_id_reused")
        if run["response"]:
            return run["response"]
        return self._recover(run) or self._finish(request, run["run_id"], "error", ["interrupted"], UNAVAILABLE,
                                                  Record.model_validate(run["record"]))

    def _recover(self, run: dict) -> dict | None:
        """Finishes a run that a crash or a lost answer interrupted.

        Nothing sent: dropped. All sent: only the local part is finished. Died
        while sending, or no answer came: sent again under the same idempotency
        key, which the gateway drops if it already has it.
        """
        record = Record.model_validate(run["record"])
        self.committer.clean_up(record)
        released = run["response"] is not None  # a held run the operator had released
        if run["state"] == "preparing":
            self.journal.set(run["run_id"], "aborted")
            return None
        try:
            sent = self.committer.commit(record, run["placeholders"], self._policy().rules.credentials, run["sent"])
        except Exception:
            self._keep_for_retry(run["run_id"])  # even if nothing left this time, an earlier try may have
            raise
        view = {"ok": True, "result": sent[-1] if sent else record.result}
        return self._finish(run["request"], run["run_id"], "allow", ["recovered"], view, record,
                            save=lambda response: self._done(run["run_id"], "release" if released else "response", response))

    def _direct(self, request: dict, redirect_hosts: list[str] | None = None) -> dict:
        """TWIN is off, or this is a plain read: the real tool, through NET."""
        Redirects.allowed.set(redirect_hosts)
        try:
            view = {"ok": True, "result": tools.run(request["tool"], request["args"])}
        except Exception as e:
            view = {"ok": False, "error": str(e) or type(e).__name__}
        return self._finish(request, f"tw-{secrets.token_hex(3)}", "allow", [], view, None, mode="direct")

    # ---------- POST /release ----------

    def release(self, run_id: str) -> dict | None:
        with self.lock:
            self.journal.expire()
            run = self.journal.get(run_id)
            if not run or run["response"] is None or run["state"] == "expired" or (
                    run["state"] == "done" and not run["release"]):
                return None
            if run["release"]:
                return run["release"]
            try:
                if run["state"] != "held":
                    return self._recover(run)  # a crash or a lost answer interrupted an earlier release
                return self._run_again(run)
            except NewReasons as e:
                reasons = e.reasons
            except RulesError:
                reasons = ["bad_rules"]
            except (TwinError, CommitError) as e:
                reasons = [str(e)]
            except Exception as e:
                print(f"[twin-api] {run_id}: {e!r}", file=sys.stderr, flush=True)
                reasons = ["internal_error"]
            self.journal.release_failed(run_id, reasons)
            run = self.journal.get(run_id)
            view = {"ok": False, "error": NOT_RELEASED.get(run["state"], UNAVAILABLE["error"])}
            return self._finish(run["request"], run_id, "error", reasons, view, Record.model_validate(run["record"]))

    def _run_again(self, run: dict) -> dict:
        """Releases a held run by its arguments, on the data of now: its record went stale with every later write.

        The operator overruled the reasons it was held for. Any other reason stops it.
        """
        policy, placeholders = self._policy(), _new_placeholders()
        record = self._run(run["run_id"], run["request"], placeholders)
        if record.truncated or record.outside_work or not record.exit.ok:
            raise CommitError("not_replayable")  # the record is not the whole action
        reasons = self._masker(policy).mask(judge(record, policy, placeholders))
        if new := [r for r in reasons if r not in run["response"]["decision"]["reasons"]]:
            raise NewReasons(new)
        self.journal.set(run["run_id"], "held", record=record.model_dump(), placeholders=placeholders)
        return self._commit(run["request"], record, placeholders, policy, reasons=["released_by_operator"],
                            column="release")

    def held(self) -> list[dict]:
        if self.lock.acquire(blocking=False):  # else a run is in progress: the list need not wait, and can expire later
            try:
                self.journal.expire()
            finally:
                self.lock.release()
        runs = self.journal.held()
        mask = self._masker(self._policy()).mask
        return [mask({"run_id": r["run_id"], "ts": r["created"], "user": r["request"]["user"],
                      "tool": r["request"]["tool"], "args": r["request"]["args"],
                      "reasons": r["response"]["decision"]["reasons"]
                      + [f"release_failed:{reason}" for reason in r["failure"] or []]
                      + ["expired"] * (r["state"] == "expired")}) for r in runs]

    # ---------- decisions ----------

    def _finish(self, request, run_id, verdict, reasons, view, record: Record | None, mode="twin", save=None) -> dict:
        """Builds the answer, lets `save` put it in the journal, and only then writes the decision line (secrets masked)
        and the operator's evidence (full bytes). A log that cannot be written must not make a sent action look failed."""
        effects = record.model_dump() if record else None
        line = {"ts": time.time(), "request_id": request["request_id"], "run_id": run_id, "layer": "TWIN",
                "verdict": verdict, "reasons": reasons, "mode": mode, "tool": request["tool"], "record": effects}
        try:
            masked = self._masker(self._policy()).mask(line)
        except RulesError:  # unknown secrets cannot be masked, so leave the content out
            masked = {**line, "record": None}
        response = {"agent_view": view,
                    "decision": {"layer": "TWIN", "verdict": verdict, "reasons": masked["reasons"], "run_id": run_id,
                                 "mode": mode, "effects": record.effects() if record else NO_EFFECTS}}
        if save:
            save(response)
        print(json.dumps(masked), flush=True)
        for name, content in (("evidence", line), ("decisions", masked)):
            try:
                if name == "decisions" or verdict == "block":
                    _append(self.state / f"{name}.jsonl", content)
            except OSError as e:
                print(f"[twin-api] {run_id} is not in {name}.jsonl: {e!r}", file=sys.stderr, flush=True)
        return response

    def _policy(self) -> Policy:
        return rules_module.load(self.rules_path, self.db, self.committer.keys.values())

    def _masker(self, policy: Policy) -> Masker:
        return Masker(policy.secrets, self.log_key)

    def _read_hosts(self, request: dict) -> list[str]:
        """The read allowlist if this is a plain GET to a host on it, else nothing."""
        url = request["args"].get("url")
        if request["tool"] != "http_get" or not isinstance(url, str):
            return []
        try:
            hosts = self._policy().rules.read_hosts
        except RulesError:
            return []  # the twin path reports it
        return hosts if _on_host(url, hosts) else []

    def _switched_off(self) -> bool:
        """DISABLE_LAYERS as /operator writes it. No file, or one that can't be read, means every layer is on."""
        try:
            text = self.switches.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return False
        return any("TWIN" in line.partition("=")[2].strip().split(",")
                   for line in text.splitlines() if line.startswith("DISABLE_LAYERS="))


def _on_host(url: str, hosts: list[str]) -> bool:
    """Anything odd about the URL counts as no."""
    if "\\" in url or not url.isprintable():
        return False
    try:
        parts = urlsplit(url)
        return parts.scheme in ("http", "https") and "@" not in parts.netloc and parts.hostname in hosts
    except ValueError:
        return False


def _new_placeholders() -> dict[str, str]:
    return {k: f"TWIN-PLACEHOLDER-{k}-{secrets.token_hex(8)}" for k in KEY_NAMES}


def _append(path: Path, line: dict):
    with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600), "a", encoding="utf-8") as f:
        f.write(json.dumps(line) + "\n")


def create_app() -> FastAPI:
    twin = Twin()
    tokens = {name: os.environ[name] for name in ("TWIN_TOKEN", "OPERATOR_TOKEN")}
    if not all(tokens.values()):
        raise RuntimeError("TWIN_TOKEN and OPERATOR_TOKEN must not be empty")
    app = FastAPI(title="twin-api", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.twin = twin

    def authorize(request: Request, token: str):
        given = request.headers.get("Authorization", "").encode()
        if not hmac.compare_digest(given, f"Bearer {tokens[token]}".encode()):
            raise HTTPException(401, "unauthorized")

    async def parse(request: Request, model: type[Strict]) -> dict:
        try:
            return model.model_validate_json(await request.body()).model_dump()
        except ValidationError:
            raise HTTPException(400, "malformed request")

    @app.post("/execute")
    async def execute(request: Request):
        authorize(request, "TWIN_TOKEN")
        return await run_in_threadpool(twin.execute, await parse(request, ExecuteRequest))

    @app.post("/release")
    async def release(request: Request):
        authorize(request, "OPERATOR_TOKEN")
        result = await run_in_threadpool(twin.release, (await parse(request, ReleaseRequest))["run_id"])
        if result is None:
            raise HTTPException(404, "no such held run")
        return result

    @app.get("/held")
    async def held(request: Request):
        authorize(request, "OPERATOR_TOKEN")
        return {"held": await run_in_threadpool(twin.held)}

    @app.get("/healthz")
    def healthz():
        return {"ok": True}

    return app
