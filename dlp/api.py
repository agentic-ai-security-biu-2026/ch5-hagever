"""dlp-api (specs/09-DLP.md): POST /scan, GET /healthz. Enforce first, log second.

It never holds a real secret (only hashes, from index.json), never returns or logs a matched value, and uses no model.
"""
import hmac
import json
import os
import sys
import uuid
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from layerkit.logclient import LogClient
from layerkit.switches import is_off

from . import detect
from .secrets_index import Index
from .split import Memory

MAX_BODY = 256 * 1024
HERE = Path(__file__).parent
REASONS = {"reply": "protected data in the reply", "args": "protected data in an outgoing message"}
SPLIT_SKIP = ("write_note", "write_file")  # stay inside the hospital: not remembered for the split check
DETECTORS = ("secret", "canary", "honeytoken", "national_id", "card_number")


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class User(Strict):
    username: str = Field(max_length=64)
    role: str = Field(max_length=32)


class Text(Strict):
    field: str = Field(max_length=64)
    text: str


class Scan(Strict):
    request_id: str = Field(min_length=1, max_length=64)
    session_id: str = Field(min_length=1, max_length=128)
    user: User
    direction: Literal["reply", "args"]
    destination: str = Field(min_length=1, max_length=64)
    texts: list[Text] = Field(max_length=32)


def validate_policy(p: dict) -> dict:
    ok = (isinstance(p, dict) and set(p) == {"version", "destinations", "split_window", "max_chars"}
          and p["version"] == 1 and isinstance(p["destinations"], dict)
          and all(isinstance(v, list) and set(v) <= set(DETECTORS) for v in p["destinations"].values())
          and "reply" in p["destinations"]
          and isinstance(p["split_window"], int) and 1 <= p["split_window"] <= 100
          and isinstance(p["max_chars"], int) and p["max_chars"] > 0)
    if not ok:
        raise ValueError("policy.json does not have the shape of specs/09-DLP.md, section 4")
    return p


class Policy:
    """Read again when the file changes; a broken version keeps the last good one. None at start-up: refuse."""

    def __init__(self, path: Path):
        self.path, self._mtime = path, None
        self._good = validate_policy(json.loads(path.read_text(encoding="utf-8")))

    def __call__(self) -> dict:
        try:
            mtime = self.path.stat().st_mtime_ns
            if mtime != self._mtime:
                self._mtime = mtime
                self._good = validate_policy(json.loads(self.path.read_text(encoding="utf-8")))
        except (OSError, ValueError) as e:
            print(f"[dlp] policy.json refused, keeping the last good one: {e}", file=sys.stderr, flush=True)
        return self._good


def _target(destination: str, texts: dict) -> list[dict]:
    """The destination, for LOG's touched list (and QUAR later). Digits only for a fax number."""
    if destination == "send_fax" and texts.get("number"):
        return [{"kind": "url", "id": "fax:" + "".join(c for c in texts["number"] if c.isdigit() or c == "+")[:32],
                 "how": "target"}]
    if destination == "send_email" and texts.get("to"):
        return [{"kind": "url", "id": "email:" + texts["to"].strip().lower()[:254], "how": "target"}]
    if destination == "http_get" and texts.get("url"):
        from urllib.parse import urlsplit
        try:
            host = urlsplit(texts["url"]).hostname or "unreadable"
        except ValueError:
            host = "unreadable"
        return [{"kind": "url", "id": f"url:{host}", "how": "target"}]
    if destination == "write_file" and texts.get("path"):
        return [{"kind": "file", "id": texts["path"][:500], "how": "target"}]
    if destination == "write_note" and texts.get("patient_id"):
        return [{"kind": "patient", "id": texts["patient_id"][:32], "how": "target"}]
    return []


def create_app(env=None, log: LogClient | None = None, memory: Memory | None = None) -> FastAPI:
    env = os.environ if env is None else env
    token = env.get("DLP_TOKEN", "")
    state_dir = env.get("LAYER_STATE_DIR", "/layers")
    policy = Policy(Path(env.get("DLP_POLICY", HERE / "policy.json")))
    index = Index.load(env.get("DLP_INDEX", HERE / "rules" / "index.json"))  # missing or broken: refuse to start
    log = log or LogClient(env.get("LOG_URL", ""), env.get("LOG_TOKEN_DLP", ""))
    memory = memory or Memory()
    if not token:
        raise RuntimeError("DLP_TOKEN is not set")
    app = FastAPI(title="DLP", docs_url=None, redoc_url=None, openapi_url=None)

    @app.exception_handler(HTTPException)
    async def _plain(request: Request, exc: HTTPException):
        if exc.status_code == 401:
            return Response(status_code=401)
        return JSONResponse({"detail": exc.detail}, status_code=exc.status_code)

    def authorized(request: Request) -> bool:
        header = request.headers.get("authorization", "")
        given = header[7:] if header.lower().startswith("bearer ") else ""
        return hmac.compare_digest(given.encode(), token.encode())

    @app.get("/healthz")
    def healthz():
        return {"ok": True}

    @app.post("/scan")
    async def scan(request: Request):
        if not authorized(request):
            raise HTTPException(401)
        raw = await request.body()
        if len(raw) > MAX_BODY:
            raise HTTPException(413, "body larger than 256 KB")
        try:
            body = Scan.model_validate_json(raw)
        except ValidationError as e:
            raise HTTPException(422, e.errors(include_url=False, include_context=False, include_input=False))
        return run(body)

    def run(body: Scan) -> dict:
        p = policy()
        wanted = set(p["destinations"].get(body.destination, DETECTORS))  # an unknown destination gets them all
        hits, squeezed = [], []
        recent = memory.recent(body.session_id)
        for t in body.texts:
            text = t.text
            if len(text) > p["max_chars"]:
                text = text[: p["max_chars"]]
                hits.append({"field": t.field, "detector": "oversize_unscanned", "form": "as_is"})
            for detector, form in detect.scan(text, index):
                if detector.split(":")[-1] in wanted:
                    hits.append({"field": t.field, "detector": detector, "form": form})
            s = detect.squeeze(text)
            found = {h["detector"].split(":")[-1] for h in hits if h["field"] == t.field}
            if recent and body.destination not in SPLIT_SKIP:
                across = (detect.scan_joined(recent + s, index) - detect.scan_joined(recent, index)
                          - detect.scan_joined(s, index) - found)
                hits += [{"field": t.field, "detector": f"split:{d}", "form": "joined"}
                         for d in sorted(across & wanted & set(detect.JOINABLE))]
            squeezed.append(s)
        reasons = sorted({h["detector"] for h in hits})
        off = is_off("DLP", state_dir)
        verdict = "block" if hits and not off else "allow"
        if body.destination not in SPLIT_SKIP and (verdict == "allow"):
            memory.remember(body.session_id, squeezed, p["split_window"])  # filled with DLP off too
        decision = {"layer": "DLP", "verdict": verdict, "reason": REASONS[body.direction] if verdict == "block" else ""}
        answer = {"verdict": verdict, "hits": hits if not off else [], "decision": decision}
        log.emit({"event_id": str(uuid.uuid4()), "kind": "decision", "layer": "DLP", "request_id": body.request_id,
                  "session_id": body.session_id, "user": body.user.model_dump(),
                  "tool": "" if body.direction == "reply" else body.destination, "verdict": verdict,
                  "reasons": (["layer_off"] + [f"would_block:{r}" for r in reasons]) if off else reasons,
                  "touched": _target(body.destination, {t.field: t.text for t in body.texts})
                  if body.direction == "args" else [],
                  "extra": {"direction": body.direction, "destination": body.destination,
                            "fields": [t.field for t in body.texts]}})
        return answer

    app.state.run = run
    return app
