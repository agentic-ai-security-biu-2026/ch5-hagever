"""san-api (specs/06-SAN.md): POST /scan, GET /healthz. Enforce first, log second.

It answers allow or block per item and a risk score. It never rewrites text and never quotes it back.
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

from . import classifier as classifier_module
from . import rules

MAX_BODY = 1024 * 1024
HERE = Path(__file__).parent
REASONS = {"user": "hidden or encoded content in your message",
           "attachment": "hidden or encoded content in an attachment",
           "tool_result": "hidden or encoded content in a document"}
KEYS = {"version", "max_chars", "max_lines", "min_encoded_run", "min_percent_escapes", "printable_ratio",
        "symbol_min_chars", "symbol_ratio", "risk", "instruction_phrases", "watch_words", "allowed_scripts",
        "confusables"}


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class User(Strict):
    username: str = Field(max_length=64)
    role: str = Field(max_length=32)


class Ref(Strict):
    kind: Literal["document", "note", "file", "patient", "url"]
    id: str = Field(min_length=1, max_length=2000)
    how: Literal["read", "write", "target"]
    digest: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")


class Item(Strict):
    id: str = Field(max_length=16)
    source: Literal["user", "attachment", "tool_result"]
    text: str
    ref: Ref | None = None


class Scan(Strict):
    request_id: str = Field(min_length=1, max_length=64)
    session_id: str = Field(min_length=1, max_length=128)
    user: User
    tool: str = Field(default="", max_length=64)
    items: list[Item] = Field(min_length=1, max_length=50)


def validate_policy(p: dict) -> dict:
    ok = (isinstance(p, dict) and set(p) == KEYS and p["version"] == 1
          and all(isinstance(p[k], int) and p[k] > 0 for k in ("max_chars", "max_lines", "min_encoded_run",
                                                              "min_percent_escapes", "symbol_min_chars"))
          and all(isinstance(p[k], (int, float)) and 0 < p[k] <= 1 for k in ("printable_ratio", "symbol_ratio"))
          and isinstance(p["risk"], dict) and all(isinstance(v, (int, float)) for v in p["risk"].values())
          and all(isinstance(p[k], list) and all(isinstance(v, str) for v in p[k])
                  for k in ("instruction_phrases", "watch_words", "allowed_scripts"))
          and isinstance(p["confusables"], dict)
          and all(len(k) == 1 and isinstance(v, str) for k, v in p["confusables"].items()))
    if not ok:
        raise ValueError("policy.json does not have the shape of specs/06-SAN.md, section 4")
    p["instruction_phrases"] = [x.lower() for x in p["instruction_phrases"]]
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
            print(f"[san] policy.json refused, keeping the last good one: {e}", file=sys.stderr, flush=True)
        return self._good


def create_app(env=None, log: LogClient | None = None, classifier=None) -> FastAPI:
    env = os.environ if env is None else env
    token = env.get("SAN_TOKEN", "")
    if not token:
        raise RuntimeError("SAN_TOKEN is not set")
    state_dir = env.get("LAYER_STATE_DIR", "/layers")
    policy = Policy(Path(env.get("SAN_POLICY", HERE / "policy.json")))
    log = log or LogClient(env.get("LOG_URL", ""), env.get("LOG_TOKEN_SAN", ""))
    model = classifier if classifier is not None else classifier_module.load(env)
    app = FastAPI(title="SAN", docs_url=None, redoc_url=None, openapi_url=None)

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
        return {"ok": True, "classifier": "loaded" if model else "off"}

    @app.post("/scan")
    async def scan(request: Request):
        if not authorized(request):
            raise HTTPException(401)
        raw = await request.body()
        if len(raw) > MAX_BODY:
            raise HTTPException(413, "body larger than 1 MB")
        try:
            body = Scan.model_validate_json(raw)
        except ValidationError as e:
            raise HTTPException(422, e.errors(include_url=False, include_context=False, include_input=False))
        return run(body)

    def run(body: Scan) -> dict:
        p, off = policy(), is_off("SAN", state_dir)
        items, all_reasons, blocked_refs, first_blocked = [], [], [], None
        for item in body.items:
            reasons = rules.check(item.text, p, body.tool)
            score = rules.risk(reasons, p)
            if model is not None and score < 1.0:
                score = min(0.9, max(score, model.score(item.text[: p["max_chars"]])))
            blocked = score >= 1.0
            if blocked:
                first_blocked = first_blocked or item
                if item.ref:
                    blocked_refs.append(item.ref.model_dump(exclude_none=True))
            all_reasons += [r for r in reasons if r not in all_reasons]
            items.append({"id": item.id, "verdict": "block" if blocked and not off else "allow",
                          "reasons": reasons, "risk": 0.0 if off else score})
        verdict = "block" if first_blocked and not off else "allow"
        decision = {"layer": "SAN", "verdict": verdict,
                    "reason": REASONS[first_blocked.source] if verdict == "block" else ""}
        answer = {"items": items, "risk": max(i["risk"] for i in items), "decision": decision}
        hard = [r for r in all_reasons if r.split(":")[-1] in rules.BLOCKING]
        log.emit({"event_id": str(uuid.uuid4()), "kind": "decision", "layer": "SAN", "request_id": body.request_id,
                  "session_id": body.session_id, "user": body.user.model_dump(), "tool": body.tool,
                  "verdict": verdict,
                  "reasons": (["layer_off"] + [f"would_block:{r}" for r in hard])[:20] if off else all_reasons[:20],
                  "touched": blocked_refs if verdict == "block" else [],
                  "extra": {"items": len(items), "risk": answer["risk"],
                            "would_touch": blocked_refs if off else []}})
        return answer

    return app
