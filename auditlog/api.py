"""The LOG service (specs/01-LOG.md). Append and read; no route edits or deletes."""
import hmac
import json
import os
import uuid
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from auditlog.store import Store, StoreError
from auditlog.verify import verify_lines

MAX_BODY = 16 * 1024
WRITERS_FILE = Path(__file__).with_name("writers.json")
Kind = Literal["decision", "access", "admin"]
Verdict = Literal["allow", "block", "error"]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class User(Strict):
    username: str = Field(max_length=100)
    role: str = Field(max_length=40)
    staff_id: str | None = Field(default=None, max_length=40, exclude=True)  # sent in the envelope; not stored


class Ref(Strict):
    kind: Literal["document", "note", "file", "patient", "url"]
    id: str = Field(min_length=1, max_length=2000)
    how: Literal["read", "write", "target"]
    digest: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")


class Event(Strict):
    event_id: str
    kind: Kind
    layer: str = Field(pattern=r"^[A-Z]{2,8}$")
    request_id: str = Field(default="", max_length=64)
    session_id: str = Field(default="", max_length=128)
    user: User | None = None
    tool: str = Field(default="", max_length=64)
    verdict: Verdict | None = None
    reasons: list[str] = Field(default_factory=list, max_length=20)
    touched: list[Ref] = Field(default_factory=list, max_length=200)
    extra: dict = Field(default_factory=dict)

    @field_validator("event_id")
    @classmethod
    def _uuid(cls, v: str) -> str:
        uuid.UUID(v)
        return v

    @field_validator("reasons")
    @classmethod
    def _short(cls, v: list[str]) -> list[str]:
        if any(len(r) > 300 for r in v):
            raise ValueError("a reason is longer than 300 characters")
        return v

    @model_validator(mode="after")
    def _by_kind(self):
        if self.kind in ("decision", "access") and not (self.request_id and self.session_id):
            raise ValueError("decision and access events need request_id and session_id")
        if self.kind == "decision" and self.verdict is None:
            raise ValueError("a decision needs a verdict")
        if self.kind != "decision" and self.verdict is not None:
            raise ValueError("only a decision has a verdict")
        return self


def _load_tokens(env) -> tuple[dict[str, str], dict[str, list[str]]]:
    allowed = json.loads(WRITERS_FILE.read_text())
    tokens = {w: env.get(f"LOG_TOKEN_{w}", "") for w in allowed}
    tokens = {w: t for w, t in tokens.items() if t}
    values = list(tokens.values()) + [env.get("LOG_READ_TOKEN", "")]
    if len([v for v in values if v]) != len({v for v in values if v}):
        raise RuntimeError("two LOG tokens have the same value; give each writer and the reader its own")
    return tokens, allowed


async def _read_capped(request: Request) -> bytes:
    """The body, refused with 413 as soon as it is known to pass 16 KB, without reading the rest."""
    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > MAX_BODY:
        raise HTTPException(413, "body larger than 16 KB")
    body = b""
    async for chunk in request.stream():
        body += chunk
        if len(body) > MAX_BODY:
            raise HTTPException(413, "body larger than 16 KB")
    return body


def create_app(state_dir: str | None = None, env=None) -> FastAPI:
    env = os.environ if env is None else env
    state = Path(state_dir or env.get("LOG_STATE_DIR", "/state"))
    read_token = env.get("LOG_READ_TOKEN", "")
    tokens, allowed = _load_tokens(env)
    store = Store(state / "log.sqlite")
    app = FastAPI(title="LOG", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.store = store

    def bearer(request: Request) -> str:
        header = request.headers.get("authorization", "")
        return header[7:] if header.lower().startswith("bearer ") else ""

    def writer_of(request: Request) -> str | None:
        given, found = bearer(request), None
        for writer, token in tokens.items():  # compare with every token, so timing says nothing
            if hmac.compare_digest(given.encode(), token.encode()):
                found = writer
        return found

    def require_reader(request: Request) -> None:
        if not read_token or not hmac.compare_digest(bearer(request).encode(), read_token.encode()):
            raise HTTPException(401)

    @app.exception_handler(HTTPException)
    async def _plain(request: Request, exc: HTTPException):
        if exc.status_code == 401:
            return Response(status_code=401)
        return JSONResponse({"detail": exc.detail}, status_code=exc.status_code)

    @app.post("/events")  # no switch: every layer's decision is recorded, always
    async def post_event(request: Request):
        writer = writer_of(request)
        if writer is None:
            raise HTTPException(401)
        body = await _read_capped(request)
        try:
            event = Event.model_validate_json(body)
        except ValidationError as e:
            raise HTTPException(422, e.errors(include_url=False, include_context=False, include_input=False))
        if event.layer not in allowed[writer]:
            raise HTTPException(403, f"{writer} may not report {event.layer}")
        data = event.model_dump(exclude_unset=True, exclude={"user"} if event.user is None else set())
        try:
            return store.append(writer, data)
        except StoreError:
            raise HTTPException(503, "the entry was not stored")

    @app.api_route("/events", methods=["PUT", "PATCH", "DELETE"])
    @app.api_route("/events/{seq}", methods=["PUT", "PATCH", "DELETE"])
    def no_changes(seq: str | None = None):
        return Response(status_code=405, headers={"Allow": "GET, POST"})

    @app.get("/events")
    def get_events(request: Request, after_seq: int = Query(0, ge=0), limit: int = Query(200, ge=1, le=1000),
                   request_id: str | None = None, session_id: str | None = None, layer: str | None = None,
                   kind: Kind | None = None, verdict: Verdict | None = None):
        require_reader(request)
        events = store.query(after_seq, limit, request_id=request_id, session_id=session_id, layer=layer,
                             kind=kind, verdict=verdict)
        return {"events": events, "head": store.head()}

    @app.get("/head")
    def get_head(request: Request):
        require_reader(request)
        head = store.head()
        print(f"HEAD {head['seq']} {head['hash']}", flush=True)
        return head

    @app.get("/verify")
    def get_verify(request: Request):
        require_reader(request)
        return verify_lines(store.lines())

    @app.get("/export")
    def get_export(request: Request):
        require_reader(request)
        return PlainTextResponse("".join(line + "\n" for line in store.lines()), media_type="application/x-ndjson")

    @app.get("/healthz")
    def healthz():
        return {"ok": True}

    return app
