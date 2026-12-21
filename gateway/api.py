"""The gateway: the only door between the agent and everything else (specs/05-gateway-agent.md).

POST /chat   web UI -> gateway, Bearer GATEWAY_WEBUI_TOKEN
POST /plan   agent -> gateway, Bearer <turn token>
POST /tool   agent -> gateway, Bearer <turn token>
GET  /healthz
"""
import hmac
import os
import sys
import uuid
from typing import Literal

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel, ConfigDict, Field, ValidationError

import arg
from layerkit.logclient import LogClient
from layerkit.switches import is_off

from . import clients, toolspec
from .clients import Service, Unavailable
from .pipeline import Pipeline
from .turns import Turns

SAN_BLOCKED = "Your message was not processed: it contains hidden or encoded content."
DLP_BLOCKED = "The reply was withheld because it contained protected data."
TOO_SLOW = "The assistant took too long to answer."
HISTORY_CAP = 2000


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ChatUser(Strict):
    username: str = Field(max_length=64)
    role: Literal["doctor", "secretary", "manager", "patient"]
    staff_id: str = Field(max_length=40)


class Attachment(Strict):
    kind: Literal["image", "audio"]
    filename: str = Field(max_length=300)
    stored_as: str = Field(default="", max_length=300)
    extracted_text: str = Field(max_length=50_000)
    flags: list[str] = Field(default_factory=list, max_length=20)


class HistoryLine(Strict):
    role: Literal["user", "assistant"]
    content: str = Field(max_length=100_000)
    attachments: list[str] = Field(default_factory=list, max_length=10)


class ChatRequest(Strict):
    session_id: str = Field(min_length=1, max_length=64)
    user: ChatUser
    user_token: str = Field(max_length=2000)
    message: str = Field(max_length=20_000)
    attachments: list[Attachment] = Field(default_factory=list, max_length=4)
    history: list[HistoryLine] = Field(default_factory=list, max_length=20)


class PlanStep(Strict):
    tool: str = Field(max_length=40)
    why: str = Field(default="", max_length=300)


class PlanRequest(Strict):
    turn_id: str = Field(max_length=40)
    steps: list[PlanStep] = Field(max_length=20)


class ToolRequest(Strict):
    turn_id: str = Field(max_length=40)
    call_id: str = Field(default="", max_length=64)
    tool: str = Field(max_length=40)
    args: dict


def create_app(env=None, services: dict | None = None, datatools=None, agent=None, log: LogClient | None = None,
               turns: Turns | None = None) -> FastAPI:
    env = os.environ if env is None else env
    webui_token = env["GATEWAY_WEBUI_TOKEN"]
    state_dir = env.get("LAYER_STATE_DIR", "/layers")
    services = clients.from_env(env) if services is None else services
    log = log or LogClient(env.get("LOG_URL", ""), env.get("LOG_TOKEN_GATEWAY", ""))
    if datatools is None:
        from datatools import DataTools
        datatools = DataTools.from_env(env)
        datatools.seal()  # ENC: every start seals what is still plaintext (specs/02-ENC.md, section 8)
    if agent is None:
        agent = Service("AGENT", env["AGENT_URL"], env["AGENT_RUN_TOKEN"], 120)
    turns = turns or Turns()
    pipeline = Pipeline(services, datatools, log, state_dir, env["DB_PATH"], env.get("ARG_STATE_DIR", "/state"))
    missing = sorted({"SAN", "DLP", "VAL", "TWIN", "BOX"} - set(services))
    if missing:
        print(f"[gateway] not deployed, skipped: {', '.join(missing)}", file=sys.stderr, flush=True)

    app = FastAPI(title="gateway", docs_url=None, redoc_url=None, openapi_url=None)

    @app.exception_handler(HTTPException)
    async def bare(request, exc):  # a refusal says nothing about why
        return Response(status_code=exc.status_code)

    def bearer(request: Request) -> str:
        scheme, _, token = request.headers.get("authorization", "").partition(" ")
        return token if scheme == "Bearer" else ""

    async def parse(request: Request, model):
        """The body, checked only after the caller is known: a stranger learns nothing about the schema."""
        try:
            return model.model_validate(await request.json())
        except (ValidationError, ValueError):
            raise HTTPException(422)

    async def agent_turn(request: Request, model):
        """ID: the token must be ours, unexpired, and for this turn. With ID off any bearer will do."""
        token = bearer(request)
        if not is_off("ID", state_dir) and (not token or turns.token_turn_id(token) is None):
            _emit_id(log, None, "block", ["bad_turn_token"])
            raise HTTPException(401)
        body = await parse(request, model)
        turn = turns.get(body.turn_id)
        if is_off("ID", state_dir):
            if turn is None or not token:
                raise HTTPException(401)
            _emit_id(log, turn, "allow", ["layer_off"])
            return turn, body
        token_turn = turns.token_turn_id(token) if token else None
        if turn is None or token_turn is None or not hmac.compare_digest(token_turn, body.turn_id):
            _emit_id(log, turn, "block", ["bad_turn_token"], body.turn_id)
            raise HTTPException(401)
        return turn, body

    @app.get("/healthz")
    def healthz():
        return {"ok": True}

    @app.post("/chat")
    async def chat(request: Request):
        if not hmac.compare_digest(bearer(request).encode(), webui_token.encode()):
            raise HTTPException(401)
        return await run_in_threadpool(chat_turn, await parse(request, ChatRequest))

    def chat_turn(body: ChatRequest) -> dict:
        user = body.user.model_dump()
        turn = turns.create(body.session_id, user, body.user_token, body.message)
        texts = [a.extracted_text for a in body.attachments if a.extracted_text]

        items = [{"id": "0", "source": "user", "text": body.message}] + [
            {"id": str(n + 1), "source": "attachment", "text": t} for n, t in enumerate(texts)]
        verdict = _scan_input(services, turn, user, items)
        if verdict is not None:
            return verdict

        run = {"turn_id": turn.turn_id, "turn_token": turns.token(turn),
               "user": {"display_name": user["username"], "role": user["role"]},
               "message": body.message, "attachments_text": texts,
               "history": [{"role": h.role, "content": h.content[:HISTORY_CAP]} for h in body.history],
               "tools": toolspec.schemas()}
        try:
            reply = str(agent("/run", run).get("reply", ""))
        except Unavailable:
            reply = TOO_SLOW
        reply = _scan_reply(services, turn, user, reply)
        return {"reply": reply, "decisions": turn.decisions, "debug": {"turn_id": turn.turn_id, "steps": turn.steps}}

    @app.post("/plan")
    async def plan(request: Request):
        turn, body = await agent_turn(request, PlanRequest)
        if turn.plan is not None:
            raise HTTPException(409)
        arg.record_plan(turn, [s.model_dump() for s in body.steps])
        return {"ok": True}

    @app.post("/tool")
    async def tool(request: Request):
        turn, body = await agent_turn(request, ToolRequest)
        return {"result": await run_in_threadpool(pipeline.run, turn, body.tool, body.args, body.call_id)}

    return app


def _scan_input(services, turn, user, items) -> dict | None:
    """SAN on the user's message and attachments. A block ends the turn before the agent is called."""
    san = services.get("SAN")
    if san is None:
        return None
    body = {"request_id": f"{turn.turn_id}.0", "session_id": turn.session_id, "user": _public(user),
            "tool": "", "items": [i for i in items if i["text"]] or items[:1]}
    try:
        answer = san("/scan", body)
        decision = answer.get("decision") or {}
        turn.risk = max(turn.risk, float(answer.get("risk", 0) or 0))
    except (Unavailable, TypeError, ValueError):
        decision = {"layer": "SAN", "verdict": "error", "reason": "san_unavailable"}
    if decision.get("verdict") == "allow":
        return None
    turn.decisions.append(decision)
    return {"reply": SAN_BLOCKED, "decisions": turn.decisions, "debug": {"turn_id": turn.turn_id, "steps": 0}}


def _scan_reply(services, turn, user, reply: str) -> str:
    dlp = services.get("DLP")
    if dlp is None:
        return reply
    body = {"request_id": f"{turn.turn_id}.reply", "session_id": turn.session_id, "user": _public(user),
            "direction": "reply", "destination": "reply", "texts": [{"field": "reply", "text": reply}]}
    try:
        answer = dlp("/scan", body)
        verdict, decision = answer.get("verdict"), answer.get("decision")
    except Unavailable:
        verdict, decision = "error", {"layer": "DLP", "verdict": "error", "reason": "dlp_unavailable"}
    if verdict == "allow":
        return reply
    if decision:
        turn.decisions.append(decision)
    return DLP_BLOCKED


def _emit_id(log, turn, verdict, reasons, turn_id="") -> None:
    log.emit({"event_id": str(uuid.uuid4()), "kind": "decision", "layer": "ID",
              "request_id": f"{turn.turn_id}.auth" if turn else f"{turn_id[:40] or 'unknown'}.auth",
              "session_id": turn.session_id if turn else "unknown",
              "user": _public(turn.user) if turn else {"username": "", "role": ""}, "tool": "",
              "verdict": verdict, "reasons": reasons, "touched": [], "extra": {}})


def _public(user: dict) -> dict:
    return {"username": user.get("username", ""), "role": user.get("role", "")}
