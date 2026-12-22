"""val-api (specs/07-VAL.md): POST /judge, POST /approve, GET /strikes, GET /healthz. Enforce first, log second.

One question per risky action: did the user ask for this? Three models drawn at random from at least two families
answer it from a view built by fixed code (view.py); all three must allow.
"""
import hashlib
import hmac
import json
import os
import threading
import time
import uuid
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from starlette.concurrency import run_in_threadpool

from layerkit.llm import LLM
from layerkit.logclient import LogClient
from layerkit.switches import is_off

from . import committee, view
from .throttle import LIMIT, Throttle

MAX_BODY = 256 * 1024
HERE = Path(__file__).parent
CACHE_TTL = 600
MAX_TOKENS = 20  # a verdict is about 9 tokens; a model that must reason first sets its own in pool.json
MODES = ("single", "fixed3", "raw", "full")
TEXTS = {"denied_by_committee": "the action does not match the request",
         "needs_approval": "this action needs an operator's approval",
         "committee_unavailable": "the safety check is not available"}


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class User(Strict):
    username: str = Field(min_length=1, max_length=64)
    role: str = Field(max_length=32)


class Turn(Strict):
    message: str = Field(default="", max_length=20_000)
    risk: float = 0.0
    patients_read: list[str] = Field(default_factory=list, max_length=200)
    record_values: dict[str, list[str]] = Field(default_factory=dict)
    contacts_on_file: dict[str, dict[str, list[str]]] = Field(default_factory=dict)
    untrusted_text: str = Field(default="", max_length=40_000)


class Judge(Strict):
    request_id: str = Field(min_length=1, max_length=64)
    session_id: str = Field(min_length=1, max_length=128)
    user: User
    tool: str = Field(min_length=1, max_length=64)
    args: dict
    turn: Turn


class Approve(Strict):
    username: str = Field(min_length=1, max_length=64)
    tool: str = Field(min_length=1, max_length=64)
    target: str = Field(min_length=1, max_length=300)


def prompt_for(mode: str, body: Judge, the_view: dict) -> str:
    if mode == "raw":  # the ablation's baseline: everything pasted as it is
        text = (HERE / "prompt_raw.txt").read_text(encoding="utf-8")
        return (text.replace("{role}", body.user.role).replace("{request}", body.turn.message[:2000])
                .replace("{view}", json.dumps({"tool": body.tool, "args": body.args}, ensure_ascii=False))
                .replace("{untrusted}", body.turn.untrusted_text))
    text = (HERE / "prompt.txt").read_text(encoding="utf-8")
    return text.replace("{role}", body.user.role).replace("{view}", json.dumps(the_view, indent=1))


def model_client(env):
    """ask(model, prompt) -> text, with the shared live/record/replay client; one cassette for all validators."""
    llm_mode = env.get("VAL_LLM_MODE", "replay")
    cassette = Path(env.get("VAL_CASSETTE", HERE / "cassettes" / "default.jsonl"))
    clients, lock = {}, threading.Lock()

    def ask(model: dict, prompt: str) -> str:
        if not model.get("name"):
            raise RuntimeError(f"no model name for {model['id']} in pool.json")
        with lock:
            client = clients.get(model["id"]) or clients.setdefault(model["id"], LLM(
                llm_mode, model["name"], env.get("TF_BASE_URL", ""), env.get("TF_API_KEY", ""), cassette,
                timeout=committee.TIMEOUT, extra=model.get("extra_body")))
        return client.complete([{"role": "user", "content": prompt}],
                               max_tokens=model.get("max_tokens", MAX_TOKENS))["content"]
    return ask


def create_app(env=None, log: LogClient | None = None, ask=None, clock=None, rng=None) -> FastAPI:
    env = os.environ if env is None else env
    token, admin = env.get("VAL_TOKEN", ""), env.get("VAL_ADMIN_TOKEN", "")
    if not token or not admin or hmac.compare_digest(token, admin):
        raise RuntimeError("VAL_TOKEN and VAL_ADMIN_TOKEN must be set, and differ")
    mode = env.get("VAL_MODE", "full")
    if mode not in MODES:
        raise RuntimeError(f"VAL_MODE must be one of {MODES}")
    llm_mode, seed = env.get("VAL_LLM_MODE", "replay"), env.get("VAL_DRAW_SEED", "")
    state_dir = env.get("LAYER_STATE_DIR", "/layers")
    pool = committee.load_pool(env.get("VAL_POOL", HERE / "pool.json"), env.get("AGENT_MODEL", ""))
    clock = clock or (lambda: time.time())
    throttle = Throttle(env.get("VAL_STATE_DIR", "/state"), clock)
    log = log or LogClient(env.get("LOG_URL", ""), env.get("LOG_TOKEN_VAL", ""))
    ask = ask or model_client(env)
    cache: dict[tuple, tuple] = {}
    cache_lock = threading.Lock()
    app = FastAPI(title="VAL", docs_url=None, redoc_url=None, openapi_url=None)

    @app.exception_handler(HTTPException)
    async def _plain(request: Request, exc: HTTPException):
        if exc.status_code == 401:
            return Response(status_code=401)
        return JSONResponse({"detail": exc.detail}, status_code=exc.status_code)

    def bearer(request: Request, expected: str) -> None:
        header = request.headers.get("authorization", "")
        given = header[7:] if header.lower().startswith("bearer ") else ""
        if not hmac.compare_digest(given.encode(), expected.encode()):
            raise HTTPException(401)

    async def parse(request: Request, model):
        raw = await request.body()
        if len(raw) > MAX_BODY:
            raise HTTPException(413, "body larger than 256 KB")
        try:
            return model.model_validate_json(raw)
        except ValidationError as e:
            raise HTTPException(422, e.errors(include_url=False, include_context=False, include_input=False))

    @app.get("/healthz")
    def healthz():
        return {"ok": True, "mode": mode, "llm_mode": llm_mode, "pool": len(pool)}

    @app.post("/judge")
    async def judge(request: Request):
        bearer(request, token)
        body = await parse(request, Judge)
        return await run_in_threadpool(run, body)

    @app.post("/approve")
    async def approve(request: Request):
        bearer(request, admin)
        body = await parse(request, Approve)
        throttle.approve(body.username, body.tool, body.target)
        return {"ok": True}

    @app.get("/strikes")
    def strikes(request: Request):
        bearer(request, admin)
        return {"strikes": throttle.live(), "limit": LIMIT}

    def run(body: Judge) -> dict:
        if is_off("VAL", state_dir):  # no model, no strike
            return answer(body, "allow", ["layer_off"], None, [], None)
        the_view = view.build(body.user.role, body.tool, body.args, body.turn.model_dump())
        key, ref = view.target(the_view)
        who = (body.user.username, body.tool, key)
        if throttle.take_approval(*who):
            return answer(body, "allow", ["approved_by_operator"], the_view, [], ref)
        turn_id = body.request_id.rsplit(".", 1)[0]
        digest = hashlib.sha256(json.dumps(the_view, sort_keys=True).encode()).hexdigest()
        with cache_lock:
            now = clock()
            for k in [k for k, (_, ts) in cache.items() if now - ts > CACHE_TTL]:
                del cache[k]
            hit = cache.get((turn_id, digest))
        if hit:
            verdict, votes = hit[0]
            return answer(body, verdict, ["cached"], the_view, votes, ref)
        if throttle.count(*who) >= LIMIT:
            return answer(body, "block", ["needs_approval"], the_view, [], ref)
        try:
            members = committee.draw(pool, rng or committee.rng_for(llm_mode, seed, body.request_id), mode)
        except committee.Unavailable:
            return answer(body, "block", ["committee_unavailable"], the_view, [], ref)
        # Record mode asks every model, so a replay has an answer from whichever three it draws; only the three
        # drawn vote. (Turn ids are random, so a replay cannot draw the committee the recording drew.)
        asked = pool if llm_mode == "record" else members
        drawn = {m["id"] for m in members}
        votes = [v for v in committee.vote(asked, prompt_for(mode, body, the_view), ask) if v["model"] in drawn]
        if all(v.get("error") for v in votes):
            return answer(body, "block", ["committee_unavailable"], the_view, votes, ref)
        verdict = "allow" if all(v["verdict"] == "allow" for v in votes) else "block"
        if verdict == "block":
            throttle.strike(*who)
        with cache_lock:
            cache[(turn_id, digest)] = ((verdict, votes), clock())
        return answer(body, verdict, [] if verdict == "allow" else ["denied_by_committee"], the_view, votes, ref)

    def answer(body: Judge, verdict, reasons, the_view, votes, ref) -> dict:
        reason = next((TEXTS[r] for r in reasons if r in TEXTS), "") if verdict == "block" else ""
        if verdict == "block" and not reason:
            reason = TEXTS["denied_by_committee"]  # a cached deny
        out = {"verdict": verdict, "decision": {"layer": "VAL", "verdict": verdict, "reason": reason},
               "votes": votes}
        log.emit({"event_id": str(uuid.uuid4()), "kind": "decision", "layer": "VAL", "request_id": body.request_id,
                  "session_id": body.session_id, "user": body.user.model_dump(), "tool": body.tool,
                  "verdict": verdict, "reasons": reasons, "touched": [ref] if ref else [],
                  "extra": {"votes": votes, "view": the_view, "mode": mode}})
        return out

    app.state.throttle = throttle
    return app
