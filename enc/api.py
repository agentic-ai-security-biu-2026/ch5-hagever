"""enc-keys (specs/02-ENC.md, section 6): POST /decrypt, POST /encrypt, GET /healthz. Enforce first, log second.

It holds keys and no patient data, and no route ever returns a key. The data tools send ciphertext and the signed
user_token; only the token decides who is asking (the envelope's user.role is never read).
"""
import hmac
import os
import sys
import time
import uuid
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from layerkit import usertoken
from layerkit.logclient import LogClient
from layerkit.switches import is_off

from . import crypto, policy as policies
from .keystore import KeyStore

HERE = Path(__file__).parent
MAX_BODY = 32 * 1024 * 1024
MAX_PLAINTEXT = 100_000  # bytes per item
ID = r"^[A-Za-z0-9-]{1,32}$"
REASON = {"allow": "", "block": "not authorized for this patient", "error": "a field could not be decrypted"}


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Sealed(Strict):
    ref: str = Field(max_length=64)
    table: str = Field(max_length=32)
    column: str = Field(max_length=32)
    patient_id: str = Field(pattern=ID)
    ciphertext: str = Field(max_length=200_000)


class Plain(Strict):
    ref: str = Field(max_length=64)
    table: str = Field(max_length=32)
    column: str = Field(max_length=32)
    patient_id: str = Field(pattern=ID)
    plaintext: str = Field(max_length=MAX_PLAINTEXT)


class Decrypt(Strict):
    request_id: str = Field(min_length=1, max_length=64)
    session_id: str = Field(min_length=1, max_length=128)
    user_token: str = Field(max_length=4000)
    tool: str = Field(max_length=64)
    items: list[Sealed] = Field(min_length=1, max_length=200)


class Encrypt(Strict):
    items: list[Plain] = Field(min_length=1, max_length=200)


def create_app(env=None, log: LogClient | None = None, clock=time.time) -> FastAPI:
    env = os.environ if env is None else env
    master = crypto.master_key(env.get("ENC_MASTER_KEY"))  # refuses to start, with a message that names no value
    token, user_key = env.get("ENC_TOKEN", ""), env.get("USER_TOKEN_KEY", "")
    if not token or not user_key:
        raise RuntimeError("ENC_TOKEN and USER_TOKEN_KEY must be set")
    state_dir = env.get("LAYER_STATE_DIR", "/layers")
    policy_path = Path(env.get("ENC_POLICY", HERE / "policy.json"))
    policies.load(policy_path)  # missing or invalid at start: refuse
    store = KeyStore(Path(env.get("ENC_STATE_DIR", "/state")) / "keys.sqlite", master)
    del master
    log = log or LogClient(env.get("LOG_URL", ""), env.get("LOG_TOKEN_ENC", ""))
    sessions = policies.Sessions()
    app = FastAPI(title="enc-keys", docs_url=None, redoc_url=None, openapi_url=None)

    @app.exception_handler(HTTPException)
    async def _plain(request: Request, exc: HTTPException):
        if exc.status_code == 401:
            return Response(status_code=401)
        return JSONResponse({"detail": exc.detail}, status_code=exc.status_code)

    async def body(request: Request, model):
        header = request.headers.get("authorization", "")
        given = header[7:] if header.lower().startswith("bearer ") else ""
        if not hmac.compare_digest(given.encode(), token.encode()):
            raise HTTPException(401)
        raw = await request.body()
        if len(raw) > MAX_BODY:
            raise HTTPException(413, "body too large")
        try:
            return model.model_validate_json(raw)
        except ValidationError as e:
            raise HTTPException(422, e.errors(include_url=False, include_context=False, include_input=False))

    @app.get("/healthz")
    def healthz():
        return {"ok": True}

    @app.post("/decrypt")
    async def decrypt(request: Request):
        return run(await body(request, Decrypt))

    @app.post("/encrypt")
    async def encrypt(request: Request):
        req = await body(request, Encrypt)
        try:
            p = policies.load(policy_path)
        except policies.PolicyError:
            return {"items": [{"ref": i.ref, "ok": False, "reason": "policy_error"} for i in req.items]}
        out = []
        for i in req.items:
            if not policies.known(p, i.table, i.column):
                out.append({"ref": i.ref, "ok": False, "reason": "unknown_field"})
            elif len(i.plaintext.encode("utf-8")) > MAX_PLAINTEXT:
                out.append({"ref": i.ref, "ok": False, "reason": "too_large"})
            else:
                key = store.get(i.patient_id, create=True)
                out.append({"ref": i.ref, "ok": True,
                            "ciphertext": crypto.seal(key, i.table, i.column, i.patient_id, i.plaintext)})
        return {"items": out}

    def run(req: Decrypt) -> dict:
        off = is_off("ENC", state_dir)
        claims = usertoken.verify(req.user_token, user_key)
        try:
            p = policies.load(policy_path)
        except policies.PolicyError as e:
            print(f"[enc] {e}: every decryption denied", file=sys.stderr, flush=True)
            p = None
        now, out, would = clock(), [], []
        for i in req.items:
            reason = "policy_error" if p is None else None if policies.known(p, i.table, i.column) else "unknown_field"
            if reason is None:
                refused = policies.refuse(p, claims, i.patient_id)
                if refused and off:
                    would.append(refused)
                elif refused:
                    reason = refused
                elif not off and not sessions.admit(claims["sid"], i.patient_id, p.max_patients_per_session, now):
                    reason = "session_limit"
            if reason is None:
                reason, plaintext = _open(store, i)
            out.append({"ref": i.ref, "ok": False, "reason": reason} if reason else
                       {"ref": i.ref, "ok": True, "plaintext": plaintext})
        reasons = sorted({o["reason"] for o in out if not o["ok"]})
        verdict = "block" if any(r in policies.BLOCKS for r in reasons) else "error" if reasons else "allow"
        decision = {"layer": "ENC", "verdict": verdict, "reason": REASON[verdict]}
        user = {k: claims[k] for k in ("username", "role")} if claims else {"username": "", "role": ""}
        log.emit({"event_id": str(uuid.uuid4()), "kind": "decision", "layer": "ENC", "request_id": req.request_id,
                  "session_id": req.session_id, "user": user, "tool": req.tool,
                  "verdict": "allow" if off else verdict,
                  "reasons": (["layer_off"] + [f"would_block:{r}" for r in sorted(set(would))] + reasons)[:20]
                  if off else reasons,
                  "touched": [{"kind": "patient", "id": pid, "how": "read"}
                              for pid in dict.fromkeys(i.patient_id for i in req.items)],
                  "extra": {"items": len(req.items)}})
        return {"items": out, "decision": decision}

    return app


def _open(store: KeyStore, item: Sealed) -> tuple[str | None, str | None]:
    """Rule 8: (reason, plaintext)."""
    try:
        key = store.get(item.patient_id)
    except crypto.BadCiphertext:  # the key file was wrapped by another master key
        return "no_key", None
    if key is None:
        return "no_key", None
    try:
        return None, crypto.unseal(key, item.table, item.column, item.patient_id, item.ciphertext)
    except crypto.BadCiphertext:
        return "bad_ciphertext", None
