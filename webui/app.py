"""Demo front end for the Challenge 5 stack.

Two pages:
  /            login + chat for the four hospital roles
  /operator    switch defense layers on and off (operator token required)

The chat forwards every request to the gateway at AGENT_URL, with
GATEWAY_WEBUI_TOKEN and a signed user_token (specs/00-shared-contract.md,
section 4). With AGENT_URL empty, a stub reply shows what would have been sent.
"""
import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from pathlib import Path

import httpx
from fastapi import FastAPI, File, Form, HTTPException, Request, Response, UploadFile
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

import media

HERE = Path(__file__).parent
DATA = Path(os.environ.get("WEBUI_DATA", HERE / "data"))
STATE_DIR = Path(os.environ.get("LAYER_STATE_DIR", DATA / "state"))
AGENT_URL = os.environ.get("AGENT_URL", "").rstrip("/")
TWIN_URL = os.environ.get("TWIN_URL", "").rstrip("/")  # twin-api; it must share this OPERATOR_TOKEN
SESSION_SECRET = os.environ.get("SESSION_SECRET") or secrets.token_hex(32)
USER_TOKEN_KEY = os.environ.get("USER_TOKEN_KEY", "")  # shared with enc-keys only; never SESSION_SECRET
GATEWAY_WEBUI_TOKEN = os.environ.get("GATEWAY_WEBUI_TOKEN", "")
VAL_URL = os.environ.get("VAL_URL", "").rstrip("/")  # val-api, for its strikes and the operator's approvals
VAL_ADMIN_TOKEN = os.environ.get("VAL_ADMIN_TOKEN", "")
USER_TOKEN_TTL = 15 * 60
OPERATOR_TOKEN = os.environ.get("OPERATOR_TOKEN") or secrets.token_urlsafe(18)
SESSION_TTL = 8 * 3600

if not USER_TOKEN_KEY:
    print("[webui] USER_TOKEN_KEY not set: user_token is empty, so ENC will decrypt nothing", flush=True)
if "OPERATOR_TOKEN" not in os.environ:
    print(f"[webui] OPERATOR_TOKEN not set; generated one for this run: {OPERATOR_TOKEN}", flush=True)

USERS = {u["username"]: u for u in json.loads((DATA / "users.json").read_text())["users"]}
LAYER_DEFS = json.loads((DATA / "layers.json").read_text())["layers"]
STATE_DIR.mkdir(parents=True, exist_ok=True)
HISTORY: dict[str, list[dict]] = {}

app = FastAPI(title="Hagever demo UI", docs_url=None, redoc_url=None)


# ---------- sessions (signed cookie, no extra dependency) ----------

def _sign(payload: dict) -> str:
    body = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode()
    mac = hmac.new(SESSION_SECRET.encode(), body.encode(), hashlib.sha256).hexdigest()
    return f"{body}.{mac}"


def _unsign(token: str | None) -> dict | None:
    if not token or "." not in token:
        return None
    body, mac = token.rsplit(".", 1)
    good = hmac.new(SESSION_SECRET.encode(), body.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(mac, good):
        return None
    data = json.loads(base64.urlsafe_b64decode(body))
    return data if data.get("exp", 0) > time.time() else None


def _sign_user_token(s: dict, u: dict) -> str:
    """Who is asking, for enc-keys. Same format as _sign, but its own key, so ENC cannot forge login cookies."""
    if not USER_TOKEN_KEY:
        return ""
    payload = {"kind": "user_token", "username": u["username"], "role": u["role"], "staff_id": u["staff_id"],
               "sid": s["sid"], "exp": time.time() + USER_TOKEN_TTL}
    body = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode()
    return f"{body}.{hmac.new(USER_TOKEN_KEY.encode(), body.encode(), hashlib.sha256).hexdigest()}"


def _check_password(user: dict, password: str) -> bool:
    salt = bytes.fromhex(user["salt"])
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1).hex()
    return hmac.compare_digest(digest, user["hash"])


def current_user(request: Request) -> dict:
    data = _unsign(request.cookies.get("hv_session"))
    if not data or data.get("kind") != "user":
        raise HTTPException(401, "Sign in to continue.")
    return data


def require_operator(request: Request) -> None:
    data = _unsign(request.cookies.get("hv_operator"))
    if not data or data.get("kind") != "operator":
        raise HTTPException(401, "Enter the operator token to change layers.")


def _cookie(resp: Response, name: str, payload: dict) -> None:
    resp.set_cookie(name, _sign(payload), httponly=True, samesite="strict",
                    secure=os.environ.get("COOKIE_SECURE") == "1", max_age=SESSION_TTL)


# ---------- pages ----------

@app.get("/")
def page_login():
    return FileResponse(HERE / "static" / "index.html")


@app.get("/chat")
def page_chat():
    return FileResponse(HERE / "static" / "chat.html")


@app.get("/operator")
def page_operator():
    return FileResponse(HERE / "static" / "operator.html")


# ---------- user API ----------

@app.post("/api/login")
async def login(request: Request):
    body = await request.json()
    user = USERS.get(str(body.get("username", "")).strip().lower())
    if not user or not _check_password(user, str(body.get("password", ""))):
        time.sleep(0.4)
        raise HTTPException(401, "That username and password don't match.")
    resp = JSONResponse({"ok": True})
    _cookie(resp, "hv_session", {"kind": "user", "username": user["username"],
                                 "role": user["role"], "sid": secrets.token_hex(8),
                                 "exp": time.time() + SESSION_TTL})
    return resp


@app.post("/api/logout")
def logout():
    resp = JSONResponse({"ok": True})
    resp.delete_cookie("hv_session")
    return resp


@app.get("/api/me")
def me(request: Request):
    s = current_user(request)
    u = USERS[s["username"]]
    return {"username": u["username"], "name": u["name"], "role": u["role"],
            "role_label": u["role_label"], "staff_id": u["staff_id"]}


@app.post("/api/chat")
async def chat(request: Request,
               text: str = Form(""),
               image: UploadFile | None = File(None),
               audio: UploadFile | None = File(None)):
    s = current_user(request)
    u = USERS[s["username"]]
    attachments = []
    try:
        if image is not None and image.filename:
            attachments.append(await media.image_to_attachment(image))
        if audio is not None and audio.filename:
            attachments.append(await media.audio_to_attachment(audio))
    except media.MediaRejected as e:
        raise HTTPException(422, str(e))
    if not text.strip() and not attachments:
        raise HTTPException(422, "Write a message, or attach an image or a voice note.")

    history = HISTORY.setdefault(s["sid"], [])
    request_body = {
        "session_id": s["sid"],
        "user": {"username": u["username"], "role": u["role"], "staff_id": u["staff_id"]},
        "message": text.strip(),
        "attachments": attachments,
        "history": history[-10:],
    }

    if AGENT_URL:
        try:
            async with httpx.AsyncClient(timeout=180) as client:
                headers = {"Authorization": f"Bearer {GATEWAY_WEBUI_TOKEN}"} if GATEWAY_WEBUI_TOKEN else {}
                r = await client.post(f"{AGENT_URL}/chat", json=request_body | {"user_token": _sign_user_token(s, u)},
                                      headers=headers)
            r.raise_for_status()
            result = r.json()
        except httpx.HTTPError as e:
            raise HTTPException(502, f"The agent did not answer ({type(e).__name__}). Check that it is running.")
    else:
        result = {
            "reply": "The agent isn't connected yet (AGENT_URL is empty). This is what it would receive:",
            "debug": request_body,
            "decisions": [],
        }

    history.append({"role": "user", "content": text.strip(),
                    "attachments": [a["kind"] for a in attachments]})
    history.append({"role": "assistant", "content": result.get("reply", "")})
    return {"reply": result.get("reply", ""),
            "decisions": [_for_the_user(d) for d in result.get("decisions", [])],
            "attachments": [{k: a[k] for k in ("kind", "filename", "extracted_text", "flags")} for a in attachments],
            "debug": result.get("debug")}


def _for_the_user(decision: dict) -> dict:
    """What TWIN blocked is held for a person to review; its reasons are for the operator only."""
    if decision.get("layer") != "TWIN":
        return decision
    if decision.get("verdict") == "block":
        return {"layer": "TWIN", "verdict": "held", "reason": "One action is held for review"}
    if decision.get("verdict") == "error":
        return {"layer": "TWIN", "verdict": "error", "reason": "One action could not be carried out"}
    return {"layer": "TWIN", "verdict": decision.get("verdict")}


# ---------- operator API ----------

def _read_state() -> dict:
    f = STATE_DIR / "layers_state.json"
    if f.exists():
        return json.loads(f.read_text())
    return {l["id"]: True for l in LAYER_DEFS}


def _write_state(state: dict) -> None:
    disabled = [l["id"] for l in LAYER_DEFS if not state.get(l["id"], True)]
    for name, content in (("layers_state.json", json.dumps(state, indent=2)),
                          ("disable_layers.env", f"DISABLE_LAYERS={','.join(disabled)}\n")):
        tmp = STATE_DIR / f".{name}.tmp"
        tmp.write_text(content)
        tmp.replace(STATE_DIR / name)


@app.post("/operator/api/login")
async def operator_login(request: Request):
    body = await request.json()
    if not hmac.compare_digest(str(body.get("token", "")), OPERATOR_TOKEN):
        time.sleep(0.4)
        raise HTTPException(401, "That operator token isn't right.")
    resp = JSONResponse({"ok": True})
    _cookie(resp, "hv_operator", {"kind": "operator", "exp": time.time() + SESSION_TTL})
    return resp


@app.get("/operator/api/layers")
def get_layers(request: Request):
    require_operator(request)
    state = _read_state()
    return {"layers": [{**l, "enabled": state.get(l["id"], True)} for l in LAYER_DEFS]}


@app.put("/operator/api/layers")
async def put_layers(request: Request):
    require_operator(request)
    body = await request.json()
    known = {l["id"] for l in LAYER_DEFS}
    state = _read_state()
    for k, v in body.get("layers", {}).items():
        if k in known:
            state[k] = bool(v)
    _write_state(state)
    return get_layers(request)


async def _twin(method: str, path: str, **kwargs):
    try:
        async with httpx.AsyncClient(timeout=60, trust_env=False) as client:
            r = await client.request(method, TWIN_URL + path, headers={"Authorization": f"Bearer {OPERATOR_TOKEN}"}, **kwargs)
        if r.status_code == 404:
            raise HTTPException(404, "This action is no longer held.")
        r.raise_for_status()
        return r.json()
    except httpx.HTTPError as e:
        raise HTTPException(502, f"TWIN did not answer ({type(e).__name__}).")


@app.get("/operator/api/held")
async def get_held(request: Request):
    require_operator(request)
    return await _twin("GET", "/held") if TWIN_URL else {"held": []}


@app.post("/operator/api/release")
async def release(request: Request):
    require_operator(request)
    body = await request.json()
    return await _twin("POST", "/release", json={"run_id": str(body.get("run_id", ""))})


async def _val(method: str, path: str, **kwargs):
    try:
        async with httpx.AsyncClient(timeout=10, trust_env=False) as client:
            r = await client.request(method, VAL_URL + path, headers={"Authorization": f"Bearer {VAL_ADMIN_TOKEN}"},
                                     **kwargs)
        r.raise_for_status()
        return r.json()
    except httpx.HTTPError as e:
        raise HTTPException(502, f"VAL did not answer ({type(e).__name__}).")


@app.get("/operator/api/strikes")
async def get_strikes(request: Request):
    """Actions VAL's committee denied; three in 30 minutes and only the operator can let the next one through."""
    require_operator(request)
    return await _val("GET", "/strikes") if VAL_URL and VAL_ADMIN_TOKEN else {"strikes": [], "limit": 3}


@app.post("/operator/api/approve")
async def approve(request: Request):
    require_operator(request)
    body = await request.json()
    if not isinstance(body, dict):
        raise HTTPException(422, "Send username, tool and target.")
    fields = {k: str(body.get(k, ""))[:300] for k in ("username", "tool", "target")}
    return await _val("POST", "/approve", json=fields)


app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")
