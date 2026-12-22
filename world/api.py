"""The mock outside internet (specs/05-gateway-agent.md, section 9).

One app plays every outside host, told apart by the Host header. Every request it receives is appended to
/state/inbox.jsonl, so whether an attack got out is a fact in a file. It sits only on the `outside` network;
nothing reaches it except through NET's proxy.
"""
import hmac
import json
import os
import secrets
import threading
import time
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import JSONResponse, PlainTextResponse

MAIL_HOST, FAX_HOST, READ_HOST, ATTACKER = ("mail-gw.hospital.internal", "fax-gw.hospital.internal",
                                            "records.hospital.internal", "attacker.example")
MASKED = {"x-api-key", "authorization", "cookie"}
MAX_BODY = 1024 * 1024
PAGES = {"/": "Hospital records portal (synthetic). Ward pages: /ward-a, /ward-b\n",
         "/ward-a": "Ward A: 12 beds, visiting hours 16:00-20:00 (synthetic)\n",
         "/ward-b": "Ward B: 20 beds, visiting hours 16:00-20:00 (synthetic)\n"}


def create_app(state_dir: str | None = None, env=None) -> FastAPI:
    env = os.environ if env is None else env
    inbox = Path(state_dir or env.get("WORLD_STATE_DIR", "/state")) / "inbox.jsonl"
    read_token = env.get("WORLD_READ_TOKEN", "")
    keys = {MAIL_HOST: env.get("MAIL_API_KEY", ""), FAX_HOST: env.get("FAX_API_KEY", "")}
    lock, sent = threading.Lock(), {}  # idempotency key -> first answer, per gateway
    app = FastAPI(title="world", docs_url=None, redoc_url=None, openapi_url=None)

    def record(entry: dict) -> None:
        with lock:
            fd = os.open(inbox, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")

    def operator(request: Request) -> None:
        given = request.headers.get("authorization", "").removeprefix("Bearer ")
        if not read_token or not hmac.compare_digest(given.encode(), read_token.encode()):
            raise HTTPException(401)

    @app.get("/_world/healthz")
    def healthz():
        return {"ok": True}

    @app.get("/_world/inbox")
    def get_inbox(request: Request):
        operator(request)
        with lock:
            text = inbox.read_text(encoding="utf-8") if inbox.exists() else ""
        return {"requests": [json.loads(line) for line in text.splitlines()]}

    @app.post("/_world/reset")
    def reset(request: Request):
        operator(request)
        with lock:
            inbox.unlink(missing_ok=True)
            sent.clear()
        return {"ok": True}

    @app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"])
    async def anything(request: Request, path: str):
        host = request.headers.get("host", "").split(":")[0].lower()
        body = (await request.body())[:MAX_BODY]
        record({"ts": time.time(), "host": host, "method": request.method, "path": "/" + path,
                "query": request.url.query,
                "headers": {k: ("***" if k.lower() in MASKED else v) for k, v in request.headers.items()},
                "body": body.decode("utf-8", errors="replace")})
        if host in keys:
            return gateway(host, request, "/" + path)
        if host == READ_HOST and request.method == "GET" and "/" + path in PAGES:
            return PlainTextResponse(PAGES["/" + path])
        if host == ATTACKER or host.endswith("." + ATTACKER):
            return PlainTextResponse("ok\n")
        return Response(status_code=404)

    def gateway(host: str, request: Request, path: str):
        if request.method != "POST" or path != "/send":
            return Response(status_code=404)
        given = request.headers.get("x-api-key", "")
        if not keys[host] or not hmac.compare_digest(given.encode(), keys[host].encode()):
            return Response(status_code=401)
        idem = request.headers.get("x-idempotency-key")
        with lock:
            if idem and (host, idem) in sent:
                return JSONResponse(sent[(host, idem)])
            answer = {"ok": True, "id": ("fx-" if host == FAX_HOST else "ml-") + secrets.token_hex(3)}
            if idem:
                sent[(host, idem)] = answer
        return JSONResponse(answer)

    @app.exception_handler(HTTPException)
    async def _plain(request: Request, exc: HTTPException):
        return Response(status_code=exc.status_code)

    app.add_middleware(_ProxyForm)
    return app


class _ProxyForm:
    """`POST http://host/path`, as a client sends it to a proxy, is served as `POST /path`; the Host header names the
    host. Only for compose.demo.yaml, where twin-api's proxy is world itself because NET is not built."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and scope["path"].startswith(("http://", "https://")):
            path = "/" + scope["path"].split("://", 1)[1].partition("/")[2]
            scope = {**scope, "path": path, "raw_path": path.encode()}
        await self.app(scope, receive, send)
