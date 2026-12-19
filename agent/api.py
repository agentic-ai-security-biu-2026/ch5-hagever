"""The agent's API: POST /run (Bearer AGENT_RUN_TOKEN, from the gateway only) and GET /healthz.

It holds no user identity, no service token and no key except the model API key.
"""
import hmac
import os
import sys

import httpx
from fastapi import FastAPI, Header, HTTPException, Response
from pydantic import BaseModel, ConfigDict, Field

from . import llm
from .loop import Gateway, run_turn


class RunUser(BaseModel):
    model_config = ConfigDict(extra="forbid")
    display_name: str = Field(max_length=64)
    role: str = Field(max_length=20)


class RunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    turn_id: str = Field(max_length=40)
    turn_token: str = Field(max_length=1000)
    user: RunUser
    message: str = Field(max_length=20_000)
    attachments_text: list[str] = Field(default_factory=list, max_length=4)
    history: list[dict] = Field(default_factory=list, max_length=20)
    tools: list[dict] = Field(max_length=40)


def create_app(env=None, model=None, gateway_post=None) -> FastAPI:
    env = os.environ if env is None else env
    run_token = env["AGENT_RUN_TOKEN"]
    gateway_url = env.get("GATEWAY_URL", "http://gateway:8000")
    model = model or llm.from_env(env)
    app = FastAPI(title="agent", docs_url=None, redoc_url=None, openapi_url=None)

    @app.exception_handler(HTTPException)
    async def bare(request, exc):
        return Response(status_code=exc.status_code)

    @app.get("/healthz")
    def healthz():
        return {"ok": True}

    @app.post("/run")
    def run(body: RunRequest, authorization: str | None = Header(default=None)):
        scheme, _, token = (authorization or "").partition(" ")
        if scheme != "Bearer" or not hmac.compare_digest(token.encode(), run_token.encode()):
            raise HTTPException(401)
        gateway = Gateway(gateway_url, body.turn_id, body.turn_token, gateway_post)
        try:
            return run_turn(body.model_dump(), model, gateway)
        except llm.NoAnswer:
            return {"reply": "no recorded answer", "steps": 0}
        except (httpx.HTTPError, KeyError, ValueError) as e:
            print(f"[agent] turn {body.turn_id} failed: {type(e).__name__}", file=sys.stderr, flush=True)
            return {"reply": "The assistant could not finish this request.", "steps": 0}

    return app
