"""An OpenAI-compatible chat client with live, record and replay modes (specs/05-gateway-agent.md, section 6.4).

Shared by the agent and VAL's validators (specs/07-VAL.md, section 2).

`complete(messages, tools)` returns one assistant message in the OpenAI shape: {"role", "content", "tool_calls"}.
Cassettes are keyed by the SHA-256 of the canonical request (model, messages, tools), so a replay answers the same
request the recording saw, and a request it has no answer for fails instead of going live.

Every call that goes to the network (live and record) passes the budget guard first (layerkit/budget.py).
"""
import hashlib
import json
import os
import threading
from pathlib import Path

import httpx

from .budget import Budget, OverBudget  # noqa: F401  (re-exported)


class NoAnswer(Exception):
    pass


def request_key(model: str, messages: list, tools: list | None, extra: dict | None = None) -> str:
    """`extra` (request settings such as a model's thinking switch) is part of the key only when set."""
    request = {"model": model, "messages": messages, "tools": tools or [], **({"extra": extra} if extra else {})}
    canonical = json.dumps(request, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode()).hexdigest()


class LLM:
    def __init__(self, mode: str, model: str = "", base_url: str = "", api_key: str = "",
                 cassette: Path | None = None, timeout: float = 60, budget: Budget | None = None,
                 extra: dict | None = None):
        if mode not in ("live", "record", "replay"):
            raise ValueError(f"unknown LLM mode {mode!r}")
        self.mode, self.model, self.base_url, self.api_key = mode, model, base_url.rstrip("/"), api_key
        self.cassette, self.timeout, self.extra = cassette, timeout, extra or {}
        self.budget = budget or (Budget.from_env(os.environ) if mode != "replay" else None)
        self._lock = threading.Lock()

    def complete(self, messages: list, tools: list | None = None, max_tokens: int = 1024) -> dict:
        key = request_key(self.model, messages, tools, self.extra)
        if self.mode == "replay":
            answer = self._recorded().get(key)
            if answer is None:
                raise NoAnswer("no recorded answer")
            return answer
        answer = self._call(messages, tools, max_tokens)
        if self.mode == "record":
            with self._lock, self.cassette.open("a", encoding="utf-8", newline="\n") as f:  # the key never goes in here
                f.write(json.dumps({"key": key, "answer": answer}, ensure_ascii=False) + "\n")
        return answer

    def _call(self, messages: list, tools: list | None, max_tokens: int) -> dict:
        body = {**self.extra, "model": self.model, "messages": messages, "temperature": 0, "max_tokens": max_tokens}
        if tools:
            body |= {"tools": tools, "parallel_tool_calls": False}
        bound = self.budget.reserve(self.model, len(json.dumps(body, ensure_ascii=False)), max_tokens)
        try:
            r = httpx.post(f"{self.base_url}/chat/completions", json=body, timeout=self.timeout,
                           headers={"Authorization": f"Bearer {self.api_key}"})
            r.raise_for_status()
            data = r.json()
        except Exception:
            self.budget.charge(self.model, None, bound)
            raise
        self.budget.charge(self.model, data.get("usage"), bound)
        message = data["choices"][0]["message"]
        return {"role": "assistant", "content": message.get("content") or "",
                "tool_calls": message.get("tool_calls") or []}

    def _recorded(self) -> dict:
        if not self.cassette or not self.cassette.exists():
            return {}
        return {e["key"]: e["answer"] for e in map(json.loads, self.cassette.read_text(encoding="utf-8").splitlines())}
