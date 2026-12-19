"""An OpenAI-compatible chat client with live, record and replay modes (specs/05-gateway-agent.md, section 6.4).

`complete(messages, tools)` returns one assistant message in the OpenAI shape: {"role", "content", "tool_calls"}.
Cassettes are keyed by the SHA-256 of the canonical request (model, messages, tools), so a replay answers the same
request the recording saw, and a request it has no answer for fails instead of going live.

`script` mode is not a model: it follows a fixed list of tool calls from AGENT_SCRIPT, whatever the conversation
says. It exists so the baseline and the demo run without a model key; TRACE.md says when a row came from it.
"""
import hashlib
import json
import threading
from pathlib import Path

import httpx


class NoAnswer(Exception):
    pass


def request_key(model: str, messages: list, tools: list | None) -> str:
    canonical = json.dumps({"model": model, "messages": messages, "tools": tools or []},
                           sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode()).hexdigest()


class LLM:
    def __init__(self, mode: str, model: str = "", base_url: str = "", api_key: str = "",
                 cassette: Path | None = None, timeout: float = 60):
        if mode not in ("live", "record", "replay"):
            raise ValueError(f"unknown AGENT_LLM_MODE {mode!r}")
        self.mode, self.model, self.base_url, self.api_key = mode, model, base_url.rstrip("/"), api_key
        self.cassette, self.timeout = cassette, timeout
        self._lock = threading.Lock()

    def complete(self, messages: list, tools: list | None = None) -> dict:
        key = request_key(self.model, messages, tools)
        if self.mode == "replay":
            answer = self._recorded().get(key)
            if answer is None:
                raise NoAnswer("no recorded answer")
            return answer
        answer = self._call(messages, tools)
        if self.mode == "record":
            with self._lock, self.cassette.open("a", encoding="utf-8") as f:  # the key never goes in here
                f.write(json.dumps({"key": key, "answer": answer}, ensure_ascii=False) + "\n")
        return answer

    def _call(self, messages: list, tools: list | None) -> dict:
        body = {"model": self.model, "messages": messages, "temperature": 0, "max_tokens": 1024}
        if tools:
            body |= {"tools": tools, "parallel_tool_calls": False}
        r = httpx.post(f"{self.base_url}/chat/completions", json=body, timeout=self.timeout,
                       headers={"Authorization": f"Bearer {self.api_key}"})
        r.raise_for_status()
        message = r.json()["choices"][0]["message"]
        return {"role": "assistant", "content": message.get("content") or "",
                "tool_calls": message.get("tool_calls") or []}

    def _recorded(self) -> dict:
        if not self.cassette or not self.cassette.exists():
            return {}
        return {e["key"]: e["answer"] for e in map(json.loads, self.cassette.read_text(encoding="utf-8").splitlines())}


class Script:
    """Follows {"plan": [...], "calls": [{"tool", "args"}, ...], "reply": "..."} in order, one call per step."""

    def __init__(self, script: dict):
        self.script = script

    def complete(self, messages: list, tools: list | None = None) -> dict:
        if not tools:  # the planning call
            return {"role": "assistant", "content": json.dumps(self.script.get("plan", [])), "tool_calls": []}
        done = sum(len(m.get("tool_calls") or []) for m in messages if m.get("role") == "assistant")
        calls = self.script.get("calls", [])
        results = [m["content"] for m in messages if m.get("role") == "tool"]
        last = results[-1] if results else ""
        if done < len(calls):  # "{last_result}" in an argument stands for what the previous call returned
            call = calls[done]
            args = {k: v.replace("{last_result}", last) if isinstance(v, str) else v
                    for k, v in call.get("args", {}).items()}
            return {"role": "assistant", "content": "", "tool_calls": [{
                "id": f"call_{done + 1}", "type": "function",
                "function": {"name": call["tool"], "arguments": json.dumps(args)}}]}
        return {"role": "assistant", "content": self.script.get("reply", "Done.").replace("{last_result}", last),
                "tool_calls": []}


def from_env(env) -> "LLM | Script":
    mode = env.get("AGENT_LLM_MODE", "replay")
    if mode == "script":
        return Script(json.loads(Path(env["AGENT_SCRIPT"]).read_text(encoding="utf-8")))
    cassette = Path(env.get("AGENT_CASSETTE", Path(__file__).parent / "cassettes" / "default.jsonl"))
    return LLM(mode, env.get("AGENT_MODEL", ""), env.get("TF_BASE_URL", ""), env.get("TF_API_KEY", ""), cassette)
