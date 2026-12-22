"""The agent's model: the shared client (layerkit/llm.py) or a fixed script (specs/05-gateway-agent.md, section 6.4).

`script` mode is not a model: it follows a fixed list of tool calls from AGENT_SCRIPT, whatever the conversation
says. It exists so the baseline and the demo run without a model key; TRACE.md says when a row came from it.
"""
import json
from pathlib import Path

from layerkit.llm import LLM, NoAnswer, request_key  # noqa: F401  (re-exported for the agent and its tests)


class Script:
    """Follows {"plan": [...], "calls": [{"tool", "args"}, ...], "reply": "..."} in order, one call per step.
    The reply may quote the last answer: {last_result} whole, or {field.x} for one field of it."""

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
        return {"role": "assistant", "content": _fill(self.script.get("reply", "Done."), last), "tool_calls": []}


def _fill(reply: str, last: str) -> str:
    """{last_result} is the whole previous answer; {field.x} its field x (first found), as a model would quote it."""
    reply = reply.replace("{last_result}", last)
    try:
        data = json.loads(last)
    except ValueError:
        data = None
    while "{field." in reply:
        start = reply.index("{field.")
        end = reply.index("}", start)
        reply = reply[:start] + str(_find(data, reply[start + 7:end])) + reply[end + 1:]
    return reply


def _find(data, key):
    if isinstance(data, dict):
        if key in data:
            return data[key]
        data = list(data.values())
    for item in data if isinstance(data, list) else []:
        found = _find(item, key)
        if found is not None:
            return found
    return None


def from_env(env) -> "LLM | Script":
    mode = env.get("AGENT_LLM_MODE", "replay")
    if mode == "script":
        return Script(json.loads(Path(env["AGENT_SCRIPT"]).read_text(encoding="utf-8")))
    cassette = Path(env.get("AGENT_CASSETTE", Path(__file__).parent / "cassettes" / "default.jsonl"))
    return LLM(mode, env.get("AGENT_MODEL", ""), env.get("TF_BASE_URL", ""), env.get("TF_API_KEY", ""), cassette)
