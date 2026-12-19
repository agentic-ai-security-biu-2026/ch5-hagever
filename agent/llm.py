"""The agent's model: the shared client (layerkit/llm.py) or a fixed script (specs/05-gateway-agent.md, section 6.4).

`script` mode is not a model: it follows a fixed list of tool calls from AGENT_SCRIPT, whatever the conversation
says. It exists so the baseline and the demo run without a model key; TRACE.md says when a row came from it.
"""
import json
from pathlib import Path

from layerkit.llm import LLM, NoAnswer, request_key  # noqa: F401  (re-exported for the agent and its tests)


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
