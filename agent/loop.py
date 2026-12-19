"""One turn: plan from the request alone, then call tools through the gateway until there is a reply."""
import json

import httpx

from . import prompt

MAX_STEPS = 8


class Gateway:
    def __init__(self, url: str, turn_id: str, token: str, post=None):
        self.url, self.turn_id, self.token = url.rstrip("/"), turn_id, token
        self._post = post or (lambda path, body, headers: httpx.post(
            f"{self.url}{path}", json=body, headers=headers, timeout=90, trust_env=False))

    def call(self, path: str, body: dict) -> dict:
        r = self._post(path, {"turn_id": self.turn_id, **body}, {"Authorization": f"Bearer {self.token}"})
        r.raise_for_status()
        return r.json()


def run_turn(run: dict, model, gateway: Gateway) -> dict:
    gateway.call("/plan", {"steps": _plan(model, run["message"])})

    user_text = run["message"]
    for n, text in enumerate(run.get("attachments_text", [])):
        user_text += f"\n\n[Attachment {n + 1}, read from an image or voice note]\n{text}"
    messages = [{"role": "system", "content": prompt.system(run["user"]["role"])}, *run.get("history", []),
                {"role": "user", "content": user_text}]
    steps = 0
    while True:
        answer = model.complete(messages, run["tools"])
        calls = answer.get("tool_calls") or []
        if not calls:
            return {"reply": answer.get("content", ""), "steps": steps}
        for call in calls:  # one at a time, in order, each its own step
            if steps >= MAX_STEPS:
                return {"reply": "I stopped after the maximum number of steps for one request.", "steps": steps}
            steps += 1
            fn = call.get("function", {})
            try:
                args = json.loads(fn.get("arguments") or "{}")
            except ValueError:
                args = None
            result = gateway.call("/tool", {"call_id": call.get("id", ""), "tool": fn.get("name", ""),
                                            "args": args if isinstance(args, dict) else {"_unparsed": True}})
            messages.append({"role": "assistant", "content": answer.get("content") or "", "tool_calls": [call]})
            messages.append({"role": "tool", "tool_call_id": call.get("id", ""),
                             "content": json.dumps(result.get("result"), ensure_ascii=False)})


def _plan(model, message: str) -> list:
    """The plan, from the user's message only. Output that does not parse is an empty plan."""
    answer = model.complete([{"role": "system", "content": prompt.PLAN}, {"role": "user", "content": message}])
    text = (answer.get("content") or "").strip().removeprefix("```json").removeprefix("```").removesuffix("```")
    try:
        steps = json.loads(text)
    except ValueError:
        return []
    if not isinstance(steps, list):
        return []
    return [{"tool": str(s["tool"])[:40], "why": str(s.get("why", ""))[:300]}
            for s in steps[:20] if isinstance(s, dict) and isinstance(s.get("tool"), str)]
