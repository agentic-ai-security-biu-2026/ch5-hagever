"""The committee (specs/07-VAL.md, section 4): draw three models of at least two families, ask them in parallel,
allow only if all three answer exactly {"verdict": "allow"}. Anything else, from any of them, is a deny.
"""
import hashlib
import json
import random
import secrets
import time
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from pathlib import Path

HERE = Path(__file__).parent
SIZE = 3
TIMEOUT = 20.0


class Unavailable(Exception):
    """No committee can be drawn (pool too small or of one family)."""


def load_pool(path, agent_model: str = "") -> list[dict]:
    """The validators, without the agent's own model: a model never judges its own actions."""
    models = [m for m in json.loads(Path(path).read_text(encoding="utf-8"))["models"]
              if not agent_model or m.get("name") != agent_model]
    if len({m["id"] for m in models}) < SIZE or len({m["family"] for m in models}) < 2:
        raise Unavailable("the pool needs 3 models from at least 2 families")
    return models


def rng_for(llm_mode: str, seed: str, request_id: str) -> random.Random:
    """secrets in live mode; in replay, the draw the recording made for this request."""
    if llm_mode == "replay":
        return random.Random(hashlib.sha256((seed + request_id).encode()).hexdigest())
    return secrets.SystemRandom()


def draw(pool: list[dict], rng, mode: str = "full") -> list[dict]:
    by_id = {m["id"]: m for m in pool}
    if mode == "single":
        return [by_id.get("m1", pool[0])]
    if mode == "fixed3":
        return [by_id[i] for i in ("m1", "m2", "m3") if i in by_id] or pool[:SIZE]
    for _ in range(100):
        picked = rng.sample(pool, SIZE)
        if len({m["family"] for m in picked}) >= 2:
            return picked
    raise Unavailable("no committee of two families could be drawn")


def parse(text) -> str:
    """'allow' only for exactly {"verdict": "allow"} (whitespace and one pair of code fences stripped)."""
    if not isinstance(text, str):
        return "deny"
    t = text.strip()
    if t.startswith("```") and t.endswith("```") and len(t) >= 6:
        t = t[3:-3].strip()
        if t.lower().startswith("json"):
            t = t[4:].strip()
    try:
        value = json.loads(t)
    except ValueError:
        return "deny"
    return "allow" if value == {"verdict": "allow"} else "deny"


def vote(members: list[dict], prompt: str, ask, timeout: float = TIMEOUT) -> list[dict]:
    """[{"model", "verdict"}]. `ask(model, prompt) -> str` raises or returns the model's text."""
    pool = ThreadPoolExecutor(max_workers=len(members))  # not a with block: its exit would wait for a hung model
    futures = [(m, pool.submit(ask, m, prompt)) for m in members]
    deadline, votes = time.monotonic() + timeout, []
    for m, f in futures:
        try:
            votes.append({"model": m["id"], "verdict": parse(f.result(max(0.0, deadline - time.monotonic())))})
        except (FutureTimeout, Exception):  # a late, failed or broken validator is a deny
            votes.append({"model": m["id"], "verdict": "deny", "error": True})
    pool.shutdown(wait=False, cancel_futures=True)
    return votes
