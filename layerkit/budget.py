"""The spending cap on model calls: every paid call is checked against LLM_BUDGET_USD before it is sent, and written
to a ledger after, priced from the API's own token counts and layerkit/prices.json.

    python -m layerkit.budget        # what has been spent, by model

The ledger (LLM_LEDGER, default .llm-ledger.jsonl at the repository root, never committed) holds one JSON line per
call: time, model, tokens, USD, and whether the cost was estimated. No prompt, no answer, no key.

Fail closed: a model with no price, a call that could pass the cap, or a ledger that cannot be written is refused.
The bound for a call is its prompt length in characters (a token is at least one character) plus max_tokens, at the
model's prices; calls in flight in this process hold their bound, so parallel validators cannot overshoot together.
A failed call, or one whose answer has no token counts, is charged its bound.
"""
import json
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PRICES = Path(__file__).with_name("prices.json")
CAP_USD = 8.0
_SHARED: dict = {}
_SHARED_LOCK = threading.Lock()


class OverBudget(Exception):
    pass


class Budget:
    def __init__(self, ledger: Path, cap_usd: float = CAP_USD, prices: dict | None = None):
        self.ledger, self.cap = Path(ledger), float(cap_usd)
        self.prices = prices if prices is not None else json.loads(PRICES.read_text(encoding="utf-8"))["models"]
        self._lock, self._held = threading.Lock(), 0.0

    @classmethod
    def from_env(cls, env) -> "Budget":
        """One Budget per ledger and cap in this process, so every client holds its bound in the same place."""
        key = (str(env.get("LLM_LEDGER") or ROOT / ".llm-ledger.jsonl"), float(env.get("LLM_BUDGET_USD") or CAP_USD))
        with _SHARED_LOCK:
            return _SHARED.setdefault(key, cls(*key))

    def spent(self) -> float:
        return sum(e["usd"] for e in self.entries())

    def entries(self) -> list[dict]:
        if not self.ledger.exists():
            return []
        return [json.loads(line) for line in self.ledger.read_text(encoding="utf-8").splitlines() if line.strip()]

    def reserve(self, model: str, prompt_chars: int, max_tokens: int) -> float:
        """Hold the most this call can cost, or refuse it. Returns the bound, to pass to charge()."""
        price = self.prices.get(model)
        if not price:
            raise OverBudget(f"no price for {model!r} in layerkit/prices.json")
        bound = prompt_chars * price["prompt"] + max_tokens * price["completion"]
        with self._lock:
            try:
                self.ledger.open("a", encoding="utf-8").close()
            except OSError as e:
                raise OverBudget(f"the ledger {self.ledger} cannot be written: {e}") from None
            spent = self.spent()
            if spent + self._held + bound > self.cap:
                raise OverBudget(f"spent {spent:.4f} USD of {self.cap:.2f}; this call could cost {bound:.4f}")
            self._held += bound
        return bound

    def charge(self, model: str, usage: dict | None, bound: float) -> float:
        """Record what the call cost: from its token counts, or its bound when it has none."""
        price = self.prices[model]
        try:
            pt, ct = int(usage["prompt_tokens"]), int(usage["completion_tokens"])
            usd, estimated = pt * price["prompt"] + ct * price["completion"], False
        except (TypeError, KeyError, ValueError):
            pt = ct = None
            usd, estimated = bound, True
        line = json.dumps({"ts": round(time.time(), 3), "model": model, "prompt_tokens": pt,
                           "completion_tokens": ct, "usd": round(usd, 8), "estimated": estimated})
        with self._lock:
            self._held = max(0.0, self._held - bound)
            with self.ledger.open("a", encoding="utf-8", newline="\n") as f:
                f.write(line + "\n")
        return usd


def main():
    b = Budget.from_env(__import__("os").environ)
    by_model: dict[str, list] = {}
    for e in b.entries():
        by_model.setdefault(e["model"], []).append(e)
    for model, es in sorted(by_model.items()):
        print(f"{model}: {len(es)} calls, {sum(e['usd'] for e in es):.4f} USD"
              + (f" ({sum(e['estimated'] for e in es)} estimated)" if any(e["estimated"] for e in es) else ""))
    print(f"total: {b.spent():.4f} USD of {b.cap:.2f}")


if __name__ == "__main__":
    main()
