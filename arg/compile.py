"""`python -m arg.compile`: check that policy.json is valid and was made from the current policy.en.md.

The Challenge 4 compiler is not connected yet (specs/08-ARG.md, section 4: its output format and how to call it are
an open question). Until it is, policy.json is written by hand and this only validates it. It never invents rules.
"""
import hashlib
import json
import sys
from pathlib import Path

from .load import POLICY, validate

SOURCE = Path(__file__).with_name("policy.en.md")


def problems() -> list[str]:
    out = []
    try:
        policy = validate(json.loads(POLICY.read_text(encoding="utf-8")))
    except ValueError as e:
        return [f"policy.json: {e}"]
    digest = hashlib.sha256(SOURCE.read_bytes()).hexdigest()
    if policy["compiled_from"]["sha256"] != digest:
        out.append(f"policy.en.md changed since policy.json was made (sha256 {digest}): update policy.json")
    return out


if __name__ == "__main__":
    found = problems()
    print("\n".join(found) or "policy.json is valid and matches policy.en.md")
    sys.exit(1 if found else 0)
