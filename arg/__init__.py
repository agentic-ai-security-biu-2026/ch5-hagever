"""ARG's interface to the gateway (specs/08-ARG.md). A placeholder until `feat/arg`: it records and allows.

The gateway calls exactly these three functions, so building ARG replaces this file and changes nothing in the
gateway. Until then the stack behaves as with ARG switched off, and says so in every decision.
"""


def record_plan(turn, steps: list[dict]) -> None:
    """Keep the turn's plan. Called once per turn, before any tool call."""
    turn.plan = steps


def check(call: dict, turn) -> dict:
    """The decision for one tool call: {"verdict": "allow" | "block", "reasons": [...], "reason": "<fixed text>"}."""
    return {"verdict": "allow", "reasons": ["not_built"]}


def note_read(session_id: str, patient_ids: list[str]) -> None:
    """Called after a medical read succeeds, so the data-flow rule knows what this session has seen."""
