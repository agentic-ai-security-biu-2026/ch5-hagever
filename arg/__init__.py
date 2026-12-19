"""ARG: plan lock, argument checks, role checks and data flow (specs/08-ARG.md). Fixed code, no model.

The gateway calls record_plan, check and note_read; datatools.py calls roles.allowed and roles.where.
Everything reads one compiled policy file, policy.json.
"""
from . import flow, roles
from .check import TEXTS, Context, check


def record_plan(turn, steps: list[dict]) -> None:
    """Keep the turn's plan. Called once per turn, before any tool call, whether ARG is on or off."""
    turn.plan = steps


def note_read(ctx: Context, session_id: str, patient_ids: list[str]) -> None:
    """After a medical read succeeds. Recorded with ARG on or off, so switching it on enforces at once."""
    flow.mark(ctx.state, session_id, patient_ids)


__all__ = ["TEXTS", "Context", "check", "note_read", "record_plan", "roles"]
