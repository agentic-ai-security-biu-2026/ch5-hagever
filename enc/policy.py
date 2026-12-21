"""Who may decrypt whom (specs/02-ENC.md, section 5). Read again on every request; assignments are never in the DB."""
import json
import threading
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

WINDOW_S = 600
# rules 2 to 7: an authorization refusal, so the verdict is block. Anything else that fails is an error.
BLOCKS = ("bad_token", "canary_patient", "role_not_allowed", "not_own_record", "not_assigned", "session_limit")


class PolicyError(ValueError):
    pass


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Role(Strict):
    scope: Literal["assigned", "self", "none"]


class Policy(Strict):
    version: Literal[1]
    fields: dict[str, list[str]]
    roles: dict[str, Role]
    assignments: dict[str, list[str]]
    canary_patients: list[str]
    max_patients_per_session: int = Field(ge=1, le=10_000)


def load(path: str | Path) -> Policy:
    try:
        return Policy.model_validate(json.loads(Path(path).read_text(encoding="utf-8")))
    except (OSError, ValueError, ValidationError) as e:
        raise PolicyError(f"enc policy {path} refused: {type(e).__name__}") from None


def known(policy: Policy, table: str, column: str) -> bool:
    """Rule 1."""
    return column in policy.fields.get(table, [])


def refuse(policy: Policy, claims: dict | None, patient_id: str) -> str | None:
    """Rules 2 to 6, for one item: the reason, or None."""
    if claims is None:
        return "bad_token"
    if patient_id in policy.canary_patients:
        return "canary_patient"
    role = policy.roles.get(claims["role"])
    if role is None or role.scope == "none":
        return "role_not_allowed"
    if role.scope == "self" and patient_id != claims["staff_id"]:
        return "not_own_record"
    if role.scope == "assigned" and patient_id not in policy.assignments.get(claims["staff_id"], []):
        return "not_assigned"
    return None


class Sessions:
    """Rule 7: distinct patients per token `sid` in the last 10 minutes. In memory; a restart resets it."""

    def __init__(self):
        self._seen: dict[str, dict[str, float]] = {}
        self._lock = threading.Lock()

    def admit(self, sid: str, patient_id: str, limit: int, now: float) -> bool:
        with self._lock:
            seen = {p: t for p, t in self._seen.get(sid, {}).items() if now - t < WINDOW_S}
            if patient_id not in seen and len(seen) >= limit:
                self._seen[sid] = seen
                return False
            seen[patient_id] = now
            self._seen[sid] = seen
            return True
