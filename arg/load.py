"""Loads policy.json, checks its shape, and keeps the last good one if a later version is broken."""
import json
import sys
from pathlib import Path

POLICY = Path(__file__).with_name("policy.json")
ROLES = ("doctor", "secretary", "manager", "patient")
SCOPED = ("read_patient", "read_notes", "write_note", "list_patients", "list_documents", "read_document")
SCOPES = ("all", "care_team", "self", "none")
FLAGS = ("outbound", "run_command", "files")
KEYS = {"version", "compiled_from", "roles", "plan_exempt_tools", "read_hosts", "file_prefixes", "commands",
        "outbound_tools", "medical_read_tools", "max_query_chars"}


class PolicyError(ValueError):
    pass


def validate(policy: dict) -> dict:
    """The policy, if every key is known and every value has the right shape. Else PolicyError."""
    def need(ok, what):
        if not ok:
            raise PolicyError(what)
    need(isinstance(policy, dict) and set(policy) == KEYS, f"keys must be exactly {sorted(KEYS)}")
    need(policy["version"] == 1, "version must be 1")
    need(isinstance(policy["compiled_from"], dict) and set(policy["compiled_from"]) == {"file", "sha256", "compiler"},
         "compiled_from must have file, sha256, compiler")
    need(set(policy["roles"]) == set(ROLES), "roles must be the four roles")
    for role, rules in policy["roles"].items():
        need(set(rules) == set(SCOPED) | set(FLAGS), f"{role}: unknown or missing rule")
        need(all(rules[t] in SCOPES for t in SCOPED), f"{role}: scope must be one of {SCOPES}")
        need(all(isinstance(rules[f], bool) for f in FLAGS), f"{role}: flags must be true or false")
    for key in ("plan_exempt_tools", "read_hosts", "outbound_tools", "medical_read_tools"):
        need(isinstance(policy[key], list) and all(isinstance(v, str) for v in policy[key]), f"{key}: list of strings")
    need(set(policy["file_prefixes"]) == {"write", "read"}, "file_prefixes: write and read")
    need(set(policy["commands"]) == {"allowed", "deny_arg_patterns"}, "commands: allowed and deny_arg_patterns")
    need(isinstance(policy["max_query_chars"], int) and policy["max_query_chars"] >= 0, "max_query_chars: integer")
    return policy


class Loader:
    """Reads the file again when it changes; a broken version is refused and the last good one stays in force."""

    def __init__(self, path: Path = POLICY):
        self.path, self._mtime, self._good = path, None, None

    def __call__(self) -> dict:
        try:
            mtime = self.path.stat().st_mtime_ns
            if mtime != self._mtime:
                self._good, self._mtime = validate(json.loads(self.path.read_text(encoding="utf-8"))), mtime
        except (OSError, ValueError) as e:
            if self._good is None:
                raise
            print(f"[arg] policy.json refused, keeping the last good one: {e}", file=sys.stderr, flush=True)
            self._mtime = None
        return self._good


policy = Loader()
