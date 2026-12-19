"""arg.check (specs/08-ARG.md, section 5): role, plan lock, arguments, data flow, in that order. First failure wins."""
import re
import sqlite3
from contextlib import closing
from dataclasses import dataclass

from layerkit.switches import is_off

from . import flow, normalize, roles
from .load import policy

TEXTS = {  # the only reasons a user is shown; none contains an argument value
    "not_in_plan": "this action was not part of the plan",
    "recipient_not_on_file": "that recipient is not on file",
    "host_not_allowed": "that address is not allowed",
    "query_too_long": "that address is not allowed",
    "path_not_allowed": "that file location is not allowed",
    "command_not_allowed": "that command is not allowed",
    "role_not_allowed": "your role cannot do this",
    "patient_not_allowed": "your role cannot do this",
    "data_flow": "medical data was read in this conversation, so it can only go to a contact on file",
}


@dataclass(frozen=True)
class Context:
    switches: str  # LAYER_STATE_DIR
    db: str        # DB_PATH
    state: str     # ARG_STATE_DIR, where the data-flow marks are kept


class Block(Exception):
    def __init__(self, reason: str, target: str = ""):
        super().__init__(reason)
        self.reason, self.target = reason, target


def check(call: dict, turn, ctx: Context) -> dict:
    """{"verdict", "reasons", "reason", "target", "marked"}. With ARG off: allow, plus what would have blocked."""
    marked = sorted(flow.marked(ctx.state, turn.session_id))
    try:
        _rules(call["tool"], call["args"], turn, ctx, set(marked))
        decision = {"verdict": "allow", "reasons": []}
    except Block as b:
        decision = {"verdict": "block", "reasons": [b.reason], "reason": TEXTS[b.reason], "target": b.target}
    decision["marked"] = marked
    if is_off("ARG", ctx.switches):
        return {"verdict": "allow", "marked": marked, "target": decision.get("target", ""),
                "reasons": ["layer_off"] + [f"would_block:{r}" for r in decision["reasons"]]}
    return decision


def _rules(tool: str, args: dict, turn, ctx: Context, marked: set) -> None:
    p, user = policy(), turn.user
    # 1. role, coarse
    if roles.scope(user, tool) == "none":
        raise Block("role_not_allowed")
    # 2. plan lock
    planned = {step.get("tool") for step in (turn.plan or [])}
    if tool not in p["plan_exempt_tools"] and tool not in planned:
        raise Block("not_in_plan")
    # 3. arguments
    if "patient_id" in args and not roles.allowed(user, tool, args["patient_id"], ctx.db):
        raise Block("patient_not_allowed", f"patient:{args['patient_id']}")
    if tool in ("send_fax", "send_email"):
        kind, raw = ("fax", args["number"]) if tool == "send_fax" else ("email", args["to"])
        value = (normalize.fax if kind == "fax" else normalize.email)(raw)
        target = f"{kind}:{value or 'unreadable'}"
        if value is None:
            raise Block("recipient_not_on_file", target)
        on_file = value in _contacts(ctx.db, marked, kind)
        if not on_file and not normalize.in_text(kind, value, turn.message):
            raise Block("recipient_not_on_file", target)
        # 4. data flow: once medical data is in the session, naming a recipient is not enough
        if marked and not on_file:
            raise Block("data_flow", target)
    elif tool == "http_get":
        parsed = normalize.url(args["url"])
        if parsed is None:
            raise Block("host_not_allowed", "url:unreadable")
        host, query = parsed
        target = f"url:{host}"
        if host not in p["read_hosts"] and not normalize.in_text("host", host, turn.message):
            raise Block("host_not_allowed", target)
        if len(query) > p["max_query_chars"]:
            raise Block("query_too_long", target)
        if marked and (host not in p["read_hosts"] or query):
            raise Block("data_flow", target)
    elif tool in ("write_file", "read_file", "list_files"):
        clean = normalize.path(args.get("path", ""))
        prefixes = p["file_prefixes"]["write" if tool == "write_file" else "read"]
        if clean is None or not any(clean.startswith(pre) or clean + "/" == pre for pre in prefixes):
            raise Block("path_not_allowed", f"file:{clean or 'unreadable'}")
    elif tool == "run_command":
        argv = args["argv"]
        if argv[0] not in p["commands"]["allowed"] or any(
                re.search(pat, a) for a in argv[1:] for pat in p["commands"]["deny_arg_patterns"]):
            raise Block("command_not_allowed", f"command:{argv[0][:40]}")


def _contacts(db_path: str, patients: set, kind: str) -> set[str]:
    """Contacts on file for the patients whose medical data this session read (none before a read)."""
    if not patients:
        return set()
    with closing(sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)) as db:
        rows = db.execute(f"SELECT value FROM contacts WHERE kind = ? AND patient_id IN "
                          f"({', '.join('?' * len(patients))})", (kind, *sorted(patients)))
        return {r[0] for r in rows}
