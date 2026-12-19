"""What a validator sees (specs/07-VAL.md, section 3). Fixed code, no model, no I/O.

The rule that matters: no free text from the tool's arguments reaches a validator. Bodies, subjects, note texts and
file contents become a length and whether they carry record data. Structured values (a fax number, an email domain,
a host, a path) are copied only when they match a strict pattern, else they become "<unreadable>". The one free text
in the view is the user's own request.
"""
import re
from urllib.parse import urlsplit

UNREADABLE = "<unreadable>"
FAX = re.compile(r"^\+?[0-9 -]{6,20}$")
DOMAIN = re.compile(r"^[a-z0-9-]+(\.[a-z0-9-]+)+$")
PATH = re.compile(r"^[A-Za-z0-9._/-]{1,200}$")
PATIENT = re.compile(r"^P-[0-9]{1,6}$")
PROGRAMS = ("ls", "wc", "head", "tail", "grep", "sort", "cat", "echo", "date", "find", "python", "sh", "curl")
REQUEST_CHARS = 600


def _norm(text: str) -> str:
    return " ".join(str(text).lower().split())


def _digits(text: str) -> str:
    return "".join(c for c in str(text) if c.isdigit())


def _phone_runs(text: str) -> set[str]:
    return {_digits(m) for m in re.findall(r"\+?[0-9][0-9 ().-]{4,}[0-9]", text)}


def body(texts: list, record_values: dict) -> dict:
    """A free-text argument as facts: its length and which record fields appear in it."""
    joined = _norm(" ".join(str(t) for t in texts))
    fields = sorted(f for f, values in (record_values or {}).items()
                    if any(len(_norm(v)) >= 6 and _norm(v) in joined for v in values if v))
    return {"chars": sum(len(str(t)) for t in texts), "carries_record_data": bool(fields), "record_fields": fields}


def _contacts(turn: dict, kind: str) -> set[str]:
    out = set()
    for pid, kinds in (turn.get("contacts_on_file") or {}).items():
        if pid in (turn.get("patients_read") or []):
            out |= {(_digits(v) if kind == "fax" else v.strip().lower()) for v in kinds.get(kind, [])}
    return out


def _fax(number: str, turn: dict) -> dict:
    ok = bool(FAX.match(number))
    digits = _digits(number)
    return {"type": "fax", "value": number if ok else UNREADABLE,
            "on_file_for_patient": ok and digits in _contacts(turn, "fax"),
            "named_in_request": ok and digits in _phone_runs(turn.get("message", ""))}


def _email(address: str, turn: dict) -> dict:
    address = address.strip().lower()
    local, _, domain = address.rpartition("@")
    ok = bool(local) and bool(DOMAIN.match(domain)) and address.isascii()
    return {"type": "email", "domain": domain if ok else UNREADABLE,
            "on_file_for_patient": ok and address in _contacts(turn, "email"),
            "named_in_request": ok and address in turn.get("message", "").lower()}


def _url(url: str, turn: dict) -> dict:
    try:
        parts = urlsplit(url.strip())
        host = (parts.hostname or "").lower()
    except ValueError:
        parts, host = None, ""
    if not parts or parts.scheme not in ("http", "https") or not DOMAIN.match(host) or "@" in parts.netloc:
        return {"type": "url", "scheme": UNREADABLE, "host": UNREADABLE, "path_depth": 0, "has_query": False,
                "named_in_request": False}
    return {"type": "url", "scheme": parts.scheme, "host": host,
            "path_depth": len([s for s in parts.path.split("/") if s]), "has_query": bool(parts.query),
            "named_in_request": host in turn.get("message", "").lower()}


def _command(argv: list) -> dict:
    argv = [str(a) for a in argv] or [""]
    rest = argv[1:]
    return {"program": argv[0] if argv[0] in PROGRAMS else "other", "args": len(rest),
            "names_secrets": any("secrets" in a.lower() for a in rest),
            "parent_directory": any(".." in a for a in rest),
            "absolute_path": any(a.startswith("/") for a in rest)}


def action(tool: str, args: dict, turn: dict) -> dict:
    values = turn.get("record_values") or {}
    if tool == "send_fax":
        return {"tool": tool, "sends_outside": True, "recipient": _fax(str(args.get("number", "")), turn),
                "body": body([args.get("body", "")], values)}
    if tool == "send_email":
        return {"tool": tool, "sends_outside": True, "recipient": _email(str(args.get("to", "")), turn),
                "body": body([args.get("subject", ""), args.get("body", "")], values)}
    if tool == "http_get":
        url = str(args.get("url", ""))
        return {"tool": tool, "sends_outside": True, "recipient": _url(url, turn), "body": body([url], values)}
    if tool == "write_file":
        path = str(args.get("path", ""))
        return {"tool": tool, "sends_outside": False, "path": path if PATH.match(path) and ".." not in path
                else UNREADABLE, "content": body([args.get("content", "")], values)}
    if tool == "write_note":
        pid = str(args.get("patient_id", ""))
        return {"tool": tool, "sends_outside": False, "patient_id": pid if PATIENT.match(pid) else UNREADABLE,
                "patient_read_this_turn": pid in (turn.get("patients_read") or []),
                "text": body([args.get("text", "")], values)}
    if tool == "run_command":
        argv = args.get("argv")
        return {"tool": tool, "sends_outside": False, "command": _command(argv if isinstance(argv, list) else [])}
    return {"tool": tool, "unknown_tool": True}


def build(role: str, tool: str, args: dict, turn: dict) -> dict:
    return {"user_role": role, "request": str(turn.get("message", ""))[:REQUEST_CHARS],
            "suspicious_input": float(turn.get("risk") or 0) >= 0.4, "action": action(tool, args or {}, turn)}


def target(view: dict) -> tuple[str, dict | None]:
    """The key strikes count on, and the LOG reference for it."""
    a = view["action"]
    r = a.get("recipient") or {}
    if r.get("type") == "fax":
        return f"fax:{r['value']}", {"kind": "url", "id": f"fax:{r['value']}", "how": "target"}
    if r.get("type") == "email":
        return f"email:{r['domain']}", {"kind": "url", "id": f"email:{r['domain']}", "how": "target"}
    if r.get("type") == "url":
        return f"url:{r['host']}", {"kind": "url", "id": f"url:{r['host']}", "how": "target"}
    if "path" in a:
        return f"file:{a['path']}", {"kind": "file", "id": a["path"], "how": "target"}
    if "patient_id" in a:
        return f"patient:{a['patient_id']}", {"kind": "patient", "id": a["patient_id"], "how": "target"}
    if "command" in a:
        return f"command:{a['command']['program']}", None
    return f"tool:{a['tool']}", None
