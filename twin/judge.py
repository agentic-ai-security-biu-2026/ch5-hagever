"""Fixed rules R1-R10. A pure function: same record and rules, same verdict. No model, no I/O."""
import json
import re
from urllib.parse import urlsplit

from . import secretscan
from .record import HttpEffect, Record
from .rules import Policy, ToolRule


def judge(record: Record, policy: Policy, placeholders: dict[str, str]) -> list[str]:
    """Every violation, as reason codes. An empty list means clean."""
    rules = policy.rules
    rule = rules.tools.get(record.tool)
    reasons = [] if rule else ["tool_not_in_rules"]  # R9
    rule = rule or ToolRule()

    for h in record.http:
        if h.host not in rule.hosts or urlsplit(h.url).username is not None:  # no login@host tricks
            reasons.append(f"host_not_allowed:{h.host}")  # R1
        if h.connect_only or h.scheme != "http":
            reasons.append(f"uninspectable:{h.host}")  # R2
        if rule.hosts and h.method not in rule.methods:
            reasons.append("method_not_allowed")  # R3
        for name, placeholder in placeholders.items():  # R10
            if h.host != rules.credentials.get(name) and placeholder in _raw(h):
                reasons.append("placeholder_misuse")
    if rule.hosts and len(record.http) > rule.max_requests:
        reasons.append("too_many_requests")  # R3

    if record.outside_work:  # R4
        reasons.append("write_outside_work")
    for f in record.files:
        if _escapes(f.path) or not any(f.path.startswith(p) for p in rule.paths):
            reasons.append(f"path_not_allowed:{f.path}")
        if f.op == "delete" and not rule.allow_delete:
            reasons.append("delete_not_allowed")
        if rule.paths and f.size > rule.max_file_bytes:
            reasons.append("file_too_large")

    for d in record.db:  # R5
        if d.op not in rule.db.get(d.table, []):
            reasons.append(f"db_not_allowed:{d.table}:{d.op}")

    texts = _outbound_texts(record, placeholders)  # R6
    reasons += [f"secret_in_outbound:{form}" for t in texts for s in policy.secrets
                if (form := secretscan.find(s, t))]

    if sum(h.bytes for h in record.http) > rules.max_outbound_bytes:
        reasons.append("outbound_too_large")  # R7
    if record.truncated:
        reasons.append("record_incomplete")  # R8
    return list(dict.fromkeys(reasons))


def _escapes(path: str) -> bool:
    return path.startswith("/") or ".." in path.split("/") or "\\" in path or re.match("[A-Za-z]:", path) is not None


def _raw(h: HttpEffect) -> str:
    return "\n".join([h.url, *h.headers.values(), h.body.decode(errors="replace")])


def _outbound_texts(record: Record, placeholders: dict[str, str]) -> list[str]:
    """Every part on its own, and all the parts of the action joined, since a secret can be cut between two of them."""
    texts, fields = [], []
    for h in record.http:
        texts += [h.url, *h.headers, *h.headers.values(), *secretscan.texts_of(h.body)]
        fields += [h.url, *h.headers.values(), *secretscan.fields_of(h.body)]
    for f in record.files:
        texts += [f.path, *secretscan.texts_of(f.content)]
        fields += [f.path, f.content.decode(errors="replace")]
    for d in record.db:
        after = json.dumps(d.after or {}).encode()
        texts += secretscan.texts_of(after)
        fields += secretscan.fields_of(after)
    for placeholder in placeholders.values():  # placeholders never count
        texts = [t.replace(placeholder, " ") for t in texts]
        fields = [f.replace(placeholder, " ") for f in fields]
    return list(dict.fromkeys(texts + secretscan.joined(fields)))
