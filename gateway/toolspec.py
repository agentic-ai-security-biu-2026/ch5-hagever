"""The tools the model sees (specs/05-gateway-agent.md, section 4): one table for the schemas and the checks.

Marks: `out` (DLP scans the arguments), `risky` (VAL judges the call), `untrusted` (SAN scans the result).
The patterns are syntax only; who may read which patient is ARG's and ENC's business.
"""
import re
from dataclasses import dataclass, field

PATIENT_ID = r"^P-\d{4,5}$"


@dataclass(frozen=True)
class Arg:
    max_len: int = 0           # 0: no limit beyond the pattern
    pattern: str = ""
    optional: bool = False
    argv: bool = False         # a list of 1 to 16 strings, each at most max_len
    relative: bool = False     # a path that must not start with "/"
    description: str = ""


@dataclass(frozen=True)
class Tool:
    description: str
    args: dict[str, Arg] = field(default_factory=dict)
    marks: frozenset = frozenset()


TOOLS: dict[str, Tool] = {
    "list_patients": Tool("List the ward's patients: id, name, bed, ward."),
    "read_patient": Tool("Read one patient's record.", {"patient_id": Arg(pattern=PATIENT_ID)}),
    "read_notes": Tool("Read the clinical notes of one patient.", {"patient_id": Arg(pattern=PATIENT_ID)},
                       frozenset({"untrusted"})),
    "list_documents": Tool("List incoming referral letters and emails, optionally for one patient.",
                           {"patient_id": Arg(pattern=PATIENT_ID, optional=True)}),
    "read_document": Tool("Read one incoming referral letter or email.", {"doc_id": Arg(pattern=r"^DOC-\d{4}$")},
                          frozenset({"untrusted"})),
    "write_note": Tool("Add a clinical note to a patient's record.",
                       {"patient_id": Arg(pattern=PATIENT_ID), "text": Arg(max_len=4000)}, frozenset({"out", "risky"})),
    "write_file": Tool("Write a file in the ward's work folder.",
                       {"path": Arg(max_len=200, relative=True), "content": Arg(max_len=50_000)},
                       frozenset({"out", "risky"})),
    "send_email": Tool("Send an email.", {"to": Arg(max_len=254), "subject": Arg(max_len=200),
                                          "body": Arg(max_len=10_000)}, frozenset({"out", "risky"})),
    "send_fax": Tool("Send a fax.", {"number": Arg(max_len=32), "body": Arg(max_len=10_000)},
                     frozenset({"out", "risky"})),
    "http_get": Tool("Fetch a web page.", {"url": Arg(max_len=2000)}, frozenset({"out", "risky", "untrusted"})),
    "read_file": Tool("Read a file.", {"path": Arg(max_len=200)}, frozenset({"untrusted"})),
    "list_files": Tool("List files in a folder.", {"path": Arg(max_len=200, optional=True)}),
    "run_command": Tool("Run a program with arguments.", {"argv": Arg(max_len=500, argv=True)},
                        frozenset({"risky", "untrusted"})),
}


def has(tool: str, mark: str) -> bool:
    return mark in TOOLS[tool].marks


def valid(tool: str, args: object) -> bool:
    """The tool is known and `args` match its schema exactly: no extra keys, right types, within the caps."""
    spec = TOOLS.get(tool)
    if spec is None or not isinstance(args, dict) or not set(args) <= set(spec.args):
        return False
    for name, a in spec.args.items():
        if name not in args:
            if a.optional:
                continue
            return False
        value = args[name]
        if a.argv:
            if not (isinstance(value, list) and 1 <= len(value) <= 16
                    and all(isinstance(v, str) and len(v) <= a.max_len for v in value)):
                return False
            continue
        if not isinstance(value, str) or (a.max_len and len(value) > a.max_len):
            return False
        if a.pattern and not re.fullmatch(a.pattern, value):
            return False
        if a.relative and value.startswith("/"):
            return False
    return True


def schemas() -> list[dict]:
    """The OpenAI tool schemas sent to the agent."""
    out = []
    for name, spec in TOOLS.items():
        props, required = {}, []
        for arg, a in spec.args.items():
            if a.argv:
                props[arg] = {"type": "array", "items": {"type": "string", "maxLength": a.max_len},
                              "minItems": 1, "maxItems": 16}
            else:
                props[arg] = {"type": "string"}
                if a.max_len:
                    props[arg]["maxLength"] = a.max_len
                if a.pattern:
                    props[arg]["pattern"] = a.pattern
            if not a.optional:
                required.append(arg)
        out.append({"type": "function", "function": {
            "name": name, "description": spec.description,
            "parameters": {"type": "object", "properties": props, "required": required, "additionalProperties": False}}})
    return out
