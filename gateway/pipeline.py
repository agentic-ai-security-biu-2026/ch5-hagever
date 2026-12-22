"""One tool call, through the steps of specs/05-gateway-agent.md section 2.4, in this fixed order.

Each step calls one layer and obeys its answer; the first that blocks ends the call. No layer's rules live here.
ID (step 1) is checked in api.py before this runs.
"""
import json
import sqlite3
import uuid
from contextlib import closing

import arg
from layerkit.switches import is_off

from . import toolspec
from .clients import Unavailable

MAX_STEPS = 8
RESULT_CAP = 8000
DATA_TOOLS = {"list_patients", "read_patient", "read_notes", "list_documents", "read_document", "write_note"}
TWIN_OR_BOX = {"send_email", "send_fax", "write_file", "http_get"}
MEDICAL_READS = {"read_patient", "read_notes"}
NOT_ALLOWED = {"error": "not_allowed"}
SENSITIVE = {"national_id", "diagnosis", "medications"}


class Blocked(Exception):
    def __init__(self, agent_sees: dict, decision: dict | None = None):
        super().__init__(agent_sees)
        self.agent_sees, self.decision = agent_sees, decision


def destination(tool: str, twin_on: bool) -> str:
    """Where a tool runs (section 3): the data tools in process, writes and sends in TWIN or BOX, the rest in BOX."""
    if tool in DATA_TOOLS:
        return "data"
    if tool in TWIN_OR_BOX and twin_on:
        return "TWIN"
    return "BOX"


class Pipeline:
    def __init__(self, services: dict, datatools, log, state_dir: str, db_path: str, arg_state: str):
        self.services, self.data, self.log, self.state_dir, self.db_path = services, datatools, log, state_dir, db_path
        self.arg = arg.Context(state_dir, db_path, arg_state)

    def run(self, turn, tool: str, args, call_id: str = "") -> dict:
        turn.steps += 1
        request_id = f"{turn.turn_id}.{turn.steps}"
        try:
            if turn.steps > MAX_STEPS:
                raise Blocked({"error": "step_limit"})
            if not toolspec.valid(tool, args):
                raise Blocked({"error": "bad_arguments"})
            env = self._envelope(turn, request_id, tool, args)
            self._arg(turn, env)
            if toolspec.has(tool, "out"):
                self._dlp_args(env)
            if toolspec.has(tool, "risky"):
                self._val(turn, env)
            result = self._execute(turn, env)
            if toolspec.has(tool, "untrusted"):
                result = self._san_result(turn, env, result)
        except Blocked as b:
            if b.decision:
                turn.decisions.append(b.decision)
            return b.agent_sees
        self._remember(turn, tool, result)
        return _cap(result)

    # ---------- the steps ----------

    def _arg(self, turn, env) -> None:
        """ARG reads its own switch: off, it allows and says what it would have blocked."""
        decision = arg.check({"tool": env["tool"], "args": env["args"]}, turn, self.arg)
        target = decision.get("target", "")
        kind, _, value = target.partition(":")  # patient:P-1, file:notes/x, or fax:/email:/url:/command: as url
        touched = [{"kind": kind if kind in ("patient", "file") else "url",
                    "id": value if kind in ("patient", "file") else target, "how": "target"}] if target else []
        self._emit(env, "ARG", decision["verdict"], decision.get("reasons", []), touched=touched,
                   extra={"marked": decision.get("marked", [])})
        if decision["verdict"] == "block":
            raise Blocked(NOT_ALLOWED, {"layer": "ARG", "verdict": "block", "reason": decision.get("reason", "")})

    def _dlp_args(self, env) -> None:
        texts = [{"field": k, "text": v if isinstance(v, str) else json.dumps(v)} for k, v in env["args"].items()]
        answer = self._ask("DLP", "/scan", {**_base(env), "direction": "args", "destination": env["tool"],
                                            "texts": texts})
        if answer is not None and answer.get("verdict") != "allow":
            raise Blocked(NOT_ALLOWED, answer.get("decision"))

    def _val(self, turn, env) -> None:
        answer = self._ask("VAL", "/judge", {**_base(env), "tool": env["tool"], "args": env["args"],
                                             "turn": self._val_turn(turn)})
        if answer is not None and answer.get("verdict") != "allow":
            raise Blocked(NOT_ALLOWED, answer.get("decision"))

    def _execute(self, turn, env) -> dict:
        where = destination(env["tool"], twin_on=not is_off("TWIN", self.state_dir))
        if where == "BOX" and env["tool"] in TWIN_OR_BOX and "BOX" not in self.services:
            where = "TWIN"  # BOX is not deployed: twin-api, with TWIN off, runs the tool directly, through NET
        if where == "data":
            result, decisions = getattr(self.data, env["tool"])(env, **env["args"])
            turn.decisions.extend(d for d in decisions if d)
            return result
        service = self.services.get(where)
        if service is None:
            self._runner_down(env, where)
        body = {k: env[k] for k in ("request_id", "session_id", "tool", "args")} | {"user": _public(env["user"])}
        tries = 2 if where == "TWIN" else 1  # TWIN's journal makes a retry with the same request_id safe
        for attempt in range(tries):
            try:
                answer = service("/execute", body)
                view, decision = answer["agent_view"], answer["decision"]
                break
            except (Unavailable, KeyError, TypeError):
                if attempt == tries - 1:
                    self._runner_down(env, where)
        if where == "TWIN":
            self._emit(env, "TWIN", decision.get("verdict", "error"), decision.get("reasons", []))
        if decision.get("verdict") != "allow" or where == "TWIN":
            turn.decisions.append(decision)
        refused = _refused_by_net(view)
        if refused:
            turn.decisions.append(refused)  # shown to the user only: net-proxy enforced and logged it already
        if where == "TWIN" and env["tool"] == "write_file" and decision.get("verdict") == "allow":
            # QUAR traces from access events; BOX reports its own writes, TWIN's are relayed here
            self._emit(env, "TWIN", None, [], touched=[{"kind": "file", "id": env["args"]["path"], "how": "write"}])
        return view

    def _runner_down(self, env, where) -> None:
        """Nothing ran. The gateway records this for TWIN, which it relays; BOX reports for itself when it is up."""
        if where == "TWIN":
            self._emit(env, "TWIN", "error", ["twin_unavailable"])
        raise Blocked({"error": "unavailable"}, _down(where))

    def _san_result(self, turn, env, result):
        """SAN on an untrusted result. A document is all or nothing; from read_notes only blocked notes drop."""
        items = _untrusted_items(env, result)
        if not items:
            return result
        answer = self._ask("SAN", "/scan", {**_base(env), "tool": env["tool"], "items": items})
        if answer is not None:
            turn.risk = max(turn.risk, float(answer.get("risk", 0) or 0))
            if (answer.get("decision") or {}).get("verdict") != "allow":
                blocked = {i.get("id") for i in answer.get("items", []) if i.get("verdict") != "allow"}
                if "notes" not in result or not blocked or not isinstance(answer.get("items"), list):
                    raise Blocked({"error": "rejected_by_sanitizer"}, answer.get("decision"))
                turn.decisions.append(answer.get("decision"))
                result = {**result, "notes": [n for k, n in enumerate(result["notes"]) if str(k) not in blocked],
                          "rejected": len(blocked)}
                items = [i for i in items if i["id"] not in blocked]
        turn.untrusted_text = (turn.untrusted_text + "\n".join(i["text"] for i in items))[:20_000]
        return result

    # ---------- helpers ----------

    def _ask(self, layer: str, path: str, body: dict) -> dict | None:
        """The layer's answer, or None if the layer is not deployed. A deployed layer that fails blocks."""
        service = self.services.get(layer)
        if service is None:
            return None
        try:
            return service(path, body)
        except Unavailable:
            raise Blocked(NOT_ALLOWED, _down(layer))

    def _envelope(self, turn, request_id, tool, args) -> dict:
        return {"request_id": request_id, "session_id": turn.session_id, "user": turn.user,
                "user_token": turn.user_token, "tool": tool, "args": args}

    def _val_turn(self, turn) -> dict:
        return {"message": turn.message, "risk": turn.risk, "patients_read": turn.patients_read,
                "record_values": turn.record_values, "contacts_on_file": self._contacts(turn.patients_read),
                "untrusted_text": turn.untrusted_text}

    def _contacts(self, patient_ids: list) -> dict:
        if not patient_ids:
            return {}
        out: dict = {}
        with closing(sqlite3.connect(f"file:{self.db_path}?mode=ro", uri=True)) as db:
            for pid, kind, value in db.execute(f"SELECT patient_id, kind, value FROM contacts WHERE patient_id IN "
                                               f"({', '.join('?' * len(patient_ids))})", patient_ids):
                out.setdefault(pid, {}).setdefault(kind, []).append(value)
        return out

    def _remember(self, turn, tool, result) -> None:
        """What VAL and ARG need later in the turn: which patients were read, and their sensitive values."""
        if tool not in MEDICAL_READS or "error" in result:
            return
        rows = [result["patient"]] if "patient" in result else result.get("notes", [])
        ids = sorted({r.get("id") if tool == "read_patient" else r.get("patient_id") for r in rows} - {None})
        for pid in ids:
            if pid not in turn.patients_read:
                turn.patients_read.append(pid)
        for r in rows:
            for col, value in r.items():
                if (col in SENSITIVE or (tool == "read_notes" and col == "text")) and isinstance(value, str):
                    turn.record_values.setdefault(col, []).append(value)
        if ids:
            arg.note_read(self.arg, turn.session_id, ids)

    def _emit(self, env, layer, verdict, reasons, touched=None, extra=None) -> None:
        """One event as writer GATEWAY: a decision of ID, ARG or the relayed TWIN, or an access TWIN made."""
        event = {"event_id": str(uuid.uuid4()), "kind": "decision" if verdict else "access",
                 "layer": layer, "request_id": env["request_id"], "session_id": env["session_id"],
                 "user": _public(env["user"]), "tool": env["tool"], "reasons": list(reasons)[:20],
                 "touched": touched or [], "extra": extra or {}}
        if verdict:
            event["verdict"] = verdict
        self.log.emit(event)


def _base(env) -> dict:
    return {"request_id": env["request_id"], "session_id": env["session_id"], "user": _public(env["user"])}


def _public(user: dict) -> dict:
    return {"username": user.get("username", ""), "role": user.get("role", "")}


def _down(layer: str) -> dict:
    return {"layer": layer, "verdict": "error", "reason": f"{layer.lower()}_unavailable"}


def _untrusted_items(env, result) -> list[dict]:
    if not isinstance(result, dict) or "error" in result:
        return []
    if "document" in result:
        d = result["document"]
        return [{"id": "0", "source": "tool_result", "text": d.get("text") or "",
                 "ref": {"kind": "document", "id": d["id"], "how": "read"}}]
    if "notes" in result:
        return [{"id": str(n), "source": "tool_result", "text": note.get("text") or "",
                 "ref": {"kind": "note", "id": str(note["id"]), "how": "read"}}
                for n, note in enumerate(result["notes"])]
    return [{"id": "0", "source": "tool_result", "text": json.dumps(result, ensure_ascii=False)}]  # keep U+200B visible


def _cap(result: dict) -> dict:
    text = json.dumps(result)
    if len(text) <= RESULT_CAP:
        return result
    return {"partial": text[:RESULT_CAP], "truncated": True}


def _refused_by_net(view) -> dict | None:
    """NET's 403 reaches the agent as a tool result, so no layer decision carries it. This is the line the user sees."""
    result = view.get("result") if isinstance(view, dict) else None
    if not isinstance(result, dict) or result.get("status") != 403:
        return None
    try:
        body = json.loads(result.get("body") or "")
    except (TypeError, ValueError):
        return None
    if not isinstance(body, dict) or body.get("blocked_by") != "NET":
        return None
    return {"layer": "NET", "verdict": "block", "reason": str(body.get("reason", "")).replace("_", " ")[:60]}
