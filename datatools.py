"""The read tools, and write_note (specs/00-shared-contract.md, section 6). They run in the gateway's process.

Every read does the same steps, in order: ARG's role check, QUAR (before any content is fetched), fetch read-only,
ENC, LOG. The role check is ARG's second enforcement point (specs/08-ARG.md, section 2): a refused read fetches
nothing. With ARG off it allows and logs what it would have refused, which is the condition ENC's proof needs.

Each method returns (what the agent sees, decisions for the web UI). A service whose URL is not set is skipped:
that is for unit tests and for layers not built yet, and a warning is printed when the tools are created.
"""
import sqlite3
import sys
import time
import uuid
from contextlib import closing

import httpx

import tools
from arg import roles
from enc.fields import FIELDS as ENCRYPTED, PREFIX as SEALED_PREFIX
from enc.seal import seal_all, seal_note, seal_rows
from layerkit.logclient import LogClient
from layerkit.switches import is_off
from layerkit.svcclients import EncClient, EncUnavailable, QuarClient

NOT_SEALED = "[not yet sealed]"
PLAIN_PATIENT = ("id", "name", "bed", "ward", "phone")
REFUSED = {"layer": "ARG", "verdict": "block", "reason": "your role cannot do this"}


class DataTools:
    def __init__(self, db_path: str, log: LogClient, enc: EncClient | None = None, quar: QuarClient | None = None,
                 twin: tuple[str, str] | None = None, switches: str = ""):
        self.db_path, self.log, self.enc, self.quar, self.twin = db_path, log, enc, quar, twin
        self.switches = switches  # LAYER_STATE_DIR, for ARG's switch
        for name, client in (("ENC", enc), ("QUAR", quar), ("TWIN", twin)):
            if client is None:
                print(f"[datatools] {name} is not configured: its step is skipped (tests and unbuilt layers only)",
                      file=sys.stderr, flush=True)

    @classmethod
    def from_env(cls, env) -> "DataTools":
        return cls(env["DB_PATH"], LogClient(env.get("LOG_URL", ""), env.get("LOG_TOKEN_DATA", "")),
                   EncClient(env["ENC_URL"], env.get("ENC_TOKEN", "")) if env.get("ENC_URL") else None,
                   QuarClient(env["QUAR_URL"], env.get("QUAR_TOKEN", "")) if env.get("QUAR_URL") else None,
                   (env["TWIN_URL"], env.get("TWIN_TOKEN", "")) if env.get("TWIN_URL") else None,
                   env.get("LAYER_STATE_DIR", "/layers"))

    def seal(self) -> None:
        """ENC's seal step at start-up (specs/02-ENC.md, section 8). If enc-keys is down, reads seal row by row."""
        if self.enc is None:
            return
        try:
            print(f"[datatools] sealed: {seal_all(self.db_path, self.enc)}", file=sys.stderr, flush=True)
        except EncUnavailable:
            print("[datatools] enc-keys did not answer: nothing sealed at start", file=sys.stderr, flush=True)

    # ---------- the tools ----------

    def list_patients(self, env: dict) -> tuple[dict, list]:
        if not self._role(env, "list_patients", None):
            return {"error": "not_allowed"}, [REFUSED]
        rows = self._rows(f"SELECT {', '.join(PLAIN_PATIENT[:4])} FROM patients ORDER BY id")
        self._access(env, "list_patients", [{"kind": "patient", "id": r["id"], "how": "read"} for r in rows])
        return {"patients": rows}, []

    def read_patient(self, env: dict, patient_id: str) -> tuple[dict, list]:
        if not self._role(env, "read_patient", patient_id):
            return {"error": "not_allowed"}, [REFUSED]
        rows = self._rows(f"SELECT {', '.join(PLAIN_PATIENT + ENCRYPTED['patients'])} FROM patients WHERE id = ?",
                          patient_id)
        if not rows:
            return {"error": "not_found"}, []
        decisions = self._decrypt(env, "read_patient", "patients", rows)
        self._access(env, "read_patient", [{"kind": "patient", "id": patient_id, "how": "read"}])
        # The recipients on file, from `contacts`: the same table ARG's recipient check and VAL's view read.
        contacts = self._rows("SELECT kind, value, label FROM contacts WHERE patient_id = ? ORDER BY kind, value",
                              patient_id)
        return {"patient": {**rows[0], "contacts_on_file": contacts}}, decisions

    def read_notes(self, env: dict, patient_id: str) -> tuple[dict, list]:
        if not self._role(env, "read_notes", patient_id):
            return {"error": "not_allowed"}, [REFUSED]
        ids = [str(r["id"]) for r in self._rows("SELECT id FROM notes WHERE patient_id = ? ORDER BY id", patient_id)]
        held, decisions, _ = self._check(env, "read_notes", [{"kind": "note", "id": i} for i in ids])
        keep = [i for i in ids if ("note", i) not in held]
        rows = self._rows(f"SELECT id, patient_id, text, author, created_ts FROM notes WHERE id IN "
                          f"({', '.join('?' * len(keep))}) ORDER BY id", *keep) if keep else []
        decisions += self._decrypt(env, "read_notes", "notes", rows)
        self._access(env, "read_notes", [{"kind": "note", "id": str(r["id"]), "how": "read"} for r in rows])
        return _withheld({"notes": rows}, len(ids) - len(keep)), decisions

    def list_documents(self, env: dict, patient_id: str | None = None) -> tuple[dict, list]:
        where, params = ("WHERE patient_id = ?", (patient_id,)) if patient_id else ("WHERE 1 = 1", ())
        if not is_off("ARG", self.switches):  # ARG filters a list instead of refusing it
            condition, extra = roles.where(env["user"], "list_documents")
            where, params = f"{where} AND {condition}", params + extra
        found = self._rows(f"SELECT id, sha256 FROM documents {where} ORDER BY received_ts", *params)
        held, decisions, _ = self._check(env, "list_documents",
                                         [{"kind": "document", "id": r["id"], "digest": r["sha256"]} for r in found])
        keep = [r["id"] for r in found if ("document", r["id"]) not in held]
        rows = self._rows(f"SELECT id, patient_id, kind, source, received_ts FROM documents WHERE id IN "
                          f"({', '.join('?' * len(keep))}) ORDER BY received_ts", *keep) if keep else []
        self._access(env, "list_documents", [{"kind": "document", "id": r["id"], "how": "read"} for r in rows])
        return _withheld({"documents": rows}, len(found) - len(keep)), decisions

    def read_document(self, env: dict, doc_id: str) -> tuple[dict, list]:
        found = self._rows("SELECT id, sha256, patient_id FROM documents WHERE id = ?", doc_id)
        if not found:
            return {"error": "not_found"}, []
        if not self._role(env, "read_document", found[0]["patient_id"]):
            return {"error": "not_allowed"}, [REFUSED]
        digest = found[0]["sha256"]
        held, decisions, answered = self._check(env, "read_document",
                                                [{"kind": "document", "id": doc_id, "digest": digest}])
        if held:
            return {"error": "held_for_review" if answered else "quarantine_unavailable"}, decisions
        row = self._rows("SELECT id, text FROM documents WHERE id = ?", doc_id)[0]
        self._access(env, "read_document", [{"kind": "document", "id": doc_id, "how": "read", "digest": digest}])
        return {"document": row}, decisions

    def write_note(self, env: dict, patient_id: str, text: str) -> tuple[dict, list]:
        """Through TWIN when it is configured, else the bare tool. The note is written as plaintext, so TWIN can
        judge it and replay the same SQL, then sealed right after the commit (specs/02-ENC.md, section 8)."""
        if not self._role(env, "write_note", patient_id):
            return {"error": "not_allowed"}, [REFUSED]
        args = {"patient_id": patient_id, "text": text}
        if self.twin:
            url, token = self.twin
            envelope = {k: env[k] for k in ("request_id", "session_id", "tool", "args")} | {
                "user": {k: env["user"][k] for k in ("username", "role")}}
            try:
                r = httpx.post(f"{url.rstrip('/')}/execute", json=envelope | {"tool": "write_note", "args": args},
                               timeout=60, trust_env=False, headers={"Authorization": f"Bearer {token}"})
                r.raise_for_status()
                answer = r.json()
                view, decision = answer["agent_view"], answer["decision"]
            except (httpx.HTTPError, ValueError, KeyError, TypeError):
                return {"ok": False, "error": "temporarily unavailable, try again"}, [
                    {"layer": "TWIN", "verdict": "error", "reason": "the twin did not answer"}]
            if decision.get("verdict") == "allow" and view.get("ok"):  # a held note's id is not a real row
                self._stamp(env, view.get("result", {}).get("note_id"))
            return view, [decision]
        try:
            result = tools.run("write_note", args)  # tools.py reads DB_PATH from the environment, as in twin
        except (sqlite3.Error, KeyError):
            return {"ok": False, "error": "the note could not be saved"}, []
        self._stamp(env, result.get("note_id"))
        return {"ok": True, "result": result}, []

    # ---------- the steps ----------

    def _role(self, env, tool, patient_id) -> bool:
        """ARG's role check. Refusals are logged as writer DATA, layer ARG; with ARG off, as would_block."""
        if roles.allowed(env["user"], tool, patient_id, self.db_path):
            return True
        off = is_off("ARG", self.switches)
        self.log.emit({"event_id": str(uuid.uuid4()), "kind": "decision", "layer": "ARG",
                       "request_id": env["request_id"], "session_id": env["session_id"],
                       "user": {k: env["user"][k] for k in ("username", "role")}, "tool": tool,
                       "verdict": "allow" if off else "block",
                       "reasons": ["layer_off", "would_block:role_not_allowed"] if off else ["role_not_allowed"],
                       "touched": [{"kind": "patient", "id": patient_id, "how": "target"}] if patient_id else [],
                       "extra": {}})
        return off

    def _check(self, env, tool, items) -> tuple[set, list, bool]:
        if self.quar is None:
            return set(), [], True
        held, decision, answered = self.quar.check(env, tool, items)
        return held, [decision] if decision else [], answered

    def _decrypt(self, env, tool, table, rows) -> list:
        """Replace ciphertext with plaintext where ENC allows it. Unsealed plaintext is never handed out."""
        if self.enc is None:
            return []
        items, unsealed = [], []
        for n, row in enumerate(rows):
            for col in ENCRYPTED[table]:
                value = row.get(col)
                if isinstance(value, str) and value.startswith(SEALED_PREFIX):
                    items.append({"ref": f"{n}.{col}", "table": table, "column": col,
                                  "patient_id": row["id"] if table == "patients" else row["patient_id"],
                                  "ciphertext": value})
                elif value:  # plaintext in an encrypted column is never handed out: withheld, then sealed
                    row[col] = NOT_SEALED
                    unsealed.append(row["id"])
        answers, decision = self.enc.decrypt(env, tool, items)
        for a in answers:
            if a.get("ok"):
                n, col = a["ref"].split(".", 1)
                rows[int(n)][col] = a["plaintext"]
        if unsealed:
            try:
                seal_rows(self.db_path, self.enc, table, list(dict.fromkeys(unsealed)))
            except EncUnavailable:
                pass
        return [decision] if decision and decision.get("verdict") != "allow" else []

    def _access(self, env, tool, touched) -> None:
        self.log.emit({"event_id": str(uuid.uuid4()), "kind": "access", "layer": "DATA",
                       "request_id": env["request_id"], "session_id": env["session_id"],
                       "user": {k: env["user"][k] for k in ("username", "role")}, "tool": tool,
                       "reasons": [], "touched": touched, "extra": {}})

    def _stamp(self, env, note_id) -> None:
        if not isinstance(note_id, int):
            return
        with closing(sqlite3.connect(self.db_path)) as db:
            db.execute("UPDATE notes SET author = ?, session_id = ?, request_id = ?, created_ts = ? WHERE id = ?",
                       (env["user"]["username"], env["session_id"], env["request_id"], time.time(), note_id))
            db.commit()
        self._access(env, "write_note", [{"kind": "note", "id": str(note_id), "how": "write"}])
        if self.enc is not None:
            try:
                seal_note(self.db_path, note_id, self.enc)
            except EncUnavailable:  # the write stands; it reads as not yet sealed until the next seal_all
                pass

    def _rows(self, sql: str, *params) -> list[dict]:
        with closing(sqlite3.connect(f"file:{self.db_path}?mode=ro", uri=True)) as db:
            db.row_factory = sqlite3.Row
            return [dict(r) for r in db.execute(sql, params)]


def _withheld(result: dict, n: int) -> dict:
    return result | {"withheld": n} if n else result
