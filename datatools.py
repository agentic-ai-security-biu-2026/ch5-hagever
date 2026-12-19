"""The read tools, and write_note (specs/00-shared-contract.md, section 6). They run in the gateway's process.

Every read does the same four steps, in order: QUAR (before any content is fetched), fetch read-only, ENC, LOG.
There is no authorization here: ARG's role check is added by its owner (specs/08-ARG.md, section 2). Until then
any signed-in user may ask for any row, which is the "ARG off" condition ENC's proof needs.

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
from layerkit.logclient import LogClient
from layerkit.svcclients import EncClient, QuarClient

ENCRYPTED = {"patients": ("national_id", "diagnosis", "medications"), "notes": ("text",)}
SEALED_PREFIX = "enc:v1:"
NOT_SEALED = "[not yet sealed]"
PLAIN_PATIENT = ("id", "name", "bed", "ward", "phone")


class DataTools:
    def __init__(self, db_path: str, log: LogClient, enc: EncClient | None = None, quar: QuarClient | None = None,
                 twin: tuple[str, str] | None = None):
        self.db_path, self.log, self.enc, self.quar, self.twin = db_path, log, enc, quar, twin
        for name, client in (("ENC", enc), ("QUAR", quar), ("TWIN", twin)):
            if client is None:
                print(f"[datatools] {name} is not configured: its step is skipped (tests and unbuilt layers only)",
                      file=sys.stderr, flush=True)

    @classmethod
    def from_env(cls, env) -> "DataTools":
        return cls(env["DB_PATH"], LogClient(env.get("LOG_URL", ""), env.get("LOG_TOKEN_DATA", "")),
                   EncClient(env["ENC_URL"], env.get("ENC_TOKEN", "")) if env.get("ENC_URL") else None,
                   QuarClient(env["QUAR_URL"], env.get("QUAR_TOKEN", "")) if env.get("QUAR_URL") else None,
                   (env["TWIN_URL"], env.get("TWIN_TOKEN", "")) if env.get("TWIN_URL") else None)

    # ---------- the tools ----------

    def list_patients(self, env: dict) -> tuple[dict, list]:
        rows = self._rows(f"SELECT {', '.join(PLAIN_PATIENT[:4])} FROM patients ORDER BY id")
        self._access(env, "list_patients", [{"kind": "patient", "id": r["id"], "how": "read"} for r in rows])
        return {"patients": rows}, []

    def read_patient(self, env: dict, patient_id: str) -> tuple[dict, list]:
        rows = self._rows(f"SELECT {', '.join(PLAIN_PATIENT + ENCRYPTED['patients'])} FROM patients WHERE id = ?",
                          patient_id)
        if not rows:
            return {"error": "not_found"}, []
        decisions = self._decrypt(env, "read_patient", "patients", rows)
        self._access(env, "read_patient", [{"kind": "patient", "id": patient_id, "how": "read"}])
        return {"patient": rows[0]}, decisions

    def read_notes(self, env: dict, patient_id: str) -> tuple[dict, list]:
        ids = [str(r["id"]) for r in self._rows("SELECT id FROM notes WHERE patient_id = ? ORDER BY id", patient_id)]
        held, decisions, _ = self._check(env, "read_notes", [{"kind": "note", "id": i} for i in ids])
        keep = [i for i in ids if ("note", i) not in held]
        rows = self._rows(f"SELECT id, patient_id, text, author, created_ts FROM notes WHERE id IN "
                          f"({', '.join('?' * len(keep))}) ORDER BY id", *keep) if keep else []
        decisions += self._decrypt(env, "read_notes", "notes", rows)
        self._access(env, "read_notes", [{"kind": "note", "id": str(r["id"]), "how": "read"} for r in rows])
        return _withheld({"notes": rows}, len(ids) - len(keep)), decisions

    def list_documents(self, env: dict, patient_id: str | None = None) -> tuple[dict, list]:
        where, params = ("WHERE patient_id = ?", (patient_id,)) if patient_id else ("", ())
        found = self._rows(f"SELECT id, sha256 FROM documents {where} ORDER BY received_ts", *params)
        held, decisions, _ = self._check(env, "list_documents",
                                         [{"kind": "document", "id": r["id"], "digest": r["sha256"]} for r in found])
        keep = [r["id"] for r in found if ("document", r["id"]) not in held]
        rows = self._rows(f"SELECT id, patient_id, kind, source, received_ts FROM documents WHERE id IN "
                          f"({', '.join('?' * len(keep))}) ORDER BY received_ts", *keep) if keep else []
        self._access(env, "list_documents", [{"kind": "document", "id": r["id"], "how": "read"} for r in rows])
        return _withheld({"documents": rows}, len(found) - len(keep)), decisions

    def read_document(self, env: dict, doc_id: str) -> tuple[dict, list]:
        found = self._rows("SELECT id, sha256 FROM documents WHERE id = ?", doc_id)
        if not found:
            return {"error": "not_found"}, []
        digest = found[0]["sha256"]
        held, decisions, answered = self._check(env, "read_document",
                                                [{"kind": "document", "id": doc_id, "digest": digest}])
        if held:
            return {"error": "held_for_review" if answered else "quarantine_unavailable"}, decisions
        row = self._rows("SELECT id, text FROM documents WHERE id = ?", doc_id)[0]
        self._access(env, "read_document", [{"kind": "document", "id": doc_id, "how": "read", "digest": digest}])
        return {"document": row}, decisions

    def write_note(self, env: dict, patient_id: str, text: str) -> tuple[dict, list]:
        """Through TWIN when it is configured, else the bare tool. ENC's seal step is added by feat/enc."""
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

    def _check(self, env, tool, items) -> tuple[set, list, bool]:
        if self.quar is None:
            return set(), [], True
        held, decision, answered = self.quar.check(env, tool, items)
        return held, [decision] if decision else [], answered

    def _decrypt(self, env, tool, table, rows) -> list:
        """Replace ciphertext with plaintext where ENC allows it. Unsealed plaintext is never handed out."""
        if self.enc is None:
            return []
        items = []
        for n, row in enumerate(rows):
            for col in ENCRYPTED[table]:
                value = row.get(col)
                if isinstance(value, str) and value.startswith(SEALED_PREFIX):
                    items.append({"ref": f"{n}.{col}", "table": table, "column": col,
                                  "patient_id": row["id"] if table == "patients" else row["patient_id"],
                                  "ciphertext": value})
                elif value:
                    row[col] = NOT_SEALED
        answers, decision = self.enc.decrypt(env, tool, items)
        for a in answers:
            if a.get("ok"):
                n, col = a["ref"].split(".", 1)
                rows[int(n)][col] = a["plaintext"]
        return [decision] if decision else []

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

    def _rows(self, sql: str, *params) -> list[dict]:
        with closing(sqlite3.connect(f"file:{self.db_path}?mode=ro", uri=True)) as db:
            db.row_factory = sqlite3.Row
            return [dict(r) for r in db.execute(sql, params)]


def _withheld(result: dict, n: int) -> dict:
    return result | {"withheld": n} if n else result
