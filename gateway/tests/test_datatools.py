"""datatools.py: the four steps of specs/00-shared-contract.md section 6, with fake QUAR and ENC."""
import pytest

from datatools import NOT_SEALED, DataTools
from layerkit.logclient import LogClient
from layerkit.seed import seed
from layerkit.svcclients import ENC_DOWN, QUAR_DOWN, EncClient, QuarClient

ENV = {"request_id": "t-000000000001.1", "session_id": "s-1", "user": {"username": "dr.cohen", "role": "doctor",
                                                                         "staff_id": "D-4471"},
       "user_token": "user-token", "tool": "", "args": {}}


class Log(LogClient):
    def __init__(self):
        super().__init__("", "")
        self.events = []

    def emit(self, event):
        self.events.append(event)


class Quar:
    def __init__(self, held=(), answered=True):
        self.held, self.answered, self.asked = set(held), answered, []

    def check(self, env, tool, items):
        self.asked.append(items)
        if not self.answered:
            return {(i["kind"], i["id"]) for i in items}, QUAR_DOWN, False
        held = {(i["kind"], i["id"]) for i in items if (i["kind"], i["id"]) in self.held}
        return held, ({"layer": "QUAR", "verdict": "block", "reason": "held"} if held else None), True


class Enc:
    def __init__(self, allow=True):
        self.allow, self.asked = allow, []

    def decrypt(self, env, tool, items):
        self.asked.append(items)
        return [{"ref": i["ref"], "ok": self.allow, "plaintext": f"plain:{i['ciphertext']}"} for i in items], None

    def encrypt(self, items):
        return [{"ref": i["ref"], "ok": True, "ciphertext": "enc:v1:stub"} for i in items]


@pytest.fixture
def db(tmp_path):
    path = tmp_path / "hospital.sqlite"
    seed(path)
    return str(path)


def test_quarantined_document_is_never_fetched(db):
    quar, log = Quar(held={("document", "DOC-0007")}), Log()
    tools = DataTools(db, log, quar=quar)
    assert tools.read_document(ENV, "DOC-0007")[0] == {"error": "held_for_review"}
    assert not any(e["kind"] == "access" for e in log.events)
    listed, decisions = tools.list_documents(ENV, "P-0012")
    assert "DOC-0007" not in [d["id"] for d in listed["documents"]] and listed["withheld"] == 1
    assert decisions and decisions[0]["layer"] == "QUAR"
    assert "text" not in listed["documents"][0]
    assert all("digest" in i for i in quar.asked[0])


def test_quar_down_withholds_everything(db):
    tools = DataTools(db, Log(), quar=Quar(answered=False))
    assert tools.read_document(ENV, "DOC-0004")[0] == {"error": "quarantine_unavailable"}
    notes, decisions = tools.read_notes(ENV, "P-0012")
    assert notes == {"notes": [], "withheld": 1} and decisions == [QUAR_DOWN]


def test_unsealed_values_are_never_handed_out_when_enc_is_deployed(db):
    patient, _ = DataTools(db, Log(), enc=Enc()).read_patient(ENV, "P-0012")
    assert patient["patient"]["diagnosis"] == NOT_SEALED and patient["patient"]["name"] == "Synthetic Patient A"
    import sqlite3
    with sqlite3.connect(db) as c:  # and sealed on the spot (specs/02-ENC.md, section 7)
        assert c.execute("SELECT diagnosis FROM patients WHERE id = 'P-0012'").fetchone()[0] == "enc:v1:stub"


def test_sealed_values_are_decrypted_only_when_enc_allows(db):
    import sqlite3
    with sqlite3.connect(db) as c:
        c.execute("UPDATE patients SET diagnosis = 'enc:v1:abc' WHERE id = 'P-0012'")
    assert DataTools(db, Log(), enc=Enc(True)).read_patient(ENV, "P-0012")[0]["patient"]["diagnosis"] == \
        "plain:enc:v1:abc"
    assert DataTools(db, Log(), enc=Enc(False)).read_patient(ENV, "P-0012")[0]["patient"]["diagnosis"] == \
        "enc:v1:abc"


def test_access_events_and_not_found(db):
    log = Log()
    tools = DataTools(db, log)
    assert tools.read_patient(ENV, "P-0000")[0] == {"error": "not_allowed"}  # not on the care team: no lookup
    secretary = {**ENV, "user": {"username": "sec.levi", "role": "secretary", "staff_id": "S-2208"}}
    assert tools.read_patient(secretary, "P-0000")[0] == {"error": "not_found"}
    tools.read_document(ENV, "DOC-0004")
    event = log.events[-1]
    assert event["kind"] == "access" and event["layer"] == "DATA" and event["touched"][0]["digest"]
    assert tools.list_patients(ENV)[0]["patients"][0].keys() == {"id", "name", "bed", "ward"}


def test_write_note_without_twin_stamps_the_row(db, monkeypatch):
    monkeypatch.setenv("DB_PATH", db)
    log = Log()
    view, _ = DataTools(db, log).write_note(ENV, "P-0012", "Seen on rounds.")
    assert view["ok"]
    import sqlite3
    row = sqlite3.connect(db).execute("SELECT author, session_id FROM notes WHERE id = ?",
                                      (view["result"]["note_id"],)).fetchone()
    assert row == ("dr.cohen", "s-1") and log.events[-1]["touched"][0]["how"] == "write"


def test_clients_fail_closed_on_a_dead_service():
    held, decision, answered = QuarClient("http://127.0.0.1:9", "t", timeout=0.3).check(
        ENV, "read_notes", [{"kind": "note", "id": "1"}])
    assert held == {("note", "1")} and decision == QUAR_DOWN and not answered
    answers, decision = EncClient("http://127.0.0.1:9", "t", timeout=0.3).decrypt(
        ENV, "read_patient", [{"ref": "0", "ciphertext": "enc:v1:x"}])
    assert answers == [{"ref": "0", "ok": False, "reason": "enc_unavailable"}] and decision == ENC_DOWN


def test_read_patient_gives_the_contacts_on_file_from_the_contacts_table(db):
    """The GP's fax and email come from `contacts`, the table ARG's recipient check and VAL's view read."""
    import sqlite3
    patient = DataTools(db, Log()).read_patient(ENV, "P-0012")[0]["patient"]
    with sqlite3.connect(db) as conn:
        table = {(k, v) for k, v in conn.execute("SELECT kind, value FROM contacts WHERE patient_id = 'P-0012'")}
    assert {(c["kind"], c["value"]) for c in patient["contacts_on_file"]} == table
    assert {"kind": "fax", "value": "+97235550101", "label": "GP"} in patient["contacts_on_file"]
