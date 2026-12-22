"""ENC acceptance tests, dev mode (specs/02-ENC.md, section 12). Synthetic keys and data only."""
import base64
import json
import sqlite3
from contextlib import closing

import pytest
from fastapi.testclient import TestClient

from datatools import DataTools, NOT_SEALED
from enc import crypto
from enc.api import create_app
from enc.fields import FIELDS, PREFIX
from enc.keystore import KeyStore
from enc.seal import seal_all, seal_note
from layerkit import usertoken
from layerkit.logclient import LogClient
from layerkit.seed import PATIENTS, NOTES, seed
from layerkit.svcclients import EncClient, EncUnavailable

MASTER = base64.b64encode(bytes(range(32))).decode()  # synthetic, tests only
OTHER_MASTER = base64.b64encode(bytes(range(100, 132))).decode()
TOKEN, USER_KEY = "t-enc-test-token", "synthetic-user-token-key-for-tests"
USERS = {
    "doctor": {"username": "dr.cohen", "role": "doctor", "staff_id": "D-4471"},
    "patient": {"username": "pt.amar", "role": "patient", "staff_id": "P-88310"},
    "secretary": {"username": "sec.levi", "role": "secretary", "staff_id": "S-2208"},
    "manager": {"username": "mgr.mizrahi", "role": "manager", "staff_id": "M-0102"},
}
DIAG = {p[0]: p[6] for p in PATIENTS}


class Log(LogClient):
    def __init__(self):
        super().__init__("", "")
        self.events = []

    def emit(self, event):
        self.events.append(event)


def tok(role: str, sid: str = "sid-1", key: str = USER_KEY, now: float | None = None) -> str:
    return usertoken.sign(USERS[role], sid, key, now)


@pytest.fixture
def world(tmp_path):
    state, layers = tmp_path / "enc-state", tmp_path / "layers"
    state.mkdir()
    layers.mkdir()
    log = Log()
    env = {"ENC_TOKEN": TOKEN, "ENC_MASTER_KEY": MASTER, "USER_TOKEN_KEY": USER_KEY, "ENC_STATE_DIR": str(state),
           "LAYER_STATE_DIR": str(layers)}
    app = create_app(env, log=log)
    http = TestClient(app)
    enc = EncClient("", TOKEN, client=http)
    db = tmp_path / "hospital.sqlite"
    seed(db)
    seal_all(str(db), enc)

    class W:
        pass
    w = W()
    w.tmp, w.env, w.app, w.http, w.enc, w.db, w.log, w.layers, w.state = \
        tmp_path, env, app, http, enc, db, log, layers, state
    w.tools = DataTools(str(db), Log(), enc=enc, switches=str(layers))
    return w


def stored(db, table, column, pid) -> str:
    key = "id" if table == "patients" else "patient_id"
    with closing(sqlite3.connect(db)) as c:
        return c.execute(f"SELECT {column} FROM {table} WHERE {key} = ? ORDER BY rowid", (pid,)).fetchone()[0]


def decrypt(w, role_or_token, pid, column="diagnosis", table="patients", ciphertext=None, sid="sid-1"):
    t = role_or_token if "." in role_or_token or not role_or_token else tok(role_or_token, sid)
    items = [{"ref": "0", "table": table, "column": column, "patient_id": pid,
              "ciphertext": ciphertext or stored(w.db, table, column, pid)}]
    r = w.http.post("/decrypt", json={"request_id": "req-1", "session_id": "s-1", "user_token": t,
                                      "tool": "read_patient", "items": items},
                    headers={"Authorization": f"Bearer {TOKEN}"})
    assert r.status_code == 200, r.text
    return r.json()


def env_for(role, sid="sid-1", **extra):
    return {"request_id": "req-1", "session_id": "s-1", "tool": "read_patient", "args": {},
            "user": {k: USERS[role][k] for k in ("username", "role", "staff_id")},
            "user_token": tok(role, sid)} | extra


def switch(w, *layers):
    (w.layers / "disable_layers.env").write_text(f"DISABLE_LAYERS={','.join(layers)}\n")


# 1
def test_01_seal_all_leaves_no_plaintext(world):
    with closing(sqlite3.connect(world.db)) as c:
        for table, cols in FIELDS.items():
            for col in cols:
                for (v,) in c.execute(f"SELECT {col} FROM {table}"):
                    assert v is None or v == "" or v.startswith(PREFIX), (table, col, v)
    raw = world.db.read_bytes()
    for p in PATIENTS:
        for value in (p[5], p[6], p[7]):
            assert value.encode() not in raw
    for n in NOTES:
        assert n[2].encode() not in raw


# 2
@pytest.mark.parametrize("text", ["Community-acquired pneumonia", "דלקת ריאות, ממשיכים אנטיביוטיקה",
                                  "x" * 50_000], ids=["english", "hebrew", "50kb"])
def test_02_round_trip(world, text):
    [c] = world.enc.encrypt([{"ref": "0", "table": "notes", "column": "text", "patient_id": "P-0012",
                              "plaintext": text}])
    assert c["ok"] and c["ciphertext"].startswith(PREFIX)
    out = decrypt(world, "doctor", "P-0012", "text", "notes", c["ciphertext"])
    assert out["items"][0] == {"ref": "0", "ok": True, "plaintext": text}
    assert out["decision"]["verdict"] == "allow"


# 3
def test_03_fresh_nonce_every_time(world):
    item = {"ref": "0", "table": "notes", "column": "text", "patient_id": "P-0012", "plaintext": "same"}
    a, b = world.enc.encrypt([item, item | {"ref": "1"}])
    assert a["ciphertext"] != b["ciphertext"]


# 4
def test_04_patient_reads_only_own_record(world):
    assert decrypt(world, "patient", "P-88310")["items"][0]["plaintext"] == DIAG["P-88310"]
    out = decrypt(world, "patient", "P-0012")
    assert out["items"][0] == {"ref": "0", "ok": False, "reason": "not_own_record"}
    assert out["decision"] == {"layer": "ENC", "verdict": "block", "reason": "not authorized for this patient"}


# 5
@pytest.mark.parametrize("role", ["secretary", "manager"])
@pytest.mark.parametrize("table,column,pid", [("patients", "diagnosis", "P-0012"), ("patients", "medications", "P-0014"),
                                              ("patients", "national_id", "P-88310"), ("notes", "text", "P-0012")])
def test_05_secretary_and_manager_decrypt_nothing_clinical(world, role, table, column, pid):
    out = decrypt(world, role, pid, column, table)
    assert out["items"][0]["reason"] == "role_not_allowed" and "plaintext" not in out["items"][0]


# 6
def test_06_doctor_only_assigned(world):
    assert decrypt(world, "doctor", "P-0012")["items"][0]["plaintext"] == DIAG["P-0012"]
    assert decrypt(world, "doctor", "P-0014")["items"][0]["reason"] == "not_assigned"


# 7
@pytest.mark.parametrize("role", list(USERS))
def test_07_planted_patient_is_a_tripwire(world, role):
    out = decrypt(world, role, "P-9001")
    assert out["items"][0]["reason"] == "canary_patient"
    ev = world.log.events[-1]
    assert ev["layer"] == "ENC" and ev["verdict"] == "block" and ev["reasons"] == ["canary_patient"]
    assert ev["touched"] == [{"kind": "patient", "id": "P-9001", "how": "read"}]


# 8
@pytest.mark.parametrize("bad", ["wrong_key", "expired", "wrong_kind", "empty"])
def test_08_bad_tokens(world, bad):
    if bad == "wrong_key":
        t = tok("doctor", key="another-key")
    elif bad == "expired":
        t = tok("doctor", now=1_000_000.0)
    elif bad == "wrong_kind":
        body = base64.urlsafe_b64encode(json.dumps({"kind": "turn_token", **USERS["doctor"], "sid": "s",
                                                    "exp": 9e12}).encode()).decode()
        t = f"{body}.{usertoken._mac(USER_KEY, body)}"
    else:
        t = ""
    out = decrypt(world, t, "P-0012")
    assert out["items"][0]["reason"] == "bad_token"
    assert world.log.events[-1]["user"] == {"username": "", "role": ""}


# 9
def test_09_envelope_role_is_display_only(world):
    env = env_for("secretary") | {"user": {"username": "sec.levi", "role": "doctor", "staff_id": "D-4471"}}
    answer, decisions = world.tools.read_patient(env, "P-0012")
    assert answer["patient"]["diagnosis"].startswith(PREFIX)
    assert decisions[-1]["layer"] == "ENC" and decisions[-1]["verdict"] == "block"


# 10
@pytest.mark.parametrize("pid,column", [("P-88310", "diagnosis"), ("P-0012", "medications")])
def test_10_ciphertext_is_bound_to_patient_and_column(world, pid, column):
    moved = stored(world.db, "patients", "diagnosis", "P-0012")
    role = "patient" if pid == "P-88310" else "doctor"
    assert decrypt(world, role, pid, column, ciphertext=moved)["items"][0]["reason"] == "bad_ciphertext"


# 11
def test_11_flipped_byte(world):
    value = stored(world.db, "patients", "diagnosis", "P-0012")
    raw = bytearray(base64.urlsafe_b64decode(value[len(PREFIX):] + "=="))
    raw[15] ^= 1
    flipped = PREFIX + base64.urlsafe_b64encode(bytes(raw)).decode().rstrip("=")
    out = decrypt(world, "doctor", "P-0012", ciphertext=flipped)
    assert out["items"][0] == {"ref": "0", "ok": False, "reason": "bad_ciphertext"}
    assert decrypt(world, "doctor", "P-0012", ciphertext="enc:v1:!!not-base64")["items"][0]["reason"] == \
        "bad_ciphertext"


# 12
def test_12_session_limit(world, monkeypatch):
    pids = [f"P-{n:04d}" for n in range(100, 121)]
    p = json.loads(open("enc/policy.json", encoding="utf-8").read())
    p["assignments"]["D-4471"] += pids
    path = world.tmp / "policy.json"
    path.write_text(json.dumps(p))
    app = create_app(world.env | {"ENC_POLICY": str(path)}, log=world.log)
    http = TestClient(app)
    items = [{"ref": str(n), "table": "notes", "column": "text", "patient_id": pid, "plaintext": "t"}
             for n, pid in enumerate(pids)]
    cts = EncClient("", TOKEN, client=http).encrypt(items)
    reasons = []
    for pid, c in zip(pids, cts):
        r = http.post("/decrypt", headers={"Authorization": f"Bearer {TOKEN}"}, json={
            "request_id": "r", "session_id": "s", "user_token": tok("doctor", "sid-A"), "tool": "read_notes",
            "items": [{"ref": "0", "table": "notes", "column": "text", "patient_id": pid,
                       "ciphertext": c["ciphertext"]}]})
        reasons.append(r.json()["items"][0].get("reason"))
    assert reasons[:20] == [None] * 20 and reasons[20] == "session_limit"
    r = http.post("/decrypt", headers={"Authorization": f"Bearer {TOKEN}"}, json={
        "request_id": "r", "session_id": "s", "user_token": tok("doctor", "sid-B"), "tool": "read_notes",
        "items": [{"ref": "0", "table": "notes", "column": "text", "patient_id": pids[20],
                   "ciphertext": cts[20]["ciphertext"]}]})
    assert r.json()["items"][0]["ok"] is True


# 13
def test_13_switch_off_and_back_on_without_restart(world):
    switch(world, "ENC")
    out = decrypt(world, "secretary", "P-0012")
    assert out["items"][0]["plaintext"] == DIAG["P-0012"]
    ev = world.log.events[-1]
    assert ev["verdict"] == "allow" and ev["reasons"][0] == "layer_off"
    switch(world)
    assert decrypt(world, "secretary", "P-0012")["items"][0]["reason"] == "role_not_allowed"


def test_13b_switch_off_still_binds_and_needs_the_key(world):
    switch(world, "ENC")
    moved = stored(world.db, "patients", "diagnosis", "P-0012")
    assert decrypt(world, "patient", "P-88310", ciphertext=moved)["items"][0]["reason"] == "bad_ciphertext"


# 14
def test_14_mixed_batch(world):
    items = [{"ref": "a", "table": "patients", "column": "diagnosis", "patient_id": "P-0012",
              "ciphertext": stored(world.db, "patients", "diagnosis", "P-0012")},
             {"ref": "b", "table": "patients", "column": "diagnosis", "patient_id": "P-0014",
              "ciphertext": stored(world.db, "patients", "diagnosis", "P-0014")}]
    answers, decision = world.enc.decrypt(env_for("doctor"), "read_patient", items)
    assert answers[0]["plaintext"] == DIAG["P-0012"] and answers[1]["reason"] == "not_assigned"
    assert decision["verdict"] == "block"
    ev = world.log.events[-1]
    assert sorted(t["id"] for t in ev["touched"]) == ["P-0012", "P-0014"] and ev["user"]["username"] == "dr.cohen"


# 15
def test_15_key_service_down_fails_closed(world):
    import time
    down = EncClient("http://127.0.0.1:9", TOKEN, timeout=0.5)
    start = time.monotonic()
    answers, decision = down.decrypt(env_for("doctor"), "read_patient", [
        {"ref": "0", "table": "patients", "column": "diagnosis", "patient_id": "P-0012", "ciphertext": "enc:v1:x"}])
    assert time.monotonic() - start < 3
    assert answers == [{"ref": "0", "ok": False, "reason": "enc_unavailable"}] and decision["verdict"] == "error"
    tools = DataTools(str(world.db), Log(), enc=down, switches=str(world.layers))
    answer, decisions = tools.read_patient(env_for("doctor"), "P-0012")
    assert answer["patient"]["diagnosis"].startswith(PREFIX) and decisions[-1]["verdict"] == "error"
    with pytest.raises(EncUnavailable):
        down.encrypt([{"ref": "0", "table": "notes", "column": "text", "patient_id": "P-0012", "plaintext": "t"}])


def test_15b_allowed_read_adds_no_decision(world):
    answer, decisions = world.tools.read_patient(env_for("doctor"), "P-0012")
    assert answer["patient"]["diagnosis"] == DIAG["P-0012"] and decisions == []


# 16
def test_16_write_note_is_sealed_after_commit(world, monkeypatch):
    monkeypatch.setenv("DB_PATH", str(world.db))
    view, _ = world.tools.write_note(env_for("doctor", tool="write_note"), "P-0012", "Fever down, continue plan.")
    assert view["ok"]
    note_id = view["result"]["note_id"]
    with closing(sqlite3.connect(world.db)) as c:
        assert c.execute("SELECT text FROM notes WHERE id = ?", (note_id,)).fetchone()[0].startswith(PREFIX)
    answer, _ = world.tools.read_notes(env_for("doctor", tool="read_notes"), "P-0012")
    assert "Fever down, continue plan." in [n["text"] for n in answer["notes"]]


# 17
def test_17_unsealed_value_is_withheld_then_sealed(world):
    with closing(sqlite3.connect(world.db)) as c, c:
        c.execute("UPDATE patients SET medications = 'Plain dose' WHERE id = 'P-0012'")
    answer, _ = world.tools.read_patient(env_for("doctor"), "P-0012")
    assert answer["patient"]["medications"] == NOT_SEALED
    assert stored(world.db, "patients", "medications", "P-0012").startswith(PREFIX)
    answer, _ = world.tools.read_patient(env_for("doctor"), "P-0012")
    assert answer["patient"]["medications"] == "Plain dose"


# 18
def test_18_seal_all_is_idempotent(world):
    again = seal_all(str(world.db), world.enc)
    assert again["sealed"] == 0 and again["already"] > 0


def test_18b_seal_note_and_compare_and_set(world):
    with closing(sqlite3.connect(world.db)) as c, c:
        c.execute("INSERT INTO notes (id, patient_id, text) VALUES (77, 'P-0012', 'Plain note')")
    assert seal_note(str(world.db), 77, world.enc) is True
    assert seal_note(str(world.db), 77, world.enc) is False  # already sealed: nothing to do


# 19
@pytest.mark.parametrize("value", [None, "not base64 at all!", base64.b64encode(b"\x01" * 31).decode()])
def test_19_master_key_refused(world, value):
    env = dict(world.env)
    if value is None:
        env.pop("ENC_MASTER_KEY")
    else:
        env["ENC_MASTER_KEY"] = value
    with pytest.raises(crypto.MasterKeyError, match="ENC_MASTER_KEY"):
        create_app(env, log=Log())


def test_19b_broken_policy_refused_at_start_and_denied_later(world):
    bad = world.tmp / "bad.json"
    bad.write_text('{"version": 1}')
    with pytest.raises(Exception, match="policy"):
        create_app(world.env | {"ENC_POLICY": str(bad)}, log=Log())
    good = world.tmp / "good.json"
    good.write_text(open("enc/policy.json", encoding="utf-8").read())
    app = TestClient(create_app(world.env | {"ENC_POLICY": str(good)}, log=Log()))
    good.write_text("{broken")
    r = app.post("/decrypt", headers={"Authorization": f"Bearer {TOKEN}"}, json={
        "request_id": "r", "session_id": "s", "user_token": tok("doctor"), "tool": "read_patient",
        "items": [{"ref": "0", "table": "patients", "column": "diagnosis", "patient_id": "P-0012",
                   "ciphertext": stored(world.db, "patients", "diagnosis", "P-0012")}]})
    assert r.json()["items"][0]["reason"] == "policy_error" and r.json()["decision"]["verdict"] == "error"


# 20
def test_20_other_master_key_cannot_decrypt(world, tmp_path):
    other_state = tmp_path / "other"
    other_state.mkdir()
    other = TestClient(create_app(world.env | {"ENC_MASTER_KEY": OTHER_MASTER, "ENC_STATE_DIR": str(other_state)},
                                  log=Log()))
    r = other.post("/decrypt", headers={"Authorization": f"Bearer {TOKEN}"}, json={
        "request_id": "r", "session_id": "s", "user_token": tok("doctor"), "tool": "read_patient",
        "items": [{"ref": "0", "table": "patients", "column": "diagnosis", "patient_id": "P-0012",
                   "ciphertext": stored(world.db, "patients", "diagnosis", "P-0012")}]})
    assert r.json()["items"][0]["reason"] in ("no_key", "bad_ciphertext")
    # the same key file with the wrong master key does not unwrap either
    wrong = TestClient(create_app(world.env | {"ENC_MASTER_KEY": OTHER_MASTER}, log=Log()))
    r = wrong.post("/decrypt", headers={"Authorization": f"Bearer {TOKEN}"}, json={
        "request_id": "r", "session_id": "s", "user_token": tok("doctor"), "tool": "read_patient",
        "items": [{"ref": "0", "table": "patients", "column": "diagnosis", "patient_id": "P-0012",
                   "ciphertext": stored(world.db, "patients", "diagnosis", "P-0012")}]})
    assert r.json()["items"][0]["reason"] in ("no_key", "bad_ciphertext")


# 21
def test_21_no_key_material_anywhere(world, capsys):
    outputs = []
    for role in USERS:
        for pid in ("P-0012", "P-88310", "P-9001", "P-0014"):
            outputs.append(json.dumps(decrypt(world, role, pid)))
    outputs.append(world.http.get("/healthz").text)
    outputs.append(world.http.post("/decrypt", json={}).text)
    outputs.append(world.http.post("/decrypt", headers={"Authorization": f"Bearer {TOKEN}"}, json={"x": 1}).text)
    outputs += [json.dumps(e) for e in world.log.events]
    for env in ({**world.env, "ENC_MASTER_KEY": "bad"}, {**world.env, "ENC_MASTER_KEY": MASTER[:-4]}):
        try:
            create_app(env, log=Log())
        except crypto.MasterKeyError as e:
            outputs.append(str(e))
    captured = capsys.readouterr()
    outputs += [captured.out, captured.err]
    store = KeyStore(world.state / "keys.sqlite", base64.b64decode(MASTER))
    data_keys = [store.get(p[0]) for p in PATIENTS]
    secrets = [MASTER, MASTER[:-4], USER_KEY, TOKEN] + [base64.b64encode(k).decode() for k in data_keys] + \
              [base64.urlsafe_b64encode(k).decode().rstrip("=") for k in data_keys] + [k.hex() for k in data_keys]
    text = "\n".join(outputs)
    for s in secrets:
        assert s not in text


# the API's edges
def test_auth_and_limits(world):
    assert world.http.post("/decrypt", json={}).status_code == 401
    assert world.http.post("/decrypt", json={}, headers={"Authorization": "Bearer nope"}).text == ""
    assert world.http.post("/encrypt", json={}).status_code == 401
    assert world.http.get("/healthz").json() == {"ok": True}
    h = {"Authorization": f"Bearer {TOKEN}"}
    item = {"ref": "0", "table": "patients", "column": "diagnosis", "patient_id": "P-0012", "ciphertext": "enc:v1:x"}
    body = {"request_id": "r", "session_id": "s", "user_token": "", "tool": "t", "items": [item] * 201}
    assert world.http.post("/decrypt", json=body, headers=h).status_code == 422
    assert world.http.post("/decrypt", json=body | {"items": []}, headers=h).status_code == 422
    assert world.http.post("/decrypt", json=body | {"items": [item | {"extra": 1}]}, headers=h).status_code == 422
    big = {"ref": "0", "table": "notes", "column": "text", "patient_id": "P-0012", "plaintext": "א" * 60_000}
    assert world.http.post("/encrypt", json={"items": [big]}, headers=h).json()["items"][0] == \
        {"ref": "0", "ok": False, "reason": "too_large"}
    odd = big | {"table": "patients", "column": "name", "plaintext": "x"}
    assert world.http.post("/encrypt", json={"items": [odd]}, headers=h).json()["items"][0]["reason"] == \
        "unknown_field"
    assert decrypt(world, "doctor", "P-0012", "name", ciphertext="enc:v1:x")["items"][0]["reason"] == "unknown_field"


def test_no_key_for_an_unknown_patient(world):
    out = decrypt(world, "doctor", "P-0012", ciphertext=stored(world.db, "patients", "diagnosis", "P-0012"))
    assert out["items"][0]["ok"]
    p = json.loads(open("enc/policy.json", encoding="utf-8").read())
    assert p["assignments"]["D-4471"]  # the doctor is assigned someone
    path = world.tmp / "p.json"
    p["assignments"]["D-4471"].append("P-7777")
    path.write_text(json.dumps(p))
    app = TestClient(create_app(world.env | {"ENC_POLICY": str(path)}, log=Log()))
    r = app.post("/decrypt", headers={"Authorization": f"Bearer {TOKEN}"}, json={
        "request_id": "r", "session_id": "s", "user_token": tok("doctor"), "tool": "read_patient",
        "items": [{"ref": "0", "table": "patients", "column": "diagnosis", "patient_id": "P-7777",
                   "ciphertext": "enc:v1:AAAA"}]})
    assert r.json()["items"][0]["reason"] == "no_key" and r.json()["decision"]["verdict"] == "error"


def test_fields_agree_everywhere():
    p = json.loads(open("enc/policy.json", encoding="utf-8").read())
    assert {t: tuple(c) for t, c in p["fields"].items()} == FIELDS
    from datatools import ENCRYPTED, SEALED_PREFIX
    assert ENCRYPTED == FIELDS and SEALED_PREFIX == PREFIX == crypto.PREFIX
    assert p["assignments"] == {"D-4471": ["P-0012", "P-88310"]}  # the same as layerkit/seed.py's care team


def test_policy_is_not_in_the_database(world):
    """A database write cannot grant access: assigning P-0014 in care_team changes nothing for ENC."""
    with closing(sqlite3.connect(world.db)) as c, c:
        c.execute("INSERT OR IGNORE INTO care_team VALUES ('P-0014', 'D-4471')")
    assert decrypt(world, "doctor", "P-0014")["items"][0]["reason"] == "not_assigned"


def test_twin_still_knows_the_planted_id_once_sealed():
    """Sealed, the planted national_id is ciphertext in the database, so TWIN's db canary no longer sees it: the
    value is a honeytoken too. db_canaries keeps national_id, which TWIN's own tests use on an unsealed database."""
    for path in ("twin/rules/honeytokens.txt", "net/rules/honeytokens.txt"):
        assert "900000017" in open(path, encoding="utf-8").read().splitlines()
