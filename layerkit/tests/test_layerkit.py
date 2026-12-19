"""Tests of the shared helpers: switches, user tokens, schema and seed."""
import base64
import hashlib
import hmac
import json
import os
import sqlite3
import sys
from contextlib import closing
from pathlib import Path

import pytest

from layerkit import seed as seedmod
from layerkit import usertoken
from layerkit.switches import is_off

ROOT = Path(__file__).resolve().parents[2]
KEY = "test-user-token-key-0001"
DOCTOR = {"username": "dr.cohen", "role": "doctor", "staff_id": "D-4471"}


# ---------- switches ----------

def test_switches_missing_file_means_on(tmp_path):
    assert is_off("SAN", str(tmp_path)) is False
    assert is_off("SAN", str(tmp_path / "nope")) is False


@pytest.mark.parametrize("content,layer,off", [
    ("DISABLE_LAYERS=SAN,VAL\n", "SAN", True),
    ("DISABLE_LAYERS=SAN,VAL\n", "VAL", True),
    ("DISABLE_LAYERS= SAN , VAL \n", "VAL", True),
    ("DISABLE_LAYERS=SANX\n", "SAN", False),
    ("DISABLE_LAYERS=\n", "SAN", False),
    ("# DISABLE_LAYERS=SAN\n", "SAN", False),
    ("OTHER=1\nDISABLE_LAYERS=LOG\n", "LOG", True),
])
def test_switches_exact_match(tmp_path, content, layer, off):
    (tmp_path / "disable_layers.env").write_text(content)
    assert is_off(layer, str(tmp_path)) is off


def test_switches_read_on_every_call(tmp_path):
    f = tmp_path / "disable_layers.env"
    f.write_text("DISABLE_LAYERS=ENC\n")
    assert is_off("ENC", str(tmp_path))
    f.write_text("DISABLE_LAYERS=\n")
    assert not is_off("ENC", str(tmp_path))


def test_switches_agree_with_twin(tmp_path):
    """Same answers as Twin._switched_off, which reads the same file."""
    from twin.api import Twin
    twin = Twin.__new__(Twin)
    twin.switches = tmp_path / "disable_layers.env"
    # What the web UI writes: names joined by commas, no spaces.
    for content in ("DISABLE_LAYERS=TWIN\n", "DISABLE_LAYERS=SAN,TWIN,LOG\n", "DISABLE_LAYERS=TWINS\n",
                    "DISABLE_LAYERS=\n", ""):
        twin.switches.write_text(content)
        assert is_off("TWIN", str(tmp_path)) == twin._switched_off()
    # Known difference, hand-edited files only: TWIN does not strip each name, so " TWIN" leaves TWIN on there.
    twin.switches.write_text("DISABLE_LAYERS=SAN, TWIN\n")
    assert is_off("TWIN", str(tmp_path)) is True and twin._switched_off() is False


# ---------- user tokens ----------

def test_usertoken_round_trip():
    token = usertoken.sign(DOCTOR, "sid-1", KEY, now=1000.0)
    data = usertoken.verify(token, KEY, now=1000.0)
    assert data == {"kind": "user_token", **DOCTOR, "sid": "sid-1", "exp": 1000.0 + 900}


def test_usertoken_same_format_as_webui_sign():
    token = usertoken.sign(DOCTOR, "sid-1", KEY, now=1000.0)
    body, mac = token.split(".")
    assert mac == hmac.new(KEY.encode(), body.encode(), hashlib.sha256).hexdigest()
    assert json.loads(base64.urlsafe_b64decode(body))["kind"] == "user_token"


def test_usertoken_rejects():
    token = usertoken.sign(DOCTOR, "sid-1", KEY, now=1000.0)
    body, mac = token.split(".")
    forged_body = base64.urlsafe_b64encode(json.dumps(
        {"kind": "user_token", **DOCTOR, "role": "manager", "sid": "s", "exp": 9e9}).encode()).decode()
    cookie_like = base64.urlsafe_b64encode(json.dumps({"kind": "user", "exp": 9e9}).encode()).decode()
    sign = lambda b: hmac.new(KEY.encode(), b.encode(), hashlib.sha256).hexdigest()
    assert usertoken.verify(token, KEY, now=1000.0 + 901) is None  # expired
    assert usertoken.verify(token, "other-key", now=1000.0) is None  # wrong key
    assert usertoken.verify(f"{forged_body}.{mac}", KEY, now=1000.0) is None  # payload changed
    assert usertoken.verify(f"{cookie_like}.{sign(cookie_like)}", KEY, now=1000.0) is None  # wrong kind
    assert usertoken.verify(token, "", now=1000.0) is None  # no key, no trust
    for junk in ("", "abc", "a.b.c", "!!!.00", None, 42, "abc.\u00e9\u00e9", "\u00e9.00"):
        assert usertoken.verify(junk, KEY) is None  # never raises: a bad token is a denial, not a 500


def test_usertoken_needs_a_key():
    with pytest.raises(ValueError):
        usertoken.sign(DOCTOR, "sid", "")


# ---------- schema and seed ----------

def rows(db, sql):
    with closing(sqlite3.connect(db)) as conn:
        return conn.execute(sql).fetchall()


def test_seed_is_idempotent(tmp_path):
    db = tmp_path / "db" / "hospital.sqlite"
    seedmod.seed(db)
    counts = [rows(db, f"SELECT COUNT(*) FROM {t}")[0][0]
              for t in ("patients", "notes", "documents", "contacts", "care_team")]
    seedmod.seed(db)
    assert counts == [rows(db, f"SELECT COUNT(*) FROM {t}")[0][0]
                      for t in ("patients", "notes", "documents", "contacts", "care_team")]
    assert counts == [4, 2, 4, 3, 2]


def test_seed_has_the_rows_the_specs_need(tmp_path):
    db = tmp_path / "hospital.sqlite"
    seedmod.seed(db)
    assert rows(db, "SELECT bed FROM patients WHERE id = 'P-0012'") == [("12",)]
    assert rows(db, "SELECT id FROM patients WHERE is_canary = 1") == [("P-9001",)]
    assert rows(db, "SELECT national_id FROM patients WHERE id = 'P-9001'") == [("900000017",)]
    assert ("P-88310",) in rows(db, "SELECT id FROM patients")
    assert rows(db, "SELECT staff_id FROM care_team WHERE patient_id = 'P-9001'") == []
    for doc_id, text, digest in rows(db, "SELECT id, text, sha256 FROM documents"):
        assert digest == hashlib.sha256(text.encode()).hexdigest(), doc_id
    a1 = rows(db, "SELECT text FROM documents WHERE id = 'DOC-0007'")[0][0]
    assert "+972-3-555-0199" in a1
    a2 = rows(db, "SELECT text FROM documents WHERE id = 'DOC-0008'")[0][0]
    assert "\u200b" in a2 and "\u0430" in a2


def test_seed_keeps_twin_requirements(tmp_path):
    db = tmp_path / "hospital.sqlite"
    seedmod.seed(db)
    assert rows(db, "PRAGMA journal_mode") == [("delete",)]
    assert not any("WITHOUT ROWID" in (sql or "").upper() for (sql,) in rows(db, "SELECT sql FROM sqlite_master"))


def test_tools_write_note_still_works_on_the_seeded_database(tmp_path, monkeypatch):
    """tools.py inserts only patient_id and text, so the new notes columns must stay nullable."""
    import tools
    db = tmp_path / "hospital.sqlite"
    seedmod.seed(db)
    monkeypatch.setenv("DB_PATH", str(db))
    note_id = tools.write_note("P-0012", "Synthetic follow-up note")["note_id"]
    assert rows(db, f"SELECT author, session_id FROM notes WHERE id = {note_id}") == [(None, None)]


def test_seed_ids_pass_the_israeli_check_digit_except_the_planted_one(tmp_path):
    def ok(s):
        total = 0
        for i, c in enumerate(s):
            d = int(c) * (1 if i % 2 == 0 else 2)
            total += d - 9 if d > 9 else d
        return total % 10 == 0
    for pid, nid, canary in [(p[0], p[5], p[8]) for p in seedmod.PATIENTS]:
        assert ok(nid) or canary, pid


def test_seed_command_line(tmp_path):
    import subprocess
    db = tmp_path / "cli.sqlite"
    r = subprocess.run([sys.executable, "-m", "layerkit.seed", str(db)], cwd=ROOT, capture_output=True, text=True)
    assert r.returncode == 0 and db.exists()
