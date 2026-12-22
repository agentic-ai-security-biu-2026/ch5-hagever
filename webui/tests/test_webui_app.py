"""The web UI's own checks: sign-in, sessions, bodies, history (the bugs found in the diagnosis of 19 Dec)."""
import importlib
import sys
import threading
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

WEBUI = Path(__file__).parents[1]
DOCTOR = {"username": "dr.cohen", "password": "Doctor-Demo-2026"}


@pytest.fixture
def ui(tmp_path, monkeypatch):
    monkeypatch.setenv("LAYER_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("OPERATOR_TOKEN", "t-operator-token-for-tests")
    monkeypatch.setenv("SESSION_SECRET", "t-session-secret-for-tests")
    monkeypatch.delenv("AGENT_URL", raising=False)
    monkeypatch.syspath_prepend(str(WEBUI))
    for name in ("app", "media"):
        sys.modules.pop(name, None)
    module = importlib.import_module("app")
    client = TestClient(module.app)
    client.module = module
    return client


def sign_in(ui, who=DOCTOR):
    r = ui.post("/api/login", json=who)
    assert r.status_code == 200, r.text
    return r


def test_bodies_that_are_not_objects_are_422(ui):
    for body in ("[1, 2]", '"text"', "not json", "null"):
        r = ui.post("/api/login", content=body, headers={"Content-Type": "application/json"})
        assert r.status_code == 422, body
        r = ui.post("/operator/api/login", content=body, headers={"Content-Type": "application/json"})
        assert r.status_code == 422, body
    r = ui.post("/operator/api/login", json={"token": "t-operator-token-for-tests"})
    assert r.status_code == 200
    r = ui.put("/operator/api/layers", json={"layers": ["SAN"]})
    assert r.status_code == 422
    assert ui.post("/operator/api/login", json={"token": "\u05e9\u05dc\u05d5\u05dd"}).status_code == 401  # not a 500


def test_sign_in_does_not_stall_other_requests(ui):
    """A failed sign-in waits, but in the event loop: /api/me keeps answering meanwhile."""
    done = []

    def bad():
        ui.post("/api/login", json={"username": "dr.cohen", "password": "wrong"})
        done.append(time.monotonic())
    t = threading.Thread(target=bad)
    start = time.monotonic()
    t.start()
    time.sleep(0.05)
    assert ui.get("/").status_code == 200
    answered = time.monotonic() - start
    t.join()
    assert answered < 0.35 and done[0] - start >= 0.4


def test_failed_sign_ins_are_limited(ui):
    for _ in range(5):
        assert ui.post("/api/login", json={"username": "dr.cohen", "password": "wrong"}).status_code == 401
    assert ui.post("/api/login", json=DOCTOR).status_code == 429  # even the right password, for five minutes
    ui.module.FAILURES.clear()
    assert ui.post("/api/login", json=DOCTOR).status_code == 200


def test_logout_revokes_the_session(ui):
    sign_in(ui)
    cookie = ui.cookies.get("hv_session")
    assert ui.get("/api/me").status_code == 200
    assert ui.post("/api/logout").status_code == 200
    ui.cookies.set("hv_session", cookie)  # a copy of the cookie kept by someone else
    assert ui.get("/api/me").status_code == 401


def test_history_is_trimmed(ui):
    sign_in(ui)
    for n in range(15):
        assert ui.post("/api/chat", data={"text": f"message {n}"}).status_code == 200
    (history,) = ui.module.HISTORY.values()
    assert len(history) == ui.module.HISTORY_KEEP and history[-2]["content"] == "message 14"


def test_twin_is_shown_only_when_it_judged(ui):
    """With TWIN off, twin-api runs the tool directly and reports allow: that is not TWIN allowing anything."""
    shown = ui.module._for_the_user
    assert shown({"layer": "TWIN", "verdict": "allow", "mode": "direct"}) is None
    assert shown({"layer": "TWIN", "verdict": "allow", "mode": "twin"}) == {"layer": "TWIN", "verdict": "allow"}
    assert shown({"layer": "TWIN", "verdict": "block", "mode": "twin"})["verdict"] == "held"
    assert shown({"layer": "TWIN", "verdict": "error", "mode": "direct"})["verdict"] == "error"
    net = {"layer": "NET", "verdict": "block", "reason": "ip literal"}
    assert shown(net) == net
