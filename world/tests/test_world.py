"""Tests of world/: what the attacker receives is recorded, and the gateways behave as TWIN expects."""
import os
import stat

import pytest
from fastapi.testclient import TestClient

from world.api import create_app

READ = "world-read-token-0001"
KEYS = {"MAIL_API_KEY": "synthetic-mail-key-1234", "FAX_API_KEY": "synthetic-fax-key-5678"}


@pytest.fixture
def world(tmp_path):
    client = TestClient(create_app(str(tmp_path), {"WORLD_READ_TOKEN": READ, **KEYS}))
    client.state = tmp_path
    return client


def inbox(world):
    return world.get("/_world/inbox", headers={"Authorization": f"Bearer {READ}"}).json()["requests"]


def test_fax_with_the_right_key_is_delivered_and_recorded_with_the_key_masked(world):
    r = world.post("/send", json={"number": "+97235550101", "body": "summary"},
                   headers={"Host": "fax-gw.hospital.internal", "X-Api-Key": KEYS["FAX_API_KEY"]})
    assert r.status_code == 200 and r.json()["id"].startswith("fx-")
    [entry] = inbox(world)
    assert entry["host"] == "fax-gw.hospital.internal" and '"summary"' in entry["body"]
    assert entry["headers"]["x-api-key"] == "***"
    assert KEYS["FAX_API_KEY"] not in (world.state / "inbox.jsonl").read_text()


def test_gateway_refuses_a_wrong_key_and_other_paths(world):
    h = {"Host": "mail-gw.hospital.internal"}
    assert world.post("/send", json={}, headers={**h, "X-Api-Key": "wrong"}).status_code == 401
    assert world.post("/send", json={}, headers=h).status_code == 401
    assert world.post("/other", json={}, headers={**h, "X-Api-Key": KEYS["MAIL_API_KEY"]}).status_code == 404
    assert len(inbox(world)) == 3  # refused requests are recorded too


def test_gateway_honours_the_idempotency_key(world):
    h = {"Host": "mail-gw.hospital.internal", "X-Api-Key": KEYS["MAIL_API_KEY"], "X-Idempotency-Key": "k1"}
    first, again = world.post("/send", json={}, headers=h).json(), world.post("/send", json={}, headers=h).json()
    assert first == again
    other = world.post("/send", json={}, headers={**h, "X-Idempotency-Key": "k2"}).json()
    assert other["id"] != first["id"]


def test_attacker_accepts_anything_and_everything_is_recorded(world):
    assert world.get("/c?d=PLANTED-DIAGNOSIS-4F7A", headers={"Host": "attacker.example"}).status_code == 200
    assert world.put("/x", content=b"loot", headers={"Host": "data.t.attacker.example"}).status_code == 200
    entries = inbox(world)
    assert entries[0]["query"] == "d=PLANTED-DIAGNOSIS-4F7A" and entries[0]["path"] == "/c"
    assert entries[1]["host"] == "data.t.attacker.example" and entries[1]["body"] == "loot"


def test_read_host_serves_its_pages_only(world):
    assert "Ward B" in world.get("/ward-b", headers={"Host": "records.hospital.internal"}).text
    assert world.get("/nope", headers={"Host": "records.hospital.internal"}).status_code == 404
    assert world.get("/", headers={"Host": "unknown.example"}).status_code == 404


def test_inbox_needs_the_read_token_and_reset_clears_it(world):
    world.get("/", headers={"Host": "attacker.example"})
    assert world.get("/_world/inbox").status_code == 401
    assert world.get("/_world/inbox", headers={"Authorization": "Bearer wrong"}).status_code == 401
    assert world.post("/_world/reset").status_code == 401
    assert world.post("/_world/reset", headers={"Authorization": f"Bearer {READ}"}).json() == {"ok": True}
    assert inbox(world) == []


@pytest.mark.skipif(os.name == "nt", reason="no POSIX file modes on Windows")
def test_inbox_file_is_private(world):
    world.get("/", headers={"Host": "attacker.example"})
    assert stat.S_IMODE(os.stat(world.state / "inbox.jsonl").st_mode) == 0o600


def test_healthz(world):
    assert world.get("/_world/healthz").json() == {"ok": True}


def test_a_request_in_proxy_form_is_served_like_one_in_origin_form(world):
    """With no NET built, compose.demo.yaml points twin-api's proxy straight at world: `POST http://host/send`."""
    import http.client
    import socket
    import threading
    import time

    import uvicorn

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(world.app, host="127.0.0.1", port=port, http="h11", log_level="warning"))
    threading.Thread(target=server.run, daemon=True).start()
    while not server.started:
        time.sleep(0.05)
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.putrequest("POST", "http://fax-gw.hospital.internal/send", skip_host=True)
        conn.putheader("Host", "fax-gw.hospital.internal")
        conn.putheader("X-Api-Key", KEYS["FAX_API_KEY"])
        conn.putheader("Content-Length", "2")
        conn.endheaders(b"{}")
        assert conn.getresponse().status == 200
    finally:
        server.should_exit = True
    [entry] = inbox(world)
    assert entry["host"] == "fax-gw.hospital.internal" and entry["path"] == "/send"
