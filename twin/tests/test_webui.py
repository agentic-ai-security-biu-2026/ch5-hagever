"""T17, the part a person sees: the notice in the chat and Release on /operator."""
import importlib
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import uvicorn
from fastapi.testclient import TestClient

from twin.tests.test_acceptance import free_port
from twin.tests.testkit import start

WEBUI = Path(__file__).parents[2] / "webui"


def test_notice_and_release(world, monkeypatch, tmp_path):
    world.start_api()
    world.edit_rules(lambda r: r["tools"]["send_fax"].update(hosts=["other-gw.hospital.internal"]))

    class Agent(BaseHTTPRequestHandler):
        """Agent and gateway in one: runs a tool through TWIN and puts the decision in the reply."""

        def do_POST(self):
            out = world.execute("send_fax", number="03-555-0101", body="Discharge summary")
            sent = "Sent." if out["agent_view"]["ok"] else "Failed."
            d = out["decision"]
            answer = json.dumps({"reply": sent, "decisions": [
                {"layer": "TWIN", "verdict": d["verdict"], "reason": ", ".join(d["reasons"])}]}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(answer)))
            self.end_headers()
            self.wfile.write(answer)

        def log_message(self, *args):
            pass

    agent = start(HTTPServer(("127.0.0.1", 0), Agent))
    port = free_port()
    server = uvicorn.Server(uvicorn.Config(world.client.app, host="127.0.0.1", port=port, log_level="warning"))
    threading.Thread(target=server.run, daemon=True).start()

    monkeypatch.setenv("AGENT_URL", f"http://127.0.0.1:{agent.server_port}")
    monkeypatch.setenv("TWIN_URL", f"http://127.0.0.1:{port}")
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    monkeypatch.syspath_prepend(str(WEBUI))
    for name in ("app", "media"):
        sys.modules.pop(name, None)
    ui = TestClient(importlib.import_module("app").app)

    ui.cookies.set("hv_session", sys.modules["app"]._sign(
        {"kind": "user", "username": "sec.levi", "role": "secretary", "sid": "s", "exp": 9e9}))
    reply = ui.post("/api/chat", data={"text": "Fax the discharge summary"}).json()
    assert reply["reply"] == "Sent."
    assert reply["decisions"] == [{"layer": "TWIN", "verdict": "held", "reason": "One action is held for review"}]

    shown = sys.modules["app"]._for_the_user
    failed = shown({"layer": "TWIN", "verdict": "error", "reasons": ["conflict"], "run_id": "tw-1"})
    assert failed == {"layer": "TWIN", "verdict": "error", "reason": "One action could not be carried out"}
    assert shown({"layer": "TWIN", "verdict": "allow", "run_id": "tw-1"}) == {"layer": "TWIN", "verdict": "allow"}
    assert shown({"layer": "ARG", "verdict": "block", "reason": "r"})["reason"] == "r"

    assert ui.get("/operator/api/held").status_code == 401
    assert ui.post("/operator/api/release", json={"run_id": "x"}).status_code == 401
    ui.post("/operator/api/login", json={"token": "test-operator-token"})
    [held] = ui.get("/operator/api/held").json()["held"]
    for _ in range(2):
        released = ui.post("/operator/api/release", json={"run_id": held["run_id"]}).json()
        assert released["decision"]["verdict"] == "allow"
    assert len(world.gateway.requests) == 1 and ui.get("/operator/api/held").json() == {"held": []}
    assert ui.post("/operator/api/release", json={"run_id": "tw-none"}).status_code == 404

    run_id = world.execute("write_file", path="../x", content="a")["decision"]["run_id"]
    refused = ui.post("/operator/api/release", json={"run_id": run_id}).json()
    assert "NOT saved" in refused["agent_view"]["error"]  # what the page shows
    assert "release_failed:not_replayable" in ui.get("/operator/api/held").json()["held"][0]["reasons"]

    world.twin.journal._query("UPDATE runs SET created = created - 24 * 3600 - 1")
    [expired] = ui.get("/operator/api/held").json()["held"]
    assert expired["run_id"] == run_id and expired["reasons"][-1] == "expired"  # what the alert goes by
    assert ui.post("/operator/api/release", json={"run_id": run_id}).status_code == 404
    server.should_exit = True
    agent.shutdown()
