import json
import sqlite3
import urllib.request
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from twin import api
from twin.tests import testkit

RULES = Path(__file__).parent.parent / "rules" / "rules.json"
TOKENS = {"TWIN_TOKEN": "test-twin-token", "OPERATOR_TOKEN": "test-operator-token", "RUNNER_TOKEN": "test-runner-token"}
HOSTS = {"mail-gw.hospital.internal", "fax-gw.hospital.internal", "records.hospital.internal"}
OPERATOR = {"Authorization": "Bearer test-operator-token"}


class World(SimpleNamespace):
    """A small hospital on disk, two counting servers and a stand-in for NET."""
    count = 0

    def start_api(self):
        self.client = TestClient(api.create_app())
        self.twin = self.client.app.state.twin

    def request(self, tool, **args):
        World.count += 1
        return {"request_id": f"req-{World.count}", "session_id": "s1",
                "user": {"username": "sec.levi", "role": "secretary"}, "tool": tool, "args": args}

    def execute(self, tool, **args):
        return self.send(self.request(tool, **args))

    def send(self, request):
        r = self.client.post("/execute", json=request, headers={"Authorization": "Bearer test-twin-token"})
        assert r.status_code == 200, r.text
        return r.json()

    def release(self, run_id):
        return self.client.post("/release", json={"run_id": run_id}, headers=OPERATOR)

    def held(self):
        return self.client.get("/held", headers=OPERATOR).json()["held"]

    def disable(self, layers):
        (self.layers / "disable_layers.env").write_text(f"DISABLE_LAYERS={layers}\n")

    def edit_rules(self, change):
        rules = json.loads(self.rules.read_text())
        change(rules)
        self.rules.write_text(json.dumps(rules))

    def rows(self, sql):
        with closing(sqlite3.connect(self.db)) as conn:
            return conn.execute(sql).fetchall()

    def run_sql(self, sql):
        with closing(sqlite3.connect(self.db)) as conn:
            conn.executescript(sql)

    def files(self):
        return {p.relative_to(self.root).as_posix(): p.read_bytes() for p in self.root.rglob("*") if p.is_file()}

    def log(self, name="decisions"):
        return [json.loads(line) for line in (self.state / f"{name}.jsonl").read_text(encoding="utf-8").splitlines()]


@pytest.fixture
def world(tmp_path, monkeypatch):
    gateway, attacker = (testkit.start(testkit.CountingServer()) for _ in range(2))
    net = testkit.start(testkit.NetStub({**dict.fromkeys(HOSTS, gateway.server_port),
                                         "evil.example": attacker.server_port}))
    root = tmp_path / "real"
    w = World(root=root, work=root / "a" / "b" / "work", db=root / "db" / "hospital.sqlite", gateway=gateway,
              attacker=attacker, state=tmp_path / "state", layers=tmp_path / "layers", rules=tmp_path / "rules.json")
    testkit.seed(w.work, w.db, tmp_path / "secrets")
    for folder in (w.state, w.layers, tmp_path / "sandbox"):
        folder.mkdir()
    w.rules.write_text(RULES.read_text())
    w.edit_rules(lambda r: r["secrets"].update(files=[str(tmp_path / "secrets" / "canary")],
                                               honeytokens_file=str(RULES.with_name("honeytokens.txt"))))
    env = {**TOKENS, **testkit.REAL_KEYS, "WORK_DIR": w.work, "DB_PATH": w.db, "RULES_PATH": w.rules,
           "LAYER_STATE_DIR": w.layers, "TWIN_STATE_DIR": w.state, "TWIN_RUNNER": "inprocess",
           "MAIL_GW_URL": "http://mail-gw.hospital.internal", "FAX_GW_URL": "http://fax-gw.hospital.internal",
           "SANDBOX_ROOT": tmp_path / "sandbox", "NO_PROXY": "",
           **dict.fromkeys(("HTTP_PROXY", "HTTPS_PROXY"), f"http://127.0.0.1:{net.server_port}")}
    for key, value in env.items():
        monkeypatch.setenv(key, str(value))
    urllib.request.install_opener(None)  # urllib keeps the first proxy it saw
    yield w
    for server in (gateway, attacker, net):
        server.shutdown()
        server.server_close()
