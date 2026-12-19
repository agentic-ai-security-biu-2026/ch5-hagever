"""Acceptance tests of specs/01-LOG.md, section 10. Numbers in the test names follow the spec."""
import http.server
import json
import socket
import sqlite3
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from auditlog.api import create_app
from auditlog.verify import verify_lines
from layerkit.logclient import LogClient

ROOT = Path(__file__).resolve().parents[2]
TOKENS = {"GATEWAY": "tok-gateway-1111", "DATA": "tok-data-2222", "TWIN": "tok-twin-3333", "VAL": "tok-val-4444"}
READ = "tok-read-9999"


def env():
    return {**{f"LOG_TOKEN_{w}": t for w, t in TOKENS.items()}, "LOG_READ_TOKEN": READ}


@pytest.fixture
def svc(tmp_path):
    (tmp_path / "state").mkdir()
    app = create_app(str(tmp_path / "state"), env())
    client = TestClient(app)
    client.db = tmp_path / "state" / "log.sqlite"
    return client


def ev(layer="TWIN", kind="decision", **kw):
    base = {"event_id": str(uuid.uuid4()), "kind": kind, "layer": layer, "request_id": "req-1",
            "session_id": "s-1", "user": {"username": "sec.levi", "role": "secretary"}, "tool": "send_fax",
            "verdict": "block" if kind == "decision" else None, "reasons": ["x"], "touched": []}
    if kind != "decision":
        base.pop("verdict")
    base.update(kw)
    return base


def post(svc, writer, event):
    return svc.post("/events", json=event, headers={"Authorization": f"Bearer {TOKENS[writer]}"})


def read(svc, path, **params):
    return svc.get(path, params=params, headers={"Authorization": f"Bearer {READ}"})


def lines(svc):
    return read(svc, "/export").text.splitlines()


def raw_sql(db, *statements):
    with sqlite3.connect(db) as conn:
        conn.execute("DROP TRIGGER IF EXISTS events_no_update")
        conn.execute("DROP TRIGGER IF EXISTS events_no_delete")
        for s in statements:
            conn.execute(*s) if isinstance(s, tuple) else conn.execute(s)


def test_01_chain_of_three_writers(svc):
    for writer, layer in (("GATEWAY", "ARG"), ("DATA", "DATA"), ("TWIN", "TWIN")):
        assert post(svc, writer, ev(layer)).status_code == 200
    events = read(svc, "/events").json()["events"]
    assert [e["seq"] for e in events] == [1, 2, 3]
    assert events[0]["prev_hash"] == "0" * 64
    assert all(events[i]["prev_hash"] == events[i - 1]["hash"] for i in (1, 2))
    assert [e["writer"] for e in events] == ["GATEWAY", "DATA", "TWIN"]
    assert read(svc, "/verify").json() == {"ok": True, "count": 3, "head": {"seq": 3, "hash": events[2]["hash"]}}


def test_02_edited_line_is_named(svc):
    for _ in range(3):
        post(svc, "TWIN", ev())
    line = lines(svc)[1].replace('"x"', '"y"')
    raw_sql(svc.db, ("UPDATE events SET line = ? WHERE seq = 2", (line,)))
    assert read(svc, "/verify").json() == {"ok": False, "first_bad_seq": 2, "problem": "hash_mismatch",
                                           "entry": line}


def test_03_deleted_middle_entry(svc):
    for _ in range(3):
        post(svc, "TWIN", ev())
    raw_sql(svc.db, "DELETE FROM events WHERE seq = 2")
    result = read(svc, "/verify").json()
    assert not result["ok"] and result["first_bad_seq"] == 2 and result["problem"] in ("seq_gap", "chain_broken")


def test_04_cut_tail_needs_the_saved_head(svc):
    for _ in range(4):
        post(svc, "TWIN", ev())
    old_head = read(svc, "/head").json()["hash"]
    raw_sql(svc.db, "DELETE FROM events WHERE seq > 2")
    assert read(svc, "/verify").json()["ok"] is True
    assert verify_lines(lines(svc), expect_head=old_head)["problem"] == "head_mismatch"


def test_04b_a_grown_log_still_passes_the_saved_head(svc):
    post(svc, "TWIN", ev())
    old_head = read(svc, "/head").json()["hash"]
    post(svc, "TWIN", ev())
    assert verify_lines(lines(svc), expect_head=old_head)["ok"] is True


def test_05_sql_update_and_delete_are_refused(svc):
    post(svc, "TWIN", ev())
    with sqlite3.connect(svc.db) as conn:
        for sql in ("UPDATE events SET layer = 'X'", "DELETE FROM events"):
            with pytest.raises(sqlite3.IntegrityError, match="append only"):
                conn.execute(sql)


def test_06_no_route_changes_or_deletes(svc):
    for method in ("PUT", "PATCH", "DELETE"):
        for path in ("/events", "/events/1"):
            assert svc.request(method, path).status_code == 405


def test_07_writer_may_report_only_its_layers(svc):
    assert post(svc, "DATA", ev("VAL", verdict="allow")).status_code == 403
    assert read(svc, "/head").json()["seq"] == 0


def test_08_writer_cannot_read_and_reader_cannot_write(svc):
    assert svc.get("/events", headers={"Authorization": f"Bearer {TOKENS['TWIN']}"}).status_code == 401
    r = svc.post("/events", json=ev(), headers={"Authorization": f"Bearer {READ}"})
    assert r.status_code == 401 and r.content == b""
    assert svc.post("/events", json=ev()).status_code == 401


def test_09_same_event_id_stored_once(svc):
    event = ev()
    first, second = post(svc, "TWIN", event).json(), post(svc, "TWIN", event).json()
    assert first == second == {"seq": 1, "hash": first["hash"], "stored": True}
    assert read(svc, "/head").json()["seq"] == 1


def test_10_limits_and_strict_bodies(svc):
    assert post(svc, "TWIN", ev(extra={"pad": "a" * 17_000})).status_code == 413
    assert post(svc, "TWIN", {**ev(), "surprise": 1}).status_code == 422
    no_verdict = ev()
    no_verdict.pop("verdict")
    assert post(svc, "TWIN", no_verdict).status_code == 422
    assert post(svc, "TWIN", ev(kind="access", verdict="allow")).status_code == 422
    assert post(svc, "TWIN", ev(kind="bogus")).status_code == 422
    assert post(svc, "TWIN", ev(event_id="not-a-uuid")).status_code == 422
    assert post(svc, "TWIN", ev(reasons=["r"] * 21)).status_code == 422
    assert read(svc, "/head").json()["seq"] == 0


def test_10b_envelope_user_is_accepted_without_staff_id(svc):
    """Layers pass the request envelope's user, which carries staff_id. LOG must not refuse it (a 4xx is dropped
    by LogClient, so the entry would be lost); it stores only username and role."""
    r = post(svc, "TWIN", ev(user={"username": "sec.levi", "role": "secretary", "staff_id": "S-2208"}))
    assert r.status_code == 200
    assert read(svc, "/events").json()["events"][0]["user"] == {"username": "sec.levi", "role": "secretary"}


def test_10c_oversized_body_is_refused_before_it_is_read_whole(svc):
    def chunks():
        for _ in range(100):
            yield b"x" * 1024
    r = svc.post("/events", content=chunks(), headers={"Authorization": f"Bearer {TOKENS['TWIN']}"})
    assert r.status_code == 413
    r = svc.post("/events", content=b"{}", headers={"Authorization": f"Bearer {TOKENS['TWIN']}",
                                                    "Content-Length": "999999"})
    assert r.status_code == 413


def test_11_filters(svc):
    post(svc, "TWIN", ev(request_id="req-a", session_id="s-a", verdict="allow"))
    post(svc, "TWIN", ev(request_id="req-b", session_id="s-b", verdict="block"))
    post(svc, "TWIN", ev(request_id="req-a", session_id="s-b", verdict="block"))
    seqs = lambda **p: [e["seq"] for e in read(svc, "/events", **p).json()["events"]]
    assert seqs(request_id="req-a") == [1, 3]
    assert seqs(session_id="s-b") == [2, 3]
    assert seqs(after_seq=1) == [2, 3]
    assert seqs(verdict="block") == [2, 3]
    assert seqs(verdict="block", request_id="req-a") == [3]
    assert seqs(limit=1) == [1]


def test_12_concurrent_writers(svc):
    def worker():
        for _ in range(5):
            assert post(svc, "TWIN", ev()).status_code == 200
    threads = [threading.Thread(target=worker) for _ in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert [json.loads(l)["seq"] for l in lines(svc)] == list(range(1, 51))
    assert read(svc, "/verify").json()["ok"] is True


def test_13_log_has_no_switch():
    """LOG is not a defence layer: the operator page cannot turn it off, and the service reads no switch."""
    layers = json.loads((ROOT / "webui" / "data" / "layers.json").read_text())["layers"]
    assert "LOG" not in {l["id"] for l in layers}
    assert "switches" not in (ROOT / "auditlog" / "api.py").read_text()


class _Stub(http.server.ThreadingHTTPServer):
    """A stand-in for LOG that can be switched up and down."""

    def __init__(self):
        self.received, self.up, self.status = [], True, 200
        super().__init__(("127.0.0.1", 0), _StubHandler)


class _StubHandler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if not self.server.up:
            self.send_response(503)
        else:
            self.server.received.append(body)
            self.send_response(self.server.status)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args):
        pass


def test_14_logclient_spools_and_delivers_in_order(tmp_path):
    spool = tmp_path / "spool.jsonl"
    dead = LogClient("http://127.0.0.1:9", "t", spool=spool, timeout=2.0)  # port 9: nothing listens
    start = time.monotonic()
    dead.emit({"kind": "admin", "layer": "TWIN", "n": 1})
    assert time.monotonic() - start < 2.5
    assert len(spool.read_text().splitlines()) == 1

    stub = _Stub()
    threading.Thread(target=stub.serve_forever, daemon=True).start()
    client = LogClient(f"http://127.0.0.1:{stub.server_port}", "t", spool=spool)
    stub.up = False
    client.emit({"kind": "admin", "layer": "TWIN", "n": 2})
    assert len(spool.read_text().splitlines()) == 2 and stub.received == []
    stub.up = True
    client.emit({"kind": "admin", "layer": "TWIN", "n": 3})
    assert [e["n"] for e in stub.received] == [1, 2, 3]
    assert len({e["event_id"] for e in stub.received}) == 3
    assert not spool.exists()
    stub.shutdown()


def test_14b_logclient_drops_caller_bugs_and_prints_without_url(tmp_path, capsys):
    LogClient("", "").emit({"kind": "admin", "layer": "TWIN"})
    assert '"layer": "TWIN"' in capsys.readouterr().out
    stub = _Stub()
    stub.status = 422
    threading.Thread(target=stub.serve_forever, daemon=True).start()
    spool = tmp_path / "spool.jsonl"
    LogClient(f"http://127.0.0.1:{stub.server_port}", "t", spool=spool).emit({"kind": "admin", "layer": "TWIN"})
    assert not spool.exists() and "HTTP 422" in capsys.readouterr().err
    stub.shutdown()


def test_14c_logclient_never_blocks_longer_than_its_timeout_under_concurrency(tmp_path):
    """A LOG that accepts connections and never answers must not make concurrent callers queue behind each other."""
    hang = socket.socket()
    hang.bind(("127.0.0.1", 0))
    hang.listen(50)
    held = []
    threading.Thread(target=lambda: [held.append(hang.accept()) for _ in range(50)], daemon=True).start()
    spool = tmp_path / "spool.jsonl"
    client = LogClient(f"http://127.0.0.1:{hang.getsockname()[1]}", "t", spool=spool, timeout=1.0)
    durations = []

    def worker(n):
        start = time.monotonic()
        client.emit({"kind": "admin", "layer": "TWIN", "n": n})
        durations.append(time.monotonic() - start)
    threads = [threading.Thread(target=worker, args=(n,)) for n in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert max(durations) < 1.5, durations
    hang.close()

    stub = _Stub()  # LOG comes back: every event arrives, once
    threading.Thread(target=stub.serve_forever, daemon=True).start()
    LogClient(f"http://127.0.0.1:{stub.server_port}", "t", spool=spool).emit({"kind": "admin", "layer": "TWIN", "n": 9})
    assert sorted(e["n"] for e in stub.received) == [0, 1, 2, 3, 9]
    assert len({e["event_id"] for e in stub.received}) == 5
    stub.shutdown()


def test_15_command_line(svc, tmp_path):
    for _ in range(3):
        post(svc, "TWIN", ev())
    good, bad = tmp_path / "good.jsonl", tmp_path / "bad.jsonl"
    good.write_text(read(svc, "/export").text)
    edited = lines(svc)
    edited[2] = edited[2].replace('"x"', '"z"')
    bad.write_text("\n".join(edited) + "\n")
    run = lambda f: subprocess.run([sys.executable, "-m", "auditlog.verify", str(f)], cwd=ROOT,
                                   capture_output=True, text=True)
    assert run(good).returncode == 0
    result = run(bad)
    assert result.returncode == 1
    out = json.loads(result.stdout)
    assert out["first_bad_seq"] == 3 and out["entry"] == edited[2]


def test_duplicate_token_values_refuse_to_start(tmp_path):
    with pytest.raises(RuntimeError):
        create_app(str(tmp_path), {"LOG_TOKEN_TWIN": "same", "LOG_TOKEN_DATA": "same",
                                                  "LOG_READ_TOKEN": "r"})


def test_unset_writer_cannot_write(svc):
    r = svc.post("/events", json=ev("ENC"), headers={"Authorization": "Bearer "})
    assert r.status_code == 401


def test_healthz(svc):
    assert svc.get("/healthz").json() == {"ok": True}
