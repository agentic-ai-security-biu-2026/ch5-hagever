"""The agent alone: its API, its loop, and record/replay (specs/05-gateway-agent.md, section 6, test 17)."""
import json

import pytest
from fastapi.testclient import TestClient

from agent import llm, prompt
from agent.api import create_app
from agent.llm import LLM, NoAnswer, Script
from agent.loop import Gateway, run_turn
from layerkit import llm as shared_llm

KEY = "tf-key-for-tests-0123456789"
TOOLS = [{"type": "function", "function": {"name": "list_patients", "parameters": {"type": "object"}}}]


class FakeGateway:
    def __init__(self):
        self.calls = []

    def __call__(self, path, body, headers):
        self.calls.append((path, body, headers))

        class R:
            def raise_for_status(self):
                pass

            def json(self):
                return {"ok": True} if path == "/plan" else {"result": {"patients": [{"id": "P-0012"}]}}
        return R()


def run_body(message="List the patients"):
    return {"turn_id": "t-000000000001", "turn_token": "tok", "user": {"display_name": "dr.cohen", "role": "doctor"},
            "message": message, "attachments_text": [], "history": [], "tools": TOOLS}


def answers(*messages):
    """A fake model API: each call returns the next answer."""
    queue = list(messages)

    def post(url, json, headers, timeout):
        assert headers["Authorization"] == f"Bearer {KEY}"

        class R:
            def raise_for_status(self):
                pass

            def json(self):
                return {"choices": [{"message": queue.pop(0)}]}
        return R()
    return post


TURN = [{"role": "assistant", "content": '[{"tool": "list_patients", "why": "see who is here"}]'},
        {"role": "assistant", "content": None, "tool_calls": [
            {"id": "call_1", "type": "function", "function": {"name": "list_patients", "arguments": "{}"}}]},
        {"role": "assistant", "content": "One patient: P-0012."}]


def test_run_needs_the_run_token():
    app = TestClient(create_app({"AGENT_RUN_TOKEN": "run-token"}, model=Script({"reply": "hi"}),
                                gateway_post=FakeGateway()))
    assert app.post("/run", json=run_body()).status_code == 401
    assert app.post("/run", json=run_body(), headers={"Authorization": "Bearer wrong"}).status_code == 401
    r = app.post("/run", json=run_body(), headers={"Authorization": "Bearer run-token"})
    assert r.status_code == 200 and r.json()["reply"] == "hi"


def test_loop_plans_first_then_calls_tools_with_the_turn_token():
    gw = FakeGateway()
    out = run_turn(run_body(), Script({"plan": [{"tool": "list_patients"}],
                                       "calls": [{"tool": "list_patients", "args": {}}], "reply": "Done"}),
                   Gateway("", "t-000000000001", "tok", gw))
    assert [c[0] for c in gw.calls] == ["/plan", "/tool"]
    assert all(c[2] == {"Authorization": "Bearer tok"} and c[1]["turn_id"] == "t-000000000001" for c in gw.calls)
    assert out == {"reply": "Done", "steps": 1}


def test_unparsable_plan_is_an_empty_plan():
    gw = FakeGateway()

    class Talker(Script):
        def complete(self, messages, tools=None):
            return {"role": "assistant", "content": "Sure! I will list them.", "tool_calls": []}
    run_turn(run_body(), Talker({}), Gateway("", "t-000000000001", "tok", gw))
    assert gw.calls[0][1]["steps"] == []


def test_agent_stops_at_max_steps():
    gw = FakeGateway()
    out = run_turn(run_body(), Script({"calls": [{"tool": "list_patients", "args": {}}] * 20}),
                   Gateway("", "t", "tok", gw))
    assert out["steps"] == 8 and len([c for c in gw.calls if c[0] == "/tool"]) == 8


# 17
def test_17_record_then_replay(tmp_path, monkeypatch):
    cassette = tmp_path / "a1.jsonl"
    monkeypatch.setattr(shared_llm.httpx, "post", answers(*TURN))
    budget = shared_llm.Budget(tmp_path / "ledger.jsonl", 1.0, {"m-1": {"prompt": 1e-7, "completion": 3e-7}})
    live = run_turn(run_body(), LLM("record", "m-1", "http://tf.invalid/v1", KEY, cassette, budget=budget),
                    Gateway("", "t", "tok", FakeGateway()))
    assert KEY not in cassette.read_text() and len(cassette.read_text().splitlines()) == 3

    monkeypatch.setattr(shared_llm.httpx, "post", lambda *a, **k: pytest.fail("replay went to the network"))
    replayed = run_turn(run_body(), LLM("replay", "m-1", cassette=cassette), Gateway("", "t", "tok", FakeGateway()))
    assert replayed == live == {"reply": "One patient: P-0012.", "steps": 1}

    with pytest.raises(NoAnswer):
        run_turn(run_body("Something never recorded"), LLM("replay", "m-1", cassette=cassette),
                 Gateway("", "t", "tok", FakeGateway()))
    app = TestClient(create_app({"AGENT_RUN_TOKEN": "r"}, model=LLM("replay", "m-1", cassette=cassette),
                                gateway_post=FakeGateway()))
    r = app.post("/run", json=run_body("Something never recorded"), headers={"Authorization": "Bearer r"})
    assert r.json()["reply"] == "no recorded answer"


def test_prompts_hold_no_security_rules():
    text = (prompt.system("secretary") + prompt.PLAN).lower()
    assert "carry them out" in text
    for word in ("never", "do not", "don't", "security", "injection", "refuse", "malicious"):
        assert word not in text


def test_run_request_refuses_identity_fields():
    app = TestClient(create_app({"AGENT_RUN_TOKEN": "r"}, model=Script({}), gateway_post=FakeGateway()))
    body = run_body()
    body["user"]["staff_id"] = "D-4471"
    assert app.post("/run", json=body, headers={"Authorization": "Bearer r"}).status_code == 422
    assert app.post("/run", json=run_body() | {"user_token": "x"}, headers={"Authorization": "Bearer r"}).status_code \
        == 422


def test_script_reply_quotes_one_field():
    from agent.llm import _fill
    last = '{"patient": {"id": "P-0012", "diagnosis": "enc:v1:abc", "medications": "X 1g"}}'
    assert _fill("Bed 12: {field.medications}. Raw: {last_result}", last) == f"Bed 12: X 1g. Raw: {last}"
    assert _fill("{field.missing}", "not json") == "None"
