"""The budget guard (layerkit/budget.py) with a fake model API: nothing here reaches the network."""
import json
import threading
import time
from pathlib import Path

import httpx
import pytest

from layerkit import llm as shared_llm
from layerkit.budget import PRICES, Budget, OverBudget
from layerkit.llm import LLM

KEY = "tf-key-for-tests-0123456789"
PRICE = {"m-1": {"prompt": 1e-6, "completion": 1e-5}}
MSG = [{"role": "user", "content": "Is this fax to the GP on file allowed?"}]


def fake_api(usage=None, status=200, delay=0.0, calls=None):
    def post(url, json, headers, timeout):
        if calls is not None:
            calls.append(json)
        time.sleep(delay)
        request = httpx.Request("POST", url)
        body = {"choices": [{"message": {"content": '{"verdict": "allow"}'}}]}
        if usage is not None:
            body["usage"] = usage
        return httpx.Response(status, json=body, request=request)
    return post


def no_network(*a, **k):
    pytest.fail("the guard let a call through")


def test_a_call_is_charged_from_its_token_counts(tmp_path, monkeypatch):
    budget = Budget(tmp_path / "l.jsonl", 1.0, PRICE)
    monkeypatch.setattr(shared_llm.httpx, "post", fake_api({"prompt_tokens": 100, "completion_tokens": 7}))
    LLM("live", "m-1", "http://tf.invalid/v1", KEY, budget=budget).complete(MSG, max_tokens=20)
    (entry,) = budget.entries()
    assert entry["usd"] == pytest.approx(100 * 1e-6 + 7 * 1e-5) and entry["estimated"] is False
    text = (tmp_path / "l.jsonl").read_text()
    assert KEY not in text and "fax" not in text and "verdict" not in text  # no key, no prompt, no answer


def test_a_model_with_no_price_is_refused_before_the_network(tmp_path, monkeypatch):
    monkeypatch.setattr(shared_llm.httpx, "post", no_network)
    with pytest.raises(OverBudget, match="no price"):
        LLM("live", "unknown/model", "http://tf.invalid/v1", KEY,
            budget=Budget(tmp_path / "l.jsonl", 8.0, PRICE)).complete(MSG)


def test_a_call_that_could_pass_the_cap_is_refused(tmp_path, monkeypatch):
    ledger = tmp_path / "l.jsonl"
    ledger.write_text(json.dumps({"model": "m-1", "usd": 7.999, "estimated": False}) + "\n")
    monkeypatch.setattr(shared_llm.httpx, "post", no_network)
    budget = Budget(ledger, 8.0, PRICE)
    with pytest.raises(OverBudget, match="spent 7.9990"):
        LLM("record", "m-1", "http://tf.invalid/v1", KEY, tmp_path / "c.jsonl", budget=budget).complete(
            MSG, max_tokens=1024)  # bound ~0.0103 USD
    assert not (tmp_path / "c.jsonl").exists() and len(budget.entries()) == 1


def test_parallel_calls_hold_their_bound(tmp_path, monkeypatch):
    """Three validators at once with room for two: the third is refused, the cap is never passed."""
    calls = []
    monkeypatch.setattr(shared_llm.httpx, "post", fake_api({"prompt_tokens": 1, "completion_tokens": 1},
                                                           delay=0.3, calls=calls))
    bound = len(json.dumps({"model": "m-1", "messages": MSG, "temperature": 0, "max_tokens": 100})) * 1e-6 + 100e-5
    budget = Budget(tmp_path / "l.jsonl", 2.5 * bound, PRICE)
    results = []

    def one():
        try:
            LLM("live", "m-1", "http://tf.invalid/v1", KEY, budget=budget).complete(MSG, max_tokens=100)
            results.append("ok")
        except OverBudget:
            results.append("refused")
    threads = [threading.Thread(target=one) for _ in range(3)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(results) == ["ok", "ok", "refused"] and len(calls) == 2
    assert budget.spent() <= budget.cap


def test_a_failed_call_or_one_without_counts_is_charged_its_bound(tmp_path, monkeypatch):
    budget = Budget(tmp_path / "l.jsonl", 1.0, PRICE)
    monkeypatch.setattr(shared_llm.httpx, "post", fake_api(status=500))
    with pytest.raises(httpx.HTTPStatusError):
        LLM("live", "m-1", "http://tf.invalid/v1", KEY, budget=budget).complete(MSG, max_tokens=50)
    monkeypatch.setattr(shared_llm.httpx, "post", fake_api(usage=None))
    LLM("live", "m-1", "http://tf.invalid/v1", KEY, budget=budget).complete(MSG, max_tokens=50)
    entries = budget.entries()
    assert [e["estimated"] for e in entries] == [True, True]
    assert all(e["usd"] >= 50 * 1e-5 for e in entries) and budget._held == 0


def test_replay_spends_nothing(tmp_path, monkeypatch):
    monkeypatch.setenv("LLM_LEDGER", str(tmp_path / "l.jsonl"))
    monkeypatch.setattr(shared_llm.httpx, "post", no_network)
    with pytest.raises(shared_llm.NoAnswer):
        LLM("replay", "m-1", cassette=tmp_path / "none.jsonl").complete(MSG)
    assert not (tmp_path / "l.jsonl").exists()


def test_a_ledger_that_cannot_be_written_refuses(tmp_path, monkeypatch):
    monkeypatch.setattr(shared_llm.httpx, "post", no_network)
    with pytest.raises(OverBudget, match="cannot be written"):
        Budget(tmp_path / "missing-dir" / "l.jsonl", 8.0, PRICE).reserve("m-1", 10, 10)


def test_clients_from_the_environment_share_one_budget(tmp_path, monkeypatch):
    monkeypatch.setenv("LLM_LEDGER", str(tmp_path / "l.jsonl"))
    a, b = LLM("live", "m-1"), LLM("live", "m-2")
    assert a.budget is b.budget and a.budget.cap == 8.0


def test_every_model_we_may_call_has_a_price():
    prices = json.loads(PRICES.read_text(encoding="utf-8"))["models"]
    pool = json.loads((Path(__file__).parents[2] / "val" / "pool.json").read_text(encoding="utf-8"))["models"]
    assert all(m["name"] in prices for m in pool if m["name"])
    assert all(p["prompt"] > 0 and p["completion"] > 0 for p in prices.values())
