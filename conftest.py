import urllib.request

import pytest


@pytest.fixture(autouse=True)
def _test_ledger(tmp_path, monkeypatch):
    """No test spends from, or writes to, the real model budget (layerkit/budget.py)."""
    monkeypatch.setenv("LLM_LEDGER", str(tmp_path / "test-ledger.jsonl"))


@pytest.fixture(autouse=True)
def _fresh_urllib_opener():
    """twin/api.py installs a global urllib opener with the test proxy; drop it so it cannot leak into later tests."""
    yield
    urllib.request.install_opener(None)
