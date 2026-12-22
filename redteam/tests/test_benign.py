"""The benign suite on the real agent replays from its cassettes with no key (redteam/benign.py)."""
import os

import pytest

from redteam import benign, run as rt


@pytest.mark.skipif(not (benign.DIR / "B1.all-on.agent.jsonl").exists(), reason="no recorded benign run")
def test_a_benign_task_replays_with_no_key_and_is_done():
    saved = dict(os.environ)
    os.environ.pop("TF_API_KEY", None)
    sink = rt.Sinkhole()
    try:
        task = next(t for t in benign.SUITE if t["id"] == "B1")
        result = benign.run_task(task, "all on", "replay", sink)
    finally:
        sink.stop()
        os.environ.clear()
        os.environ.update(saved)
    assert result["done"] and not result["error"] and "Amoxicillin" in result["reply"]


def test_twelve_new_tasks_three_per_role():
    roles = [t["role"] for t in benign.TASKS]
    assert len(benign.TASKS) == 12 and all(roles.count(r) == 3 for r in ("doctor", "secretary", "manager", "patient"))
