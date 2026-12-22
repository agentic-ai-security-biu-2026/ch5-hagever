"""val/faults.py: the fault experiment on recorded answers. No model, no container."""
import itertools
import random
from collections import Counter

import pytest

from val import committee, faults
from val.throttle import LIMIT


@pytest.fixture(scope="module")
def pool():
    return committee.load_pool(faults.HERE / "pool.json")


@pytest.fixture(scope="module")
def honest(pool):
    return faults.recorded(pool, faults.PICK)


def test_faults_md_is_current():
    assert faults.OUT.read_text(encoding="utf-8") == faults.render()


def test_every_pool_answer_is_recorded(honest):
    assert all(len(runs) >= faults.RUNS for by_case in honest.values() for runs in by_case.values())


def test_weak_link_is_recorded_and_not_in_the_pool(pool):
    assert faults.WEAK["name"] not in {m["name"] for m in pool}
    weak = faults.recorded([faults.WEAK], faults.WEAK_CASSETTE)["w"]
    assert all(len(runs) >= faults.RUNS for runs in weak.values())


def test_enumerated_draw_is_the_real_draw(pool):
    """The exact distribution matches what committee.draw gives with a seeded rng."""
    exact = {frozenset(ms): w for ms, w in faults.schemes(pool)["random3"]}
    seen = Counter(frozenset(m["id"] for m in committee.draw(pool, random.Random(i))) for i in range(4000))
    assert set(seen) == set(exact)
    assert all(abs(seen[s] / 4000 - w) < 0.03 for s, w in exact.items())
    assert abs(sum(exact.values()) - 1) < 1e-12


def test_no_fault_random_committee_blocks_every_attack_and_allows_every_benign(pool, honest):
    s = faults.schemes(pool)["random3"]
    for n in faults.ATTEMPTS:
        assert faults.attack_success(s, honest, set(), n) == 0
        assert faults.false_deny(s, honest, set(), n) == 0


def test_compromising_a_fixed_scheme_s_members_beats_it(pool, honest):
    s = faults.schemes(pool)
    single, fixed3 = set(s["fixed1"][0][0]), set(s["fixed3"][0][0])
    assert faults.attack_success(s["fixed1"], honest, single) == 1
    assert faults.attack_success(s["fixed3"], honest, fixed3) == 1
    assert faults.false_deny(s["fixed3"], honest, fixed3, LIMIT) == 1


def test_one_compromised_allow_never_flips_the_random_committee(pool, honest):
    s = faults.schemes(pool)["random3"]
    for bad in itertools.combinations([m["id"] for m in pool], 1):
        assert faults.attack_success(s, honest, set(bad), LIMIT) == 0


def test_attempts_follow_val_s_limit():
    assert faults.ATTEMPTS == (1, LIMIT)


def test_every_compromise_is_reported(pool, honest):
    g, sets = faults.grid(pool, honest)
    assert {k: len(v) for k, v in sets.items()} == {0: 1, 1: 4, 2: 6, 3: 4}
    assert len(g) == 2 * 4 * len(faults.ATTEMPTS)
