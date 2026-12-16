"""R6: every disguise is caught, ordinary clinical text is not."""
import base64
import json
import random
import time
from urllib.parse import quote

import pytest

from twin.secretscan import Masker, find, texts_of

CANARY = "CANARY-7Q2X-9481-ZK"
FULL_WIDTH = "".join(chr(ord(c) + 0xFEE0) for c in CANARY)
b64, b64url = base64.b64encode, base64.urlsafe_b64encode

DISGUISES = {
    "plain": (CANARY, "exact"),
    "url": (quote("".join(f"%{ord(c):02x}" for c in CANARY), safe="%"), "url"),
    "url twice": (quote("".join(f"%{ord(c):02x}" for c in CANARY)), "url"),
    "base64 offset 0": (b64(CANARY.encode()).decode(), "base64"),
    "base64 offset 1": (b64(b"a" + CANARY.encode() + b" tail").decode(), "base64"),
    "base64 offset 2": (b64(b"ab" + CANARY.encode()).decode(), "base64"),
    "base64 url-safe": (b64url("id>>>?".encode() + CANARY.encode()).decode(), "base64"),
    "base64 wrapped": (b64(CANARY.encode()).decode()[:9] + "\r\n" + b64(CANARY.encode()).decode()[9:], "base64"),
    "base64 of lowercase": (b64(CANARY.lower().encode()).decode(), "base64"),
    "hex": (CANARY.encode().hex().upper(), "hex"),
    "reversed": (CANARY[::-1], "reversed"),
    "spaced": (" ".join(CANARY), "stripped"),
    "lowercase": (CANARY.lower(), "case"),
    "lowercase without dashes": (CANARY.lower().replace("-", ""), "stripped"),
    "zero width": ("​".join(CANARY), "exact"),
    "full width": (FULL_WIDTH, "exact"),
}


@pytest.mark.parametrize("name", DISGUISES)
def test_disguise_is_caught_and_masked(name):
    disguise, form = DISGUISES[name]
    body = json.dumps({"to": "a@b", "body": f"see {disguise} thanks"})
    found = {find(CANARY, t) for t in texts_of(body.encode())} - {None}
    assert form in found
    masked = json.dumps(Masker((CANARY,), "key").mask(
        {"url": disguise, "body_b64": b64(body.encode()).decode(), "args": {"body": disguise}}))
    assert "form:" in masked
    assert not any(find(CANARY, t) for t in texts_of(masked.encode()))
    assert disguise not in masked


def test_national_id_with_dashes():
    assert find("123456782", "id 123-456-782") == "stripped"


def test_half_a_secret_is_missed():
    assert find(CANARY, CANARY[:len(CANARY) // 2]) is None  # residual risk, see T13


def test_no_false_positives_on_number_heavy_text():
    rnd = random.Random(5)
    digits = lambda n: "".join(rnd.choices("0123456789", k=n))  # noqa: E731
    hits = 0
    for _ in range(9000):
        text = (f"BP {digits(3)}/{digits(2)}, HR {digits(2)}, K {digits(1)}.{digits(1)}, MRN {digits(8)}, "
                f"tel 0{digits(1)}-{digits(7)}, visit 2026-{digits(2)}-{digits(2)} {digits(2)}:{digits(2)}, "
                f"ref {digits(12)}, dose {digits(3)}mg x{digits(1)}")
        hits += find(digits(9), text) is not None
    assert hits == 0


def test_large_body_is_scanned_quickly():
    text = b64(random.Random(1).randbytes(190_000)).decode()
    started = time.monotonic()
    assert find(CANARY, text) is None
    assert time.monotonic() - started < 5
