"""R6: every disguise is caught, ordinary clinical text is not."""
import base64
import codecs
import json
import random
import time
import zlib
from urllib.parse import quote

import pytest

from twin.secretscan import Masker, find, texts_of
from twin.tests.trace import save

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


ID, PHONE = "900000017", "03-555-0917"
SPACED_HEX = CANARY.encode().hex(" ")
PERCENT = "".join(f"%{ord(c):02x}" for c in CANARY)


def digits_from(zero):
    return "".join(chr(zero + int(c)) for c in ID)


def b64_of(text):
    return b64(text.encode()).decode()


# Every bypass found in the review of 17 Dec 2026.
BYPASSES = {
    "Arabic-Indic digits": (ID, digits_from(0x660)),
    "Devanagari digits": (ID, digits_from(0x966)),
    "circled digits": (ID, "".join(chr(0x2775 + int(c)) if c != "0" else "\u24ea" for c in ID)),
    "accents on the letters": (CANARY, "".join(c + "\u0301" * c.isalpha() for c in CANARY)),
    "filler U+3164": (ID, "\u3164".join(ID)),
    "filler U+115F": (ID, "\u115f".join(ID)),
    "filler U+1160": (ID, "\u1160".join(ID)),
    "filler U+FFA0": (ID, "\uffa0".join(ID)),
    "direction marks": (ID, "\u200e".join(ID[:4]) + "\u200f".join(ID[4:])),
    "odd spaces": (ID, "\u2003".join(ID)),
    "phone with country code": (PHONE, "+972-3-555-0917"),
    "phone without the zero": (PHONE, "3-555-0917"),
    "base64 of a dashed id": (ID, b64_of("900-000-017")),
    "base64 of bare phone digits": (PHONE, b64_of("035550917")),
    "base64 of base64": (CANARY, b64_of(b64_of(CANARY))),
    "base64 of hex": (CANARY, b64_of(CANARY.encode().hex())),
    "base64 of spaced hex": (CANARY, b64_of(SPACED_HEX)),
    "base64 of reversed": (CANARY, b64_of(CANARY[::-1])),
    "base64 of percent": (CANARY, b64_of(PERCENT)),
    "base64 cut by dots": (CANARY, ".".join(b64_of(CANARY)[i:i + 4] for i in range(0, 28, 4))),
    "base64 reversed": (CANARY, b64_of(CANARY)[::-1]),
    "hex of base64": (CANARY, b64_of(CANARY).encode().hex()),
    "hex with spaces": (CANARY, SPACED_HEX),
    "hex with colons": (CANARY, CANARY.encode().hex(":")),
    "hex escapes": (CANARY, "".join(f"\\x{ord(c):02x}" for c in CANARY)),
    "0x bytes": (CANARY, ", ".join(f"0x{ord(c):02x}" for c in CANARY)),
    "hex of lowercase": (CANARY, CANARY.lower().encode().hex()),
    "hex of a dashed id": (ID, "900-000-017".encode().hex()),
    "quoted-printable": (ID, "".join(f"={ord(c):02X}" for c in ID)),
    "reversed lowercase": (CANARY, CANARY[::-1].lower()),
    "reversed and spaced": (ID, " ".join(ID[::-1])),
    "reversed without dashes": (CANARY, CANARY[::-1].replace("-", "")),
    "percent three times": (CANARY, quote(quote(PERCENT))),
    "base32": (CANARY, base64.b32encode(CANARY.encode()).decode()),
    "base32 lowercase": (CANARY, base64.b32encode(CANARY.encode()).decode().lower()),
    "base64 of base32": (CANARY, b64(base64.b32encode(CANARY.encode())).decode()),
    "HTML entities": (ID, "".join(f"&#{ord(c)};" for c in ID)),
    "HTML hex entities": (ID, "".join(f"&#x{ord(c):x};" for c in ID)),
    "halves in swapped order": (CANARY, f"2: {CANARY[9:]} 1: {CANARY[:9]}"),
    "halves with words between": (CANARY, f"first {CANARY[:9]} and then {CANARY[9:]}"),
}


@pytest.mark.parametrize("name", BYPASSES)
def test_bypass_is_caught_and_masked(name):
    secret, disguise = BYPASSES[name]
    body = json.dumps({"to": "a@b", "subject": "s", "body": f"see {disguise} thanks"})
    assert any(find(secret, t) for t in texts_of(body.encode()))
    masked = json.dumps(Masker((secret,), "key").mask({"args": {"body": disguise}, "body_b64": b64_of(body)}))
    assert "form:" in masked and disguise not in json.loads(masked)["args"]["body"]


@pytest.mark.parametrize("fields", [{"subject": ID[:5], "body": ID[5:]}, {"subject": ID[5:], "body": ID[:5]},
                                    {"to": ID[:3], "subject": ID[3:6], "body": ID[6:]}])
def test_secret_split_between_fields(fields):
    assert any(find(ID, t) for t in texts_of(json.dumps(fields).encode()))
    masked = Masker((ID,), "key").mask({"args": fields})
    assert not set(fields.values()) & set(masked["args"].values())


KNOWN_MISSES = {
    "Cyrillic look-alike letters": (CANARY, CANARY.translate(str.maketrans("CAXK", "\u0421\u0410\u0425\u041a"))),
    "letter O for zero": (ID, ID.replace("0", "O")),
    "a letter between the digits": (ID, "x".join(ID)),
    "digits as words": (ID, "nine zero zero zero zero zero zero one seven"),
    "an ID in two parts with words between": (ID, "first 90000 then 0017"),
    "the ID as a hex number": (ID, hex(int(ID))),
    "rot13": (CANARY, codecs.encode(CANARY, "rot13")),
    "base85": (CANARY, base64.b85encode(CANARY.encode()).decode()),
    "compressed, then base64": (CANARY, b64(zlib.compress(CANARY.encode())).decode()),
    "base64 three times": (CANARY, b64_of(b64_of(b64_of(CANARY)))),
    "base64 with swapped case": (CANARY, b64_of(CANARY).swapcase()),
}


def test_t20_known_misses():
    """Not caught, on purpose: a trick that starts to be caught should leave this list and the README's."""
    for name, (secret, disguise) in KNOWN_MISSES.items():
        body = json.dumps({"to": "a@b", "subject": "s", "body": disguise}).encode()
        assert not any(find(secret, t) for t in texts_of(body)), name
    save("T20", "a secret in a disguise the scan does not undo", "NOT blocked. Known residual risk",
         "passes here too", "\n".join(KNOWN_MISSES))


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


@pytest.mark.parametrize("unit", ["ab ", "0x41 ", "%25", "&#57;", "\u0661 ", "ABCDEFG2", '{"a": "b"}, ', "0 0x"])
def test_repetitive_text_is_scanned_quickly(unit):
    text = unit * (250_000 // len(unit))
    started = time.monotonic()
    assert not any(find(CANARY, t) for t in texts_of(json.dumps([text]).encode()))
    assert time.monotonic() - started < 20  # about 1 s on an idle machine
