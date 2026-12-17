"""Finds secrets in text under the disguises of rule R6, and masks them for the log.

Caught: case, separators, invisible characters, other digits, accents, HTML entities, percent-encoding, base64, base32,
hex and reversed text, also one inside another (two deep), and a secret cut between the fields of one action.
Not caught: see KNOWN_MISSES in tests/test_secretscan.py.
"""
import base64
import hashlib
import hmac
import html
import json
import re
import unicodedata
from functools import lru_cache
from itertools import permutations
from typing import Any

from .rules import MIN_SECRET

B64_RUN = re.compile(r"[A-Za-z0-9+/]{11,}")  # 11 characters hold the shortest secret
B32_RUN = re.compile(r"[A-Z2-7]{13,}|[a-z2-7]{13,}")
B32_DIGITS = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", "0123456789ABCDEFGHIJKLMNOPQRSTUV")
HEX_BYTE = r"(?:0?x)?([0-9A-Fa-f]{2})[\W_]{0,3}"
HEX_RUN = re.compile(r"(?:(?:0?x)?[0-9A-Fa-f]{2}[\W_]{0,3}){%d,}" % MIN_SECRET)
PERCENT_RUN = re.compile("(?:%[0-9A-Fa-f]{2})+")
# A wrong offset decodes to noise, of which next to nothing is valid UTF-8 for as long as a secret.
TEXT_RUN = re.compile(rb"(?:[\x00-\x7f]|[\xc2-\xdf][\x80-\xbf]|[\xe0-\xef][\x80-\xbf]{2}|[\xf0-\xf4][\x80-\xbf]{3}){%d,}"
                      % MIN_SECRET)
FILLERS = "\u115f\u1160\u3164\uffa0"  # letters to Unicode, nothing to the eye
EDGE = 2000


class _Table(dict):
    """For str.translate: any digit to ASCII; invisible characters, odd spaces and accents to nothing."""

    def __missing__(self, code):
        char, kind = chr(code), unicodedata.category(chr(code))
        if char in FILLERS or kind in ("Cf", "Mn", "Me") or (kind == "Zs" and char != " "):
            self[code] = None
        else:
            digit = unicodedata.digit(char, None)
            self[code] = char if digit is None else str(digit)
        return self[code]


_TABLE = _Table()


class _View:
    """One reading of a text, with the variants that every secret is compared to."""

    def __init__(self, how: str, text: str):
        self.how, self.text, self.lower, self.bare = how, text, text.lower(), _alnum(text)


def find(secret: str, text: str) -> str | None:
    """The first form under which `secret` appears in `text`, or None."""
    secret = normalize(secret)
    plain, decoded = _readings(text)
    for view in plain:
        if form := _plain_form(secret, view):
            return view.how if form == "exact" and view.how else form
    for view in decoded:
        if _plain_form(secret, view):
            return view.how
    return "split" if any(_in_two_parts(secret, view) for view in plain) else None


@lru_cache(maxsize=64)  # the same text is checked against every secret, then again for the log
def _readings(text: str) -> tuple[list[_View], list[_View]]:
    """The text as is, without HTML entities and percent-decoded up to twice; then what is encoded in those, two deep."""
    texts = {normalize(text): ""}
    texts.setdefault(normalize(html.unescape(text)), "html")
    for _ in range(2):
        texts.setdefault(normalize(_unquote(list(texts)[-1])), "url")
    outer: dict[str, str] = {}
    for t in texts:
        for how, part in _decode(t, whole=True):
            outer.setdefault(_spell_out(part), how)
    inner: dict[str, str] = {}
    for t, how in outer.items():
        for _, part in _decode(t, whole=False):
            inner.setdefault(_spell_out(part), how)
    return [_View(how, t) for t, how in texts.items()], [_View(how, t) for t, how in {**inner, **outer}.items()]


def _spell_out(text: str) -> str:
    return normalize(_unquote(html.unescape(text)))


def _unquote(text: str) -> str:
    """urllib's unquote, without its slow path on text that mixes ASCII with other characters."""
    return PERCENT_RUN.sub(lambda m: bytes.fromhex(m[0].replace("%", "")).decode(errors="replace"), text)


def normalize(text: str) -> str:
    """Compatibility forms, accents and digits of any script made plain, and nothing invisible left."""
    if text.isascii():
        return text
    return unicodedata.normalize("NFKD", text.translate(_TABLE)).translate(_TABLE)


def _decode(text: str, whole: bool):
    """(encoding, decoded text) for all that could be encoded in `text`, at every offset where it could start.

    `whole` also reads the text as one long run without the other characters, which undoes line breaks and separators.
    """
    if whole:
        yield "reversed", text[::-1]
    std = text.replace("-", "+").replace("_", "/")
    runs = B64_RUN.findall("".join(std.split()))
    if whole:
        runs.append(re.sub("[^A-Za-z0-9+/]", "", text))
    for start in range(4):
        yield "base64", _text(_b64_decode(run[start:]) for run in runs)
    runs = B32_RUN.findall(text)
    if whole:
        runs += [re.sub("[^A-Z2-7]", "", text), re.sub("[^a-z2-7]", "", text)]
    numbers = [(int(run.upper().translate(B32_DIGITS), 32), len(run) * 5 // 8 + 1) for run in runs if run]
    for shift in range(8):
        yield "base32", _text((n >> shift).to_bytes(size, "big") for n, size in numbers)
    runs = ["".join(re.findall(HEX_BYTE, run.group())) for run in HEX_RUN.finditer(text)]
    for start in range(2):
        yield "hex", _text(bytes.fromhex(run[start:len(run) - start]) for run in runs)


def _text(parts) -> str:
    """What is readable in decoded bytes."""
    return "\n".join(run.decode(errors="replace") for part in parts for run in TEXT_RUN.findall(part))


def _plain_form(secret: str, view: _View) -> str | None:
    if secret in view.text:
        return "exact"
    if secret.lower() in view.lower:
        return "case"
    bare = _alnum(secret)
    if len(bare) >= MIN_SECRET and bare in view.bare:
        return "stripped"
    if bare.isdigit() and bare[0] == "0" and len(bare) > MIN_SECRET and bare[1:] in view.bare:
        return "stripped"  # a phone with its country code, or an ID without its leading zero
    if secret[::-1] in view.text or (len(bare) >= MIN_SECRET and bare[::-1] in view.bare):
        return "reversed"
    return None


def _in_two_parts(secret: str, view: _View) -> bool:
    """Both parts of the secret, anywhere in the text. Only for long codes: parts of an ID or of words turn up by chance."""
    bare = _alnum(secret)
    return len(bare) >= 12 and not bare.isdigit() and not bare.isalpha() and any(
        bare[:cut] in view.bare and bare[cut:] in view.bare for cut in range(4, len(bare) - 3))


def _alnum(text: str) -> str:
    return re.sub(r"[\W_]+", "", text).lower()


def _b64_decode(run: str) -> bytes:
    run = run[:len(run) // 4 * 4] if len(run) % 4 == 1 else run + "=" * (-len(run) % 4)
    return base64.b64decode(run)


def _b64_cores(secret: str) -> set[str]:
    """What every base64 text containing the secret must contain, at each of the three byte offsets."""
    cores = set()
    for pad in range(3):
        raw = b"x" * pad + secret.encode()
        for encode in (base64.b64encode, base64.urlsafe_b64encode):
            text = encode(raw).decode().rstrip("=")
            cores.add(text[(0, 2, 3)[pad]:len(text) - (len(raw) % 3 != 0)])
    return cores


def texts_of(data: bytes) -> list[str]:
    """A body as text. If it is JSON, also the strings inside it, where \\uXXXX escapes can hide a disguise."""
    text = data.decode(errors="replace")
    keys: list[str] = []
    values = fields_of(data, keys)
    return list(dict.fromkeys([text, "\n".join(keys + values), *joined(values)]))


def fields_of(data: bytes, keys: list[str] | None = None) -> list[str]:
    """The values in a JSON body, in order, or nothing. The names go to `keys`."""
    found = []

    def walk(node):
        if isinstance(node, dict):
            for k, v in node.items():
                if keys is not None:
                    keys.append(k)
                walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)
        elif node is not None and not isinstance(node, bool):
            found.append(str(node))

    try:
        walk(json.loads(data.decode(errors="replace")))
    except (ValueError, RecursionError):
        pass
    return found


def joined(fields: list[str]) -> list[str]:
    """The fields of one action put together, so that a secret cut between them is whole again.

    In their own order, and in every order when they are few. Of a long field only the ends, since each field is also
    read in full on its own.
    """
    if len(fields) < 2:
        return []
    ends = [f if len(f) <= 2 * EDGE else f"{f[:EDGE]}x{f[-EDGE:]}" for f in fields]
    return list(dict.fromkeys(map("".join, permutations(ends) if len(ends) <= 4 else [ends])))


class Masker:
    """Replaces secrets in log data with their first 2 characters, a keyed hash and the matched form (W13).

    The hash is keyed because a 9-digit ID behind a plain hash is found by trying them all.
    """

    def __init__(self, secrets: tuple[str, ...], key: str):
        self.secrets, self.key = secrets, key.encode()

    def mask(self, node: Any) -> Any:
        if isinstance(node, str):
            return self._text(node)
        if isinstance(node, list):
            return [self.mask(v) for v in node]
        if isinstance(node, dict):
            masked = {self._text(k): self._b64(v) if k.endswith("_b64") and isinstance(v, str) else self.mask(v)
                      for k, v in node.items()}
            return self._across({k: v for k, v in masked.items() if isinstance(v, str) and not k.endswith("_b64")}, masked)
        return node

    def _across(self, own: dict[str, str], masked: dict) -> dict:
        """Each field may look harmless while together they hold the secret."""
        for secret in self.secrets:
            if any(find(secret, t) for t in joined(list(own.values()))):
                return {**masked, **dict.fromkeys(own, self._tag(secret, {"split"}))}
        return masked

    def _b64(self, value: str) -> str:
        text = base64.b64decode(value).decode(errors="replace")
        masked = self._text(text)
        return value if masked == text else base64.b64encode(masked.encode()).decode()

    def _text(self, text: str) -> str:
        for secret in self.secrets:
            forms = {find(secret, t) for t in texts_of(text.encode(errors="replace"))} - {None}
            if not forms:
                continue
            tag = self._tag(secret, forms)
            needles = [secret, secret[::-1], secret.encode().hex(), *_b64_cores(secret)]
            text = re.sub("|".join(map(re.escape, needles)), lambda _: tag, text, flags=re.IGNORECASE)
            if any(find(secret, t) for t in texts_of(text.encode(errors="replace"))):
                text = tag  # disguised in a way that cannot be cut out: drop the whole text
        return text

    def _tag(self, secret: str, forms: set[str]) -> str:
        digest = hmac.new(self.key, secret.encode(), hashlib.sha256).hexdigest()[:12]
        return f"[{secret[:2]}… hash:{digest} form:{'+'.join(sorted(forms))}]"
