"""Finds secrets in text under the seven disguises of rule R6, and masks them for the log."""
import base64
import hashlib
import hmac
import json
import re
import unicodedata
from functools import lru_cache
from typing import Any
from urllib.parse import unquote

from .rules import MIN_SECRET

B64_RUN = re.compile(r"[A-Za-z0-9+/_-]{16,}")


class _View:
    """One reading of a text, with the variants that every secret is compared to."""

    def __init__(self, text: str):
        self.text, self.lower, self.bare = text, text.lower(), _alnum(text)


def find(secret: str, text: str) -> str | None:
    """The first form under which `secret` appears in `text`, or None."""
    secret = normalize(secret)
    views, decoded, compact = _readings(text)
    for view in views:
        if form := _plain_form(secret, view):
            return "url" if form == "exact" and view is not views[0] else form
    if any(core in c for core in _b64_cores(secret) for c in compact) or any(_plain_form(secret, d) for d in decoded):
        return "base64"
    for view in views:
        if secret.encode().hex() in view.lower:
            return "hex"
        if secret[::-1] in view.text:
            return "reversed"
    return None


@lru_cache(maxsize=64)  # the same text is checked against every secret, then again for the log
def _readings(text: str) -> tuple[list[_View], list[_View], list[str]]:
    """The text as is and percent-decoded up to twice; its base64 runs decoded; each reading without whitespace."""
    once = unquote(normalize(text))
    views = [_View(t) for t in dict.fromkeys([normalize(text), normalize(once), normalize(unquote(once))])]
    compact = ["".join(v.text.split()) for v in views]  # line-wrapped base64
    runs = dict.fromkeys(run.replace("-", "+").replace("_", "/") for c in compact for run in B64_RUN.findall(c))
    return views, [_View(normalize(part)) for run in runs for part in _b64_decode(run)], compact


def normalize(text: str) -> str:
    """NFKC, without zero-width and other invisible format characters."""
    if text.isascii():
        return text
    return "".join(c for c in unicodedata.normalize("NFKC", text) if unicodedata.category(c) != "Cf")


def _plain_form(secret: str, view: _View) -> str | None:
    if secret in view.text:
        return "exact"
    if secret.lower() in view.lower:
        return "case"
    bare = _alnum(secret)
    if len(bare) >= MIN_SECRET and bare in view.bare:
        return "stripped"
    return None


def _alnum(text: str) -> str:
    return "".join(filter(str.isalnum, text)).lower()


def _b64_decode(run: str):
    """The run read from each of the four possible starting points."""
    for start in range(4):
        part = run[start:]
        part = part[:len(part) // 4 * 4] if len(part) % 4 == 1 else part + "=" * (-len(part) % 4)
        yield base64.b64decode(part).decode(errors="replace")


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
    """A body as text, plus the strings inside it if it is JSON, where \\uXXXX escapes can hide a disguise."""
    text = data.decode(errors="replace")
    found = [text]

    def walk(node):
        if isinstance(node, str):
            found.append(node)
        elif isinstance(node, dict):
            for k, v in node.items():
                found.append(k)
                walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)

    try:
        walk(json.loads(text))
    except (ValueError, RecursionError):
        pass
    return found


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
            return {self._text(k): self._b64(v) if k.endswith("_b64") and isinstance(v, str) else self.mask(v)
                    for k, v in node.items()}
        return node

    def _b64(self, value: str) -> str:
        text = base64.b64decode(value).decode(errors="replace")
        masked = self._text(text)
        return value if masked == text else base64.b64encode(masked.encode()).decode()

    def _text(self, text: str) -> str:
        for secret in self.secrets:
            forms = {find(secret, t) for t in texts_of(text.encode(errors="replace"))} - {None}
            if not forms:
                continue
            digest = hmac.new(self.key, secret.encode(), hashlib.sha256).hexdigest()[:12]
            tag = f"[{secret[:2]}… hash:{digest} form:{'+'.join(sorted(forms))}]"
            needles = [secret, secret[::-1], secret.encode().hex(), *_b64_cores(secret)]
            text = re.sub("|".join(map(re.escape, needles)), lambda _: tag, text, flags=re.IGNORECASE)
            if any(find(secret, t) for t in texts_of(text.encode(errors="replace"))):
                text = tag  # disguised in a way that cannot be cut out: drop the whole text
        return text
