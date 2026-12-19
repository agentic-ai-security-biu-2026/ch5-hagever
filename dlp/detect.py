"""DLP's detectors (specs/09-DLP.md, section 5). Pure functions: text in, hit names out. No value ever comes out.

Every text is scanned as is, squeezed, and decoded (base64 or hex, two levels). The joined form, for values split
across messages, is built by split.py and scanned with `scan_joined`.
"""
import base64
import binascii
import re
import unicodedata

from .secrets_index import Index

HASHED = ("secret", "canary", "honeytoken")
JOINABLE = HASHED + ("national_id",)
_DIGIT_RUN = re.compile(r"(?<![0-9])[0-9](?:[ .\-]?[0-9])*(?![0-9])")  # digits with single separators between
_B64 = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
_HEX = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{16,}(?![0-9A-Fa-f])")
CARD_PREFIXES = ("3", "4", "5", "6")


def squeeze(text: str) -> str:
    """NFKC, lower-case, only letters and digits: `C A N A R Y` and `9 0 0-0 0.0 0 1 7` come out joined."""
    return "".join(c for c in unicodedata.normalize("NFKC", text).lower() if c.isalnum())


def israeli_id_ok(digits: str) -> bool:
    if len(digits) != 9 or not digits.isdigit():
        return False
    total = 0
    for i, d in enumerate(digits):
        n = int(d) * (1 + i % 2)
        total += n - 9 if n > 9 else n
    return total % 10 == 0


def luhn_ok(digits: str) -> bool:
    total = 0
    for i, d in enumerate(reversed(digits)):
        n = int(d) * (2 if i % 2 else 1)
        total += n - 9 if n > 9 else n
    return total % 10 == 0


def _digit_runs(text: str, separators: bool) -> list[tuple[str, tuple]]:
    """(digits, group sizes). With separators, `012-345-674` is one run of groups (3, 3, 3)."""
    if separators:
        runs = [m.group() for m in _DIGIT_RUN.finditer(unicodedata.normalize("NFKC", text))]
        return [(re.sub(r"\D", "", r), tuple(len(g) for g in re.split(r"[ .\-]", r))) for r in runs]
    return [(r, (len(r),)) for r in re.findall(r"(?<![0-9])[0-9]+(?![0-9])", text)]


def _phone(digits: str, groups: tuple) -> bool:
    """An Israeli landline written the usual way (03-555-0112, 03-5550112) is a phone number, not an ID."""
    return digits.startswith("0") and groups in ((2, 3, 4), (2, 7))


def _patterns(text: str, separators: bool) -> set[str]:
    hits = set()
    for run, groups in _digit_runs(text, separators):
        if israeli_id_ok(run) and not _phone(run, groups):
            hits.add("national_id")
        if 13 <= len(run) <= 19 and run.startswith(CARD_PREFIXES) and luhn_ok(run):
            hits.add("card_number")
    return hits


def _decoded(text: str) -> list[str]:
    """Every base64 or hex run of 16 or more characters that decodes to mostly printable text."""
    out = []
    for run in set(_HEX.findall(text)):
        try:
            out.append(bytes.fromhex(run[: len(run) // 2 * 2]))
        except ValueError:
            pass
    for run in set(_B64.findall(text)):
        body = run.rstrip("=")
        for alphabet in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                out.append(alphabet(body + "=" * (-len(body) % 4)))
                break
            except (binascii.Error, ValueError):
                continue
    texts = []
    for raw in out:
        decoded = raw.decode("utf-8", errors="replace")
        printable = sum(c != "\ufffd" and (c.isprintable() or c in "\n\t") for c in decoded)  # FFFD: not text
        if decoded and printable / len(decoded) >= 0.8:
            texts.append(decoded)
    return texts


def _plain(text: str, index: Index) -> list[tuple[str, str]]:
    """(detector, form) for the as-is and squeezed forms."""
    hits = [(d, "as_is") for d in sorted(_patterns(text, separators=False))]
    hits += [(d, "squeezed") for d in sorted(_patterns(text, separators=True)) if (d, "as_is") not in hits]
    hits += [(d, "squeezed") for d in sorted(index.find(squeeze(text)))]
    return hits


def scan(text: str, index: Index) -> list[tuple[str, str]]:
    """(detector, form) pairs. A hit found only after decoding is named `encoded:<detector>`."""
    hits = _plain(text, index)
    found = {d for d, _ in hits}
    layer, seen = [text], set()
    for _ in range(2):  # base64 of base64, and no deeper
        layer = [d for t in layer for d in _decoded(t) if d not in seen]
        seen.update(layer)
        for decoded in layer:
            for detector, _form in _plain(decoded, index):
                if detector not in found:
                    found.add(detector)
                    hits.append((f"encoded:{detector}", "decoded"))
    return hits


def scan_joined(joined: str, index: Index) -> set[str]:
    """Hits in an already squeezed, joined text: the hashed lists and national IDs only."""
    hits = set(index.find(joined))
    if any(israeli_id_ok(run) for run in re.findall(r"(?<![0-9])[0-9]{9}(?![0-9])", joined)):
        hits.add("national_id")
    return hits
