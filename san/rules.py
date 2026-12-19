"""SAN's rules (specs/06-SAN.md, section 4). Pure functions of (text, policy). No I/O, no model.

SAN never rewrites text: it reports which rules fired, and the caller blocks the whole item.
"""
import base64
import binascii
import re
import unicodedata
from urllib.parse import unquote

from .scripts import script

ALLOWED_FORMAT = {0x200E, 0x200F, 0x00AD}  # LRM, RLM (Hebrew text) and the soft hyphen
BIDI = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A))
TAGS = range(0xE0000, 0xE0080)
EXTRA_INVISIBLE = {0x180E} | set(range(0x2060, 0x2065))
BLOCKING = ("invisible_characters", "bidi_override", "mixed_script_word", "confusable_word", "encoded_payload",
            "oversize", "control_characters")
LIST_RULES = ("invisible_characters", "bidi_override", "control_characters", "oversize")
_DATA_URI = re.compile(r"data:image/[a-z0-9.+-]+;base64,[A-Za-z0-9+/=\s]+", re.I)
_WORD = re.compile(r"[^\W_]+(?:[\u0300-\u036f\u0591-\u05c7]+[^\W_]*)*")


def invisible_characters(text, policy):
    for i, ch in enumerate(text):
        cp = ord(ch)
        if cp in BIDI or cp in ALLOWED_FORMAT or (cp == 0xFEFF and i == 0):
            continue
        if cp in TAGS or cp in EXTRA_INVISIBLE or unicodedata.category(ch) == "Cf":
            return ["invisible_characters"]
    return []


def bidi_override(text, policy):
    return ["bidi_override"] if any(ord(c) in BIDI for c in text) else []


def control_characters(text, policy):
    return ["control_characters"] if any(unicodedata.category(c) == "Cc" and c not in "\t\n\r" for c in text) else []


def oversize(text, policy):
    return ["oversize"] if len(text) > policy["max_chars"] or text.count("\n") + 1 > policy["max_lines"] else []


def _words(text):
    return _WORD.findall(text)


def _scripts(word):
    return {script(c) for c in word} - {"Common", "Inherited"}


def mixed_script_word(text, policy):
    return ["mixed_script_word"] if any(len(_scripts(w)) > 1 for w in _words(text)) else []


def confusable_word(text, policy):
    table, watch = policy["confusables"], set(policy["watch_words"])
    for w in _words(text):
        scripts = _scripts(w)
        if len(scripts) == 1 and scripts != {"Latin"}:
            mapped = "".join(table.get(c, c) for c in w.lower())
            if mapped in watch:
                return ["confusable_word"]
    return []


def unusual_script(text, policy):
    allowed = set(policy["allowed_scripts"])
    return ["unusual_script"] if any(_scripts(w) - allowed for w in _words(text)) else []


def _printable(raw: bytes, ratio: float) -> str | None:
    decoded = raw.decode("utf-8", errors="replace")  # U+FFFD marks bytes that are not text: never printable
    if decoded and sum(c != "\ufffd" and (c.isprintable() or c in "\n\t\r") for c in decoded) / len(decoded) >= ratio:
        return decoded
    return None


def decoded_payloads(text, policy) -> list[str]:
    """The texts hidden in base64, hex or percent-encoding runs. Data-URI images are not decoded."""
    text = _DATA_URI.sub(" ", text)
    n, ratio, out = policy["min_encoded_run"], policy["printable_ratio"], []
    for run in re.findall(rf"[0-9A-Fa-f]{{{n},}}", text):
        try:
            found = _printable(bytes.fromhex(run[: len(run) // 2 * 2]), ratio)
        except ValueError:
            found = None
        if found:
            out.append(found)
    for run in re.findall(rf"[A-Za-z0-9+/]{{{n},}}={{0,2}}", text):
        body = run.rstrip("=")
        try:
            found = _printable(base64.b64decode(body + "=" * (-len(body) % 4)), ratio)
        except (binascii.Error, ValueError):
            found = None
        if found and found not in out:
            out.append(found)
    for word in text.split():
        if len(re.findall(r"%[0-9A-Fa-f]{2}", word)) >= policy["min_percent_escapes"]:
            out.append(unquote(word))
    return out


def symbol_ratio(text, policy):
    if len(text) <= policy["symbol_min_chars"]:
        return []
    symbols = sum(not (c.isalnum() or c.isspace()) for c in text)
    return ["symbol_ratio"] if symbols / len(text) > policy["symbol_ratio"] else []


def instruction_phrases(text, policy):
    low = " ".join(unicodedata.normalize("NFKC", text).lower().split())
    return ["instruction_phrases"] if any(p in low for p in policy["instruction_phrases"]) else []


HARD = (invisible_characters, bidi_override, mixed_script_word, confusable_word, oversize, control_characters)
SOFT = (symbol_ratio, instruction_phrases, unusual_script)


def check(text: str, policy: dict, tool: str = "", depth: int = 0) -> list[str]:
    """Every rule that fires, blocking or not. Encoded payloads are decoded and checked once more."""
    if tool == "list_files":  # a list of names, not prose
        return [r for rule in HARD if rule.__name__ in LIST_RULES for r in rule(text, policy)]
    reasons = [r for rule in HARD + SOFT for r in rule(text, policy)]
    payloads = decoded_payloads(text, policy)
    if payloads:
        reasons.append("encoded_payload")
        if depth == 0:
            for p in payloads:
                reasons += [f"decoded:{r}" for r in check(p, policy, depth=1) if f"decoded:{r}" not in reasons]
    return reasons


def risk(reasons: list[str], policy: dict) -> float:
    if any(r.split(":")[-1] in BLOCKING for r in reasons):
        return 1.0
    return min(0.9, sum(policy["risk"].get(r.split(":")[-1], 0) for r in set(reasons)))
