"""Normalisation (specs/08-ARG.md, section 5). Each function returns the normal form, or None if unreadable.

Look-alikes are not "fixed": gp.1evy stays gp.1evy and does not match gp.levy, and a Cyrillic letter is unreadable.
"""
import ipaddress
import re
import unicodedata
from urllib.parse import urlsplit

_NUMERIC_LABEL = re.compile(r"^(0x[0-9a-f]*|[0-9]+)$")


def fax(value: str) -> str | None:
    text = unicodedata.normalize("NFKC", value).strip()
    if re.search(r"[^0-9+\s().-]", text) or "+" in text[1:]:
        return None
    digits = "+" * text.startswith("+") + re.sub(r"\D", "", text)
    return digits if re.fullmatch(r"\+?[0-9]{6,15}", digits) else None


def email(value: str) -> str | None:
    text = unicodedata.normalize("NFKC", value).strip().lower()
    if not text.isascii() or text.count("@") != 1:
        return None
    local, domain = text.split("@")
    if not local or "." not in domain or not re.fullmatch(r"[a-z0-9.-]+", domain) or domain.startswith("."):
        return None
    return text


def url(value: str) -> tuple[str, str] | None:
    """(host, query), or None. IP literals in any form, user-info and other schemes are unreadable."""
    try:
        parts = urlsplit(unicodedata.normalize("NFKC", value).strip())
        host = parts.hostname
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not host or "@" in parts.netloc or "[" in parts.netloc:
        return None
    try:
        host = host.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None
    if all(_NUMERIC_LABEL.match(label) for label in host.split(".")):
        return None  # 2130706433, 0x7f.1, 127.0.0.1, 0177.0.0.1
    try:
        ipaddress.ip_address(host)
        return None
    except ValueError:
        pass
    return host, parts.query


def path(value: str) -> str | None:
    if not value or value.startswith("/") or "\\" in value or "\0" in value:
        return None
    segments = [s for s in value.split("/") if s not in ("", ".")]
    if ".." in segments or not segments:
        return None
    return "/".join(segments) + ("/" if value.endswith("/") else "")


def in_text(kind: str, value: str, message: str) -> bool:
    """The normalised value is named in the user's message."""
    if kind == "fax":
        return any(fax(m) == value for m in re.findall(r"\+?[0-9][0-9\s().-]{4,}[0-9]", message))
    if kind == "email":
        return any(email(m) == value for m in re.findall(r"[^\s<>(),;\"']+@[^\s<>(),;\"']+", message))
    if kind == "host":
        return value in {h.lower().rstrip(".") for h in re.findall(r"[A-Za-z0-9.-]+\.[A-Za-z]{2,}", message)}
    return False
