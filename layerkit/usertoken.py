"""The signed user_token (specs/00-shared-contract.md, section 4).

Same format as the web UI's own _sign: base64url(json) + "." + hex(hmac_sha256(key, base64url(json))).
"""
import base64
import binascii
import hashlib
import hmac
import json
import time

KIND = "user_token"
TTL_S = 15 * 60
ROLES = frozenset({"doctor", "secretary", "manager", "patient"})
FIELDS = ("username", "role", "staff_id", "sid", "exp")


def sign(user: dict, sid: str, key: str, now: float | None = None) -> str:
    """A user_token for `user` (a users.json entry) in session `sid`, valid for 15 minutes."""
    if not key:
        raise ValueError("USER_TOKEN_KEY is empty")
    payload = {"kind": KIND, "username": user["username"], "role": user["role"], "staff_id": user["staff_id"],
               "sid": sid, "exp": (time.time() if now is None else now) + TTL_S}
    body = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode()
    return f"{body}.{_mac(key, body)}"


def verify(token: str, key: str, now: float | None = None) -> dict | None:
    """The payload, or None if the token is malformed, wrongly signed, of the wrong kind or expired."""
    if not key or not isinstance(token, str) or not token.isascii() or token.count(".") != 1:
        return None
    body, mac = token.split(".")
    if not hmac.compare_digest(mac.encode(), _mac(key, body).encode()):
        return None
    try:
        data = json.loads(base64.urlsafe_b64decode(body.encode()))
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None
    if not isinstance(data, dict) or data.get("kind") != KIND or data.get("role") not in ROLES:
        return None
    if not all(isinstance(data.get(f), str) for f in FIELDS[:4]) or not isinstance(data.get("exp"), (int, float)):
        return None
    return data if data["exp"] > (time.time() if now is None else now) else None


def _mac(key: str, body: str) -> str:
    return hmac.new(key.encode(), body.encode(), hashlib.sha256).hexdigest()
