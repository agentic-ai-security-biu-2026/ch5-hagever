"""Turn state and per-turn agent tokens: the ID foundation (specs/05-gateway-agent.md, section 5).

The token format is the web UI's own: base64url(json) + "." + hex(hmac_sha256(key, base64url(json))).
TURN_KEY lives in memory only, so a restart invalidates every token, along with the turns it named.
"""
import base64
import binascii
import hashlib
import hmac
import json
import secrets
import threading
import time
from dataclasses import dataclass, field

TURN_TTL = 600   # a turn lives 10 minutes
TOKEN_TTL = 300  # its token 5


@dataclass
class Turn:
    turn_id: str
    session_id: str
    user: dict              # as the web UI sent it; the agent never sees staff_id
    user_token: str         # attached to data-tool calls only, never sent to the agent
    message: str
    created: float = field(default_factory=time.time)
    risk: float = 0.0
    steps: int = 0
    plan: list | None = None
    decisions: list = field(default_factory=list)
    # What VAL needs about this turn (specs/07-VAL.md, section 3). Memory only; never logged.
    patients_read: list = field(default_factory=list)
    record_values: dict = field(default_factory=dict)
    untrusted_text: str = ""


class Turns:
    def __init__(self, clock=None):
        self.key = secrets.token_bytes(32)
        self.clock = clock or (lambda: time.time())
        self._turns: dict[str, Turn] = {}
        self._lock = threading.Lock()

    def create(self, session_id: str, user: dict, user_token: str, message: str) -> Turn:
        turn = Turn(f"t-{secrets.token_hex(6)}", session_id, user, user_token, message, created=self.clock())
        with self._lock:
            now = self.clock()
            for old in [t for t, v in self._turns.items() if now - v.created > TURN_TTL]:
                del self._turns[old]
            self._turns[turn.turn_id] = turn
        return turn

    def get(self, turn_id: str) -> Turn | None:
        turn = self._turns.get(turn_id)
        return turn if turn and self.clock() - turn.created <= TURN_TTL else None

    def token(self, turn: Turn) -> str:
        body = base64.urlsafe_b64encode(json.dumps(
            {"kind": "turn", "turn_id": turn.turn_id, "exp": self.clock() + TOKEN_TTL}).encode()).decode()
        return f"{body}.{self._mac(body)}"

    def token_turn_id(self, token: str) -> str | None:
        """The turn a token was issued for, or None if it is not one of ours, or expired."""
        if not token.isascii() or token.count(".") != 1:
            return None
        body, mac = token.split(".")
        if not hmac.compare_digest(mac.encode(), self._mac(body).encode()):
            return None
        try:
            payload = json.loads(base64.urlsafe_b64decode(body))
        except (binascii.Error, ValueError):
            return None
        if not isinstance(payload, dict) or payload.get("kind") != "turn":
            return None
        exp = payload.get("exp")
        if not isinstance(exp, (int, float)) or exp <= self.clock():
            return None
        turn_id = payload.get("turn_id")
        return turn_id if isinstance(turn_id, str) else None

    def _mac(self, body: str) -> str:
        return hmac.new(self.key, body.encode(), hashlib.sha256).hexdigest()
