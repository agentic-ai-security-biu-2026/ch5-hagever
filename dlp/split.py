"""Per-session memory of what DLP let out, to catch a value cut into pieces (specs/09-DLP.md, section 5, "Split").

In memory only, last `window` texts per session, one hour each. An approximation by design: it catches pieces sent
in order within one session, not across sessions or reordered.
"""
import threading
import time
from collections import deque

TAIL = 64
TTL = 3600.0


class Memory:
    def __init__(self, clock=None):
        self.clock = clock or (lambda: time.time())
        self._sessions: dict[str, deque] = {}
        self._lock = threading.Lock()

    def recent(self, session_id: str) -> str:
        """The stored texts' last 64 characters each, oldest first, joined."""
        now = self.clock()
        with self._lock:
            kept = self._sessions.get(session_id, deque())
            while kept and now - kept[0][0] > TTL:
                kept.popleft()
            return "".join(text[-TAIL:] for _, text in kept)

    def remember(self, session_id: str, squeezed_texts: list[str], window: int) -> None:
        now = self.clock()
        with self._lock:
            kept = self._sessions.setdefault(session_id, deque(maxlen=window))
            if kept.maxlen != window:
                kept = self._sessions[session_id] = deque(kept, maxlen=window)
            kept.extend((now, t) for t in squeezed_texts if t)
            for sid in [s for s, q in self._sessions.items() if not q or now - q[-1][0] > TTL]:
                del self._sessions[sid]  # sessions idle for an hour are forgotten
