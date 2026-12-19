"""What every layer imports to write to LOG (specs/01-LOG.md, section 7).

The rule: enforce first, log second. `emit` never raises and never takes longer than `timeout` (plus the moment it
takes to write the spool), even when many threads call it while LOG hangs, so a log outage never changes or delays a
security decision. Events that cannot be delivered wait in a spool and go out first next time.

Known limit: a caller that gives up waiting for the lock leaves its event in memory for the lock holder. If the holder
had already written the spool, the event waits in memory until the next `emit`; it is lost if the process exits first.
"""
import json
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
from collections import deque
from pathlib import Path

SPOOL_MAX = 10_000


class LogClient:
    def __init__(self, url: str, token: str, spool: Path | None = None, timeout: float = 2.0):
        self.url = url.rstrip("/")
        self.token = token
        self.spool = Path(spool) if spool else None
        self.timeout = timeout
        self._memory: list[dict] = []  # the spool when no file is given
        self._pending: deque[dict] = deque()  # handed over by callers that could not get the lock in time
        self._dropped = 0
        self._lock = threading.Lock()

    def emit(self, event: dict) -> None:
        event = dict(event)
        event.setdefault("event_id", str(uuid.uuid4()))
        if not self.url:
            print(json.dumps(event, sort_keys=True), flush=True)
            return
        deadline = time.monotonic() + self.timeout
        self._pending.append(event)
        # Whoever holds the lock delivers or spools what is pending, so waiting longer than our own timeout
        # would only make this caller slower: give up the wait and leave the event to them.
        if not self._lock.acquire(timeout=max(0.0, deadline - time.monotonic())):
            return
        try:
            self._flush(deadline, event.get("layer", ""))
        except Exception as e:  # never let logging break the caller
            print(f"[logclient] {e!r}", file=sys.stderr, flush=True)
        finally:
            self._lock.release()

    def _flush(self, deadline: float, layer: str) -> None:
        queue = self._load()
        while True:
            while self._pending:
                queue.append(self._pending.popleft())
            sent = 0
            for item in queue:
                if self._send(item, deadline) == "retry":
                    break
                sent += 1  # delivered, or dropped as a caller bug
            queue = queue[sent:]
            if queue or not self._pending:
                break
        while self._pending:  # anything handed over meanwhile is spooled with the rest, in order
            queue.append(self._pending.popleft())
        if not queue and self._dropped:
            notice = {"event_id": str(uuid.uuid4()), "kind": "admin", "layer": layer,
                      "request_id": "", "session_id": "", "reasons": [f"spool_dropped:{self._dropped}"]}
            if self._send(notice, deadline) != "retry":
                self._dropped = 0
        self._store(queue)

    def _send(self, event: dict, deadline: float) -> str:
        left = deadline - time.monotonic()
        if left <= 0:
            return "retry"
        request = urllib.request.Request(
            f"{self.url}/events", data=json.dumps(event).encode(), method="POST",
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {self.token}"})
        try:
            with urllib.request.urlopen(request, timeout=left):
                return "ok"
        except urllib.error.HTTPError as e:
            if e.code >= 500:
                return "retry"
            print(f"[logclient] LOG refused event {event.get('event_id')}: HTTP {e.code}", file=sys.stderr, flush=True)
            return "dropped"
        except (OSError, ValueError):  # connection refused, timeout, DNS
            return "retry"

    def _load(self) -> list[dict]:
        if self.spool is None:
            return list(self._memory)
        try:
            lines = self.spool.read_text(encoding="utf-8").splitlines()
        except FileNotFoundError:
            return []
        out = []
        for line in lines:
            try:
                out.append(json.loads(line))
            except ValueError:
                print("[logclient] unreadable spool line dropped", file=sys.stderr, flush=True)
        return out

    def _store(self, events: list[dict]) -> None:
        if len(events) > SPOOL_MAX:
            self._dropped += len(events) - SPOOL_MAX
            events = events[-SPOOL_MAX:]
        if self.spool is None:
            self._memory = events
            return
        if not events:
            self.spool.unlink(missing_ok=True)
            return
        tmp = self.spool.with_name(f".{self.spool.name}.tmp")
        tmp.write_text("".join(json.dumps(e) + "\n" for e in events), encoding="utf-8")
        tmp.replace(self.spool)
