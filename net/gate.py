"""What the proxy does around decide(), without mitmproxy: the switch, the rules read afresh, the LOG event.

Enforce first, log second: the addon acts on `check()` before it calls `report()`.
"""
import json
import re
import socket
import time
import uuid

from layerkit.logclient import LogClient
from layerkit.switches import is_off

from .policy import REQUEST_HEADER, Decision, RateCounter, Request, RulesError, decide, load

REQUEST_ID = re.compile(r"[A-Za-z0-9._:-]{1,64}")


def resolve(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return list(dict.fromkeys(info[4][0] for info in infos))


class Gate:
    def __init__(self, env, log: LogClient | None = None, resolver=resolve, clock=time.time):
        self.env, self.resolve, self.clock = env, resolver, clock
        self.rules_path = env.get("RULES_PATH", "/rules/rules.json")
        self.state_dir = env.get("LAYER_STATE_DIR", "/layers")
        self.rate = RateCounter()
        self.log = log or LogClient(env.get("LOG_URL", ""), env.get("LOG_TOKEN", ""))
        load(self.rules_path, env)  # raises RulesError: net-proxy refuses to start on broken rules

    def check(self, req: Request) -> Decision:
        try:
            policy = load(self.rules_path, self.env)  # with NET off too: it names world's address
        except RulesError:
            policy = None  # decide() fails closed
        return decide(req, policy, off=is_off("NET", self.state_dir), resolve=self.resolve, rate=self.rate,
                      now=self.clock())

    def report(self, req: Request, decision: Decision) -> None:
        self.log.emit(event(req, decision))


def event(req: Request, decision: Decision) -> dict:
    """One decision event as writer NET. The URL has no query string, which may hold the data being smuggled."""
    given = next((v for k, v in req.headers if k.lower() == REQUEST_HEADER), "")
    target = f"https://{req.host}:{req.port}" if req.connect else \
        f"http://{req.host}{'' if req.port == 80 else f':{req.port}'}{req.path.partition('?')[0]}"
    return {"kind": "decision", "layer": "NET",
            "request_id": given if REQUEST_ID.fullmatch(given) else f"net-{uuid.uuid4()}",
            "session_id": "-",  # NET sees no session; LOG needs one on a decision
            "tool": "", "verdict": decision.verdict, "reasons": [decision.reason] if decision.reason else [],
            "touched": [{"kind": "url", "id": target[:2000], "how": "target"}],
            "extra": {"client": decision.client or req.client, "method": req.method, "port": req.port,
                      "bytes": len(req.body)}}


def blocked_body(req: Request, decision: Decision) -> bytes:
    return json.dumps({"blocked_by": "NET", "reason": decision.reason, "host": req.host}).encode()
