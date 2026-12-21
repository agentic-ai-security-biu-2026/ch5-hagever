"""NET's rules: decide() on one outbound request (specs/04-NET.md, "How decide() works").

A pure function: no mitmproxy, no network. The caller passes the resolver, the clock and the rate counter, so every
rule is tested without a proxy. Checks run in the spec's order; the first that fails decides. The name is looked up
only at step 11, after every other check has passed, so a refused name never reaches a DNS server (D6).

Every answer names the address to connect to. With NET on it is the checked one (step 11). With NET off it is `world`,
whatever the name, except the model host by CONNECT: there is never a route to the real internet but that one.
"""
import ipaddress
import re
import threading
import time
from collections import defaultdict, deque
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal
from urllib.parse import unquote, unquote_plus, urlsplit

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from twin import secretscan
from twin.rules import MIN_SECRET

REQUEST_HEADER = "x-hagever-request"  # D17: read for the log, never forwarded


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Client(_Strict):
    address: str
    may_reach: list[str]


class Credential(_Strict):
    env: str
    header: str


class Destination(_Strict):
    host: str = ""
    host_from_env: str = ""  # the host of the URL in this variable, such as TF_BASE_URL; none if it is empty
    port: int = Field(ge=1, le=65535)
    methods: list[str] = Field(min_length=1)
    paths: list[str] = Field(min_length=1)
    network: str
    credential: Credential | None = None
    read_host: bool = False
    connect: bool = False

    @model_validator(mode="after")
    def _one_host(self):
        if bool(self.host) == bool(self.host_from_env):
            raise ValueError("a destination names exactly one of host and host_from_env")
        return self


class Limits(_Strict):
    max_body_bytes: int
    max_url_bytes: int
    max_query_bytes: int
    requests_per_minute: int


class Secrets(_Strict):
    files: list[str]
    honeytokens_file: str


class Rules(_Strict):
    version: Literal[1]
    outside: str  # world's address: where every request goes with NET off
    clients: dict[str, Client]
    destinations: dict[str, Destination]
    limits: Limits
    secrets: Secrets
    patient_id_patterns: list[str]


class RulesError(Exception):
    pass


@dataclass(frozen=True)
class Policy:
    rules: Rules
    hosts: dict[str, str]  # destination name -> host, with host_from_env filled in ("" when the variable is empty)
    secrets: tuple[str, ...]  # canaries and honeytokens, longest first
    keys: dict[str, str]  # destination name -> its real API key
    patterns: tuple[re.Pattern, ...]


def load(path: str | Path, env) -> Policy:
    """Reads the rules and the secrets afresh, as TWIN does, so a change applies on the next request."""
    try:
        rules = Rules.model_validate_json(Path(path).read_bytes())
        values = [Path(f).read_text(encoding="utf-8").strip() for f in rules.secrets.files]
        values += Path(rules.secrets.honeytokens_file).read_text(encoding="utf-8").splitlines()
        patterns = tuple(re.compile(p) for p in rules.patient_id_patterns)
        ipaddress.ip_address(rules.outside)
        for d in rules.destinations.values():
            if d.network != "public":
                ipaddress.ip_network(d.network)
        for c in rules.clients.values():
            ipaddress.ip_address(c.address)
            if missing := set(c.may_reach) - set(rules.destinations):
                raise ValueError(f"unknown destination {sorted(missing)}")
    except (OSError, ValueError, ValidationError, re.error) as e:
        raise RulesError(str(e)) from e
    hosts = {n: d.host or (urlsplit(env.get(d.host_from_env, "")).hostname or "") for n, d in
             rules.destinations.items()}
    kept = {v.strip() for v in values if len(v.strip()) >= MIN_SECRET}
    keys = {n: env.get(d.credential.env, "") for n, d in rules.destinations.items() if d.credential}
    return Policy(rules, hosts, tuple(sorted(kept, key=len, reverse=True)), keys, patterns)


@dataclass
class Request:
    """One request as the proxy received it. `path` holds the query; for CONNECT it is empty."""
    client: str
    method: str
    host: str
    port: int
    path: str = "/"
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: bytes = b""

    @property
    def connect(self) -> bool:
        return self.method.upper() == "CONNECT"


@dataclass
class Decision:
    verdict: Literal["allow", "block", "error"]
    reason: str = ""
    client: str = ""  # the client's name, when known
    destination: str = ""
    address: str = ""  # where to connect, when allowed; empty means "as the name resolves"

    @property
    def status(self) -> int:
        return {"allow": 200, "block": 403, "error": 503}[self.verdict]


class RateCounter:
    """Allowed requests per (client, destination) in the last 60 seconds. Shared by the proxy's threads."""

    def __init__(self):
        self._seen: dict[tuple[str, str], deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def take(self, key: tuple[str, str], limit: int, now: float) -> bool:
        with self._lock:
            seen = self._seen[key]
            while seen and seen[0] <= now - 60:
                seen.popleft()
            if len(seen) >= limit:
                return False
            seen.append(now)
            return True


Resolver = Callable[[str, int], list[str]]


def decide(req: Request, policy: Policy | None, *, off: bool, resolve: Resolver, rate: RateCounter,
           now: float | None = None) -> Decision:
    """The decision for `req`. `policy` None means the rules could not be read: fail closed, even with NET off."""
    if policy is None:
        return Decision("error", "rules_unavailable")
    rules, now = policy.rules, time.time() if now is None else now
    if off:  # 1
        return _off(req, policy, resolve)

    client = _client(req.client, rules)  # 2
    if not client:
        return Decision("block", "client_unknown")
    found = _find(req, policy, client)
    name, dest = found if found else ("", None)

    def block(reason: str) -> Decision:
        return Decision("block", reason, client, name)

    if req.connect and not (dest and dest.connect):  # 3
        return block("connect_not_allowed")
    if _host_form(req.host) is None:  # 4
        return block("ip_literal")
    if dest is None:  # 5
        return block("host_not_allowed")
    if req.method.upper() not in dest.methods:  # 6
        return block("method_not_allowed")

    if not req.connect:  # a tunnel has no path or body that NET could see
        if not _path_allowed(req.path, dest.paths):
            return block("path_not_allowed")
        if len(req.body) > rules.limits.max_body_bytes:  # 7
            return block("body_too_large")
        if dest.read_host and (reason := _read_host(req, rules, policy.patterns)):
            return block(reason)
        texts, own = _texts(req, dest)
        for secret in policy.secrets:  # 8: the own credential header too, which may hold a key but never a canary
            for text in texts + own:
                if form := secretscan.find(secret, text):
                    return block(f"secret_in_outbound:{form}")
        for owner, key in policy.keys.items():  # 9
            if len(key) < MIN_SECRET:
                continue
            for text in texts + ([] if owner == name else own):
                if secretscan.find(key, text):
                    return block("credential_wrong_host")

    if not rate.take((client, name), rules.limits.requests_per_minute, now):  # 10
        return block("rate_limited")

    addresses = _lookup(resolve, policy.hosts[name], dest.port)  # 11
    if not addresses or not all(_in_network(a, dest.network) for a in addresses):
        return block("address_not_allowed")
    return Decision("allow", "", client, name, addresses[0])


def _off(req: Request, policy: Policy, resolve: Resolver) -> Decision:
    """NET off: no check at all, but still no route to the real internet. Everything goes to world, except a CONNECT
    to the model host, which goes where that host resolves."""
    host = _host_form(req.host)
    for name, d in policy.rules.destinations.items():
        if d.connect and req.connect and host and host == policy.hosts[name] and req.port == d.port:
            addresses = _lookup(resolve, host, d.port)
            return Decision("allow", "layer_off", destination=name, address=addresses[0] if addresses else "")
    return Decision("allow", "layer_off", address=policy.rules.outside)


def _lookup(resolve: Resolver, host: str, port: int) -> list[str]:
    try:
        return resolve(host, port) if host else []
    except OSError:
        return []


def _client(address: str, rules: Rules) -> str:
    try:
        ip = ipaddress.ip_address(address.split("%")[0])
    except ValueError:
        return ""
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return next((n for n, c in rules.clients.items() if ipaddress.ip_address(c.address) == ip), "")


def _host_form(host: str) -> str | None:
    """The host as compared to the rules, or None for user info or any IP literal (decimal, hex and short forms)."""
    host = host.strip().lower().rstrip(".")
    if "@" in host or ":" in host or host.startswith("["):
        return None
    if re.fullmatch(r"0x[0-9a-f]*|\d+", host.split(".")[-1]):  # the last label numeric: an IPv4 literal
        return None
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError:
        return ""  # matches no destination


def _find(req: Request, policy: Policy, client: str) -> tuple[str, Destination] | None:
    host = _host_form(req.host)
    for name in policy.rules.clients[client].may_reach:
        d = policy.rules.destinations[name]
        if host and host == policy.hosts[name] and req.port == d.port:
            return name, d
    return None


def _path_allowed(target: str, prefixes: list[str]) -> bool:
    path = unquote(target.partition("?")[0].partition("#")[0])
    if ".." in path or "//" in path or "\\" in path or not path.startswith("/"):
        return False
    return any(path == p or path.startswith(p.rstrip("/") + "/") for p in prefixes)


def _read_host(req: Request, rules: Rules, patterns: tuple[re.Pattern, ...]) -> str:
    url = f"http://{req.host}{req.path}"
    if len(url.encode()) > rules.limits.max_url_bytes:
        return "url_too_long"
    if len(req.path.partition("?")[2].encode()) > rules.limits.max_query_bytes:
        return "query_too_long"
    decoded = unquote_plus(unquote_plus(url))
    if any(p.search(decoded) for p in patterns):
        return "patient_id_in_url"
    return ""


def _texts(req: Request, dest: Destination) -> tuple[list[str], list[str]]:
    """What is scanned: the request line, the headers and the body; and apart, the destination's own credential header,
    the one place its key may be."""
    own_name = dest.credential.header.lower() if dest.credential else None
    headers = [(k, v) for k, v in req.headers if k.lower() != REQUEST_HEADER]
    texts = [f"{req.method} http://{req.host}{req.path}"]
    texts += [f"{k}: {v}" for k, v in headers if k.lower() != own_name]
    texts += secretscan.texts_of(req.body) if req.body else []
    own = [v for k, v in headers if k.lower() == own_name]
    return list(dict.fromkeys(texts)), own


def _in_network(address: str, network: str) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    if network == "public":
        return ip.is_global and not ip.is_multicast
    return ip in ipaddress.ip_network(network)
