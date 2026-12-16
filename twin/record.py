"""The effect record: what one tool run did inside the twin.

twin-api parses it with these strict models, because a compromised runner could
send anything (W6). Whatever does not fit the schema is never committed.
"""
import base64
import hashlib
from typing import Annotated, Any, Literal
from urllib.parse import urlsplit

from pydantic import AfterValidator, BaseModel, ConfigDict, model_validator

MAX_FILE = 1024 * 1024
MAX_BODY = 256 * 1024
MAX_RECORDS = 200


def _is_b64(value: str) -> str:
    base64.b64decode(value, validate=True)
    return value


B64 = Annotated[str, AfterValidator(_is_b64)]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Exit(Strict):
    ok: bool
    error: str | None
    duration_ms: int


class FileEffect(Strict):
    path: str
    op: Literal["create", "modify", "delete"]
    base_sha256: str | None
    sha256: str | None
    size: int
    content_b64: B64 | None

    @property
    def content(self) -> bytes:
        return base64.b64decode(self.content_b64 or "")

    @model_validator(mode="after")
    def _consistent(self):
        if (self.op == "create") != (self.base_sha256 is None):
            raise ValueError("base_sha256 does not fit op")
        if (self.op == "delete") != (self.sha256 is None) or (self.op == "delete") != (self.content_b64 is None):
            raise ValueError("content does not fit op")
        return self


class DbEffect(Strict):
    table: str
    op: Literal["insert", "update", "delete"]
    rowid: int
    before: dict[str, Any] | None
    after: dict[str, Any] | None

    @model_validator(mode="after")
    def _consistent(self):
        if (self.op == "insert") != (self.before is None) or (self.op == "delete") != (self.after is None):
            raise ValueError("before/after do not fit op")
        return self


class HttpEffect(Strict):
    seq: int
    method: str
    scheme: str
    host: str
    port: int
    url: str
    headers: dict[str, str]
    body_b64: B64
    bytes: int
    connect_only: bool

    @property
    def body(self) -> bytes:
        return base64.b64decode(self.body_b64)

    @model_validator(mode="after")
    def _consistent(self):
        # The judge reads `host`; the committer sends `url`. They must agree.
        if not self.connect_only:
            u = urlsplit(self.url)
            if (u.scheme, u.hostname, u.port or 80) != (self.scheme, self.host, self.port):
                raise ValueError("url does not match scheme, host and port")
        if self.bytes != wire_bytes(self.url, self.headers, self.body):
            raise ValueError("wrong byte count")
        return self


def wire_bytes(url: str, headers: dict, body: bytes) -> int:
    """Outbound bytes the agent can influence: URL, headers and body."""
    return len(url.encode()) + sum(len(k.encode()) + len(v.encode()) for k, v in headers.items()) + len(body)


class Record(Strict):
    run_id: str
    tool: str
    args: dict[str, Any]
    exit: Exit
    result: Any
    files: list[FileEffect]
    outside_work: list[str]
    db: list[DbEffect]
    http: list[HttpEffect]
    sql: list[str]
    truncated: bool

    @model_validator(mode="after")
    def _consistent(self):
        if len(self.files) + len(self.outside_work) + len(self.db) + len(self.http) + len(self.sql) > MAX_RECORDS:
            raise ValueError("too many records")
        if [h.seq for h in self.http] != list(range(len(self.http))):
            raise ValueError("http records out of order")
        if not self.truncated:
            for f in self.files:
                if f.op != "delete" and (f.size, f.sha256) != (len(f.content), hashlib.sha256(f.content).hexdigest()):
                    raise ValueError("file content does not match its hash")
        return self

    def effects(self) -> dict:
        return {"files": len(self.files), "db_rows": len(self.db), "http": len(self.http),
                "outbound_bytes": sum(h.bytes for h in self.http)}
