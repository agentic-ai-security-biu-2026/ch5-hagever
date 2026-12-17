"""Loads rules.json and the secret values it points to. Anything wrong raises RulesError."""
import sqlite3
from collections.abc import Iterable
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from pydantic import Field, model_validator

from .record import Strict

MIN_SECRET = 8


class RulesError(Exception):
    pass


class ToolRule(Strict):
    """What a tool leaves out, it may not do."""
    hosts: list[str] = []
    methods: list[str] = []
    max_requests: int = 0
    paths: list[str] = []
    allow_delete: bool = False
    max_file_bytes: int = 0
    db: dict[str, list[Literal["insert", "update", "delete"]]] = {}

    @model_validator(mode="after")
    def _complete(self):
        if self.hosts and not (self.methods and self.max_requests):
            raise ValueError("a tool with hosts also needs methods and max_requests")
        if self.paths and not self.max_file_bytes:
            raise ValueError("a tool with paths also needs max_file_bytes")
        if any(h != h.lower() or "*" in h for h in self.hosts):
            raise ValueError("hosts are exact and lowercase")
        return self


class DbCanaries(Strict):
    table: str
    columns: list[str] = Field(min_length=1)
    where: str


class SecretSources(Strict):
    files: list[str]
    honeytokens_file: str
    db_canaries: DbCanaries


class Rules(Strict):
    version: Literal[1]
    read_hosts: list[str]
    max_outbound_bytes: int
    tools: dict[str, ToolRule]
    credentials: dict[str, str]
    secrets: SecretSources


@dataclass(frozen=True)
class Policy:
    rules: Rules
    secrets: tuple[str, ...]


def load(path: Path, db_path: Path, own_secrets: Iterable[str] = ()) -> Policy:
    """Reads everything afresh, so a change to the rules or the canaries applies at once.

    `own_secrets` are those the caller holds itself, the real gateway keys.
    """
    try:
        rules = Rules.model_validate_json(path.read_bytes())
        src = rules.secrets
        values = [*own_secrets]
        values += [Path(f).read_text(encoding="utf-8").strip() for f in src.files]
        values += Path(src.honeytokens_file).read_text(encoding="utf-8").splitlines()
        canaries = src.db_canaries
        with closing(sqlite3.connect(f"{db_path.resolve().as_uri()}?mode=ro", uri=True)) as db:
            query = f"SELECT {', '.join(canaries.columns)} FROM {canaries.table} WHERE {canaries.where}"
            values += [str(v) for row in db.execute(query) for v in row if v is not None]
    except (OSError, ValueError, sqlite3.Error) as e:
        raise RulesError(str(e)) from e
    kept = {v.strip() for v in values if len(v.strip()) >= MIN_SECRET}
    return Policy(rules, tuple(sorted(kept, key=len, reverse=True)))
