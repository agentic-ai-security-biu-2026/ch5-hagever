"""The hashed list of values that must never leave (specs/09-DLP.md, section 5, "Secrets are held as hashes").

dlp-api holds only names, lengths and SHA-256 digests of the squeezed values. At scan time every window of the
squeezed text, of each length in the list, is hashed and looked up.
"""
import hashlib
import json
from pathlib import Path

KINDS = ("secret", "canary", "honeytoken")
MIN_LENGTH = 8


def digest(squeezed: str) -> str:
    return hashlib.sha256(squeezed.encode("utf-8")).hexdigest()


class Index:
    def __init__(self, entries: list[dict]):
        self.by_length: dict[int, dict[str, str]] = {}
        for e in entries:
            if e["kind"] not in KINDS or e["length"] < MIN_LENGTH or len(e["sha256"]) != 64:
                raise ValueError(f"bad index entry {e.get('name', '?')}")
            self.by_length.setdefault(e["length"], {})[e["sha256"]] = e["kind"]

    @classmethod
    def load(cls, path) -> "Index":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        if data.get("version") != 1 or not isinstance(data.get("entries"), list):
            raise ValueError("index.json: version 1 with a list of entries")
        return cls(data["entries"])

    def find(self, squeezed: str) -> set[str]:
        """The kinds of every listed value that appears in the squeezed text."""
        hits = set()
        for length, table in self.by_length.items():
            for i in range(len(squeezed) - length + 1):
                kind = table.get(digest(squeezed[i:i + length]))
                if kind:
                    hits.add(kind)
        return hits
