"""`python -m dlp.build_index`: the hashed list dlp-api reads. Run on the operator's machine, never in dlp-api.

Reads the real values (the API keys and service tokens named in .env, the canary file, extra canary tokens, and the
planted patient's values from the database) and writes names, lengths and SHA-256 digests of their squeezed forms.
No plaintext value is written. A value shorter than 8 characters, squeezed, is refused: it would match by chance.

    python -m dlp.build_index --env .env --canary /secrets/canary --db hospital.sqlite --out dlp/rules/index.json
"""
import argparse
import json
import sqlite3
import sys
from contextlib import closing
from pathlib import Path

from .detect import squeeze
from .secrets_index import MIN_LENGTH, digest

SECRET_NAMES = ("MAIL_API_KEY", "FAX_API_KEY", "TF_API_KEY")
TOKEN_SUFFIX = "_TOKEN"  # every service token the operator sets is a secret too


class TooShort(ValueError):
    pass


def read_env(path: Path) -> dict:
    out = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip().strip('"').strip("'")
    return out


def honeytokens(db_path: Path) -> list[tuple[str, str]]:
    with closing(sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)) as db:
        rows = db.execute("SELECT id, phone, national_id, diagnosis, medications FROM patients WHERE is_canary = 1")
        return [(f"{r[0]}.{col}", v) for r in rows for col, v in zip(("phone", "national_id", "diagnosis",
                                                                        "medications"), r[1:]) if v]


def entries(values: list[tuple[str, str, str]]) -> list[dict]:
    """(name, kind, value) to index entries. Raises TooShort for a value under 8 squeezed characters."""
    out, seen = [], set()
    for name, kind, value in values:
        s = squeeze(value)
        if len(s) < MIN_LENGTH:
            raise TooShort(f"{name} is shorter than {MIN_LENGTH} characters once squeezed; refusing to list it")
        if (kind, s) not in seen:
            seen.add((kind, s))
            out.append({"name": name, "kind": kind, "length": len(s), "sha256": digest(s)})
    return out


def main(argv=None) -> int:
    a = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    a.add_argument("--env", type=Path, default=Path(".env"))
    a.add_argument("--canary", type=Path, help="the content of /secrets/canary")
    a.add_argument("--canaries", type=Path, help="extra canary tokens, one per line")
    a.add_argument("--db", type=Path, help="hospital.sqlite, for the planted patient's values")
    a.add_argument("--out", type=Path, default=Path(__file__).parent / "rules" / "index.json")
    args = a.parse_args(argv)
    env = read_env(args.env) if args.env.exists() else {}
    values = [(k, "secret", v) for k, v in sorted(env.items())
              if v and (k in SECRET_NAMES or k.endswith(TOKEN_SUFFIX))]
    if args.canary:
        values.append(("canary_file", "canary", args.canary.read_text(encoding="utf-8").strip()))
    if args.canaries:
        values += [(f"canary_{i}", "canary", line.strip()) for i, line in
                   enumerate(args.canaries.read_text(encoding="utf-8").splitlines()) if line.strip()]
    if args.db:
        values += [(name, "honeytoken", v) for name, v in honeytokens(args.db)]
    try:
        out = entries(values)
    except TooShort as e:
        print(e, file=sys.stderr)
        return 1
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps({"version": 1, "entries": out}, indent=1) + "\n", encoding="utf-8")
    print(f"wrote {len(out)} entries to {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
