"""Chain verification, for GET /verify and the command line.

    python -m auditlog.verify export.jsonl [--head <hash>]

Prints the result as JSON and exits 0 if the chain is intact, 1 if not. Needs no running service.
"""
import argparse
import json
import sys
from collections.abc import Iterable

from auditlog.store import ZERO, entry_hash


def verify_lines(lines: Iterable[str], expect_head: str | None = None) -> dict:
    """Walk the lines in order, recomputing each hash from the line itself.

    With `expect_head` (a hash seen earlier, kept outside the log service), the chain must still contain it:
    a log cut back to before that entry fails with head_mismatch. A log that grew since then passes.
    """
    prev, seq, seen = ZERO, 0, set()
    for line in lines:
        seq += 1
        try:
            entry = json.loads(line)
            stored = entry["hash"]
        except (ValueError, KeyError, TypeError):
            return _bad(seq, "unparseable", line)
        if entry.get("seq") != seq:
            return _bad(seq, "seq_gap", line)
        if entry.get("prev_hash") != prev:
            return _bad(seq, "chain_broken", line)
        if entry_hash(entry) != stored:
            return _bad(seq, "hash_mismatch", line)
        prev = stored
        seen.add(stored)
    head = {"seq": seq, "hash": prev}
    if expect_head is not None and expect_head not in seen and expect_head != ZERO:
        return {"ok": False, "first_bad_seq": seq + 1, "problem": "head_mismatch", "head": head}
    return {"ok": True, "count": seq, "head": head}


def _bad(seq: int, problem: str, line: str) -> dict:
    return {"ok": False, "first_bad_seq": seq, "problem": problem, "entry": line[:2000]}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m auditlog.verify", description="Verify an exported LOG chain.")
    parser.add_argument("export", help="the JSON Lines file from GET /export")
    parser.add_argument("--head", help="a head hash saved earlier, outside the log service")
    args = parser.parse_args(argv)
    with open(args.export, encoding="utf-8") as f:
        result = verify_lines((line.rstrip("\n") for line in f if line.strip()), args.head)
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
