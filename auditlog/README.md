# LOG: tamper-evident audit log

Foundation, not a counted layer. Every layer reports its decisions here; `QUAR` reads it to find what an attack
touched. It blocks nothing. It makes an edit, a deletion or a cut-off tail of the record **detectable**, and names the
first entry that is wrong. Spec: [`specs/01-LOG.md`](../specs/01-LOG.md).

## How it works

- Each entry carries `seq`, the service's `ts_ms`, the `writer` (taken from the token, never from the body),
  `prev_hash` (the previous entry's `hash`) and `hash` = SHA-256 of the canonical JSON of the entry without `hash`.
- One token per writer (`LOG_TOKEN_<WRITER>`), and [`writers.json`](writers.json) says which layers each writer may
  report. A token can report only its own layers (`403` otherwise). Reading needs `LOG_READ_TOKEN`; a writer token
  cannot read and the read token cannot write. Two tokens with the same value: the service refuses to start.
- There is no route that edits or deletes (`405`). SQLite triggers refuse `UPDATE` and `DELETE` too, but they are a
  seat belt: the hash chain is what proves an edit.
- Every stored line is also printed to stdout, and `HEAD <seq> <hash>` every 50 entries and on every `GET /head`, so
  the container's log collector holds a second copy.
- A repeated `event_id` is stored once and gets the first answer, so a writer may retry safely.

## Run

```bash
docker compose -f compose.log.yaml up -d --build        # or podman compose
```

Set `LOG_READ_TOKEN` and the `LOG_TOKEN_*` of every writer you run in `.env` (see `.env.example`). `log-api` is
only on the internal `control` network and **publishes no port**: Docker publishes none for a container whose only
network is internal. Services that use it join `control`.

## API (port 8000)

| Method and path | Token | Answer |
| --- | --- | --- |
| `POST /events` | writer | `{"seq", "hash", "stored": true}` |
| `GET /events` | read | `{"events": [...], "head": {...}}`; filters `after_seq`, `limit` (≤ 1000), `request_id`, `session_id`, `layer`, `kind`, `verdict` |
| `GET /head` | read | `{"seq", "hash"}` |
| `GET /verify` | read | `{"ok": true, "count", "head"}` or `{"ok": false, "first_bad_seq", "problem", "entry"}` |
| `GET /export` | read | JSON Lines, in order |
| `GET /healthz` | none | `{"ok": true}` |

`problem` is `hash_mismatch`, `chain_broken`, `seq_gap` or `unparseable` (and `head_mismatch` with a saved head).

### Verify an export offline

```bash
python -m auditlog.verify export.jsonl --head <hash saved earlier>
```

Prints the result as JSON, exits 0 or 1. `--head` catches a cut-off tail: the chain must still contain that hash.
A log that grew since the head was saved passes.

## Writing to it from a layer

```python
from layerkit.logclient import LogClient
log = LogClient(os.environ["LOG_URL"], os.environ["LOG_TOKEN_SAN"], spool=Path("/state/log-spool.jsonl"))
log.emit({"kind": "decision", "layer": "SAN", "request_id": rid, "session_id": sid, "verdict": "block", ...})
```

**Enforce first, log second.** `emit` never raises and returns within its timeout (2 s). Events that cannot be
delivered go to the spool and are sent first, in order, next time; a `4xx` is a bug in the caller and is printed and
dropped. The spool holds at most 10,000 events; when it overflowed, one `admin` event `spool_dropped:<n>` follows.
With `url` empty, `emit` prints the event (for unit tests only).

## No switch

`LOG` is not a defence layer, so it is not on `/operator` and reads no switch. It is the step every layer takes right
after it decides: enforce first, then record. Switching a counted layer off changes what that layer enforces, never
the record of it.

## Test

```bash
pytest auditlog/tests -m "not container"
pytest auditlog/tests -m container        # read-only as uid 10011, restart keeps the chain, other networks can't reach it
```

Results: [TRACE-LOG.md](TRACE-LOG.md).

## Known limits

- It detects, it does not stop. It does not scan for secrets.
- Whoever controls the log volume **and** every saved copy of the head hash (the web UI's `log_head.json`, the
  stdout copy) can rewrite the chain from that point.
- The service trusts its own clock: `ts_ms` is not proof of time.
- A writer with a valid token can write false entries for its own layers. `LOG` proves who wrote an entry and that
  it was not changed afterwards, not that it is true.
- Events spooled during an outage arrive late: `seq` order is arrival order, not event order.
- An outage of `log-api` delays entries (they wait in each layer's spool) rather than losing them, unless a spool
  overflows, which is itself logged.
- Not built yet (web UI, `specs/01-LOG.md` section 7): switch changes emitted as `admin` events by the web UI, and
  the `Audit log: N entries, chain intact` line on `/operator` with the saved head.
