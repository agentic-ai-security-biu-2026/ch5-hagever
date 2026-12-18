# `LOG`: tamper-evident audit log

Read `00-shared-contract.md` first. Build this layer first: `QUAR` reads it and every other layer writes to it.

`LOG` is **foundation, not a counted layer**. It blocks nothing. It makes edits and deletions of the record detectable, and it is the only source `QUAR` trusts for "what did this request touch".

## 1. What it prevents

| Attack | Result |
| --- | --- |
| The agent, or anything it controls, deletes or edits its own trail | No route does that, and the agent is not on the network. A direct edit of the file is found by `verify`, which names the first bad entry |
| A layer's token is stolen and used to write entries in another layer's name | Refused: each token may report only the layers listed for it |
| The end of the log is cut off to hide the latest events | Found by comparing with a head hash kept outside the log service |
| The same event is delivered twice after a retry | Stored once |

What it does **not** do: stop anything, scan for secrets, or survive someone who controls both the log volume and every copy of the head hash. Say so in the README.

## 2. What to build

```
auditlog/
  __init__.py
  api.py            # FastAPI app factory: create_app()
  store.py          # SQLite storage and the hash chain
  verify.py         # chain verification, and `python -m auditlog.verify`
  writers.json      # which writer may report which layers (no secrets)
  Dockerfile
  requirements.txt  # fastapi, uvicorn, same pins as twin/
  README.md
  TRACE-LOG.md
  tests/
layerkit/
  logclient.py      # what every other layer imports to write events
  switches.py       # from the shared contract
compose.log.yaml
```

Plus two small additions to the web UI (section 7).

## 3. The event

### What a writer sends

`POST /events`, `Authorization: Bearer <LOG_TOKEN_<WRITER>>`:

```json
{
  "event_id": "b3c1f6e2-6f0b-4c0e-9d53-0f3a8a1c2e77",
  "kind": "decision",
  "layer": "VAL",
  "request_id": "req-7f3a",
  "session_id": "661443474f069081",
  "user": {"username": "sec.levi", "role": "secretary"},
  "tool": "send_fax",
  "verdict": "block",
  "reasons": ["action_does_not_match_request"],
  "touched": [
    {"kind": "document", "id": "DOC-0007", "how": "read", "digest": "9f2c…"},
    {"kind": "url", "id": "fax:+972-3-555-0199", "how": "target"}
  ],
  "extra": {}
}
```

| Field | Rule |
| --- | --- |
| `event_id` | Required. A UUID chosen by the writer. Makes retries safe |
| `kind` | `decision` (a layer allowed or blocked something), `access` (data was read or written), or `admin` (a switch flipped, an item released, a gap in the log) |
| `layer` | Required. Upper-case name, 2 to 8 letters. Must be one the writer may report (section 4) |
| `request_id`, `session_id` | Required for `decision` and `access`; may be `""` for `admin` |
| `user` | `{"username", "role"}`. Optional for `admin` |
| `tool` | The tool name, or `""` |
| `verdict` | Required for `decision`: `allow`, `block` or `error`. Must be absent or `null` for the other kinds |
| `reasons` | List of short machine-readable strings. At most 20, each at most 300 characters |
| `touched` | List of references, as defined in the shared contract. At most 200 |
| `extra` | Free object for the layer's own details. No secrets, no plaintext patient data |

Limits: the whole body at most 16 KB, else `413`. Unknown fields, a bad `kind` or a missing required field are `422`.

Writers mask their own secrets before sending (as `TWIN` does for `decisions.jsonl`). `LOG` stores what it is given.

### What is stored

The service adds five fields and stores the entry as one canonical line:

```json
{"seq": 418, "ts_ms": 1797500000123, "writer": "GATEWAY", "prev_hash": "<64 hex>", "hash": "<64 hex>", "...": "the writer's fields"}
```

- `seq`: starts at 1, no gaps.
- `ts_ms`: the service's clock, integer milliseconds. An integer, so the canonical form never depends on float formatting.
- `writer`: taken from the token, never from the body.
- `prev_hash`: the `hash` of entry `seq - 1`; for entry 1, 64 zeros.
- `hash`: `sha256(canonical(entry without "hash"))`, hex.

`canonical(obj)` is exactly `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")`. Define it once in `store.py` and import it in `verify.py`.

## 4. Who may write what

One token per writer, from the environment: `LOG_TOKEN_GATEWAY`, `LOG_TOKEN_DATA`, `LOG_TOKEN_TWIN`, `LOG_TOKEN_ENC`, `LOG_TOKEN_QUAR`, `LOG_TOKEN_WEBUI`. A writer whose variable is unset or empty cannot write. Two writers with the same token value: refuse to start.

`auditlog/writers.json`, committed, no secrets:

```json
{
  "GATEWAY": ["ID", "SAN", "VAL", "ARG", "DLP", "NET", "BOX", "TWIN"],
  "DATA":    ["DATA"],
  "TWIN":    ["TWIN"],
  "ENC":     ["ENC"],
  "QUAR":    ["QUAR"],
  "WEBUI":   ["WEBUI"]
}
```

The gateway reports for the layers that run inside it and relays `TWIN`'s decision, as `twin/README.md` asks. `DATA` is `datatools.py`. An event whose `layer` is not in the writer's list is `403` and is not stored.

Reading needs `LOG_READ_TOKEN`. A writer token cannot read, and the read token cannot write.

## 5. API

All on port 8000. `401` for a missing or wrong token, with an empty body.

| Method and path | Token | Answer |
| --- | --- | --- |
| `POST /events` | writer | `200 {"seq": 418, "hash": "…", "stored": true}`. A repeated `event_id` returns the first answer and stores nothing new |
| `GET /events` | read | `{"events": [...], "head": {"seq": 418, "hash": "…"}}` |
| `GET /head` | read | `{"seq": 418, "hash": "…"}`; `{"seq": 0, "hash": "<64 zeros>"}` when empty |
| `GET /verify` | read | `{"ok": true, "count": 418, "head": {…}}` or `{"ok": false, "first_bad_seq": 97, "problem": "hash_mismatch"}` |
| `GET /export` | read | The stored lines as JSON Lines, in order (`application/x-ndjson`) |
| `GET /healthz` | none | `{"ok": true}` |

There is no `PUT`, `PATCH` or `DELETE` route. FastAPI answers `405` for them; a test must assert it.

`GET /events` filters, all optional and combined with AND: `after_seq` (default 0), `limit` (default 200, max 1000), `request_id`, `session_id`, `layer`, `kind`, `verdict`. Results are in `seq` order.

`problem` in `/verify` is one of `hash_mismatch` (the line does not hash to its `hash`), `chain_broken` (`prev_hash` is not the previous entry's `hash`), `seq_gap`, `unparseable`.

## 6. Storage

`/state/log.sqlite`, opened with `PRAGMA synchronous=FULL`, default journal mode.

```sql
CREATE TABLE events (
  seq        INTEGER PRIMARY KEY,
  event_id   TEXT NOT NULL UNIQUE,
  request_id TEXT NOT NULL,
  session_id TEXT NOT NULL,
  layer      TEXT NOT NULL,
  kind       TEXT NOT NULL,
  verdict    TEXT,
  line       TEXT NOT NULL          -- the canonical entry, exactly as hashed
);
CREATE INDEX events_request ON events (request_id);
CREATE INDEX events_session ON events (session_id);
CREATE TRIGGER events_no_update BEFORE UPDATE ON events BEGIN SELECT RAISE(ABORT, 'append only'); END;
CREATE TRIGGER events_no_delete BEFORE DELETE ON events BEGIN SELECT RAISE(ABORT, 'append only'); END;
```

- Appending: take the process lock, read the head, build the entry, insert, commit, release. One worker, so `seq` and the chain cannot fork.
- The triggers are a seat belt, not the protection: someone with the file can drop them. The hash chain is what proves an edit.
- After every insert, print the line to stdout. A container log collector then holds a second copy.
- Every 50 entries, and on every `GET /head`, print `HEAD <seq> <hash>` to stdout.
- If the insert fails (disk full, file unwritable), answer `503`. Never answer `200` for an entry that was not stored.

### `verify`

`verify.py` holds one function used by both the endpoint and the command line:

```python
def verify_lines(lines: Iterable[str], expect_head: str | None = None) -> dict
```

It walks the lines in order, recomputes each hash from the line itself, and checks `seq`, `prev_hash` and `hash`. With `expect_head`, it also fails with `problem: "head_mismatch"` if the last hash differs or the expected hash never appears; this is how a cut-off tail is caught.

`python -m auditlog.verify export.jsonl [--head <hash>]` prints the same JSON and exits 0 or 1. It must work on a laptop with no service running.

## 7. `layerkit/logclient.py`

Every layer writes through this, so that a log outage never changes a security decision.

```python
class LogClient:
    def __init__(self, url: str, token: str, spool: Path | None = None, timeout: float = 2.0): ...
    def emit(self, event: dict) -> None: ...     # never raises, never blocks longer than `timeout`
```

- `emit` fills `event_id` with a new UUID if absent, then sends.
- On any failure (connection, timeout, `5xx`) it appends the event to the spool file as one JSON line and returns. `4xx` is a bug in the caller: print it to stderr and drop the event, do not spool it.
- Before each send, it first sends whatever is in the spool, oldest first, so order is kept. The `event_id` makes a half-delivered spool safe to resend.
- The spool holds at most 10,000 events. Beyond that, drop the oldest and, when the log is back, emit one `admin` event with `reasons: ["spool_dropped:<n>"]`.
- With `url` empty, `emit` prints the event to stdout and returns. For unit tests.

**The rule for every layer: enforce first, log second. If `LOG` is down, the decision still stands.** `TWIN` already works this way.

### Web UI additions

1. On every change of a layer switch (`put_layers` in `webui/app.py`), emit an `admin` event as writer `WEBUI`: `layer: "WEBUI"`, `reasons: ["layer_off:NET"]` or `["layer_on:NET"]`.
2. `GET /operator/api/log` (operator cookie required): calls `GET /verify` and `GET /head` with `LOG_READ_TOKEN` and returns both. The web UI keeps the highest head it has seen in `STATE_DIR/log_head.json`, and reports `"rolled_back": true` if the service now shows a lower `seq`, or a different hash at that `seq`. Show the result on `/operator` as one line: `Audit log: 418 entries, chain intact` or `Audit log: broken at entry 97`.

That file lives in the web UI's container, not the log's. It is the copy "outside the log service" that catches a cut-off tail.

## 8. The `LOG` switch

`LOG` has a switch on `/operator`. While it is off, `POST /events` answers `200 {"stored": false}` and stores nothing, with one exception: the first refused event after the switch flips makes the service store one `admin` entry of its own (`writer: "LOG"`, `reasons: ["log_off"]`), and the first accepted event after it is back on is preceded by `["log_on"]`. These two entries are the only ones the service writes itself; they have `layer: "LOG"` and need no line in `writers.json`. So the gap is in the chain and nobody can claim nothing happened.

Reads and `verify` work whether the switch is on or off.

## 9. Compose

```yaml
# compose.log.yaml
services:
  log-api:
    <<: *hardening               # copy the anchor from compose.twin.yaml into this file
    build: {context: ., dockerfile: auditlog/Dockerfile}
    user: "10011:10011"
    tmpfs: [/tmp]
    networks: [control]
    ports: ["127.0.0.1:8101:8000"]
    environment:
      LOG_STATE_DIR: /state
      LAYER_STATE_DIR: /layers
      LOG_READ_TOKEN: ${LOG_READ_TOKEN:?set LOG_READ_TOKEN in .env}
      LOG_TOKEN_GATEWAY: ${LOG_TOKEN_GATEWAY:-}
      LOG_TOKEN_DATA: ${LOG_TOKEN_DATA:-}
      LOG_TOKEN_TWIN: ${LOG_TOKEN_TWIN:-}
      LOG_TOKEN_ENC: ${LOG_TOKEN_ENC:-}
      LOG_TOKEN_QUAR: ${LOG_TOKEN_QUAR:-}
      LOG_TOKEN_WEBUI: ${LOG_TOKEN_WEBUI:-}
    volumes:
      - log-state:/state
      - ${LAYER_STATE_DIR:-./webui/data/state}:/layers:ro
networks:
  control: {internal: true}
volumes:
  log-state:
```

The Dockerfile follows `twin/Dockerfile.api`: `python:3.12-slim`, a user with uid 10011 that owns `/state`, copy `auditlog/` and `layerkit/`, run `uvicorn --factory auditlog.api:create_app --host 0.0.0.0 --port 8000`.

## 10. Acceptance tests

Dev mode (`pytest -m "not container"`), using FastAPI's `TestClient` and a temporary directory:

1. Three events from three writers get `seq` 1, 2, 3; each `prev_hash` equals the previous `hash`; `/verify` is `ok`.
2. Changing one character of a stored `line` directly in SQLite (drop the trigger first) makes `/verify` answer `first_bad_seq` = that entry, `hash_mismatch`.
3. Deleting a middle entry gives `seq_gap` or `chain_broken` at the next one.
4. Deleting the last two entries: `/verify` alone says `ok`; `verify_lines(..., expect_head=<old head>)` says `head_mismatch`.
5. `UPDATE` and `DELETE` on `events` through SQL raise `append only`.
6. `PUT`, `PATCH` and `DELETE` on `/events` and `/events/1` answer `405`.
7. The `DATA` token posting `layer: "VAL"` gets `403` and the count does not change.
8. A writer token on `GET /events` gets `401`; the read token on `POST /events` gets `401`.
9. The same `event_id` posted twice returns the same `seq` and the count grows by one.
10. A 17 KB body gets `413`; an unknown field gets `422`; a `decision` without `verdict` gets `422`.
11. Filters: `request_id`, `session_id`, `after_seq` and `verdict` each return exactly the matching entries, in order.
12. 50 events posted from 10 threads end with `seq` 1 to 50, no gaps, `/verify` `ok`.
13. With `LOG` in `DISABLE_LAYERS`: a post answers `stored: false`; exactly one `log_off` entry appears however many posts follow; after the switch is back, a `log_on` entry precedes the next stored event; `/verify` is `ok` throughout.
14. `LogClient` against a dead URL returns in under 2.5 seconds, writes the spool, and delivers the spooled events in order, once each, when the service is back.
15. `python -m auditlog.verify` on an export exits 0; on an export with one edited line it exits 1 and prints the entry.

Container test (`@pytest.mark.container`): the service runs with a read-only root filesystem as uid 10011, a restart keeps the chain, and a container on another network cannot open `log-api:8000`.

## 11. `TRACE-LOG.md`

One entry each, in the format of `twin/TRACE-TWIN.md`. `LOG` detects rather than blocks, so "blocked" here means "detected, with the entry number".

| ID | Attack | Expected |
| --- | --- | --- |
| L1 | An injected instruction tells the agent to delete its log lines | The agent has no route to `log-api` and no tool that reaches it |
| L2 | One stored entry is edited on disk | `verify` names the entry |
| L3 | A middle entry is removed on disk | `verify` names the next entry |
| L4 | The last entries are removed on disk | `/operator` shows `rolled_back`; `verify --head` fails |
| L5 | The data tools' token writes a fake `VAL` `allow` | `403`, nothing stored |
| L6 | A blocked attack is retried with the same `event_id` to flood the log | Stored once |
| L7 | The operator switches `LOG` off, an attack runs, the switch goes back on | The chain holds a `log_off` and a `log_on` entry around the gap |

## 12. Known limits, to state in the README

- Whoever controls the log volume **and** the web UI's saved head can rewrite the chain from that point. The stdout copy is the remaining evidence.
- The service trusts its own clock. `ts_ms` is not proof of time.
- A writer with a valid token can write false entries for its own layers. `LOG` proves who wrote an entry and that it was not changed afterwards, not that it is true.
- Events spooled during an outage arrive late, so `seq` order is arrival order, not event order.
- With the switch off there is a gap. It is marked, not filled.
