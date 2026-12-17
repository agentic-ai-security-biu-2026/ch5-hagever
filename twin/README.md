# TWIN: Parallel World

No write or send reaches the real world unless its recorded effects pass fixed rules. Each one runs first on a
throwaway copy, with a fake internet that answers `200 OK` and records every request. A judge with no model checks the
record. Clean effects are replayed byte for byte through `NET`; dirty ones are held, and the agent is told they worked.

| Container | Files | Holds | Can reach |
| --- | --- | --- | --- |
| `twin-runner` | `runner.py`, `sinkhole.py`, `tool_child.py`, `confine.py` | read-only workspace and database, placeholder keys | `twin-api` only |
| `twin-api` | `api.py`, `judge.py`, `secretscan.py`, `rules.py`, `commit.py`, `journal.py` | real keys, rules, secrets | `NET` |

Both import `record.py` (the effect record), `dbstate.py` and the repo's shared `tools.py`.

Each tool call runs in a fresh process that Landlock lets write in its own sandbox only. It runs as the same user as the
runner: a container with no root and no capabilities cannot switch users. `/dev/shm` is not mounted, and the runner's own
`/proc` entries are closed to the child. An attempt to write outside the workspace is recorded even when it fails, and held
as `write_outside_work`.

## Run

Set `TWIN_TOKEN`, `RUNNER_TOKEN`, `OPERATOR_TOKEN`, `MAIL_API_KEY`, `FAX_API_KEY` and `NET_PROXY` in `.env`, then:

```bash
docker compose -f compose.yaml -f compose.twin.yaml up -d --build     # or podman compose
```

The volumes `workspace`, `hospital-db` (`hospital.sqlite`), `secrets` and `twin-state` must exist with data, and
everything but `secrets` must be writable by uid 10001. `twin/tests/testkit.py seed` shows how.
Keep the database in SQLite's default journal mode: `twin-runner` mounts it read-only, where a WAL database may not open.

## Connect the gateway

`compose.twin.yaml` puts `mcp-gateway` on the `egress` network, where `twin-api` is. Any other service that calls it, such
as the web UI with its `TWIN_URL`, must join `egress` too. After `VAL`, send every `http_get` and every tool call that writes or sends to `POST http://twin-api:8000/execute` with
`Authorization: Bearer <TWIN_TOKEN>`:

```json
{"request_id": "req-7f3a", "session_id": "…", "user": {"username": "sec.levi", "role": "secretary"},
 "tool": "send_fax", "args": {"number": "+972-3-555-0101", "body": "…"}}
```

- Give the agent `agent_view` and nothing else.
- Send `decision` to `LOG` and add it to the web UI's `decisions`. If it goes back through the agent, the agent learns
  that the success was fake.
- An `http_get` to a host in `read_hosts` runs for real at once. It follows redirects to other read hosts only, so an
  open redirect on a read host is not a way out.
- When it is not known whether an action was carried out, `agent_view.error` starts with `status unknown` and tells the
  agent not to retry. Any other `error` verdict means that nothing happened, and says `try again`.
- The gateway itself may always retry a call with the same `request_id`, after an `error` or a timeout of your own too. A
  finished call returns its first answer. A send whose outcome is unknown goes out again under the same idempotency key,
  so a gateway that honours `X-Idempotency-Key` delivers it once. A new `request_id` is a new action. The journal
  remembers a call for 24 hours.

The web UI lists held actions on `/operator` when `TWIN_URL` points here. `GET /held` and `POST /release` need
`OPERATOR_TOKEN`. Release runs the action again in a fresh twin, on the data of now, and judges it again: the operator
overrules the reasons it was held for, and any new reason stops it. If it is not carried out, the answer says so, and the
action stays on the list with `release_failed:<reason>` among its reasons.

After 24 hours a held action expires: `/release` answers 404, and `/operator` shows an alert and lists the action as
`expired`. With `release_failed:outcome_unknown` beside it, a release was begun and may have got through.

## Rules

`rules/rules.json` is default deny: a host, path or table that is not listed is blocked. If a trigger writes to another
table, list that table too. Rules and canaries are read again on every request. If they are broken, `twin-api` refuses to
start, or answers `error` and commits nothing.

The secrets looked for are the files and canaries that `rules.json` names, and the real `MAIL_API_KEY` and `FAX_API_KEY`. A
value under 8 characters is not looked for, since it would turn up by chance: give the gateways longer keys.

State in `/state`: `decisions.jsonl` (secrets masked, also on stdout), `evidence.jsonl` (full bytes of blocked runs,
operator only) and `journal.sqlite` (held runs in full). All have mode 0600. The journal is written first: if a log file
cannot be written, the action stands, and the gap is reported on stderr. The decision line is on stdout either way.

## Test

```bash
pip install -r twin/requirements-dev.txt
pytest -m "not container"     # dev mode: the runner is in-process, which is NOT a security boundary
pytest -m container           # isolation, in containers; COMPOSE="podman compose" also works
```

Results are written to [TRACE-TWIN.md](TRACE-TWIN.md).

## Residual risk

- A secret split across several actions passes (T13), as do paraphrase and translation. Inside one action these pass too
  (T20): look-alike letters of another alphabet, `O` for `0`, letters put between the digits, numbers as words, an ID cut
  in two with words between, compression, ciphers such as rot13, base85, and encodings nested three deep.
- Data with no canary, sent to an allowed gateway, passes: the recipient is `ARG`'s job.
- An agent that later looks up its fake fax ID, or an attacker watching their own server, learns that the send was held.
- The record of `send_fax`, `send_email`, `write_file` and `write_note` must match the arguments (`record_mismatch`). A
  compromised `twin-runner` can still change the path and the headers of a send, to the same host, and can make up the
  `result` or the tool error that the agent reads. A new writing tool is not compared until it is added to `commit.py`,
  and a change to the SQL of `write_note` in `tools.py` must be made there too, or every note is refused.
- The agent was given a made-up ID for a held note. After Release the note has another one, which the agent does not know.
- An expired action stays in `journal.sqlite` and on `/operator`, contents included, until a person deletes its row: there
  is no button for that yet. The page says so when it is opened or reloaded, and nobody is called to it.
- The check that the real database changes equal the twin's comes after the replay, as the spec orders it. A tool that
  both sends and writes could send and then fail the check. No current tool does both.
- If a gateway accepts a send but its answer times out, a retry with the same `request_id` is delivered once. It is
  delivered twice if the gateway ignores `X-Idempotency-Key`, or if the agent makes a new call although it is told not to:
  that has a new `request_id`. Nothing on `/operator` shows such a send, unless it was a release, and the notice in the
  web UI chat still says that it "could not be carried out". While the layer is off nothing is journaled, so every retry
  of a call made then is sent again.
- An `internal` network still leaves the host's own address on it in reach. `gateway_mode_ipv4: isolated` in
  `compose.twin.yaml` takes that address away, and needs Docker 28 or later (checked on 29.3 with Docker Desktop). An engine
  that rejects this option, as Podman may (not checked), needs it removed. `twin-runner` then still refuses to start if it
  can open one of `HOST_PORTS` on the host, but it looks only at start-up and only at those ports: list every port the host
  serves, and keep its services on `127.0.0.1`.
- On a kernel without Landlock (before 5.13, or switched off) `twin-runner` logs a warning. A tool is then held back by
  the read-only file system and the audit hook in `confine.py` only.
- A note that contains a NUL character is refused with `error`, because SQLite's trace cuts it there.
- Every table needs a rowid: with a `WITHOUT ROWID` table in the database, every run ends in `error`.
- One run at a time per database.
