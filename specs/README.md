# Build specs

Each file is meant to be handed to Claude Code as the full brief for one piece. Specs `00`–`03` were written against `main` at `00be782`; `05`–`09` against `main` at `78fee76`.

| File | What it is | Status |
| --- | --- | --- |
| `00-shared-contract.md` | What every layer shares: conventions, the `control` network, layer switches, the request envelope and `user_token`, the database schema, the reference read tools in `datatools.py` | written |
| `01-LOG.md` | Tamper-evident audit log. Foundation, not a counted layer. Build first | written |
| `02-ENC.md` | Per-patient field encryption and the key service | written |
| `03-QUAR.md` | Contact tracing and quarantine. Needs `LOG` | written; **not built** (future work) |
| `04-NET.md` | Egress proxy (the NET part of the NET and BOX PDF; BOX is future work) | written, built |
| `05-gateway-agent.md` | The agent loop, the gateway pipeline, `ID`, tool routing, the mock outside world (`world/`), the attack catalogue A1–A12 and the benign suite | written |
| `06-SAN.md` | Input sanitizer, own container `san-api` | written |
| `07-VAL.md` | Random validator committee, own container `val-api`, and the ablation | written |
| `08-ARG.md` | Plan lock, argument, role and data-flow checks, at the gateway and in `datatools.py` | written |
| `09-DLP.md` | Output filter on replies and outgoing arguments, own container `dlp-api` | written |

`TWIN` has no spec here: it is built and documented in `twin/`.

## Build order

Each step is one branch and one pull request, merged when `pytest -m "not container"` passes.

| # | Branch | What | Needs |
| --- | --- | --- | --- |
| 1 | `feat/foundation` | `layerkit/` (`switches.py`, `logclient.py`, `usertoken.py`, `schema.sql` with `contacts` and `care_team`, `seed.py`), `auditlog/` (`LOG`), `world/` | — |
| 2 | `feat/gateway` | `gateway/`, `agent/`, `datatools.py` (reference, no checks), `ID`, the baseline that falls for A1–A12 | 1 |
| 3 | `feat/enc` | `enc/` | 1, 2 |
| 4 | `feat/net` | `net-proxy` (`04-NET.md`); BOX is future work | 2 |
| 5 | `feat/san`, `feat/dlp` | `san/`, `dlp/` | 2 |
| 6 | `feat/arg` | `arg/`, role checks in `datatools.py` | 2, Challenge 4 compiler |
| 7 | `feat/val` | `val/`, `layerkit/llm.py` moved out of `agent/`, the ablation | 2, 5 (risk score) |
| 8 | `feat/quar` | `quar/` | 1, 2 |
| 9 | `feat/redteam` | `redteam/run.py` writes `TRACE.md` (every attack × all on / this off / only this on), the independence matrix, the benign suite | all |

Steps 3–8 are independent of each other once 2 is merged, and can run in parallel sessions.

## How to run a build

One piece per session. Suggested prompt:

> Read `CLAUDE.md`, `specs/00-shared-contract.md`, `specs/05-gateway-agent.md` and `specs/<NN>-<LAYER>.md` in full, and read `twin/README.md`, `twin/api.py` and `compose.twin.yaml` for the conventions this repo already follows. Build exactly what the spec describes, on a new branch `feat/<layer>`. Write the acceptance tests listed in the spec first, then the code. Do not change anything under `twin/`. When `pytest -m "not container"` passes, write the layer's `README.md` and `TRACE-<LAYER>.md`. If the spec is unclear or conflicts with the code, stop and ask instead of guessing.

## Decisions taken in the specs that the team should confirm

1. **`ENC` master key from `.env`**, not HashiCorp Vault.
2. **`QUAR` triggers on a single `block`** from any layer.
3. **Access matrix for `ENC`**: a doctor decrypts only patients assigned to them; a patient only their own record; the secretary and the manager decrypt nothing clinical.
4. **`datatools.py`** starts as a reference module with no role checks; `ARG` adds them (`08-ARG.md`).
5. **A `control` network** for the services the agent must never reach, and a signed `user_token` in the envelope, issued by the web UI.
6. **The web UI talks to the gateway, not the agent** (`05`, section 2). The agent is reachable only from the gateway, and never sees `user_token`.
7. **`SAN`, `VAL` and `DLP` each read their own switch.** The gateway reads only the `ID`, `ARG` and `TWIN` switches, and fails closed when a layer's container does not answer, even if that layer is off.
8. **With `TWIN` off, writes and sends go to `box-runner`**, not to `twin-api`'s direct mode, so `BOX` still binds them (`05`, section 3).
9. **`VAL`'s committee is drawn inside `val-api`**, not in the gateway: the agent and the gateway have no input to the draw (`07`, section 4). `07` was simplified on 19 Dec: one question, one prompt, a committee of 3 random models that must agree, no risk tiers (it had three questions, risk-scaled k and a lock). `PLAN.md` said "the gateway draws".
10. **`ARG` authorizes on the user the gateway received from the web UI**, not on `user_token`; the gateway does not get `USER_TOKEN_KEY` (`08`, section 2).
11. **Record and replay** of model answers, so judges can re-run `TRACE.md` without a Token Factory key (`05`, section 6.4).
12. **Each layer writes to `LOG` as its own writer**: `writers.json` changes as in `05`, section 7.

## Changes these specs ask of other people's code

| Where | Change | Owner to ask |
| --- | --- | --- |
| `webui/app.py` | Send `user_token` and `Authorization: Bearer <GATEWAY_WEBUI_TOKEN>`; `AGENT_URL` points at the gateway; emit switch changes to `LOG`; the log line on `/operator`; the manager's quarantine page; `VAL`'s strikes and approval on `/operator` | Web UI |
| `webui/data/layers.json` | `ID` becomes `applies: live` | Web UI |
| `twin/rules/rules.json`, `twin/rules/honeytokens.txt` | Read the planted patient's canary from `phone` only and list the planted national ID as a honeytoken (`02-ENC.md`, section 9) | `TWIN` |
| `compose.twin.yaml` | `twin-api` joins `control`; `mcp-gateway` is replaced by `gateway` (no new `HOST_PORTS`: `log-api` and `quar-api` publish none) | `TWIN` |
| `auditlog/writers.json`, `auditlog/api.py`, `compose.log.yaml` | New writers `SAN`, `VAL`, `DLP`, `NET`, `BOX`; `GATEWAY` reports only `ID`, `ARG`, `TWIN`; `DATA` may report `ARG` | `LOG` |
| `layerkit/schema.sql`, `layerkit/seed.py` | Tables `contacts` and `care_team` (`08-ARG.md`, section 3) | Foundation |
