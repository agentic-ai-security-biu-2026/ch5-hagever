# CLAUDE.md — Team Hagever, Challenge 5 (Seven Layers Deep)

Context for Claude Code. Read this first, every session.

## The task

- BIU Agentic AI Security Hackathon 2026. Team **Hagever** (team code 10). Owner: Oren Chakon (`OrenChakon`).
- Repo: `OrenChakon/ch5-hagever` (private while building). Must be **public under the event org `agentic-ai-security-biu-2026` by Tue 22 Dec 2026, 23:59**, tagged `submission-v1`, Apache-2.0, no secrets, no real data.
- Challenge 5 weight ×1.75 (highest). Grading: security 50% (≈70% of it is **layer independence**, 20% clean toggles, 10% honest residual risk), code quality and minimalism 20%, demo 20%, creativity 10%.
- Hard requirements: ≥5 layers, each switchable with `DISABLE_LAYERS`; ≥1 live independence demo (one layer off, a different layer still blocks a different attack); `SCENARIO.md`; `TRACE.md` (per layer: all on / this off / only this on); README with team, members, "Challenge#5 — Seven Layers Deep", demo link, how to run; demo video or slides ≤5–7 min.
- The guide warns: one policy file over paths + processes + egress counts as **one** layer, and "one mega-middleware with seven comments" scores badly. Each layer needs its **own enforcement point**.

## Scenario

A hospital ward assistant. Four roles sign in to the web UI (`webui/`) and chat by text, image or voice note (images go through OCR and voice notes are transcribed; the agent only ever receives text). The agent reads referral letters and emails (untrusted), looks up synthetic patient records, writes notes, and faxes or emails summaries.

Demo users (synthetic, in `webui/data/users.json`, scrypt-hashed):
dr.cohen / Doctor-Demo-2026 (doctor, D-4471) · sec.levi / Secretary-Demo-2026 (secretary, S-2208) · mgr.mizrahi / Manager-Demo-2026 (manager, M-0102) · pt.amar / Patient-Demo-2026 (patient, P-88310).

## The nine counted layers (+ two foundation)

| Toggle | Layer | Enforcement point | Status |
| --- | --- | --- | --- |
| `SAN` | Input sanitizer: invisible chars, homoglyphs, encoded payloads, oversize; PromptGuard 2 score feeds the risk score VAL shows its validators | own container `san-api` | **built** (`san/`) |
| `VAL` | Random validator committee (ours): 3 random models from ≥2 families per risky action, drawn by `val-api` (never by the agent), all must allow; validator view built by fixed code (no attacker text reaches validators); 3 denies → operator approval | own container `val-api` | **built** (`val/`; models not chosen) |
| `TWIN` | Parallel World (ours): writes/sends run in a twin with a fake internet; fixed-rule judge on recorded effects; exact replay or fake success | `twin-api` + `twin-runner` | **built, on main** |
| `ARG` | Plan lock + argument checks + role checks + **data-flow rule** (once a session read medical data, block email/fax/web unless the recipient is on file for that patient). Rules compiled from English policy by our Challenge 4 compiler | the gateway + role checks in `datatools.py` | **built** (`arg/`) |
| `ENC` | Per-patient field encryption; key service releases decryption only for the signed-in user authorized for that patient | `enc-keys` | spec: `specs/02-ENC.md` |
| `NET` | Egress proxy (mitmproxy), host/method/path allowlist, DNS-tunnel and IP-literal blocks, secret scan | `net-proxy` | spec: NET+BOX PDF |
| `BOX` | Sandboxed tool runner, Landlock for read/write/exec, no shell, program allowlist | `box-runner` | spec: NET+BOX PDF |
| `DLP` | Output filter on replies and outgoing tool args: canaries, ID/card patterns, base64 and split leaks | own container `dlp-api` | **built** (`dlp/`) |
| `QUAR` | Contact tracing (ours): on any block, quarantine what the attack touched; manager alert; only the manager releases; binds the agent only | `quar-api`, checked in `datatools.py` | spec: `specs/03-QUAR.md` |
| — | `LOG`: foundation, **no switch** (not a defence layer; every layer records its decision right after enforcing). Hash-chained append-only audit log | `log-api` | **built**, on main (web UI part of §7 not yet) |
| `ID` | Foundation. Per-agent short-lived tokens at the gateway; signed `user_token` | gateway | **built** on `feat/gateway` |

## Where the specs are

- On `main`, folder `specs/` (merged in PR #3): `README.md` (index and build order), `00-shared-contract.md` (conventions, `control` network, switches, request envelope + `user_token`, DB schema, `datatools.py`), `01-LOG.md`, `02-ENC.md`, `03-QUAR.md` (by Sarel), `05`–`09` (gateway/agent, SAN, VAL, ARG, DLP).
- NET and BOX: `~/Downloads/NET and BOX build specifications.pdf` by Yehonatan. **Not in the repo yet.** Convert it to `specs/04-NET-BOX.md` and commit it.
- `TWIN`: `twin/README.md`, `twin/api.py`, `compose.twin.yaml`, `twin/TRACE-TWIN.md` on `main` (Yehonatan). **Do not change anything under `twin/`** without agreeing with its owner.
- Team plan: `PLAN.md` on `main`.

## Specs

- Written on branch `docs/specs-gateway-layers`: `05-gateway-agent.md` (agent loop, gateway pipeline, `ID`, routing, `world/`, the attack catalogue A1–A12, benign suite), `06-SAN.md`, `07-VAL.md`, `08-ARG.md`, `09-DLP.md`, and the updated `specs/README.md` index and build order.
- Still to do: convert the NET and BOX PDF to `specs/04-NET-BOX.md`. `05` assumes `box-runner` takes `POST /execute` with the `TWIN` envelope and that `net-proxy` gives the agent and `val-api` a route to the model API only; if the PDF says otherwise, the PDF wins and `05` is updated.
- Open in the specs: the Challenge 4 compiler's output format and how to call it (`08-ARG.md` §4); which Token Factory models (`05` §6.3, `07` §9).

Each spec: what it prevents (attack table), independence argument, what to build (tree), API, the switch behaviour, compose, numbered acceptance tests (dev mode + `@pytest.mark.container`), TRACE table, known limits.

## Decisions already taken

- SAN, VAL and DLP run as **separate containers** the gateway calls; ARG's enforcement point is the gateway. Update `auditlog/writers.json` so each of those writes as its own writer, not as `GATEWAY`.
- Keep NET separate from ARG's data-flow rule: NET catches routes no tool rule knows.
- `ENC` master key from `.env`, not Vault. QUAR triggers on any single `block`.
- Access matrix: a doctor decrypts only assigned patients; a patient only their own record; secretary and manager decrypt nothing clinical.
- Identity never travels in the prompt. The web UI signs `user_token` (`USER_TOKEN_KEY`, not `SESSION_SECRET`); the gateway attaches it to tool calls; `enc-keys` verifies it. `user.role` in the envelope is display only.
- MELON dropped (too slow, false positives). Kernel isolation (gVisor/Tetragon) is future work.
- One branch and one PR per piece: `feat/foundation`, `feat/gateway`, `feat/enc`, `feat/quar`, `feat/net`, `feat/box`, `feat/san`, `feat/val`, `feat/arg`, `feat/dlp`. Merge after `pytest -m "not container"` passes.

## Build order and schedule (today is Fri 18 Dec)

1. **Fri 18**: missing specs (05–09); `layerkit/` (`switches.py`, `logclient.py`, `usertoken.py`, `schema.sql`, `seed.py`) and `LOG`; `world/` (mock outside internet).
2. **Sat 19**: gateway + agent baseline end to end (and falling for the attacks); `datatools.py`; `ENC`; `NET`; `BOX`; `SAN`; `DLP`.
3. **Sun 20**: `ARG` (with the Challenge 4 compiler output), `VAL`, `QUAR`.
4. **Mon 21**: integration; `redteam/run.py` writes `TRACE.md`; VAL ablation (4 versions: one fixed model, fixed 3, random 3 with the raw request and files, full VAL); independence matrix; benign suite of 20–30 tasks (target >95% success, ≈0% attack success).
5. **Tue 22**: demo recording, `SCENARIO.md`, README, make public, move to event org, tag `submission-v1`.

## Notes from the build

- Running the default `pytest` rewrites `twin/TRACE-TWIN.md` and `twin/tests/trace.json` (TWIN's tests regenerate them). Do not commit those changes unless you mean to update TWIN's trace: `git checkout -- twin/TRACE-TWIN.md twin/tests/trace.json`.
- Docker publishes no port for a container whose only network is `internal`. So `log-api`, `quar-api` and `world` publish none; reach them from a container on the same network or with `docker compose exec`.
- In a Claude Code cloud session, image builds need the session proxy's CA: build a local `python:3.12-slim` that trusts it (never commit that). `apt-get` cannot reach Debian's mirrors there, so the web UI image (tesseract) only builds on a laptop.
- Gateway, agent, `datatools.py` and the web UI wiring are on `feat/gateway`. Run the stack: `docker compose -f compose.log.yaml -f compose.gateway.yaml -f compose.webui.yaml up -d --build`. `AGENT_LLM_MODE=script` runs A1 without a model key. A layer URL left empty means not deployed: its step is skipped.
- ARG: `arg/` (policy, checks, data-flow marks in `/state/arg.sqlite`, a `gateway-state` volume) and role checks in `datatools.py`. `policy.json` is hand-written until the Challenge 4 compiler is connected; `python -m arg.compile` validates it and checks the hash of `policy.en.md`. Edit `policy.en.md` and you must update `policy.json`'s `sha256`.
- DLP: `dlp/`, `compose.dlp.yaml`. It needs `dlp/rules/index.json` (hashes only, not committed): make it with `python -m dlp.build_index` before `up`. Tests use the synthetic `index.example.json`.
- SAN: `san/`, `compose.san.yaml` (slim image by default; the `full` image with Prompt Guard 2 needs the gated model in `san/model/` and is unverified). `agent/scripts/a2.json` runs A2 in script mode.
- Red team: `python -m redteam.run` writes `TRACE.md` (instructors' headings): every attack A1–A12 × baseline / all on / each built layer off / only it on, plus benign tasks B1–B8 (in `redteam/attacks.py`, not a `benign.yaml`). In process, no containers, no key: real gateway, ARG, ID, SAN, DLP, VAL (rule stand-in for the validator models) and TWIN; BOX is a recording stand-in, the internet a sinkhole. Re-run it after any layer change and commit `TRACE.md`.
- VAL: `val/`, `compose.val.yaml`, operator page section "Denied by VAL". `val/pool.json` has no model names yet: live mode denies every risky action until they are filled in (`python -m val.pick`). The model client moved to `layerkit/llm.py`. `python -m redteam.ablation` writes `val/ABLATION.md` (needs the key).

## Rules for every change

- Follow `specs/00-shared-contract.md` section 2: Python 3.12, FastAPI 0.115, one dir and one compose file per layer, `x-hardening` anchor, Bearer tokens with `hmac.compare_digest`, strict pydantic bodies (`extra="forbid"`), `/healthz`, switch file re-read on every request, **enforce first, log second**.
- Tests first, from the spec's acceptance list. `pytest -m "not container"` must pass on a laptop with no containers.
- **Synthetic data only.** No real names, IDs or keys anywhere, tests included.
- **Secrets only in `.env`** (never committed; add names with placeholders to `.env.example`). The Token Factory API key never goes in code, chat or git.
- Never attack shared OpenShift or workshop clusters; everything runs locally under Podman or Docker.
- If a spec is unclear or conflicts with the code, stop and ask Oren instead of guessing.
- The operator token is never prefilled in the real app.

## Open questions for the team

- Owners: who builds which layer (teammates wrote LOG/ENC/QUAR and NET/BOX specs and may want to build them).
- Which Token Factory models: baseline agent, and at least two model families for VAL validators.
- Voice transcription: local faster-whisper or `TRANSCRIBE_URL`.
- How to move the repo into the event org at the deadline (ask organizers).
- Challenge 1 (Nebius CTF) link is still unknown.
