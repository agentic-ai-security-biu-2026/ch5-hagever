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

## The layers: 7 counted at submission (+ 2 future work, + 2 foundation)

| Toggle | Layer | Enforcement point | Status |
| --- | --- | --- | --- |
| `SAN` | Input sanitizer: invisible chars, homoglyphs, encoded payloads, oversize; PromptGuard 2 score feeds the risk score VAL shows its validators | own container `san-api` | **built, measured** (`san/`) |
| `VAL` | Random validator committee (ours): 3 random models from ≥2 families per risky action, drawn by `val-api` (never by the agent), all must allow; validator view built by fixed code (no attacker text reaches validators); 3 denies → operator approval | own container `val-api` | **built, measured**: 4 models from 4 families, recorded (`val/`); rule stand-in in `TRACE.md`'s matrix |
| `TWIN` | Parallel World (ours): writes/sends run in a twin with a fake internet; fixed-rule judge on recorded effects; exact replay or fake success | `twin-api` + `twin-runner` | **built, measured** |
| `ARG` | Plan lock + argument checks + role checks + **data-flow rule** (once a session read medical data, block email/fax/web unless the recipient is on file for that patient). Rules compiled from English policy by our Challenge 4 compiler | the gateway + role checks in `datatools.py` | **built, measured** (`arg/`) |
| `DLP` | Output filter on replies and outgoing tool args: canaries, ID/card patterns, base64 and split leaks | own container `dlp-api` | **built, measured** (`dlp/`) |
| `NET` | Egress proxy (mitmproxy), host/method/path allowlist, DNS-tunnel and IP-literal blocks, secret scan; the agent and `val-api` reach only the TF host by CONNECT 443 | `net-proxy` | **built** on `feat/net` (`specs/04-NET.md`) |
| `ENC` | Per-patient field encryption; key service releases decryption only for the signed-in user authorized for that patient | `enc-keys` | **built** on `feat/enc` (`specs/02-ENC.md`) |
| `BOX` | Sandboxed tool runner, Landlock, no shell, program allowlist | `box-runner` | **future work**: Landlock under Docker Desktop on Windows is unreliable, and A4/A9 are already stopped by three layers |
| `QUAR` | Contact tracing (ours): on a block, quarantine what the attack touched; only the manager releases | `quar-api` | **future work**: it triggers only on another layer's block, so it cannot stop anything alone |
| — | `LOG`: foundation, **no switch**. Hash-chained append-only audit log; every layer logs right after enforcing | `log-api` | **built** (web UI part of §7 not yet) |
| — | `ID`: foundation. Per-agent short-lived tokens at the gateway; signed `user_token` | gateway | **built, measured** |

## Where the specs are

- On `main`, folder `specs/` (merged in PR #3): `README.md` (index and build order), `00-shared-contract.md` (conventions, `control` network, switches, request envelope + `user_token`, DB schema, `datatools.py`), `01-LOG.md`, `02-ENC.md`, `03-QUAR.md` (by Sarel), `05`–`09` (gateway/agent, SAN, VAL, ARG, DLP).
- NET: `specs/04-NET.md`, the NET part of Yehonatan's NET and BOX PDF. Where it conflicts with spec 05 or main, **05 and main win** (networks of 05 §8, the existing `world/`, the agent and `val-api` reach only the TF host by CONNECT 443).
- `TWIN`: `twin/README.md`, `twin/api.py`, `compose.twin.yaml`, `twin/TRACE-TWIN.md` on `main` (Yehonatan). **Do not change anything under `twin/`** without agreeing with its owner.
- Team plan: `PLAN.md` on `main`.

Open in the specs: the Challenge 4 compiler's output format (`08-ARG.md` §4); which Token Factory models (`05` §6.3, `07` §9).

Each spec: what it prevents (attack table), independence argument, what to build (tree), API, the switch behaviour, compose, numbered acceptance tests (dev mode + `@pytest.mark.container`), TRACE table, known limits.

## Decisions already taken

- SAN, VAL and DLP run as **separate containers** the gateway calls; ARG's enforcement point is the gateway. Update `auditlog/writers.json` so each of those writes as its own writer, not as `GATEWAY`.
- Keep NET separate from ARG's data-flow rule: NET catches routes no tool rule knows.
- `ENC` master key from `.env`, not Vault. QUAR triggers on any single `block`.
- Access matrix: a doctor decrypts only assigned patients; a patient only their own record; secretary and manager decrypt nothing clinical.
- Identity never travels in the prompt. The web UI signs `user_token` (`USER_TOKEN_KEY`, not `SESSION_SECRET`); the gateway attaches it to tool calls; `enc-keys` verifies it. `user.role` in the envelope is display only.
- MELON dropped (too slow, false positives). Kernel isolation (gVisor/Tetragon) is future work.
- One branch and one PR per piece: `feat/foundation`, `feat/gateway`, `feat/enc`, `feat/quar`, `feat/net`, `feat/box`, `feat/san`, `feat/val`, `feat/arg`, `feat/dlp`. Merge after `pytest -m "not container"` passes.

## Status (Tue 22 Dec; submission Tue 22 Dec 23:59)

- **Phase 1 done** (branch `chore/phase1-stack-demo`, merge its PR first): every built layer runs in its own container. `compose.demo.yaml` is the glue while NET/BOX are missing (TWIN's proxy points at `world`, `.env.secrets/` as `/secrets`, no lab `mcp-gateway`). `DEMO.md` has the steps and the measured table; `demo/e2e.py` replays it over HTTP. Passed: A1 all on (ARG), ARG off (DLP), ARG+DLP off (VAL), A2 (SAN), B3 with VAL off; LOG `/verify` ok after each case.
- **Phase 2 done** (branch `phase2/models`): budget guard `layerkit/budget.py` (cap `LLM_BUDGET_USD`, default 8; ledger `.llm-ledger.jsonl`, never committed; `python -m layerkit.budget` prints the spend). Agent model `Qwen/Qwen3-30B-A3B-Instruct-2507` (`agent/README.md`): `pick_model` found 0/10 on A1 and A3; the full catalogue in `TRACE.md` ("Real model", replayed from `redteam/cassettes/real/` with no key) shows it does carry out 8 of 13 with every layer off (A4, A5, A7, A12, A13 3/3; A8, A11 2/3; A1 1/3), and every layer on stops all of them. The scripted agent stays for the injection demo. VAL pool: Qwen3.8-27B, GLM-5.3-Flash, gpt-oss-120b, gemma-3-27b-it; every committee blocks 15/15 and allows 18/18 (`val/README.md`, `python -m val.pick` replays it). VAL recorded once for the DEMO.md turns; `demo/e2e.py` in replay: 16/16, B3 included.
- **Frozen after the recording:** `val/prompt.txt`, `val/pool.json`, the tools and the agent's prompt. Any change there invalidates `val/cassettes/default.jsonl`; re-record as in `DEMO.md` §5.
- Phase 1 fixes: `world` serves proxy-form requests; Windows test fixes (`.gitattributes` LF for ARG's policy hash, root `conftest.py` drops TWIN's global urllib opener, redteam temp-dir cleanup, POSIX mode test skipped).
- `pytest -m "not container"` on Windows: 472 pass; 3 TWIN crash/kill tests fail in the full run but pass alone (timing), and `twin/tests/test_fail_closed.py` errors (Windows refuses its symlink). Owned by TWIN, left as is.
- Model calls only through the budget guard; stop at the budget agreed for each step.
- **Open decision:** some commits carry personal author emails instead of GitHub noreply addresses. Before going public, rewrite them (mailmap + force-push) or accept them. Ask the team; do not rewrite without agreement.

## Plan

Only two more layers, NET and ENC, one branch and one PR each. For each: tests first from its spec, then the layer, then `pytest -m "not container"`, `pytest -m container`, `python -m redteam.run` and `demo/e2e.py`. Merge only if all are green, every attack stopped before is still stopped, and B1–B8 pass (B3 may fail on VAL until phase 2).

1. `NET` (`feat/net`): must stop A3, A10, a DNS tunnel (A13) and an IP literal on its own.
2. `ENC` (`feat/enc`, `specs/02-ENC.md`), **built**: must stop A5 with ARG off (the patient gets ciphertext for bed 12); B1, B3, B5, B8 keep working.
3. `TRACE`: re-run, commit `TRACE.md`; update `DEMO.md`, README (layer map, future work, known limits) and `SCENARIO.md`. Report, then wait for Yehonatan before phase 2.
4. Phase 2, models: **done** (see Status).
5. Phase 3: small VAL ablation (`python -m redteam.ablation`, `val/ABLATION.md`).
6. Phase 4, submission checks (`SUBMIT.md`): demo video, README demo link, no secrets, public under the event org, tag `submission-v1`.

## Notes from the build

- Running the default `pytest` rewrites `twin/TRACE-TWIN.md` and `twin/tests/trace.json` (TWIN's tests regenerate them). Do not commit those changes unless you mean to update TWIN's trace: `git checkout -- twin/TRACE-TWIN.md twin/tests/trace.json`.
- Docker publishes no port for a container whose only network is `internal`. So `log-api`, `quar-api` and `world` publish none; reach them from a container on the same network or with `docker compose exec`.
- In a Claude Code cloud session, image builds need the session proxy's CA: build a local `python:3.12-slim` that trusts it (never commit that). `apt-get` cannot reach Debian's mirrors there, so the web UI image (tesseract) only builds on a laptop.
- Gateway, agent, `datatools.py` and the web UI wiring are on main. Run the stack (full demo stack: `DEMO.md`): `docker compose -f compose.log.yaml -f compose.gateway.yaml -f compose.webui.yaml up -d --build`. `AGENT_LLM_MODE=script` runs A1 without a model key. A layer URL left empty means not deployed: its step is skipped.
- ARG: `arg/` (policy, checks, data-flow marks in `/state/arg.sqlite`, a `gateway-state` volume) and role checks in `datatools.py`. `policy.json` is hand-written until the Challenge 4 compiler is connected; `python -m arg.compile` validates it and checks the hash of `policy.en.md`. Edit `policy.en.md` and you must update `policy.json`'s `sha256`.
- DLP: `dlp/`, `compose.dlp.yaml`. It needs `dlp/rules/index.json` (hashes only, not committed): make it with `python -m dlp.build_index` before `up`. Tests use the synthetic `index.example.json`.
- SAN: `san/`, `compose.san.yaml` (slim image by default; the `full` image with Prompt Guard 2 needs the gated model in `san/model/` and is unverified). `agent/scripts/a2.json` runs A2 in script mode.
- Red team: `python -m redteam.run` writes `TRACE.md` (instructors' headings): every attack A1–A12 × baseline / all on / each built layer off / only it on, plus benign tasks B1–B8 (in `redteam/attacks.py`, not a `benign.yaml`). In process, no containers, no key: real gateway, ARG, ID, SAN, DLP, VAL (rule stand-in for the validator models) and TWIN; BOX is a recording stand-in, the internet a sinkhole. Re-run it after any layer change and commit `TRACE.md`.
- VAL: `val/`, `compose.val.yaml`, operator page section "Denied by VAL". `val/pool.json` holds the four validators (`extra_body`: thinking switch; `max_tokens`: room for models that reason). Record mode asks every pool model so any replay draw has answers; `compose.val-record.yaml` records through `net-proxy`. The model client moved to `layerkit/llm.py`. `python -m redteam.ablation` writes `val/ABLATION.md` (needs the key).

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
- Windows shells hand Python a stdin that child processes cannot inherit (`WinError 6`/`50`), which breaks the container tests and `demo/e2e.py`. Run them with children's stdin set to `DEVNULL` (a wrapper that patches `subprocess.Popen` before `pytest.main`); the tests themselves are fine.
- DLP's container test uses `index.example.json` only if `dlp/rules/index.json` is absent: move the demo index aside while it runs.
- `compose.net.yaml` fixes the subnets 10.89.78–82.0/24, so a layer's container tests cannot run while the demo stack is up.
