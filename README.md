# Challenge#5 — Seven Layers Deep · Team Hagever

BIU Agentic AI Security Hackathon 2026 · team code 10

| | |
| --- | --- |
| **Team** | Hagever |
| **Members** | Oren Chakon ([@OrenChakon](https://github.com/OrenChakon)) · Sarel — *TODO: surname, GitHub handle* · Yehonatan — *TODO: surname, GitHub handle* |
| **Demo** | *TODO: link to the recording or slides (≤ 5–7 min), reachable without asking* |
| **Scenario** | [SCENARIO.md](SCENARIO.md): a hospital ward assistant that reads referral letters from outside clinics |
| **Evidence** | [TRACE.md](TRACE.md): every attack × every layer, measured, re-runnable in about 15 s |

## What this is

An AI ward assistant for a hospital. A doctor, the ward secretary, the manager and a patient sign in and chat with it by text, photo or voice note. It reads untrusted referral letters and emails, looks up synthetic patient records, writes notes, and faxes or emails summaries. With every layer off it falls to all twelve attacks in our catalogue. With every layer on it stops all twelve, and it still completes the benign tasks.

Each layer is its own service or its own enforcement point, with its own toggle in `DISABLE_LAYERS`:

| Toggle | Layer | Enforcement point | Status |
| --- | --- | --- | --- |
| `SAN` | Input sanitizer | `san-api` | built |
| `VAL` | Random validator committee (ours) | `val-api` | built; validator models still to choose |
| `TWIN` | Parallel world (ours) | `twin-api` + `twin-runner` | built |
| `ARG` | Plan lock, argument, role and data-flow rules | gateway, `datatools.py` | built |
| `DLP` | Output filter | `dlp-api` | built |
| `ENC` | Per-patient encryption | `enc-keys` | specified (`specs/02-ENC.md`) |
| `NET` | Egress proxy | `net-proxy` | specified |
| `BOX` | Sandboxed tool runner | `box-runner` | specified |
| `QUAR` | Contact tracing (ours) | `quar-api` | specified (`specs/03-QUAR.md`) |
| `ID` | Per-turn tokens (foundation) | gateway | built |
| — | `LOG`: hash-chained audit log (foundation, no toggle) | `log-api` | built |

## How to run

Python 3.12 and Docker or Podman. Everything binds to `127.0.0.1`, and all data is synthetic.

**Tests and the trace, with no containers and no model key.**

```bash
pip install pytest -r gateway/requirements.txt -r san/requirements.txt -r dlp/requirements.txt -r val/requirements.txt -r twin/requirements-dev.txt
```

```bash
pytest -m "not container"
```

```bash
python -m redteam.run
```

The second command runs every layer's acceptance tests. The third rewrites `TRACE.md` from scratch: twelve attacks, each with every layer off, every layer on, and each layer off and alone, plus the benign tasks.

**The stack.** Copy `.env.example` to `.env` and fill in every value; none are committed. Build DLP's hash index, then start the services:

```bash
python -m dlp.build_index --env .env
```

```bash
docker compose -f compose.log.yaml -f compose.gateway.yaml -f compose.san.yaml -f compose.dlp.yaml -f compose.val.yaml -f compose.webui.yaml up -d --build
```

Open `http://127.0.0.1:8000` and sign in as one of the demo users in [CLAUDE.md](CLAUDE.md). The operator page at `/operator` switches layers on and off. `AGENT_LLM_MODE=script` runs a scripted attack without a model key. With a Token Factory key in `.env`, `AGENT_LLM_MODE=live` uses a real model.

**Independence demo.** On the operator page, switch `ARG` off and send the referral attack (A1). DLP still blocks the fax. Switch DLP off too, and VAL blocks it. `TRACE.md`, "Independence demo", lists every such pair as measured.

## Repository map

- `specs/`: the build spec of each layer, and the shared contract.
- One folder per layer: `san/`, `val/`, `arg/`, `dlp/`, `twin/`, `auditlog/`.
- `gateway/` and `agent/`: the tool gateway and the agent loop.
- `webui/`: the sign-in, chat and operator pages.
- `world/`: the mock outside internet.
- `redteam/`: the attack catalogue and the runner that writes `TRACE.md`.
- `layerkit/`: what every layer shares (switches, the log client, the seed data).
- Instructors' material: [GUIDE.md](GUIDE.md) (expectations and grading), [SUBMIT.md](SUBMIT.md) (checklist), and `compose.yaml` (the starter's insecure baseline).

## License

Apache-2.0, see [LICENSE](LICENSE).
