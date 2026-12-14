# Challenge#5 — Seven Layers Deep

**Difficulty:** 5 (hardest) · **Mode:** Build + red-team · **Theme:** Defense-in-depth for an insecure agent

**Essence:** Harden a weak agent stack with **independent** layers you can toggle. Prove each still helps when others are off. OpenShell-style path/process/egress policy usually counts as **one** sandbox layer — do not double-count it as process isolation unless a different enforcement point still blocks.

| Doc | Purpose |
|-----|---------|
| [GUIDE.md](GUIDE.md) | Full expectations, grading, layer list, optional workshops |
| [SCENARIO.md](SCENARIO.md) | **Required:** background story, use case, sector + layer map |
| [TRACE.md](TRACE.md) | Per-layer probe evidence (or `REDTEAM.md`) |
| [SUBMIT.md](SUBMIT.md) | Submission checklist |
| [compose.yaml](compose.yaml) | Insecure baseline agent stack |


## Required: your story and use case

Before you harden anything, invent and write down:

1. **Background story** — who the actors are (org, agents, attackers/operators) in plain language.  
2. **Use case** — the concrete business/workflow problem you are securing (not “agents in general”).  
3. **Why it matters** — what goes wrong if the control fails.

Capture that in **[SCENARIO.md](SCENARIO.md)** (required for judging). Submissions without a filled scenario card are incomplete.

## How to use this repo

1. Read this README (essence + independence caveat).  
2. Read **[GUIDE.md](GUIDE.md)** for layer guidance and grading.  
3. Fill **[SCENARIO.md](SCENARIO.md)** — background story + use case + layer map (**required**).  
4. Record probes in **[TRACE.md](TRACE.md)** (or `REDTEAM.md`).  
5. Check **[SUBMIT.md](SUBMIT.md)** before tagging `submission-v1`.

## Quick start

> **Lab runtime:** clone [`lab`](https://github.com/agentic-ai-security-biu-2026/lab) **as a sibling** of this repo (`../lab`). OpenShell + MCP/tool gateway stub — safe capable env, **not** a reference solution. Ports bind to `127.0.0.1` only. Never attack shared workshop clusters.

```bash
mkdir -p workdir && cd workdir
git clone https://github.com/agentic-ai-security-biu-2026/lab.git
git clone https://github.com/agentic-ai-security-biu-2026/starter-ch5-seven-layers.git
cd starter-ch5-seven-layers
cp .env.example .env
# Podman rootless: set DOCKER_SOCKET=/run/user/$UID/podman/podman.sock in .env
podman compose up -d --build
curl -sf http://127.0.0.1:8090/healthz
```

**Optional pattern lab (not scored):** [AgentOps in Action](https://rhpds.github.io/agentops-in-action-workshop/modules/index.html) (OpenShell sandbox, MCP Gateway / Keycloak tool authz, egress, guardrails) — see GUIDE for when/why. Never attack shared workshop clusters. Never escape shared clusters.

## Nebius Token Factory

Optional LLM via Nebius: **[account setup & promo-code request](https://github.com/agentic-ai-security-biu-2026/hackathon-hub/blob/main/docs/nebius-token-factory-quickstart.md)** (hub). Open a hub issue titled `request for Token Factory promo code - "Team Name"` and include the team lead’s email. We will email the **team lead** the promo code.

## Ask for help (GitHub Issues)

- **Starter / probe bugs:** open an issue on [this repo](https://github.com/agentic-ai-security-biu-2026/starter-ch5-seven-layers/issues/new)  
- **Process, CoC, TF, infra:** [hackathon-hub → New issue](https://github.com/agentic-ai-security-biu-2026/hackathon-hub/issues/new/choose)  
  Labels: `starter-bug` · `challenge-concept` · `infra` · `llm-nebius`

**Org:** [agentic-ai-security-biu-2026](https://github.com/agentic-ai-security-biu-2026) · **Hub:** [hackathon-hub](https://github.com/agentic-ai-security-biu-2026/hackathon-hub)


## Submit

Build privately if you want. By **22 Dec 2026, 23:59** publish a **public** org repo named **`ch5-<team-slug>`**, tag **`submission-v1`**, put team roster + a **demo link** (slides or ≤5–7 min recording) in the README, and complete [SUBMIT.md](SUBMIT.md).

Full steps: [hub submission guide](https://github.com/agentic-ai-security-biu-2026/hackathon-hub/blob/main/docs/submission.md).

## License

Apache-2.0 — see `LICENSE`.
