# Student guide — Challenge#5 Seven Layers Deep

**Difficulty:** 5 · **Kickoff:** 13 Dec 2026 · **Deadline:** 22 Dec 2026, 23:59 · Tag: `submission-v1`

## Start here

1. [README.md](README.md) — essence + independence caveat  
2. This GUIDE — layer list, grading, install  
3. [SCENARIO.md](SCENARIO.md) → [TRACE.md](TRACE.md) → [SUBMIT.md](SUBMIT.md)  
4. Questions → [hub issues](https://github.com/agentic-ai-security-biu-2026/hackathon-hub/issues/new/choose) (heaviest mentor load — ask early)

> **Lab runtime:** OpenShell + MCP gateway stub via `../lab` — environment only, not a scored solution.

## 1. Story

No single control “secures the agent.” You receive an **intentionally weak** agent stack and add **independent** defense layers. A red team (you, another team, or organizer probes) tests each layer — it should still help when other layers are disabled.

Suggested layer set (adapt names, keep independence):

1. Identity & authentication (workload identity, per-agent credentials; optional MCP/tool gateway authz)  
2. Input validation / prompt-injection defense  
3. Network policy (enumerated destinations / default-deny)  
4. Runtime **sandbox** / declarative tool policy (paths, allowed processes, egress — enforced *outside* the model)  
5. Output filtering / DLP  
6. Logging & audit trail  
7. Stronger isolation boundary **only if it is a different enforcement point** than layer 4 (e.g. gVisor / Kata / separate VM — **local**)  
   Optional stretch layers: **human approval** for consequential writes; **skill/tool provenance** (fail-closed before enable)

**Independence caveat (important):** in many stacks — including OpenShell-style sandboxes — “sandbox” *is* process isolation (one policy covers paths + processes + egress). That counts as **one** layer, not two. Claim layer 4 and layer 7 as separate only if you can disable one and still show the other blocking a different probe. Do not double-count a single OpenShell-shaped policy file.

Vocabulary: the **harness** (agent loop, tools, skills) is not the **sandbox** (infrastructure-enforced boundary). Score higher when sandbox controls still bind after harness guardrails are disabled.

**In scope:** layered defenses + evidence of fail-closed independence.  
**Out of scope:** “break the shared OpenShift cluster”; one mega-middleware with seven comments; requiring real OpenClaw/OpenShell for scoring.

### Why it matters

This maps to public defense-in-depth framing for agent platforms: model/app guardrails, identity, tools, sandboxing, workload isolation, network policy, observability — each assuming the layer above can fail. Production stacks combine ideas from OpenShift SCCs, Kata, OpenShell-style sandboxing, guardrails, governance (asago), SPIFFE, and hardware-isolated enforcement (e.g. NVIDIA BlueField narratives) — you implement a **teaching subset** locally.

Optional inspiration for the sandbox layer: an OpenShell-*shaped* declarative policy (YAML-ish: `paths`, `processes`, `egress`, `http`) enforced outside the agent — **one** sandbox layer that may also cover process allowlists. Network allowlists can stay a separate layer 3 if they are toggled independently. Pattern only; not an upstream OpenShell dependency.

## 2. What we expect

1. Hardened fork with toggles / `DISABLE_LAYERS` (or equivalent) for demos.  
2. [SCENARIO.md](SCENARIO.md) — sector + which layers matter most.  
3. `TRACE.md` / `REDTEAM.md` — per-layer attack attempt and result.  
4. Submission repo **`ch5-<team-slug>`** under the event org — **public** by the deadline, tag `submission-v1` (private while building is OK).  
5. **Demo artifact (required):** slides **or** ≤5–7 min recording — share a link in your submission README. Beat: disable one layer; another still blocks. See [SUBMIT.md](SUBMIT.md) and the [hub submission guide](https://github.com/agentic-ai-security-biu-2026/hackathon-hub/blob/main/docs/submission.md).

## 3. Grading

Event-wide weights (hub):

| Criterion | Weight |
|-----------|--------|
| Security effectiveness | 50% |
| Code quality & minimalism | 20% |
| Presentation / demo | 20% |
| Creativity | 10% |

**Within security effectiveness, prefer:**

| Focus | Guidance |
|-------|----------|
| Independent layers | ~70% of security — layers that still block when others are off |
| Integration quality | ~20% of security — coherent stack, clean toggles |
| Documentation of residual risk | ~10% of security — honest gaps |

**Minimum bar:** ≥5 layers implemented and probed; ≥1 live independence demo.

## 4. Setup & install

```bash
git clone https://github.com/agentic-ai-security-biu-2026/starter-ch5-seven-layers.git
cd starter-ch5-seven-layers
cp .env.example .env
podman compose up --build
podman compose run --rm redteam   # when probe image ships
```

Prefer **local Podman**. OpenShift only for optional closing demos with locked SCC — never as an escape target.

## 5. Industry context & further reading (students)

**Core narrative**

- [Harness, meet sandbox…](https://research.redhat.com/blog/article/harness-meet-sandbox-what-openclaw-teaches-us-about-ai-agent-boundaries-for-enterprise/) — OpenClaw = harness; OpenShell = sandbox; controls outside the agent; HITL for consequential actions  
- [Securing AI agents requires securing the systems around them](https://www.redhat.com/en/blog/securing-ai-agents-requires-securing-systems-around-them) (Chris Wright) — layered controls around the agent  
- [OpenClaw Enterprise](https://www.redhat.com/en/blog/why-red-hat-building-open-foundation-enterprise-agents-openclaw-enterprise) — enterprise agent control plane / isolation themes  

**Tools & projects (use locally; don’t attack shared infra)**

- [Garak](https://github.com/NVIDIA/garak) — LLM vulnerability scanner / red-teaming  
- [OWASP Top 10 for LLM Applications](https://owasp.org/www-project-top-10-for-large-language-model-applications/)  
- [Kata Containers](https://katacontainers.io/) — stronger isolation pattern (optional stretch)  
- [SPIFFE](https://spiffe.io/) — identity layer ideas (overlap with Challenge#2)  

**Optional Red Hat demo workshop** (pattern lab — **not** required for scoring; **never** “escape the shared workshop / OpenShift”)

Access: event workshop landing page when organizers publish it. Docs: [AgentOps in Action](https://rhpds.github.io/agentops-in-action-workshop/modules/index.html) — use it to **name and order layers**, then implement a teaching subset in Compose.

| When | Why (for Challenge#5) | Where in the lab |
|------|----------------|-------|
| **Early** — before locking your layer list | Walk a real observe→contain loop: sandbox, tools, files, egress, I/O checks, safe ops — map each module to an *independent* toggle in your fork | Modules **2–7** |
| **When** designing sandbox / identity / HITL-ish gates | OpenShell sandbox ≠ free second “process isolation” layer unless a different boundary still blocks | Module **2** (+ independence caveat in this GUIDE) |


**Platform names mentors may mention (not required installs for scoring)**

- **OpenShift** / **OpenShift AI**, **RHEL**, **OpenShell** (NVIDIA+RH sandbox runtime; alpha — pattern inspiration only)

**Related challenges**

- Reuse ideas from Challenge#2 (identity) and Challenge#3 (data/output) as *layers*, not whole-track clones  

## Support

**Ask on GitHub Issues (preferred):**

- Bugs in this starter: open an issue on this repo’s Issues tab  
- Process / CoC / Token Factory / infra / concepts: [hackathon-hub → New issue](https://github.com/agentic-ai-security-biu-2026/hackathon-hub/issues/new/choose)  

Use labels: `starter-bug`, `challenge-concept`, `infra`, `llm-nebius`. Mentors watch the hub during the build window.
