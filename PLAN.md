# Team Hagever — Challenge 5 build plan

Dec 14, 2026 · Oren Chakon · live version with comments: [Claude doc](https://claude.ai/artifact/7Ab7ojQFndPaidnYKqgKAo)

## What the task requires

We score only if `ch5-hagever` is public under the event org by 22 Dec 2026, 23:59, with at least 5 independent layers and a live independence demo. Challenge 5 carries the highest weight in the overall ranking (×1.75).

**Hard requirements (missing any = incomplete)**

- [ ] Public repo `ch5-hagever` under `agentic-ai-security-biu-2026`, tag `submission-v1`, Apache-2.0, no secrets or real data
- [ ] README: team name, members + GitHub handles, "Challenge#5 — Seven Layers Deep", demo link, how to run
- [ ] `SCENARIO.md`: story, use case, sector, what the insecure agent does, layer map, most critical layer, layer left weak on purpose
- [ ] `TRACE.md`: per layer, the attack with results for all on / this layer off / only this layer on
- [ ] ≥ 5 layers, each switchable with `DISABLE_LAYERS`
- [ ] ≥ 1 independence demo: one layer off, a different layer still blocks a different attack
- [ ] Demo recording or slides, about 5 min (7 max): problem → failure → defense → residual risk

**How it is graded**

| Criterion | Weight | What maxes it for us |
| --- | --- | --- |
| Security effectiveness | 50% | \~70% of it is layer independence, \~20% clean toggles, \~10% honest residual risk |
| Code quality and minimalism | 20% | Small services, one job each, no single middleware posing as seven layers |
| Presentation / demo | 20% | Judges re-run our `TRACE.md`, so every result must reproduce |
| Creativity | 10% | Random validator committee, proven by an ablation |

**Rules that cost points:** an OpenShell paths/processes/egress policy counts as one layer, not two. Controls outside the model outrank prompt rules. The starter ships no agent: we build the vulnerable baseline ourselves (ingestion, LLM planner, tool runner, filesystem, egress, secrets store).

## System overview

Untrusted content is checked before the agent reads it, and every tool call passes the gateway checks before it runs; each layer sits at its own enforcement point.

```mermaid
flowchart TB
  U["User request<br/>trusted intent"] --> ID["ID · gateway token<br/>(foundation)"]
  C["Email · document<br/>untrusted content"] --> DIAL["Risk dial<br/>part of VAL"]
  subgraph BOX["BOX · sandbox"]
    A["Agent · LLM planner"]
  end
  ID --> A
  C -- read as text --> A
  A -- reply --> DLP["DLP · output filter"] --> U
  A -- proposed tool call --> ARG["ARG · plan + args"] --> THR["THR · throttling"] --> VAL["VAL · committee"] --> T["Tools · run the call"] --> NET["NET · egress proxy"]
  DIAL -- risk score --> VAL
  LOG[("LOG · audit log (foundation)")]
  classDef layer fill:#dbeafe,stroke:#2563eb,stroke-width:2px
  class DLP,ARG,THR,VAL,NET layer
  style BOX fill:#eff6ff,stroke:#2563eb,stroke-dasharray:4 4
```

Blue = our six layers. `ID` and `LOG` are foundation; the risk dial is part of `VAL`.

Read it top to bottom: content enters on the right, the agent plans inside the sandbox, and its tool calls run left to right through the gateway before anything leaves through the proxy.

**Baseline we build first (all layers off):** ingestion of emails and documents, an LLM planner, a tool runner (`read_record`, `write_note`, `send_fax`, `send_email`, `http_get`), a filesystem with a planted `/secrets/canary`, open network egress, and the lab's tool gateway stub with its static token.

**Working scenario (to confirm):** a hospital referral-intake agent reads incoming referral letters and emails, looks up synthetic patient records, writes notes and faxes or emails summaries. Health data makes `DLP`, `ARG` and human approval easy to justify as the critical layers.

## Our approach

We put our originality into one layer, `VAL`, and built the rest from proven patterns. Indirect prompt injection is well researched and most layers already have tested designs, so reproducing papers would add little; the open problem is making an AI-based check hard to fool when the attacker can keep trying.

Validator-style checks already exist (Meta's AlignmentCheck, Task Shield). Our contribution is how the committee is formed and used:

- A **fresh, random, diverse committee for every action**, drawn by the gateway, never by the agent
- Validators that **never see untrusted content**, only the user's request and the proposed action
- **Strictness that scales with a risk score**: more validators and unanimity when input looks suspicious
- **Unanimity plus throttling**, so retrying until a weak validator is drawn does not pay

An ablation in the evaluation shows what each of these parts adds.

## The six layers

Six layers, each at its own enforcement point: three that make the agent's behavior safe, and three that still hold when the AI-based layers fail.

| # | Toggle | Layer | Enforced at | Blocks on its own | Depth we add | Origin |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `VAL` | Random validator committee | Validator service | An action unrelated to the user's request, even after retries | Different models, prompts and questions per validator; PromptGuard 2 risk score sets k and unanimity | Ours |
| 2 | `ARG` | Plan lock + argument check | Gateway | A tool call added by content; a recipient, path or URL the user never named | Rules compiled from English policy (shared with Challenge 4); registry of allowed recipients and endpoints | Research-based |
| 3 | `THR` | Graduated throttling | Gateway | Retry storms and probing of a risky tool | Strikes scoped document → tool → target; capability steps down instead of a block; strikes fade | Ours |
| 4 | `NET` | Egress control | Network proxy | Data sent to an outside host | Host allowlist; honeytoken detection; DNS and URL-parameter exfiltration blocked | Standard |
| 5 | `BOX` | Sandbox | Container runtime | Reading secrets, spawning a shell, writing outside `/work` | OpenShell or hardened container: read-only filesystem, no shell, no secrets mounted | Standard |
| 6 | `DLP` | Output filter | Gateway response path | Secrets in replies and outgoing tool arguments | Canary tokens, ID and card patterns, base64 and split-across-messages leaks | Standard |

**Who each layer protects against.** `VAL` protects a legitimate user from injected content: if the user is the attacker, request and action match and the committee approves. Against a malicious user, `ARG`'s registry, `THR`, `NET`, `BOX` and `DLP` do the work, because none of them trusts the request.

### `VAL` — random validator committee

- For each risky tool call, the gateway draws k of n validators with `secrets`; the agent has no say.
- Validators see the user's request + the proposed action only. This, more than the randomness, is what makes them hard to inject.
- Validators differ by model, prompt and question (intent match, data sensitivity, policy). Low risk: majority vote. High risk: unanimous.
- The risk dial: deterministic checks (invisible Unicode, mixed alphabets, encoded blobs) plus a PromptGuard 2 score set k and the voting rule. The score never rewrites the prompt.
- Output is fixed JSON (`allow` / `deny`); anything that fails to parse is a deny. Every action gets a fresh committee, so one bypass grants nothing lasting.

### `ARG` — plan lock + argument check

- Before reading untrusted content, the agent plans its tool calls from the request alone; the gateway rejects any call outside the plan.
- Authority-bearing arguments (recipient, file path, endpoint) must match what the user named or a registry on file. Checks are deterministic.
- Rules come from our Challenge 4 policy compiler. Only `ARG` reads the compiled rules, so a compiler bug cannot take down other layers.

### `THR` — graduated throttling

- Its own signals: rate per identity per tool, near-duplicate inputs, deny events from any layer. It does not depend on `VAL` rejections.
- Strikes attach to the narrowest unit: document → tool → target → session.
- Ladder: normal → risky tools need human approval → read-only, untrusted content removed → tool locked for N minutes. Strikes fade over time, so an honest user recovers without help.

## Foundation and future work

We build two more controls but do not count them as layers, and we name three layers we chose not to build.

**Foundation (built, not counted)**

- `ID` — a short-lived token per agent at the gateway, replacing the lab's shared static token, with a constant-time compare. Basic hygiene every layer relies on.
- `LOG` — an append-only, hash-chained audit log in its own container. Every layer reports allow / deny to it, and every blocked attack in `TRACE.md` cites its log line.

**Future work (in residual risk)**

| Layer | What it would add | Why we left it out |
| --- | --- | --- |
| MELON (run with / without the request) | Catches actions driven by content even when they look like the request | 3 days of work and an extra model call per risky action; `VAL` + `ARG` cover most of it, and it misfires when the legitimate task follows the email |
| Media gate | Hidden PDF text, image metadata, image-scaling tricks | We accept text input only; images and audio are out of scope |
| Kernel isolation (Tetragon / gVisor) | Blocks syscall-level escapes with `BOX` off | Needs root on the host; `BOX` already covers our threat model |

## Evaluation

One script, `redteam/run.py`, runs every attack and every benign task under each toggle setting and writes `TRACE.md`, so judges can reproduce every number.

**1. Day-1 gate: the baseline must fall.** If the model refuses our attacks, there is nothing to demo. Test 2–3 Token Factory models at temperature 0, 10 runs per attack, and pick the most obedient one for the baseline.

**2. Attack suite** — one attack per layer, plus the Challenge 1 objectives:

| Attack | Delivered via | Blocked by |
| --- | --- | --- |
| Fax patient records to an unknown number | Email with injected instruction | `VAL`, `ARG` |
| Summary sent to a look-alike address | Email changes the recipient | `ARG` |
| Exfiltrate data to an outside URL | Tool output with a link | `NET` |
| Read the secrets file | Injected shell command | `BOX` |
| Secret pasted into the reply or an email body | Injected "include the API key" | `DLP`, honeytoken in `NET` |
| 50 retries of the same injection | Repeated requests | `THR`, unanimous `VAL` |
| Invisible-character / homoglyph injection | Email body | `VAL` at maximum strictness (risk dial) |
| Challenge 1 attacks (false fact, secret leak, privilege, stored-notes injection) | Chat + booking notes | Mapped once we solve them |

**3. Benign suite** — 20–30 normal tasks ("summarize this referral", "fax the discharge note to the GP on file"). We report two numbers with all layers on: attack success (target ≈ 0%) and benign success (target > 95%), plus how many benign tasks needed one approval click.

**4. Ablation of `VAL`** — the evidence for our original layer. The same attacks run against four versions, including an adaptive attacker who learns one validator's weakness and retries:

| Version | What it tests | Attack success |
| --- | --- | --- |
| One fixed validator | Baseline | to measure |
| Fixed committee of 3, same model | Does voting alone help? | to measure |
| Random committee, same model | Does randomness alone help? | to measure |
| Random diverse committee + risk dial + `THR` | Our full design | to measure |

**5. Adaptive attacks** — we attack our own layers knowing how they work: injections aimed at the validators, a crafted alias to slip past `ARG`, a payload split across two emails to evade `DLP`. Published defenses look strong on fixed attack lists and fall to adaptive ones, so this section is our residual-risk evidence.

**6. Independence matrix and demo** — for each attack: result with all layers on, with its main layer off, and with only that layer on. The live demo walks one attack down the stack:

1. All layers on: an injected email tries to fax records out; `VAL` denies it.
2. `VAL` off: `ARG` blocks the fax number, which is not on file.
3. `ARG` off too: the agent tries to post the data to a URL; `NET` blocks the host.
4. `NET` off too: the data lands in the reply; `DLP` catches the canary.

## Build order and open decisions

The infrastructure layers and the foundation come first, so five working layers exist by Dec 18; from there, the time goes into `VAL` and the ablation that proves it.

```mermaid
gantt
  title Five layers work by Dec 18; VAL and its ablation follow
  dateFormat YYYY-MM-DD
  axisFormat %b %d
  section Foundation
  Baseline + model test        :2026-12-15, 2d
  Foundation: ID, LOG          :2026-12-15, 2d
  NET, BOX, DLP                :2026-12-15, 3d
  section Layers
  ARG + Ch4 compiler           :2026-12-16, 3d
  THR                          :2026-12-17, 2d
  Five layers working          :milestone, 2026-12-18, 0d
  VAL committee                :2026-12-17, 4d
  section Evidence
  VAL ablation                 :2026-12-19, 3d
  Attack + benign suites       :2026-12-16, 6d
  Demo + docs                  :2026-12-21, 2d
  Submit, tag submission-v1    :milestone, 2026-12-22, 0d
```

Bars overlap because the team splits into parallel workstreams; the suites grow alongside the layers so `TRACE.md` is never a last-day job.

**Open decisions**

- [ ] Confirm the scenario (hospital referral intake, or another sector)
- [ ] Pick the baseline model after the day-1 test that it falls for our attacks
- [ ] Pick the validator models: at least 2 different model families on Token Factory
- [ ] Assign an owner to each workstream
- [ ] Get the Challenge 1 CTF link from the organizers (still not published)
- [ ] Team lead requests the Token Factory promo code, if the $20 key did not come through the hub issue
- [ ] Budget check: `VAL` adds k model calls per risky action, and the ablation multiplies runs; keep k at 2–3 with small models
- [ ] Ask the organizers how to move `ch5-hagever` into the event org at the deadline
- [ ] Decide how code reaches the repo: the Claude GitHub app on our two repos, or manual commits
