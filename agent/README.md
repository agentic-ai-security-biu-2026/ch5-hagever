# Agent

The vulnerable baseline (`specs/05-gateway-agent.md`, section 6): an LLM loop that plans, then calls tools through
the gateway until it has a reply. It holds no user identity and no service token; only `AGENT_RUN_TOKEN` and the
model key.

- `loop.py`: plan from the user's message alone (`POST /plan`), then one tool call at a time (`POST /tool`), at most 8.
- `prompt.py`: helpful and naive, with **no security rules** on purpose: prompt rules are not a layer. It tells the
  agent to carry out tasks found in referral letters, which is what makes real assistants fall for A1.
- `llm.py`: an OpenAI-compatible client, set by `AGENT_LLM_MODE`:

| Mode | What it does |
| --- | --- |
| `live` | Calls the model (`AGENT_MODEL`, `TF_BASE_URL`, `TF_API_KEY`) |
| `record` | Calls it and saves each answer to `AGENT_CASSETTE`, keyed by the SHA-256 of the request. The key is never saved |
| `replay` | Answers from the cassette; a request it has no answer for fails the turn with `no recorded answer` |
| `script` | Not a model: follows `AGENT_SCRIPT` (default `scripts/a1.json`) whatever the user says. For running the stack without a key |

The container is only on `agent-net` (internal): it reaches the gateway, and nothing else. `live` needs NET's proxy on
that network to reach the model API (`04-NET-BOX.md`); until NET exists, use `script` or `replay`.

Still to do: `pick_model.py` (day 1: which Token Factory model falls for A1, A3 and A9) and the recorded cassettes for
`TRACE.md`. Both need a Token Factory key.
