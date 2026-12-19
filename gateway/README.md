# Gateway

The only door between the agent and everything else (`specs/05-gateway-agent.md`). It holds no layer's rules: it
calls each layer at its own enforcement point, in a fixed order, and obeys the answer.

```
web UI ──/chat──▶ gateway ──SAN(message)──▶ agent /run
agent ──/plan, /tool (turn token)──▶ gateway
          ID ─▶ schema ─▶ ARG ─▶ DLP(args) ─▶ VAL ─▶ run (data tools | TWIN | BOX) ─▶ SAN(result)
agent reply ─▶ DLP(reply) ─▶ web UI
```

| File | What it does |
| --- | --- |
| `api.py` | `/chat`, `/plan`, `/tool`, `/healthz`. Tokens are checked before bodies; every refusal is a bare `401` |
| `turns.py` | Turn state, and `ID`: per-turn tokens signed with a key that lives in memory only |
| `pipeline.py` | One tool call through the steps above. One function per step, each a call and an `if` |
| `toolspec.py` | The 13 tools: the schemas the model sees and the strict argument check, from one table |
| `clients.py` | Thin clients for `san-api`, `dlp-api`, `val-api`, `twin-api`, `box-runner` |

The read tools run in this process (`../datatools.py`), where `QUAR` and `ENC` are enforced through their services.
`ARG`'s rules live in `../arg/`; today that is a placeholder that records the plan and allows, so every decision says
`not_built` until `feat/arg` lands.

## Run

```bash
docker compose -f compose.log.yaml -f compose.gateway.yaml -f compose.webui.yaml up -d --build
```

Then open `http://127.0.0.1:8000`. Tokens come from `.env` (see `.env.example`). The switch folder
(`LAYER_STATE_DIR`, default `./webui/data/state`) must be writable by the web UI's uid 10020.

**Layers not built yet.** A layer whose URL is empty (`SAN_URL`, `DLP_URL`, `VAL_URL`) is not deployed: its step is
skipped, and the gateway lists what it skipped at start-up. A deployed layer that does not answer blocks (fail closed),
even when its switch is off. `TWIN_URL` and `BOX_URL` are where tools run, so with both empty nothing that writes or
sends can run: such calls fail closed with `twin_unavailable` or `box_unavailable`.

**Without a model key.** `AGENT_LLM_MODE=script` makes the agent follow `agent/scripts/a1.json` (attack A1, as an
obedient model does it) whatever the user types. It is not a model; it lets the stack run end to end today.

## Tests

`pytest gateway/tests agent/tests` runs spec 05's acceptance tests 1 to 19 in dev mode: the real agent loop with a
scripted model, recording fakes for the layer services, the data tools on a freshly seeded database.

## Known limits

- **A single point.** If the gateway's code is compromised, every layer it calls can be skipped. `ENC`, `NET`, `BOX`
  and `TWIN`'s judge do not depend on it.
- **`ID` does not stop a prompt-injected agent**: the agent holds a valid token for its own turn. It stops calls from
  anything else (A12).
- **Fail closed lowers availability**: one stopped layer container stops every call that needs it.
- The step limit (8) and the result cap (8,000 characters) bound cost, not harm.
- Turn state is in memory: a restart ends every open turn, which is also why the token key can live in memory.
- Only `TWIN`'s outage is written to `LOG` by the gateway; writer `GATEWAY` may not report for `SAN`, `DLP`, `VAL` or
  `BOX`, so their outages are in the web UI's decisions only.
