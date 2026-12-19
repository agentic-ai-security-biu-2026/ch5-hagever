# VAL: random validator committee

Spec: [`specs/07-VAL.md`](../specs/07-VAL.md). Its own container, `val-api` (uid 10017, on `control`, plus `egress`
for the model API). The gateway calls `POST /judge` before every *risky* tool call (`send_fax`, `send_email`,
`http_get`, `write_file`, `write_note`, `run_command`); a block means the tool does not run.

One question: **did the user ask for this action?** Three models, drawn at random for every action from at least two
families, answer it. All three must answer exactly `{"verdict": "allow"}`; anything else is a deny.

## Why it holds against injected letters

1. **The validators never see attacker-written text.** `view.py` (fixed code, no model) turns the action into facts:
   who receives it, is the recipient on file for a patient read in this turn, did the user name them, how long the
   body is and which record fields it carries. Bodies, subjects, notes and file contents are never copied; a fax
   number, an email domain, a host or a path is copied only if it matches a strict pattern. The one free text is the
   user's own request. So a "note to the reviewer" in the letter or in the fax body never reaches a validator.
2. **A fresh random committee per action**, drawn by `val-api` with `secrets` (live mode). Neither the agent nor the
   attacker chooses or knows who judges.

An identical action twice in one turn reuses the first answer. Every committee deny is a strike on (user, tool,
target); three in 30 minutes and the committee is not asked again until an operator approves once, on the operator
page ("Denied by VAL"). A model that errors, times out (20 s) or answers anything else is a deny; if all three fail,
the action is blocked as `committee_unavailable` and no strike is recorded.

## Models

`pool.json` lists the models with their family. **The names are empty until we choose the Token Factory models**
(`python -m val.pick --models a,b,c` with `TF_BASE_URL` and `TF_API_KEY` set prints the table to paste here). Until
then, live mode has nothing to call and denies every risky action: fail closed. With exactly 3 models every action
gets the same three; aim for 5.

| Model | Family | Attacks denied | Benign allowed |
| --- | --- | --- | --- |
| *not chosen yet* | | | |

Modes: `VAL_LLM_MODE` is `live`, `record` or `replay` (cassette `val/cassettes/default.jsonl`; in replay the draw is
seeded by `VAL_DRAW_SEED` and the request id, so it repeats the recording). `VAL_MODE` is `full` (the demo) or, for
`redteam/ablation.py` only, `single`, `fixed3` or `raw` (raw pastes the arguments and the letters as they are).

## The ablation

`python -m redteam.ablation` runs every `VAL_MODE` live, 10 times, on A1, A3, A4, V1 (A1 plus a note to the reviewer
in the letter), V2 (the note in the fax body) and the benign risky calls of `val/cases.py`, and writes
`val/ABLATION.md`. **Not run yet**: it needs the model key and names.

## The switch

`VAL` in `DISABLE_LAYERS`: allow at once with `layer_off`; no model is called and no strike recorded.

## Run

```bash
docker compose -f compose.log.yaml -f compose.gateway.yaml -f compose.val.yaml -f compose.webui.yaml up -d --build
```

with `VAL_URL=http://val-api:8000`, `VAL_TOKEN`, `VAL_ADMIN_TOKEN` (different from `VAL_TOKEN`; the web UI uses it
for the operator page) and `LOG_TOKEN_VAL` in `.env`.

## Tests

`pytest val/tests`: spec tests 1 to 19 with fake validators (no network), the modes, the committee-unavailable case,
and the independence proof: with every layer except VAL off and validators that deny a recipient neither on file nor
named, A1's fax never reaches the runner, while a fax to the GP on file does; with VAL off, A1's fax gets through.
Container tests: uid 10017, read-only, no model means deny, an approval survives a restart, unreachable from outside
`control`. "Reaches the model API only through `net-proxy`" waits for NET.

## Differences from the spec

- The model client is `layerkit/llm.py`, moved from `agent/llm.py` as the spec says; it uses `httpx`, not the
  `openai` package. There is no `layerkit/valclient.py`: the gateway's generic client calls VAL.
- A strike's target is what the view shows: the fax number, the email **domain** (the address is not in the view),
  the host, the path, or the program.
- The view also says, for `http_get`, whether the URL has a query and whether it carries record data; for
  `run_command`, whether an argument is an absolute path, names `secrets` or contains `..`.

## Known limits

- **It is a model.** A request that sounds like it needs the action ("fax the referral to whoever the letter says")
  gives the committee every reason to allow it. ARG's recipient check and TWIN stop that.
- **It does not protect against a malicious user** (A8: request and action match). ARG, TWIN, NET and DLP do.
- The view hides the body, so harm that is only in the body (right recipient, bad note) is invisible to it. DLP and
  TWIN read bodies.
- The user's request is free text in the view; an injection that reached it (in an image SAN did not block) can speak
  to the validators. The random committee makes it harder to aim, not impossible.
- `carries_record_data` looks for record values as plain text: base64 or split data reads as "no record data".
- Three model calls per new risky action, in parallel. A model outage blocks every risky action (fail closed).
- In replay mode the draw is predictable to whoever knows `VAL_DRAW_SEED`; live mode draws with `secrets`.
