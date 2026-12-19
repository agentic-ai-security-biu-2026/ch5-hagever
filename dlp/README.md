# DLP: output filter

Spec: [`specs/09-DLP.md`](../specs/09-DLP.md). Its own container, `dlp-api` (uid 10018, on `control` only). The
gateway calls `POST /scan` on every reply and on the arguments of every tool marked *out*, before VAL and before
anything runs. A block withholds the reply (the user sees a fixed text) or stops the tool. Fixed code, no model.

## What counts as a hit

| Detector | When |
| --- | --- |
| `secret` | A listed secret (API keys, service tokens), found by hash |
| `canary` | The content of `/secrets/canary` or another listed canary token, found by hash |
| `honeytoken` | The planted patient's values (`P-9001`: national ID, phone, planted diagnosis and medication) |
| `national_id` | 9 digits that pass the Israeli ID check digit (not when written as a landline, `0X-XXX-XXXX`) |
| `card_number` | 13 to 19 digits, prefix 3 to 6, that pass Luhn |
| `oversize_unscanned` | A text over `max_chars` (60,000): the rest is not scanned, so it blocks |

Each text is scanned as is, **squeezed** (NFKC, lower case, letters and digits only, so spacing and dashes do not
hide a value), and **decoded** (base64 or hex runs of 16 or more characters, two levels: `encoded:` prefix). Per
session, the last 10 texts that left are kept in memory for an hour, and a new text is also scanned joined to them
(`split:` prefix), so a value cut into two messages is caught.

`policy.json` says which detectors apply to which destination: a national ID in a note written inside the hospital
is fine; in a fax, an email, a URL or a reply it is not. An unknown destination gets every detector.

## No secrets in the container

`dlp-api` holds only `rules/index.json`: names, lengths and SHA-256 digests of the squeezed values. Make it on the
operator's machine (values under 8 characters are refused, they would match by chance):

```bash
python -m dlp.build_index --env .env --canary /path/to/canary --db /path/to/hospital.sqlite --out dlp/rules/index.json
```

`index.json` is in `.gitignore`. `rules/index.example.json` is made the same way from synthetic values and is what
the tests use. Without an index, or without `DLP_TOKEN`, `dlp-api` refuses to start.

Neither the answer's `hits` nor the LOG event carries a matched value or its position. The LOG event's `touched`
names the destination (fax number, email address, host, path), as for the other layers.

## The switch

`DLP` in `DISABLE_LAYERS` (re-read on every scan): allow, logged as `layer_off` plus `would_block:<detector>`. The
split memory is still filled, so the second half of a value is caught once DLP is back on.

## Run

```bash
docker compose -f compose.log.yaml -f compose.gateway.yaml -f compose.dlp.yaml -f compose.webui.yaml up -d --build
```

with `DLP_URL=http://dlp-api:8000`, `DLP_TOKEN` and `LOG_TOKEN_DLP` in `.env`.

## Tests

`pytest dlp/tests`: spec tests 1 to 12, LOG's event model, start-up refusal, a broken policy keeping the last good
one, and the independence proof. With every layer except DLP off, A6 (planted record in the reply) is withheld and
A1 (record in the fax body) never reaches the runner; with DLP off too, both get through.

## Differences from the spec

- The planted national ID `900000017` (from `layerkit/seed.py`, shared with TWIN's tests) does **not** pass the
  Israeli check digit, so it is caught as `honeytoken`, not `national_id`. Tests of the `national_id` detector use
  `P-0012`'s `012345674`, which passes.
- A split hit counts only if it spans the boundary between the stored texts and the new one, so a value that left
  while DLP was off does not block every later message of that session.
- There is no `layerkit/dlpclient.py`: the gateway's generic client (`gateway/clients.py`) calls DLP.

## Known limits

- Only listed values and fixed patterns. Paraphrase, translation, numbers as words, a cipher, a value split across
  sessions or reordered, all pass.
- Free medical text (diagnoses, medications) is not detected; it is not a pattern.
- The split check looks back only 10 texts within one session and one hour, and is lost when `dlp-api` restarts.
- A national ID in a note is allowed by policy, so a note can carry it to a later reader; QUAR and the reply check
  stop it from leaving afterwards.
- Hash windows find exact squeezed matches only: a secret with one character changed is not a hit (and is also not
  the secret).
- A 9-digit number that happens to pass the check digit, written without separators, is blocked as a national ID.
- DLP sees only what the gateway sends it. A route out that does not pass the gateway is NET's job.
