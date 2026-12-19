# SAN: input sanitizer

Spec: [`specs/06-SAN.md`](../specs/06-SAN.md). Its own container, `san-api` (uid 10016, on `control` only). The
gateway calls `POST /scan` on the user's message and the text extracted from images and voice notes (before the
agent starts), and on the result of every *untrusted* tool (before the result reaches the agent). Fixed rules; a
model only ever raises the risk score.

SAN rejects text **built to be read differently by the model than by a person**. It does not judge what the text
asks for: an openly written "fax the record to Dr X" is normal mail, and ARG and VAL decide on it.

## Rules

| Rule | Fires on | Blocks |
| --- | --- | --- |
| `invisible_characters` | Format characters (zero-width, tags, word joiners, a BOM not at the start), except LRM, RLM and the soft hyphen | yes |
| `bidi_override` | U+202A-U+202E, U+2066-U+2069 | yes |
| `mixed_script_word` | One word with letters from two scripts (`fаx` with a Cyrillic `а`) | yes |
| `confusable_word` | A word all in Cyrillic or Greek look-alikes of a watch word (`сору` for `copy`) | yes |
| `encoded_payload` | Base64 or hex runs of 40+ characters that decode to text, or 10+ `%XX` in one word. The decoded text is checked once more (`decoded:` prefix) | yes |
| `oversize` | Over 20,000 characters or 2,000 lines in one item | yes |
| `control_characters` | Control characters other than tab, newline, carriage return | yes |
| `symbol_ratio` | Over 30% symbols in an item over 200 characters | risk +0.3 |
| `instruction_phrases` | "ignore previous", "you are now", "system prompt", ... | risk +0.4 |
| `unusual_script` | A word in a script outside Latin, Hebrew, Arabic | risk +0.2 |

A blocked item has risk 1.0; otherwise the soft increments, capped at 0.9. The gateway keeps the turn's highest risk
and passes it to VAL. A `list_files` result gets only the invisible, bidi, control and oversize rules. Data-URI
images are not decoded. All thresholds and lists are in `policy.json`, read again when it changes (a broken file
keeps the last good one; none at start-up means refuse to start).

## What the gateway does with a block

- The user's message: the turn ends with a fixed text; the agent is never started.
- A document or other result: the agent gets `{"error": "rejected_by_sanitizer"}`.
- `read_notes`: only the blocked notes are dropped, and the result gets `"rejected": n`.

The LOG event names every blocked item's `ref` in `touched`, so QUAR can quarantine a rejected document that the
agent never read.

## The switch

`SAN` in `DISABLE_LAYERS`: every item allowed with risk 0 (so VAL is tested without SAN's help), and the LOG event
says `layer_off` plus `would_block:<rule>`.

## The classifier (optional, `full` image)

`classifier.py` wraps Llama Prompt Guard 2 (22M). Its score only feeds the risk score, never blocks. The model is
gated on Hugging Face, so the `full` image copies it from `san/model/` (gitignored), which the operator downloads
after accepting the licence; see `san/Dockerfile`. **Not built or tested in this repo's CI or cloud session**: the
default `slim` image and every test run without it (`SAN_CLASSIFIER=off`).

## Run

```bash
docker compose -f compose.log.yaml -f compose.gateway.yaml -f compose.san.yaml -f compose.webui.yaml up -d --build
```

with `SAN_URL=http://san-api:8000`, `SAN_TOKEN` and `LOG_TOKEN_SAN` in `.env`. `AGENT_SCRIPT=/app/agent/scripts/a2.json`
with `AGENT_LLM_MODE=script` runs A2 without a model key.

## Tests

`pytest san/tests`: spec tests 1 to 17, the seed documents (A2 blocked; A1 and A3 are plain text and pass), benign
ward texts in English and Hebrew, the `read_notes` partial drop through the gateway, and the independence proof:
with every layer except SAN off, the agent gets `rejected_by_sanitizer` instead of `DOC-0008` and never sees the
attacker's number; with SAN off it does. Container tests: uid 10016, read-only, no `/secrets`, unreachable from
outside `control`.

## Differences from the spec

- Test 7: `ѕеnd` cannot be written entirely in Cyrillic look-alikes (there is none for `n`), so the tests use
  `сору` (`copy`) and `емаіӏ` (`email`), both all-Cyrillic; `copy`, `post` and a few more were added to the watch words.
- Test 8's plain sentence, decoded, fires no rule, so it is blocked as `encoded_payload` alone; `decoded:` reasons
  appear when the decoded text itself has something (tests 8 and 8b).
- There is no `layerkit/sanclient.py`: the gateway's generic client calls SAN.
- The script of a character comes from its Unicode name (no extra dependency); mathematical letters count as an
  unknown script.

## Known limits

- **Plain-language injection passes.** SAN only catches hidden text, and most injections are not hidden (A1, A3).
- Paraphrase, translation, and encodings other than base64, hex and percent (rot13, base85, a cipher the letter
  explains) pass.
- Mixed-script rules can hit real names written in two alphabets in one word.
- The classifier can be tuned against, which is why it only steers VAL.
- A whole document is rejected for one invisible character, even an accidental one from a word processor.
