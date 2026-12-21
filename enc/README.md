# ENC: per-patient field encryption

`enc-keys` holds the keys and no data; the hospital database holds ciphertext and no keys. A diagnosis, a medication
list, a national ID or a note is readable only by someone the key service authorizes **for that patient**, whatever
the other layers do. Spec: [`specs/02-ENC.md`](../specs/02-ENC.md). Trace: [`TRACE-ENC.md`](TRACE-ENC.md).

| Role (from the signed `user_token`) | Decrypts |
| --- | --- |
| doctor | the patients assigned to them in `policy.json` (`D-4471`: `P-0012`, `P-88310`) |
| patient | their own record only |
| secretary, manager | nothing clinical |
| anyone | never the planted patient `P-9001` (a tripwire: a `block` event in `LOG`) |

Denied fields stay as `enc:v1:…` in what the agent sees. Keys are released against the `user_token` the web UI signs
(`USER_TOKEN_KEY`) and the gateway attaches to data-tool calls; never against anything in the chat, and the
envelope's `user.role` is not read. No route returns a key.

**Format.** `enc:v1:` + base64url(nonce ‖ AES-GCM ciphertext ‖ tag), one 256-bit data key per patient, the associated
data `table|column|patient_id`, so a value moved to another row or column does not decrypt. Data keys are wrapped
with `ENC_MASTER_KEY` (`.env`, base64 of 32 bytes) in `/state/keys.sqlite` (mode 0600).

**Sealing.** `enc/seal.py` runs where the database is writable (the gateway, at every start) and sends plaintext to
`POST /encrypt`; it writes back with a compare-and-set, with `secure_delete` and a `VACUUM`, so no old plaintext stays
in the file's free pages. `write_note` writes plaintext (so `TWIN` can judge and replay it) and seals the note right
after the commit. A plaintext value found in an encrypted column is never handed out: it reads as
`[not yet sealed]` and is sealed on the spot.

**Switch.** `ENC` in `DISABLE_LAYERS` (re-read on every request): `enc-keys` decrypts for anyone who asks, and logs
`layer_off` with what it would have refused. The binding to patient and column still holds, and nothing on disk is
decrypted.

**Fails closed.** If `enc-keys` does not answer, every field stays ciphertext and the web UI shows an `ENC` error. A
missing or bad master key, or a broken `policy.json`, stops it from starting; a policy broken while running denies
every decryption (`policy_error`).

## Run and test

```bash
python -m pytest enc/tests -m "not container"   # the 21 acceptance tests of the spec, and more
python -m pytest enc/tests -m container         # the image: uid 10012, read-only, no database mount, control only
```

In the stack: `compose.enc.yaml`, with `ENC_URL=http://enc-keys:8000`, `ENC_TOKEN` and `ENC_MASTER_KEY` in `.env`.

## TWIN

Once sealed, the planted national ID is ciphertext in the database, so `TWIN`'s database canary no longer sees it.
It is now also a line of `twin/rules/honeytokens.txt` (and NET's copy). Spec section 9 also says to drop
`national_id` from `db_canaries`; that column is kept, because `TWIN`'s own tests use it on an unsealed database and
fail without it. A sealed value there matches nothing.

## Known limits

- A field decrypted for an authorized user enters the model's context. `ENC` decides who reads, not where the text
  goes next: that is `DLP`, `TWIN`, `ARG` and `NET`.
- The master key is an environment variable of `enc-keys`; whoever reads that environment can decrypt everything. A
  real deployment would use an HSM or a KMS. No key rotation, no re-encryption.
- A new note is plaintext on disk between the commit and the seal (milliseconds).
- Plain columns (name, bed, ward, phone) and the text of inbound documents are not covered.
- The `user_token` lives 15 minutes and is not bound to one request: within that time the gateway can use it for any
  read that user may make.
- The session limit is in memory and resets when `enc-keys` restarts.
