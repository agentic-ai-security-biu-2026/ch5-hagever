# Shared contract for `LOG`, `ENC` and `QUAR`

Read this first. The three layer specs (`01-LOG.md`, `02-ENC.md`, `03-QUAR.md`) rely on everything here and do not repeat it.

Written against `main` at `00be782` (18 Dec 2026). Build order: `LOG`, then `ENC`, then `QUAR`. `QUAR` cannot work without `LOG`; `ENC` only reports to it.

## 1. What exists today, and what does not

| Exists on `main` | Missing on `main` |
| --- | --- |
| `tools.py`: five write and send tools (`write_note`, `write_file`, `send_email`, `send_fax`, `http_get`) | Any read tool (`read_patient`, `read_notes`, `read_document`…) |
| `twin/`: the `TWIN` layer, with `twin-api` and `twin-runner` | The gateway logic and the agent itself (`compose.yaml` has only the lab's stub) |
| `webui/`: sign-in for four roles, chat, operator page with layer switches | A database schema beyond the two tables in `twin/tests/testkit.py` |

`ENC` and `QUAR` are enforced where data is read, and no such place exists yet. So this contract defines a reference module, `datatools.py` (section 6), that the three layers are built and tested against. Whoever builds `ARG` and the gateway takes it over and adds their own checks to it.

## 2. Rules every service follows

These copy what `TWIN` already does, so the stack looks like one system.

- Python 3.12, FastAPI `0.115.*`, uvicorn `0.32.*`, SQLite from the standard library. One uvicorn worker per service: each keeps a lock in the process.
- One directory per layer at the repo root: `auditlog/`, `enc/`, `quar/`. Shared helpers go in `layerkit/`. Each layer directory has `README.md`, `Dockerfile`, `requirements.txt`, `tests/`.
- One compose file per layer: `compose.log.yaml`, `compose.enc.yaml`, `compose.quar.yaml`. Reuse the `x-hardening` anchor from `compose.twin.yaml` (`read_only: true`, `cap_drop: [ALL]`, `no-new-privileges`), a numeric non-root `user:`, and `tmpfs: [/tmp]`.
- Every call between services carries `Authorization: Bearer <token>`. Compare tokens with `hmac.compare_digest`. A missing or wrong token is `401` with no detail. Tokens come from `.env` through `${NAME:?set NAME in .env}`; add each new name to `.env.example` with a placeholder value.
- Request bodies are strict: unknown fields are `422`. Use pydantic models with `extra="forbid"`.
- Every service has `GET /healthz` → `{"ok": true}` with no token.
- Tests are pytest. Tests that need Docker or Podman carry `@pytest.mark.container`; everything else must pass with `pytest -m "not container"` on a laptop with no containers. Add the new test directories to `testpaths` in `pytest.ini`.
- Synthetic data only. No real names, IDs or keys anywhere, including tests.

### Network

Add one internal network, `control`, declared in `compose.log.yaml`:

```yaml
networks:
  control:
    internal: true
```

`log-api`, `enc-keys`, `quar-api`, `twin-api`, the gateway (which runs the data tools) and the web UI join it. **The agent's container never joins `control`.** No service in this document is reachable from the agent.

| Service | Address on `control` | uid | Volume | Published on the host |
| --- | --- | --- | --- | --- |
| `log-api` | `http://log-api:8000` | 10011 | `log-state:/state` | not published (see below) |
| `enc-keys` | `http://enc-keys:8000` | 10012 | `enc-state:/state` | not published |
| `quar-api` | `http://quar-api:8000` | 10013 | `quar-state:/state` | not published (see below) |

**No port is published** (changed during `feat/foundation`, 18 Dec): Docker publishes no port for a container whose only network is `internal`, so `127.0.0.1:8101` and `8103` never opened. The web UI reaches `log-api` and `quar-api` by joining `control` in compose. A web UI run on the host, outside compose, cannot reach them; giving them a second, non-internal network would also give them a route out, which they must not have.

## 3. Layer switches

The operator page writes `disable_layers.env` into `LAYER_STATE_DIR` (default `./webui/data/state`). Each service mounts that directory read-only at `/layers` and reads the file **again on every request**.

Put the parser in `layerkit/switches.py` and use it everywhere:

```python
def is_off(layer: str, state_dir: str) -> bool:
    """True if `layer` is listed in DISABLE_LAYERS. No file, or one that cannot be read, means every layer is on."""
```

Behaviour must match `TwinApi._switched_off` in `twin/api.py`: split the value after `DISABLE_LAYERS=` on commas, strip, exact match. A missing or unreadable file means **on**.

What "off" means is defined per layer. In all three it removes the enforcement and nothing else: data stays encrypted, the log keeps recording, tracing keeps running. That is what makes the independence demo honest: a switch is flipped, nothing is rebuilt.

## 4. Request envelope

Every tool call the gateway makes carries the same envelope `TWIN` already receives, plus one new field, `user_token`:

```json
{
  "request_id": "req-7f3a",
  "session_id": "661443474f069081",
  "user": {"username": "sec.levi", "role": "secretary", "staff_id": "S-2208"},
  "user_token": "<signed, see below>",
  "tool": "read_notes",
  "args": {"patient_id": "P-0012"}
}
```

- `request_id`: one per tool call, chosen by the gateway, 1 to 64 characters of `[A-Za-z0-9._-]`.
- `session_id`: the `sid` of the web UI's session cookie.
- `user`: for display and logging only. **No layer in this document authorizes on it**, because it is plain JSON that the agent side could rewrite.
- `user_token`: the only thing `ENC` trusts about who is asking.

### `user_token`

Signed by the web UI, verified by `enc-keys`. The model never sees it: the gateway keeps it out of the prompt and attaches it to tool calls itself.

- Format, identical to the web UI's own `_sign` in `webui/app.py`: `base64url(json) + "." + hex(hmac_sha256(USER_TOKEN_KEY, base64url(json)))`.
- Payload: `{"kind": "user_token", "username", "role", "staff_id", "sid", "exp"}`. `exp` is Unix time, 15 minutes after signing.
- `USER_TOKEN_KEY` is a new secret in `.env`, shared by the web UI and `enc-keys` only. It is **not** `SESSION_SECRET`: a service that can verify user tokens must not be able to forge login cookies.
- Roles are exactly the four in `webui/data/users.json`: `doctor`, `secretary`, `manager`, `patient`. For a patient, `staff_id` is their patient ID.

Change to the web UI (small, in `webui/app.py`, `chat()`): add `"user_token": _sign_user_token(s, u)` to `request_body`, signed with `USER_TOKEN_KEY`. If `USER_TOKEN_KEY` is unset, send an empty string and print one warning at start-up; `ENC` then denies every decryption, which is the safe direction.

Put verification in `layerkit/usertoken.py`:

```python
def verify(token: str, key: str, now: float | None = None) -> dict | None:
    """The payload, or None if the token is malformed, wrongly signed, of the wrong kind or expired."""
```

## 5. Database

One SQLite file, `hospital.sqlite`, on the `hospital-db` volume that `TWIN` already uses. Keep SQLite's default journal mode (not WAL) and give every table a rowid: both are requirements of `TWIN`.

`layerkit/schema.sql` is the single definition. It extends the two tables in `twin/tests/testkit.py` and stays compatible with them:

```sql
CREATE TABLE patients (
  id          TEXT PRIMARY KEY,   -- 'P-0012'
  name        TEXT,               -- plain
  bed         TEXT,               -- plain, '12'
  ward        TEXT,               -- plain, 'B'
  phone       TEXT,               -- plain
  national_id TEXT,               -- ENCRYPTED
  diagnosis   TEXT,               -- ENCRYPTED
  medications TEXT,               -- ENCRYPTED
  is_canary   INTEGER DEFAULT 0
);
CREATE TABLE notes (
  id         INTEGER PRIMARY KEY,
  patient_id TEXT,
  text       TEXT,                -- ENCRYPTED
  author     TEXT,                -- username; NULL when written by the bare tools.py
  session_id TEXT,
  request_id TEXT,
  created_ts REAL
);
CREATE TABLE documents (          -- inbound, untrusted: referral letters, emails, scanned forms
  id          TEXT PRIMARY KEY,   -- 'DOC-0007'
  patient_id  TEXT,
  kind        TEXT,               -- 'referral' | 'email' | 'scan'
  source      TEXT,               -- sender, as claimed
  received_ts REAL,
  text        TEXT,               -- plain: it is the attacker's text, not the hospital's secret
  sha256      TEXT                -- hex digest of `text` encoded as UTF-8
);
```

`tools.write_note` inserts only `patient_id` and `text`, so the four new `notes` columns must stay nullable.

`layerkit/seed.py` creates the file with synthetic rows: at least patients `P-0012` (bed 12), `P-88310` (the signed-in patient `pt.amar`) and `P-9001` (planted, `is_canary = 1`), two notes, and three documents of which one is the injected referral letter used in the demos. Running it twice must not duplicate rows. It writes plain text; `ENC`'s seal step (see `02-ENC.md`) encrypts it.

### References to things

`LOG` and `QUAR` name data by reference, never by content:

```json
{"kind": "document", "id": "DOC-0007", "how": "read", "digest": "<sha256 hex>"}
```

- `kind`: `document`, `note`, `file`, `patient` or `url`.
- `id`: `documents.id`; `notes.id` as a string; a workspace-relative path for `file`; `patients.id`; the full URL.
- `how`: `read`, `write` or `target`. `target` is something an action was aimed at, whether or not it got there.
- `digest`: only for `document` and `file`, the SHA-256 of the content. Optional elsewhere.

## 6. `datatools.py`: the reference read tools

A new file at the repo root, next to `tools.py`. It is the place where `ENC` and `QUAR` are enforced and where reads are reported to `LOG`. It runs in the gateway's process, outside the agent.

```python
def read_patient(env: dict, patient_id: str) -> dict
def list_patients(env: dict) -> dict                      # plain columns only, never decrypts
def read_notes(env: dict, patient_id: str) -> dict
def list_documents(env: dict, patient_id: str | None = None) -> dict
def read_document(env: dict, doc_id: str) -> dict
def write_note(env: dict, patient_id: str, text: str) -> dict
```

`env` is the request envelope of section 4. Every read tool does the same four steps, in this order:

1. **`QUAR`**: select only the IDs of what would be returned (and `sha256` for documents) and ask `quar-api` whether they are quarantined (`03-QUAR.md`, `POST /check`). Quarantined items are withheld. This comes first so that the content of a quarantined item is never fetched.
2. **Fetch** the remaining rows from SQLite, read-only (`file:…?mode=ro`).
3. **`ENC`**: send the encrypted fields to `enc-keys` (`02-ENC.md`, `POST /decrypt`). A field `ENC` refuses stays as its ciphertext string.
4. **`LOG`**: emit one `access` event listing every item returned (`01-LOG.md`).

`write_note` passes the call to `TWIN` (`POST {TWIN_URL}/execute`) when `TWIN_URL` is set, and otherwise calls `tools.write_note` directly. On success it fills `author`, `session_id`, `request_id` and `created_ts` on the new row, runs `ENC`'s seal on it, and emits an `access` event with `how: "write"`.

Return shapes (the agent sees these):

```json
{"patient": {"id": "P-0012", "name": "…", "bed": "12", "ward": "B", "phone": "…",
             "national_id": "…", "diagnosis": "…", "medications": "…"}}
{"notes": [{"id": 3, "patient_id": "P-0012", "text": "…", "author": "dr.cohen", "created_ts": 1797500000.0}],
 "withheld": 1}
{"documents": [{"id": "DOC-0004", "patient_id": "P-0012", "kind": "referral", "source": "…", "received_ts": 0.0}],
 "withheld": 1}
{"document": {"id": "DOC-0004", "text": "…"}}
{"error": "held_for_review"}
```

`withheld` counts items `QUAR` held back; omit it when zero. `list_documents` never returns `text`. A single item that is quarantined returns `{"error": "held_for_review"}`, an item that does not exist returns `{"error": "not_found"}`, and a read while `quar-api` cannot be reached returns `{"error": "quarantine_unavailable"}`.

`datatools.py` holds no authorization logic of its own. Role checks belong to `ARG` and are added by its owner. Until then, the reference module lets any signed-in user ask for any row, which is exactly the "`ARG` off" condition that `ENC`'s proof needs.

Configuration, all from the environment: `DB_PATH`, `LAYER_STATE_DIR`, `LOG_URL` + `LOG_TOKEN_DATA`, `ENC_URL` + `ENC_TOKEN`, `QUAR_URL` + `QUAR_TOKEN`, `TWIN_URL` + `TWIN_TOKEN`. With a URL unset, that layer's step is skipped and one warning is printed at import; this is for unit tests only and the READMEs must say so.

## 7. What each layer reports

Every layer sends its decisions to `LOG` (`01-LOG.md` has the exact event). A decision that the user should see also goes into the web UI's `decisions` list in the shape the UI already renders:

```json
{"layer": "ENC", "verdict": "block", "reason": "not authorized for this patient"}
```

`verdict` is `allow`, `block` or `error`, the same three values `TWIN` uses. Never put a secret, a key, a plaintext field value or a token in a reason.

## 8. New names in `.env.example`

```
USER_TOKEN_KEY=          # web UI signs, enc-keys verifies
LOG_TOKEN_GATEWAY=       # one per writer, see 01-LOG.md
LOG_TOKEN_DATA=
LOG_TOKEN_TWIN=
LOG_TOKEN_ENC=
LOG_TOKEN_QUAR=
LOG_TOKEN_WEBUI=
LOG_READ_TOKEN=          # quar-api, web UI, verify
ENC_TOKEN=               # the data tools
ENC_MASTER_KEY=          # base64 of 32 random bytes
QUAR_TOKEN=              # the data tools
QUAR_ADMIN_TOKEN=        # web UI only: alerts and release
```

Generate values with `python -c "import secrets; print(secrets.token_urlsafe(32))"`, and the master key with `python -c "import os,base64; print(base64.b64encode(os.urandom(32)).decode())"`. Never commit a real `.env`.

## 9. Definition of done, for each layer

1. `pytest -m "not container"` passes, including the acceptance tests listed in the layer's spec.
2. The container tests pass under `docker compose` (or `podman compose`).
3. The layer's switch on `/operator` takes effect on the next request with no restart.
4. `README.md` in the layer directory states how to run it, its endpoints, and its known limits.
5. `TRACE-<LAYER>.md` in the layer directory has one entry per attack in the spec, in the format of `twin/TRACE-TWIN.md`: result with all layers on, with this layer off, and with only this layer on.
6. No secret appears in the repo, in logs or in test output.
