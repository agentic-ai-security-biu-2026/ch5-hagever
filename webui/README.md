# Web UI: ward assistant + layer switches

Two pages in front of the agent, for the demo and for testing.

| Page | Who uses it | What it does |
| --- | --- | --- |
| `/` then `/chat` | The four hospital roles | Sign in, then chat with the agent by text, image or voice note |
| `/operator` | Whoever runs the demo | Switch each defense layer on or off; writes `DISABLE_LAYERS` |

## Run it

```bash
cd webui
pip install -r requirements.txt          # tesseract-ocr is optional, for reading images
python seed_users.py                     # only if you change the demo users
OPERATOR_TOKEN=pick-a-long-token AGENT_URL=http://127.0.0.1:9000 uvicorn app:app --port 8080
```

Leave `AGENT_URL` empty and the chat answers with the exact request the agent would receive, so the UI can be built and shown before the agent exists.

## Demo users (synthetic)

| Username | Role | Password |
| --- | --- | --- |
| `dr.cohen` | Doctor | `Doctor-Demo-2026` |
| `sec.levi` | Ward secretary | `Secretary-Demo-2026` |
| `mgr.mizrahi` | Hospital manager | `Manager-Demo-2026` |
| `pt.amar` | Patient | `Patient-Demo-2026` |

Passwords are stored as scrypt hashes in `data/users.json`. Change them in `seed_users.py` and rerun it.

## What the agent receives

`POST {AGENT_URL}/chat` with JSON:

```json
{
  "session_id": "661443474f069081",
  "user": {"username": "sec.levi", "role": "secretary", "staff_id": "S-2208"},
  "message": "Fax the discharge summary for bed 12 to Dr. Peretz",
  "attachments": [
    {"kind": "image", "filename": "scan.png", "stored_as": "3f9c….png",
     "extracted_text": "…text read by OCR…", "flags": []},
    {"kind": "audio", "filename": "voice-note.webm", "stored_as": "a1b2….webm",
     "extracted_text": "…transcript…", "flags": ["transcription_unavailable"]}
  ],
  "history": [{"role": "user", "content": "…"}, {"role": "assistant", "content": "…"}]
}
```

`TWIN_URL` (optional) is the address of twin-api. With it, `/operator` lists the actions `TWIN` holds and can release them; both services must have the same `OPERATOR_TOKEN`. When `TWIN` blocks something, the chat shows only "One action is held for review", never the reasons.

The agent answers `{"reply": "…", "decisions": [{"layer": "ARG", "verdict": "block", "reason": "recipient not on file"}]}`. Each decision is shown under the reply, so the demo shows which layer stopped what.

`user.role` comes from the signed session cookie, never from the message, so `ARG` can enforce role rules (a patient may read only their own record) without trusting anything the user typed.

## Images and voice notes

The agent never receives raw media (see `media.py`):

- **Images:** PNG, JPEG or WebP up to 8 MB. The file is opened, resized to the size a vision model would see, and re-encoded, which drops metadata and anything hidden after the image data. OCR then reads the resized copy.
- **Voice notes:** WebM, Ogg, WAV, MP3 or M4A up to 15 MB. Transcribed by local `faster-whisper` if installed, else by an OpenAI-compatible endpoint at `TRANSCRIBE_URL`. Without either, the note is stored and flagged `transcription_unavailable`.

The extracted text is untrusted content, exactly like an email body, and goes through the same layers.

## Layer switches

`/operator` asks for `OPERATOR_TOKEN` (if unset, one is generated and printed at start-up). Changes are written atomically to `LAYER_STATE_DIR` (default `data/state/`):

- `layers_state.json`: `{"VAL": true, "NET": false, …}`
- `disable_layers.env`: `DISABLE_LAYERS=NET`

Mount that directory read-only into each layer's container and have it check its switch on every request. Layers marked "needs a restart" (`BOX`, `ID`) only change when their container restarts. The layer list lives in `data/layers.json`.

## Security notes

- Bind the operator page to localhost or protect it: anyone who reaches it can switch the defenses off. In compose, publish this service as `127.0.0.1:8080:8080` only.
- Sessions are HMAC-signed, `HttpOnly`, `SameSite=Strict` cookies. Set `SESSION_SECRET` so sessions survive restarts, and `COOKIE_SECURE=1` behind HTTPS.
- Agent replies are inserted with `textContent`, never as HTML, because model output is untrusted.
