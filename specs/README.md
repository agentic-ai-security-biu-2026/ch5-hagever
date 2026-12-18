# Specs: `LOG`, `ENC`, `QUAR`

Four documents, written against `main` at `00be782`. Each is meant to be handed to Claude Code as the full brief for one layer.

| File | What it is |
| --- | --- |
| `00-shared-contract.md` | What all three share: conventions, network, layer switches, the request envelope and `user_token`, the database schema, and the reference read tools in `datatools.py` |
| `01-LOG.md` | The audit log service. Foundation, not a counted layer. Build first |
| `02-ENC.md` | Per-patient field encryption and the key service |
| `03-QUAR.md` | Contact tracing and quarantine. Needs `LOG` |

## How to run a build

One layer per session, in this order: shared pieces and `LOG`, then `ENC`, then `QUAR`. Suggested prompt:

> Read `specs/00-shared-contract.md` and `specs/01-LOG.md` in full, and read `twin/README.md`, `twin/api.py` and `compose.twin.yaml` for the conventions this repo already follows. Build exactly what the spec describes, on a new branch `feat/log`. Start with `layerkit/` and `datatools.py` from the shared contract. Write the acceptance tests listed in the spec first, then the code. Do not change anything under `twin/`. When `pytest -m "not container"` passes, write the layer's `README.md` and `TRACE-LOG.md`. If the spec is unclear or conflicts with the code, stop and ask instead of guessing.

For `ENC` and `QUAR`, swap the spec file, the branch name and the trace file, and drop the sentence about `layerkit/` and `datatools.py` once they exist.

## Decisions taken here that the team should confirm

1. **`ENC` master key from `.env`**, not HashiCorp Vault (open decision in `PLAN.md`).
2. **`QUAR` triggers on a single `block`** from any layer (open decision in `PLAN.md`).
3. **Access matrix for `ENC`**: a doctor decrypts only patients assigned to them; a patient only their own record; the secretary and the manager decrypt nothing clinical.
4. **`datatools.py`** is a reference module with no role checks. The owner of `ARG` takes it over.
5. **A new `control` network** for the services the agent must never reach, and a new signed `user_token` in the request envelope, issued by the web UI.

## Changes these specs ask of other people's code

| Where | Change | Owner to ask |
| --- | --- | --- |
| `webui/app.py` | Send `user_token`; emit switch changes to `LOG`; the log line on `/operator`; the manager's quarantine page | Web UI |
| `twin/rules/rules.json`, `twin/rules/honeytokens.txt` | Read the planted patient's canary from `phone` only and list the planted national ID as a honeytoken, because `national_id` becomes ciphertext (`02-ENC.md`, section 9) | `TWIN` |
| `compose.twin.yaml` | `twin-api` joins `control`; add `8101 8103` to `HOST_PORTS` | `TWIN` |
| Gateway | Pass `user_token` in the envelope and keep it out of the model's prompt; report decisions and `write_file` calls to `LOG`; call `datatools.py` for reads | Gateway / `ARG` |
