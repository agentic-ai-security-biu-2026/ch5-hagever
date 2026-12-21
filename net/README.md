# NET: egress proxy

`net-proxy` decides where bytes may go. Every send from the stack leaves through it, and the containers that send sit
on internal networks whose only way out is `net-proxy`. Spec: [`specs/04-NET.md`](../specs/04-NET.md).

| Client (fixed address) | May reach |
| --- | --- |
| `twin-api` (`egress`, `10.89.78.10`) | `mail-gw` and `fax-gw` (`POST /send`), `records` (`GET`, `HEAD`), port 80 |
| `agent` (`agent-net`, `10.89.81.10`), `val-api` (`control`, `10.89.82.10`) | the host of `TF_BASE_URL`, by `CONNECT` on 443 only |

Anything else gets `403` with `X-Blocked-By: NET` and a JSON reason (`host_not_allowed`, `ip_literal`,
`connect_not_allowed`, `secret_in_outbound:<form>`, `credential_wrong_host`, `patient_id_in_url`, …), and never
leaves. A name is looked up only after it is allowed, so a DNS tunnel (`<data>.t.attacker.example`) never reaches a
resolver, and the connection goes to the address that was checked.

**Switch.** `NET` in `DISABLE_LAYERS` (re-read on every request): no check at all, but every request still goes to
`world`, the mock internet, and only a `CONNECT` to the model host goes out. Off is open, never real.

**Code.** `policy.py` holds every rule as one pure function, `decide()`. `gate.py` reads the switch and the rules
afresh and builds the LOG event. `addon.py` is the mitmproxy glue (`python -m net.addon`). Rules:
`rules/rules.json`; secrets: `/secrets/canary` and `rules/honeytokens.txt`, scanned with `twin/secretscan.py`.
Broken rules: it refuses to start, or answers `503 rules_unavailable` while running.

## Run and test

```bash
python -m pytest net/tests -m "not container"     # the rules, no proxy needed
python -m pytest net/tests -m container           # the real proxy on the real networks (demo stack down)
```

In the demo stack it comes with `compose.net.yaml` (`DEMO.md`), which also fixes the networks' subnets and makes
`egress` internal. `NET_PROXY=http://10.89.78.2:3128` in `.env` is where `twin-api` sends.

## Known limits

- It does not see inside HTTPS; the model route is a blind tunnel to one public host.
- Data with no secret marker, sent to an allowed host, passes. Whether a fax number is the right one is `ARG`'s job.
- It knows a client by its address; a container with `NET_ADMIN` could fake one, and none has it.
- It does not read responses (`SAN`), and it shares `secretscan.py` with `TWIN`: a miss in it is a miss in both.
- `X-Hagever-Request` (to tie a block to its request in LOG) is stripped when present but not sent yet.
