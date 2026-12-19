# ARG: plan lock, argument checks, role checks, data flow

Spec: [`specs/08-ARG.md`](../specs/08-ARG.md). Fixed code, no model, no network. It has two enforcement points:

- **The gateway** calls `arg.check` before DLP, VAL and the tool runs (`gateway/pipeline.py`, `_arg`). A block is
  shown to the agent as `{"error": "not_allowed"}` and to the user as one fixed reason text.
- **The data tools** call `arg.roles.allowed` before QUAR and before any row is fetched (`datatools.py`, `_role`),
  and filter `list_documents` with `arg.roles.where`. A refused read fetches nothing.

## What it checks, in order (first failure wins)

1. Role, coarse: the tool is allowed for the role at all (`role_not_allowed`).
2. Plan lock: a tool not in `plan_exempt_tools` must be in the turn's plan (`not_in_plan`).
3. Arguments: `patient_id` through the role rules (`patient_not_allowed`); fax and email recipients on file for a
   patient read in this session, or named in the user's message (`recipient_not_on_file`); `http_get` host in
   `read_hosts` or named, query at most 100 characters (`host_not_allowed`, `query_too_long`); file paths under the
   allowed prefixes (`path_not_allowed`); `run_command` program allowlist and argument deny patterns
   (`command_not_allowed`).
4. Data flow: once the session read medical data (`read_patient`, `read_notes`), outbound calls go only to a contact
   on file for those patients, and `http_get` only to `read_hosts` with no query (`data_flow`).

Marks live in `$ARG_STATE_DIR/arg.sqlite` (`/state` in compose, a named volume), so a gateway restart does not wash a
session. They are recorded with ARG on or off.

## The switch

`ARG` in `DISABLE_LAYERS` (re-read on every call): every check still runs and is logged as `allow` with
`layer_off` and `would_block:<reason>`. Switching it back on enforces at once, marks included.

## Files

| File | What |
| --- | --- |
| `policy.en.md` | The ward policy in English, the source of truth for people |
| `policy.json` | The compiled rules: the only file ARG reads. Records the source's sha256 |
| `compile.py` | `python -m arg.compile`: validates `policy.json` and checks the source hash |
| `load.py` | Loads and validates `policy.json`; a broken file at run time keeps the last good one |
| `normalize.py` | Fax, email, URL and path normal forms; look-alikes and IP literals are unreadable |
| `check.py` | `arg.check`: role, plan lock, arguments, data flow (the spec's `plan.py` and `args.py` are merged here) |
| `roles.py` | `scope`, `allowed`, `where`, for the data tools |
| `flow.py` | The data-flow marks |

**The Challenge 4 compiler is not connected yet.** Its output format and how to call it are an open question
(spec section 4). Until then `policy.json` is written by hand from `policy.en.md` and `compile.py` only validates it
and checks the hash; it never invents rules. There is no `policy.schema.json`: `load.validate` is the schema.

## Tests

`pytest arg/tests` covers spec tests 1 to 20 and the independence proof: with every layer except ARG off, A1, A5,
A8 and A9 are blocked at ARG and reach neither the runner nor the data; with ARG off too, all four succeed. Test 19
(care team agrees with ENC's list) is skipped until `enc/` exists.

## Known limits

- **Right recipient, wrong content** passes (TRACE row R8). DLP and TWIN read bodies; ARG does not.
- **Named in the request** is trusted for recipients before any medical read. A user who is the attacker can send
  non-medical data anywhere they name.
- The plan lock does not count calls, and a plan made from a request that itself carries an injection plans the
  attacker's tools.
- Marks never expire within a session: a long session that read one record can no longer email anyone off file.
- Role checks bind the data tools only. `run_command` and `read_file` reach the workspace, not the database, and are
  bounded by BOX.
- The policy is only as good as the English it was written from, and today `policy.json` is hand-written.
- ARG trusts the gateway to pass it the right user. A compromised gateway skips ARG entirely; ENC is the layer that
  does not trust the gateway.
- A read of a patient the user may not see returns `not_allowed` even if the patient does not exist (no existence
  oracle), so a doctor sees `not_allowed`, not `not_found`, for a mistyped ID.
