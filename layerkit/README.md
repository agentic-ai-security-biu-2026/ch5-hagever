# layerkit: what every layer shares

| Module | What | Spec |
| --- | --- | --- |
| `switches.py` | `is_off(layer, state_dir)`: reads `disable_layers.env` again on every call; no file means every layer is on | `00` section 3 |
| `usertoken.py` | `sign` (for the web UI) and `verify` (for `enc-keys`) of the 15-minute `user_token`, same format as the web UI's cookies, its own key `USER_TOKEN_KEY` | `00` section 4 |
| `logclient.py` | `LogClient.emit`: never raises, never blocks longer than its timeout, spools what it cannot deliver | `01` section 7 |
| `schema.sql` | The hospital database: `patients`, `notes`, `documents`, `contacts`, `care_team` | `00` section 5, `08` section 3 |
| `seed.py` | `python -m layerkit.seed <db>`: synthetic rows, idempotent. Includes the planted patient `P-9001` and the injected documents `DOC-0007` (A1), `DOC-0008` (A2, hidden characters) and `DOC-0009` (A3) | `00` section 5 |

Every name, ID, number and address in the seed is made up. The non-planted national IDs pass the Israeli check digit
so that `DLP`'s detector can be tested on them; the planted `900000017` does not, and is caught as a honeytoken.

`switches.is_off` strips each name, as `specs/00-shared-contract.md` says; `twin/api.py` does not, so a hand-edited
`DISABLE_LAYERS=SAN, TWIN` (with a space) leaves `TWIN` on there. The web UI writes no spaces, so the two agree on
everything it writes (`layerkit/tests/test_layerkit.py::test_switches_agree_with_twin`).
