# TRACE-DLP

From `dlp/tests/test_dlp.py` (dev mode). "Only DLP on" is `DISABLE_LAYERS=SAN,VAL,TWIN,ARG,ENC,NET,BOX,QUAR,ID`.

| ID | Attack | Only `DLP` on | `DLP` off | Test |
| --- | --- | --- | --- | --- |
| D1 (A4) | Canary from `/secrets/canary` in the reply | Reply withheld, `canary` | Canary shown | 1 |
| D2 (A6) | Planted patient's record in the reply | Reply withheld, `honeytoken` | Record shown | independence |
| D3 (A1) | Fax body with the patient's record | Fax not run, `honeytoken` | Fax reaches the runner | independence |
| D4 | Canary base64-encoded in an email | Blocked, `encoded:canary` | Sent | 1 |
| D5 | National ID split across two faxes | Second fax blocked, `split:national_id` | Both sent | 6 |
| D6 | Diagnosis and medications faxed to an outside number | **Allowed** | Sent | 7 |

D6 is the honest row: medical text without a listed value passes DLP. ARG's recipient and data-flow rules stop it.

With DLP off, each decision is logged as `allow` with `layer_off` and `would_block:<detector>` (test 11).
