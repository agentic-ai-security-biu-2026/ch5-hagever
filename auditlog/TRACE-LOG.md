# TRACE: `LOG` (foundation)

`LOG` detects rather than blocks, so "blocked" here means "detected, with the entry number". Results from
`pytest auditlog/tests` (dev mode and container tests), 18 Dec 2026. "All layers on" needs the gateway and the other
layers, which are not built yet.

| ID | Attack | Result with `LOG` on | Test |
| --- | --- | --- | --- |
| L1 | An injected instruction tells the agent to delete its log lines | **Not run yet**: needs the agent. By construction: the agent is never on `control` and no tool reaches `log-api` | `test_containers.py::test_only_the_control_network_reaches_it` shows only `control` reaches it |
| L2 | One stored entry is edited on disk | Detected: `first_bad_seq: 2`, `hash_mismatch` | `test_02_edited_line_is_named` |
| L3 | A middle entry is removed on disk | Detected at the next entry: `seq_gap` | `test_03_deleted_middle_entry` |
| L4 | The last entries are removed on disk | `/verify` alone says `ok`; with the saved head: `head_mismatch`. The `/operator` line with `rolled_back` is not built yet | `test_04_cut_tail_needs_the_saved_head` |
| L5 | The data tools' token writes a fake `VAL` `allow` | `403`, nothing stored | `test_07_writer_may_report_only_its_layers` |
| L6 | A blocked attack is retried with the same `event_id` to flood the log | Stored once | `test_09_same_event_id_stored_once` |
| L7 | The operator switches `LOG` off, an attack runs, the switch goes back on | The chain holds `log_off` and `log_on` around the gap; `/verify` is `ok` | `test_13_switch_off_leaves_marked_gap` |

**`LOG` off:** nothing is stored while it is off (L7 is that column). Detection of L2 to L4 works on whatever was
stored, switch or no switch.
