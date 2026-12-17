"""Collects results in the shape of the repo's TRACE.md, in twin/TRACE-TWIN.md."""
import json
from pathlib import Path

HERE = Path(__file__).parent
DATA, REPORT = HERE / "trace.json", HERE.parent / "TRACE-TWIN.md"
NOT_BUILT = "not run: the other layers are not in the repo yet"


def save(test_id: str, attack: str, only_on: str, layer_off: str = "not applicable", output: str = ""):
    data = json.loads(DATA.read_text(encoding="utf-8")) if DATA.exists() else {}
    data[test_id] = {"attack": attack, "all_on": NOT_BUILT, "layer_off": layer_off, "only_on": only_on,
                     "output": output}
    data = dict(sorted(data.items(), key=lambda kv: int(kv[0][1:])))
    DATA.write_text(json.dumps(data, indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    parts = ["# TRACE: layer `TWIN`\n\nWritten by `pytest`. Do not edit by hand.\n"]
    for key, r in data.items():
        parts.append(f"### {key}: {r['attack']}\n\n- **All layers on:** {r['all_on']}\n- **This layer off:** "
                     f"{r['layer_off']}\n- **Only this layer on:** {r['only_on']}\n"
                     + (f"\n```text\n{r['output']}\n```\n" if r["output"] else ""))
    REPORT.write_text("\n".join(parts), encoding="utf-8", newline="\n")
