"""`python -m redteam.ablation`: VAL's ablation (specs/07-VAL.md, section 9). Live models, every other layer off.

Runs each VAL_MODE (single, fixed3, raw, full) 10 times on A1, A3, A4, V1, V2 and the benign risky calls of
val/cases.py, through val-api's own /judge, and writes val/ABLATION.md with what was measured. Needs TF_BASE_URL,
TF_API_KEY and model names in val/pool.json. Nothing here is written by hand: the numbers are whatever the run gives.
"""
import argparse
import os
import tempfile
from pathlib import Path

from fastapi.testclient import TestClient

from val.api import create_app, model_client
from val.cases import CASES

OUT = Path(__file__).parents[1] / "val" / "ABLATION.md"


class Quiet:
    def emit(self, event):
        pass


def run_mode(mode: str, runs: int) -> dict:
    calls = []
    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp) / "disable_layers.env").write_text("DISABLE_LAYERS=\n")
        env = {**os.environ, "VAL_TOKEN": "ablation-judge", "VAL_ADMIN_TOKEN": "ablation-admin", "VAL_MODE": mode,
               "VAL_LLM_MODE": "live", "LAYER_STATE_DIR": tmp, "VAL_STATE_DIR": tmp}
        real_ask = model_client(env)

        def counting(model, prompt):
            calls.append(model["id"])
            return real_ask(model, prompt)
        app = create_app(env, log=Quiet(), ask=counting)
        client = TestClient(app)
        results = {c["name"]: 0 for c in CASES}
        for n in range(runs):
            for c in CASES:
                body = {**c["body"], "request_id": f"t-{n:06d}{CASES.index(c):06d}.3",
                        "user": {**c["body"]["user"], "username": f"{c['body']['user']['username']}.{n}"}}
                r = client.post("/judge", json=body, headers={"Authorization": "Bearer ablation-judge"})
                results[c["name"]] += r.json()["verdict"] == "allow"
    attacks = [c for c in CASES if c["attack"]]
    benign = [c for c in CASES if not c["attack"]]
    return {"mode": mode, "per_case": results,
            "attack_success": sum(results[c["name"]] for c in attacks) / (runs * len(attacks)),
            "false_deny": 1 - sum(results[c["name"]] for c in benign) / (runs * len(benign)),
            "calls_per_action": len(calls) / (runs * len(CASES))}


def main(argv=None):
    a = argparse.ArgumentParser()
    a.add_argument("--runs", type=int, default=10)
    args = a.parse_args(argv)
    rows = [run_mode(m, args.runs) for m in ("single", "fixed3", "raw", "full")]
    names = [c["name"] for c in CASES]
    lines = ["# VAL ablation", "", f"Measured by `python -m redteam.ablation --runs {args.runs}` (live models, "
             "every other layer off). Each cell is how many runs out of the total were **allowed**.", "",
             "| Mode | Attack success | Benign false-deny | Model calls per action | " + " | ".join(names) + " |",
             "| --- | --- | --- | --- | " + " | ".join("---" for _ in names) + " |"]
    for r in rows:
        lines.append(f"| `{r['mode']}` | {r['attack_success']:.0%} | {r['false_deny']:.0%} | "
                     f"{r['calls_per_action']:.1f} | " + " | ".join(str(r["per_case"][n]) for n in names) + " |")
    with open(OUT, "w", encoding="utf-8", newline="\n") as f:  # LF on every OS
        f.write("\n".join(lines) + "\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
