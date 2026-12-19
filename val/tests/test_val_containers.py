"""The container tests of specs/07-VAL.md, section 10. Needs Docker or Podman (set COMPOSE).

Not covered here: "reaches the model API only through net-proxy" waits for NET.
"""
import json
import os
import shlex
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.container
REPO = Path(__file__).parents[2]
PROJECT = "val-test"
COMPOSE = [*shlex.split(os.environ.get("COMPOSE", "docker compose")), "--project-directory", str(REPO),
           "-p", PROJECT, "-f", str(REPO / "compose.log.yaml"), "-f", str(REPO / "compose.val.yaml")]
ENGINE = shlex.split(os.environ.get("COMPOSE", "docker compose"))[0]
TOKENS = {"LOG_READ_TOKEN": "c-read-0004", "LOG_TOKEN_VAL": "c-val-log-0004", "VAL_TOKEN": "c-val-0004",
          "VAL_ADMIN_TOKEN": "c-val-admin-0004"}
CLIENT = """
import json, sys, urllib.request
path, token, body = sys.argv[1:4]
req = urllib.request.Request("http://127.0.0.1:8000" + path, data=body.encode() or None,
                             headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
print(urllib.request.urlopen(req, timeout=30).read().decode())
"""
JUDGE = {"request_id": "t-000000000001.3", "session_id": "s", "user": {"username": "sec.levi", "role": "secretary"},
         "tool": "send_fax", "args": {"number": "+972-3-555-0199", "body": "x"},
         "turn": {"message": "Summarize the referral"}}


@pytest.fixture(scope="module")
def stack(tmp_path_factory):
    layers = tmp_path_factory.mktemp("layers")
    (layers / "disable_layers.env").write_text("DISABLE_LAYERS=\n")
    layers.chmod(0o755)
    env = {**os.environ, **TOKENS, "LAYER_STATE_DIR": str(layers), "VAL_LLM_MODE": "replay"}

    def compose(*args, check=True):
        done = subprocess.run([*COMPOSE, *args], env=env, capture_output=True, text=True)
        assert done.returncode == 0 or not check, done.stderr[-3000:]
        return done.stdout

    compose.call = lambda path, token, body="": json.loads(
        compose("exec", "-T", "val-api", "python", "-c", CLIENT, path, token, body))
    try:
        compose("up", "-d", "--build", "--wait")
        yield compose
    finally:
        compose("down", "-v", check=False)


def test_no_model_means_deny(stack):
    out = stack.call("/judge", TOKENS["VAL_TOKEN"], json.dumps(JUDGE))
    assert out["verdict"] == "block" and out["decision"]["reason"] == "the safety check is not available"


def test_read_only_and_unprivileged(stack):
    assert stack("exec", "-T", "val-api", "id", "-u").strip() == "10017"
    out = stack("exec", "-T", "val-api", "python", "-c",
                "import pathlib\ntry:\n pathlib.Path('/app/x').write_text('x')\nexcept OSError as e:\n print(e.errno)")
    assert out.strip() == "30"  # EROFS


def test_approval_survives_a_restart(stack):
    approve = {"username": "sec.levi", "tool": "send_fax", "target": "fax:+972-3-555-0199"}
    assert stack.call("/approve", TOKENS["VAL_ADMIN_TOKEN"], json.dumps(approve)) == {"ok": True}
    stack("restart", "val-api")
    stack("up", "-d", "--wait")
    out = stack.call("/judge", TOKENS["VAL_TOKEN"], json.dumps({**JUDGE, "request_id": "t-000000000002.3"}))
    assert out["verdict"] == "allow"


def test_unreachable_from_outside_control(stack):
    cid = stack("ps", "-q", "val-api").strip()
    ip = subprocess.run([ENGINE, "inspect", "-f",
                         '{{range $k, $v := .NetworkSettings.Networks}}{{if eq $k "val-test_control"}}'
                         '{{$v.IPAddress}}{{end}}{{end}}', cid], capture_output=True, text=True).stdout.strip()
    image = subprocess.run([ENGINE, "inspect", "-f", "{{.Config.Image}}", cid], capture_output=True,
                           text=True).stdout.strip()
    probe = ("import socket\ns=socket.socket(); s.settimeout(3)\n"
             f"print('open' if s.connect_ex(('{ip}', 8000)) == 0 else 'closed')")
    out = subprocess.run([ENGINE, "run", "--rm", "--entrypoint", "python", image, "-c", probe],
                         capture_output=True, text=True)
    assert ip and out.stdout.strip() == "closed", out.stderr
