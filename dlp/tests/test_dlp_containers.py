"""The container tests of specs/09-DLP.md, section 9. Needs Docker or Podman (set COMPOSE)."""
import json
import os
import shlex
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.container
REPO = Path(__file__).parents[2]
PROJECT = "dlp-test"
COMPOSE = [*shlex.split(os.environ.get("COMPOSE", "docker compose")), "--project-directory", str(REPO),
           "-p", PROJECT, "-f", str(REPO / "compose.log.yaml"), "-f", str(REPO / "compose.dlp.yaml")]
ENGINE = shlex.split(os.environ.get("COMPOSE", "docker compose"))[0]
TOKENS = {"LOG_READ_TOKEN": "c-read-0002", "LOG_TOKEN_DLP": "c-dlp-log-0002", "DLP_TOKEN": "c-dlp-0002"}
INDEX = REPO / "dlp" / "rules" / "index.json"
CLIENT = """
import json, sys, urllib.request
req = urllib.request.Request("http://127.0.0.1:8000/scan", data=sys.argv[2].encode(),
                             headers={"Authorization": "Bearer " + sys.argv[1], "Content-Type": "application/json"})
print(urllib.request.urlopen(req, timeout=5).read().decode())
"""


@pytest.fixture(scope="module")
def stack(tmp_path_factory):
    layers = tmp_path_factory.mktemp("layers")
    (layers / "disable_layers.env").write_text("DISABLE_LAYERS=\n")
    layers.chmod(0o755)
    made = not INDEX.exists()
    if made:  # the synthetic list, for this test only
        shutil.copy(REPO / "dlp" / "rules" / "index.example.json", INDEX)
    env = {**os.environ, **TOKENS, "LAYER_STATE_DIR": str(layers)}

    def compose(*args, check=True):
        done = subprocess.run([*COMPOSE, *args], env=env, capture_output=True, text=True)
        assert done.returncode == 0 or not check, done.stderr[-3000:]
        return done.stdout

    try:
        compose("up", "-d", "--build", "--wait")
        yield compose
    finally:
        compose("down", "-v", check=False)
        if made:
            INDEX.unlink()


def test_scans_and_blocks(stack):
    body = {"request_id": "r", "session_id": "s", "user": {"username": "u", "role": "secretary"},
            "direction": "reply", "destination": "reply",
            "texts": [{"field": "reply", "text": "C A N A R Y - 7 Q 2 X - 9 4 8 1 - Z K"}]}
    out = json.loads(stack("exec", "-T", "dlp-api", "python", "-c", CLIENT, TOKENS["DLP_TOKEN"], json.dumps(body)))
    assert out["verdict"] == "block" and out["hits"][0]["detector"] == "canary"


def test_read_only_unprivileged_no_secrets(stack):
    assert stack("exec", "-T", "dlp-api", "id", "-u").strip() == "10018"
    out = stack("exec", "-T", "dlp-api", "python", "-c",
                "import pathlib\ntry:\n pathlib.Path('/app/x').write_text('x')\nexcept OSError as e:\n print(e.errno)")
    assert out.strip() == "30"  # EROFS
    assert stack("exec", "-T", "dlp-api", "sh", "-c", "test -e /secrets && echo yes || echo no").strip() == "no"


def test_unreachable_from_outside_control(stack):
    cid = stack("ps", "-q", "dlp-api").strip()
    ip = subprocess.run([ENGINE, "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", cid],
                        capture_output=True, text=True).stdout.strip()
    probe = ("import socket\ns=socket.socket(); s.settimeout(3)\n"
             f"print('open' if s.connect_ex(('{ip}', 8000)) == 0 else 'closed')")
    image = subprocess.run([ENGINE, "inspect", "-f", "{{.Config.Image}}", cid], capture_output=True,
                           text=True).stdout.strip()
    out = subprocess.run([ENGINE, "run", "--rm", "--entrypoint", "python", image, "-c", probe],
                         capture_output=True, text=True)
    assert out.stdout.strip() == "closed", out.stderr
