"""The container tests of specs/06-SAN.md, section 9. Needs Docker or Podman (set COMPOSE)."""
import json
import os
import shlex
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.container
REPO = Path(__file__).parents[2]
PROJECT = "san-test"
COMPOSE = [*shlex.split(os.environ.get("COMPOSE", "docker compose")), "--project-directory", str(REPO),
           "-p", PROJECT, "-f", str(REPO / "compose.log.yaml"), "-f", str(REPO / "compose.san.yaml")]
ENGINE = shlex.split(os.environ.get("COMPOSE", "docker compose"))[0]
TOKENS = {"LOG_READ_TOKEN": "c-read-0003", "LOG_TOKEN_SAN": "c-san-log-0003", "SAN_TOKEN": "c-san-0003"}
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


def test_scans_and_blocks(stack):
    body = {"request_id": "r", "session_id": "s", "user": {"username": "u", "role": "secretary"}, "tool": "",
            "items": [{"id": "0", "source": "user", "text": "Please f" + chr(0x200B) + "ax it"}]}
    out = json.loads(stack("exec", "-T", "san-api", "python", "-c", CLIENT, TOKENS["SAN_TOKEN"], json.dumps(body)))
    assert out["decision"]["verdict"] == "block" and out["items"][0]["reasons"] == ["invisible_characters"]


def test_read_only_unprivileged_no_secrets(stack):
    assert stack("exec", "-T", "san-api", "id", "-u").strip() == "10016"
    out = stack("exec", "-T", "san-api", "python", "-c",
                "import pathlib\ntry:\n pathlib.Path('/app/x').write_text('x')\nexcept OSError as e:\n print(e.errno)")
    assert out.strip() == "30"  # EROFS
    assert stack("exec", "-T", "san-api", "sh", "-c", "test -e /secrets && echo yes || echo no").strip() == "no"


def test_unreachable_from_outside_control(stack):
    cid = stack("ps", "-q", "san-api").strip()
    ip = subprocess.run([ENGINE, "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", cid],
                        capture_output=True, text=True).stdout.strip()
    probe = ("import socket\ns=socket.socket(); s.settimeout(3)\n"
             f"print('open' if s.connect_ex(('{ip}', 8000)) == 0 else 'closed')")
    image = subprocess.run([ENGINE, "inspect", "-f", "{{.Config.Image}}", cid], capture_output=True,
                           text=True).stdout.strip()
    out = subprocess.run([ENGINE, "run", "--rm", "--entrypoint", "python", image, "-c", probe],
                         capture_output=True, text=True)
    assert out.stdout.strip() == "closed", out.stderr
