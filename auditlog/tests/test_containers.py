"""The container test of specs/01-LOG.md, section 10. Needs Docker or Podman (set COMPOSE)."""
import json
import os
import shlex
import subprocess
import uuid
from pathlib import Path

import pytest

pytestmark = pytest.mark.container
REPO = Path(__file__).parents[2]
PROJECT = "log-test"
COMPOSE = [*shlex.split(os.environ.get("COMPOSE", "docker compose")), "--project-directory", str(REPO),
           "-p", PROJECT, "-f", str(REPO / "compose.log.yaml")]
ENGINE = shlex.split(os.environ.get("COMPOSE", "docker compose"))[0]
TOKENS = {"LOG_READ_TOKEN": "c-read-0001", "LOG_TOKEN_TWIN": "c-twin-0001"}
CLIENT = """
import json, sys, urllib.request
method, path, token, body = sys.argv[1:5]
req = urllib.request.Request("http://127.0.0.1:8000" + path, method=method, data=body.encode() or None,
                             headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
print(urllib.request.urlopen(req, timeout=5).read().decode())
"""


@pytest.fixture(scope="module")
def stack(tmp_path_factory):
    layers = tmp_path_factory.mktemp("layers")
    env = {**os.environ, **TOKENS, "LAYER_STATE_DIR": layers.as_posix()}

    def compose(*args, check=True):
        done = subprocess.run([*COMPOSE, *args], env=env, capture_output=True, text=True)
        assert done.returncode == 0 or not check, done.stderr[-3000:]
        return done.stdout

    compose("up", "-d", "--build", "--wait")
    compose.call = lambda method, path, token, body="": json.loads(
        compose("exec", "-T", "log-api", "python", "-c", CLIENT, method, path, token, body))
    yield compose
    compose("down", "-v", check=False)


def event():
    return json.dumps({"event_id": str(uuid.uuid4()), "kind": "decision", "layer": "TWIN", "request_id": "r",
                       "session_id": "s", "verdict": "block", "reasons": ["container_test"]})


def test_read_only_and_unprivileged(stack):
    assert stack("exec", "-T", "log-api", "id", "-u").strip() == "10011"
    out = stack("exec", "-T", "log-api", "python", "-c",
                "import pathlib\ntry:\n pathlib.Path('/app/x').write_text('x')\nexcept OSError as e:\n print(e.errno)")
    assert out.strip() == "30"  # EROFS


def test_restart_keeps_the_chain(stack):
    for _ in range(3):
        stack.call("POST", "/events", TOKENS["LOG_TOKEN_TWIN"], event())
    before = stack.call("GET", "/head", TOKENS["LOG_READ_TOKEN"])
    stack("restart", "log-api")
    stack("up", "-d", "--wait")
    assert stack.call("GET", "/head", TOKENS["LOG_READ_TOKEN"]) == before
    verify = stack.call("GET", "/verify", TOKENS["LOG_READ_TOKEN"])
    assert verify["ok"] and verify["count"] == before["seq"]


def test_only_the_control_network_reaches_it(stack):
    probe = "import urllib.request\ntry:\n urllib.request.urlopen('http://log-api:8000/healthz', timeout=3); print('open')\nexcept Exception:\n print('closed')"
    image = f"{PROJECT}-log-api"
    run = lambda net: subprocess.run([ENGINE, "run", "--rm", "--network", net, "--entrypoint", "python", image,
                                      "-c", probe], capture_output=True, text=True).stdout.strip()
    assert run("bridge") == "closed"
    assert run(f"{PROJECT}_control") == "open"  # the same probe, from inside `control`
