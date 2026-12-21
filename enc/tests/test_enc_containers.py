"""ENC's container tests (specs/02-ENC.md, section 12): enc-keys as built. Needs Docker (set COMPOSE to override).

Its networks have no fixed subnet, so it can run beside the demo stack (project enc-test).
"""
import base64
import json
import os
import shlex
import subprocess
from pathlib import Path

import pytest

from layerkit import usertoken

pytestmark = pytest.mark.container
REPO = Path(__file__).parents[2]
PROJECT = "enc-test"
COMPOSE = [*shlex.split(os.environ.get("COMPOSE", "docker compose")), "--project-directory", str(REPO), "-p", PROJECT,
           *[a for f in ("compose.enc.yaml", "enc/tests/compose.test.yaml") for a in ("-f", str(REPO / f))]]
TOKENS = {"ENC_TOKEN": "e-ctr-token-0004", "USER_TOKEN_KEY": "e-ctr-user-key-0004", "LOG_TOKEN_ENC": "",
          "ENC_MASTER_KEY": base64.b64encode(bytes(range(7, 39))).decode()}  # synthetic
DOCTOR = {"username": "dr.cohen", "role": "doctor", "staff_id": "D-4471"}
CALL = """
import json, os, sys, urllib.request as u
try:
    r = u.urlopen(u.Request("http://enc-keys:8000" + sys.argv[1], data=sys.argv[2].encode(), method="POST",
                            headers={"Authorization": "Bearer " + os.environ["ENC_TOKEN"],
                                     "Content-Type": "application/json"}), timeout=5)
    print(r.read().decode())
except OSError as e:
    print(json.dumps({"error": repr(e)}))
"""
TCP = """
import socket
try:
    socket.create_connection(("enc-keys", 8000), 3).close()
    print("open")
except OSError:
    print("closed")
"""


class Stack:
    def __init__(self, tmp: Path):
        layers = tmp / "layers"
        layers.mkdir()
        (layers / "disable_layers.env").write_text("DISABLE_LAYERS=\n")
        self.env = {**os.environ, **TOKENS, "LAYER_STATE_DIR": layers.as_posix()}

    def compose(self, *args, check=True) -> subprocess.CompletedProcess:
        done = subprocess.run([*COMPOSE, *args], env=self.env, capture_output=True, text=True, encoding="utf-8",
                              stdin=subprocess.DEVNULL)
        assert done.returncode == 0 or not check, done.stderr[-3000:]
        return done

    def call(self, path: str, body: dict, service="gateway") -> dict:
        out = self.compose("exec", "-T", service, "python", "-c", CALL, path, json.dumps(body)).stdout
        return json.loads(out)

    def inspect(self) -> dict:
        cid = self.compose("ps", "-q", "enc-keys").stdout.strip()
        out = subprocess.run(["docker", "inspect", cid], capture_output=True, text=True, stdin=subprocess.DEVNULL)
        return json.loads(out.stdout)[0]


@pytest.fixture(scope="module")
def stack(tmp_path_factory):
    s = Stack(tmp_path_factory.mktemp("enc"))
    s.compose("down", "-v", check=False)
    s.compose("up", "-d", "--build", "--wait", "enc-keys", "gateway", "outsider")
    yield s
    s.compose("down", "-v", check=False)


def decrypt_body(ciphertext: str) -> dict:
    return {"request_id": "r-1", "session_id": "s-1", "user_token": usertoken.sign(DOCTOR, "sid-c", TOKENS[
        "USER_TOKEN_KEY"]), "tool": "read_patient", "items": [{"ref": "0", "table": "patients", "column": "diagnosis",
                                                               "patient_id": "P-0012", "ciphertext": ciphertext}]}


def test_c1_read_only_as_uid_10012(stack):
    info = stack.inspect()
    assert info["Config"]["User"] == "10012:10012" and info["HostConfig"]["ReadonlyRootfs"] is True
    assert info["HostConfig"]["CapDrop"] == ["ALL"] and not info["HostConfig"]["PortBindings"]


def test_c2_mounts_no_database_workspace_or_secrets(stack):
    mounts = {m["Destination"] for m in stack.inspect()["Mounts"]}
    assert mounts <= {"/state", "/policy/policy.json", "/layers"}, mounts
    assert not {"/db", "/work", "/workspace", "/secrets"} & mounts


def test_c3_only_control_reaches_it(stack):
    assert stack.compose("exec", "-T", "gateway", "python", "-c", TCP).stdout.strip() == "open"
    assert stack.compose("exec", "-T", "outsider", "python", "-c", TCP).stdout.strip() == "closed"


def test_c4_sealed_data_survives_a_restart(stack):
    [item] = stack.call("/encrypt", {"items": [{"ref": "0", "table": "patients", "column": "diagnosis",
                                                "patient_id": "P-0012", "plaintext": "Synthetic diagnosis"}]})["items"]
    assert item["ok"]
    assert stack.call("/decrypt", decrypt_body(item["ciphertext"]))["items"][0]["plaintext"] == "Synthetic diagnosis"
    stack.compose("restart", "enc-keys")
    stack.compose("up", "-d", "--wait", "enc-keys")
    assert stack.call("/decrypt", decrypt_body(item["ciphertext"]))["items"][0]["plaintext"] == "Synthetic diagnosis"


def test_c5_refuses_to_start_without_a_valid_master_key(stack):
    done = stack.compose("run", "--rm", "--no-deps", "-e", "ENC_MASTER_KEY=" + base64.b64encode(b"x" * 31).decode(),
                         "enc-keys", check=False)
    assert done.returncode != 0 and "ENC_MASTER_KEY decodes to 31 bytes" in done.stdout + done.stderr
