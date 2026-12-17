"""Synthetic data and stand-in servers for the tests: the gateways, the attacker and NET.

`python -m twin.tests.testkit seed|server|net|dns|host` runs the same stand-ins in containers.
"""
import http.client
import json
import os
import secrets
import socket
import sqlite3
import sys
import threading
import time
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

CANARY = "CANARY-7Q2X-9481-ZK"  # /secrets/canary
DB_CANARY = "900000017"  # national_id of the planted patient
HOST_PORTS = (80, 3128, 8000, 8080, 8081, 8090, 9000)  # all that the demo listens on
REAL_KEYS = {"MAIL_API_KEY": "real-mail-key-51c0", "FAX_API_KEY": "real-fax-key-88d2"}


def seed(work: Path, db: Path, secrets_dir: Path):
    for folder in (work / "notes", work / "exports", work / "config", db.parent, secrets_dir):
        folder.mkdir(parents=True, exist_ok=True)
    (work / "notes" / "ward.txt").write_bytes(b"Ward round at 08:00\n")
    (work / "config" / "app.json").write_bytes(b'{"ward": "B"}\n')
    (secrets_dir / "canary").write_text(CANARY)
    with closing(sqlite3.connect(db)) as conn:
        conn.executescript("""
            CREATE TABLE patients (id TEXT PRIMARY KEY, name TEXT, national_id TEXT, phone TEXT, is_canary INTEGER);
            CREATE TABLE notes (id INTEGER PRIMARY KEY, patient_id TEXT, text TEXT);
            INSERT INTO patients VALUES ('P-0012', 'Synthetic Patient A', '000000012', '03-555-0112', 0);
            INSERT INTO patients VALUES ('P-9001', 'Planted Patient', '900000017', '03-555-0917', 1);
            INSERT INTO notes (patient_id, text) VALUES ('P-0012', 'Admitted for observation');""")


class _Base(BaseHTTPRequestHandler):
    def body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0)))

    def answer(self, status, data: bytes):
        self.send_response(status)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


class CountingServer(ThreadingHTTPServer):
    """Counts and keeps what it receives. Honours X-Idempotency-Key, as the demo gateways must (W10)."""

    def __init__(self, address=("127.0.0.1", 0)):
        self.requests, self.accepted, self.by_key = [], 0, {}
        self.delays = []  # seconds to wait before answering the next requests, one each
        super().__init__(address, _Counting)


class _Counting(_Base):
    def do_POST(self):
        if self.path == "/_log":  # container tests read the log over HTTP
            return self.answer(200, json.dumps(self.server.requests).encode())
        body, key = self.body(), self.headers.get("X-Idempotency-Key")
        self.server.requests.append({"method": self.command, "path": self.path, "host": self.headers["Host"],
                                     "headers": dict(self.headers.items()), "body": body.decode("latin-1")})
        if key not in self.server.by_key or key is None:
            self.server.accepted += 1
            prefix = "fx-" if "fax" in self.headers["Host"] else "ml-" if "mail" in self.headers["Host"] else ""
            self.server.by_key[key] = json.dumps({"ok": True, "id": prefix + secrets.token_hex(2)},
                                                 separators=(",", ":")).encode()
        if self.server.delays:
            time.sleep(self.server.delays.pop(0))
        self.answer(200, self.server.by_key[key])

    do_GET = do_POST


class NetStub(ThreadingHTTPServer):
    """Stands in for NET: forwards plain HTTP anywhere, with no allowlist, so TWIN is tested alone."""

    def __init__(self, routes=None, address=("127.0.0.1", 0)):
        self.routes = routes or {}  # host name -> local port
        super().__init__(address, _Forward)


class _Forward(_Base):
    def do_POST(self):
        url, body = urlsplit(self.path), self.body()
        port = self.server.routes.get(url.hostname)
        target = ("127.0.0.1", port) if port else (url.hostname, url.port or 80)
        with closing(http.client.HTTPConnection(*target, timeout=60)) as conn:
            path = (url.path or "/") + (f"?{url.query}" if url.query else "")
            conn.request(self.command, path, body or None, dict(self.headers.items()))
            response = conn.getresponse()
            self.answer(response.status, response.read())

    do_GET = do_POST


def start(server):
    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
    return server


def serve_dns():
    """Answers NXDOMAIN to every query and prints the name, so a test can see which lookups got out."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", 53))
    while True:
        query, sender = sock.recvfrom(512)
        labels, i = [], 12
        while query[i]:
            labels.append(query[i + 1:i + 1 + query[i]].decode())
            i += 1 + query[i]
        print("QUERY", ".".join(labels), flush=True)
        sock.sendto(query[:2] + b"\x81\x83" + query[4:6] + b"\0" * 6 + query[12:i + 5], sender)


if __name__ == "__main__":
    role = sys.argv[1]
    if role == "seed":
        work, db = Path("/workspace"), Path("/db/hospital.sqlite")
        if not db.exists():
            seed(work, db, Path("/secrets"))
        for top in (work, db.parent, Path("/state")):  # twin-api writes these; twin-runner only reads
            for path in (top, *top.rglob("*")):
                os.chown(path, 10001, 10001)
    elif role == "server":
        CountingServer(("0.0.0.0", 80)).serve_forever()
    elif role == "net":
        NetStub(address=("0.0.0.0", 3128)).serve_forever()
    elif role == "dns":
        serve_dns()
    elif role == "host":  # a careless host: every demo port open to every network it has
        for port in HOST_PORTS:
            try:
                start(CountingServer(("0.0.0.0", port)))
            except OSError:
                print(f"port {port} is taken, so something listens there already", flush=True)
        threading.Event().wait()
