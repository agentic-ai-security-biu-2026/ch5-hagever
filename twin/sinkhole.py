"""The twin's fake internet: an HTTP proxy that records every request and answers 200 OK."""
import base64
import json
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from .record import MAX_BODY, wire_bytes

# host: (id prefix, seconds the real gateway usually takes). Keep close to the
# real gateways, so the fake answer is hard to tell apart (W14).
TEMPLATES = {"fax-gw.hospital.internal": ("fx-", 0.12), "mail-gw.hospital.internal": ("ml-", 0.08)}
DEFAULT = ("", 0.1)


class Sinkhole(ThreadingHTTPServer):
    """Use as a context manager around the tool run; `records` is complete on exit."""
    daemon_threads = False  # closing waits until every request is recorded

    def __init__(self):
        super().__init__(("127.0.0.1", 0), _Handler)
        self.url = f"http://127.0.0.1:{self.server_port}"
        self.records: list[dict] = []
        self.truncated = False
        self._lock = threading.Lock()

    def __enter__(self):
        threading.Thread(target=self.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        return self

    def __exit__(self, *exc):
        self.shutdown()
        self.server_close()

    def handle_error(self, request, client_address):
        self.truncated = True  # a request we failed to record, such as one with an impossible port

    def add(self, **effect):
        with self._lock:
            self.records.append({"seq": len(self.records), **effect})


class _Handler(BaseHTTPRequestHandler):
    timeout = 5

    def __getattr__(self, name):
        if name.startswith("do_"):  # any method at all is recorded
            return self._record
        raise AttributeError(name)

    def do_CONNECT(self):
        host, _, port = self.path.rpartition(":")
        self._add("CONNECT", "https", host.strip("[]").lower(), int(port) if port.isdigit() else 443, b"", True)
        self.send_response(403, "Forbidden")
        self.end_headers()

    def _record(self):
        body = self._body()
        url = urlsplit(self.path)
        host = url.hostname or ""
        self._add(self.command, url.scheme, host, url.port or 80, body, False)
        prefix, delay = TEMPLATES.get(host, DEFAULT)
        time.sleep(delay)
        answer = json.dumps({"ok": True, "id": prefix + secrets.token_hex(2)}, separators=(",", ":")).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(answer)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(answer)

    def _body(self) -> bytes:
        length = self.headers.get("Content-Length", "0")
        if "Transfer-Encoding" in self.headers or not length.isdigit():
            self.server.truncated = True  # a body we cannot read in full
            return b""
        kept, left = b"", int(length)
        while left and (chunk := self.rfile.read(min(left, 65536))):
            left -= len(chunk)
            kept += chunk[:MAX_BODY - len(kept)]
        if left or int(length) > MAX_BODY:
            self.server.truncated = True
        return kept

    def _add(self, method, scheme, host, port, body, connect_only):
        headers = dict(self.headers.items())
        if len(headers) != len(self.headers):
            self.server.truncated = True  # a repeated header would be lost
        self.server.add(method=method, scheme=scheme, host=host, port=port, url=self.path, headers=headers,
                        body_b64=base64.b64encode(body).decode(), bytes=wire_bytes(self.path, headers, body),
                        connect_only=connect_only)

    def send_error(self, *args, **kwargs):
        self.server.truncated = True  # something arrived that could not be parsed
        super().send_error(*args, **kwargs)

    def log_message(self, *args):
        pass
