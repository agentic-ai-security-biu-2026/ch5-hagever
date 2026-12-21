"""What datatools.py needs from QUAR and ENC (specs/03-QUAR.md section 8, specs/02-ENC.md section 7).

Both fail closed and never raise: an unreachable QUAR withholds everything, an unreachable ENC decrypts nothing.
ENC's client stays here (spec 02 calls it layerkit/encclient.py): one file for both service clients.
"""
import httpx

QUAR_DOWN = {"layer": "QUAR", "verdict": "error", "reason": "the quarantine service did not answer"}
ENC_DOWN = {"layer": "ENC", "verdict": "error", "reason": "the key service did not answer"}


class EncUnavailable(RuntimeError):
    """The key service did not answer an encrypt call. Decrypt never raises: it fails closed instead."""


def _post(url: str, token: str, timeout: float, body: dict, client: httpx.Client | None = None) -> dict | None:
    headers = {"Authorization": f"Bearer {token}"}
    try:
        if client is not None:  # an in-process app (tests, redteam): a TestClient is an httpx.Client
            r = client.post(url, json=body, headers=headers)
        else:
            r = httpx.post(url, json=body, timeout=timeout, trust_env=False, headers=headers)
        if r.status_code != 200:
            return None
        answer = r.json()
        return answer if isinstance(answer, dict) else None
    except (httpx.HTTPError, ValueError):
        return None


def _base(env: dict, tool: str) -> dict:
    return {"request_id": env["request_id"], "session_id": env["session_id"], "tool": tool}


class QuarClient:
    def __init__(self, url: str, token: str, timeout: float = 3.0):
        self.url, self.token, self.timeout = url.rstrip("/"), token, timeout

    def check(self, env: dict, tool: str, items: list[dict]) -> tuple[set, dict | None, bool]:
        """The (kind, id) pairs to withhold, the decision to show, and whether QUAR answered."""
        if not items:
            return set(), None, True
        user = {k: env["user"][k] for k in ("username", "role")}
        answer = _post(f"{self.url}/check", self.token, self.timeout,
                       {**_base(env, tool), "user": user, "items": items})
        try:
            held = {(i["kind"], i["id"]) for i in answer["items"] if i["quarantined"]}
            return held, answer.get("decision"), True
        except (TypeError, KeyError):
            return {(i["kind"], i["id"]) for i in items}, QUAR_DOWN, False


class EncClient:
    def __init__(self, url: str, token: str, timeout: float = 3.0, client: httpx.Client | None = None):
        self.url, self.token, self.timeout, self.client = url.rstrip("/"), token, timeout, client

    def decrypt(self, env: dict, tool: str, items: list[dict]) -> tuple[list[dict], dict | None]:
        """One answer per item, in order: {"ref", "ok", "plaintext"} or {"ref", "ok": false, "reason"}."""
        if not items:
            return [], None
        answer = _post(f"{self.url}/decrypt", self.token, self.timeout,
                       {**_base(env, tool), "user_token": env.get("user_token", ""), "items": items}, self.client)
        try:
            by_ref = {a["ref"]: a for a in answer["items"]}
            return [by_ref.get(i["ref"], {"ref": i["ref"], "ok": False, "reason": "missing"}) for i in items], \
                answer.get("decision")
        except (TypeError, KeyError):
            return [{"ref": i["ref"], "ok": False, "reason": "enc_unavailable"} for i in items], ENC_DOWN

    def encrypt(self, items: list[dict]) -> list[dict]:
        """One answer per item, in order: {"ref", "ok", "ciphertext"} or {"ref", "ok": false, "reason"}."""
        if not items:
            return []
        answer = _post(f"{self.url}/encrypt", self.token, self.timeout, {"items": items}, self.client)
        try:
            by_ref = {a["ref"]: a for a in answer["items"]}
            return [by_ref.get(i["ref"], {"ref": i["ref"], "ok": False, "reason": "missing"}) for i in items]
        except (TypeError, KeyError):
            raise EncUnavailable("the key service did not answer") from None
