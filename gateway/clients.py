"""Thin HTTP clients for the services the gateway calls. Each one either answers or raises Unavailable."""
import httpx


class Unavailable(Exception):
    """No answer in time, an HTTP error, or an answer that is not a JSON object. The caller fails closed."""


class Service:
    def __init__(self, name: str, url: str, token: str, timeout: float):
        self.name, self.url, self.token, self.timeout = name, url.rstrip("/"), token, timeout

    def __call__(self, path: str, body: dict) -> dict:
        try:
            r = httpx.post(f"{self.url}{path}", json=body, timeout=self.timeout, trust_env=False,
                           headers={"Authorization": f"Bearer {self.token}"})
            r.raise_for_status()
            answer = r.json()
        except (httpx.HTTPError, ValueError) as e:
            raise Unavailable(f"{self.name}: {type(e).__name__}") from e
        if not isinstance(answer, dict):
            raise Unavailable(f"{self.name}: not a JSON object")
        return answer


# Name, URL variable, token variable, timeout in seconds (specs/05-gateway-agent.md, section 2.4).
SERVICES = {
    "SAN": ("SAN_URL", "SAN_TOKEN", 5),
    "DLP": ("DLP_URL", "DLP_TOKEN", 5),
    "VAL": ("VAL_URL", "VAL_TOKEN", 30),
    "TWIN": ("TWIN_URL", "TWIN_TOKEN", 60),
    "BOX": ("BOX_URL", "BOX_TOKEN", 30),
}


def from_env(env) -> dict:
    """One client per service whose URL is set. A service with no URL is not deployed yet, and its step is skipped."""
    return {name: Service(name, env[url], env.get(token, ""), timeout)
            for name, (url, token, timeout) in SERVICES.items() if env.get(url)}
