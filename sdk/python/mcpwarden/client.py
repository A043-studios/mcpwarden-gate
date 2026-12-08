"""mcpwarden-client — thin stdlib-only client for the mcpwarden-gate HTTP API."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any


class MCPWardenError(Exception):
    """Raised when the gateway returns a non-2xx response."""

    def __init__(self, message: str, status_code: int) -> None:
        super().__init__(message)
        self.status_code = status_code


class MCPWardenClient:
    """HTTP client for the mcpwarden-gate management API."""

    def __init__(
        self,
        base_url: str = "http://localhost:4433",
        token: str | None = None,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._token = token

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _request(
        self,
        method: str,
        path: str,
        body: Any = None,
        content_type: str = "application/json",
    ) -> Any:
        url = self._base_url + path
        data: bytes | None = None
        if body is not None:
            if isinstance(body, str):
                data = body.encode()
                content_type = "text/plain"
            else:
                data = json.dumps(body).encode()

        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Accept", "application/json, text/plain, */*")
        if data is not None:
            req.add_header("Content-Type", content_type)
        if self._token:
            req.add_header("Authorization", f"Bearer {self._token}")

        try:
            with urllib.request.urlopen(req) as resp:
                raw = resp.read()
                ct = resp.headers.get_content_type() or ""
                if "json" in ct:
                    return json.loads(raw)
                return raw.decode()
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode(errors="replace")
            raise MCPWardenError(raw or exc.reason, exc.code) from exc

    # ------------------------------------------------------------------
    # Sessions
    # ------------------------------------------------------------------

    def sessions(self) -> list[dict]:
        return self._request("GET", "/api/v1/sessions")

    def session(self, sid: str) -> dict:
        return self._request("GET", f"/api/v1/sessions/{sid}")

    # ------------------------------------------------------------------
    # Audit
    # ------------------------------------------------------------------

    def audit_log(self, limit: int = 100) -> list[dict]:
        return self._request("GET", f"/api/v1/audit?limit={limit}")

    # ------------------------------------------------------------------
    # Policy
    # ------------------------------------------------------------------

    def get_policy(self) -> str:
        return self._request("GET", "/api/v1/policy")

    def set_policy(self, toml: str) -> dict:
        return self._request("POST", "/api/v1/policy", body=toml)

    # ------------------------------------------------------------------
    # Cost
    # ------------------------------------------------------------------

    def cost(self) -> dict:
        return self._request("GET", "/api/v1/cost")

    # ------------------------------------------------------------------
    # Health / Stats
    # ------------------------------------------------------------------

    def health(self) -> dict:
        return self._request("GET", "/api/v1/health")

    def stats(self) -> dict:
        return self._request("GET", "/api/v1/stats")
