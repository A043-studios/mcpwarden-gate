"""B3 Spec-Tester: Black-Box-Tests für OAuth 2.1 JWT authentication.

Tests the gateway as a subprocess with a mock JWKS server.
No imports from src/ — pure black-box test against the binary interface.

Expected state: RED until B3 is implemented by the builder.
"""

from __future__ import annotations

import base64
import contextlib
import http.client
import http.server
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import pytest

# ---------------------------------------------------------------------------
# cryptography imports (available in .venv)
# ---------------------------------------------------------------------------

from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend

# ---------------------------------------------------------------------------
# Project paths
# ---------------------------------------------------------------------------

PROJECT_ROOT = Path(__file__).resolve().parents[1]
PYTHON = str(PROJECT_ROOT / ".venv" / "bin" / "python")
PYTHONPATH = str(PROJECT_ROOT / "src")

# ---------------------------------------------------------------------------
# Test constants
# ---------------------------------------------------------------------------

ISSUER = "https://test-issuer.example"
AUDIENCE = "mcpgate-test"
REQUIRED_SCOPE = "mcp:access"
DEFAULT_SUB = "test-user-42"

# ---------------------------------------------------------------------------
# Helpers: ports and RSA keys
# ---------------------------------------------------------------------------


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _generate_rsa_key():
    return rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend(),
    )


def _int_to_base64url(n: int) -> str:
    length = (n.bit_length() + 7) // 8
    b = n.to_bytes(length, byteorder="big")
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _rsa_to_jwk(private_key, kid: str = "key-1") -> dict:
    pub_numbers = private_key.public_key().public_numbers()
    return {
        "kty": "RSA",
        "use": "sig",
        "alg": "RS256",
        "kid": kid,
        "n": _int_to_base64url(pub_numbers.n),
        "e": _int_to_base64url(pub_numbers.e),
    }


def _b64url(data: dict | bytes) -> str:
    if isinstance(data, dict):
        data = json.dumps(data, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _make_jwt(
    private_key,
    *,
    kid: str = "key-1",
    iss: str = ISSUER,
    aud: str = AUDIENCE,
    sub: str = DEFAULT_SUB,
    scope: str = REQUIRED_SCOPE,
    exp_offset: int = 300,
    nbf_offset: int | None = None,
) -> str:
    """Generate a signed RS256 JWT."""
    now = int(time.time())
    header = {"alg": "RS256", "typ": "JWT", "kid": kid}
    payload: dict = {
        "iss": iss,
        "aud": aud,
        "sub": sub,
        "scope": scope,
        "iat": now,
        "exp": now + exp_offset,
    }
    if nbf_offset is not None:
        payload["nbf"] = now + nbf_offset

    header_b64 = _b64url(header)
    payload_b64 = _b64url(payload)
    signing_input = f"{header_b64}.{payload_b64}".encode()

    signature = private_key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    sig_b64 = base64.urlsafe_b64encode(signature).rstrip(b"=").decode()
    return f"{header_b64}.{payload_b64}.{sig_b64}"


# ---------------------------------------------------------------------------
# Mock JWKS server
# ---------------------------------------------------------------------------


class MockJWKSServer:
    """Minimal HTTP server that serves a /.well-known/jwks.json endpoint."""

    def __init__(self):
        self._jwks: dict = {"keys": []}
        self._port = _free_port()
        self._lock = threading.Lock()
        self._httpd: http.server.HTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._fail = False  # when True → return 503 for all requests

    # Public API

    def set_keys(self, keys: list[dict]) -> None:
        with self._lock:
            self._jwks = {"keys": keys}

    def set_failing(self, fail: bool) -> None:
        """Make the server return 503 for all requests (simulates network error)."""
        with self._lock:
            self._fail = fail

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self._port}"

    @property
    def jwks_url(self) -> str:
        return f"{self.url}/.well-known/jwks.json"

    # Lifecycle

    def start(self) -> "MockJWKSServer":
        srv = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                with srv._lock:
                    if srv._fail:
                        self.send_response(503)
                        self.end_headers()
                        return
                    if self.path == "/.well-known/jwks.json":
                        body = json.dumps(srv._jwks).encode()
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)
                    else:
                        self.send_response(404)
                        self.end_headers()

            def log_message(self, *args):
                pass  # suppress output

        self._httpd = http.server.HTTPServer(("127.0.0.1", self._port), _Handler)
        self._thread = threading.Thread(
            target=self._httpd.serve_forever, daemon=True
        )
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._httpd:
            self._httpd.shutdown()


# ---------------------------------------------------------------------------
# Gateway subprocess context
# ---------------------------------------------------------------------------


POLICY_TEMPLATE = """\
[gateway]
audit_log = {audit_log!r}
lockfile = {lockfile!r}
egress_allow = []
oauth_jwks_url = {jwks_url!r}
oauth_issuer = {issuer!r}
oauth_audience = {audience!r}
oauth_required_scope = {required_scope!r}
clock_skew_seconds = {clock_skew}

[servers]
"""

POLICY_WITH_STATIC_TOKEN_TEMPLATE = """\
[gateway]
audit_log = ""
lockfile = {lockfile!r}
egress_allow = []
oauth_jwks_url = {jwks_url!r}
oauth_issuer = {issuer!r}
oauth_audience = {audience!r}
oauth_required_scope = {required_scope!r}

[servers]
"""


class GatewayContext:
    """Start/stop the gateway subprocess with an OAuth JWT policy."""

    def __init__(
        self,
        tmp_path: Path,
        jwks_url: str,
        *,
        issuer: str = ISSUER,
        audience: str = AUDIENCE,
        required_scope: str = REQUIRED_SCOPE,
        clock_skew: int = 0,
        static_token: str | None = None,
    ):
        self.port = _free_port()
        self.tmp_path = tmp_path
        self.jwks_url = jwks_url
        self.issuer = issuer
        self.audience = audience
        self.required_scope = required_scope
        self.clock_skew = clock_skew
        self.static_token = static_token
        self._proc: subprocess.Popen | None = None
        self.audit_log = str(tmp_path / "audit.jsonl")

    def __enter__(self) -> "GatewayContext":
        lockfile = str(self.tmp_path / "mcp.lock.json")
        (self.tmp_path / "mcp.lock.json").write_text("{}")

        policy_text = POLICY_TEMPLATE.format(
            audit_log=self.audit_log,
            lockfile=lockfile,
            jwks_url=self.jwks_url,
            issuer=self.issuer,
            audience=self.audience,
            required_scope=self.required_scope,
            clock_skew=self.clock_skew,
        )
        policy_file = self.tmp_path / "gateway.toml"
        policy_file.write_text(policy_text)

        cmd = [
            PYTHON,
            "-m",
            "mcpwarden_gate",
            "serve",
            "--host",
            "127.0.0.1",
            "--port",
            str(self.port),
            "--policy",
            str(policy_file),
        ]
        if self.static_token:
            cmd += ["--token", self.static_token]

        env = os.environ.copy()
        env["PYTHONPATH"] = PYTHONPATH

        self._proc = subprocess.Popen(
            cmd,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self._wait_ready(timeout=5.0)
        return self

    def _wait_ready(self, timeout: float) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self._proc.poll() is not None:
                # Process already exited — that is expected for some tests
                return
            try:
                conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=0.5)
                conn.request("GET", "/health", headers={"Host": f"127.0.0.1:{self.port}"})
                resp = conn.getresponse()
                resp.read()
                conn.close()
                if resp.status == 200:
                    return
            except OSError:
                pass
            time.sleep(0.05)

    def __exit__(self, *_) -> None:
        if self._proc and self._proc.poll() is None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self._proc.kill()

    # Helpers

    def returncode(self) -> int | None:
        """Return process exit code (None if still running)."""
        return self._proc.poll() if self._proc else None

    def request(
        self,
        token: str = "",
        method: str = "POST",
        path: str = "/mcp",
        body: bytes = b"{}",
    ) -> tuple[int, bytes]:
        """Make an HTTP request to the gateway and return (status, body_bytes)."""
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        headers: dict[str, str] = {
            "Host": f"127.0.0.1:{self.port}",
            "Content-Type": "application/json",
            "Content-Length": str(len(body)),
        }
        if token:
            headers["Authorization"] = f"Bearer {token}"
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        status = resp.status
        data = resp.read()
        conn.close()
        return status, data

    def audit_lines(self) -> list[dict]:
        """Read audit log and return parsed JSON lines."""
        p = Path(self.audit_log)
        if not p.exists():
            return []
        lines = []
        for line in p.read_text().splitlines():
            line = line.strip()
            if line:
                try:
                    lines.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
        return lines


# ---------------------------------------------------------------------------
# MCP ping body used in requests
# ---------------------------------------------------------------------------

PING_BODY = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}).encode()


# ---------------------------------------------------------------------------
# Test 1: Static token + OAuth simultaneously → Startfehler
# ---------------------------------------------------------------------------


class TestStaticTokenAndOAuthConflict:
    def test_start_fails_when_both_token_and_oauth_configured(self, tmp_path):
        """Gateway must refuse to start if both --token and oauth_jwks_url are set."""
        jwks = MockJWKSServer().start()
        try:
            ctx = GatewayContext(
                tmp_path, jwks.jwks_url, static_token="some-static-secret"
            )
            with ctx:
                # Give the process a moment to detect the conflict and exit
                time.sleep(0.3)
                rc = ctx.returncode()
                assert rc is not None and rc != 0, (
                    "Gateway must exit with non-zero when both static token and "
                    "OAuth are configured; it was still running (rc=None) or exited 0"
                )
        finally:
            jwks.stop()


# ---------------------------------------------------------------------------
# Test 2: Valid JWT → 200
# ---------------------------------------------------------------------------


class TestValidJwt:
    def test_valid_jwt_returns_200(self, tmp_path):
        key = _generate_rsa_key()
        jwks = MockJWKSServer()
        jwks.set_keys([_rsa_to_jwk(key)])
        jwks.start()
        try:
            with GatewayContext(tmp_path, jwks.jwks_url) as gw:
                jwt = _make_jwt(key)
                status, _ = gw.request(token=jwt, body=PING_BODY)
                assert status == 200, f"Expected 200 for valid JWT, got {status}"
        finally:
            jwks.stop()


# ---------------------------------------------------------------------------
# Test 3: Expired JWT → 401
# ---------------------------------------------------------------------------


class TestExpiredJwt:
    def test_expired_jwt_returns_401(self, tmp_path):
        key = _generate_rsa_key()
        jwks = MockJWKSServer()
        jwks.set_keys([_rsa_to_jwk(key)])
        jwks.start()
        try:
            with GatewayContext(tmp_path, jwks.jwks_url) as gw:
                jwt = _make_jwt(key, exp_offset=-60)  # expired 60s ago
                status, _ = gw.request(token=jwt, body=PING_BODY)
                assert status == 401, f"Expected 401 for expired JWT, got {status}"
        finally:
            jwks.stop()


# ---------------------------------------------------------------------------
# Test 4: Wrong issuer → 401
# ---------------------------------------------------------------------------


class TestWrongIssuer:
    def test_wrong_issuer_returns_401(self, tmp_path):
        key = _generate_rsa_key()
        jwks = MockJWKSServer()
        jwks.set_keys([_rsa_to_jwk(key)])
        jwks.start()
        try:
            with GatewayContext(tmp_path, jwks.jwks_url) as gw:
                jwt = _make_jwt(key, iss="https://evil-issuer.example")
                status, _ = gw.request(token=jwt, body=PING_BODY)
                assert status == 401, f"Expected 401 for wrong issuer, got {status}"
        finally:
            jwks.stop()


# ---------------------------------------------------------------------------
# Test 5: Missing scope → 401
# ---------------------------------------------------------------------------


class TestMissingScope:
    def test_missing_required_scope_returns_401(self, tmp_path):
        key = _generate_rsa_key()
        jwks = MockJWKSServer()
        jwks.set_keys([_rsa_to_jwk(key)])
        jwks.start()
        try:
            with GatewayContext(tmp_path, jwks.jwks_url) as gw:
                jwt = _make_jwt(key, scope="read:data")  # missing mcp:access
                status, _ = gw.request(token=jwt, body=PING_BODY)
                assert status == 401, f"Expected 401 for missing scope, got {status}"
        finally:
            jwks.stop()


# ---------------------------------------------------------------------------
# Test 6: Wrong signature → 401
# ---------------------------------------------------------------------------


class TestWrongSignature:
    def test_jwt_signed_with_different_key_returns_401(self, tmp_path):
        key_in_jwks = _generate_rsa_key()
        key_signer = _generate_rsa_key()  # different key — not in JWKS
        jwks = MockJWKSServer()
        jwks.set_keys([_rsa_to_jwk(key_in_jwks)])
        jwks.start()
        try:
            with GatewayContext(tmp_path, jwks.jwks_url) as gw:
                # JWT signed with key_signer but header claims kid of key_in_jwks
                jwt = _make_jwt(key_signer)
                status, _ = gw.request(token=jwt, body=PING_BODY)
                assert status == 401, (
                    f"Expected 401 for JWT with invalid signature, got {status}"
                )
        finally:
            jwks.stop()


# ---------------------------------------------------------------------------
# Test 7: No token → 401
# ---------------------------------------------------------------------------


class TestNoToken:
    def test_missing_authorization_header_returns_401(self, tmp_path):
        key = _generate_rsa_key()
        jwks = MockJWKSServer()
        jwks.set_keys([_rsa_to_jwk(key)])
        jwks.start()
        try:
            with GatewayContext(tmp_path, jwks.jwks_url) as gw:
                status, _ = gw.request(token="", body=PING_BODY)  # no Authorization
                assert status == 401, (
                    f"Expected 401 when no Authorization header is sent, got {status}"
                )
        finally:
            jwks.stop()


# ---------------------------------------------------------------------------
# Test 8: Sub-claim in audit log, token value NOT in audit log
# ---------------------------------------------------------------------------


class TestAuditLog:
    def test_sub_logged_and_token_not_logged(self, tmp_path):
        key = _generate_rsa_key()
        jwks = MockJWKSServer()
        jwks.set_keys([_rsa_to_jwk(key)])
        jwks.start()
        try:
            with GatewayContext(tmp_path, jwks.jwks_url) as gw:
                jwt = _make_jwt(key, sub=DEFAULT_SUB)
                status, _ = gw.request(token=jwt, body=PING_BODY)
                assert status == 200, f"Expected 200 for valid JWT, got {status}"

                # Give the gateway time to flush the audit log
                time.sleep(0.2)

                audit_text = Path(gw.audit_log).read_text() if Path(gw.audit_log).exists() else ""

                # sub claim must appear in the audit log
                assert DEFAULT_SUB in audit_text, (
                    f"'sub' value '{DEFAULT_SUB}' not found in audit log"
                )

                # Bearer token value itself must NOT appear in the audit log
                assert jwt not in audit_text, (
                    "Full JWT Bearer token value must not be written to the audit log"
                )
        finally:
            jwks.stop()


# ---------------------------------------------------------------------------
# Test 9: JWKS rotation — new key fetched on next request
# ---------------------------------------------------------------------------


class TestJwksRotation:
    def test_new_key_in_jwks_is_accepted_after_rotation(self, tmp_path):
        key_old = _generate_rsa_key()
        key_new = _generate_rsa_key()

        jwks = MockJWKSServer()
        jwks.set_keys([_rsa_to_jwk(key_old, kid="key-old")])
        jwks.start()
        try:
            with GatewayContext(tmp_path, jwks.jwks_url) as gw:
                # First request with old key → 200
                jwt_old = _make_jwt(key_old, kid="key-old")
                status, _ = gw.request(token=jwt_old, body=PING_BODY)
                assert status == 200, f"Expected 200 with old key, got {status}"

                # Rotate: add new key to JWKS (old key removed)
                jwks.set_keys([_rsa_to_jwk(key_new, kid="key-new")])

                # Give gateway a moment (it may cache JWKS; next request must re-fetch)
                time.sleep(0.1)

                # Request with new key → gateway must fetch updated JWKS and accept it
                jwt_new = _make_jwt(key_new, kid="key-new")
                status2, _ = gw.request(token=jwt_new, body=PING_BODY)
                assert status2 == 200, (
                    f"Expected 200 with rotated key, got {status2}. "
                    "Gateway must re-fetch JWKS when kid is unknown."
                )
        finally:
            jwks.stop()


# ---------------------------------------------------------------------------
# Test 10: nbf in the future → 401
# ---------------------------------------------------------------------------


class TestNotBeforeFuture:
    def test_nbf_in_future_returns_401(self, tmp_path):
        key = _generate_rsa_key()
        jwks = MockJWKSServer()
        jwks.set_keys([_rsa_to_jwk(key)])
        jwks.start()
        try:
            with GatewayContext(tmp_path, jwks.jwks_url) as gw:
                # nbf is 60 seconds in the future
                jwt = _make_jwt(key, nbf_offset=60)
                status, _ = gw.request(token=jwt, body=PING_BODY)
                assert status == 401, (
                    f"Expected 401 for JWT with nbf in the future, got {status}"
                )
        finally:
            jwks.stop()


# ---------------------------------------------------------------------------
# Test 11: Clock skew — token expiring in 20s but skew=30 → still valid
# ---------------------------------------------------------------------------


class TestClockSkew:
    def test_token_within_clock_skew_window_is_accepted(self, tmp_path):
        key = _generate_rsa_key()
        jwks = MockJWKSServer()
        jwks.set_keys([_rsa_to_jwk(key)])
        jwks.start()
        try:
            # clock_skew_seconds=30 means tokens expired up to 30s ago are still accepted
            with GatewayContext(tmp_path, jwks.jwks_url, clock_skew=30) as gw:
                # Token expires in 20s — without skew would be valid, but test
                # the skew by using a token that expired 20s ago (within 30s window)
                jwt = _make_jwt(key, exp_offset=-20)  # expired 20s ago
                status, _ = gw.request(token=jwt, body=PING_BODY)
                assert status == 200, (
                    f"Expected 200: token expired 20s ago but clock_skew_seconds=30, got {status}"
                )
        finally:
            jwks.stop()


# ---------------------------------------------------------------------------
# Test 12: JWKS fetch error → 401
# ---------------------------------------------------------------------------


class TestJwksFetchError:
    def test_unavailable_jwks_server_returns_401(self, tmp_path):
        key = _generate_rsa_key()
        jwks = MockJWKSServer()
        jwks.set_keys([_rsa_to_jwk(key)])
        jwks.start()
        try:
            with GatewayContext(tmp_path, jwks.jwks_url) as gw:
                # Warmup: make one successful request so gateway knows the JWKS URL
                jwt_ok = _make_jwt(key)
                status_warmup, _ = gw.request(token=jwt_ok, body=PING_BODY)
                assert status_warmup == 200, (
                    f"Warmup request failed with {status_warmup}; cannot test JWKS failure"
                )

                # Now make JWKS server fail
                jwks.set_failing(True)

                # Use a new key not cached by the gateway (forces re-fetch)
                key_new = _generate_rsa_key()
                jwks.set_keys([_rsa_to_jwk(key_new, kid="key-new")])  # won't reach gateway
                jwt_new = _make_jwt(key_new, kid="key-new")

                status, _ = gw.request(token=jwt_new, body=PING_BODY)
                assert status == 401, (
                    f"Expected 401 when JWKS server is unavailable, got {status}"
                )
        finally:
            jwks.set_failing(False)
            jwks.stop()
