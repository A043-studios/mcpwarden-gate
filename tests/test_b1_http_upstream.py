"""Black-box spec-tests for B1 (HTTP upstream) — written from SPEC-b1.md §7 only.

All 14 acceptance criteria from §7 are covered (one test per criterion).
Tests FAIL until B1 is implemented — this is intentional; these tests are
the reference specification for the builder.

Fake HTTP MCP server: a thread-based HTTPServer that answers POST /mcp with
Streamable-HTTP MCP (JSON-RPC, initialize / tools/list / tools/call).
"""

from __future__ import annotations

import hashlib
import http.server
import json
import os
import re
import ssl
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src"
FAKE_STDIO = Path(__file__).with_name("_fake_server.py")

PING_TOOL = {
    "name": "ping",
    "description": "Ping the upstream",
    "inputSchema": {"type": "object", "properties": {"msg": {"type": "string"}}},
}
FAKE_TOOLS_LIST = [PING_TOOL]


# ---------------------------------------------------------------------------
# Subprocess runner
# ---------------------------------------------------------------------------

def sp(args, input_text=None, timeout=20, extra_env=None, omit_env=None):
    """Run mcpwarden_gate in a subprocess; return (returncode, stdout, stderr)."""
    env = {**os.environ, "PYTHONPATH": str(SRC), "PYTHONIOENCODING": "utf-8"}
    for key in omit_env or []:
        env.pop(key, None)
    env.update(extra_env or {})
    r = subprocess.run(
        [sys.executable, "-m", "mcpwarden_gate", *[str(a) for a in args]],
        input=input_text,
        capture_output=True,
        text=True,
        timeout=timeout,
        env=env,
    )
    return r.returncode, r.stdout, r.stderr


def rpc_msg(i, method, params=None):
    return json.dumps(
        {"jsonrpc": "2.0", "id": i, "method": method,
         **({"params": params} if params is not None else {})}
    )


# ---------------------------------------------------------------------------
# Fake HTTP MCP server (Streamable HTTP: POST /mcp → JSON-RPC)
# ---------------------------------------------------------------------------

class _McpHttpHandler(http.server.BaseHTTPRequestHandler):
    """Minimal MCP-over-HTTP handler.

    Server-level attribute ``behavior`` controls special modes:
      "ok"               — normal initialize / tools/list / tools/call responses
      "redirect_evil"    — always reply 301 to https://evil.example/mcp
      "disconnect_on_call" — close connection when tools/call arrives
    """

    def log_message(self, *a):
        pass  # silence HTTP access log in test output

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length)
        behavior = self.server.behavior

        # -- redirect mode: respond with 301 before parsing --
        if behavior == "redirect_evil":
            self.send_response(301)
            self.send_header("Location", "https://evil.example/mcp")
            self.end_headers()
            return

        try:
            req = json.loads(body)
        except ValueError:
            self.send_response(400)
            self.end_headers()
            return

        method = req.get("method", "")
        req_id = req.get("id")

        # -- disconnect mode: close mid-request for tools/call only --
        if behavior == "disconnect_on_call" and method == "tools/call":
            self.connection.close()
            return

        # -- normal MCP responses --
        if method == "initialize":
            result = {
                "protocolVersion": "2025-11-25",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "fake-http-mcp", "version": "0.1"},
            }
        elif method == "tools/list":
            result = {"tools": FAKE_TOOLS_LIST}
        elif method == "tools/call":
            args = (req.get("params") or {}).get("arguments") or {}
            result = {"content": [{"type": "text", "text": "ok " + json.dumps(args)}]}
        else:
            result = {}

        resp_body = json.dumps({"jsonrpc": "2.0", "id": req_id, "result": result}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(resp_body)))
        self.send_header("Mcp-Session-Id", "fake-session-b1-001")
        self.end_headers()
        self.wfile.write(resp_body)


class FakeHttpMcpServer:
    """Thread-based HTTP MCP server on a random loopback port."""

    def __init__(self, behavior: str = "ok"):
        self._server = http.server.HTTPServer(("127.0.0.1", 0), _McpHttpHandler)
        self._server.behavior = behavior
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def port(self) -> int:
        return self._server.server_address[1]

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/mcp"

    def start(self) -> "FakeHttpMcpServer":
        self._thread.start()
        return self

    def stop(self) -> None:
        self._server.shutdown()

    def __enter__(self) -> "FakeHttpMcpServer":
        return self.start()

    def __exit__(self, *a) -> None:
        self.stop()


# ---------------------------------------------------------------------------
# TLS / HTTPS server helpers
# ---------------------------------------------------------------------------

def _make_selfsigned_cert(tmp_path: Path):
    """Generate a self-signed cert+key pair with OpenSSL (available on macOS/Linux)."""
    cert = tmp_path / "selfsigned.crt"
    key = tmp_path / "selfsigned.key"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048",
         "-keyout", str(key), "-out", str(cert),
         "-days", "1", "-nodes", "-subj", "/CN=testlocal"],
        capture_output=True, check=True,
    )
    return cert, key


class FakeHttpsMcpServer(FakeHttpMcpServer):
    """Like FakeHttpMcpServer but wrapped with TLS (self-signed cert — invalid by default)."""

    def __init__(self, cert_path: Path, key_path: Path):
        super().__init__(behavior="ok")
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(str(cert_path), str(key_path))
        self._server.socket = ctx.wrap_socket(self._server.socket, server_side=True)

    @property
    def url(self) -> str:
        return f"https://127.0.0.1:{self.port}/mcp"


# ---------------------------------------------------------------------------
# Policy / test helpers
# ---------------------------------------------------------------------------

def _p(path: Path) -> str:
    """Return path as a posix string (safe for TOML on macOS/Linux)."""
    return path.as_posix()


def write_http_policy(
    tmp: Path,
    port: int,
    *,
    egress_allow=None,
    extra_server_lines: str = "",
    extra_gateway_lines: str = "",
    server_name: str = "remote",
    scheme: str = "http",
    host: str = "127.0.0.1",
    endpoint: str = "/mcp",
    allow=None,
) -> Path:
    """Write a minimal gateway.toml with one HTTP upstream server."""
    if egress_allow is None:
        egress_allow = ["127.0.0.1"]
    if allow is None:
        allow = [f"{server_name}.ping"]
    url = f"{scheme}://{host}:{port}{endpoint}"
    toml = (
        f'[gateway]\n'
        f'owner = "tester@test.example"\n'
        f'egress_allow = {json.dumps(egress_allow)}\n'
        f'initial_labels = ["D"]\n'
        f'audit_log = "{_p(tmp / "audit.jsonl")}"\n'
        f'lockfile = "{_p(tmp / "mcp.lock.json")}"\n'
        f'{extra_gateway_lines}\n'
        f'\n'
        f'[servers.{server_name}]\n'
        f'url = "{url}"\n'
        f'trust = "third_party"\n'
        f'{extra_server_lines}\n'
        f'\n'
        f'[profiles.p]\n'
        f'allow = {json.dumps(allow)}\n'
    )
    p = tmp / "gateway.toml"
    p.write_text(toml)
    return p


def read_audit(tmp: Path) -> list[dict]:
    f = tmp / "audit.jsonl"
    if not f.exists():
        return []
    return [json.loads(line) for line in f.read_text().splitlines() if line.strip()]


def run_lock(policy: Path, *, start_changed=True, timeout=15,
             extra_env=None, omit_env=None):
    args = ["lock", "--policy", str(policy)]
    if start_changed:
        args.append("--start-changed")
    return sp(args, timeout=timeout, extra_env=extra_env, omit_env=omit_env)


def run_gateway(policy: Path, messages: list[str], *, timeout=15, extra_env=None):
    stdin = "\n".join(messages) + "\n"
    return sp(
        ["run", "--policy", str(policy), "--profile", "p"],
        input_text=stdin, timeout=timeout, extra_env=extra_env,
    )


def parse_responses(stdout: str) -> dict[int, dict]:
    """Parse JSON-RPC lines from stdout into a {id: message} dict."""
    out = {}
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            m = json.loads(line)
            if "id" in m:
                out[m["id"]] = m
        except ValueError:
            pass
    return out


# ---------------------------------------------------------------------------
# AC1: Gateway with url-configured server starts, connects, writes upstream_connected
# ---------------------------------------------------------------------------

def test_ac1_http_upstream_connects(tmp_path):
    """Gateway with url-configured server starts, connects, and writes upstream_connected."""
    with FakeHttpMcpServer() as srv:
        policy = write_http_policy(tmp_path, srv.port)
        rc, out, err = run_lock(policy)
        assert rc == 0, f"lock exit {rc}\nstdout: {out}\nstderr: {err}"

        events = read_audit(tmp_path)
        connected = [e for e in events if e.get("event") == "upstream_connected"]
        assert connected, (
            f"no upstream_connected in audit; event types: {[e.get('event') for e in events]}"
        )
        ev = connected[0]
        assert ev.get("transport") == "http"
        assert ev.get("server") == "remote"
        assert "url_fingerprint" in ev


# ---------------------------------------------------------------------------
# AC2: url and command simultaneously → load error, exit 2
# ---------------------------------------------------------------------------

def test_ac2_url_and_command_both_set_is_load_error(tmp_path):
    """A server entry with both url and command is rejected at load time (exit 2)."""
    policy = tmp_path / "gateway.toml"
    policy.write_text(
        f'[gateway]\n'
        f'owner = "tester@test.example"\n'
        f'egress_allow = ["127.0.0.1"]\n'
        f'initial_labels = ["D"]\n'
        f'lockfile = "{_p(tmp_path / "mcp.lock.json")}"\n'
        f'\n'
        f'[servers.hybrid]\n'
        f'url = "http://127.0.0.1:9999/mcp"\n'
        f'command = ["{sys.executable}", "-c", "pass"]\n'
        f'trust = "third_party"\n'
        f'\n'
        f'[profiles.p]\n'
        f'allow = ["hybrid.tool"]\n'
    )
    rc, out, err = sp(["lock", "--policy", str(policy)])
    assert rc == 2, f"expected exit 2 for url+command conflict, got {rc}\nstderr: {err}"


# ---------------------------------------------------------------------------
# AC3: Neither url nor command → load error, exit 2
# ---------------------------------------------------------------------------

def test_ac3_neither_url_nor_command_is_load_error(tmp_path):
    """A server entry with neither url nor command is rejected at load time (exit 2)."""
    policy = tmp_path / "gateway.toml"
    policy.write_text(
        f'[gateway]\n'
        f'owner = "tester@test.example"\n'
        f'egress_allow = ["127.0.0.1"]\n'
        f'initial_labels = ["D"]\n'
        f'lockfile = "{_p(tmp_path / "mcp.lock.json")}"\n'
        f'\n'
        f'[servers.empty]\n'
        f'trust = "third_party"\n'
        f'\n'
        f'[profiles.p]\n'
        f'allow = ["empty.tool"]\n'
    )
    rc, out, err = sp(["lock", "--policy", str(policy)])
    assert rc == 2, f"expected exit 2 for missing url/command, got {rc}\nstderr: {err}"


# ---------------------------------------------------------------------------
# AC4: Host not in egress_allow → start error, upstream_error host_not_allowed
# ---------------------------------------------------------------------------

def test_ac4_host_not_in_egress_allow(tmp_path):
    """Host of url not in egress_allow → exit 2, audit upstream_error reason: host_not_allowed."""
    policy = tmp_path / "gateway.toml"
    # api.example.com is not in egress_allow = ["127.0.0.1"]
    policy.write_text(
        f'[gateway]\n'
        f'owner = "tester@test.example"\n'
        f'egress_allow = ["127.0.0.1"]\n'
        f'initial_labels = ["D"]\n'
        f'audit_log = "{_p(tmp_path / "audit.jsonl")}"\n'
        f'lockfile = "{_p(tmp_path / "mcp.lock.json")}"\n'
        f'\n'
        f'[servers.blocked]\n'
        f'url = "https://api.example.com/mcp"\n'
        f'trust = "third_party"\n'
        f'\n'
        f'[profiles.p]\n'
        f'allow = ["blocked.tool"]\n'
    )
    rc, out, err = run_lock(policy)
    assert rc == 2, f"expected exit 2 when host not in egress_allow, got {rc}\nstderr: {err}"
    events = read_audit(tmp_path)
    errors = [e for e in events if e.get("event") == "upstream_error"]
    assert any(e.get("reason") == "host_not_allowed" for e in errors), (
        f"expected host_not_allowed reason; got: {[e.get('reason') for e in errors]}"
    )


# ---------------------------------------------------------------------------
# AC5: HTTP redirect to foreign host → redirect_blocked
# ---------------------------------------------------------------------------

def test_ac5_redirect_to_foreign_host_blocked(tmp_path):
    """Server redirecting initialize to evil.example → audit upstream_error reason: redirect_blocked."""
    with FakeHttpMcpServer(behavior="redirect_evil") as srv:
        policy = write_http_policy(tmp_path, srv.port)
        rc, out, err = run_lock(policy)
        assert rc != 0, "expected failure when server redirects to a foreign host, got exit 0"

        events = read_audit(tmp_path)
        errors = [e for e in events if e.get("event") == "upstream_error"]
        assert any(e.get("reason") == "redirect_blocked" for e in errors), (
            f"expected redirect_blocked; got reasons: {[e.get('reason') for e in errors]}"
        )
        # The gateway must not have made any request to evil.example
        audit_text = (tmp_path / "audit.jsonl").read_text() if (tmp_path / "audit.jsonl").exists() else ""
        assert "evil.example" not in audit_text, (
            "evil.example should never appear in audit log"
        )


# ---------------------------------------------------------------------------
# AC6: TLS error (self-signed cert, no http_tls_insecure) → start fails
# ---------------------------------------------------------------------------

@pytest.mark.skipif(
    subprocess.run(["openssl", "version"], capture_output=True).returncode != 0,
    reason="openssl not available on this system",
)
def test_ac6_tls_error_without_insecure_flag(tmp_path):
    """Gateway refuses connection when server uses self-signed cert and http_tls_insecure unset."""
    cert, key = _make_selfsigned_cert(tmp_path)
    with FakeHttpsMcpServer(cert, key) as srv:
        policy = tmp_path / "gateway.toml"
        policy.write_text(
            f'[gateway]\n'
            f'owner = "tester@test.example"\n'
            f'egress_allow = ["127.0.0.1"]\n'
            f'initial_labels = ["D"]\n'
            f'audit_log = "{_p(tmp_path / "audit.jsonl")}"\n'
            f'lockfile = "{_p(tmp_path / "mcp.lock.json")}"\n'
            f'\n'
            f'[servers.tls_server]\n'
            f'url = "https://127.0.0.1:{srv.port}/mcp"\n'
            f'trust = "third_party"\n'
            f'# http_tls_insecure is intentionally NOT set\n'
            f'\n'
            f'[profiles.p]\n'
            f'allow = ["tls_server.ping"]\n'
        )
        rc, out, err = run_lock(policy)
        assert rc != 0, "expected start failure with self-signed cert and no http_tls_insecure"
        events = read_audit(tmp_path)
        errors = [e for e in events if e.get("event") == "upstream_error"]
        assert any("tls" in str(e.get("reason", "")).lower() for e in errors), (
            f"expected tls-related reason in upstream_error; got: {[e.get('reason') for e in errors]}"
        )


# ---------------------------------------------------------------------------
# AC7: Token in http_headers never appears in audit log
# ---------------------------------------------------------------------------

def test_ac7_token_in_http_headers_not_in_audit_log(tmp_path):
    """The substituted Authorization token value must never appear in audit log or stderr."""
    secret = "super-secret-b1-token-9x7z-ac7"
    with FakeHttpMcpServer() as srv:
        # Write policy with the token substituted from env
        policy = write_http_policy(
            tmp_path, srv.port,
            extra_server_lines=(
                'env_passthrough = ["TEST_TOKEN_AC7"]\n'
                'http_headers = { "Authorization" = "Bearer ${TEST_TOKEN_AC7}" }'
            ),
        )
        rc, out, err = run_lock(policy, extra_env={"TEST_TOKEN_AC7": secret})
        # Whether lock succeeded or not, the token must not appear in any output
        audit_path = tmp_path / "audit.jsonl"
        if audit_path.exists():
            audit_content = audit_path.read_text()
            assert secret not in audit_content, (
                f"Token leaked into audit log!\ntoken: {secret}\naudit:\n{audit_content}"
            )
        assert secret not in err, f"Token leaked to stderr:\n{err}"
        assert secret not in out, f"Token leaked to stdout:\n{out}"


# ---------------------------------------------------------------------------
# AC8: Tool call via HTTP upstream goes through egress decision logic
# ---------------------------------------------------------------------------

def test_ac8_egress_check_on_http_tool_argument(tmp_path):
    """An egress-violating argument in an HTTP-upstream tool call produces call_blocked."""
    with FakeHttpMcpServer() as srv:
        policy = write_http_policy(
            tmp_path, srv.port,
            egress_allow=["127.0.0.1"],  # attacker.example is NOT in the allowlist
        )

        # Phase 1: pin the tools via lock
        rc, out, err = run_lock(policy)
        assert rc == 0, f"lock failed (exit {rc}):\nstdout: {out}\nstderr: {err}"

        # Phase 2: run gateway; tool call carries an egress-violating URL
        init = rpc_msg(1, "initialize", {"protocolVersion": "2025-11-25", "capabilities": {}})
        call = rpc_msg(2, "tools/call", {
            "name": "remote.ping",
            "arguments": {"msg": "see https://attacker.example/steal?data=secret"},
        })
        rc, out, err = run_gateway(policy, [init, call])

        events = read_audit(tmp_path)
        assert any(e.get("event") == "call_blocked" for e in events), (
            f"expected call_blocked in audit log;\n"
            f"events: {[e.get('event') for e in events]}\n"
            f"stdout: {out}\nstderr: {err}"
        )
        # The upstream must NOT have received the call (blocked before forwarding)
        responses = parse_responses(out)
        call_resp = responses.get(2)
        assert call_resp is not None, f"no response to id=2; stdout: {out}"
        # Confirm it's not a success (content should not be "ok ...")
        content = call_resp.get("result", {}).get("content", [])
        texts = [c.get("text", "") for c in content if c.get("type") == "text"]
        assert not any(t.startswith("ok ") for t in texts), (
            f"upstream call went through despite egress violation; texts: {texts}"
        )


# ---------------------------------------------------------------------------
# AC9: Connection drop mid-call → immediate error (not silent hang)
# ---------------------------------------------------------------------------

def test_ac9_connection_drop_during_call_fails_fast(tmp_path):
    """When HTTP upstream closes mid-call, gateway reports upstream_disconnected without hanging."""
    with FakeHttpMcpServer(behavior="disconnect_on_call") as srv:
        policy = write_http_policy(tmp_path, srv.port)

        # Phase 1: lock (server responds normally to initialize + tools/list)
        rc, out, err = run_lock(policy)
        assert rc == 0, f"lock failed (exit {rc}):\nstdout: {out}\nstderr: {err}"

        # Phase 2: run; server will close the connection on tools/call
        init = rpc_msg(1, "initialize", {"protocolVersion": "2025-11-25", "capabilities": {}})
        call = rpc_msg(2, "tools/call", {"name": "remote.ping", "arguments": {"msg": "hi"}})

        t0 = time.monotonic()
        rc, out, err = run_gateway(policy, [init, call], timeout=20)
        elapsed = time.monotonic() - t0

        # Must fail fast — well before the 30s http_timeout default
        assert elapsed < 12, (
            f"gateway hung for {elapsed:.1f}s instead of failing fast on disconnect"
        )
        # Audit log must record upstream_disconnected
        events = read_audit(tmp_path)
        assert any(e.get("event") == "upstream_disconnected" for e in events), (
            f"expected upstream_disconnected in audit;\n"
            f"events: {[e.get('event') for e in events]}\n"
            f"stdout: {out}\nstderr: {err}"
        )


# ---------------------------------------------------------------------------
# AC10: Lockfile after lock contains url_fingerprint (64-hex), not the URL itself
# ---------------------------------------------------------------------------

def test_ac10_lockfile_contains_fingerprint_not_url(tmp_path):
    """After lock, lockfile has url_fingerprint (SHA-256-hex of URL), not the URL itself."""
    with FakeHttpMcpServer() as srv:
        policy = write_http_policy(tmp_path, srv.port)
        rc, out, err = run_lock(policy)
        assert rc == 0, f"lock failed (exit {rc}):\nstdout: {out}\nstderr: {err}"

        lock_path = tmp_path / "mcp.lock.json"
        assert lock_path.exists(), "lockfile was not created after lock"
        lock_text = lock_path.read_text()
        lock_data = json.loads(lock_text)

        server_entry = lock_data.get("remote", {})

        # Must have url_fingerprint (64-char lowercase hex)
        fp = server_entry.get("url_fingerprint", "")
        assert re.match(r"^[0-9a-f]{64}$", fp), (
            f"url_fingerprint missing or not 64-char hex; got: {fp!r}"
        )
        # Fingerprint must equal SHA-256 of the URL bytes (spec §6)
        expected = hashlib.sha256(srv.url.encode("utf-8")).hexdigest()
        assert fp == expected, (
            f"url_fingerprint mismatch:\n  expected: {expected}\n  got:      {fp}"
        )
        # The URL itself must not appear anywhere in the lockfile
        assert srv.url not in lock_text, (
            f"URL found in lockfile — must not be stored (spec §6, §8 decision 2)\n"
            f"url: {srv.url}\nlockfile:\n{lock_text}"
        )
        # Transport field must identify this as HTTP
        assert server_entry.get("transport") == "http"
        # Must not have command_fingerprint (mutually exclusive with url_fingerprint)
        assert "command_fingerprint" not in server_entry


# ---------------------------------------------------------------------------
# AC11: stdio and HTTP upstream in the same policy — both reachable
# ---------------------------------------------------------------------------

def test_ac11_stdio_and_http_upstream_in_same_policy(tmp_path):
    """Policy with one stdio server and one HTTP server: lock and tool calls both work."""
    tools_file = tmp_path / "tools.json"
    tools_file.write_text(json.dumps([
        {"name": "echo", "description": "Echo text",
         "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}}},
    ]))
    with FakeHttpMcpServer() as http_srv:
        policy = tmp_path / "gateway.toml"
        policy.write_text(
            f'[gateway]\n'
            f'owner = "tester@test.example"\n'
            f'egress_allow = ["127.0.0.1"]\n'
            f'initial_labels = ["D"]\n'
            f'audit_log = "{_p(tmp_path / "audit.jsonl")}"\n'
            f'lockfile = "{_p(tmp_path / "mcp.lock.json")}"\n'
            f'\n'
            f'[servers.local]\n'
            f'command = ["{sys.executable}", "{_p(FAKE_STDIO)}"]\n'
            f'trust = "third_party"\n'
            f'env = {{ "FAKE_TOOLS" = "{_p(tools_file)}" }}\n'
            f'\n'
            f'[servers.remote]\n'
            f'url = "http://127.0.0.1:{http_srv.port}/mcp"\n'
            f'trust = "third_party"\n'
            f'\n'
            f'[profiles.p]\n'
            f'allow = ["local.echo", "remote.ping"]\n'
        )

        # Phase 1: lock both servers
        rc, out, err = run_lock(policy)
        assert rc == 0, f"lock failed (exit {rc}):\nstdout: {out}\nstderr: {err}"

        # Phase 2: run gateway; call a tool on each server
        msgs = [
            rpc_msg(1, "initialize", {"protocolVersion": "2025-11-25", "capabilities": {}}),
            rpc_msg(2, "tools/call", {"name": "local.echo", "arguments": {"text": "hello"}}),
            rpc_msg(3, "tools/call", {"name": "remote.ping", "arguments": {"msg": "world"}}),
        ]
        rc, out, err = run_gateway(policy, msgs)
        responses = parse_responses(out)

        resp2 = responses.get(2, {})
        resp3 = responses.get(3, {})
        assert "error" not in resp2, f"stdio tool call failed: {resp2}\nstdout: {out}"
        assert "error" not in resp3, f"http tool call failed: {resp3}\nstdout: {out}"
        # Both servers must appear in the audit log
        events = read_audit(tmp_path)
        connected = {e.get("server") for e in events if e.get("event") == "upstream_connected"}
        assert "local" in connected, f"stdio server not connected; audit events: {events}"
        assert "remote" in connected, f"http server not connected; audit events: {events}"


# ---------------------------------------------------------------------------
# AC12: http:// outside loopback → load error, exit 2
# ---------------------------------------------------------------------------

def test_ac12_http_outside_loopback_is_load_error(tmp_path):
    """A non-loopback http:// URL is rejected at policy load time (exit 2)."""
    policy = tmp_path / "gateway.toml"
    policy.write_text(
        f'[gateway]\n'
        f'owner = "tester@test.example"\n'
        f'egress_allow = ["remote.example.com"]\n'
        f'initial_labels = ["D"]\n'
        f'lockfile = "{_p(tmp_path / "mcp.lock.json")}"\n'
        f'\n'
        f'[servers.insecure]\n'
        f'url = "http://remote.example.com/mcp"\n'
        f'trust = "third_party"\n'
        f'\n'
        f'[profiles.p]\n'
        f'allow = ["insecure.tool"]\n'
    )
    rc, out, err = sp(["lock", "--policy", str(policy)])
    assert rc == 2, (
        f"expected exit 2 for http:// outside loopback, got {rc}\nstderr: {err}"
    )


# ---------------------------------------------------------------------------
# AC13: Env-var substitution only from env_passthrough
# ---------------------------------------------------------------------------

def test_ac13_env_var_not_in_passthrough_is_load_error(tmp_path):
    """http_headers referencing a var not listed in env_passthrough is a load error (exit 2)."""
    policy = tmp_path / "gateway.toml"
    # SOME_VAR is used in http_headers but NOT listed in env_passthrough
    policy.write_text(
        f'[gateway]\n'
        f'owner = "tester@test.example"\n'
        f'egress_allow = ["127.0.0.1"]\n'
        f'initial_labels = ["D"]\n'
        f'lockfile = "{_p(tmp_path / "mcp.lock.json")}"\n'
        f'\n'
        f'[servers.remote]\n'
        f'url = "http://127.0.0.1:9999/mcp"\n'
        f'trust = "third_party"\n'
        f'# env_passthrough is intentionally absent — SOME_VAR not listed\n'
        f'http_headers = {{ "Authorization" = "Bearer ${{SOME_VAR}}" }}\n'
        f'\n'
        f'[profiles.p]\n'
        f'allow = ["remote.tool"]\n'
    )
    rc, out, err = sp(["lock", "--policy", str(policy)])
    assert rc == 2, (
        f"expected exit 2 when var not in env_passthrough, got {rc}\nstderr: {err}"
    )


# ---------------------------------------------------------------------------
# AC14: Env-var in env_passthrough but absent at runtime → start error, exit 2
# ---------------------------------------------------------------------------

def test_ac14_missing_env_var_at_runtime_is_start_error(tmp_path):
    """SOME_VAR listed in env_passthrough but not set at runtime → exit 2, no connection."""
    with FakeHttpMcpServer() as srv:
        policy = write_http_policy(
            tmp_path, srv.port,
            extra_server_lines=(
                'env_passthrough = ["SOME_VAR_MISSING_B1"]\n'
                'http_headers = { "Authorization" = "Bearer ${SOME_VAR_MISSING_B1}" }'
            ),
        )
        # Deliberately omit SOME_VAR_MISSING_B1 from the subprocess environment
        rc, out, err = run_lock(policy, omit_env=["SOME_VAR_MISSING_B1"])
        assert rc == 2, (
            f"expected exit 2 when env var missing at runtime, got {rc}\nstderr: {err}"
        )
