"""G1 Spec-Tests: Identität je Client.

Tests all acceptance criteria from /tmp/g1-spec.md.

AC1:  Revoked token → HTTP 401, auth_failed with reason=revoked
AC2:  Expired token → HTTP 401, auth_failed with reason=expired
AC3:  Client with profile A sees different tools than client with profile B
AC4:  client add: token output on stdout, hash written to TOML
AC5:  client add: token NOT written to audit log
AC6:  client list: shows all clients with status
AC7:  client revoke NAME: sets status=revoked in TOML
AC8:  Without [[client]] entries: static token works (backwards compatibility)
AC9:  stdio mode: MCPWARDEN_CLIENT_ID from env appears in audit lines
AC10: Timing-safe: all hashes compared, no early exit

Expected state:
  main      → tests FAIL (implementation missing)
  g1-builder → tests PASS
"""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import socket
import subprocess
import sys
import threading
import time
try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib  # type: ignore[no-redef]
from pathlib import Path
from unittest.mock import patch

import pytest

SRC = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(SRC))

PYTHON = sys.executable


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _sha256_hash(token: str) -> str:
    """Compute the token_hash string as the spec requires."""
    return "sha256:" + hashlib.sha256(token.encode()).hexdigest()


def _make_policy_toml(
    tmp_path: Path,
    clients: list[dict],
    audit_log: str = "",
    extra_toml: str = "",
) -> Path:
    """Write a gateway.toml with optional [[client]] entries and return its path."""
    lines = [
        "[gateway]",
        f'audit_log = "{audit_log}"',
        'lockfile = "mcp.lock.json"',
        "egress_allow = []",
    ]
    lines += ["", "[servers]", ""]
    if extra_toml:
        lines.append(extra_toml)
    for client in clients:
        lines.append("[[client]]")
        for key, value in client.items():
            lines.append(f'{key} = "{value}"' if isinstance(value, str) else f"{key} = {value}")
        lines.append("")
    policy_file = tmp_path / "gateway.toml"
    policy_file.write_text("\n".join(lines))
    (tmp_path / "mcp.lock.json").write_text("{}")
    return policy_file


def _load_policy(policy_file: Path):
    from mcpwarden_gate.config import Policy
    return Policy.from_bytes(policy_file, policy_file.read_bytes())


def _start_server(policy, profile=None, token=None):
    """Start the HTTP server in a daemon thread; return (server, port)."""
    from mcpwarden_gate.http_server import _McpServer, _McpHandler
    port = _free_port()
    server = _McpServer(("127.0.0.1", port), _McpHandler, policy, profile, token)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    time.sleep(0.05)
    return server, port


def _post(port: int, body: dict, *, token: str = "") -> tuple[int, dict]:
    """POST /mcp and return (status_code, response_dict)."""
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "Host": f"127.0.0.1:{port}",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    conn.request("POST", "/mcp", body=json.dumps(body).encode(), headers=headers)
    resp = conn.getresponse()
    status = resp.status
    try:
        response_body = json.loads(resp.read())
    except Exception:
        response_body = {}
    conn.close()
    return status, response_body


def _rpc(id: int, method: str, params: dict | None = None) -> dict:
    return {"jsonrpc": "2.0", "id": id, "method": method, "params": params or {}}


def _read_audit(audit_log: str) -> list[dict]:
    path = Path(audit_log)
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def _cli(*args, env_extra: dict | None = None, input_text: str | None = None,
         timeout: int = 10) -> subprocess.CompletedProcess:
    env = {**os.environ, "PYTHONPATH": str(SRC), **(env_extra or {})}
    return subprocess.run(
        [PYTHON, "-m", "mcpwarden_gate", *args],
        capture_output=True,
        text=True,
        env=env,
        input=input_text,
        timeout=timeout,
    )


# ---------------------------------------------------------------------------
# AC1 — Revoked token → HTTP 401, auth_failed with reason=revoked
# ---------------------------------------------------------------------------

class TestAC1RevokedToken:
    """AC1: A revoked client token is rejected with HTTP 401."""

    def test_revoked_token_returns_401(self, tmp_path):
        token = "revoked-token-ac1-test-xyz123"
        policy_file = _make_policy_toml(tmp_path, clients=[
            {"name": "alice", "token_hash": _sha256_hash(token),
             "profile": "default", "status": "revoked"},
        ])
        policy = _load_policy(policy_file)
        server, port = _start_server(policy)
        try:
            status, _ = _post(port, _rpc(1, "ping"), token=token)
            assert status == 401, (
                f"Revoked token should return 401, got {status}. "
                "Make sure client status='revoked' causes authentication failure."
            )
        finally:
            server.shutdown()

    def test_revoked_token_creates_auth_failed_audit_entry(self, tmp_path):
        token = "revoked-token-ac1-audit-abc999"
        audit_log = str(tmp_path / "audit.jsonl")
        policy_file = _make_policy_toml(tmp_path, clients=[
            {"name": "alice", "token_hash": _sha256_hash(token),
             "profile": "default", "status": "revoked"},
        ], audit_log=audit_log)
        policy = _load_policy(policy_file)
        server, port = _start_server(policy)
        try:
            _post(port, _rpc(1, "ping"), token=token)
        finally:
            server.shutdown()

        entries = _read_audit(audit_log)
        auth_failed = [e for e in entries if e.get("event") == "auth_failed"]
        assert auth_failed, (
            "Expected an 'auth_failed' audit entry for a revoked token. "
            f"Audit entries found: {entries}"
        )
        reasons = [e.get("reason") for e in auth_failed]
        assert "revoked" in reasons, (
            f"Expected reason='revoked' in auth_failed entries, got reasons: {reasons}"
        )

    def test_active_token_is_not_rejected_as_revoked(self, tmp_path):
        """Sanity: an active token with the same profile is accepted."""
        token = "active-token-ac1-sanity-def456"
        policy_file = _make_policy_toml(tmp_path, clients=[
            {"name": "alice", "token_hash": _sha256_hash(token),
             "profile": "default", "status": "active"},
        ])
        policy = _load_policy(policy_file)
        server, port = _start_server(policy)
        try:
            status, _ = _post(port, _rpc(1, "ping"), token=token)
            assert status != 401, (
                f"Active token should not be rejected, got {status}"
            )
        finally:
            server.shutdown()


# ---------------------------------------------------------------------------
# AC2 — Expired token → HTTP 401, auth_failed with reason=expired
# ---------------------------------------------------------------------------

class TestAC2ExpiredToken:
    """AC2: An expired client token is rejected with HTTP 401."""

    def test_expired_token_returns_401(self, tmp_path):
        token = "expired-token-ac2-test-xyz123"
        policy_file = _make_policy_toml(tmp_path, clients=[
            {"name": "bob", "token_hash": _sha256_hash(token),
             "profile": "default", "status": "active",
             "expires": "2000-01-01"},  # well in the past
        ])
        policy = _load_policy(policy_file)
        server, port = _start_server(policy)
        try:
            status, _ = _post(port, _rpc(1, "ping"), token=token)
            assert status == 401, (
                f"Expired token (expires=2000-01-01) should return 401, got {status}. "
                "The 'expires' field must be checked on each request."
            )
        finally:
            server.shutdown()

    def test_expired_token_audit_reason_is_expired(self, tmp_path):
        token = "expired-token-ac2-audit-abc999"
        audit_log = str(tmp_path / "audit.jsonl")
        policy_file = _make_policy_toml(tmp_path, clients=[
            {"name": "bob", "token_hash": _sha256_hash(token),
             "profile": "default", "status": "active",
             "expires": "2000-06-15"},
        ], audit_log=audit_log)
        policy = _load_policy(policy_file)
        server, port = _start_server(policy)
        try:
            _post(port, _rpc(1, "ping"), token=token)
        finally:
            server.shutdown()

        entries = _read_audit(audit_log)
        auth_failed = [e for e in entries if e.get("event") == "auth_failed"]
        assert auth_failed, (
            f"Expected 'auth_failed' audit entry for expired token. Got: {entries}"
        )
        reasons = [e.get("reason") for e in auth_failed]
        assert "expired" in reasons, (
            f"Expected reason='expired', got: {reasons}"
        )

    def test_future_expiry_allows_access(self, tmp_path):
        """AC2 complement: a token expiring far in the future is accepted."""
        token = "future-token-ac2-sanity-zzz789"
        policy_file = _make_policy_toml(tmp_path, clients=[
            {"name": "charlie", "token_hash": _sha256_hash(token),
             "profile": "default", "status": "active",
             "expires": "2099-12-31"},
        ])
        policy = _load_policy(policy_file)
        server, port = _start_server(policy)
        try:
            status, _ = _post(port, _rpc(1, "ping"), token=token)
            assert status != 401, (
                f"Token with future expiry (2099-12-31) must not be rejected, got {status}"
            )
        finally:
            server.shutdown()

    def test_no_expiry_field_allows_access(self, tmp_path):
        """AC2 complement: absence of 'expires' means no expiry."""
        token = "no-expiry-token-ac2-abc111"
        policy_file = _make_policy_toml(tmp_path, clients=[
            {"name": "dave", "token_hash": _sha256_hash(token),
             "profile": "default", "status": "active"},
            # no 'expires' key
        ])
        policy = _load_policy(policy_file)
        server, port = _start_server(policy)
        try:
            status, _ = _post(port, _rpc(1, "ping"), token=token)
            assert status != 401, (
                f"Token without 'expires' field should not expire, got {status}"
            )
        finally:
            server.shutdown()


# ---------------------------------------------------------------------------
# AC3 — Different profiles → different visible tools
# ---------------------------------------------------------------------------

class TestAC3ProfileIsolation:
    """AC3: Clients with different profiles see different tool sets."""

    def test_two_clients_authenticated_with_distinct_client_ids(self, tmp_path):
        """Both clients authenticate and produce distinct client_id entries in audit."""
        token_a = "alice-token-ac3-profile-aaa"
        token_b = "cibot-token-ac3-profile-bbb"
        audit_log = str(tmp_path / "audit.jsonl")
        policy_file = _make_policy_toml(tmp_path, clients=[
            {"name": "alice", "token_hash": _sha256_hash(token_a),
             "profile": "default", "status": "active"},
            {"name": "ci-bot", "token_hash": _sha256_hash(token_b),
             "profile": "ci", "status": "active"},
        ], audit_log=audit_log)
        policy = _load_policy(policy_file)
        server, port = _start_server(policy)
        try:
            _post(port, _rpc(1, "ping"), token=token_a)
            _post(port, _rpc(2, "ping"), token=token_b)
        finally:
            server.shutdown()

        entries = _read_audit(audit_log)
        client_ids = {e.get("client_id") for e in entries if "client_id" in e}
        assert "alice" in client_ids, (
            f"Expected client_id='alice' in audit entries, found: {client_ids}"
        )
        assert "ci-bot" in client_ids, (
            f"Expected client_id='ci-bot' in audit entries, found: {client_ids}"
        )

    def test_client_with_missing_profile_is_rejected(self, tmp_path):
        """Per spec: if a client's profile doesn't exist in policy, the call is rejected."""
        token = "ghost-token-ac3-no-profile-ccc"
        policy_file = _make_policy_toml(tmp_path, clients=[
            {"name": "ghost", "token_hash": _sha256_hash(token),
             "profile": "nonexistent_profile_xyz", "status": "active"},
        ])
        policy = _load_policy(policy_file)
        server, port = _start_server(policy)
        try:
            status, _ = _post(port, _rpc(1, "ping"), token=token)
            assert status in (401, 403, 404, 500), (
                f"Client with nonexistent profile should be rejected (not 200). "
                f"Spec: 'fehlt das Profil → Aufruf abgelehnt, kein Fallback'. Got: {status}"
            )
        finally:
            server.shutdown()

    def test_profile_tools_differ_between_clients(self, tmp_path):
        """Profile A allows two tools; Profile B allows one — tools/list must differ."""
        token_a = "alice-tools-ac3-aaa111"
        token_b = "cibot-tools-ac3-bbb222"

        # Build a policy with two profiles with different allow-lists.
        # We rely on the g1-builder implementation to route profile per client.
        toml_body = (
            "\n"
            "[[client]]\n"
            f'name = "alice"\n'
            f'token_hash = "{_sha256_hash(token_a)}"\n'
            'profile = "full"\n'
            'status = "active"\n'
            "\n"
            "[[client]]\n"
            f'name = "ci-bot"\n'
            f'token_hash = "{_sha256_hash(token_b)}"\n'
            'profile = "restricted"\n'
            'status = "active"\n'
            "\n"
            '[profiles.full]\n'
            'allow = ["fake.tool_a", "fake.tool_b"]\n'
            "\n"
            '[profiles.restricted]\n'
            'allow = ["fake.tool_a"]\n'
        )
        policy_file = tmp_path / "gateway.toml"
        policy_file.write_text(
            "[gateway]\n"
            'audit_log = ""\n'
            'lockfile = "mcp.lock.json"\n'
            "egress_allow = []\n"
            "\n"
            "[servers]\n"
            + toml_body
        )
        (tmp_path / "mcp.lock.json").write_text("{}")
        policy = _load_policy(policy_file)
        server, port = _start_server(policy)
        try:
            _, resp_a = _post(port, _rpc(1, "tools/list"), token=token_a)
            _, resp_b = _post(port, _rpc(2, "tools/list"), token=token_b)
        finally:
            server.shutdown()

        tools_a = set(t["name"] for t in (resp_a.get("result") or {}).get("tools", []))
        tools_b = set(t["name"] for t in (resp_b.get("result") or {}).get("tools", []))
        assert tools_a != tools_b, (
            f"Clients with different profiles must see different tool sets. "
            f"alice (profile=full) tools: {tools_a}; "
            f"ci-bot (profile=restricted) tools: {tools_b}. "
            "If both are empty, check that profile allow-lists are applied."
        )


# ---------------------------------------------------------------------------
# AC4 — client add: token output on stdout, hash written to TOML
# ---------------------------------------------------------------------------

class TestAC4ClientAdd:
    """AC4: client add outputs the token to stdout and writes the hash to TOML."""

    def test_client_add_exits_zero(self, tmp_path):
        policy_file = _make_policy_toml(tmp_path, clients=[])
        result = _cli("client", "add", "--name", "alice", "--policy", str(policy_file))
        assert result.returncode == 0, (
            f"client add should exit 0. stderr: {result.stderr}"
        )

    def test_client_add_outputs_token_to_stdout(self, tmp_path):
        policy_file = _make_policy_toml(tmp_path, clients=[])
        result = _cli("client", "add", "--name", "alice", "--policy", str(policy_file))
        assert result.returncode == 0, f"client add failed: {result.stderr}"
        assert result.stdout.strip(), (
            "client add must print the token to stdout. Got empty stdout."
        )

    def test_client_add_stdout_contains_token_not_hash(self, tmp_path):
        """The raw token (not the sha256:hex hash) appears on stdout."""
        policy_file = _make_policy_toml(tmp_path, clients=[])
        result = _cli("client", "add", "--name", "alice", "--policy", str(policy_file))
        assert result.returncode == 0, f"client add failed: {result.stderr}"

        # Find a line that could be the token (not the hash itself)
        # Token is URL-safe base64, NOT prefixed with 'sha256:'
        token_lines = [
            line.strip() for line in result.stdout.splitlines()
            if line.strip() and not line.strip().startswith("sha256:")
            and len(line.strip()) >= 20
            and ":" not in line.strip().split()[0]  # exclude key: value lines
        ]
        assert token_lines, (
            f"Expected a token line (URL-safe base64, not 'sha256:...') on stdout. "
            f"Got stdout: {result.stdout!r}"
        )

    def test_client_add_writes_sha256_hash_to_toml(self, tmp_path):
        """The TOML file receives token_hash = 'sha256:<64-hex-chars>'."""
        policy_file = _make_policy_toml(tmp_path, clients=[])
        result = _cli("client", "add", "--name", "newclient",
                      "--policy", str(policy_file))
        assert result.returncode == 0, f"client add failed: {result.stderr}"

        with open(policy_file, "rb") as f:
            parsed = tomllib.load(f)

        clients = parsed.get("client", [])
        assert clients, "TOML must contain at least one [[client]] entry after client add"

        new_client = next((c for c in clients if c.get("name") == "newclient"), None)
        assert new_client is not None, (
            f"client named 'newclient' not found in TOML. clients: {clients}"
        )
        token_hash = new_client.get("token_hash", "")
        assert token_hash.startswith("sha256:"), (
            f"token_hash must start with 'sha256:', got: {token_hash!r}"
        )
        hex_part = token_hash[len("sha256:"):]
        assert len(hex_part) == 64 and all(c in "0123456789abcdef" for c in hex_part), (
            f"token_hash must be 'sha256:<64 lowercase hex chars>', got: {token_hash!r}"
        )

    def test_client_add_plaintext_token_not_in_toml(self, tmp_path):
        """The raw token must NOT appear in the TOML file (only the hash does)."""
        policy_file = _make_policy_toml(tmp_path, clients=[])
        result = _cli("client", "add", "--name", "alice", "--policy", str(policy_file))
        assert result.returncode == 0, f"client add failed: {result.stderr}"

        toml_text = policy_file.read_text()

        # Extract token candidate from stdout (long, non-hash lines)
        for line in result.stdout.splitlines():
            line = line.strip()
            if len(line) >= 20 and not line.startswith("sha256:") and "=" not in line:
                # This looks like it could be the raw token
                assert line not in toml_text, (
                    f"Raw token {line!r} found verbatim in TOML! "
                    "Only the sha256 hash should be stored."
                )

    def test_client_add_hash_matches_stdout_token(self, tmp_path):
        """The hash in TOML must be sha256(token_on_stdout)."""
        policy_file = _make_policy_toml(tmp_path, clients=[])
        result = _cli("client", "add", "--name", "alice", "--policy", str(policy_file))
        assert result.returncode == 0, f"client add failed: {result.stderr}"

        with open(policy_file, "rb") as f:
            parsed = tomllib.load(f)

        stored_hash = parsed.get("client", [{}])[0].get("token_hash", "")

        # Try each non-empty stdout line as token candidate
        matched = False
        for line in result.stdout.splitlines():
            token_candidate = line.strip()
            if len(token_candidate) < 20:
                continue
            if token_candidate.startswith("sha256:"):
                continue
            computed = _sha256_hash(token_candidate)
            if computed == stored_hash:
                matched = True
                break

        assert matched, (
            f"Could not find a stdout line whose sha256 hash equals the stored "
            f"token_hash {stored_hash!r}. "
            f"Stdout was: {result.stdout!r}"
        )


# ---------------------------------------------------------------------------
# AC5 — client add: token NOT written to audit log
# ---------------------------------------------------------------------------

class TestAC5ClientAddNoAudit:
    """AC5: The plaintext token must never appear in the audit log."""

    def test_plaintext_token_absent_from_audit_log(self, tmp_path):
        audit_log = tmp_path / "audit.jsonl"
        policy_file = _make_policy_toml(tmp_path, clients=[],
                                        audit_log=str(audit_log))
        result = _cli(
            "client", "add", "--name", "alice", "--policy", str(policy_file),
            env_extra={"MCPWARDEN_AUDIT": str(audit_log)},
        )
        assert result.returncode == 0, f"client add failed: {result.stderr}"

        if not audit_log.exists():
            return  # No audit log written at all — also acceptable

        audit_text = audit_log.read_text()

        for line in result.stdout.splitlines():
            token_candidate = line.strip()
            if len(token_candidate) < 20 or token_candidate.startswith("sha256:"):
                continue
            assert token_candidate not in audit_text, (
                f"Plaintext token {token_candidate!r} found in audit log! "
                "Spec: 'Token wird nicht geloggt, nicht in Audit-Log'."
            )


# ---------------------------------------------------------------------------
# AC6 — client list: shows all clients with status
# ---------------------------------------------------------------------------

class TestAC6ClientList:
    """AC6: client list displays all clients with their status."""

    def test_client_list_exits_zero(self, tmp_path):
        policy_file = _make_policy_toml(tmp_path, clients=[
            {"name": "alice", "token_hash": _sha256_hash("tok-a"), "profile": "default", "status": "active"},
        ])
        result = _cli("client", "list", "--policy", str(policy_file))
        assert result.returncode == 0, f"client list failed: {result.stderr}"

    def test_client_list_shows_all_clients(self, tmp_path):
        policy_file = _make_policy_toml(tmp_path, clients=[
            {"name": "alice", "token_hash": _sha256_hash("tok-alice"), "profile": "default", "status": "active"},
            {"name": "bob", "token_hash": _sha256_hash("tok-bob"), "profile": "ci", "status": "revoked"},
        ])
        result = _cli("client", "list", "--policy", str(policy_file))
        assert result.returncode == 0, f"client list failed: {result.stderr}"
        output = result.stdout
        assert "alice" in output, f"'alice' not in client list output: {output!r}"
        assert "bob" in output, f"'bob' not in client list output: {output!r}"

    def test_client_list_shows_status(self, tmp_path):
        policy_file = _make_policy_toml(tmp_path, clients=[
            {"name": "alice", "token_hash": _sha256_hash("tok-alice2"), "profile": "default", "status": "active"},
            {"name": "bob", "token_hash": _sha256_hash("tok-bob2"), "profile": "ci", "status": "revoked"},
        ])
        result = _cli("client", "list", "--policy", str(policy_file))
        assert result.returncode == 0, f"client list failed: {result.stderr}"
        output = result.stdout.lower()
        assert "active" in output, f"'active' status not shown in list output: {output!r}"
        assert "revoked" in output, f"'revoked' status not shown in list output: {output!r}"

    def test_client_list_empty_policy_exits_zero(self, tmp_path):
        """client list on a policy with no clients should not error."""
        policy_file = _make_policy_toml(tmp_path, clients=[])
        result = _cli("client", "list", "--policy", str(policy_file))
        assert result.returncode == 0, f"client list (empty) failed: {result.stderr}"


# ---------------------------------------------------------------------------
# AC7 — client revoke NAME: sets status=revoked in TOML
# ---------------------------------------------------------------------------

class TestAC7ClientRevoke:
    """AC7: client revoke NAME sets status=revoked in the TOML file."""

    def test_client_revoke_exits_zero(self, tmp_path):
        policy_file = _make_policy_toml(tmp_path, clients=[
            {"name": "alice", "token_hash": _sha256_hash("tok-to-revoke"), "profile": "default", "status": "active"},
        ])
        result = _cli("client", "revoke", "alice", "--policy", str(policy_file))
        assert result.returncode == 0, f"client revoke failed: {result.stderr}"

    def test_client_revoke_sets_status_revoked_in_toml(self, tmp_path):
        policy_file = _make_policy_toml(tmp_path, clients=[
            {"name": "alice", "token_hash": _sha256_hash("tok-to-revoke-2"), "profile": "default", "status": "active"},
        ])
        result = _cli("client", "revoke", "alice", "--policy", str(policy_file))
        assert result.returncode == 0, f"client revoke failed: {result.stderr}"

        with open(policy_file, "rb") as f:
            parsed = tomllib.load(f)

        clients = parsed.get("client", [])
        alice = next((c for c in clients if c.get("name") == "alice"), None)
        assert alice is not None, "alice entry must still exist in TOML after revoke"
        assert alice.get("status") == "revoked", (
            f"alice's status must be 'revoked' after client revoke, got: {alice.get('status')!r}"
        )

    def test_client_revoke_does_not_delete_other_clients(self, tmp_path):
        policy_file = _make_policy_toml(tmp_path, clients=[
            {"name": "alice", "token_hash": _sha256_hash("tok-alice-rev"), "profile": "default", "status": "active"},
            {"name": "bob", "token_hash": _sha256_hash("tok-bob-rev"), "profile": "ci", "status": "active"},
        ])
        _cli("client", "revoke", "alice", "--policy", str(policy_file))

        with open(policy_file, "rb") as f:
            parsed = tomllib.load(f)

        clients = parsed.get("client", [])
        names = {c["name"] for c in clients}
        assert "bob" in names, f"bob must still exist after revoking alice. Got clients: {names}"
        bob = next(c for c in clients if c["name"] == "bob")
        assert bob.get("status") == "active", (
            f"bob's status must remain 'active' after revoking alice, got: {bob.get('status')}"
        )

    def test_revoked_client_cannot_authenticate(self, tmp_path):
        """End-to-end: revoke a client, then verify their token is rejected."""
        token = "alice-token-to-revoke-e2e-xyz"
        policy_file = _make_policy_toml(tmp_path, clients=[
            {"name": "alice", "token_hash": _sha256_hash(token), "profile": "default", "status": "active"},
        ])
        # Revoke alice
        result = _cli("client", "revoke", "alice", "--policy", str(policy_file))
        assert result.returncode == 0, f"client revoke failed: {result.stderr}"

        # Now try to authenticate — must fail
        policy = _load_policy(policy_file)
        server, port = _start_server(policy)
        try:
            status, _ = _post(port, _rpc(1, "ping"), token=token)
            assert status == 401, (
                f"Revoked client should get 401 after client revoke, got {status}"
            )
        finally:
            server.shutdown()


# ---------------------------------------------------------------------------
# AC8 — Backwards compatibility: static token without [[client]] entries
# ---------------------------------------------------------------------------

class TestAC8BackwardsCompatibility:
    """AC8: Without [[client]] entries, the static bearer token still works.

    In fallback mode (no [[client]] entries), the token is passed to _McpServer
    directly (not stored in TOML) — same as the existing B2 behaviour.
    bearer_token as a TOML key is a G1 addition and not tested here; we only
    test the runtime path that the existing serve / _McpServer code supports.
    """

    def test_static_token_accepted_without_client_entries(self, tmp_path):
        static_token = "my-static-bearer-token-no-clients-ac8"
        # No [[client]] entries in policy — pure fallback mode
        policy_file = _make_policy_toml(tmp_path, clients=[])
        policy = _load_policy(policy_file)
        # Token supplied directly to the server (env / CLI flag path)
        server, port = _start_server(policy, token=static_token)
        try:
            status, _ = _post(port, _rpc(1, "ping"), token=static_token)
            assert status != 401, (
                f"Static bearer token must work when no [[client]] entries present. "
                f"Got {status}. This is a backwards-compatibility requirement."
            )
        finally:
            server.shutdown()

    def test_wrong_static_token_still_rejected(self, tmp_path):
        static_token = "my-static-bearer-token-ac8-correct"
        policy_file = _make_policy_toml(tmp_path, clients=[])
        policy = _load_policy(policy_file)
        server, port = _start_server(policy, token=static_token)
        try:
            status, _ = _post(port, _rpc(1, "ping"), token="wrong-token-ac8")
            assert status == 401, (
                f"Wrong static token must still be rejected (got {status}) "
                "even without [[client]] entries."
            )
        finally:
            server.shutdown()

    def test_client_entries_take_precedence_over_static_token(self, tmp_path):
        """When [[client]] entries exist, only per-client tokens are accepted."""
        static_token = "static-token-should-be-ignored-ac8"
        client_token = "per-client-token-ac8-xyz"
        policy_file = _make_policy_toml(tmp_path, clients=[
            {"name": "alice", "token_hash": _sha256_hash(client_token),
             "profile": "default", "status": "active"},
        ])
        policy = _load_policy(policy_file)
        # static_token passed to server but [[client]] entries override it
        server, port = _start_server(policy, token=static_token)
        try:
            # The per-client token must work
            status_client, _ = _post(port, _rpc(1, "ping"), token=client_token)
            assert status_client != 401, (
                f"Per-client token must be accepted when [[client]] entries exist. Got {status_client}"
            )
            # The bare static token must NOT work (clients override static auth)
            status_static, _ = _post(port, _rpc(2, "ping"), token=static_token)
            assert status_static == 401, (
                f"Static bearer token must NOT work when [[client]] entries are present. "
                f"Got {status_static}. Spec: when clients exist, static token is ignored."
            )
        finally:
            server.shutdown()


# ---------------------------------------------------------------------------
# AC9 — stdio mode: MCPWARDEN_CLIENT_ID from env appears in audit lines
# ---------------------------------------------------------------------------

class TestAC9StdioClientId:
    """AC9: MCPWARDEN_CLIENT_ID env var is used as client_id in stdio audit lines."""

    def _make_stdio_policy(self, tmp_path: Path, audit_log: Path) -> Path:
        policy_file = tmp_path / "gateway.toml"
        policy_file.write_text(
            "[gateway]\n"
            f'audit_log = "{audit_log}"\n'
            'lockfile = "mcp.lock.json"\n'
            "egress_allow = []\n"
            "\n"
            "[servers]\n"
        )
        (tmp_path / "mcp.lock.json").write_text("{}")
        return policy_file

    def _make_init_message(self) -> str:
        return json.dumps({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "test-client", "version": "0.1"},
            },
        }) + "\n"

    def test_client_id_from_env_in_audit(self, tmp_path):
        audit_log = tmp_path / "audit.jsonl"
        policy_file = self._make_stdio_policy(tmp_path, audit_log)

        _cli(
            "run", "--policy", str(policy_file), "--profile", "default",
            env_extra={"MCPWARDEN_CLIENT_ID": "my-stdio-client"},
            input_text=self._make_init_message(),
        )

        entries = _read_audit(str(audit_log))
        client_ids = [e.get("client_id") for e in entries if "client_id" in e]
        assert client_ids, (
            f"No audit entries with 'client_id' found. Entries: {entries}"
        )
        assert any(cid == "my-stdio-client" for cid in client_ids), (
            f"Expected client_id='my-stdio-client' (from MCPWARDEN_CLIENT_ID env) "
            f"in audit entries. Got client_ids: {client_ids}"
        )

    def test_default_client_id_is_local_when_env_not_set(self, tmp_path):
        """Without MCPWARDEN_CLIENT_ID env, client_id defaults to 'local'."""
        audit_log = tmp_path / "audit.jsonl"
        policy_file = self._make_stdio_policy(tmp_path, audit_log)

        env_without_client_id = {
            k: v for k, v in os.environ.items()
            if k != "MCPWARDEN_CLIENT_ID"
        }
        env_without_client_id["PYTHONPATH"] = str(SRC)
        subprocess.run(
            [PYTHON, "-m", "mcpwarden_gate", "run",
             "--policy", str(policy_file), "--profile", "default"],
            capture_output=True, text=True,
            env=env_without_client_id,
            input=self._make_init_message(),
            timeout=10,
        )

        entries = _read_audit(str(audit_log))
        client_ids = [e.get("client_id") for e in entries if "client_id" in e]
        if client_ids:
            assert any(cid == "local" for cid in client_ids), (
                f"Without MCPWARDEN_CLIENT_ID, client_id should default to 'local'. "
                f"Got: {client_ids}"
            )

    def test_client_id_in_session_start_audit_entry(self, tmp_path):
        """AC9/AC3-stdio: session_start audit event contains client_id."""
        audit_log = tmp_path / "audit.jsonl"
        policy_file = self._make_stdio_policy(tmp_path, audit_log)

        _cli(
            "run", "--policy", str(policy_file), "--profile", "default",
            env_extra={"MCPWARDEN_CLIENT_ID": "stdio-client-ac9"},
            input_text=self._make_init_message(),
        )

        entries = _read_audit(str(audit_log))
        session_starts = [e for e in entries if e.get("event") == "session_start"]
        if session_starts:
            # session_start should contain client_id or client_name
            for entry in session_starts:
                has_client_id = entry.get("client_id") == "stdio-client-ac9"
                has_client_name = entry.get("client_name") == "stdio-client-ac9"
                assert has_client_id or has_client_name, (
                    f"session_start entry should contain client_id or client_name='stdio-client-ac9'. "
                    f"Entry: {entry}"
                )


# ---------------------------------------------------------------------------
# AC10 — Timing-safe: all hashes compared, no early exit
# ---------------------------------------------------------------------------

class TestAC10TimingSafe:
    """AC10: All client hashes are compared (no early-exit after first match)."""

    def test_all_hashes_compared_even_when_first_matches(self, tmp_path):
        """When client[0]'s token matches, client[1]'s hash must still be compared."""
        import hmac

        token_a = "timing-token-first-match-aaa"
        token_b = "timing-token-second-entry-bbb"
        policy_file = _make_policy_toml(tmp_path, clients=[
            {"name": "alice", "token_hash": _sha256_hash(token_a),
             "profile": "default", "status": "active"},
            {"name": "bob", "token_hash": _sha256_hash(token_b),
             "profile": "default", "status": "active"},
        ])
        policy = _load_policy(policy_file)

        compare_calls: list[tuple] = []
        original_compare = hmac.compare_digest

        def counting_compare(a, b):
            compare_calls.append((a, b))
            return original_compare(a, b)

        with patch("hmac.compare_digest", side_effect=counting_compare):
            server, port = _start_server(policy)
            try:
                # Send token_a — matches the first client entry
                _post(port, _rpc(1, "ping"), token=token_a)
            finally:
                server.shutdown()

        assert len(compare_calls) >= 2, (
            f"Timing-safe implementation must compare ALL client hashes, "
            f"not stop after the first match. "
            f"Found {len(compare_calls)} hmac.compare_digest call(s) for 2 clients. "
            f"This is an early-exit timing vulnerability (spec §3, §6)."
        )

    def test_all_hashes_compared_on_failed_auth(self, tmp_path):
        """Even when no token matches, all hashes must be compared."""
        import hmac

        policy_file = _make_policy_toml(tmp_path, clients=[
            {"name": "alice", "token_hash": _sha256_hash("tok-alice-timing"),
             "profile": "default", "status": "active"},
            {"name": "bob", "token_hash": _sha256_hash("tok-bob-timing"),
             "profile": "default", "status": "active"},
            {"name": "charlie", "token_hash": _sha256_hash("tok-charlie-timing"),
             "profile": "default", "status": "active"},
        ])
        policy = _load_policy(policy_file)

        compare_calls: list[tuple] = []
        original_compare = hmac.compare_digest

        def counting_compare(a, b):
            compare_calls.append((a, b))
            return original_compare(a, b)

        with patch("hmac.compare_digest", side_effect=counting_compare):
            server, port = _start_server(policy)
            try:
                _post(port, _rpc(1, "ping"), token="completely-wrong-token-xyz")
            finally:
                server.shutdown()

        assert len(compare_calls) >= 3, (
            f"All 3 client hashes must be compared even on auth failure "
            f"(timing-safe, no early exit). "
            f"Found {len(compare_calls)} hmac.compare_digest call(s)."
        )

    def test_hmac_compare_digest_is_used(self, tmp_path):
        """The implementation must use hmac.compare_digest (not plain ==)."""
        import hmac

        token = "hmac-verify-token-ac10-test"
        policy_file = _make_policy_toml(tmp_path, clients=[
            {"name": "testclient", "token_hash": _sha256_hash(token),
             "profile": "default", "status": "active"},
        ])
        policy = _load_policy(policy_file)

        compare_calls: list[tuple] = []
        original_compare = hmac.compare_digest

        def counting_compare(a, b):
            compare_calls.append((a, b))
            return original_compare(a, b)

        with patch("hmac.compare_digest", side_effect=counting_compare):
            server, port = _start_server(policy)
            try:
                _post(port, _rpc(1, "ping"), token=token)
            finally:
                server.shutdown()

        assert len(compare_calls) >= 1, (
            "hmac.compare_digest must be called for token hash comparison. "
            "If this test fails, the implementation uses plain '==' instead of "
            "hmac.compare_digest, which is not timing-safe."
        )
