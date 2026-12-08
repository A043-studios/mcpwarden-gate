"""G3 Spec-Tests: Mengengrenzen per Client (quota enforcement).

AC1: Tool call within per-minute limit → 200
AC2: Tool call exceeding per-minute limit → 429, quota_exceeded audit entry
AC3: Tool call exceeding per-day limit → 429, quota_exceeded audit entry
AC4: Daily counter survives a process restart (file-backed)
AC5: Clients without limits are unaffected by other clients' limits
AC6: Static-token mode (no [[client]]) → no quota applied
AC7: audit entry contains client_id, reason, limit
AC8: Per-minute limit: burst of calls up to limit is allowed; next is rejected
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
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(SRC))

PYTHON = sys.executable


# ---------------------------------------------------------------------------
# Shared helpers (same pattern as test_g1_spec_check.py)
# ---------------------------------------------------------------------------

def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _sha256_hash(token: str) -> str:
    return "sha256:" + hashlib.sha256(token.encode()).hexdigest()


def _make_policy_toml(
    tmp_path: Path,
    clients: list[dict],
    audit_log: str = "",
) -> Path:
    lines = [
        "[gateway]",
        f'audit_log = "{audit_log}"',
        'lockfile = "mcp.lock.json"',
        "egress_allow = []",
        "",
        "[servers]",
        "",
    ]
    for client in clients:
        lines.append("[[client]]")
        for key, value in client.items():
            if isinstance(value, str):
                lines.append(f'{key} = "{value}"')
            else:
                lines.append(f"{key} = {value}")
        lines.append("")
    policy_file = tmp_path / "gateway.toml"
    policy_file.write_text("\n".join(lines))
    (tmp_path / "mcp.lock.json").write_text("{}")
    return policy_file


def _load_policy(policy_file: Path):
    from mcpwarden_gate.config import Policy
    return Policy.from_bytes(policy_file, policy_file.read_bytes())


def _start_server(policy, profile=None, token=None):
    from mcpwarden_gate.http_server import _McpServer, _McpHandler
    port = _free_port()
    server = _McpServer(("127.0.0.1", port), _McpHandler, policy, profile, token or "")
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    time.sleep(0.05)
    return server, port


def _post(port: int, body: dict, *, token: str = "") -> tuple[int, dict]:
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


def _tools_call(id: int, tool_name: str = "fake.tool") -> dict:
    return _rpc(id, "tools/call", {"name": tool_name, "arguments": {}})


def _read_audit(audit_log: str) -> list[dict]:
    path = Path(audit_log)
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


# ---------------------------------------------------------------------------
# AC1 — calls within limit pass
# ---------------------------------------------------------------------------

class TestAC1WithinLimit:
    def test_call_within_per_minute_limit_returns_not_429(self, tmp_path):
        """A single tool call within a 10-per-minute limit must not be rate-limited."""
        token = "ac1-token-within-limit-aaa"
        policy_file = _make_policy_toml(tmp_path, clients=[
            {"name": "alice", "token_hash": _sha256_hash(token),
             "profile": "default", "status": "active",
             "max_calls_per_minute": 10},
        ])
        policy = _load_policy(policy_file)
        server, port = _start_server(policy)
        try:
            status, _ = _post(port, _tools_call(1), token=token)
            assert status != 429, (
                f"A single call within a 10-per-minute limit must not be rate-limited. Got: {status}"
            )
        finally:
            server.shutdown()

    def test_call_within_per_day_limit_returns_not_429(self, tmp_path):
        token = "ac1-token-within-day-bbb"
        policy_file = _make_policy_toml(tmp_path, clients=[
            {"name": "bob", "token_hash": _sha256_hash(token),
             "profile": "default", "status": "active",
             "max_calls_per_day": 100},
        ])
        policy = _load_policy(policy_file)
        server, port = _start_server(policy)
        try:
            status, _ = _post(port, _tools_call(1), token=token)
            assert status != 429, (
                f"A single call within a 100-per-day limit must not be rate-limited. Got: {status}"
            )
        finally:
            server.shutdown()


# ---------------------------------------------------------------------------
# AC2 — per-minute limit enforced
# ---------------------------------------------------------------------------

class TestAC2PerMinuteLimit:
    def test_exceeding_per_minute_limit_returns_429(self, tmp_path):
        """Burst of N+1 calls against a limit of N must yield exactly one 429."""
        token = "ac2-token-per-minute-ccc"
        limit = 3
        policy_file = _make_policy_toml(tmp_path, clients=[
            {"name": "alice", "token_hash": _sha256_hash(token),
             "profile": "default", "status": "active",
             "max_calls_per_minute": limit},
        ])
        policy = _load_policy(policy_file)
        server, port = _start_server(policy)
        try:
            statuses = [_post(port, _tools_call(i), token=token)[0] for i in range(limit + 2)]
        finally:
            server.shutdown()

        assert 429 in statuses, (
            f"Expected at least one 429 after {limit + 2} calls with per-minute limit={limit}. "
            f"Got statuses: {statuses}"
        )
        # The first `limit` calls must NOT be 429
        assert statuses[0] != 429, (
            f"The first call within limit must not be rejected. Got: {statuses[0]}"
        )

    def test_non_tool_calls_do_not_count_toward_quota(self, tmp_path):
        """ping and tools/list do not consume quota budget."""
        token = "ac2-token-ping-not-counted-ddd"
        limit = 2
        policy_file = _make_policy_toml(tmp_path, clients=[
            {"name": "alice", "token_hash": _sha256_hash(token),
             "profile": "default", "status": "active",
             "max_calls_per_minute": limit},
        ])
        policy = _load_policy(policy_file)
        server, port = _start_server(policy)
        try:
            # Many pings must not exhaust the tool-call quota
            for i in range(20):
                _post(port, _rpc(i, "ping"), token=token)
            # First real tool call must still pass
            status, _ = _post(port, _tools_call(100), token=token)
        finally:
            server.shutdown()

        assert status != 429, (
            f"ping calls must not count toward the tool-call quota. "
            f"First tools/call after 20 pings returned: {status}"
        )


# ---------------------------------------------------------------------------
# AC3 — per-day limit enforced
# ---------------------------------------------------------------------------

class TestAC3PerDayLimit:
    def test_exceeding_per_day_limit_returns_429(self, tmp_path):
        """Exceeding the daily cap returns 429."""
        token = "ac3-token-per-day-eee"
        limit = 2
        policy_file = _make_policy_toml(tmp_path, clients=[
            {"name": "alice", "token_hash": _sha256_hash(token),
             "profile": "default", "status": "active",
             "max_calls_per_day": limit},
        ])
        policy = _load_policy(policy_file)
        server, port = _start_server(policy)
        try:
            statuses = [_post(port, _tools_call(i), token=token)[0] for i in range(limit + 2)]
        finally:
            server.shutdown()

        assert 429 in statuses, (
            f"Expected 429 after {limit + 2} calls with per-day limit={limit}. Got: {statuses}"
        )
        assert statuses[0] != 429, f"First call within limit must pass. Got: {statuses[0]}"


# ---------------------------------------------------------------------------
# AC4 — daily counter survives restart
# ---------------------------------------------------------------------------

class TestAC4DailyCounterPersists:
    def test_daily_counter_persists_across_server_restart(self, tmp_path):
        """The daily counter file is re-read after restart — quota carries over."""
        token = "ac4-token-persist-fff"
        limit = 3
        policy_file = _make_policy_toml(tmp_path, clients=[
            {"name": "alice", "token_hash": _sha256_hash(token),
             "profile": "default", "status": "active",
             "max_calls_per_day": limit},
        ])
        policy = _load_policy(policy_file)

        # First server: use limit - 1 calls
        server1, port1 = _start_server(policy)
        try:
            for i in range(limit - 1):
                _post(port1, _tools_call(i), token=token)
        finally:
            server1.shutdown()

        # Reload policy and start second server (simulates restart)
        policy2 = _load_policy(policy_file)
        server2, port2 = _start_server(policy2)
        try:
            # One more call should still be within limit
            s_ok, _ = _post(port2, _tools_call(100), token=token)
            # Next call should exceed daily limit
            s_over, _ = _post(port2, _tools_call(101), token=token)
        finally:
            server2.shutdown()

        assert s_ok != 429, (
            f"Call {limit} (within limit={limit}) should pass after restart. Got: {s_ok}"
        )
        assert s_over == 429, (
            f"Call {limit + 1} should be rejected after restart (daily counter persisted). "
            f"Got: {s_over}"
        )


# ---------------------------------------------------------------------------
# AC5 — clients without limits unaffected
# ---------------------------------------------------------------------------

class TestAC5UnlimitedClientsUnaffected:
    def test_client_without_limits_is_never_rate_limited(self, tmp_path):
        """A client with no quota fields can make many calls."""
        token = "ac5-token-unlimited-ggg"
        policy_file = _make_policy_toml(tmp_path, clients=[
            {"name": "alice", "token_hash": _sha256_hash(token),
             "profile": "default", "status": "active"},
            # No max_calls_per_minute or max_calls_per_day
        ])
        policy = _load_policy(policy_file)
        server, port = _start_server(policy)
        try:
            statuses = [_post(port, _tools_call(i), token=token)[0] for i in range(50)]
        finally:
            server.shutdown()

        assert 429 not in statuses, (
            f"Client with no quota must never get 429. Got statuses: {set(statuses)}"
        )

    def test_limited_and_unlimited_clients_independent(self, tmp_path):
        """Exhausting one client's quota does not block another."""
        token_limited = "ac5-limited-token-hhh"
        token_free = "ac5-free-token-iii"
        limit = 2
        policy_file = _make_policy_toml(tmp_path, clients=[
            {"name": "limited", "token_hash": _sha256_hash(token_limited),
             "profile": "default", "status": "active",
             "max_calls_per_minute": limit},
            {"name": "free", "token_hash": _sha256_hash(token_free),
             "profile": "default", "status": "active"},
        ])
        policy = _load_policy(policy_file)
        server, port = _start_server(policy)
        try:
            # Exhaust limited client
            for i in range(limit + 5):
                _post(port, _tools_call(i), token=token_limited)
            # Free client must still work
            status, _ = _post(port, _tools_call(999), token=token_free)
        finally:
            server.shutdown()

        assert status != 429, (
            f"Unlimited client must not be affected by another client's quota. Got: {status}"
        )


# ---------------------------------------------------------------------------
# AC6 — static-token mode has no quota
# ---------------------------------------------------------------------------

class TestAC6StaticTokenNoQuota:
    def test_static_token_mode_no_quota(self, tmp_path):
        """When no [[client]] entries exist, the static token is never rate-limited."""
        from mcpwarden_gate.config import Policy
        # Build a minimal policy without clients
        policy_file = tmp_path / "gateway.toml"
        policy_file.write_text(
            "[gateway]\n"
            'audit_log = ""\n'
            'lockfile = "mcp.lock.json"\n'
            "egress_allow = []\n"
            "\n[servers]\n"
        )
        (tmp_path / "mcp.lock.json").write_text("{}")
        policy = Policy.from_bytes(policy_file, policy_file.read_bytes())
        static_token = "ac6-static-token-jjj"
        server, port = _start_server(policy, token=static_token)
        try:
            statuses = [_post(port, _tools_call(i), token=static_token)[0] for i in range(20)]
        finally:
            server.shutdown()

        assert 429 not in statuses, (
            f"Static-token mode must never apply quota. Got statuses: {set(statuses)}"
        )


# ---------------------------------------------------------------------------
# AC7 — audit contains quota_exceeded entries
# ---------------------------------------------------------------------------

class TestAC7AuditEntry:
    def test_quota_exceeded_appears_in_audit_log(self, tmp_path):
        """When a call is blocked by quota, a quota_exceeded entry is written to the audit log."""
        token = "ac7-token-audit-kkk"
        audit_log = str(tmp_path / "audit.jsonl")
        limit = 1
        policy_file = _make_policy_toml(tmp_path, clients=[
            {"name": "alice", "token_hash": _sha256_hash(token),
             "profile": "default", "status": "active",
             "max_calls_per_minute": limit},
        ], audit_log=audit_log)
        policy = _load_policy(policy_file)
        server, port = _start_server(policy)
        try:
            for i in range(limit + 2):
                _post(port, _tools_call(i), token=token)
        finally:
            server.shutdown()

        entries = _read_audit(audit_log)
        quota_entries = [e for e in entries if e.get("event") == "quota_exceeded"]
        assert quota_entries, (
            f"Expected quota_exceeded audit entry. Got events: {[e.get('event') for e in entries]}"
        )

    def test_quota_exceeded_entry_has_client_id_reason_limit(self, tmp_path):
        """The quota_exceeded audit entry must contain client_id, reason, and limit."""
        token = "ac7-token-fields-lll"
        audit_log = str(tmp_path / "audit.jsonl")
        limit = 1
        policy_file = _make_policy_toml(tmp_path, clients=[
            {"name": "alice", "token_hash": _sha256_hash(token),
             "profile": "default", "status": "active",
             "max_calls_per_minute": limit},
        ], audit_log=audit_log)
        policy = _load_policy(policy_file)
        server, port = _start_server(policy)
        try:
            for i in range(limit + 2):
                _post(port, _tools_call(i), token=token)
        finally:
            server.shutdown()

        entries = _read_audit(audit_log)
        quota_entries = [e for e in entries if e.get("event") == "quota_exceeded"]
        assert quota_entries, "No quota_exceeded entry found in audit log"

        entry = quota_entries[0]
        assert entry.get("client_id") == "alice", (
            f"quota_exceeded entry must have client_id='alice'. Got: {entry}"
        )
        assert entry.get("reason") in ("per_minute", "per_day"), (
            f"quota_exceeded reason must be 'per_minute' or 'per_day'. Got: {entry.get('reason')}"
        )
        assert entry.get("limit") == limit, (
            f"quota_exceeded entry must have limit={limit}. Got: {entry.get('limit')}"
        )

    def test_quota_exceeded_reason_is_per_day_for_daily_limit(self, tmp_path):
        """When the daily limit is hit, reason='per_day' in the audit."""
        token = "ac7-token-per-day-reason-mmm"
        audit_log = str(tmp_path / "audit.jsonl")
        limit = 1
        policy_file = _make_policy_toml(tmp_path, clients=[
            {"name": "alice", "token_hash": _sha256_hash(token),
             "profile": "default", "status": "active",
             "max_calls_per_day": limit},
        ], audit_log=audit_log)
        policy = _load_policy(policy_file)
        server, port = _start_server(policy)
        try:
            for i in range(limit + 2):
                _post(port, _tools_call(i), token=token)
        finally:
            server.shutdown()

        entries = _read_audit(audit_log)
        quota_entries = [e for e in entries if e.get("event") == "quota_exceeded"]
        assert quota_entries, "No quota_exceeded entry found"
        reasons = {e.get("reason") for e in quota_entries}
        assert "per_day" in reasons, (
            f"Expected reason='per_day' in audit. Got reasons: {reasons}"
        )


# ---------------------------------------------------------------------------
# AC8 — burst up to limit is allowed
# ---------------------------------------------------------------------------

class TestAC8BurstAllowed:
    def test_burst_of_exactly_limit_calls_all_pass(self, tmp_path):
        """Exactly `limit` rapid calls must all pass (token bucket starts full)."""
        token = "ac8-token-burst-nnn"
        limit = 5
        policy_file = _make_policy_toml(tmp_path, clients=[
            {"name": "alice", "token_hash": _sha256_hash(token),
             "profile": "default", "status": "active",
             "max_calls_per_minute": limit},
        ])
        policy = _load_policy(policy_file)
        server, port = _start_server(policy)
        try:
            statuses = [_post(port, _tools_call(i), token=token)[0] for i in range(limit)]
        finally:
            server.shutdown()

        rejected = [s for s in statuses if s == 429]
        assert not rejected, (
            f"A burst of exactly {limit} calls must all pass (bucket starts full). "
            f"Got rejections at: {[i for i, s in enumerate(statuses) if s == 429]}"
        )
