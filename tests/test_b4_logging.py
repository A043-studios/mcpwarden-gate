"""B4 spec-tester — completion/complete, logging/setLevel, forward_server_logs (criteria 10–13).

Black-box: derived from docs/SPEC-b4.md only. No src/ files are read.
All tests are expected to FAIL until the B4 implementation lands.
"""
from __future__ import annotations

import io
import json
import os
import sys
import threading
import time
from pathlib import Path

import pytest

from mcpwarden_gate import __main__ as cli
from mcpwarden_gate.audit import Audit
from mcpwarden_gate.config import Policy
from mcpwarden_gate.gateway import Gateway

ROOT    = Path(__file__).resolve().parents[1]
FAKE_B4 = Path(__file__).with_name("_fake_b4_server.py")

DEFAULT_RESOURCES = [
    {"uri": "memo://notes/1", "name": "Note One"},
    {"uri": "memo://notes/2", "name": "Note Two"},
]
DEFAULT_PROMPTS = [{"name": "code-review", "description": "Review code."}]
DEFAULT_TOOLS   = [
    {"name": "do_thing", "description": "Does a thing.",
     "inputSchema": {"type": "object", "properties": {}}},
]


# ── policy factory ────────────────────────────────────────────────────────────

def make_policy(
    tmp_path: Path,
    *,
    egress_allow: list | None = None,
    allow_resources: bool = True,
    allow_prompts: bool = True,
    mode: str = "",
    forward_server_logs: bool = False,
) -> Path:
    lockfile = tmp_path / "mcp.lock.json"

    res_file   = tmp_path / "resources.json"
    pr_file    = tmp_path / "prompts.json"
    tools_file = tmp_path / "tools.json"
    res_file.write_text(json.dumps(DEFAULT_RESOURCES))
    pr_file.write_text(json.dumps(DEFAULT_PROMPTS))
    tools_file.write_text(json.dumps(DEFAULT_TOOLS))

    egress = egress_allow if egress_allow is not None else ["memo", "example.com"]
    allow_res_line = 'allow_resources = ["myserver.**"]' if allow_resources else ""
    allow_pr_line  = 'allow_prompts = ["myserver.*"]'   if allow_prompts   else ""
    fwd_logs_line  = f'forward_server_logs = {"true" if forward_server_logs else "false"}'

    toml = f"""\
[gateway]
owner = "test@example.com"
egress_allow = {json.dumps(egress)}
lockfile = "{lockfile}"
initial_labels = ["D"]
{fwd_logs_line}

[servers.myserver]
command = ["{sys.executable}", "{FAKE_B4}"]
env = {{FAKE_RESOURCES_FILE = "{res_file}", FAKE_PROMPTS_FILE = "{pr_file}", \
FAKE_TOOLS_FILE = "{tools_file}", FAKE_MODE = "{mode}"}}
trust = "third_party"

[profiles.default]
allow = ["myserver.*"]
{allow_res_line}
{allow_pr_line}
"""
    policy_path = tmp_path / "gateway.toml"
    policy_path.write_text(toml, encoding="utf-8")
    return policy_path


# ── gateway runner ────────────────────────────────────────────────────────────

def run_session(
    tmp_path: Path,
    policy_path: Path,
    requests: list[dict],
    *,
    profile: str = "default",
    timeout: int = 15,
    sleep_after_handshake: float = 0.0,
) -> tuple[dict[int, dict], list[dict], list[dict]]:
    """Lock policy, run gateway, do handshake, send requests.
    Returns (responses_by_id, notifications, audit_events)."""
    policy = Policy.load(policy_path)
    policy.audit_log = tmp_path / "audit.jsonl"

    old_stdout, sys.stdout = sys.stdout, io.StringIO()
    try:
        cli.lock(policy)
    except Exception:
        pass
    finally:
        sys.stdout = old_stdout

    audit = Audit(policy.audit_log, keep_events=True)

    c2g_r, c2g_w = os.pipe()
    g2c_r, g2c_w = os.pipe()

    gw = Gateway(
        policy, profile,
        stdin=os.fdopen(c2g_r, "r", encoding="utf-8"),
        stdout=os.fdopen(g2c_w, "w", encoding="utf-8"),
        audit=audit,
    )
    t = threading.Thread(target=gw.serve, daemon=True)
    t.start()

    to_gw = os.fdopen(c2g_w, "w", encoding="utf-8")
    to_gw.write(json.dumps({
        "jsonrpc": "2.0", "id": 0, "method": "initialize",
        "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                   "clientInfo": {"name": "b4-tester", "version": "0.1"}},
    }) + "\n")
    to_gw.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
    to_gw.flush()

    if sleep_after_handshake:
        time.sleep(sleep_after_handshake)

    for req in requests:
        to_gw.write(json.dumps(req) + "\n")
    to_gw.flush()
    to_gw.close()

    t.join(timeout=timeout)
    try:
        gw.stdout.close()
    except Exception:
        pass

    from_gw = os.fdopen(g2c_r, "r", encoding="utf-8")
    responses: dict[int, dict] = {}
    notifications: list[dict] = []
    for line in from_gw:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
            if "id" in msg:
                responses[msg["id"]] = msg
            elif "method" in msg:
                notifications.append(msg)
        except json.JSONDecodeError:
            pass
    from_gw.close()

    return responses, notifications, getattr(audit, "events", [])


# ── criterion 10: completion/complete ────────────────────────────────────────

def test_completion_complete_returns_32601(tmp_path):
    """Criterion 10 — completion/complete must be rejected by the gateway with -32601."""
    policy_path = make_policy(tmp_path)
    responses, _, _ = run_session(tmp_path, policy_path, [
        {"jsonrpc": "2.0", "id": 1, "method": "completion/complete",
         "params": {"ref": {"type": "ref/prompt", "name": "code-review"},
                    "argument": {"name": "code", "value": "def"}}},
    ])
    assert 1 in responses, "completion/complete response missing"
    err = responses[1].get("error", {})
    assert err.get("code") == -32601, \
        f"completion/complete must return -32601 (not supported); got {err}"


def test_completion_complete_has_method_blocked_in_audit(tmp_path):
    """Criterion 10 — completion/complete must produce a method_blocked audit event."""
    policy_path = make_policy(tmp_path)
    _, _, events = run_session(tmp_path, policy_path, [
        {"jsonrpc": "2.0", "id": 1, "method": "completion/complete",
         "params": {"ref": {"type": "ref/prompt", "name": "code-review"},
                    "argument": {"name": "code", "value": "def"}}},
    ])
    blocked = [e for e in events if e.get("event") == "method_blocked"
               and e.get("method") == "completion/complete"]
    assert blocked, \
        f"audit must have method_blocked for completion/complete; events: {[e['event'] for e in events]}"


# ── criterion 11: logging/setLevel ───────────────────────────────────────────

def test_logging_set_level_invalid_returns_32602(tmp_path):
    """Criterion 11 — an invalid log level must be rejected with -32602."""
    policy_path = make_policy(tmp_path)
    responses, _, _ = run_session(tmp_path, policy_path, [
        {"jsonrpc": "2.0", "id": 1, "method": "logging/setLevel",
         "params": {"level": "verbose"}},   # "verbose" is not in the allowed set
    ])
    assert 1 in responses, "logging/setLevel response missing"
    err = responses[1].get("error", {})
    assert err.get("code") == -32602, \
        f"invalid log level must return -32602 (invalid params); got {err}"


def test_logging_set_level_valid_succeeds(tmp_path):
    """Criterion 11 — a valid log level must succeed (no error)."""
    policy_path = make_policy(tmp_path)
    responses, _, _ = run_session(tmp_path, policy_path, [
        {"jsonrpc": "2.0", "id": 1, "method": "logging/setLevel",
         "params": {"level": "debug"}},
    ])
    assert 1 in responses, "logging/setLevel response missing"
    resp = responses[1]
    assert "error" not in resp, \
        f"valid log level 'debug' must succeed; got error: {resp.get('error')}"


def test_logging_set_level_valid_audit_event(tmp_path):
    """Criterion 11 — a valid logging/setLevel must produce a logging_level_set audit event."""
    policy_path = make_policy(tmp_path)
    _, _, events = run_session(tmp_path, policy_path, [
        {"jsonrpc": "2.0", "id": 1, "method": "logging/setLevel",
         "params": {"level": "debug"}},
    ])
    level_events = [e for e in events if e.get("event") == "logging_level_set"]
    assert level_events, \
        f"audit must contain logging_level_set event; got: {[e['event'] for e in events]}"
    assert level_events[0].get("level") == "debug", \
        f"logging_level_set audit event must record level='debug'; got {level_events[0]}"


# ── criterion 12: forward_server_logs ────────────────────────────────────────

def test_server_logs_not_forwarded_by_default(tmp_path):
    """Criterion 12 — with forward_server_logs=false (default), notifications/message from
    the server must NOT reach the client."""
    policy_path = make_policy(tmp_path, forward_server_logs=False, mode="send_log")
    responses, notifications, _ = run_session(tmp_path, policy_path, [
        {"jsonrpc": "2.0", "id": 1, "method": "logging/setLevel",
         "params": {"level": "debug"}},
    ], sleep_after_handshake=0.2)
    msg_notifs = [n for n in notifications if n.get("method") == "notifications/message"]
    assert msg_notifs == [], \
        f"with forward_server_logs=false, notifications/message must not reach client; got {msg_notifs}"


def test_server_logs_forwarded_when_enabled(tmp_path):
    """Criterion 12 — with forward_server_logs=true, notifications/message must reach the client."""
    policy_path = make_policy(tmp_path, forward_server_logs=True, mode="send_log")
    _, notifications, events = run_session(tmp_path, policy_path, [
        {"jsonrpc": "2.0", "id": 1, "method": "logging/setLevel",
         "params": {"level": "debug"}},
    ], sleep_after_handshake=0.2)
    msg_notifs = [n for n in notifications if n.get("method") == "notifications/message"]
    assert msg_notifs, \
        "with forward_server_logs=true, notifications/message must be forwarded to client"
    # Must have a forwarding audit event
    fwd_events = [e for e in events if e.get("event") == "server_log_forwarded"]
    assert fwd_events, \
        f"audit must contain server_log_forwarded; got: {[e['event'] for e in events]}"


def test_oversized_server_log_is_dropped(tmp_path):
    """Criterion 12 — a notifications/message payload > 10 KB must be dropped and audited."""
    policy_path = make_policy(tmp_path, forward_server_logs=True, mode="send_large_log")
    _, notifications, events = run_session(tmp_path, policy_path, [
        {"jsonrpc": "2.0", "id": 1, "method": "logging/setLevel",
         "params": {"level": "debug"}},
    ], sleep_after_handshake=0.3)
    # The 11 KB log must NOT be forwarded to the client
    msg_notifs = [n for n in notifications if n.get("method") == "notifications/message"]
    for n in msg_notifs:
        data = n.get("params", {}).get("data", "")
        assert len(str(data)) < 10_000, \
            "oversized log notification must not be forwarded (should have been dropped)"
    # Audit must record the drop
    dropped = [e for e in events if e.get("event") == "server_log_dropped"]
    assert dropped, \
        f"audit must contain server_log_dropped for >10 KB payload; got: {[e['event'] for e in events]}"
    assert "too large" in str(dropped[0].get("reason", "")).lower(), \
        f"server_log_dropped reason must mention 'too large'; got: {dropped[0]}"


# ── criterion 13: no silent -32601 ───────────────────────────────────────────

def test_resources_read_always_has_audit_event(tmp_path):
    """Criterion 13 — resources/read must always produce an audit event (not silently -32601)."""
    policy_path = make_policy(tmp_path, allow_resources=False)
    _, _, events = run_session(tmp_path, policy_path, [
        {"jsonrpc": "2.0", "id": 1, "method": "resources/read",
         "params": {"uri": "memo://notes/1"}},
    ])
    relevant = [e for e in events if e.get("event") in
                ("resource_read", "resource_blocked", "call_blocked", "method_blocked")]
    assert relevant, \
        f"resources/read must always produce an audit event; got: {[e['event'] for e in events]}"


def test_prompts_get_always_has_audit_event(tmp_path):
    """Criterion 13 — prompts/get must always produce an audit event (not silently -32601)."""
    policy_path = make_policy(tmp_path, allow_prompts=False)
    _, _, events = run_session(tmp_path, policy_path, [
        {"jsonrpc": "2.0", "id": 1, "method": "prompts/get",
         "params": {"name": "code-review", "arguments": {}}},
    ])
    relevant = [e for e in events if e.get("event") in
                ("prompt_get", "prompt_blocked", "call_blocked", "method_blocked")]
    assert relevant, \
        f"prompts/get must always produce an audit event; got: {[e['event'] for e in events]}"


def test_completion_complete_always_has_audit_event(tmp_path):
    """Criterion 13 — completion/complete must always produce an audit event."""
    policy_path = make_policy(tmp_path)
    _, _, events = run_session(tmp_path, policy_path, [
        {"jsonrpc": "2.0", "id": 1, "method": "completion/complete",
         "params": {"ref": {"type": "ref/prompt", "name": "code-review"},
                    "argument": {"name": "code", "value": "def"}}},
    ])
    relevant = [e for e in events if e.get("event") in ("method_blocked", "call_blocked")]
    assert relevant, \
        f"completion/complete must always produce an audit event; got: {[e['event'] for e in events]}"


def test_logging_set_level_always_has_audit_event(tmp_path):
    """Criterion 13 — logging/setLevel (valid or invalid) must always produce an audit event."""
    policy_path = make_policy(tmp_path)
    _, _, events_valid = run_session(tmp_path, policy_path, [
        {"jsonrpc": "2.0", "id": 1, "method": "logging/setLevel",
         "params": {"level": "info"}},
    ])
    relevant = [e for e in events_valid if e.get("event") in
                ("logging_level_set", "method_blocked", "call_blocked")]
    assert relevant, \
        f"logging/setLevel must always produce an audit event; got: {[e['event'] for e in events_valid]}"
