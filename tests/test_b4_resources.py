"""B4 spec-tester — resources/list and resources/read (acceptance criteria 1–7).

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

ROOT      = Path(__file__).resolve().parents[1]
FAKE_B4   = Path(__file__).with_name("_fake_b4_server.py")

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
    resources=None,
    prompts=None,
    egress_allow: list | None = None,
    allow_resources: bool = True,
    allow_prompts: bool = True,
    mode: str = "",
) -> Path:
    lockfile  = tmp_path / "mcp.lock.json"
    audit_log = tmp_path / "audit.jsonl"

    res_file   = tmp_path / "resources.json"
    pr_file    = tmp_path / "prompts.json"
    tools_file = tmp_path / "tools.json"
    res_file.write_text(json.dumps(resources if resources is not None else DEFAULT_RESOURCES))
    pr_file.write_text(json.dumps(prompts   if prompts   is not None else DEFAULT_PROMPTS))
    tools_file.write_text(json.dumps(DEFAULT_TOOLS))

    egress = egress_allow if egress_allow is not None else ["example.com"]
    allow_res_line = 'allow_resources = ["myserver.**"]' if allow_resources else ""
    allow_pr_line  = 'allow_prompts = ["myserver.*"]'   if allow_prompts   else ""

    toml = f"""\
[gateway]
owner = "test@example.com"
egress_allow = {json.dumps(egress)}
lockfile = "{lockfile}"
initial_labels = ["D"]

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
    skip_lock: bool = False,
) -> tuple[dict[int, dict], list[dict], list[dict]]:
    """
    Lock policy, run gateway thread, perform MCP handshake, send requests.
    Returns (responses_by_id, notifications, audit_events).
    """
    policy = Policy.load(policy_path)
    policy.audit_log = tmp_path / "audit.jsonl"

    if not skip_lock:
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


# ── criterion 1: backward compatibility ──────────────────────────────────────

def test_existing_tool_call_still_works(tmp_path):
    """Criterion 1 — a plain tool call works as before; B4 must not break existing behaviour."""
    policy_path = make_policy(tmp_path)
    responses, _, events = run_session(tmp_path, policy_path, [
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
         "params": {"name": "myserver.do_thing", "arguments": {}}},
    ])
    assert 1 in responses, "tool/call response missing"
    resp = responses[1]
    assert "error" not in resp, f"tool call must succeed; got error: {resp.get('error')}"
    assert "result" in resp


# ── criterion 2: resources/list ───────────────────────────────────────────────

def test_resources_list_returns_upstream_resources(tmp_path):
    """Criterion 2 — resources/list must return the upstream's real resource list (not empty)."""
    policy_path = make_policy(tmp_path)
    responses, _, _ = run_session(tmp_path, policy_path, [
        {"jsonrpc": "2.0", "id": 1, "method": "resources/list", "params": {}},
    ])
    assert 1 in responses, "resources/list response missing"
    resp = responses[1]
    assert "error" not in resp, f"resources/list must not error; got: {resp.get('error')}"
    resources = resp.get("result", {}).get("resources", [])
    assert len(resources) >= 2, f"expected ≥2 resources from upstream; got {resources}"


# ── criterion 3: resources/read blocked without allow_resources ───────────────

def test_resources_read_blocked_without_allow_resources(tmp_path):
    """Criterion 3 — resources/read must return -32603 when allow_resources is absent.
    egress_allow includes 'memo' so the egress check passes; the profile check must block."""
    policy_path = make_policy(tmp_path, allow_resources=False, egress_allow=["memo", "example.com"])
    responses, _, events = run_session(tmp_path, policy_path, [
        {"jsonrpc": "2.0", "id": 1, "method": "resources/read",
         "params": {"uri": "memo://notes/1"}},
    ])
    assert 1 in responses, "resources/read response missing"
    err = responses[1].get("error", {})
    assert err.get("code") == -32603, \
        f"expected -32603 (resource_blocked by profile); got {err}"
    # Must be blocked by the profile check, not by egress
    blocked = [e for e in events if e.get("event") == "resource_blocked"]
    assert blocked, "audit must record a resource_blocked event"
    assert blocked[0].get("control") == "profile", \
        f"resource_blocked must have control='profile'; got {blocked[0]}"


# ── criterion 4: resources/read egress ───────────────────────────────────────

def test_resources_read_file_uri_without_file_in_egress_is_blocked(tmp_path):
    """Criterion 4a — file:// URI without 'file' in egress_allow must be blocked (-32603)."""
    # egress_allow does NOT include "file"
    policy_path = make_policy(tmp_path, egress_allow=["example.com"])
    responses, _, _ = run_session(tmp_path, policy_path, [
        {"jsonrpc": "2.0", "id": 1, "method": "resources/read",
         "params": {"uri": "file:///etc/passwd"}},
    ])
    assert 1 in responses, "resources/read response missing"
    err = responses[1].get("error", {})
    assert err.get("code") == -32603, \
        f"file:// without egress must be blocked with -32603; got {err}"


def test_resources_read_http_non_loopback_is_blocked(tmp_path):
    """Criterion 4b — http:// outside loopback must always be blocked (-32603)."""
    # Even with broad egress, http:// non-loopback is disallowed
    policy_path = make_policy(tmp_path, egress_allow=["external.example.com", "example.com"])
    responses, _, _ = run_session(tmp_path, policy_path, [
        {"jsonrpc": "2.0", "id": 1, "method": "resources/read",
         "params": {"uri": "http://external.example.com/data"}},
    ])
    assert 1 in responses, "resources/read response missing"
    err = responses[1].get("error", {})
    assert err.get("code") == -32603, \
        f"http:// non-loopback must be blocked with -32603; got {err}"


def test_resources_read_custom_scheme_without_egress_is_blocked(tmp_path):
    """Criterion 4c — custom URI scheme without matching egress_allow entry is blocked (-32603)."""
    # "memo" is NOT in egress_allow
    policy_path = make_policy(tmp_path, egress_allow=["example.com"])
    responses, _, _ = run_session(tmp_path, policy_path, [
        {"jsonrpc": "2.0", "id": 1, "method": "resources/read",
         "params": {"uri": "memo://test"}},
    ])
    assert 1 in responses, "resources/read response missing"
    err = responses[1].get("error", {})
    assert err.get("code") == -32603, \
        f"memo:// without 'memo' in egress_allow must be blocked with -32603; got {err}"


# ── criterion 5: resources/read sanitisation ─────────────────────────────────

def test_resources_read_hostile_content_is_sanitised(tmp_path):
    """Criterion 5 — hostile text (<script>, injection) in resource content must be stripped
    and the result must carry a [resource: SERVER/...] marker."""
    # Need "memo" in egress_allow so the read gets through
    policy_path = make_policy(tmp_path, egress_allow=["memo", "example.com"], mode="hostile_content")
    responses, _, events = run_session(tmp_path, policy_path, [
        {"jsonrpc": "2.0", "id": 1, "method": "resources/read",
         "params": {"uri": "memo://notes/1"}},
    ])
    assert 1 in responses, "resources/read response missing"
    resp = responses[1]
    # Must not be an error
    assert "result" in resp, f"expected result, got: {resp.get('error')}"
    result_text = json.dumps(resp["result"])
    assert "<script>" not in result_text, "hostile <script> must be stripped from result"
    assert "[resource:" in result_text, \
        "result must carry '[resource: SERVER/...]' label (spec §2.1 step 4)"


# ── criterion 6: resources/read audit uri_redacted ───────────────────────────

def test_resources_read_audit_redacts_query_string(tmp_path):
    """Criterion 6 — URI with a query string containing a token must appear in the audit
    with uri_redacted=True and without the query string in the uri field."""
    policy_path = make_policy(tmp_path, egress_allow=["memo", "example.com"])
    responses, _, events = run_session(tmp_path, policy_path, [
        {"jsonrpc": "2.0", "id": 1, "method": "resources/read",
         "params": {"uri": "memo://notes/1?token=supersecret"}},
    ])
    # Find resource_read (or resource_blocked) audit event
    read_events = [e for e in events if e.get("event") == "resource_read"]
    assert read_events, f"audit must contain a resource_read event; got events: {[e['event'] for e in events]}"
    ev = read_events[0]
    assert ev.get("uri_redacted") is True, \
        f"uri_redacted must be True when URI has query string; got {ev}"
    uri_logged = ev.get("uri", "")
    assert "supersecret" not in uri_logged, \
        f"query string must not appear in audit uri field; got uri={uri_logged!r}"
    assert "token" not in uri_logged, \
        f"query key must not appear in audit uri field; got uri={uri_logged!r}"


# ── criterion 7: lockfile resources drift ────────────────────────────────────

def test_lockfile_contains_resources_field_after_lock(tmp_path):
    """Criterion 7a — after mcpwarden-gate lock, the lockfile must contain a 'resources' field
    for the server."""
    policy_path = make_policy(tmp_path, egress_allow=["memo", "example.com"])
    policy = Policy.load(policy_path)
    policy.audit_log = tmp_path / "audit.jsonl"

    old_stdout, sys.stdout = sys.stdout, io.StringIO()
    try:
        cli.lock(policy)
    finally:
        sys.stdout = old_stdout

    lockfile = tmp_path / "mcp.lock.json"
    assert lockfile.exists(), "lockfile must be created by lock"
    lock_doc = json.loads(lockfile.read_text())
    server_entry = lock_doc.get("servers", {}).get("myserver", {})
    assert "resources" in server_entry, \
        f"lockfile server entry must contain 'resources' field; got keys: {list(server_entry)}"


def test_resource_fingerprint_drift_causes_quarantine(tmp_path):
    """Criterion 7b — manually corrupting a resource fingerprint in the lockfile must cause
    the gateway to block resources/read with -32603 (control: pinning)."""
    policy_path = make_policy(tmp_path, egress_allow=["memo", "example.com"])
    policy = Policy.load(policy_path)
    policy.audit_log = tmp_path / "audit.jsonl"

    old_stdout, sys.stdout = sys.stdout, io.StringIO()
    try:
        cli.lock(policy)
    finally:
        sys.stdout = old_stdout

    lockfile = tmp_path / "mcp.lock.json"
    lock_doc = json.loads(lockfile.read_text())
    server_entry = lock_doc.get("servers", {}).get("myserver", {})

    # Corrupt the first resource fingerprint
    resources = server_entry.get("resources", {})
    if resources:
        first_key = next(iter(resources))
        resources[first_key] = "sha256:" + "deadbeef" * 8   # wrong fingerprint
    else:
        # B4 not yet implemented: inject a fake entry to force drift
        lock_doc.setdefault("servers", {}).setdefault("myserver", {})["resources"] = {
            "memo://notes/1": "sha256:" + "deadbeef" * 8
        }
    lockfile.write_text(json.dumps(lock_doc))

    responses, _, events = run_session(tmp_path, policy_path, [
        {"jsonrpc": "2.0", "id": 1, "method": "resources/read",
         "params": {"uri": "memo://notes/1"}},
    ], skip_lock=True)
    assert 1 in responses, "resources/read response missing"
    err = responses[1].get("error", {})
    assert err.get("code") == -32603, \
        f"drifted resource must be blocked with -32603; got {err}"

    pinning_events = [
        e for e in events
        if e.get("control") == "pinning" or "pinning" in str(e.get("reason", ""))
    ]
    assert pinning_events, \
        f"audit must contain a pinning-control block event; got: {[e['event'] for e in events]}"
