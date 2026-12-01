"""B4 spec-tester — prompts/list, prompts/get, list_changed quarantine (criteria 8–9).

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
DEFAULT_PROMPTS = [
    {"name": "code-review", "description": "Review the given code."},
]
DEFAULT_TOOLS = [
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

    res_file   = tmp_path / "resources.json"
    pr_file    = tmp_path / "prompts.json"
    tools_file = tmp_path / "tools.json"
    res_file.write_text(json.dumps(resources if resources is not None else DEFAULT_RESOURCES))
    pr_file.write_text(json.dumps(prompts   if prompts   is not None else DEFAULT_PROMPTS))
    tools_file.write_text(json.dumps(DEFAULT_TOOLS))

    egress = egress_allow if egress_allow is not None else ["memo", "example.com"]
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


# ── criterion 8: prompts/list and prompts/get ─────────────────────────────────

def test_prompts_list_returned_even_without_allow_prompts(tmp_path):
    """Criterion 8 — prompts/list must return the upstream list regardless of allow_prompts."""
    policy_path = make_policy(tmp_path, allow_prompts=False)
    responses, _, _ = run_session(tmp_path, policy_path, [
        {"jsonrpc": "2.0", "id": 1, "method": "prompts/list", "params": {}},
    ])
    assert 1 in responses, "prompts/list response missing"
    resp = responses[1]
    assert "error" not in resp, f"prompts/list must succeed; got: {resp.get('error')}"
    prompts = resp.get("result", {}).get("prompts", [])
    assert len(prompts) >= 1, "prompts/list must return at least one prompt from upstream"


def test_prompts_get_blocked_without_allow_prompts(tmp_path):
    """Criterion 8 — prompts/get must be blocked (-32603) when allow_prompts is absent."""
    policy_path = make_policy(tmp_path, allow_prompts=False)
    responses, _, events = run_session(tmp_path, policy_path, [
        {"jsonrpc": "2.0", "id": 1, "method": "prompts/get",
         "params": {"name": "code-review", "arguments": {}}},
    ])
    assert 1 in responses, "prompts/get response missing"
    err = responses[1].get("error", {})
    assert err.get("code") == -32603, \
        f"prompts/get without allow_prompts must return -32603; got {err}"
    blocked = [e for e in events if e.get("event") in ("prompt_blocked", "call_blocked")]
    assert blocked, "audit must record a blocked event for prompts/get"


def test_prompts_get_allowed_with_allow_prompts(tmp_path):
    """Criterion 8 — prompts/get must succeed and return a marked result when allow_prompts is set."""
    policy_path = make_policy(tmp_path, allow_prompts=True)
    responses, _, _ = run_session(tmp_path, policy_path, [
        {"jsonrpc": "2.0", "id": 1, "method": "prompts/get",
         "params": {"name": "code-review", "arguments": {"code": "def foo(): pass"}}},
    ])
    assert 1 in responses, "prompts/get response missing"
    resp = responses[1]
    assert "result" in resp, f"prompts/get with allow_prompts must succeed; got: {resp.get('error')}"
    messages = resp.get("result", {}).get("messages", [])
    assert messages, "prompts/get result must contain at least one message"
    result_text = json.dumps(resp["result"])
    assert "[prompt:" in result_text, \
        "result must carry '[prompt: SERVER/NAME]' label (spec §5.1 step 3)"


def test_prompts_get_audit_has_args_sha256_not_plaintext(tmp_path):
    """Criterion 8 — prompt arguments must NOT appear in audit; args_sha256 must be present."""
    policy_path = make_policy(tmp_path, allow_prompts=True)
    secret_arg = "my-very-secret-code-snippet"
    responses, _, events = run_session(tmp_path, policy_path, [
        {"jsonrpc": "2.0", "id": 1, "method": "prompts/get",
         "params": {"name": "code-review", "arguments": {"code": secret_arg}}},
    ])
    prompt_events = [e for e in events if e.get("event") == "prompt_get"]
    assert prompt_events, f"audit must contain a prompt_get event; got: {[e['event'] for e in events]}"
    ev = prompt_events[0]
    assert "args_sha256" in ev, f"audit prompt_get must include args_sha256; got {ev}"
    assert "messages_count" in ev, f"audit prompt_get must include messages_count; got {ev}"
    # Secret arg must not appear in the audit event
    ev_text = json.dumps(ev)
    assert secret_arg not in ev_text, \
        f"plaintext argument must not appear in audit; found in {ev_text}"


def test_prompts_get_audit_has_messages_count(tmp_path):
    """Criterion 8 — prompt_get audit event must include messages_count."""
    policy_path = make_policy(tmp_path, allow_prompts=True)
    responses, _, events = run_session(tmp_path, policy_path, [
        {"jsonrpc": "2.0", "id": 1, "method": "prompts/get",
         "params": {"name": "code-review", "arguments": {}}},
    ])
    prompt_events = [e for e in events if e.get("event") == "prompt_get"]
    assert prompt_events, "audit must contain a prompt_get event"
    assert prompt_events[0].get("messages_count", 0) >= 1, \
        "messages_count must be ≥1 in prompt_get audit event"


def test_lockfile_contains_prompts_field_after_lock(tmp_path):
    """Criterion 8 — after lock, lockfile must contain a 'prompts' field for the server."""
    policy_path = make_policy(tmp_path, allow_prompts=True)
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
    assert "prompts" in server_entry, \
        f"lockfile must contain 'prompts' field; got keys: {list(server_entry)}"


# ── criterion 9: list_changed quarantine ─────────────────────────────────────

def test_resources_list_changed_quarantines_resource_reads(tmp_path):
    """Criterion 9 — after the upstream sends notifications/resources/list_changed,
    resources/read must be blocked with -32603 (control: pinning)."""
    # mode="list_changed" causes fake server to emit list_changed after resources/list
    policy_path = make_policy(tmp_path, mode="list_changed")
    # Give the gateway extra time after handshake to process the upstream notification
    responses, _, events = run_session(
        tmp_path, policy_path,
        [{"jsonrpc": "2.0", "id": 1, "method": "resources/read",
          "params": {"uri": "memo://notes/1"}}],
        sleep_after_handshake=0.3,
    )
    assert 1 in responses, "resources/read response missing"
    err = responses[1].get("error", {})
    assert err.get("code") == -32603, \
        f"resources/read after list_changed must be quarantined (-32603); got {err}"

    pinning_events = [
        e for e in events
        if e.get("control") == "pinning" or "pinning" in str(e.get("reason", ""))
    ]
    assert pinning_events, \
        f"audit must have a pinning-control block after list_changed; events: {[e['event'] for e in events]}"

    # The list_changed notification itself must be in the audit
    list_changed_events = [e for e in events if e.get("event") == "list_changed"]
    assert list_changed_events, \
        "audit must record a list_changed event when upstream sends the notification"
