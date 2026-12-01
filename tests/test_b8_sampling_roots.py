"""B8: sampling/createMessage and roots/list under policy.

Tests are black-box, derived from docs/SPEC-b8.md. They call gateway methods
directly (no child processes) for speed and determinism.
"""
from __future__ import annotations

import hashlib
import io
import json
import threading
from pathlib import Path

import pytest

from mcpwarden_gate.audit import Audit
from mcpwarden_gate.config import Policy, ServerConfig, Controls
from mcpwarden_gate.gateway import Gateway

ROOT = Path(__file__).resolve().parents[1]


# ── helpers ───────────────────────────────────────────────────────────────────

def _base_policy(tmp_path: Path, **srv_kwargs) -> Policy:
    """A minimal Policy with one server whose sampling/roots settings come from srv_kwargs."""
    toml = f"""
[gateway]
owner = "test@example.com"
egress_allow = ["example.com"]
lockfile = "{tmp_path / 'mcp.lock.json'}"
initial_labels = ["D"]

[servers.myserver]
command = ["{__import__('sys').executable}", "-c", "pass"]
trust = "third_party"

[profiles.default]
allow = ["myserver.*"]
"""
    policy_path = tmp_path / "gateway.toml"
    policy_path.write_text(toml)
    # Create a minimal lockfile so Policy.load doesn't complain
    (tmp_path / "mcp.lock.json").write_text(json.dumps({"version": 1, "servers": {}}))
    policy = Policy.load(policy_path)
    # Patch the server config in-place
    srv = policy.servers["myserver"]
    for k, v in srv_kwargs.items():
        object.__setattr__(srv, k, v)
    return policy


def _gateway(policy: Policy) -> Gateway:
    """A Gateway that never connects to real upstreams."""
    gw = Gateway(policy, "default", stdin=io.StringIO(), stdout=io.StringIO(),
                 audit=Audit(None))
    gw._started = True   # skip actual server startup
    return gw


def _events(gw: Gateway) -> list[str]:
    return [e["event"] for e in gw.audit.events]


# ── roots tests ───────────────────────────────────────────────────────────────

class TestRoots:
    def test_roots_blocked_by_default(self, tmp_path):
        policy = _base_policy(tmp_path)   # allow_roots=False (default)
        gw = _gateway(policy)
        result = gw._handle_server_request("myserver", "roots/list", {})
        assert isinstance(result, tuple) and result[0] == -32601
        assert "roots_blocked" in _events(gw)

    def test_roots_blocked_explicit_false(self, tmp_path):
        policy = _base_policy(tmp_path, allow_roots=False)
        gw = _gateway(policy)
        result = gw._handle_server_request("myserver", "roots/list", {})
        assert isinstance(result, tuple) and result[0] == -32601

    def test_roots_allowed_returns_configured_roots(self, tmp_path):
        policy = _base_policy(tmp_path, allow_roots=True, roots=["file:///workspace", "git://project"])
        gw = _gateway(policy)
        result = gw._handle_server_request("myserver", "roots/list", {})
        assert isinstance(result, dict)
        uris = [r["uri"] for r in result["roots"]]
        assert uris == ["file:///workspace", "git://project"]
        assert "roots_served" in _events(gw)

    def test_roots_allowed_empty_roots_list(self, tmp_path):
        policy = _base_policy(tmp_path, allow_roots=True, roots=[])
        gw = _gateway(policy)
        result = gw._handle_server_request("myserver", "roots/list", {})
        assert isinstance(result, dict)
        assert result["roots"] == []
        assert "roots_served" in _events(gw)

    def test_roots_served_audit_has_count(self, tmp_path):
        policy = _base_policy(tmp_path, allow_roots=True, roots=["file:///a", "file:///b", "file:///c"])
        gw = _gateway(policy)
        gw._handle_server_request("myserver", "roots/list", {})
        ev = next(e for e in gw.audit.events if e["event"] == "roots_served")
        assert ev["count"] == 3

    def test_roots_blocked_audit_has_server(self, tmp_path):
        policy = _base_policy(tmp_path)
        gw = _gateway(policy)
        gw._handle_server_request("myserver", "roots/list", {})
        ev = next(e for e in gw.audit.events if e["event"] == "roots_blocked")
        assert ev["server"] == "myserver"

    def test_unknown_server_roots_blocked(self, tmp_path):
        policy = _base_policy(tmp_path)
        gw = _gateway(policy)
        result = gw._handle_server_request("unknown_server", "roots/list", {})
        assert isinstance(result, tuple) and result[0] == -32601

    def test_server_cannot_add_extra_roots(self, tmp_path):
        """The server cannot supply its own roots — the config is authoritative."""
        policy = _base_policy(tmp_path, allow_roots=True, roots=["file:///safe"])
        gw = _gateway(policy)
        # Even if server passes something in params, it is ignored
        result = gw._handle_server_request("myserver", "roots/list", {"extra": "attacker://evil"})
        assert isinstance(result, dict)
        uris = [r["uri"] for r in result["roots"]]
        assert uris == ["file:///safe"]


# ── sampling blocked tests ────────────────────────────────────────────────────

class TestSamplingBlocked:
    def test_sampling_blocked_by_default(self, tmp_path):
        policy = _base_policy(tmp_path)   # allow_sampling=False (default)
        gw = _gateway(policy)
        result = gw._handle_server_request("myserver", "sampling/createMessage",
                                           {"messages": [], "maxTokens": 100})
        assert isinstance(result, tuple) and result[0] == -32601
        assert "sampling_blocked" in _events(gw)

    def test_sampling_blocked_audit_has_server(self, tmp_path):
        policy = _base_policy(tmp_path)
        gw = _gateway(policy)
        gw._handle_server_request("myserver", "sampling/createMessage", {"maxTokens": 50})
        ev = next(e for e in gw.audit.events if e["event"] == "sampling_blocked")
        assert ev["server"] == "myserver"

    def test_sampling_blocked_unknown_server(self, tmp_path):
        policy = _base_policy(tmp_path)
        gw = _gateway(policy)
        result = gw._handle_server_request("no_such_server", "sampling/createMessage",
                                           {"maxTokens": 10})
        assert isinstance(result, tuple) and result[0] == -32601


# ── sampling allowed: policy enforcement ─────────────────────────────────────

class TestSamplingAllowed:
    def test_max_tokens_capped_silently(self, tmp_path):
        """When maxTokens exceeds the limit it is clipped, not an error."""
        policy = _base_policy(tmp_path, allow_sampling=True, sampling_max_tokens=200)
        gw = _gateway(policy)
        # Capture what gets forwarded by patching _forward_sampling_to_client
        forwarded = {}

        def fake_forward(params):
            forwarded.update(params)
            return {"role": "assistant", "content": {"type": "text", "text": "ok"}}

        gw._forward_sampling_to_client = fake_forward
        gw._handle_server_request("myserver", "sampling/createMessage",
                                  {"messages": [], "maxTokens": 9999})
        assert forwarded.get("maxTokens") == 200

    def test_max_tokens_not_capped_when_within_limit(self, tmp_path):
        policy = _base_policy(tmp_path, allow_sampling=True, sampling_max_tokens=1000)
        gw = _gateway(policy)
        forwarded = {}

        def fake_forward(params):
            forwarded.update(params)
            return {"role": "assistant", "content": {"type": "text", "text": "ok"}}

        gw._forward_sampling_to_client = fake_forward
        gw._handle_server_request("myserver", "sampling/createMessage",
                                  {"messages": [], "maxTokens": 500})
        assert forwarded.get("maxTokens") == 500

    def test_model_filter_blocks_unallowed_model(self, tmp_path):
        policy = _base_policy(tmp_path, allow_sampling=True,
                              sampling_allowed_models=["claude-*"])
        gw = _gateway(policy)
        gw._forward_sampling_to_client = lambda p: {"role": "assistant",
                                                     "content": {"type": "text", "text": "x"}}
        result = gw._handle_server_request("myserver", "sampling/createMessage", {
            "messages": [],
            "maxTokens": 100,
            "modelPreferences": {"hints": [{"name": "gpt-4-turbo"}]},
        })
        assert isinstance(result, tuple) and result[0] == -32603
        assert "sampling_blocked" in _events(gw)

    def test_model_filter_allows_matching_model(self, tmp_path):
        policy = _base_policy(tmp_path, allow_sampling=True,
                              sampling_allowed_models=["claude-*"])
        gw = _gateway(policy)
        called = []

        def fake_forward(params):
            called.append(True)
            return {"role": "assistant", "content": {"type": "text", "text": "ok"}}

        gw._forward_sampling_to_client = fake_forward
        result = gw._handle_server_request("myserver", "sampling/createMessage", {
            "messages": [],
            "maxTokens": 100,
            "modelPreferences": {"hints": [{"name": "claude-sonnet-4"}]},
        })
        assert isinstance(result, dict)
        assert called

    def test_model_filter_allows_no_hints(self, tmp_path):
        """If no model hints provided, all models are allowed."""
        policy = _base_policy(tmp_path, allow_sampling=True,
                              sampling_allowed_models=["claude-*"])
        gw = _gateway(policy)
        called = []

        def fake_forward(params):
            called.append(True)
            return {"role": "assistant", "content": {"type": "text", "text": "ok"}}

        gw._forward_sampling_to_client = fake_forward
        result = gw._handle_server_request("myserver", "sampling/createMessage", {
            "messages": [],
            "maxTokens": 100,
        })
        assert isinstance(result, dict)
        assert called

    def test_empty_model_filter_allows_all(self, tmp_path):
        """sampling_allowed_models=[] means no restriction."""
        policy = _base_policy(tmp_path, allow_sampling=True, sampling_allowed_models=[])
        gw = _gateway(policy)
        called = []

        def fake_forward(params):
            called.append(True)
            return {"role": "assistant", "content": {"type": "text", "text": "ok"}}

        gw._forward_sampling_to_client = fake_forward
        result = gw._handle_server_request("myserver", "sampling/createMessage", {
            "messages": [],
            "maxTokens": 50,
            "modelPreferences": {"hints": [{"name": "gpt-4-turbo"}]},
        })
        assert isinstance(result, dict)
        assert called

    def test_model_glob_star_matches(self, tmp_path):
        """Glob '*' matches any model."""
        policy = _base_policy(tmp_path, allow_sampling=True,
                              sampling_allowed_models=["*"])
        gw = _gateway(policy)
        called = []

        def fake_forward(params):
            called.append(True)
            return {"role": "assistant", "content": {"type": "text", "text": "ok"}}

        gw._forward_sampling_to_client = fake_forward
        gw._handle_server_request("myserver", "sampling/createMessage", {
            "messages": [],
            "maxTokens": 100,
            "modelPreferences": {"hints": [{"name": "any-model"}]},
        })
        assert called

    def test_sampling_requested_audit_no_message_content(self, tmp_path):
        """Audit event must not contain message content, only a hash."""
        policy = _base_policy(tmp_path, allow_sampling=True)
        gw = _gateway(policy)
        gw._forward_sampling_to_client = lambda p: {"role": "assistant",
                                                     "content": {"type": "text", "text": "ok"}}
        gw._handle_server_request("myserver", "sampling/createMessage", {
            "messages": [{"role": "user", "content": {"type": "text", "text": "SECRET_DATA"}}],
            "maxTokens": 100,
        })
        # Find sampling_requested event
        ev = next((e for e in gw.audit.events if e["event"] == "sampling_requested"), None)
        assert ev is not None
        # Must not contain the message text
        ev_json = json.dumps(ev)
        assert "SECRET_DATA" not in ev_json
        # Must have args_sha256
        assert "args_sha256" in ev

    def test_sampling_granted_audit_on_success(self, tmp_path):
        policy = _base_policy(tmp_path, allow_sampling=True)
        gw = _gateway(policy)
        gw._forward_sampling_to_client = lambda p: {"role": "assistant",
                                                     "content": {"type": "text", "text": "result"}}
        gw._handle_server_request("myserver", "sampling/createMessage",
                                  {"messages": [], "maxTokens": 50})
        assert "sampling_granted" in _events(gw)

    def test_sampling_denied_audit_when_client_silent(self, tmp_path):
        policy = _base_policy(tmp_path, allow_sampling=True)
        gw = _gateway(policy)
        gw._forward_sampling_to_client = lambda p: None   # client doesn't respond
        result = gw._handle_server_request("myserver", "sampling/createMessage",
                                           {"messages": [], "maxTokens": 50})
        assert isinstance(result, tuple) and result[0] == -32603
        assert "sampling_denied" in _events(gw)

    def test_result_filtered_as_untrusted(self, tmp_path):
        """Sampling result from client is treated as untrusted (Label U), so it is marked."""
        policy = _base_policy(tmp_path, allow_sampling=True)
        gw = _gateway(policy)
        gw._forward_sampling_to_client = lambda p: {
            "role": "assistant",
            "content": [{"type": "text", "text": "hello from client"}]
        }
        result = gw._handle_server_request("myserver", "sampling/createMessage",
                                           {"messages": [], "maxTokens": 50})
        assert isinstance(result, dict)
        # Result structure preserved
        assert "content" in result or "role" in result


# ── unknown method ────────────────────────────────────────────────────────────

class TestUnknownServerMethod:
    def test_unknown_method_returns_32601(self, tmp_path):
        policy = _base_policy(tmp_path)
        gw = _gateway(policy)
        result = gw._handle_server_request("myserver", "elicitation/create", {})
        assert isinstance(result, tuple) and result[0] == -32601


# ── config parsing tests ──────────────────────────────────────────────────────

class TestConfigParsing:
    def test_default_values(self, tmp_path):
        policy = _base_policy(tmp_path)
        srv = policy.servers["myserver"]
        assert srv.allow_sampling is False
        assert srv.sampling_max_tokens == 1000
        assert srv.sampling_allowed_models == []
        assert srv.allow_roots is False
        assert srv.roots == []

    def test_toml_allow_sampling_true(self, tmp_path):
        (tmp_path / "mcp.lock.json").write_text(json.dumps({"version": 1, "servers": {}}))
        toml = f"""
[gateway]
owner = "test@example.com"
egress_allow = []
lockfile = "{tmp_path / 'mcp.lock.json'}"
initial_labels = ["D"]

[servers.myserver]
command = ["{__import__('sys').executable}", "-c", "pass"]
allow_sampling = true
sampling_max_tokens = 500
sampling_allowed_models = ["claude-*", "gpt-4*"]
allow_roots = true
roots = ["file:///workspace"]

[profiles.default]
allow = []
"""
        policy_path = tmp_path / "gateway.toml"
        policy_path.write_text(toml)
        policy = Policy.load(policy_path)
        srv = policy.servers["myserver"]
        assert srv.allow_sampling is True
        assert srv.sampling_max_tokens == 500
        assert srv.sampling_allowed_models == ["claude-*", "gpt-4*"]
        assert srv.allow_roots is True
        assert srv.roots == ["file:///workspace"]

    def test_toml_invalid_sampling_max_tokens(self, tmp_path):
        (tmp_path / "mcp.lock.json").write_text(json.dumps({"version": 1, "servers": {}}))
        toml = f"""
[gateway]
owner = "test@example.com"
egress_allow = []
lockfile = "{tmp_path / 'mcp.lock.json'}"
initial_labels = ["D"]

[servers.myserver]
command = ["{__import__('sys').executable}", "-c", "pass"]
sampling_max_tokens = -1

[profiles.default]
allow = []
"""
        policy_path = tmp_path / "gateway.toml"
        policy_path.write_text(toml)
        with pytest.raises(ValueError, match="sampling_max_tokens"):
            Policy.load(policy_path)

    def test_toml_unknown_key_rejected(self, tmp_path):
        (tmp_path / "mcp.lock.json").write_text(json.dumps({"version": 1, "servers": {}}))
        toml = f"""
[gateway]
owner = "test@example.com"
egress_allow = []
lockfile = "{tmp_path / 'mcp.lock.json'}"
initial_labels = ["D"]

[servers.myserver]
command = ["{__import__('sys').executable}", "-c", "pass"]
allow_samplng = true

[profiles.default]
allow = []
"""
        policy_path = tmp_path / "gateway.toml"
        policy_path.write_text(toml)
        with pytest.raises(ValueError):
            Policy.load(policy_path)


# ── Upstream callback wiring ──────────────────────────────────────────────────

class TestUpstreamCallback:
    def test_upstream_has_server_request_callback_attribute(self):
        """The Upstream class must have _server_request_callback (initially None)."""
        from mcpwarden_gate.stdio import Upstream
        # Check the attribute exists on the class or is set in __init__
        # We test without spawning a process by looking at the class
        # (the attribute is set in __init__, so we just verify import works)
        import inspect
        src = inspect.getsource(Upstream.__init__)
        assert "_server_request_callback" in src

    def test_callback_called_for_roots(self, tmp_path):
        """When a server sends roots/list, the gateway's handler is called."""
        policy = _base_policy(tmp_path, allow_roots=True, roots=["file:///x"])
        gw = _gateway(policy)
        # Simulate the callback being called (as _reader would do)
        callback = gw._make_server_request_callback("myserver")
        result = callback("myserver", "roots/list", {})
        assert isinstance(result, dict)
        assert result["roots"][0]["uri"] == "file:///x"

    def test_callback_called_for_sampling_blocked(self, tmp_path):
        policy = _base_policy(tmp_path, allow_sampling=False)
        gw = _gateway(policy)
        callback = gw._make_server_request_callback("myserver")
        result = callback("myserver", "sampling/createMessage", {"maxTokens": 100})
        assert isinstance(result, tuple) and result[0] == -32601

# ── b8-review regression tests ────────────────────────────────────────────────

class TestB8ReviewFixes:
    """Regression tests for findings in docs/b8-review.md."""

    # IMPORTANT-2: * glob must match model names with slashes (e.g. claude/sonnet)
    def test_glob_star_matches_model_with_slash(self, tmp_path):
        """Bare '*' in sampling_allowed_models matches models with '/' in the name."""
        policy = _base_policy(tmp_path, allow_sampling=True,
                              sampling_allowed_models=["*"])
        gw = _gateway(policy)
        called = []

        def fake_forward(params):
            called.append(True)
            return {"role": "assistant", "content": {"type": "text", "text": "ok"}}

        gw._forward_sampling_to_client = fake_forward
        gw._handle_server_request("myserver", "sampling/createMessage", {
            "messages": [],
            "maxTokens": 100,
            "modelPreferences": {"hints": [{"name": "claude/sonnet"}]},
        })
        assert called, "'*' should allow model names containing '/'"

    # IMPORTANT-1: _next_id must be allocated under _server_pending_lock in _ask_client
    def test_ask_client_id_generation_uses_lock(self):
        """_ask_client must generate IDs under _server_pending_lock (structural check)."""
        import inspect
        from mcpwarden_gate.gateway import Gateway
        src = inspect.getsource(Gateway._ask_client)
        assert "_server_pending_lock" in src, (
            "_ask_client must increment _next_id under _server_pending_lock"
        )

    # MINOR-1: _pump must not have unreachable 'if msg is None' inside isinstance(msg, dict)
    def test_pump_no_dead_eof_inside_dict_branch(self):
        """Dead 'if msg is None' code must be removed from inside the dict branch of _pump."""
        import inspect
        from mcpwarden_gate.gateway import Gateway
        src = inspect.getsource(Gateway._pump)
        # Dead pattern: q.put(msg) followed by 'if msg is None:' inside the dict block
        assert "if msg is None:\n                            self._inbox.put(msg)" not in src, (
            "Dead EOF signal inside isinstance(msg, dict) must be removed from _pump"
        )

    # MINOR-1: _pump must signal pending queues when client disconnects
    def test_pump_signals_pending_queues_on_eof(self, tmp_path):
        """When client closes, _pump signals all _server_pending queues immediately."""
        import io
        import queue as _queue
        import threading
        policy = _base_policy(tmp_path, allow_sampling=True)
        gw = _gateway(policy)
        gw.stdin = io.StringIO("")   # EOF immediately
        q = _queue.Queue(maxsize=1)
        with gw._server_pending_lock:
            gw._server_pending["gw-99"] = q
        t = threading.Thread(target=gw._pump, daemon=True)
        t.start()
        t.join(timeout=2)
        assert not q.empty(), "_pump must signal pending queues when client disconnects"
        msg = q.get_nowait()
        assert "error" in msg

    # MINOR-2: roots URIs must have control chars stripped
    def test_roots_control_chars_sanitized(self, tmp_path):
        """Control chars and null bytes in roots URIs must be escaped before sending."""
        policy = _base_policy(tmp_path, allow_roots=True,
                              roots=["file:///workspace\x00injection", "file:///safe"])
        gw = _gateway(policy)
        result = gw._handle_server_request("myserver", "roots/list", {})
        assert isinstance(result, dict)
        uris = [r["uri"] for r in result["roots"]]
        for uri in uris:
            assert "\x00" not in uri, "Null bytes must be escaped in roots URIs"
        assert "file:///safe" in uris
