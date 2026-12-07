"""Tests for the replay module (src/mcpwarden_gate/replay.py).

The replay module re-evaluates audit log events against the current policy
without connecting to any MCP server or writing anything.
"""
from pathlib import Path

import pytest

from mcpwarden_gate.config import Policy
from mcpwarden_gate.replay import replay_event, replay_events

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def policy() -> Policy:
    return Policy.load(ROOT / "tests" / "fixture.toml")


def _event(tool: str, labels=(), profile: str = "inbox_summary", original: str = "allow") -> dict:
    """Build a minimal normalised event dict as the API layer would produce."""
    return {
        "tool": tool,
        "arguments": {},
        "session": "aabbccdd11223344",
        "labels": list(labels),
        "profile": profile,
        "original_decision": original,
    }


# ---------------------------------------------------------------------------
# test_replay_event_allow
# ---------------------------------------------------------------------------

def test_replay_event_allow(policy):
    """An event for a tool that the current policy allows returns replay_decision == 'allow'."""
    event = _event("mail.read_inbox", profile="inbox_summary", original="allow")
    result = replay_event(event, policy)
    assert result["replay_decision"] == "allow"
    assert result["tool"] == "mail.read_inbox"
    assert result["original_decision"] == "allow"
    # No change because the replay also says allow.
    assert result["changed"] is False


# ---------------------------------------------------------------------------
# test_replay_event_blocked_by_least_privilege
# ---------------------------------------------------------------------------

def test_replay_event_blocked_by_least_privilege(policy):
    """A tool not in the profile is denied by least_privilege."""
    # files.read_file is not in inbox_summary profile
    event = _event("files.read_file", profile="inbox_summary", original="allow")
    result = replay_event(event, policy)
    assert result["replay_decision"] == "deny"
    assert "least_privilege" in result["controls_triggered"]
    # The original was allow but replay says deny → changed.
    assert result["changed"] is True


# ---------------------------------------------------------------------------
# test_replay_event_missing_fields
# ---------------------------------------------------------------------------

def test_replay_event_missing_fields(policy):
    """An event missing the required 'tool' key raises KeyError."""
    bad_event = {"arguments": {}, "session": "x", "labels": []}
    with pytest.raises(KeyError):
        replay_event(bad_event, policy)


def test_replay_event_missing_arguments(policy):
    """An event missing 'arguments' raises KeyError."""
    bad_event = {"tool": "mail.read_inbox", "session": "x", "labels": []}
    with pytest.raises(KeyError):
        replay_event(bad_event, policy)


# ---------------------------------------------------------------------------
# test_replay_events_empty
# ---------------------------------------------------------------------------

def test_replay_events_empty(policy):
    """An empty list returns an empty list."""
    assert replay_events([], policy) == []


# ---------------------------------------------------------------------------
# test_replay_events_skips_missing_fields
# ---------------------------------------------------------------------------

def test_replay_events_skips_missing_fields(policy):
    """replay_events silently skips events that are missing required fields."""
    good = _event("mail.read_inbox", profile="inbox_summary")
    bad = {"tool": "mail.send_email"}  # missing arguments, session, labels
    result = replay_events([good, bad], policy)
    # Only the good event produces a result.
    assert len(result) == 1
    assert result[0]["tool"] == "mail.read_inbox"


# ---------------------------------------------------------------------------
# test_replay_events_mixed
# ---------------------------------------------------------------------------

def test_replay_events_mixed(policy):
    """replay_events maps over a list and returns one result per valid event."""
    events = [
        _event("mail.read_inbox", profile="inbox_summary", original="allow"),
        _event("mail.send_email", profile="inbox_summary", original="allow"),
    ]
    results = replay_events(events, policy)
    assert len(results) == 2
    for r in results:
        assert "tool" in r
        assert "replay_decision" in r
        assert "changed" in r
        assert isinstance(r["controls_triggered"], list)


# ---------------------------------------------------------------------------
# test_replay_event_unknown_tool_uses_worst_case
# ---------------------------------------------------------------------------

def test_replay_event_unknown_tool_uses_worst_case(policy):
    """A tool not in the policy at all is treated as third-party (worst case).
    least_privilege will deny it if the profile does not list it."""
    event = _event("unknown_server.some_tool", profile="inbox_summary", original="allow")
    result = replay_event(event, policy)
    # least_privilege blocks tools not in the profile
    assert result["replay_decision"] == "deny"
    assert result["changed"] is True


# ---------------------------------------------------------------------------
# test_replay_read_only_no_server_connection
# ---------------------------------------------------------------------------

def test_replay_read_only_no_server_connection(policy):
    """Replay must never attempt a network connection: the function is purely computational."""
    import socket as _socket
    orig_connect = _socket.socket.connect

    def _no_connect(self, *a, **kw):
        raise AssertionError("replay must never open a network connection")

    _socket.socket.connect = _no_connect
    try:
        event = _event("mail.read_inbox", profile="inbox_summary")
        replay_event(event, policy)   # must not raise AssertionError
    finally:
        _socket.socket.connect = orig_connect
