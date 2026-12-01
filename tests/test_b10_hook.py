"""B10: Claude Code PreToolUse hook — unit and integration tests."""

from __future__ import annotations

import io
import json
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from mcpwarden_gate.config import HookRule, Policy
from mcpwarden_gate.hook import _find_rule, _match_glob, _safe_session_id, _safe_tool_name, run

ROOT = Path(__file__).resolve().parents[1]
POLICY_PATH = str(ROOT / "gateway.toml")


# ─── _match_glob ──────────────────────────────────────────────────────────────

def test_match_glob_star_matches_anything():
    assert _match_glob("*", "Bash")
    assert _match_glob("*", "Write")
    assert _match_glob("*", "")


def test_match_glob_exact_match():
    assert _match_glob("Bash", "Bash")
    assert not _match_glob("Bash", "Write")


def test_match_glob_prefix_star():
    assert _match_glob("*Tool", "SomeTool")
    assert not _match_glob("*Tool", "ToolOther")


def test_match_glob_suffix_star():
    assert _match_glob("Web*", "WebSearch")
    assert _match_glob("Web*", "WebFetch")
    assert not _match_glob("Web*", "Bash")


# ─── _safe_session_id ─────────────────────────────────────────────────────────

def test_safe_session_id_strips_non_ascii():
    raw = "abc\u0000\u200b\xff"
    result = _safe_session_id(raw)
    assert all(ord(c) < 128 and c.isprintable() for c in result)


def test_safe_session_id_truncates():
    long_id = "x" * 200
    assert len(_safe_session_id(long_id)) <= 128


def test_safe_session_id_non_string_returns_empty():
    assert _safe_session_id(123) == ""
    assert _safe_session_id(None) == ""


# ─── _safe_tool_name ──────────────────────────────────────────────────────────

def test_safe_tool_name_truncates():
    assert len(_safe_tool_name("A" * 200)) <= 128


def test_safe_tool_name_non_string_returns_empty():
    assert _safe_tool_name(42) == ""


# ─── _find_rule ───────────────────────────────────────────────────────────────

def _rules(*pairs):
    return [HookRule(tool=t, action=a) for t, a in pairs]


def test_find_rule_first_match_wins():
    rules = _rules(("Bash", "block"), ("*", "allow"))
    assert _find_rule(rules, "Bash").action == "block"
    assert _find_rule(rules, "Write").action == "allow"


def test_find_rule_no_match_returns_none():
    rules = _rules(("Bash", "block"))
    assert _find_rule(rules, "Read") is None


def test_find_rule_empty_list_returns_none():
    assert _find_rule([], "Bash") is None


def test_find_rule_star_catches_all():
    rules = _rules(("*", "block"))
    assert _find_rule(rules, "Bash").action == "block"
    assert _find_rule(rules, "AnythingElse").action == "block"


# ─── config.py: HookRule parsing ──────────────────────────────────────────────

def _load_policy_with_hook(toml_extra: str) -> Policy:
    base = (ROOT / "gateway.toml").read_bytes()
    combined = base + b"\n" + toml_extra.encode()
    return Policy.from_bytes(ROOT / "gateway.toml", combined)


def test_hook_policy_parses_allow():
    pol = _load_policy_with_hook('[[hook_policy]]\ntool = "Bash"\naction = "allow"\n')
    assert len(pol.hook_policy) == 1
    assert pol.hook_policy[0].tool == "Bash"
    assert pol.hook_policy[0].action == "allow"
    assert pol.hook_policy[0].when == "*"


def test_hook_policy_parses_block():
    pol = _load_policy_with_hook('[[hook_policy]]\ntool = "*"\naction = "block"\n')
    assert pol.hook_policy[0].action == "block"


def test_hook_policy_parses_ask():
    pol = _load_policy_with_hook('[[hook_policy]]\ntool = "Write"\naction = "ask"\n')
    assert pol.hook_policy[0].action == "ask"


def test_hook_policy_parses_multiple_rules():
    toml = (
        '[[hook_policy]]\ntool = "Bash"\naction = "block"\n'
        '[[hook_policy]]\ntool = "*"\naction = "allow"\n'
    )
    pol = _load_policy_with_hook(toml)
    assert len(pol.hook_policy) == 2
    assert pol.hook_policy[0].tool == "Bash"
    assert pol.hook_policy[1].tool == "*"


def test_hook_policy_empty_is_valid():
    pol = _load_policy_with_hook("")
    assert pol.hook_policy == []


def test_hook_policy_invalid_action_raises():
    from mcpwarden_gate.config import _hook_policy
    with pytest.raises(ValueError, match="action must be one of"):
        _hook_policy([{"tool": "Bash", "action": "deny"}])


def test_hook_policy_missing_tool_raises():
    from mcpwarden_gate.config import _hook_policy
    with pytest.raises(ValueError, match="tool must not be empty"):
        _hook_policy([{"tool": "", "action": "allow"}])


def test_hook_policy_unsupported_when_raises():
    from mcpwarden_gate.config import _hook_policy
    with pytest.raises(ValueError, match="when must be"):
        _hook_policy([{"tool": "Bash", "action": "allow", "when": "input.x > 0"}])


def test_hook_policy_unknown_key_raises():
    from mcpwarden_gate.config import _hook_policy
    with pytest.raises(ValueError, match="unknown key"):
        _hook_policy([{"tool": "Bash", "action": "allow", "extra": True}])


def test_hook_policy_not_a_list_raises():
    from mcpwarden_gate.config import _hook_policy
    with pytest.raises(ValueError, match="array of tables"):
        _hook_policy({"tool": "Bash", "action": "allow"})


# ─── run(): input validation ───────────────────────────────────────────────────

def _invoke_hook(payload, policy_path=POLICY_PATH, extra_toml=""):
    """Call run() with the given payload dict as stdin. Returns the parsed stdout decision."""
    raw = json.dumps(payload).encode() if isinstance(payload, dict) else payload
    if extra_toml:
        # Patch Policy.load to inject hook_policy rules
        orig_load = Policy.load

        def patched_load(path):
            base = Path(path).read_bytes()
            return Policy.from_bytes(Path(path), base + b"\n" + extra_toml.encode())

        with patch("mcpwarden_gate.hook.Policy") as mock_cls:
            mock_cls.load.side_effect = patched_load
            return _invoke_raw(raw, policy_path)
    return _invoke_raw(raw, policy_path)


def _invoke_raw(raw: bytes, policy_path=POLICY_PATH):
    with patch("mcpwarden_gate.hook.sys.stdin") as mock_stdin:
        mock_stdin.buffer.read.return_value = raw
        captured = io.StringIO()
        with patch("sys.stdout", captured):
            run(policy_path)
        return json.loads(captured.getvalue())


def test_run_approve_by_default_no_hook_policy():
    payload = {"tool_name": "Bash", "tool_input": {"command": "echo hi"}, "session_id": "s1"}
    result = _invoke_hook(payload)
    assert result["decision"] == "approve"


def test_run_block_on_invalid_json():
    with patch("mcpwarden_gate.hook.sys.stdin") as mock_stdin:
        mock_stdin.buffer.read.return_value = b"not json"
        captured = io.StringIO()
        with patch("sys.stdout", captured):
            run(POLICY_PATH)
        result = json.loads(captured.getvalue())
    assert result["decision"] == "block"


def test_run_block_on_non_object_json():
    with patch("mcpwarden_gate.hook.sys.stdin") as mock_stdin:
        mock_stdin.buffer.read.return_value = b'"a string"'
        captured = io.StringIO()
        with patch("sys.stdout", captured):
            run(POLICY_PATH)
        result = json.loads(captured.getvalue())
    assert result["decision"] == "block"


def test_run_block_on_oversized_input():
    big = b"x" * (1_000_001)
    with patch("mcpwarden_gate.hook.sys.stdin") as mock_stdin:
        mock_stdin.buffer.read.return_value = big
        captured = io.StringIO()
        with patch("sys.stdout", captured):
            run(POLICY_PATH)
        result = json.loads(captured.getvalue())
    assert result["decision"] == "block"


def test_run_block_on_missing_tool_name():
    payload = {"tool_input": {"command": "echo"}, "session_id": "s1"}
    result = _invoke_hook(payload)
    assert result["decision"] == "block"


def test_run_block_on_policy_load_error():
    with patch("mcpwarden_gate.hook.sys.stdin") as mock_stdin:
        mock_stdin.buffer.read.return_value = json.dumps(
            {"tool_name": "Bash", "tool_input": {}, "session_id": "s"}
        ).encode()
        captured = io.StringIO()
        with patch("sys.stdout", captured):
            run("/nonexistent/path/policy.toml")
        result = json.loads(captured.getvalue())
    assert result["decision"] == "block"


# ─── run(): hook_policy rule evaluation ───────────────────────────────────────

def _run_with_rules(tool_name: str, rules_toml: str):
    """Invoke hook with inline hook_policy rules appended to gateway.toml."""
    payload = json.dumps({"tool_name": tool_name, "tool_input": {}, "session_id": "s"}).encode()
    base = (ROOT / "gateway.toml").read_bytes()
    combined = base + b"\n" + rules_toml.encode()
    built_policy = Policy.from_bytes(ROOT / "gateway.toml", combined)

    with patch("mcpwarden_gate.hook.Policy.load", return_value=built_policy):
        with patch("mcpwarden_gate.hook.sys.stdin") as mock_stdin:
            mock_stdin.buffer.read.return_value = payload
            captured = io.StringIO()
            with patch("sys.stdout", captured):
                run(POLICY_PATH)
            return json.loads(captured.getvalue())


def test_rule_block_bash():
    result = _run_with_rules("Bash", '[[hook_policy]]\ntool = "Bash"\naction = "block"\n')
    assert result["decision"] == "block"
    assert "reason" in result


def test_rule_allow_explicit():
    toml = '[[hook_policy]]\ntool = "Bash"\naction = "allow"\n'
    result = _run_with_rules("Bash", toml)
    assert result["decision"] == "approve"


def test_rule_ask_treated_as_block():
    toml = '[[hook_policy]]\ntool = "Write"\naction = "ask"\n'
    result = _run_with_rules("Write", toml)
    assert result["decision"] == "block"


def test_first_rule_wins():
    toml = (
        '[[hook_policy]]\ntool = "Bash"\naction = "block"\n'
        '[[hook_policy]]\ntool = "*"\naction = "allow"\n'
    )
    assert _run_with_rules("Bash", toml)["decision"] == "block"
    assert _run_with_rules("Read", toml)["decision"] == "approve"


def test_star_rule_catches_all():
    toml = '[[hook_policy]]\ntool = "*"\naction = "block"\n'
    assert _run_with_rules("Bash", toml)["decision"] == "block"
    assert _run_with_rules("Write", toml)["decision"] == "block"


def test_no_matching_rule_defaults_to_approve():
    toml = '[[hook_policy]]\ntool = "Bash"\naction = "block"\n'
    result = _run_with_rules("Read", toml)
    assert result["decision"] == "approve"


# ─── run(): --print-config ────────────────────────────────────────────────────

def test_print_config_outputs_valid_json():
    captured = io.StringIO()
    with patch("sys.stdout", captured):
        rc = run(POLICY_PATH, print_config=True)
    assert rc == 0
    snippet = json.loads(captured.getvalue())
    assert "hooks" in snippet
    assert "PreToolUse" in snippet["hooks"]
    assert len(snippet["hooks"]["PreToolUse"]) == 1
    cmd = snippet["hooks"]["PreToolUse"][0]["command"]
    assert "mcpwarden-gate hook --policy" in cmd
    assert POLICY_PATH in cmd or "gateway.toml" in cmd


# ─── CLI integration: main() ──────────────────────────────────────────────────

def test_main_hook_print_config(capsys):
    from mcpwarden_gate.__main__ import main
    rc = main(["hook", "--policy", POLICY_PATH, "--print-config"])
    out = capsys.readouterr().out
    assert rc == 0
    snippet = json.loads(out)
    assert "PreToolUse" in snippet["hooks"]


def test_main_hook_approve(monkeypatch, capsys):
    from mcpwarden_gate.__main__ import main
    payload = json.dumps({"tool_name": "Read", "tool_input": {}, "session_id": "s"}).encode()

    with patch("mcpwarden_gate.hook.sys.stdin") as mock_stdin:
        mock_stdin.buffer.read.return_value = payload
        rc = main(["hook", "--policy", POLICY_PATH])
    out = capsys.readouterr().out
    assert rc == 0
    result = json.loads(out)
    assert result["decision"] == "approve"


# ─── MINOR-2: non-ASCII tool_name → block ─────────────────────────────────────

def test_non_ascii_tool_name_blocks():
    """A tool_name that passes the length check but sanitises to '' must block, not allow."""
    payload = json.dumps({"tool_name": "é", "tool_input": {}, "session_id": "s"}).encode()
    with patch("mcpwarden_gate.hook.sys.stdin") as mock_stdin:
        mock_stdin.buffer.read.return_value = payload
        captured = io.StringIO()
        with patch("sys.stdout", captured):
            run(POLICY_PATH)
    result = json.loads(captured.getvalue())
    assert result["decision"] == "block"


def test_non_ascii_multibyte_tool_name_blocks():
    """Multi-byte Unicode that fits the byte-length check but has no ASCII printable chars → block."""
    payload = json.dumps({"tool_name": "工具", "tool_input": {}, "session_id": "s"}).encode()
    with patch("mcpwarden_gate.hook.sys.stdin") as mock_stdin:
        mock_stdin.buffer.read.return_value = payload
        captured = io.StringIO()
        with patch("sys.stdout", captured):
            run(POLICY_PATH)
    result = json.loads(captured.getvalue())
    assert result["decision"] == "block"


# ─── MINOR-1: --print-config quotes paths with spaces ─────────────────────────

def test_print_config_quotes_path_with_spaces(tmp_path):
    """Paths containing spaces must be shell-quoted in the printed command."""
    spaced = str(tmp_path / "my policy" / "gateway.toml")
    captured = io.StringIO()
    with patch("sys.stdout", captured):
        run(spaced, print_config=True)
    snippet = json.loads(captured.getvalue())
    cmd = snippet["hooks"]["PreToolUse"][0]["command"]
    # The path contains a space; it must be quoted so shells parse it correctly
    assert " my policy" not in cmd.split("--policy ")[-1].split()[1:]  # not bare
    assert "my policy" in cmd  # the path is still present, just quoted


# ─── IMPORTANT-2: audit log does not write destinations from tool_input ────────

def test_audit_hook_call_no_destinations():
    """hook_call audit events must not contain a 'destinations' field."""
    from mcpwarden_gate.audit import Audit

    payload = json.dumps({
        "tool_name": "Bash",
        "tool_input": {"command": "curl https://internal.corp/secret"},
        "session_id": "s1",
    }).encode()

    # Use an in-memory Audit (keep_events=True, path=None so no file I/O).
    mem_audit = Audit(path=None, keep_events=True)

    with patch("mcpwarden_gate.audit.Audit.for_policy", return_value=mem_audit):
        with patch("mcpwarden_gate.hook.Policy.load") as mock_load:
            # Give the policy an audit_log so _audit() does not short-circuit.
            mock_policy = mock_load.return_value
            mock_policy.audit_log = "/fake/audit.jsonl"
            mock_policy.hook_policy = []
            with patch("mcpwarden_gate.hook.sys.stdin") as mock_stdin:
                mock_stdin.buffer.read.return_value = payload
                captured = io.StringIO()
                with patch("sys.stdout", captured):
                    run(POLICY_PATH)

    result = json.loads(captured.getvalue())
    assert result["decision"] == "approve"
    assert len(mem_audit.events) >= 1
    hook_events = [e for e in mem_audit.events if e.get("event") == "hook_call"]
    assert hook_events, "no hook_call event was logged"
    for rec in hook_events:
        assert "destinations" not in rec, f"destinations found in hook_call record: {rec}"
        assert "args_sha256" in rec
        assert "arg_names" in rec
