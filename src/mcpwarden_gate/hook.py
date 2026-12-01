"""Claude Code PreToolUse hook (B10).

Registered in ~/.claude/settings.json as a PreToolUse hook. Reads the Claude
Code hook JSON payload from stdin, evaluates the ``hook_policy`` section of
the policy file, writes an audit event, and prints an approve/block decision
on stdout.

Usage:
    mcpwarden-gate hook --policy POLICY_FILE
    mcpwarden-gate hook --policy POLICY_FILE --print-config
"""

from __future__ import annotations

import json
import shlex
import sys
from pathlib import Path

from .config import Policy

MAX_INPUT_BYTES = 1_000_000   # 1 MB — reject oversized payloads fail-closed
MAX_TOOL_NAME_LEN = 128
MAX_SESSION_ID_LEN = 128

_APPROVE = json.dumps({"decision": "approve"})
_BLOCK = json.dumps({"decision": "block", "reason": "Blocked by mcpwarden-gate policy"})


def _block_reason(detail: str) -> str:
    return json.dumps({"decision": "block", "reason": f"Blocked by mcpwarden-gate policy ({detail})"})


def _safe_session_id(raw) -> str:
    """Sanitise a session_id: printable ASCII only, capped at MAX_SESSION_ID_LEN."""
    if not isinstance(raw, str):
        return ""
    cleaned = "".join(c for c in raw if c.isprintable() and ord(c) < 128)
    return cleaned[:MAX_SESSION_ID_LEN]


def _safe_tool_name(raw) -> str:
    """Sanitise a tool_name for logging: printable ASCII only, capped."""
    if not isinstance(raw, str):
        return ""
    cleaned = "".join(c for c in raw if c.isprintable() and ord(c) < 128)
    return cleaned[:MAX_TOOL_NAME_LEN]


def _match_glob(pattern: str, text: str) -> bool:
    """Glob match where ``*`` matches everything. Pattern is compared literally otherwise."""
    if pattern == "*":
        return True
    if "*" not in pattern:
        return pattern == text
    # Only simple leading/trailing/interior * globs needed here
    import re
    regex = re.escape(pattern).replace(r"\*", ".*")
    return bool(re.fullmatch(regex, text))


def _find_rule(hook_policy, tool_name: str):
    """Return the first matching HookRule or None."""
    for rule in hook_policy:
        if _match_glob(rule.tool, tool_name):
            return rule
    return None


def _audit(policy, tool_name: str, action: str, session_id: str, tool_input: dict) -> None:
    """Write a hook_call event to the audit log. Never raises (errors go to stderr)."""
    if not policy.audit_log:
        return
    try:
        from .audit import Audit, audit_name, args_digest
        audit = Audit.for_policy(policy)
        # Compute arg_names and args_sha256 here; do NOT pass args= to avoid
        # destinations() extracting host values from tool_input into the log.
        safe_input = tool_input if isinstance(tool_input, dict) else {}
        audit.log(
            "hook_call",
            tool_name=tool_name,
            decision=action,
            session_id=session_id,
            arg_names=sorted(audit_name(n) for n in safe_input),
            args_sha256=args_digest(safe_input),
        )
    except Exception as exc:
        print(f"[mcpwarden-gate hook] audit error: {exc}", file=sys.stderr)


def _print_config_snippet(policy_path: str) -> None:
    abs_path = str(Path(policy_path).resolve())
    snippet = {
        "hooks": {
            "PreToolUse": [{"command": f"mcpwarden-gate hook --policy {shlex.quote(abs_path)}"}]
        }
    }
    print(json.dumps(snippet, indent=2))


def run(policy_path: str, print_config: bool = False) -> int:
    """Entry point for ``mcpwarden-gate hook``. Always returns 0 (Claude ignores non-zero exits)."""
    if print_config:
        _print_config_snippet(policy_path)
        return 0

    # --- Read stdin ---
    try:
        raw = sys.stdin.buffer.read(MAX_INPUT_BYTES + 1)
    except Exception as exc:
        print(f"[mcpwarden-gate hook] cannot read stdin: {exc}", file=sys.stderr)
        print(_block_reason("stdin not readable"))
        return 0

    if len(raw) > MAX_INPUT_BYTES:
        print("[mcpwarden-gate hook] input exceeds 1 MB limit", file=sys.stderr)
        print(_block_reason("input too large"))
        return 0

    # --- Parse JSON ---
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        print(f"[mcpwarden-gate hook] invalid JSON: {exc}", file=sys.stderr)
        print(_block_reason("invalid JSON input"))
        return 0

    if not isinstance(payload, dict):
        print("[mcpwarden-gate hook] input is not a JSON object", file=sys.stderr)
        print(_block_reason("input not a JSON object"))
        return 0

    # --- Extract fields ---
    tool_name_raw = payload.get("tool_name", "")
    if not isinstance(tool_name_raw, str) or not tool_name_raw or len(tool_name_raw) > MAX_TOOL_NAME_LEN:
        print("[mcpwarden-gate hook] tool_name missing or too long", file=sys.stderr)
        print(_block_reason("tool_name missing or too long"))
        return 0

    tool_name = _safe_tool_name(tool_name_raw)
    if not tool_name:
        print("[mcpwarden-gate hook] tool_name contains no valid ASCII characters", file=sys.stderr)
        print(_block_reason("invalid_tool_name"))
        return 0
    tool_input = payload.get("tool_input") or {}
    if not isinstance(tool_input, dict):
        tool_input = {}
    session_id = _safe_session_id(payload.get("session_id", ""))

    # --- Load policy ---
    try:
        policy = Policy.load(policy_path)
    except Exception as exc:
        print(f"[mcpwarden-gate hook] cannot load policy {policy_path!r}: {exc}", file=sys.stderr)
        # Still try to audit if possible, but fail-closed
        print(_block_reason("policy load error"))
        return 0

    # --- Evaluate hook_policy ---
    rule = _find_rule(policy.hook_policy, tool_name)
    action = rule.action if rule is not None else "allow"

    # --- Audit ---
    _audit(policy, tool_name, action, session_id, tool_input)

    # --- Output decision ---
    if action in ("block", "ask"):
        # Phase 1: ask = block (Approvals Inbox not yet wired to PreToolUse)
        print(_BLOCK)
    else:
        print(_APPROVE)

    return 0
