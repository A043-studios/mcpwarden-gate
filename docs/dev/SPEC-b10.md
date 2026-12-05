# SPEC-b10: Claude Code PreToolUse Hook Integration

## Overview

`mcpwarden-gate hook` is a Claude Code `PreToolUse` hook that runs the same
policy-based decision logic as the gateway, but for Claude's built-in tools
(Bash, Read, Write, Edit, etc.) rather than MCP server tools.

It reads a JSON payload from stdin (Claude Code hook format), evaluates the
`hook_policy` section of the policy file, writes an audit event, and outputs
an approve/block decision as JSON on stdout.

## Command

```
mcpwarden-gate hook --policy POLICY_FILE [--print-config]
```

### Options

- `--policy POLICY_FILE` — path to the gateway.toml policy file (required)
- `--print-config` — instead of running, print a Claude Code `settings.json`
  snippet for registering this hook, then exit 0

### `--print-config` output

```json
{
  "hooks": {
    "PreToolUse": [{"command": "mcpwarden-gate hook --policy /absolute/path/to/policy.toml"}]
  }
}
```

## Stdin (Claude Code hook format)

```json
{
  "tool_name": "Bash",
  "tool_input": {"command": "rm -rf /"},
  "session_id": "<claude-session-id>"
}
```

Fields:
- `tool_name` — the built-in Claude tool being called (string, ≤128 chars)
- `tool_input` — the tool's arguments (object; values are never logged)
- `session_id` — the Claude Code session identifier (string; sanitised before logging)

Unknown or malformed fields are ignored. Input exceeding 1 MB is rejected
(fail-closed → block).

## Stdout (hook response)

Approve:
```json
{"decision": "approve"}
```

Block:
```json
{"decision": "block", "reason": "Blocked by mcpwarden-gate policy"}
```

## Policy integration

### New TOML section: `[[hook_policy]]`

An array of rules; each is an inline table with:

| Field    | Type   | Required | Description |
|----------|--------|----------|-------------|
| `tool`   | string | yes      | Glob pattern for the built-in tool name (`*` matches any) |
| `action` | string | yes      | `"allow"`, `"block"`, or `"ask"` |
| `when`   | string | no       | Condition; Phase 1 supports only `"*"` (always) |

Rules are evaluated in order; the **first match wins**.

If no rule matches, the default action is `"allow"` (backward-compatible).

**Phase 1 restriction**: `when` is optional and must be `"*"` (or absent).
Non-`"*"` values are reserved for future versions and cause a parse error.

### `action` semantics

| Action  | Behaviour |
|---------|-----------|
| `allow` | Approve the tool call (output `{"decision": "approve"}`) |
| `block` | Block the tool call (output `{"decision": "block", ...}`) |
| `ask`   | Phase 1: same as `block` (Approvals Inbox not yet wired to PreToolUse) |

### Example policy addition

```toml
[[hook_policy]]
tool = "Bash"
action = "block"

[[hook_policy]]
tool = "*"
action = "allow"
```

This blocks every Bash call and allows all others.

## Audit log

Every hook invocation writes one `hook_call` event using the standard Audit v2
format (hash chain, same `audit_log` path as the gateway). Fields logged:

| Field        | Value |
|--------------|-------|
| `event`      | `"hook_call"` |
| `tool_name`  | The built-in tool name (sanitised) |
| `decision`   | `"allow"`, `"block"`, or `"ask"` |
| `session_id` | Sanitised Claude session ID (printable ASCII only, ≤128 chars) |
| `arg_names`  | Sorted list of argument key names (no values) |
| `args_sha256`| SHA-256 of `json.dumps(tool_input, sort_keys=True)`, first 16 hex chars |

**Argument values are never written to the log.**

If `audit_log` is not set in the policy, the event is silently skipped (no
error). If writing the event fails, the error is printed to stderr and the
hook still returns its decision (never blocks due to audit failure).

## Fail-closed behaviour

The hook always exits 0 (Claude Code ignores non-zero exits in some versions),
but outputs a block decision in every error path:

| Error | Decision output |
|-------|-----------------|
| Stdin not readable | block |
| Input exceeds 1 MB | block |
| Invalid JSON on stdin | block |
| `tool_name` missing or > 128 chars | block |
| Policy file not found | block |
| Policy parse error | block |

Errors are also printed to stderr so they appear in Claude Code's hook logs.

## Registration

Add to `~/.claude/settings.json` (use `--print-config` to generate the snippet):

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "command": "mcpwarden-gate hook --policy /absolute/path/to/gateway.toml"
      }
    ]
  }
}
```

Claude Code passes the hook payload on stdin and expects the JSON response on
stdout. Claude waits up to 60 seconds; the hook must respond within that window.
