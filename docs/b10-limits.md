# B10 Limits: Claude Code PreToolUse Hook

## Scope

The `mcpwarden-gate hook` command applies `hook_policy` rules to Claude's
**built-in tools** only: Bash, Read, Write, Edit, Glob, Grep, WebSearch,
WebFetch, and similar tools that Claude Code itself provides.

**MCP server tools are not covered.** Tools served by external MCP servers
(e.g. `mail.send_email`, `files.read_file`) flow through the gateway
(`mcpwarden-gate run`), not through the hook. The gateway enforces its full
policy on those calls independently.

## Hook-only vs. Gateway

| Aspect | Hook (`hook`) | Gateway (`run`) |
|--------|--------------|-----------------|
| Covers | Built-in Claude tools | MCP server tools |
| Transport | stdin/stdout (Claude Code) | stdio/HTTP (MCP protocol) |
| Egress check | No | Yes |
| Flow control | No | Yes |
| Pinning | No | Yes |
| Least privilege | No | Yes |
| Audit log | Yes (hook_call events) | Yes (full audit v2) |

## No Protection Without Registration

The hook only runs if it is registered in `~/.claude/settings.json` under
`hooks.PreToolUse`. If the hook is not registered, Claude Code will call
built-in tools without any policy check. Use `mcpwarden-gate hook --print-config`
to generate the registration snippet.

## Stdin Timeout

Claude Code waits at most **60 seconds** for the hook to respond. If the hook
takes longer (e.g. due to a slow filesystem or a large policy file), Claude
Code will time out and may allow or block the call depending on its own
timeout policy.

## Phase 1 Limitations

- `when` conditions beyond `"*"` (always) are not yet supported. The parser
  rejects any other value with an error. Future versions will add argument-based
  conditions (e.g. `"input.command contains 'rm'"`).
- `action = "ask"` is treated the same as `"block"` in Phase 1 because the
  Approvals Inbox is not yet wired to the PreToolUse hook.

## Argument Values

Argument values are **never** written to the audit log. Only the SHA-256 hash
of the full argument object and the sorted list of argument key names are
logged. This applies even when `action = "allow"`.

## Policy Reload

The policy file is read once per hook invocation. There is no caching.
If the policy file is unreadable or malformed, the hook fails closed
(outputs `{"decision": "block", ...}`) and logs the error to stderr.

## No Mutual Authentication

The hook trusts that the JSON on stdin was written by Claude Code. Any process
that can write to the hook's stdin can send it arbitrary tool names and inputs.
Deploy the hook in an environment where only Claude Code can invoke it.

## Audit Log Contention

Each hook invocation creates a new `Audit` instance and appends to the same
audit log file as the gateway (when `audit_log` is set in the policy). The
audit module uses `O_APPEND` with a per-write truncation fallback to handle
concurrent writers safely. Under very high concurrency (many simultaneous hook
calls), there is a small risk of log entries being written out of sequence,
though the hash chain will still detect any tampering.
