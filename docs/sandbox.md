# B5: Process Sandboxing for MCP Server Subprocesses

mcpwarden-gate can optionally wrap each MCP server subprocess in a platform-level sandbox that restricts what the server process can do _on its own_, independent of what the model asks it to do.

## What the sandbox does

The sandbox adds a second enforcement layer on top of the gateway's policy controls:

- **Filesystem writes** — restricted to the gateway's state directory; the server cannot write to arbitrary paths
- **Network access** — denied; the server cannot make outbound connections independently
- **Process isolation** — the server runs in a constrained environment (namespace on Linux, TinyScheme policy on macOS)

## What the sandbox does NOT guarantee

- **It is best-effort, not a security boundary.** A motivated attacker with native code can escape macOS `sandbox-exec` (it is deprecated as of macOS 15 but still functional). Linux `bwrap` is stronger but not equivalent to a container or VM.
- **DNS and loopback.** Network denial is at the syscall level; a server that already has an open socket before the sandbox is applied may retain it.
- **The model is still the primary control.** The gateway's policy (what tools the model may call, egress rules, etc.) is the primary security layer. The sandbox protects only against server-initiated actions that bypass the gateway's MCP channel.

## How to enable

Add `sandbox = "auto"` or `sandbox = "strict"` to any `[servers.NAME]` section in the policy file:

```toml
[servers.my_server]
command = ["node", "my-mcp-server.js"]
sandbox = "auto"
```

| Value | Behaviour |
|-------|-----------|
| `"none"` (default) | No sandboxing; server starts normally |
| `"auto"` | Try to sandbox; if the sandbox tool is unavailable, log a warning and start the server unsandboxed |
| `"strict"` | Refuse to start the server if the sandbox tool is unavailable or the profile cannot be written |

## Platform requirements

| Platform | Tool | Install |
|----------|------|---------|
| macOS | `sandbox-exec` (built-in) | No install required; ships with macOS |
| Linux | `bwrap` (bubblewrap) | `apt install bubblewrap` / `dnf install bubblewrap` |
| Other | — | Not supported; `"strict"` raises `SandboxError`, `"auto"` warns |

## Known limitations

- **macOS `sandbox-exec` is deprecated** in macOS 15 (Sequoia) and may be removed in a future release. It is still present and functional as of macOS 15.x.
- **Native code can escape the macOS sandbox.** `sandbox-exec` is effective against interpreted scripts and typical MCP servers but is not a hard security boundary against compiled binaries.
- **Profile injection protection.** The state directory path and binary path are validated for printable ASCII without newlines or double-quotes before being embedded in the macOS TinyScheme profile. Paths containing control characters or quotes are rejected with a `SandboxError`.
- **Profile cleanup.** macOS `sandbox-exec` profiles are written to `<state_dir>/sandbox/` and deleted after the process starts. If the gateway crashes before cleanup, stale `.sb` files may accumulate in that directory.

## Security note

Even with sandboxing enabled, the **gateway's policy is the primary control**:

- The gateway enforces which tools the model may call, what data may leave the session, and which recipients are allowed.
- The sandbox adds a second layer specifically for _server-initiated_ actions (file writes, network calls, process spawning) that happen outside the MCP protocol channel.

Use `sandbox = "strict"` in production deployments where you want a hard failure if isolation cannot be guaranteed. Use `sandbox = "auto"` for development or when you want best-effort isolation with graceful degradation.

## Example policy snippet

```toml
[gateway]
audit_log = "audit.jsonl"

[servers.code_runner]
command = ["python3", "-m", "my_code_runner"]
trust = "third_party"
sandbox = "strict"

[servers.local_helper]
command = ["node", "helper.js"]
trust = "internal"
sandbox = "auto"
```
