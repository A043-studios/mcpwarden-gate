# Frequently Asked Questions

## Installation

**`mcpwarden-ui: command not found` after `pip install mcpwarden-gate`**

The dashboard is a separate package. Install both at once:

```bash
pip install "mcpwarden-gate[ui]"
```

Or separately:

```bash
pip install mcpwarden-gate
pip install mcpwarden-ui
```

---

**`ModuleNotFoundError: No module named 'mcp'`**

Install the MCP runtime (required by the UI's MCP server bridge):

```bash
pip install "mcp>=2" httpx
```

Or just use `pip install "mcpwarden-gate[ui]"` which pulls these in automatically.

---

## First run

**`error: policy file not found: gateway.toml`**

You haven't created a policy file yet. Run:

```bash
mcpwarden-gate init
```

This scans your existing MCP client configs and writes a starter `gateway.toml`.

---

**`error: policy file not found: gateway.toml` after `init`**

`init` writes the file in the current directory. Either:
- Run `mcpwarden-gate run` from the same directory, or
- Use an absolute path: `mcpwarden-gate run --policy /full/path/to/gateway.toml`

---

**`no lock file: nothing was started`**

You have a `gateway.toml` but haven't pinned the servers yet. For each server:

```bash
mcpwarden-gate add myserver --policy gateway.toml
```

Then run again.

---

**Tools are missing / the model says "no tools available"**

1. Check that the server is in the right `[profiles.X]` allowlist in `gateway.toml`.
2. Check that you're passing `--profile X` in the MCP client config.
3. Run `mcpwarden-gate review --policy gateway.toml` — it shows all tools and which profiles include them.

---

**`TOML syntax error in gateway.toml: ...`**

The policy file has invalid TOML. The error includes the line number. Common mistakes:
- Missing quotes around strings with special characters
- Tabs instead of spaces in indentation (TOML allows tabs, but be consistent)
- Double-quoted strings inside double-quoted strings (use `\'` or switch to `"""` multi-line)

Validate your edits before running:

```bash
mcpwarden-gate validate --policy gateway.toml
```

---

## Claude Desktop

**Gateway doesn't appear as a server in Claude Desktop**

1. Use an **absolute** path in `claude_desktop_config.json` — relative paths don't work reliably.
2. Restart Claude Desktop completely after editing the config.
3. Check the config file location:
   - macOS: `~/Library/Application Support/Claude/claude_desktop_config.json`
   - Windows: `%APPDATA%\Claude\claude_desktop_config.json`
   - Linux: `~/.config/Claude/claude_desktop_config.json`
4. Validate the JSON is well-formed (no trailing commas).

---

**`Host check failed` or `421 Misdirected Request` from the dashboard**

The dashboard only accepts connections from `127.0.0.1` / `localhost`. It rejects requests with a foreign `Host` header. This is a security control — do not proxy the dashboard through a reverse proxy unless you need remote access and understand the risks.

---

## Policy / gateway behaviour

**A tool is blocked but I expect it to be allowed**

Run:

```bash
mcpwarden-gate explain --policy gateway.toml --profile myprofile --tool server.toolname
```

This shows the exact decision the gateway would make and which control triggered it.

---

**The dashboard shows `quarantine` events**

A server's tool changed since you last locked it, or it has never been locked. Run:

```bash
mcpwarden-gate review --policy gateway.toml   # see what changed
mcpwarden-gate lock   --policy gateway.toml   # accept and pin the new state
```

---

**`circuit breaker: too many rejections`**

The session exceeded its rejection budget. This is by design — it stops a jailbroken agent from probing tools endlessly. Start a new session in your AI client.

---

## Dashboard

**`the audit log does not exist`**

Point the UI at the right file:

```bash
mcpwarden-ui --policy gateway.toml          # uses audit_log from policy
mcpwarden-ui --log /path/to/audit.jsonl     # explicit path
```

The default audit log path is set in `gateway.toml` under `[gateway] audit_log = "..."`.

---

**Bearer token is regenerated every restart — how do I keep it?**

Pass a fixed token via the environment variable:

```bash
MCPWARDEN_TOKEN=mysecrettoken mcpwarden-ui --policy gateway.toml
```

Or use a named client token: `mcpwarden-gate client add --name myuser --policy gateway.toml`.

---

## Security

**Can I run the gateway over HTTP (not stdio)?**

Yes — `mcpwarden-gate serve --policy gateway.toml --port 8080 --token mytoken`. The HTTP server enforces bearer-token auth and all the same policy controls as the stdio mode. Only bind to `127.0.0.1` unless you need remote access.

---

**Is the audit log tamper-evident?**

Yes. Each event in `audit.jsonl` is linked by a SHA-256 hash chain. Verify it:

```bash
mcpwarden-gate evidence --verify-log --policy gateway.toml
```

Exit 0 = chain intact. Exit 1 = tampering or truncation detected.
