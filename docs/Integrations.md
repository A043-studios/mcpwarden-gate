# mcpwarden-gate — Integration guides

## Claude Desktop

Edit `claude_desktop_config.json`:

| OS | Path |
|----|------|
| macOS | `~/Library/Application Support/Claude/claude_desktop_config.json` |
| Windows | `%APPDATA%\Claude\claude_desktop_config.json` |
| Linux | `~/.config/Claude/claude_desktop_config.json` |

```json
{
  "mcpServers": {
    "gateway": {
      "command": "mcpwarden-gate",
      "args": ["run", "--policy", "/absolute/path/to/gateway.toml", "--profile", "default"]
    }
  }
}
```

> **Note:** Use an absolute path for `--policy`. Relative paths are resolved from the directory Claude Desktop launches the process, which may not be your project root.

After saving the file, restart Claude Desktop. The gateway will appear as the `gateway` MCP server.

---

## VS Code (MCP extension)

Add to `.vscode/settings.json` in your project, or to your user `settings.json`:

```json
{
  "mcp.servers": {
    "gateway": {
      "command": "mcpwarden-gate",
      "args": ["run", "--policy", "${workspaceFolder}/gateway.toml", "--profile", "default"]
    }
  }
}
```

`${workspaceFolder}` is expanded by VS Code to the absolute path of the open workspace.

---

## Cursor

Add to `.cursor/mcp.json` in your project root (create the file if it does not exist):

```json
{
  "mcpServers": {
    "gateway": {
      "command": "mcpwarden-gate",
      "args": ["run", "--policy", "/absolute/path/to/gateway.toml", "--profile", "default"]
    }
  }
}
```

Or use Cursor's Settings → MCP → Add server UI and fill in:
- **Command:** `mcpwarden-gate`
- **Args:** `run --policy /absolute/path/to/gateway.toml --profile default`

---

## Claude Code (CLI)

Add to your project's `.mcp.json` or the global `~/.config/claude/mcp.json`:

```json
{
  "mcpServers": {
    "gateway": {
      "command": "mcpwarden-gate",
      "args": ["run", "--policy", "/absolute/path/to/gateway.toml", "--profile", "default"]
    }
  }
}
```

Or register the hook so every Claude Code session in a project picks up the gateway automatically:

```bash
mcpwarden-gate hook --policy gateway.toml --print-config
# prints a settings.json snippet — add it to .claude/settings.json
```

---

## Advanced: mcpwarden-mcp (dashboard as MCP server)

`mcpwarden-mcp` exposes the audit log and policy as MCP resources, so an AI client can query session history without opening the browser dashboard.

```bash
pip install "mcpwarden-gate[ui]"
```

Add to your MCP client config alongside the gateway:

```json
{
  "mcpServers": {
    "gateway": {
      "command": "mcpwarden-gate",
      "args": ["run", "--policy", "/path/to/gateway.toml", "--profile", "default"]
    },
    "gateway-audit": {
      "command": "mcpwarden-mcp",
      "args": ["--policy", "/path/to/gateway.toml", "--log", "/path/to/audit.jsonl"]
    }
  }
}
```

This gives your AI client read-only access to audit events, session summaries, and the loaded policy — useful for self-auditing agents.

---

## Using uv (recommended for isolation)

If you manage tools with `uv`:

```bash
uv tool install "mcpwarden-gate[ui]"
```

Then use `uvx mcpwarden-gate` as the command in your client config:

```json
{
  "mcpServers": {
    "gateway": {
      "command": "uvx",
      "args": ["mcpwarden-gate", "run", "--policy", "/path/to/gateway.toml", "--profile", "default"]
    }
  }
}
```
