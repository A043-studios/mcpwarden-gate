# MCP Server Marketplace

The marketplace is a curated library of pre-verified `mcp.lock.json` lock files and matching `gateway.toml` snippets for well-known public MCP servers.

## Using a marketplace entry

1. Open the **MCP Marketplace** page in the dashboard (`#/marketplace`).
2. Find the server you want. Each card shows the package, version, tool count, and risk level.
3. Click **Copy lock file** to copy the `mcp.lock.json` JSON to your clipboard.
4. Paste it into (or merge it with) your project's `mcp.lock.json`.
5. Click **Copy snippet** to copy the `gateway-snippet.toml` block.
6. Paste the snippet into your `gateway.toml` and fill in any placeholder values (marked `REPLACE_ME`).

## File layout

Each entry lives under `marketplace/<server-name>/`:

```
marketplace/
  filesystem/
    mcp.lock.json        # pinned lock file for this server
    gateway-snippet.toml # [servers.<name>] block for gateway.toml
    README.md            # description, install command, risk notes
  github/
    ...
  index.json             # machine-readable index of all entries
```

### `mcp.lock.json` format

```json
{
  "version": 1,
  "servers": {
    "<server-name>": {
      "command": ["npx", "-y", "@modelcontextprotocol/server-<name>@<version>"],
      "tools": ["tool1", "tool2"],
      "hash": "sha256:<hex>"
    }
  }
}
```

The `hash` field is `sha256(json.dumps(sorted(tools_list)).encode()).hexdigest()` — a stable fingerprint of the tool set at the pinned version.

### `gateway-snippet.toml` format

A ready-to-paste `[servers.<name>]` block with:
- `command` — the launch command
- `trust` — `"internal"` for local servers, `"third_party"` for public npm packages
- `env` — environment variable placeholders (replace before use)
- Per-tool `effect` and `labels` entries

## Adding a new server entry

1. Create `marketplace/<server-name>/` with the three files above.
2. Run the server locally with `npx -y <package>@<version>` and collect its tool list from the MCP `tools/list` response.
3. Compute the hash:
   ```python
   import hashlib, json
   tools = sorted(["tool1", "tool2", ...])
   h = hashlib.sha256(json.dumps(tools).encode()).hexdigest()
   print(f"sha256:{h}")
   ```
4. Fill in `mcp.lock.json` with the tool list and hash.
5. Assign an appropriate `risk` level:
   - **low** — read-only tools, no external state changes
   - **medium** — local state changes (filesystem writes, local DB)
   - **high** — external communication, remote state changes, arbitrary code execution
6. Add an entry to `marketplace/index.json`.
7. The dashboard picks up the new entry automatically on the next build.

## Verifying a lock file manually

To confirm a marketplace lock file matches the actual server:

```bash
# 1. Start the server and list its tools
npx -y @modelcontextprotocol/server-<name>@<version> &
# ... call tools/list via MCP protocol or use: mcpwarden-gate --list-tools

# 2. Recompute the hash from the response
python3 - <<'EOF'
import hashlib, json, sys
tools = sorted(sys.argv[1:])
h = hashlib.sha256(json.dumps(tools).encode()).hexdigest()
print(f"sha256:{h}")
EOF tool1 tool2 tool3

# 3. Compare against the hash in marketplace/<name>/mcp.lock.json
```

If the hashes match, the lock file is consistent with the published package at that version. If they differ, the tool set has changed and the lock file needs updating.
