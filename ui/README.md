# mcpwarden-ui

Local dashboard for **mcpwarden-gate** — the MCP security gateway.

Visualise audit logs, edit policy, approve (or deny) tool calls in real time, and query the gateway from within your AI client via `mcpwarden-mcp`.

---

## Install

```bash
pip install "mcpwarden-gate[ui]"
# or separately:
pip install mcpwarden-ui
```

Requires Python 3.11+ and `mcpwarden-gate>=1.1`.

---

## Usage

```bash
# Read-only dashboard (audit log viewer + policy page)
mcpwarden-ui --policy gateway.toml

# With live approval inbox (approval = "inbox" in gateway.toml)
mcpwarden-ui --policy gateway.toml --inbox

# Point at an existing audit log without a policy file
mcpwarden-ui --log audit.jsonl
```

Opens at `http://127.0.0.1:8421` with a one-time bearer-token link printed to stdout. No data leaves your machine.

### Docker

```bash
docker run --rm -p 8421:8421 \
  -v "$PWD/gateway.toml:/policy/gateway.toml:ro" \
  -v "$PWD/audit.jsonl:/logs/audit.jsonl:ro" \
  ghcr.io/a043-studios/mcpwarden-gate:latest \
  mcpwarden-ui --policy /policy/gateway.toml --log /logs/audit.jsonl --host 0.0.0.0
```

---

## Dashboard pages

| Page | Description |
|------|-------------|
| **Overview** | Session counts, call timeline, top tools, egress targets, recent sessions |
| **Live feed** | Real-time stream of every gateway decision |
| **Sessions** | Sortable table of all sessions; click for full timeline |
| **Blocks** | Per-control block counts, tools, and exact reasons |
| **Egress targets** | All destination hosts, with allowlist status |
| **Approvals** | Grant/deny stats per control |
| **Quarantine** | Tools blocked by pinning (changed or unreviewed) |
| **Policy** | Full loaded policy; edit in-browser when started with `--policy` |
| **Inbox** | Live approval requests (requires `--inbox`) |
| **MCP servers** | Catalog of all configured MCP servers with tool annotations |

---

## mcpwarden-mcp — dashboard as MCP server

`mcpwarden-mcp` exposes audit and policy data as MCP resources so your AI client can query session history without opening a browser.

```bash
mcpwarden-mcp --policy gateway.toml --log audit.jsonl
```

Add it alongside the gateway in your client config — see [../docs/Integrations.md](../docs/Integrations.md) for Claude Desktop, VS Code, and Cursor examples.

---

## Rebuilding the frontend (contributors only)

The compiled frontend (`ui/src/mcpwarden_ui/static/`) is committed. Users do **not** need Node.js.

If you edit the frontend source:

```bash
cd ui/frontend
npm ci
npm run build:install   # rebuilds and copies into ../src/mcpwarden_ui/static/
```

---

## Links

- Gateway: [mcpwarden-gate on PyPI](https://pypi.org/project/mcpwarden-gate/)
- Source: [github.com/A043-studios/mcpwarden-gate](https://github.com/A043-studios/mcpwarden-gate)
- Docs: [a043.xyz/mcpwarden](https://www.a043.xyz/mcpwarden)
