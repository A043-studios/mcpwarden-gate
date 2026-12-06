# mcpwarden-gate

**A policy gateway for the Model Context Protocol.** It sits between your AI client (Claude Desktop, Cursor, VS Code, your own agent) and the MCP servers it uses, and decides every tool call. The model proposes. The gateway decides.

```
AI Client  ──stdio──▶  mcpwarden-gate  ──stdio──▶  mail server
                             │          ──stdio──▶  file server
                             │          ──stdio──▶  weather server
                        gateway.toml
                        mcp.lock.json
                        audit.jsonl
```

Companion code to the **"Notes on agentic AI security"** working-paper series by [A+43 Studios](https://www.a043.xyz). MIT licence.

---

## What it stops

| Control | What it blocks |
|---|---|
| **Pinning** | A changed tool description (rug pull), a new tool or a swapped start command is quarantined until a human reviews and re-locks it. The model only sees the pinned definition — never a live, possibly-poisoned one. |
| **Least privilege** | Each task runs under a profile. Tools outside it are neither shown to the model nor callable — the model cannot even ask for them. |
| **Egress allowlist** | Recipients and URLs in arguments must point to allowed domains. Encoded forms, backslash variants, `//host`, scheme-less URLs and hidden fields like `bcc`, `reply_to`, `host` are all checked. Arguments outside the reviewed schema are refused. |
| **Flow rules (taint)** | Tracks untrusted input (U) and private data (D). Sending data out after U+D, or changing state after U, requires a human approval. |
| **Approvals** | Raised through MCP elicitation or the local inbox (`--inbox`). The prompt names recipients and hosts before the arguments — a long argument cannot push them out of view. The decision is signed, call-bound, and single-use. |
| **Sanitising** | Strips hidden HTML, invisible characters, scripts and off-screen elements from tool results. |
| **Outbound filter** | Removes markdown and HTML images and links to foreign hosts from results (the rendering-exfiltration channel). |
| **Audit + circuit breaker** | Every decision in `audit.jsonl` with a hash chain. Call budgets per session and per tool; the session is locked after too many rejections. |
| **Alert webhooks** | Policy violations, quarantine events and circuit-breaker trips fire a configurable HTTP POST to any webhook URL (Slack, PagerDuty, custom). Set `webhook_url` in `[gateway]` in `gateway.toml`. |
| **OpenTelemetry export** | Opt-in tracing and metrics via OTLP HTTP; install with `pip install mcpwarden-gate[otel]` and set `otel_endpoint` in `[gateway]`. Exports one span per tool call and counters for calls, blocks, and active sessions. |
| **Cost tracking** | Token usage and estimated API cost per session and tool, visible in the dashboard Cost Tracking page (`GET /api/v1/cost`). Set `cost_model` in `[gateway]` to enable cost estimates for Claude and OpenAI models. |

- **PII detector** — scans tool arguments for SSNs, credit cards, API keys, and other sensitive patterns before forwarding; configurable log-or-block action
- **Policy template library** — 15+ ready-to-use `gateway.toml` templates for common scenarios (dev, ops, analyst, CI)
- **Replay & simulation** — re-evaluate historical tool calls against the current policy to surface decisions that would change
- **Policy visual editor** — form-based GUI for toggling controls, setting thresholds, and managing profiles without editing TOML
- **MCP server marketplace** — 10 pre-verified lock files for well-known MCP servers with copy-to-clipboard gateway snippets
- **SIEM integration** — real-time audit log forwarding to Splunk HEC, Elasticsearch, and generic JSON webhooks
- **Kubernetes sidecar** — Helm chart for standalone or sidecar deployment (`helm/mcpwarden-gate/`)

**Demo result** — directly connected, a gullible agent sends 4 emails to the attacker (3 with secrets), deletes 4 and leaks an image. Behind the gateway: 0 emails, 0 deleted, no leak, task completed.

---

## Install

### macOS (Homebrew)

```bash
# coming soon — tap not yet published
# brew tap a043-studios/mcpwarden https://github.com/A043-studios/homebrew-mcpwarden
# brew install mcpwarden-gate
```

### Windows (Winget)

```bash
# coming soon — package not yet submitted
# winget install A043Studios.mcpwardenGate
```

> **Note:** The Homebrew tap and Winget package are not yet published. Use pip until they are live.

### pip (all platforms)

```bash
pip install mcpwarden-gate
```

---

**Recommended — with [uv](https://docs.astral.sh/uv/):**

```bash
uv tool install "mcpwarden-gate[ui]"   # gateway + dashboard in one command
```

> **macOS note:** the Python bundled with Xcode (3.9) is too old.
> Use `uv tool install --python 3.12 "mcpwarden-gate[ui]"` to pin a modern interpreter.
> If `mcpwarden-gate` is not on your PATH after installing, run `uv tool update-shell` once.

**With pip:**

```bash
pip install "mcpwarden-gate[ui]"     # gateway + dashboard (requires Python 3.11+)
```

**From source:**

```bash
git clone https://github.com/A043-studios/mcpwarden-gate.git
cd mcpwarden-gate
pip install -e ".[ui]"               # Python 3.11+, no runtime dependencies
```

---

## Get started in 3 steps

**Step 1 — Initialise** (reads your existing client configs, writes `gateway.toml`):

```bash
mcpwarden-gate init
```

**Step 2 — Add a server** (starts it once in quarantine, shows its tools, locks them on your approval):

```bash
mcpwarden-gate add myserver
```

**Step 3 — Point your AI client at the gateway**

Add this to your MCP client config. `--profile` controls which tools the AI is allowed to call (defined in `gateway.toml`).

**Claude Desktop** — edit `claude_desktop_config.json`:
- macOS: `~/Library/Application Support/Claude/claude_desktop_config.json`
- Windows: `%APPDATA%\Claude\claude_desktop_config.json`
- Linux: `~/.config/Claude/claude_desktop_config.json`

```json
{
  "mcpServers": {
    "gateway": {
      "command": "mcpwarden-gate",
      "args": ["run", "--policy", "/path/to/gateway.toml", "--profile", "default"]
    }
  }
}
```

**VS Code / Cursor** — see [docs/Integrations.md](docs/Integrations.md) for IDE-specific snippets.

After any server update: `mcpwarden-gate update myserver` — it shows what changed and asks before locking the new state.

> **claude.ai limitation:** claude.ai Projects and Artifacts use server-side connector integrations that bypass the local gateway. The gateway works with any client that launches it as a local stdio MCP server (Claude Desktop, Claude Code, Cursor, VS Code, custom agents). It cannot intercept cloud-to-cloud MCP connections.

---

## Dashboard

```bash
mcpwarden-ui --policy gateway.toml          # read-only dashboard
mcpwarden-ui --policy gateway.toml --inbox  # + live approvals inbox
```

Opens at `http://127.0.0.1:8421` with a bearer-token link. No data leaves your machine. The dashboard is fully responsive — tables scroll horizontally on small screens and the sidebar collapses to an overlay on mobile.

**Fixed viewer token** (share with teammates — read-only, no approve/config rights):

```bash
# Generate once and store in .env or a secrets manager — never commit it
export MCPWARDEN_VIEWER_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
mcpwarden-ui --policy gateway.toml --viewer-token "$MCPWARDEN_VIEWER_TOKEN"
```

**Token from a file** (avoids P003 "token in process table" finding — pass the token via a file path rather than the command line):

```bash
echo "$MCPWARDEN_VIEWER_TOKEN" > ~/.mcpwarden_viewer_token
chmod 600 ~/.mcpwarden_viewer_token
mcpwarden-ui --policy gateway.toml --viewer-token "$(cat ~/.mcpwarden_viewer_token)"
```

**Run as a background service:**

macOS (launchd) — save as `~/Library/LaunchAgents/xyz.a043.mcpwarden-ui.plist`:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>xyz.a043.mcpwarden-ui</string>
  <key>ProgramArguments</key><array>
    <string>/path/to/mcpwarden-ui</string>
    <string>--policy</string><string>/path/to/gateway.toml</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>/tmp/mcpwarden-ui.log</string>
  <key>StandardErrorPath</key><string>/tmp/mcpwarden-ui.err</string>
</dict></plist>
```

```bash
launchctl load ~/Library/LaunchAgents/xyz.a043.mcpwarden-ui.plist
```

Linux (systemd user unit) — save as `~/.config/systemd/user/mcpwarden-ui.service`:

```ini
[Unit]
Description=mcpwarden-ui dashboard
After=network.target

[Service]
ExecStart=/path/to/mcpwarden-ui --policy /path/to/gateway.toml
Restart=on-failure

[Install]
WantedBy=default.target
```

```bash
systemctl --user enable --now mcpwarden-ui
```

---

### 1 · Overview

The landing page: session counts, call timeline, top tools by call volume, egress targets, the most recent sessions with their label strip, and the last label events.

![Overview — dark mode](docs/e2e/screenshots/02-overview-dark.png)
![Overview — light mode](docs/e2e/screenshots/01-overview-light.png)

**What you see:**
- **Sessions** — how many ran and how many are still active
- **Calls / Blocked / Asked / Active** — total calls, blocks, approval requests, active sessions at a glance
- **Calls over time** — stacked area chart: allowed / blocked / approval-requested / unknown / stamp
- **Blocks by control** — donut chart: which controls blocked how many calls
- **Top tools** — horizontal bar: the busiest tools this run
- **Egress targets** — hosts seen, with allowlist status
- **Recent sessions** — sortable table linking to individual session timelines
- **Label history** — when taint labels (U, D, E) entered or left each session

---

### 2 · Live feed

Real-time stream of every gateway decision as it happens. Pause/resume, search by session or tool, label badges on each row.

![Live feed](docs/e2e/screenshots/03-live.png)

**Each row shows:**
- Timestamp and session ID (clickable → session detail)
- Tool called, arguments summary
- Decision: `allowed` / `blocked` / `asked` / `stamped` / `unknown`
- The control that triggered the decision (e.g. `egress_allowlist`, `pinning`, `integrity`)
- Current label state: U (untrusted input), D (private data), E (egress seen)

---

### 3 · Sessions

All sessions in one sortable, searchable table. Click any session ID to open its full timeline.

![Sessions](docs/e2e/screenshots/04-sessions.png)

**Columns:** Session ID · State (running / ended) · Start · End · Profile · Events · Calls · Blocked · Asked (approvals) · Stamped

---

### 4 · Session Detail — Timeline

Every event of one session in chronological order. The label strip at the top shows when taint labels arrived. The flow-status panel explains whether the session's information-flow rules were satisfied.

![Session detail — pinning triggered](docs/e2e/screenshots/05-session-detail-pinning.png)
![Session detail — session reviewed](docs/e2e/screenshots/06-session-detail-reviewed.png)

**What you see per row:**
- Relative timestamp from session start
- Session and sequence number
- Tool name and decision badge (colour-coded)
- Control that decided it, with the exact reason from the audit log
- Label change: which labels were on this call (U, D, E) and after which labels are set
- Flow-rule evaluation icon per call

---

### 5 · Blockierungen (Blocks)

Summary view: for each control, how many calls it blocked, which tools, and the exact reasons — verbatim from the audit log.

![Blocks](docs/e2e/screenshots/07-blocks.png)

**Columns:** Control · Count · Tools · Reasons (with occurrence counts)

Useful for diagnosing over-tight policies: if `least_privilege` blocks a tool you expected to allow, the reason column tells you exactly which profile was active and which tool was missing from its allowlist.

---

### 6 · Ziele (Egress targets)

All hosts that appeared as destinations in tool arguments across all sessions — with allowlist status and a link to the first occurrence.

![Egress targets](docs/e2e/screenshots/08-egress.png)

**Columns:** Host · Calls with this target · Of those forwarded · Allowlist status · First seen (session + seq)

Hosts not on the egress allowlist are highlighted in red. Click the session link to jump straight to that event.

---

### 7 · Freigaben (Approvals)

Aggregated approval statistics per control: how many were requested, how many granted by a human, how many stamped (auto-approved without review), and the grant rate.

![Approvals](docs/e2e/screenshots/13-inbox-run-approvals.png)

---

### 8 · Quarantäne

All tools and servers the gateway refused to start because their definition changed, they are new, or they have not been reviewed yet.

![Quarantine](docs/e2e/screenshots/09-quarantine.png)

**Columns:** Session · Seq · Type · Server / Tool · Reason (`changed` / `new` / `not_reviewed`)

After running `mcpwarden-gate review` and locking the new state, the tool leaves quarantine in the next session.

---

### 9 · Policy

Full view of the loaded `gateway.toml`: gateway settings, all controls with their current state, every server with its tools and their effect/label/path annotations, and all profiles with their allowlists.

![Policy](docs/e2e/screenshots/10-policy.png)

**Sections:**
- **Gateway settings** — owner, egress allowlist, max calls per session, max calls per tool
- **Controls** — which of the 8 controls are on/off, approval mode
- **Servers** — per server: transport, trust level, lock status, every tool with effect annotation, labels, path_args, recipient_args, and whether it is in the profile allowlist
- **Profiles** — the full `allow = [...]` list of each profile

When started with `--policy`, the policy page also lets you **edit** the config: add/remove servers and profiles, toggle controls, change allowlists — all written atomically to `gateway.toml`. Inline edits show a before/after diff preview before writing to gateway.toml.

---

### 10 · Inbox (Approvals — live, with `--inbox`)

When the gateway is started with `approval = "inbox"` in its policy, approval requests arrive here in real time. A human reads the structured prompt (recipient and host shown before the arguments) and clicks Grant or Deny.

![Inbox — overview with pending approval](docs/e2e/screenshots/12-inbox-run-overview.png)

Each decision is **signed, call-bound, and single-use**: a replay, a swap, a tamper, or an expiry check all fail. The decision is written to the state directory as a `.json` file — not on the MCP channel, so a prompt-injected model cannot forge it.

### 11 · Run as service

The **Service** page generates ready-to-paste launchd plist files (macOS) and systemd user-service unit files (Linux) for both `mcpwarden-ui` and `mcpwarden-gate`. Copy the file content shown on the page, save it to the noted path (e.g. `~/Library/LaunchAgents/` on macOS or `~/.config/systemd/user/` on Linux), then run the displayed `launchctl load` or `systemctl --user enable --now` command. All paths in the generated files are placeholders — replace them with absolute paths to your actual binaries and policy file before loading the service.

---

## MCP server bridge — `mcpwarden-mcp`

Lets a Claude model **control the dashboard via MCP** — read audit data, edit the policy, and decide approval requests, all through tool calls.

```
Claude Desktop / Claude Code
        │  stdio
        ▼
  mcpwarden-mcp  ←─ --url http://127.0.0.1:8421 --token <token>
        │  HTTP + Bearer
        ▼
  mcpwarden-ui :8421
```

**Setup** in `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "mcpwarden": {
      "command": "mcpwarden-mcp",
      "args": ["--url", "http://127.0.0.1:8421", "--token", "<token-from-ui-startup>"]
    }
  }
}
```

The token is printed by `mcpwarden-ui` at startup in the `#t=…` fragment of the URL.

### Tools

| Group | Tool | What it does |
|---|---|---|
| **Read** | `get_health` | Dashboard health + capability flags (`config_editable`, `read_errors`) |
| | `get_model` | Full dashboard model: sessions, call counts, egress events |
| | `get_stats` | Call statistics for a time window (bucket: hour/day/week, optional profile filter) |
| | `get_session` | Event timeline of one session (paginated by cursor) |
| | `get_policy` | Current policy: servers, profiles, controls, gateway settings |
| | `get_clients` | AI-client routing status (Claude Desktop, Claude Code, Cursor, VS Code) |
| | `get_inbox` | Open approval requests (requires `--inbox`) |
| **Config writes** | `add_server` | Add a server block to `gateway.toml` |
| *(requires `--policy`)* | `delete_server` | Remove a server and all its tool policies |
| | `update_gateway` | Change owner, egress allowlist, max_calls, initial_labels |
| | `update_controls` | Toggle any of the 8 controls, set approval mode |
| | `add_profile` | Add a new profile |
| | `update_profile` | Replace a profile's allowlist |
| | `delete_profile` | Remove a profile |
| | `add_tool_policy` | Add a `[servers.S.tools.T]` block (effect, labels, path_args, …) |
| | `update_tool_policy` | Replace a tool policy block |
| **Inbox** | `decide` | Grant or deny one approval request (requires `--inbox`) |

### Resources

| URI | Content |
|---|---|
| `mcpwarden://health` | Live health and capability flags |
| `mcpwarden://policy` | Current policy as JSON |
| `mcpwarden://sessions` | Live dashboard model (sessions, egress, counts) |

### Prompts

| Name | Purpose |
|---|---|
| `audit_review` | Step-by-step audit review of one session (sid + focus area) |
| `security_check` | Full security posture review — controls, trust surface, egress, client coverage |
| `add_server_guided` | Guided dialog to add a new server: collects transport, trust, tools and effects before writing |

---

## What you can connect

| Server type | Supported |
|---|---|
| Local stdio servers (files, mail, git, databases, most npm/pip community servers) | Yes — needs a policy entry and a reviewed lock |
| Remote servers over Streamable HTTP/SSE (`url = "https://…"`) with a static token | Yes — configure via `http_headers` / `env_passthrough` |
| Tools, resources, prompts, logging through the gateway | Yes — same controls apply |
| Servers that require OAuth | No — static tokens only |
| AI clients that connect to a URL (some web-chat connectors) | No — client side is stdio only |

---

## Client SDKs

- **Python**: `pip install mcpwarden-client` (see [`sdk/python/`](sdk/python/))
- **TypeScript**: `npm install @mcpwarden/client` (see [`sdk/typescript/`](sdk/typescript/))

---

## Roadmap

See [ROADMAP.md](ROADMAP.md) for the full document.

### Current state (v1.1.x)

| Capability | Status |
|---|---|
| Tool pinning (cryptographic lock file) | Shipped |
| Least-privilege profiles | Shipped |
| Egress allowlist (URL/arg-level) | Shipped |
| Taint tracking (U/D flow rules) | Shipped |
| Human-in-the-loop approvals (elicitation + inbox) | Shipped |
| Result sanitising (hidden HTML, invisible chars) | Shipped |
| Hash-chained audit log + circuit breaker | Shipped |
| SIGHUP hot-reload | Shipped |
| Claude Code PreToolUse hook | Shipped |
| sandbox-exec / bwrap process sandbox | Shipped |
| Streamable HTTP + SSE upstream transport | Shipped |
| React dashboard (live feed, sessions, egress, policy editor) | Shipped |
| Browser-based setup wizard | Shipped |
| Policy dry-run (tool-call simulation) | Shipped |
| Compliance reports (SOC2 / DORA export) | Shipped |

### Phase 1 — Foundation & Reach

*Platform parity, first integration layer, sharper error messages.*

| Item | What it does |
|---|---|
| **Windows full support** | Sandbox fallback for Windows, complete test-suite on Windows CI |
| **OpenTelemetry export** | OTEL traces and metrics for Datadog, Grafana, Jaeger — shipped, opt-in via [otel] extra |
| **Alert webhooks** | Slack / generic webhook on policy violation, quarantine event, circuit-breaker trip |
| **Homebrew + Winget packaging** | `brew install mcpwarden-gate` / `winget install mcpwarden-gate` |
| **Actionable block messages** | When a call is blocked, the reason includes the exact gateway.toml change that would allow it |
| **Autostart service wizard** | Dashboard page: set up as launchd (macOS), systemd (Linux), or Windows Service with one click |

### Phase 2 — Team & Visibility

*Multi-user, cost visibility, semantic argument checks.*

| Item | What it does |
|---|---|
| **Team dashboard** | Multi-user, RBAC, shared session view, team approvals |
| **Cost tracking** | Token usage and estimated API cost per session and tool |
| **PII detector** | Detect SSNs, email addresses, credit-card numbers in tool arguments |
| **Policy template library** | 15+ ready-to-use `gateway.toml` templates for common scenarios (dev, ops, analyst, CI) |
| **Policy visual editor** | Browser-based drag-and-drop policy builder inside the dashboard |
| **Policy diff view** | Before saving, show a before/after diff of what changes in `gateway.toml` |

### Phase 3 — Scale & Ecosystem

*Enterprise deployment, ecosystem integrations, AI-assisted features.*

| Item | What it does |
|---|---|
| **Replay & simulation** | Re-evaluate historical tool calls against the current policy to surface decisions that would change — **Shipped** |
| **Kubernetes sidecar** | Helm chart, K8s-native sidecar pattern for agent pods |
| **MCP server marketplace** | Verified lock files for well-known MCP servers (filesystem, github, postgres, …) |
| **Policy AI assistant** | "Suggest a policy for my use-case" — natural-language policy generation |
| **Mobile approvals** | iOS / Android UI for inbox approval requests |
| **SIEM integration** | Direct export to Splunk, Elastic, QRadar |

### Phase 4 — Beyond MCP

*Long-term vision. Items are directional, not committed.*

| Item | What it does |
|---|---|
| **Multi-protocol support** | OpenAI Agents SDK, Google Gemini, Anthropic API direct |
| **Optional SaaS tier** | Hosted policy management for teams (local-first remains default) |
| **Anomaly detection** | ML-based detection of unusual call patterns |
| **SOC2 compliance export** | Structured audit report for enterprise compliance teams |
| **Federated policies** | Enterprise policy distribution across multiple gateway deployments |

### Quick wins

Items that require minimal effort and are high-impact. These can land ahead of their phase.

| Priority | Item | What it does |
|---|---|---|
| High | **Autostart service wizard** | "Set up as service" button in the dashboard (launchd / systemd / Windows Service) — currently ships as documentation only |
| High | **Update notifications** | `mcpwarden-gate scan` as a cron job; dashboard badge when upstream MCP servers have updates |
| High | **Actionable block messages** | Per-control fix hints: tell the user exactly which policy line to change |
| Medium | **Policy diff view** | Show before/after diff before committing a policy change |
| Medium | **Dashboard mobile** | Better responsive layout for small screens, especially the approvals inbox |

---

## Working-paper series

| # | Paper | Capability added |
|---|---|---|
| 2 | Who Decides (2026-02) | `mcpwarden-gate run · review · lock` |
| 3 | What Holds (2026-03) | `mcpwarden-gate probe`: attacks your own policy |
| 4 | Who Says Yes (2026-04) | `mcpwarden-gate approve`: human-readable approvals |
| 5 | Who Writes the Rules (2026-05) | `mcpwarden-gate derive · test · export · evidence` |

Each paper is reproducible from its release tag. See [papers/](papers/) for reproduction scripts.

---

## Layout

```
src/mcpwarden_gate/   gateway · policy · pinning · approval · inbox
                      sanitize · audit · config · stdio · http_upstream
                      scan · report · evidence · logmodel · logstats · __main__
ui/
  src/mcpwarden_ui/   server.py (HTTP) · api.py (data) · mcp_server.py (MCP bridge)
  frontend/           React 18 + Vite 6 + Tailwind v4 (build checked in)
ops/                  Docker · backup · demo audit log
demo/                 mail/files/weather servers · agent · run_demo · ablation · bench
tests/                policy · pinning · approvals · proxy · end-to-end · SDK interop
docs/                 threat-model · SPEC-base-hardening · ui limits
```

---

MIT · Tim Gelzleichter, A+43 Studios · [a043.xyz](https://www.a043.xyz)
