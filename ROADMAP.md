# mcpwarden-gate — Roadmap

This document summarises the planned development path for mcpwarden-gate and mcpwarden-ui.
Items within a phase are ordered by priority; phases are ordered by dependency, not by calendar.
Dates are intentionally omitted — the working-paper series sets the actual release cadence.

---

## Current state (v1.1.x)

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

---

## Phase 1 — Foundation & Reach

*Platform parity, first integration layer, sharper error messages.*

| Item | What it does |
|---|---|
| **Windows full support** | Sandbox fallback for Windows, complete test-suite on Windows CI |
| **OpenTelemetry export** | OTEL traces and metrics for Datadog, Grafana, Jaeger — shipped, install mcpwarden-gate[otel] |
| **Alert webhooks** | Slack / generic webhook on policy violation, quarantine event, circuit-breaker trip |
| **Homebrew + Winget packaging** | `brew install mcpwarden-gate` / `winget install mcpwarden-gate` |
| **Actionable block messages** | When a call is blocked, the reason includes the exact gateway.toml change that would allow it |
| **Autostart service wizard** | Dashboard page: set up as launchd (macOS), systemd (Linux), or Windows Service with one click |

---

## Phase 2 — Team & Visibility

*Multi-user, cost visibility, semantic argument checks.*

| Item | What it does |
|---|---|
| **Team dashboard** | Multi-user, RBAC, shared session view, team approvals |
| **Cost tracking** | Token usage and estimated API cost per session and tool — shipped, see Cost Tracking page in dashboard |
| **PII detector** | Detect SSNs, email addresses, credit-card numbers in tool arguments — **Shipped** |
| **Policy template library** | 15+ ready-to-use `gateway.toml` templates for common scenarios (dev, ops, analyst, CI) — **Shipped** |
| **Policy visual editor** | Browser-based drag-and-drop policy builder inside the dashboard — **Shipped** |
| **Policy diff view** | Before saving, show a before/after diff of what changes in `gateway.toml` |

---

## Phase 3 — Scale & Ecosystem

*Enterprise deployment, ecosystem integrations, AI-assisted features.*

| Item | What it does |
|---|---|
| **Replay & simulation** | Re-evaluate historical tool calls against the current policy to surface decisions that would change — **Shipped** |
| **Client SDKs (Python + TypeScript)** | Thin SDK packages for querying the mcpwarden-gate HTTP API — sessions, audit, policy, cost, health, stats — **Shipped** (`sdk/python/`, `sdk/typescript/`) |
| **Kubernetes sidecar** | Helm chart, K8s-native sidecar pattern for agent pods — **Shipped** (`helm/mcpwarden-gate/`) |
| **MCP server marketplace** | Verified lock files for well-known MCP servers (filesystem, github, postgres, …) — **Shipped** (`marketplace/`) |
| **Policy AI assistant** | "Suggest a policy for my use-case" — natural-language policy generation — **Shipped** (see `docs/policy-ai.md`) |
| **Mobile approvals** | iOS / Android UI for inbox approval requests |
| **SIEM integration** | Direct export to Splunk HEC, Elasticsearch, and generic JSON webhooks — **Shipped** (see `docs/siem-integration.md`) |

---

## Phase 4 — Beyond MCP

*Long-term vision. Items are directional, not committed.*

| Item | What it does |
|---|---|
| **Multi-protocol support** | OpenAI Agents SDK, Google Gemini, Anthropic API direct |
| **Optional SaaS tier** | Hosted policy management for teams (local-first remains default) |
| **Anomaly detection** | ML-based detection of unusual call patterns |
| **SOC2 compliance export** | Structured audit report for enterprise compliance teams |
| **Federated policies** | Enterprise policy distribution across multiple gateway deployments |

---

## Quick wins

Items that require minimal effort and are high-impact. These can land ahead of their phase.

| Priority | Item | What it does |
|---|---|---|
| High | **Autostart service wizard** | "Set up as service" button in the dashboard (launchd / systemd / Windows Service) — currently ships as documentation only |
| High | **Update notifications** | `mcpwarden-gate scan` as a cron job; dashboard badge when upstream MCP servers have updates |
| High | **Actionable block messages** | Per-control fix hints: tell the user exactly which policy line to change |
| Medium | **Policy diff view** | Show before/after diff before committing a policy change |
| Medium | **Dashboard mobile** | Better responsive layout for small screens, especially the approvals inbox |

---

## Working-paper alignment

Each major capability ships alongside a working paper in the A+43 Studios series.

| Paper | Capability |
|---|---|
| 2 · Who Decides | `mcpwarden-gate run · review · lock` |
| 3 · What Holds | `mcpwarden-gate probe`: attacks your own policy |
| 4 · Who Says Yes | `mcpwarden-gate approve`: human-readable approvals |
| 5 · Who Writes the Rules | `mcpwarden-gate derive · test · export · evidence` |

---

## Contributing

See [AGENTS.md](AGENTS.md) for how agents and contributors work in this codebase.
Bug reports and feature requests: [GitHub Issues](https://github.com/A043-studios/mcpwarden-gate/issues).
MIT licence · A+43 Studios
