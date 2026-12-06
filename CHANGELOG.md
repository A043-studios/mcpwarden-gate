# Changelog

All notable changes to `mcpwarden-gate` are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

---

## [1.1.0] — 2026-12-06

### Added
- MCP server catalog page in the dashboard — browse all configured servers, trust levels, tool annotations and profile membership at a glance.
- Interactive dark-mode redesign ("2026-feel"): dark palette, animated cards, hover effects across all dashboard pages.
- Per-client call stats: `build_stats` and the overview dashboard now show call breakdowns per named client token (G2).
- Audit export endpoint: download the full `audit.jsonl` from the dashboard (G4).
- Log rotation and pruning: `mcpwarden-gate log prune` removes old audit events within policy limits (G4).
- `redblue` / `artex-defense` pen-test harness: automated adversarial probing of the gateway with real HTTP security checks covering auth bypass, CSRF, forged HMAC, policy bypass, and egress controls.
- `mcpwarden-gate[ui]` optional dependency — `pip install mcpwarden-gate[ui]` now installs both packages in one step.

### Changed
- Dashboard re-opened as public GitHub repository.
- `SECURITY.md` updated to reflect public repository status.

---

## [1.0.0] — 2026-05-15

### Added
- `mcpwarden-gate run` — stdio gateway with pinning, least privilege, egress allowlist, flow/taint, approvals, sanitising, outbound filter, audit + circuit breaker.
- `mcpwarden-gate init / add / update / review / lock` — onboarding workflow.
- `mcpwarden-gate scan / diff / explain / report / compliance` — policy analysis and reporting.
- `mcpwarden-ui` — local dashboard: overview, live feed, sessions, blocks, egress, approvals, inbox, policy editor.
- `mcpwarden-mcp` — dashboard exposed as an MCP server (audit access from within Claude).
- Full audit hash chain with `evidence --verify-log` and `--seal`.
- SOC 2 / DORA compliance reports.
- Docker image (`Dockerfile.ui`).
- E2E test suite with real Chrome (CSP), fake MCP server, inbox approval flow.

---

[Unreleased]: https://github.com/A043-studios/mcpwarden-gate/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/A043-studios/mcpwarden-gate/releases/tag/v1.0.0
