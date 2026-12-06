# Policy Templates

mcpwarden-gate ships with a library of ready-to-use `gateway.toml` templates for the most common agent deployment scenarios. Each template is a valid TOML file with a header comment that explains the use-case, the risk level, and who it is intended for. To apply a template, copy it to your working directory and edit the placeholders (`yourcompany.example`, `REPLACE_ME`, etc.) before starting the gateway:

```bash
cp templates/dev-local.toml gateway.toml
# edit gateway.toml — replace placeholders
mcpwarden-gate start --policy gateway.toml
```

---

## Template index

| Template | Use-case | Risk |
|---|---|---|
| `dev-local.toml` | Local development — permissive, no egress restrictions, no pinning | low |
| `dev-strict.toml` | Development with guardrails — egress limited to localhost + npm/pypi, pinning enabled | low |
| `ops-readonly.toml` | Ops read-only — all write tools blocked, only read/list/get operations allowed | low |
| `ops-full.toml` | Ops with approval — all tools allowed but write operations require human-in-the-loop | medium |
| `analyst.toml` | Data analyst — filesystem read-only, database read-only, no network egress except defined data sources | low |
| `ci-minimal.toml` | CI pipeline — minimal tool set, pinning enforced, circuit breaker after 10 blocks | low |
| `ci-full.toml` | CI pipeline with reporting — all tools, audit log enabled, compliance export, circuit breaker | medium |
| `github-only.toml` | GitHub MCP only — egress allowlist limited to api.github.com, pinning enforced | low |
| `filesystem-safe.toml` | Filesystem access — read + write in defined paths only, no network, taint tracking on | medium |
| `postgres-analyst.toml` | PostgreSQL read-only — db tool allowed, only SELECT-equivalent operations, no DDL | low |
| `web-search-only.toml` | Web search — only search/fetch tools, egress limited to search APIs | low |
| `code-review.toml` | Code review agent — read filesystem + git, no write, no network egress except github | low |
| `security-audit.toml` | Security audit — everything logged, all writes require approval, circuit breaker aggressive (3 blocks) | high |
| `multi-mcp-safe.toml` | Multiple MCP servers — profile-per-server isolation, least-privilege per profile | medium |
| `presentation-demo.toml` | Demo / presentation — very permissive, human-in-the-loop on destructive ops only | low |
