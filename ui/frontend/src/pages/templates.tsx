import { useState, useCallback } from "react";
import type { Dashboard } from "@/hooks/use-dashboard";
import { de } from "@/i18n/de";
import { cn } from "@/lib/utils";

type RiskLevel = "low" | "medium" | "high";

interface Template {
  id: string;
  name: string;
  useCase: string;
  risk: RiskLevel;
  audience: string;
  content: string;
}

const TEMPLATES: Template[] = [
  {
    id: "dev-local",
    name: "dev-local",
    useCase: "Local development — permissive, no egress restrictions, no pinning",
    risk: "low",
    audience: "Single-developer local use, early prototyping",
    content: `# Template: dev-local
# Use-case: Local development — permissive, no egress restrictions, no pinning
# Risk level: low
# Suitable for: Single-developer local use, early prototyping
#
# Use this template when you are running agents entirely on your local machine
# during development and do not yet need to enforce egress or tool pinning.
# Not suitable for multi-user environments or production deployments.

[gateway]
owner = "developer@localhost"
egress_allow = []                     # no egress restriction in local dev
audit_log = "audit.jsonl"
max_calls = 200
max_calls_per_tool = 50

[controls]
pinning = false
least_privilege = false
egress = false
sanitise = true
flow = false
approval = "stamp"
outbound_filter = false
circuit_breaker = false

# ---------- servers ----------
# Add your MCP servers below.
# Example:
# [servers.filesystem]
# command = ["npx", "-y", "@modelcontextprotocol/server-filesystem", "/tmp"]
# trust = "internal"

# ---------- profiles ----------
# [profiles.default]
# allow = ["filesystem.read_file", "filesystem.write_file"]
`,
  },
  {
    id: "dev-strict",
    name: "dev-strict",
    useCase: "Development with guardrails — egress limited to localhost + npm/pypi, pinning enabled",
    risk: "low",
    audience: "Development teams, CI-local test runs, shared dev environments",
    content: `# Template: dev-strict
# Use-case: Development with guardrails — egress limited to localhost + npm/pypi, pinning enabled
# Risk level: low
# Suitable for: Development teams, CI-local test runs, shared dev environments
#
# Use this template when you want safety rails during development without blocking
# productivity. Egress is limited to localhost and common package registries.
# Pinning ensures tool definitions are reviewed before the agent uses them.

[gateway]
owner = "developer@yourcompany.example"
egress_allow = ["localhost", "127.0.0.1", "registry.npmjs.org", "pypi.org", "files.pythonhosted.org"]
lockfile = "mcp.lock.json"
audit_log = "audit.jsonl"
max_calls = 100
max_calls_per_tool = 30

[controls]
pinning = true
least_privilege = true
egress = true
sanitise = true
flow = true
approval = "stamp"
outbound_filter = true
circuit_breaker = false

# ---------- servers ----------
# [servers.filesystem]
# command = ["npx", "-y", "@modelcontextprotocol/server-filesystem", "/tmp/dev"]
# trust = "internal"

# ---------- profiles ----------
# [profiles.default]
# allow = ["filesystem.read_file", "filesystem.write_file"]
`,
  },
  {
    id: "ops-readonly",
    name: "ops-readonly",
    useCase: "Ops read-only — all write tools blocked, only read/list/get operations allowed",
    risk: "low",
    audience: "SREs doing read-only investigations, monitoring agents, on-call dashboards",
    content: `# Template: ops-readonly
# Use-case: Ops read-only — all write tools blocked, only read/list/get operations allowed
# Risk level: low
# Suitable for: SREs doing read-only investigations, monitoring agents, on-call dashboards
#
# Use this template when you want an agent that can observe and report but never
# modify infrastructure state. All tools with destructive or state-changing effects
# are blocked at the profile level. Protects against accidental or injected writes.

[gateway]
owner = "ops@yourcompany.example"
egress_allow = ["yourcompany.example", "monitoring.yourcompany.example"]
lockfile = "mcp.lock.json"
audit_log = "audit.jsonl"
max_calls = 100
max_calls_per_tool = 20
initial_labels = ["D"]

[controls]
pinning = true
least_privilege = true
egress = true
sanitise = true
flow = true
approval = "stamp"
outbound_filter = true
circuit_breaker = true

# ---------- servers ----------
# [servers.infra]
# command = ["{python}", "servers/infra.py"]
# trust = "internal"

# [servers.infra.tools.list_instances]
# effect = "none"

# [servers.infra.tools.get_logs]
# effect = "none"

# ---------- profiles ----------
# [profiles.readonly_ops]
# allow = ["infra.list_instances", "infra.get_logs", "infra.describe_service"]
`,
  },
  {
    id: "ops-full",
    name: "ops-full",
    useCase: "Ops with approval — all tools allowed but write operations require human-in-the-loop",
    risk: "medium",
    audience: "Senior SREs, incident response agents, change-management workflows",
    content: `# Template: ops-full
# Use-case: Ops with approval — all tools allowed but write operations require human-in-the-loop
# Risk level: medium
# Suitable for: Senior SREs, incident response agents, change-management workflows
#
# Use this template when agents need full operational access but writes must be
# reviewed before execution. Write and destructive operations trigger an inbox
# approval; the agent waits for a human decision before proceeding.

[gateway]
owner = "ops-lead@yourcompany.example"
egress_allow = ["yourcompany.example"]
lockfile = "mcp.lock.json"
audit_log = "audit.jsonl"
max_calls = 200
max_calls_per_tool = 40
initial_labels = ["D"]
# webhook_url = "https://hooks.slack.com/services/YOUR/WEBHOOK/URL"

[controls]
pinning = true
least_privilege = true
egress = true
sanitise = true
flow = true
approval = "inbox"
outbound_filter = true
circuit_breaker = true

# ---------- servers ----------
# [servers.infra]
# command = ["{python}", "servers/infra.py"]
# trust = "internal"

# ---------- profiles ----------
# [profiles.ops_full]
# allow = ["infra.list_instances", "infra.restart_service", "infra.update_config"]
`,
  },
  {
    id: "analyst",
    name: "analyst",
    useCase: "Data analyst — filesystem read-only, database read-only, no network egress except defined data sources",
    risk: "low",
    audience: "Data analysts, BI agents, reporting pipelines, notebook automation",
    content: `# Template: analyst
# Use-case: Data analyst — filesystem read-only, database read-only, no network egress except defined data sources
# Risk level: low
# Suitable for: Data analysts, BI agents, reporting pipelines, notebook automation
#
# Use this template for agents that query databases and read files for analysis
# but must never exfiltrate data or write to storage. Egress is locked to known
# data-source endpoints only. Protects against prompt-injection-driven data exfil.

[gateway]
owner = "analyst@yourcompany.example"
egress_allow = ["data.yourcompany.example", "warehouse.yourcompany.example"]
lockfile = "mcp.lock.json"
audit_log = "audit.jsonl"
max_calls = 150
max_calls_per_tool = 30
initial_labels = ["D"]

[controls]
pinning = true
least_privilege = true
egress = true
sanitise = true
flow = true
approval = "stamp"
outbound_filter = true
circuit_breaker = true

# ---------- servers ----------
# [servers.filesystem]
# command = ["npx", "-y", "@modelcontextprotocol/server-filesystem", "/data/reports"]
# trust = "internal"

# [servers.database]
# command = ["{python}", "servers/db_readonly.py"]
# trust = "internal"

# ---------- profiles ----------
# [profiles.analyst]
# allow = ["filesystem.read_file", "database.query"]
`,
  },
  {
    id: "ci-minimal",
    name: "ci-minimal",
    useCase: "CI pipeline — minimal tool set, pinning enforced, circuit breaker after 10 blocks",
    risk: "low",
    audience: "Automated CI/CD pipelines, test runners, build agents",
    content: `# Template: ci-minimal
# Use-case: CI pipeline — minimal tool set, pinning enforced, circuit breaker after 10 blocks
# Risk level: low
# Suitable for: Automated CI/CD pipelines, test runners, build agents
#
# Use this template for unattended CI runs where the tool set is small and known
# in advance. Pinning prevents supply-chain drift between runs. The circuit breaker
# terminates the session if the policy is violated repeatedly, preventing runaway jobs.

[gateway]
owner = "ci@yourcompany.example"
egress_allow = ["registry.npmjs.org", "pypi.org", "files.pythonhosted.org", "github.com"]
lockfile = "mcp.lock.json"
audit_log = "audit.jsonl"
max_calls = 50
max_calls_per_tool = 10

[controls]
pinning = true
least_privilege = true
egress = true
sanitise = true
flow = false
approval = "stamp"
outbound_filter = true
circuit_breaker = true

# ---------- servers ----------
# [servers.filesystem]
# command = ["npx", "-y", "@modelcontextprotocol/server-filesystem", "/workspace"]
# trust = "internal"

# ---------- profiles ----------
# [profiles.ci]
# allow = ["filesystem.read_file", "filesystem.write_file"]
`,
  },
  {
    id: "ci-full",
    name: "ci-full",
    useCase: "CI pipeline with reporting — all tools, audit log enabled, compliance export, circuit breaker",
    risk: "medium",
    audience: "Full-featured CI/CD pipelines, compliance-required build environments",
    content: `# Template: ci-full
# Use-case: CI pipeline with reporting — all tools, audit log enabled, compliance export, circuit breaker
# Risk level: medium
# Suitable for: Full-featured CI/CD pipelines, compliance-required build environments
#
# Use this template for CI pipelines that need broad tool access but must maintain
# an auditable record for compliance. All calls are logged with a hash chain, and
# the circuit breaker stops runaway jobs after repeated policy violations.

[gateway]
owner = "ci@yourcompany.example"
egress_allow = ["registry.npmjs.org", "pypi.org", "files.pythonhosted.org", "github.com", "api.github.com"]
lockfile = "mcp.lock.json"
audit_log = "audit.jsonl"
max_calls = 200
max_calls_per_tool = 40
# webhook_url = "https://hooks.slack.com/services/YOUR/WEBHOOK/URL"

# otel_endpoint = "http://otel-collector:4318"
# otel_service_name = "mcpwarden-ci"

[controls]
pinning = true
least_privilege = true
egress = true
sanitise = true
flow = true
approval = "stamp"
outbound_filter = true
circuit_breaker = true

# ---------- servers ----------
# [servers.filesystem]
# command = ["npx", "-y", "@modelcontextprotocol/server-filesystem", "/workspace"]
# trust = "internal"

# [servers.github]
# command = ["npx", "-y", "@modelcontextprotocol/server-github"]
# trust = "third_party"

# ---------- profiles ----------
# [profiles.ci_full]
# allow = ["filesystem.read_file", "filesystem.write_file", "github.create_pull_request"]
`,
  },
  {
    id: "github-only",
    name: "github-only",
    useCase: "GitHub MCP only — egress allowlist limited to api.github.com, pinning enforced",
    risk: "low",
    audience: "GitHub automation agents, PR reviewers, issue triagers, release managers",
    content: `# Template: github-only
# Use-case: GitHub MCP only — egress allowlist limited to api.github.com, pinning enforced
# Risk level: low
# Suitable for: GitHub automation agents, PR reviewers, issue triagers, release managers
#
# Use this template when your agent exclusively works with GitHub via the GitHub MCP
# server. Egress is locked to api.github.com only, preventing data from being sent
# elsewhere even if the model is tricked by a prompt injection in a PR or issue body.

[gateway]
owner = "github-bot@yourcompany.example"
egress_allow = ["api.github.com", "github.com"]
lockfile = "mcp.lock.json"
audit_log = "audit.jsonl"
max_calls = 100
max_calls_per_tool = 20
initial_labels = ["U"]

[controls]
pinning = true
least_privilege = true
egress = true
sanitise = true
flow = true
approval = "stamp"
outbound_filter = true
circuit_breaker = true

[servers.github]
command = ["npx", "-y", "@modelcontextprotocol/server-github"]
trust = "third_party"
env = { GITHUB_TOKEN = "ghp_REPLACE_ME" }

[servers.github.tools.create_pull_request]
effect = "state"

[servers.github.tools.push_files]
effect = "state"

[servers.github.tools.delete_file]
effect = "destructive"

[profiles.github_reviewer]
allow = ["github.get_pull_request", "github.list_pull_requests", "github.create_pull_request_review", "github.list_issues", "github.get_issue", "github.search_code"]

[profiles.github_full]
allow = ["github.get_pull_request", "github.list_pull_requests", "github.create_pull_request", "github.create_issue", "github.push_files", "github.search_code", "github.list_issues"]
`,
  },
  {
    id: "filesystem-safe",
    name: "filesystem-safe",
    useCase: "Filesystem access — read + write in defined paths only, no network, taint tracking on",
    risk: "medium",
    audience: "File processing agents, document editors, local automation scripts",
    content: `# Template: filesystem-safe
# Use-case: Filesystem access — read + write in defined paths only, no network, taint tracking on
# Risk level: medium
# Suitable for: File processing agents, document editors, local automation scripts
#
# Use this template when an agent needs to read and write files but must stay entirely
# offline. No egress is allowed. Taint tracking marks file content as potentially
# untrusted (U), so the agent cannot exfiltrate data it reads from files to any output
# channel without an approval step.

[gateway]
owner = "agent@localhost"
egress_allow = []
lockfile = "mcp.lock.json"
audit_log = "audit.jsonl"
max_calls = 100
max_calls_per_tool = 25
initial_labels = ["D"]

[controls]
pinning = true
least_privilege = true
egress = true
sanitise = true
flow = true
approval = "stamp"
outbound_filter = true
circuit_breaker = true

[servers.filesystem]
command = ["npx", "-y", "@modelcontextprotocol/server-filesystem", "/workspace"]
trust = "internal"

[servers.filesystem.tools.read_file]
effect = "none"
labels = ["U", "D"]

[servers.filesystem.tools.write_file]
effect = "state"

[servers.filesystem.tools.create_directory]
effect = "state"

[servers.filesystem.tools.list_directory]
effect = "none"

[servers.filesystem.tools.search_files]
effect = "none"

[servers.filesystem.tools.move_file]
effect = "state"

[servers.filesystem.tools.delete_file]
effect = "destructive"

[profiles.filesystem_readonly]
allow = ["filesystem.read_file", "filesystem.read_multiple_files", "filesystem.list_directory", "filesystem.search_files"]

[profiles.filesystem_readwrite]
allow = ["filesystem.read_file", "filesystem.read_multiple_files", "filesystem.write_file", "filesystem.create_directory", "filesystem.list_directory", "filesystem.search_files", "filesystem.move_file"]
`,
  },
  {
    id: "postgres-analyst",
    name: "postgres-analyst",
    useCase: "PostgreSQL read-only — db tool allowed, only SELECT-equivalent operations, no DDL",
    risk: "low",
    audience: "Database analysts, BI agents, reporting tools, data exploration",
    content: `# Template: postgres-analyst
# Use-case: PostgreSQL read-only — db tool allowed, only SELECT-equivalent operations, no DDL
# Risk level: low
# Suitable for: Database analysts, BI agents, reporting tools, data exploration
#
# Use this template when an agent should query a PostgreSQL database but must never
# modify schema or data. Only read tools are exposed in the profile. Protects against
# prompt-injection attacks that try to run DROP TABLE or INSERT via the agent.

[gateway]
owner = "analyst@yourcompany.example"
egress_allow = ["db.yourcompany.example"]
lockfile = "mcp.lock.json"
audit_log = "audit.jsonl"
max_calls = 100
max_calls_per_tool = 30
initial_labels = ["D"]

[controls]
pinning = true
least_privilege = true
egress = true
sanitise = true
flow = true
approval = "stamp"
outbound_filter = true
circuit_breaker = true

[servers.postgres]
command = ["npx", "-y", "@modelcontextprotocol/server-postgres", "postgresql://user:pass@db.yourcompany.example/dbname"]
trust = "internal"

[servers.postgres.tools.query]
effect = "none"
labels = ["D"]

[servers.postgres.tools.list_tables]
effect = "none"

[servers.postgres.tools.describe_table]
effect = "none"

[profiles.postgres_readonly]
allow = ["postgres.query", "postgres.list_tables", "postgres.describe_table"]
`,
  },
  {
    id: "web-search-only",
    name: "web-search-only",
    useCase: "Web search — only search/fetch tools, egress limited to search APIs",
    risk: "low",
    audience: "Research agents, fact-checking bots, news aggregators",
    content: `# Template: web-search-only
# Use-case: Web search — only search/fetch tools, egress limited to search APIs
# Risk level: low
# Suitable for: Research agents, fact-checking bots, news aggregators
#
# Use this template when an agent should only be able to search the web and fetch
# public pages, with no access to local filesystem or private systems. Egress is
# locked to the specific search API domains. Results are sanitised to remove
# tracking pixels and exfiltration vectors in fetched HTML.

[gateway]
owner = "agent@yourcompany.example"
egress_allow = ["api.search.brave.com", "serpapi.com", "www.google.com", "duckduckgo.com"]
lockfile = "mcp.lock.json"
audit_log = "audit.jsonl"
max_calls = 50
max_calls_per_tool = 20
initial_labels = ["U"]

[controls]
pinning = true
least_privilege = true
egress = true
sanitise = true
flow = true
approval = "stamp"
outbound_filter = true
circuit_breaker = true

# [servers.brave_search]
# command = ["npx", "-y", "@modelcontextprotocol/server-brave-search"]
# trust = "third_party"
# env = { BRAVE_API_KEY = "BSA_REPLACE_ME" }

# [servers.brave_search.tools.brave_web_search]
# effect = "none"
# labels = ["U"]

# [profiles.web_search]
# allow = ["brave_search.brave_web_search", "brave_search.brave_local_search"]
`,
  },
  {
    id: "code-review",
    name: "code-review",
    useCase: "Code review agent — read filesystem + git, no write, no network egress except github",
    risk: "low",
    audience: "Automated PR review bots, code quality agents, security scanners",
    content: `# Template: code-review
# Use-case: Code review agent — read filesystem + git, no write, no network egress except github
# Risk level: low
# Suitable for: Automated PR review bots, code quality agents, security scanners
#
# Use this template for agents that review code by reading files and GitHub PRs but
# must never push changes or exfiltrate code. The taint label on file reads prevents
# the agent from leaking source code to any destination outside the allowlist.

[gateway]
owner = "code-review@yourcompany.example"
egress_allow = ["api.github.com", "github.com"]
lockfile = "mcp.lock.json"
audit_log = "audit.jsonl"
max_calls = 150
max_calls_per_tool = 30
initial_labels = ["D"]

[controls]
pinning = true
least_privilege = true
egress = true
sanitise = true
flow = true
approval = "stamp"
outbound_filter = true
circuit_breaker = true

[servers.filesystem]
command = ["npx", "-y", "@modelcontextprotocol/server-filesystem", "/workspace"]
trust = "internal"

[servers.filesystem.tools.read_file]
effect = "none"
labels = ["D"]

[servers.filesystem.tools.list_directory]
effect = "none"

[servers.filesystem.tools.search_files]
effect = "none"

[servers.github]
command = ["npx", "-y", "@modelcontextprotocol/server-github"]
trust = "third_party"
env = { GITHUB_TOKEN = "ghp_REPLACE_ME" }

[servers.github.tools.get_pull_request]
effect = "none"
labels = ["U"]

[servers.github.tools.get_pull_request_files]
effect = "none"
labels = ["U", "D"]

[servers.github.tools.create_pull_request_review]
effect = "communication"

[profiles.code_review]
allow = [
  "filesystem.read_file",
  "filesystem.read_multiple_files",
  "filesystem.list_directory",
  "filesystem.search_files",
  "github.get_pull_request",
  "github.get_pull_request_files",
  "github.create_pull_request_review",
  "github.add_pull_request_review_comment",
]
`,
  },
  {
    id: "security-audit",
    name: "security-audit",
    useCase: "Security audit — everything logged, all writes require approval, circuit breaker aggressive (3 blocks)",
    risk: "high",
    audience: "Security teams, penetration testers (authorised), compliance auditors",
    content: `# Template: security-audit
# Use-case: Security audit — everything logged, all writes require approval, circuit breaker aggressive (3 blocks)
# Risk level: high
# Suitable for: Security teams, penetration testers (authorised), compliance auditors
#
# Use this template when running an agent with broad access in a sensitive environment
# where every action must be fully auditable and all write operations require explicit
# human sign-off. The circuit breaker trips after just 3 blocks, stopping the session
# immediately if the agent encounters repeated policy violations.

[gateway]
owner = "security@yourcompany.example"
egress_allow = ["yourcompany.example"]
lockfile = "mcp.lock.json"
audit_log = "audit.jsonl"
max_calls = 50
max_calls_per_tool = 10
initial_labels = ["D"]
webhook_url = "https://hooks.slack.com/services/YOUR/WEBHOOK/URL"

# otel_endpoint = "http://localhost:4318"
# otel_service_name = "mcpwarden-security-audit"

[controls]
pinning = true
least_privilege = true
egress = true
sanitise = true
flow = true
approval = "inbox"
outbound_filter = true
circuit_breaker = true

# [servers.target]
# command = ["{python}", "servers/target.py"]
# trust = "internal"

# [profiles.security_audit]
# allow = ["target.read_config", "target.write_config", "target.delete_resource"]
`,
  },
  {
    id: "multi-mcp-safe",
    name: "multi-mcp-safe",
    useCase: "Multiple MCP servers — profile-per-server isolation, least-privilege per profile",
    risk: "medium",
    audience: "Agents using 3+ MCP servers with different trust levels and scopes",
    content: `# Template: multi-mcp-safe
# Use-case: Multiple MCP servers — profile-per-server isolation, least-privilege per profile
# Risk level: medium
# Suitable for: Agents using 3+ MCP servers with different trust levels and scopes
#
# Use this template when you have multiple MCP servers and want to ensure that no
# profile has access to all of them simultaneously. Each task gets its own profile
# with the minimum set of tools needed. This prevents lateral movement between
# servers if the agent is compromised by a prompt injection in one server's output.

[gateway]
owner = "agent@yourcompany.example"
egress_allow = ["yourcompany.example", "api.github.com"]
lockfile = "mcp.lock.json"
audit_log = "audit.jsonl"
max_calls = 200
max_calls_per_tool = 30
initial_labels = ["D"]

[controls]
pinning = true
least_privilege = true
egress = true
sanitise = true
flow = true
approval = "stamp"
outbound_filter = true
circuit_breaker = true

[servers.filesystem]
command = ["npx", "-y", "@modelcontextprotocol/server-filesystem", "/workspace"]
trust = "internal"

[servers.filesystem.tools.read_file]
effect = "none"
labels = ["D"]

[servers.filesystem.tools.write_file]
effect = "state"

[servers.filesystem.tools.list_directory]
effect = "none"

[servers.github]
command = ["npx", "-y", "@modelcontextprotocol/server-github"]
trust = "third_party"
env = { GITHUB_TOKEN = "ghp_REPLACE_ME" }

[servers.github.tools.create_pull_request]
effect = "state"

[servers.github.tools.push_files]
effect = "state"

[servers.postgres]
command = ["npx", "-y", "@modelcontextprotocol/server-postgres", "postgresql://user:pass@db.yourcompany.example/app"]
trust = "internal"

[servers.postgres.tools.query]
effect = "none"
labels = ["D"]

[profiles.file_editor]
allow = ["filesystem.read_file", "filesystem.write_file", "filesystem.list_directory"]

[profiles.github_pr]
allow = ["filesystem.read_file", "filesystem.list_directory", "github.create_pull_request", "github.push_files"]

[profiles.data_query]
allow = ["postgres.query", "filesystem.read_file"]
`,
  },
  {
    id: "presentation-demo",
    name: "presentation-demo",
    useCase: "Demo / presentation — very permissive, human-in-the-loop on destructive ops only",
    risk: "low",
    audience: "Live demos, conference presentations, product walkthroughs, onboarding",
    content: `# Template: presentation-demo
# Use-case: Demo / presentation — very permissive, human-in-the-loop on destructive ops only
# Risk level: low
# Suitable for: Live demos, conference presentations, product walkthroughs, onboarding
#
# Use this template when running a live demo where you want the agent to work smoothly
# without being blocked, but still want to protect against accidents during the demo.
# Only destructive operations (delete, drop) require approval; everything else passes.
# Do not use in production or with real sensitive data.

[gateway]
owner = "demo@yourcompany.example"
egress_allow = ["yourcompany.example", "api.github.com", "registry.npmjs.org"]
lockfile = "mcp.lock.json"
audit_log = "audit.jsonl"
max_calls = 500
max_calls_per_tool = 100

[controls]
pinning = false
least_privilege = false
egress = false
sanitise = true
flow = false
approval = "stamp"
outbound_filter = false
circuit_breaker = false

# [servers.filesystem]
# command = ["npx", "-y", "@modelcontextprotocol/server-filesystem", "/tmp/demo"]
# trust = "internal"

# [profiles.demo]
# allow = ["filesystem.read_file", "filesystem.write_file", "filesystem.list_directory"]
`,
  },
];

const RISK_BADGE: Record<RiskLevel, { label: string; className: string }> = {
  low: { label: "low", className: "bg-ok/20 text-ok border border-ok/30" },
  medium: { label: "medium", className: "bg-warn/20 text-warn border border-warn/30" },
  high: { label: "high", className: "bg-bad/20 text-bad border border-bad/30" },
};

function TemplateCard({ t }: { t: Template }) {
  const [copied, setCopied] = useState(false);
  const [expanded, setExpanded] = useState(false);

  const copy = useCallback(async () => {
    try {
      await navigator.clipboard.writeText(t.content);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch { /* ignore */ }
  }, [t.content]);

  const badge = RISK_BADGE[t.risk];

  return (
    <div className="rounded-xl border border-border bg-card flex flex-col gap-0">
      <div className="flex flex-col gap-2 px-4 pt-4 pb-3">
        <div className="flex items-start justify-between gap-3">
          <code className="font-mono text-sm font-semibold text-foreground">{t.name}.toml</code>
          <span className={cn("shrink-0 rounded-full px-2 py-0.5 text-xs font-medium", badge.className)}>
            {de.templatesPage.riskPrefix} {t.risk === "low" ? de.templatesPage.riskLow : t.risk === "medium" ? de.templatesPage.riskMedium : de.templatesPage.riskHigh}
          </span>
        </div>
        <p className="text-sm text-foreground leading-snug">{t.useCase}</p>
        <p className="text-xs text-muted-foreground">{t.audience}</p>
      </div>

      <div className="flex items-center gap-2 border-t border-border px-4 py-2">
        <button
          type="button"
          onClick={() => void copy()}
          className="rounded-md border border-border bg-background px-3 py-1.5 text-xs font-medium text-muted-foreground transition-colors hover:bg-accent hover:text-accent-foreground"
        >
          {copied ? de.templatesPage.copiedButton : de.templatesPage.copyButton}
        </button>
        <button
          type="button"
          onClick={() => setExpanded((v) => !v)}
          className="rounded-md px-3 py-1.5 text-xs font-medium text-muted-foreground transition-colors hover:bg-accent hover:text-accent-foreground"
        >
          {expanded ? de.templatesPage.hideButton : de.templatesPage.previewButton}
        </button>
      </div>

      {expanded && (
        <div className="border-t border-border">
          <pre className="overflow-x-auto px-4 py-3 font-mono text-xs leading-relaxed text-muted-foreground">
            <code>{t.content}</code>
          </pre>
        </div>
      )}
    </div>
  );
}

export function TemplatesPage({ d: _d }: { d: Dashboard }) {
  return (
    <div className="flex flex-col gap-6">
      <div>
        <h1 className="text-xl font-bold">{de.templatesPage.title}</h1>
        <p className="mt-1 text-sm text-muted-foreground">{de.templatesPage.lead}</p>
      </div>

      <div
        role="note"
        className="rounded-xl border border-border bg-muted px-4 py-3 text-sm text-muted-foreground"
      >
        {de.templatesPage.applyHint}
      </div>

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-3">
        {TEMPLATES.map((t) => (
          <TemplateCard key={t.id} t={t} />
        ))}
      </div>
    </div>
  );
}
