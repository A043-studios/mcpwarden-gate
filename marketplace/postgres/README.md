# postgres — @modelcontextprotocol/server-postgres@2.0.1

Exposes a single `query` tool that runs arbitrary SQL against a PostgreSQL database.
Install: `npx -y @modelcontextprotocol/server-postgres@2.0.1 postgresql://user:pass@host/db`
Risk: High — the query tool accepts raw SQL, so prompt injection can lead to data modification or deletion.
Taint: Label query results [D] to prevent exfiltration; use a read-only database role in production.
Egress: Requires outbound TCP to your database host; keep it on an internal allowlist only.
