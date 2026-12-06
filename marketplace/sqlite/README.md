# sqlite — @modelcontextprotocol/server-sqlite@0.6.2

Local SQLite database access: read/write queries, table management, schema inspection, and insight storage.
Install: `npx -y @modelcontextprotocol/server-sqlite@0.6.2 /path/to/database.db`
Risk: Medium — write_query and create_table mutate the database; pin the file path to a sandboxed location.
Taint: read_query results may contain sensitive data — label [D] when querying production databases.
Egress: No network calls; safe to run fully offline with egress = false.
