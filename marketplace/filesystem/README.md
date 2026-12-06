# filesystem — @modelcontextprotocol/server-filesystem@2.0.2

Provides local filesystem access: read, write, list, move, search, and stat files within allowed paths.
Install: `npx -y @modelcontextprotocol/server-filesystem@2.0.2 /your/allowed/path`
Risk: Medium — write_file, create_directory, and move_file mutate local state; pin to a specific directory.
Taint: Mark read_file results as [D] if the content is sensitive (e.g. source code, config files).
Egress: No network calls — safe to run with egress blocked entirely.
