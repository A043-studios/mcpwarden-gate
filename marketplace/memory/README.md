# memory — @modelcontextprotocol/server-memory@2.0.1

Persistent knowledge-graph memory: create entities and relations, store observations, search and traverse nodes.
Install: `npx -y @modelcontextprotocol/server-memory@2.0.1`
Risk: Low — in-process memory store; delete_* tools are destructive to the agent's knowledge base.
Taint: Observations sourced from untrusted tool results should be labelled [U] before storage.
Egress: No network calls; the graph is held in process memory and does not persist across restarts by default.
