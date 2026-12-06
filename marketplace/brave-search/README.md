# brave-search — @modelcontextprotocol/server-brave-search@0.6.2

Web and local business search powered by the Brave Search API; returns ranked results with snippets.
Install: `BRAVE_API_KEY=BSA_... npx -y @modelcontextprotocol/server-brave-search@0.6.2`
Risk: Low — read-only search; no state changes, but results carry untrusted external content.
Taint: Label results [U] — search snippets may contain prompt-injection payloads from indexed pages.
Egress: Requires outbound HTTPS to api.search.brave.com; add it to egress_allow in gateway.toml.
