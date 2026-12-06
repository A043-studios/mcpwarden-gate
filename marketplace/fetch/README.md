# fetch — @modelcontextprotocol/server-fetch@2.0.0

Fetches web pages or raw URLs and returns their content; supports HTML-to-markdown conversion.
Install: `npx -y @modelcontextprotocol/server-fetch@2.0.0`
Risk: Medium — arbitrary URL fetch; combine with egress_allow to restrict reachable hosts.
Taint: Always label fetch results [U] — page content is fully attacker-controlled and a primary injection vector.
Egress: Use egress_allow in gateway.toml to whitelist the specific domains the agent needs to reach.
