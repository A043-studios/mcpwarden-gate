# google-maps — @modelcontextprotocol/server-google-maps@2.0.1

Google Maps platform tools: geocoding, reverse geocoding, place search, place details, distances, elevation, and directions.
Install: `GOOGLE_MAPS_API_KEY=... npx -y @modelcontextprotocol/server-google-maps@2.0.1`
Risk: Low — all tools are read-only queries; no state changes; costs accrue against your API key quota.
Taint: Place detail and search results come from Google's index — label [U] if used to drive further actions.
Egress: Requires outbound HTTPS to maps.googleapis.com; add it to egress_allow in gateway.toml.
