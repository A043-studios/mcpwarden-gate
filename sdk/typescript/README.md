# @mcpwarden/client (TypeScript)

Thin TypeScript client for the [mcpwarden-gate](https://github.com/A043-studios/mcpwarden-gate) HTTP API.
Uses native `fetch` — no extra runtime dependencies.

## Install

```bash
npm install @mcpwarden/client
# or directly from source:
npm install ./sdk/typescript
```

## Quickstart

```typescript
import { MCPWardenClient, MCPWardenError } from "@mcpwarden/client";

const client = new MCPWardenClient({
  baseUrl: "http://localhost:4433",
  token: "optional-token",           // omit if no auth configured
});

// Health check
const health = await client.health();
console.log(health.status);

// List all sessions
const sessions = await client.sessions();
sessions.forEach(s => console.log(s.id, s.status));

// Fetch a single session
const session = await client.session("abc123");

// Read recent audit log entries
const entries = await client.auditLog(50);

// Read current policy (raw TOML string)
const toml = await client.getPolicy();
console.log(toml);

// Update policy
const result = await client.setPolicy('[gateway]\nallow_all = false\n');
console.log(result.ok);

// Cost summary
const cost = await client.cost();

// Gateway stats
const stats = await client.stats();
```

## Error handling

```typescript
try {
  await client.session("nonexistent");
} catch (err) {
  if (err instanceof MCPWardenError) {
    console.log(err.statusCode, err.message);
  }
}
```

All methods throw `MCPWardenError` with a `statusCode` property on non-2xx responses.

## Build

```bash
npm run build        # compile to dist/
npm run typecheck    # tsc --noEmit
```
