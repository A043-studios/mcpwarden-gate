# SPEC-B2: Gateway HTTP Server Mode

## Overview

B2 adds `mcpwarden-gate serve` — an HTTP server mode that exposes the gateway as a
Streamable HTTP MCP server (MCP 2025-11-25).  This lets web clients, CI pipelines,
and remote Claude Code instances connect to the gateway over HTTP instead of stdio.

## Command

```
mcpwarden-gate serve --policy gateway.toml [--host 127.0.0.1] [--port 8080] [--token TOKEN]
```

| Flag | Default | Description |
|------|---------|-------------|
| `--host` | `127.0.0.1` | Bind address |
| `--port` | `8080` | Bind port |
| `--token` | — | Bearer token (required; also readable from `MCPWARDEN_TOKEN` env var) |

Fail-closed: if no token is supplied (flag and env var both absent) the server
refuses to start and exits 2.

## Endpoints

### `POST /mcp`

Accepts MCP JSON-RPC requests.

**Request headers**

| Header | Requirement |
|--------|-------------|
| `Authorization: Bearer <token>` | Required; 401 otherwise |
| `Content-Type: application/json` | Required for body parsing |
| `Mcp-Session-Id` | Optional; absent → new session |

**Response content types**

| `Accept` | Response |
|----------|----------|
| `application/json` | Single JSON-RPC response object |
| `text/event-stream` | SSE stream: response + buffered notifications |

The response always includes `Mcp-Session-Id` so the client can send follow-up
requests in the same session.

### `GET /health`

No authentication required.  Returns `200 {"status":"ok"}`.

### All other paths

Returns `404`.

## Session model

Each `POST /mcp` without a known `Mcp-Session-Id` creates a new gateway session:
one `Gateway` instance backed by its own upstream process(es) as defined in the
policy.  The session ID (UUID4) is returned in the `Mcp-Session-Id` response header.

Subsequent requests that carry the same `Mcp-Session-Id` are routed to the existing
session.

**Max sessions** (`max_sessions` in `[gateway]`, default 10): when the limit is
reached, new sessions are rejected with HTTP 503.  Existing sessions continue.

**Session audit log**: each session writes its own audit log file
`audit-<session_id>.jsonl` in the directory named by `audit_log` (must be a
directory path, i.e. end with `/`).

## Security

### Token authentication

Every request to `POST /mcp` requires `Authorization: Bearer <token>`.  Requests
that omit it or supply a wrong token receive 401.  The comparison is constant-time
(`hmac.compare_digest`).

### Host-header validation

The `Host` header is compared against the configured bind host and port.  Requests
with a different or absent Host header receive 400.  Prevents DNS-rebinding attacks.

### Origin validation

If an `Origin` header is present the server rejects the request with 403 (CORS is
not supported; this gateway is not intended for browser access).

### Rate limiting

Simple token-bucket per source IP: 100 requests/second, burst of 100.  Requests that
exceed the limit receive 429.

### Body size limit

Request bodies larger than 1 MB receive 413 without reading the full body.

### Timeouts

| Timeout | Value |
|---------|-------|
| Read timeout | 30 s |
| Write timeout | 60 s |

### TLS

TLS is not terminated by the gateway in phase B2; run it behind a TLS-terminating
reverse proxy (nginx, Caddy, etc.).  The default bind of `127.0.0.1` prevents
exposure without a proxy.

### No CORS

No `Access-Control-Allow-Origin` or preflight handling.  Browser-initiated cross-
origin requests are blocked by the Origin check above.

## Policy changes

`[gateway]` section gains one new optional key:

```toml
[gateway]
max_sessions = 10   # default; must be a positive integer
```

## Limits

See `docs/b2-limits.md`.
