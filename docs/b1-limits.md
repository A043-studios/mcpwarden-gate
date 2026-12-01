# B1 HTTP upstream — honest limits

This document records the known gaps and design boundaries of the B1 HTTP upstream
transport (`http_upstream.py`). Read it before connecting a production remote server.

## What B1 does

B1 adds a Streamable-HTTP MCP transport so the gateway can connect to remote MCP
servers (Notion, Linear, Atlassian, etc.) in addition to local stdio processes.
The client side of the gateway is always stdio. Only the upstream (server) side
gains the new transport.

## Known limits

### No OAuth / dynamic credentials

Tokens are read statically from environment variables listed in `env_passthrough`
and injected into HTTP headers at startup. OAuth flows (Authorization Code,
Device Flow, PKCE, token rotation, refresh tokens) are out of scope for B1.
Planned for B3.

### No HTTP server mode

The gateway accepts client connections over stdio only. Running the gateway as
an HTTP server (so a remote client can connect to it over the network) is a
separate feature (B2) and is not part of B1.

### No WebSocket upstream

`ws://` and `wss://` as an upstream transport are not supported and are rejected
at policy load time with a load error. Only `http://` (loopback only) and
`https://` are accepted.

### DNS rebinding residual risk

The host in `egress_allow` is compared against the hostname in the configured URL
at policy load time and again before each connection attempt. However, DNS
resolution is not re-checked after the connection is established. If a domain
name in `egress_allow` is later redirected to a private IP range by a malicious
DNS change, the egress check will not catch it. Mitigations:

- Prefer IP literals in `egress_allow` for high-value servers.
- Do not add domain names that point to any private IP range.
- Use network-level egress filtering as a defence-in-depth layer.

### No proxy support

The implementation uses Python's stdlib `http.client`, which connects directly
to the target host and does not read proxy environment variables (`http_proxy`,
`https_proxy`, `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY`).
No HTTP proxy will be used for upstream connections, regardless of the
environment. If proxy traversal is required, it must be handled at the network
level (e.g., transparent proxy, `iptables` redirect) rather than via
environment variables.

### No HTTP/2 or HTTP/3

The implementation uses Python's stdlib `http.client` which is HTTP/1.1 only.
HTTP/2 and HTTP/3 require third-party libraries (e.g. `httpx`), which are
excluded by the stdlib-only constraint of B1.

### No connection pooling or keep-alive

Each MCP request opens a new TCP connection to the upstream. For high-throughput
scenarios this adds latency. Persistent connections or a connection pool are not
part of B1.

### No streaming tool results

The SSE parser in `_parse_sse_stream` reads the whole response before returning
the JSON-RPC result. Incrementally streamed tool results (chunked SSE) are not
forwarded to the client mid-call; the caller waits for the full result.

### Redirect policy is strict

Only same-origin redirects (identical scheme + host + port) are followed, up to
five hops. Cross-origin redirects are blocked and logged as `redirect_blocked`.
This is intentional (§0 threat model) and cannot be relaxed per-server.

### `http_timeout` applies per request, not per session

The timeout (default 30 s, configurable 1–300 s via `http_timeout`) covers one
TCP connection: connect + write request + read response. It does not bound the
total session duration or the number of sequential calls.

### TLS: only the system trust store

TLS certificate validation uses Python's `ssl.create_default_context()`, which
trusts the OS / distribution CA bundle. Custom CA bundles and client certificates
are not supported in B1. `http_tls_insecure = true` disables verification
entirely; it is intended for local test servers only.

### Single session-ID header

The gateway sends `Mcp-Session-Id` after `initialize` returns one. It does not
attempt re-use of a session across gateway restarts, nor does it handle
`405 Method Not Allowed` on the session endpoint (stateless server negotiation
per MCP 2026-07-28 is not implemented for HTTP upstreams in B1).

### No server-to-client requests forwarded

Sampling requests (`sampling/createMessage`) and roots requests (`roots/list`)
sent by an HTTP upstream to the gateway are answered with `-32601 not available
through the gateway` and are not forwarded to the client. This matches the stdio
upstream behaviour and is intentional.
