# B2 HTTP Server Mode — Honest Limits

## No TLS

The gateway does not terminate TLS in phase B2. Run it behind a TLS-terminating
reverse proxy (nginx, Caddy, Traefik, etc.) and bind to `127.0.0.1` (the default).
Direct internet exposure over plain HTTP is not supported and not safe.

## No CORS

There are no `Access-Control-Allow-Origin` headers. The server rejects any request
that carries an `Origin` header with 403. This means browser-initiated cross-origin
requests will not work, and that is intentional: this gateway is a server-to-server
transport, not a browser API.

## No WebSocket

The transport is Streamable HTTP (POST + optional SSE response), not WebSocket.
Clients that require the WebSocket MCP transport cannot use B2.

## Rate limiting is per IP, not per token

The token-bucket rate limiter uses the source IP address as the key. It does not
distinguish between different tokens (a single client with one valid token is treated
the same as a client making unauthenticated probes). Behind a load balancer or NAT
all requests may appear to come from one IP.

## `max_sessions` is a soft limit

`max_sessions` limits how many concurrent `Gateway` instances are created. It is not
enforced per token or per user; a single client can hold all the slots. If a session
crashes or is abandoned without a clean close the slot is not automatically freed
until the next restart.

## Notifications are buffered in memory, with a cap

The gateway buffers upstream notifications (tool-list changes, server log messages)
in a per-session in-memory queue with a maximum of 200 entries. Notifications
beyond that cap are silently dropped. The queue is drained and sent to the client
on the next SSE-accepting POST request.

## Approval elicitation blocks the request

If the policy uses `approval = "elicit"`, the gateway will wait up to
`approval_timeout` seconds for the client to approve a tool call. For HTTP mode this
means the POST request does not complete until the timeout expires (the client then
receives a denial). Use `approval = "deny"`, `approval = "stamp"`, or
`approval = "inbox"` for HTTP deployments, or set `approval_timeout` to a short
value.

## Sampling / server-to-client requests are not fully supported

The gateway may send sampling/createMessage or elicitation requests to the client
(B8). In HTTP mode these are sent into the notification sink and silently dropped
because the HTTP transport has no persistent client connection to route them back to.
Servers that require sampling will time out and their calls will be denied.

## Audit log sharing

If `audit_log` is a plain file (not a directory path), all concurrent HTTP sessions
write to the same file. This works but their entries will be interleaved. Use a
directory path (`audit_log = "audit-logs/"`) to get one file per session.
