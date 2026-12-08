"""HTTP server mode for the gateway (B2).

Exposes the gateway as a Streamable HTTP MCP server so that web clients,
CI pipelines, and remote Claude Code instances can connect over HTTP instead
of stdio.

Security invariants:
  - Fail-closed: no token → server does not start.
  - Bearer token is compared with hmac.compare_digest (constant-time).
  - Host header is validated against the configured bind host+port.
  - Origin header presence → 403 (no browser access, no CORS).
  - Rate limit: 100 req/s per IP (token bucket, stdlib only).
  - Request body capped at 1 MB before reading.
  - Only stdlib: http.server, socketserver, threading, queue, json, hmac, uuid.
"""

from __future__ import annotations

import hashlib
import hmac
import http.server
import json
import os
import queue
import signal
import socketserver
import sys
import threading
import time
import uuid

from .audit import Audit

# ─── constants ────────────────────────────────────────────────────────────────

_MAX_BODY = 1 * 1024 * 1024          # 1 MB
_READ_TIMEOUT = 30                   # seconds
_WRITE_TIMEOUT = 60                  # seconds
_RATE_LIMIT = 100                    # requests/second per IP
_RATE_BURST = 100                    # max burst tokens
_MAX_RATE_BUCKETS = 10_000           # cap on rate-limiter IP map to prevent memory growth


# ─── rate limiter ─────────────────────────────────────────────────────────────

class _TokenBucket:
    """Simple token bucket for one IP address."""

    def __init__(self, rate: float, burst: float) -> None:
        self._rate = rate
        self._burst = burst
        self._tokens = burst
        self._last = time.monotonic()
        self._lock = threading.Lock()

    def consume(self) -> bool:
        """Return True if the request is allowed (a token was consumed)."""
        with self._lock:
            now = time.monotonic()
            elapsed = now - self._last
            self._last = now
            self._tokens = min(self._burst, self._tokens + elapsed * self._rate)
            if self._tokens >= 1.0:
                self._tokens -= 1.0
                return True
            return False


class _RateLimiter:
    def __init__(self, rate: float = _RATE_LIMIT, burst: float = _RATE_BURST) -> None:
        self._rate = rate
        self._burst = burst
        self._buckets: dict[str, _TokenBucket] = {}
        self._lock = threading.Lock()

    def allow(self, ip: str) -> bool:
        with self._lock:
            if ip not in self._buckets:
                # Evict oldest entry when at capacity to prevent unbounded memory growth
                if len(self._buckets) >= _MAX_RATE_BUCKETS:
                    oldest = min(self._buckets, key=lambda k: self._buckets[k]._last)
                    del self._buckets[oldest]
                self._buckets[ip] = _TokenBucket(self._rate, self._burst)
            bucket = self._buckets[ip]
        return bucket.consume()


# ─── notification sink (gateway stdout → notification queue) ──────────────────

class _NotificationSink:
    """File-like object injected as gateway stdout.

    write_message() calls stream.write(json + "\\n") + stream.flush().
    We capture only notifications (no "id" field, has "method") and put them
    into a queue; response messages (which have "id") are discarded because the
    HTTP layer reads them directly from gateway.handle().
    """

    def __init__(self, q: "queue.Queue[dict]") -> None:
        self._q = q

    def write(self, s: str) -> None:
        s = s.strip()
        if not s:
            return
        try:
            msg = json.loads(s)
        except (json.JSONDecodeError, ValueError):
            return
        if isinstance(msg, dict) and "method" in msg and "id" not in msg:
            try:
                self._q.put_nowait(msg)
            except queue.Full:
                pass   # drop if queue is full; noted in b2-limits.md

    def flush(self) -> None:
        pass


# ─── null stdin (gateway stdin → blocks until session closes) ─────────────────

class _NullReader:
    """stdin for HTTP gateway sessions.

    readline() blocks until close() is called, then returns "" (EOF).
    This keeps the _pump thread alive without consuming CPU, and lets us
    cleanly shut down elicitation/approval waits on session close.
    """

    def __init__(self) -> None:
        self._close_event = threading.Event()

    def readline(self, limit: int = -1) -> str:
        self._close_event.wait()
        return ""

    def close(self) -> None:
        self._close_event.set()


# ─── HTTP gateway session ─────────────────────────────────────────────────────

class HttpGatewaySession:
    """One client HTTP session backed by a Gateway instance."""

    def __init__(self, session_id: str, policy, profile: str, client_id: str = "") -> None:
        from .gateway import Gateway

        self.session_id = session_id
        self._closed = False
        self._last_seen = time.monotonic()
        self._notifications: "queue.Queue[dict]" = queue.Queue(maxsize=200)
        self._null_reader = _NullReader()
        self._sink = _NotificationSink(self._notifications)
        # Audit: per-session file when audit_log names a directory
        audit = _make_session_audit(policy, session_id)
        # Write client_id (sub claim) into the audit log session start
        if client_id:
            audit.log("session_start", client_id=client_id)
        self.gateway = Gateway(policy, profile,
                               stdin=self._null_reader,   # type: ignore[arg-type]
                               stdout=self._sink,          # type: ignore[arg-type]
                               audit=audit)

    def handle(self, method: str, params: dict):
        """Process one JSON-RPC call. Returns the result dict or raises RpcError."""
        self._last_seen = time.monotonic()
        return self.gateway.handle(method, params)

    def drain_notifications(self) -> list[dict]:
        notes = []
        while True:
            try:
                notes.append(self._notifications.get_nowait())
            except queue.Empty:
                break
        return notes

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._null_reader.close()
        try:
            self.gateway.close()
        except Exception:
            pass
        try:
            self.gateway._end_session()  # noqa: SLF001
        except Exception:
            pass


def _make_session_audit(policy, session_id: str) -> Audit:
    """Create a per-session Audit.

    If audit_log is a directory path, write to audit-<session_id>.jsonl inside it.
    Otherwise use the standard Audit.for_policy() (all sessions share one file).
    """
    if policy.audit_log and policy.audit_log_dir:
        from pathlib import Path
        log_path = policy.audit_log / f"audit-{session_id}.jsonl"
        return Audit(log_path)
    return Audit.for_policy(policy)


# ─── session manager ──────────────────────────────────────────────────────────

class _SessionManager:
    def __init__(self, max_sessions: int) -> None:
        self._max = max_sessions
        self._sessions: dict[str, HttpGatewaySession] = {}
        self._lock = threading.Lock()

    def get(self, session_id: str) -> HttpGatewaySession | None:
        with self._lock:
            return self._sessions.get(session_id)

    def create(self, policy, profile: str, client_id: str = "") -> HttpGatewaySession | None:
        """Create a new session. Returns None if at capacity."""
        with self._lock:
            if len(self._sessions) >= self._max:
                return None
            sid = str(uuid.uuid4())
            session = HttpGatewaySession(sid, policy, profile, client_id=client_id)
            self._sessions[sid] = session
            return session

    def remove(self, session_id: str) -> None:
        with self._lock:
            session = self._sessions.pop(session_id, None)
        if session is not None:
            session.close()

    def close_all(self) -> None:
        with self._lock:
            sessions = list(self._sessions.values())
            self._sessions.clear()
        for s in sessions:
            try:
                s.close()
            except Exception:
                pass


# ─── HTTP request handler ─────────────────────────────────────────────────────

class _McpHandler(http.server.BaseHTTPRequestHandler):
    """Handles POST /mcp and GET /health."""

    # Per-connection read timeout: StreamRequestHandler.setup() calls
    # connection.settimeout(self.timeout) when this is set, preventing
    # slow-loris attacks where a client dribbles headers byte-by-byte.
    timeout = _READ_TIMEOUT

    # Suppress default Apache-style request log to stderr; we audit instead.
    def log_message(self, fmt: str, *args) -> None:  # noqa: ARG002
        pass

    def log_error(self, fmt: str, *args) -> None:
        pass

    # ── routing ──────────────────────────────────────────────────────────────

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/health":
            self._reply(200, {"status": "ok"})
        elif self.path == "/mcp":
            self._reply_405(["POST"])
        else:
            self._reply(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/mcp":
            if self.path == "/health":
                self._reply_405(["GET"])
            else:
                self._reply(404, {"error": "not found"})
            return

        # Security checks (order matters: auth before reading the body)
        if not self._check_host():
            self._reply(400, {"error": "invalid host header"})
            return
        auth_ok, client_id, profile_override = self._check_auth()
        if not auth_ok:
            self.server.server_audit.log("auth_failed", ip=self._client_ip(), path=self.path)
            if self.server.jwt_verifier is not None:
                self._reply_401_bearer()
            else:
                self._reply(401, {"error": "unauthorized"})
            return
        if not self._check_origin():
            self._reply(403, {"error": "forbidden: browser access not supported"})
            return
        if not self.server.rate_limiter.allow(self._client_ip()):
            self.server.server_audit.log("rate_limited", ip=self._client_ip(), path=self.path)
            self._reply(429, {"error": "rate limit exceeded"})
            return

        body = self._read_body()
        if body is None:
            return   # _read_body already sent the error

        try:
            msg = json.loads(body)
        except (json.JSONDecodeError, ValueError):
            self._reply_jsonrpc(None, -32700, "parse error")
            return

        if not isinstance(msg, dict):
            self._reply_jsonrpc(None, -32600, "invalid request")
            return

        # Session handling
        sid = self.headers.get("Mcp-Session-Id", "")
        session: HttpGatewaySession | None
        if sid:
            session = self.server.session_manager.get(sid)
            if session is None:
                # Unknown session ID → reject with 404 (do not silently create new session)
                self._reply(404, {"error": "session not found"})
                return
        else:
            session = self.server.session_manager.create(
                self.server.policy, profile_override or self.server.profile,
                client_id=client_id)

        if session is None:
            self._reply(503, {"error": "max sessions reached; try again later"})
            return

        rid = msg.get("id")
        method = msg.get("method", "")
        params = msg.get("params") or {}

        if not isinstance(method, str):
            self._reply_jsonrpc_with_session(rid, -32600, "method must be a string",
                                             session.session_id)
            return

        # G3: quota check — only for tool calls, only in multi-client mode
        if method == "tools/call" and client_id and self.server.quota_tracker is not None:
            client_cfg = next(
                (c for c in self.server.policy.clients if c.name == client_id), None
            )
            if client_cfg is not None:
                allowed, reason, limit = self.server.quota_tracker.check_and_consume(
                    client_id,
                    client_cfg.max_calls_per_minute,
                    client_cfg.max_calls_per_day,
                )
                if not allowed:
                    self.server.server_audit.log(
                        "quota_exceeded",
                        client_id=client_id,
                        reason=reason,
                        limit=limit,
                    )
                    self._reply(429, {"error": f"quota exceeded ({reason})"})
                    return

        from .stdio import RpcError
        try:
            result = session.handle(method, params)
        except RpcError as exc:
            self._reply_jsonrpc_with_session(rid, exc.code, exc.message,
                                             session.session_id)
            return
        except Exception as exc:
            print(f"[mcpwarden-gate serve] internal error: {type(exc).__name__}: {exc}",
                  file=sys.stderr)
            self._reply_jsonrpc_with_session(rid, -32603, "internal error",
                                             session.session_id)
            return

        response = {"jsonrpc": "2.0", "id": rid, "result": result}
        notifications = session.drain_notifications()

        accept = self.headers.get("Accept", "")
        if "text/event-stream" in accept:
            self._send_sse(response, notifications, session.session_id)
        else:
            self._send_json_response(response, session.session_id)

    # ── security helpers ──────────────────────────────────────────────────────

    def _client_ip(self) -> str:
        return self.client_address[0] if self.client_address else "unknown"

    def _check_host(self) -> bool:
        host = self.headers.get("Host", "")
        if not host:
            return False
        expected_host = self.server.bind_host.lower()
        expected_port = str(self.server.bind_port)

        # Handle IPv6 addresses in brackets: "[::1]:8080" or "[::1]"
        if host.startswith("["):
            bracket_end = host.find("]")
            if bracket_end < 0:
                return False
            host_part = host[1:bracket_end].lower()  # strip brackets
            after = host[bracket_end + 1:]
            if after == "":
                port_part = "80"   # default HTTP port when no port specified
            elif after.startswith(":"):
                port_part = after[1:]
            else:
                return False       # malformed
            return host_part == expected_host and port_part == expected_port

        # Regular hostname or IPv4
        if ":" in host:
            parts = host.rsplit(":", 1)
            return parts[0].lower() == expected_host and parts[1] == expected_port

        # No port in header: assume default HTTP port 80; must match configured port
        return host.lower() == expected_host and "80" == expected_port

    def _check_auth(self) -> "tuple[bool, str, str | None]":
        """Return (ok, client_id, profile_override).

        client_id is the ``sub`` claim from a JWT, the client name in multi-client
        mode, or ``""`` for static-token mode.
        profile_override is the client's profile in multi-client mode, else None.
        On failure returns (False, "", None).
        """
        import datetime as _dt
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return False, "", None

        if self.server.jwt_verifier is not None:
            # OAuth mode: validate JWT
            token_value = auth[len("Bearer "):]
            from .oauth import AuthError
            try:
                claims = self.server.jwt_verifier.verify(token_value)
                sub = claims.get("sub", "")
                return True, sub, None
            except AuthError:
                return False, "", None

        if self.server.cloud_auth_verifier is not None:
            # B4: cloud provider auth (AWS/GCP/Azure)
            token_value = auth[len("Bearer "):]
            from .oauth import AuthError
            try:
                identity = self.server.cloud_auth_verifier.verify(token_value)
                return True, identity, None
            except AuthError:
                return False, "", None

        # G1: multi-client mode (named clients with token hashes)
        if self.server.policy.clients:
            provided = auth[len("Bearer "):].encode("utf-8")
            provided_hash = "sha256:" + hashlib.sha256(provided).hexdigest()
            today = _dt.date.today().isoformat()
            matched: "str | None" = None
            matched_profile: "str | None" = None
            matched_reason: "str | None" = None
            # Always compare all hashes (timing-safe: no early exit after first match)
            for client in self.server.policy.clients:
                hash_ok = hmac.compare_digest(provided_hash, client.token_hash)
                if hash_ok and matched is None:
                    if client.status == "revoked":
                        matched_reason = "revoked"
                    elif client.expires and client.expires < today:
                        matched_reason = "expired"
                    else:
                        matched = client.name
                        matched_profile = client.profile
            if matched is None:
                if matched_reason:
                    self.server.server_audit.log("auth_failed", reason=matched_reason)
                return False, "", None
            # G1: validate that the client's profile exists in the policy (spec: no fallback)
            # "default" is always valid; any other profile must be declared in [profiles]
            if matched_profile != "default" and matched_profile not in self.server.policy.profiles:
                self.server.server_audit.log("auth_failed", reason="profile_not_found",
                                             client_id=matched)
                return False, "", None
            return True, matched, matched_profile

        # Static token mode (fallback when no [[client]] entries)
        provided = auth[len("Bearer "):].encode("utf-8")
        expected = self.server.token_bytes
        ok = hmac.compare_digest(
            hashlib.sha256(provided).digest(),
            hashlib.sha256(expected).digest(),
        )
        return ok, "", None

    def _reply_401_bearer(self) -> None:
        """401 with WWW-Authenticate: Bearer error="invalid_token" (OAuth mode)."""
        data = json.dumps({"error": "unauthorized"}).encode("utf-8")
        self.send_response(401)
        self.send_header("Content-Type", "application/json")
        self.send_header("WWW-Authenticate", 'Bearer error="invalid_token"')
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        try:
            self.wfile.write(data)
        except OSError:
            pass

    def _check_origin(self) -> bool:
        """Reject if an Origin header is present (no browser access)."""
        return "Origin" not in self.headers

    # ── body reading ──────────────────────────────────────────────────────────

    def _read_body(self) -> bytes | None:
        raw_cl = self.headers.get("Content-Length")

        if raw_cl is not None:
            # Content-Length present: validate and read exactly that many bytes
            try:
                content_length = int(raw_cl)
            except ValueError:
                self._reply(400, {"error": "invalid content-length"})
                return None
            if content_length > _MAX_BODY:
                self._reply(413, {"error": "request body too large"}, close=True)
                return None
            try:
                return self.rfile.read(content_length)
            except OSError:
                return None

        # No Content-Length: stream-read in chunks, enforce 1 MB limit
        chunks: list[bytes] = []
        total = 0
        try:
            while True:
                want = min(65536, _MAX_BODY + 1 - total)
                chunk = self.rfile.read1(want)  # type: ignore[attr-defined]
                if not chunk:
                    break
                total += len(chunk)
                if total > _MAX_BODY:
                    self._reply(413, {"error": "request body too large"}, close=True)
                    return None
                chunks.append(chunk)
        except OSError:
            return None
        return b"".join(chunks)

    # ── response helpers ──────────────────────────────────────────────────────

    def _reply(self, status: int, body: dict, *, close: bool = False) -> None:
        data = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        if close:
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()
        try:
            self.wfile.write(data)
        except OSError:
            pass

    def _reply_405(self, allow: list[str]) -> None:
        data = json.dumps({"error": "method not allowed"}).encode("utf-8")
        self.send_response(405)
        self.send_header("Content-Type", "application/json")
        self.send_header("Allow", ", ".join(allow))
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        try:
            self.wfile.write(data)
        except OSError:
            pass

    def _reply_jsonrpc(self, rid, code: int, message: str) -> None:
        body = {"jsonrpc": "2.0", "id": rid, "error": {"code": code, "message": message}}
        data = json.dumps(body).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        try:
            self.wfile.write(data)
        except OSError:
            pass

    def _reply_jsonrpc_with_session(self, rid, code: int, message: str,
                                    session_id: str) -> None:
        body = {"jsonrpc": "2.0", "id": rid, "error": {"code": code, "message": message}}
        data = json.dumps(body).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Mcp-Session-Id", session_id)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        try:
            self.wfile.write(data)
        except OSError:
            pass

    def _send_json_response(self, response: dict, session_id: str) -> None:
        data = json.dumps(response).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Mcp-Session-Id", session_id)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        try:
            self.wfile.write(data)
        except OSError:
            pass

    def _send_sse(self, response: dict, notifications: list[dict],
                  session_id: str) -> None:
        """Send the response (and any notifications) as an SSE stream."""
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Mcp-Session-Id", session_id)
        self.end_headers()

        def _sse_event(msg: dict) -> bytes:
            data = json.dumps(msg, ensure_ascii=False)
            return f"data: {data}\n\n".encode("utf-8")

        try:
            self.wfile.write(_sse_event(response))
            for note in notifications:
                self.wfile.write(_sse_event(note))
            self.wfile.flush()
        except OSError:
            pass


# ─── threaded HTTP server ─────────────────────────────────────────────────────

class _McpServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address: tuple, handler, policy, profile: str,
                 token: str, max_sessions: int | None = None,
                 jwt_verifier=None, cloud_auth_verifier=None) -> None:
        super().__init__(server_address, handler)
        self.policy = policy
        self.profile = profile
        self.token_bytes = token.encode("utf-8") if token else b""
        self.bind_host = server_address[0]
        self.bind_port = server_address[1]
        self.rate_limiter = _RateLimiter()
        effective_max = max_sessions if max_sessions is not None else policy.max_sessions
        self.session_manager = _SessionManager(effective_max)
        self.server_audit = Audit.for_policy(policy)
        self.timeout = _READ_TIMEOUT
        self.jwt_verifier = jwt_verifier         # None → no OAuth mode
        self.cloud_auth_verifier = cloud_auth_verifier  # None → no cloud auth mode
        # G3: quota tracker (None when no [[client]] entries define any limits)
        if policy.clients and any(
            c.max_calls_per_minute or c.max_calls_per_day for c in policy.clients
        ):
            from .quota import QuotaTracker
            self.quota_tracker = QuotaTracker(policy_path=getattr(policy, "lockfile", None))
        else:
            self.quota_tracker = None


# ─── entry point ─────────────────────────────────────────────────────────────

def run_serve(policy, profile: str, host: str, port: int, token: str,
              max_sessions: int | None = None) -> int:
    """Start the HTTP MCP server. Blocks until interrupted.

    Returns exit code (0 or 2).
    """
    has_oauth = getattr(policy, "oauth", None) is not None
    has_cloud_auth = getattr(policy, "cloud_auth", None) is not None
    has_any_auth = has_oauth or has_cloud_auth or bool(policy.clients)

    if has_oauth and token:
        print("[mcpwarden-gate serve] error: [gateway.oauth] and --token/MCPWARDEN_TOKEN "
              "are mutually exclusive; remove one of them",
              file=sys.stderr)
        return 2

    if has_cloud_auth and token:
        print("[mcpwarden-gate serve] error: cloud_auth_provider and --token/MCPWARDEN_TOKEN "
              "are mutually exclusive; remove one of them",
              file=sys.stderr)
        return 2

    if has_oauth and has_cloud_auth:
        print("[mcpwarden-gate serve] error: [gateway.oauth] and cloud_auth_provider "
              "are mutually exclusive; use one at a time",
              file=sys.stderr)
        return 2

    if not has_any_auth and not token:
        print("[mcpwarden-gate serve] error: a bearer token is required "
              "(--token or MCPWARDEN_TOKEN); refusing to start without one",
              file=sys.stderr)
        return 2

    jwt_verifier = None
    if has_oauth:
        from .oauth import JwtVerifier
        jwt_verifier = JwtVerifier(policy.oauth)
        # Warm-up: attempt to fetch JWKS; failures are warnings only
        try:
            jwt_verifier._get_jwks()
            print("[mcpwarden-gate serve] JWKS fetched successfully", file=sys.stderr)
        except Exception as exc:
            print(f"[mcpwarden-gate serve] warning: JWKS prefetch failed: {exc} "
                  "(will retry on first request)", file=sys.stderr)

    cloud_auth_verifier = None
    if has_cloud_auth:
        from .cloud_auth import CloudAuthVerifier
        cloud_auth_verifier = CloudAuthVerifier(policy.cloud_auth)
        cloud_auth_verifier.warmup()

    server = _McpServer((host, port), _McpHandler, policy, profile, token,
                        max_sessions=max_sessions, jwt_verifier=jwt_verifier,
                        cloud_auth_verifier=cloud_auth_verifier)

    def _sigterm_handler(signum, frame):
        # Run shutdown in a background thread to avoid blocking the signal handler
        threading.Thread(target=server.shutdown, daemon=True).start()

    try:
        signal.signal(signal.SIGTERM, _sigterm_handler)
    except (OSError, ValueError):
        # signal.signal() fails when called from a non-main thread (e.g. tests)
        pass

    try:
        print(f"[mcpwarden-gate serve] listening on http://{host}:{port}/mcp",
              file=sys.stderr)
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.session_manager.close_all()
        server.server_close()
    return 0
