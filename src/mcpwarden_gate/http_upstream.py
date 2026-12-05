"""HTTP/SSE upstream transport for the MCP gateway (B1).

Implements the Streamable HTTP MCP transport (MCP 2025-11-25):
  POST {url}  Content-Type: application/json
              Accept: application/json, text/event-stream
  Mcp-Session-Id header sent after initialize.

Security invariants:
  - Only stdlib: http.client, urllib, ssl, threading, queue, json, re, os
  - Auth header values are never logged (passed through, not inspected)
  - No proxy support: http.client connects directly (no proxy env-vars read)
  - TLS certificate is verified by default; self-signed only via tls_verify=False
  - Redirects: only to same origin (scheme + host + port, normalized); max 5; fail on cross-host
  - User-Agent: mcpwarden-gate/1.1.0
"""

from __future__ import annotations

import http.client
import itertools
import json
import os
import queue
import re
import ssl
import threading
import urllib.parse

from .stdio import MAX_NOTIFICATIONS, MAX_TOOL_PAGES, PROTOCOL_VERSION, RpcError, UpstreamDisconnected
from . import secret as _secret

USER_AGENT = "mcpwarden-gate/1.1.0"
_ENV_VAR_RE = re.compile(r'\$\{([^}]+)\}')
_MAX_RESPONSE = 10 * 1024 * 1024   # 10 MB: cap on a single JSON response body


def resolve_headers(headers: dict[str, str], env_passthrough: list[str], server_name: str = "",
                    env: "dict | None" = None) -> dict[str, str]:
    """Substitute ${VAR} in header values using the environment.

    ``env_passthrough`` is ignored here (validation happens at load time in config.py);
    this only resolves variables. Raises ``ValueError`` if a variable is not set.
    Header values with their substituted tokens are NEVER logged.
    """
    if env is None:
        env = os.environ
    result = {}
    for name, value in headers.items():
        if _secret.is_secret(value):
            # G2: resolve secret: URI — value is never logged
            result[name] = _secret.resolve_secret(value, server_name=server_name)
            continue
        def _replacer(m, _env=env, _name=server_name):
            var = m.group(1)
            val = _env.get(var)
            if val is None:
                raise ValueError(
                    f"server '{_name}': env var ${{{var}}} (in http_headers) is set in "
                    f"env_passthrough but not found in the environment")
            return val
        result[name] = _ENV_VAR_RE.sub(_replacer, value)
    return result


def inject_oauth_bearer(headers: "dict[str, str]", server_name: str, server_config: "object") -> "dict[str, str]":
    """Return a copy of ``headers`` with an ``Authorization: Bearer <token>`` header added
    when the server config has OAuth client fields.

    Raises ``RuntimeError`` when the server requires OAuth but no valid token is stored.
    Call ``mcpwarden-gate oauth-login <server>`` to obtain a token first.
    """
    from .config import server_has_oauth
    if not server_has_oauth(server_config):  # type: ignore[arg-type]
        return headers
    from .oauth_client import OAuthClient, OAuthClientConfig, TokenStore, _default_state_dir
    cfg = OAuthClientConfig(
        client_id=server_config.oauth_client_id,  # type: ignore[union-attr]
        authorization_endpoint=server_config.oauth_authorization_endpoint,  # type: ignore[union-attr]
        token_endpoint=server_config.oauth_token_endpoint,  # type: ignore[union-attr]
        scopes=list(server_config.oauth_scopes),  # type: ignore[union-attr]
    )
    store = TokenStore(_default_state_dir())
    client = OAuthClient(cfg, store)
    token = client.get_access_token(server_name)
    if token is None:
        raise RuntimeError(
            f"Not logged in to server '{server_name}'. "
            f"Run: mcpwarden-gate oauth-login {server_name}"
        )
    h = dict(headers)
    h["Authorization"] = f"Bearer {token}"
    return h


def _make_ssl_context(tls_verify: bool) -> ssl.SSLContext:
    if tls_verify:
        ctx = ssl.create_default_context()
    else:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _parse_sse_stream(resp, request_id, notifications: queue.Queue) -> dict:
    """Read an SSE response stream. Returns the JSON-RPC response matching request_id.
    Any notifications are queued. Raises RpcError if stream ends without a matching response."""
    data_lines: list[str] = []

    while True:
        raw = resp.readline()
        if not raw:
            break
        if isinstance(raw, bytes):
            try:
                line = raw.decode("utf-8")
            except UnicodeDecodeError:
                continue
        else:
            line = raw
        line = line.rstrip("\r\n")

        if line.startswith("event:"):
            pass  # event type is not used for routing; JSON-RPC content determines dispatch
        elif line.startswith("data:"):
            data_lines.append(line[5:].lstrip(" "))
            if sum(len(l) for l in data_lines) > _MAX_RESPONSE:
                raise RpcError(-32001, "SSE event too large")
        elif line == "":
            # End of SSE event
            if data_lines:
                data = "\n".join(data_lines)
                data_lines = []
                try:
                    msg = json.loads(data)
                except (ValueError, UnicodeDecodeError):
                    continue
                if not isinstance(msg, dict):
                    continue
                msg_id = msg.get("id")
                if "id" in msg and ("result" in msg or "error" in msg):
                    if msg_id == request_id:
                        return msg
                    # Response to a different request (batch not supported); ignore
                elif "method" in msg and "id" not in msg:
                    # Server notification
                    try:
                        notifications.put_nowait(msg)
                    except queue.Full:
                        pass
            else:
                data_lines = []

    raise RpcError(-32001, "SSE stream ended without a matching response")


class HttpUpstream:
    """MCP client over Streamable HTTP (MCP 2025-11-25). Same interface as stdio.Upstream."""

    def __init__(self, name: str, url: str, headers: dict[str, str],
                 tls_verify: bool = True, timeout: float = 30.0):
        self.name = name
        self.url = url
        self.timeout = timeout
        self._headers = headers          # already-substituted headers (never logged)
        self._tls_verify = tls_verify
        self._session_id: str | None = None
        self._ids = itertools.count(1)
        self._dead = ""
        self._lock = threading.Lock()
        self.notifications: queue.Queue = queue.Queue(maxsize=MAX_NOTIFICATIONS)
        self.server_info: dict = {}

        parsed = urllib.parse.urlparse(url)
        self._scheme = parsed.scheme.lower()
        self._hostname = parsed.hostname or ""
        self._port = parsed.port
        self._path = parsed.path or "/"
        if parsed.query:
            self._path += "?" + parsed.query

    def _make_conn(self) -> "http.client.HTTPConnection | http.client.HTTPSConnection":
        """Open a new TCP connection (no auto-redirect)."""
        h, p = self._hostname, self._port
        if self._scheme == "https":
            ctx = _make_ssl_context(self._tls_verify)
            return (http.client.HTTPSConnection(h, p, context=ctx, timeout=self.timeout)
                    if p else http.client.HTTPSConnection(h, context=ctx, timeout=self.timeout))
        return (http.client.HTTPConnection(h, p, timeout=self.timeout)
                if p else http.client.HTTPConnection(h, timeout=self.timeout))

    def _build_headers(self, include_session: bool = True) -> dict:
        h = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "User-Agent": USER_AGENT,
        }
        h.update(self._headers)
        if include_session:
            with self._lock:
                sid = self._session_id
            if sid is not None:
                h["Mcp-Session-Id"] = sid
        return h

    def _post_raw(self, body_bytes: bytes, path: str, headers: dict,
                  ) -> "http.client.HTTPResponse":
        """POST body_bytes to path and return the response (no redirect logic, no body read).

        http.client connects directly — it does not read proxy environment variables,
        so no proxy manipulation is needed or performed here.
        """
        conn = self._make_conn()
        conn.request("POST", path, body=body_bytes, headers=headers)
        return conn.getresponse(), conn

    def _post(self, body: dict, is_notification: bool = False) -> "dict | None":
        """POST a JSON-RPC message. Returns the parsed response dict, or None for notifications."""
        body_bytes = json.dumps(body, ensure_ascii=False).encode("utf-8")
        headers = self._build_headers()
        request_id = body.get("id")

        # Determine original host info for redirect checks
        orig_scheme = self._scheme
        orig_host = self._hostname.lower()
        orig_port = self._port

        path = self._path
        redirect_count = 0
        conn_to_close = None

        try:
            while True:
                try:
                    resp, conn_to_close = self._post_raw(body_bytes, path, headers)
                except ssl.SSLError as exc:
                    raise RpcError(-32001, f"tls_error: {type(exc).__name__}: {exc}") from None
                except (http.client.RemoteDisconnected, http.client.CannotSendRequest,
                        http.client.BadStatusLine, BrokenPipeError,
                        ConnectionAbortedError, EOFError) as exc:
                    # Mid-request disconnects: fail-closed (UpstreamDisconnected ends the session)
                    raise UpstreamDisconnected(self.name, f"{type(exc).__name__}") from None
                except (OSError, ConnectionError) as exc:
                    raise RpcError(-32001, f"connection_refused: {type(exc).__name__}: {exc}") from None

                if resp.status in (301, 302, 303, 307, 308):
                    location = resp.getheader("Location", "")
                    try:
                        resp.read()
                    except Exception:
                        pass
                    try:
                        conn_to_close.close()
                    except Exception:
                        pass
                    conn_to_close = None

                    if redirect_count >= 5:
                        raise RpcError(-32001, "redirect_loop: too many redirects")
                    redirect_count += 1

                    # Resolve relative Location URLs against the current URL
                    _current_base = (f"{orig_scheme}://{orig_host}"
                                     + (f":{orig_port}" if orig_port else "")
                                     + path)
                    location = urllib.parse.urljoin(_current_base, location)
                    loc = urllib.parse.urlparse(location)
                    loc_host = (loc.hostname or "").lower()
                    loc_scheme = (loc.scheme or "").lower()
                    loc_port = loc.port

                    # Normalize default ports (https → 443, http → 80) before comparing
                    def _norm_port(scheme: str, port: "int | None") -> int:
                        if port is None:
                            return 443 if scheme == "https" else 80
                        return port

                    if (loc_host != orig_host or loc_scheme != orig_scheme
                            or _norm_port(loc_scheme, loc_port) != _norm_port(orig_scheme, orig_port)):
                        raise RpcError(-32001,
                                       f"redirect_blocked: redirect to different host "
                                       f"({loc_scheme}://{loc_host})")
                    path = (loc.path or "/") + (("?" + loc.query) if loc.query else "")
                    continue  # follow redirect

                # Store session ID from response header (never log its value)
                # Lock guards the read-then-write to avoid a race when two
                # concurrent callers both see _session_id is None and both set it.
                sid = resp.getheader("Mcp-Session-Id")
                if sid and self._session_id is None:
                    with self._lock:
                        if self._session_id is None:
                            self._session_id = sid

                if is_notification:
                    try:
                        resp.read()
                    except Exception:
                        pass
                    return None

                ct = (resp.getheader("Content-Type") or "").lower()
                if "text/event-stream" in ct:
                    result = _parse_sse_stream(resp, request_id, self.notifications)
                    return result
                else:
                    data = resp.read(_MAX_RESPONSE + 1)
                    if len(data) > _MAX_RESPONSE:
                        raise RpcError(-32001, "http_error: response too large")
                    if resp.status >= 400:
                        raise RpcError(-32001, f"http_error: HTTP {resp.status}")
                    try:
                        return json.loads(data)
                    except (ValueError, UnicodeDecodeError):
                        raise RpcError(-32603, "protocol_error: invalid JSON response") from None

        except RpcError:
            raise
        except (http.client.RemoteDisconnected, http.client.CannotSendRequest,
                http.client.BadStatusLine, ConnectionResetError, BrokenPipeError,
                ConnectionAbortedError, EOFError) as exc:
            raise UpstreamDisconnected(self.name, f"{type(exc).__name__}") from None
        except (OSError, ConnectionError) as exc:
            raise RpcError(-32001, f"connection_refused: {type(exc).__name__}") from None
        finally:
            if conn_to_close is not None:
                try:
                    conn_to_close.close()
                except Exception:
                    pass

    def request(self, method: str, params: "dict | None" = None) -> dict:
        """Send a JSON-RPC request and return the result dict. Thread-safe per call."""
        with self._lock:
            if self._dead:
                raise RpcError(-32001, f"upstream {self.name} unavailable ({self._dead})")

        rid = next(self._ids)
        body = {"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}}

        msg = self._post(body)

        if not isinstance(msg, dict):
            raise RpcError(-32603, f"upstream {self.name}: response is not a JSON object")
        if "error" in msg:
            err = msg["error"] if isinstance(msg["error"], dict) else {}
            code = err.get("code", -32603)
            message = err.get("message", "upstream error")
            raise RpcError(
                code if isinstance(code, int) and not isinstance(code, bool) else -32603,
                message if isinstance(message, str) else "upstream error",
                err.get("data"),
            )
        result = msg.get("result")
        if not isinstance(result, dict):
            raise RpcError(-32603, f"upstream {self.name}: result is not an object")
        return result

    def notify(self, method: str, params: "dict | None" = None) -> None:
        body = {"jsonrpc": "2.0", "method": method, "params": params or {}}
        try:
            self._post(body, is_notification=True)
        except (RpcError, UpstreamDisconnected, OSError):
            pass  # notifications are fire-and-forget

    def initialize(self) -> dict:
        result = self.request("initialize", {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "mcpwarden-gate", "version": "1.1.0.dev0"},
        })
        self.notify("notifications/initialized")
        info = result.get("serverInfo", {})
        self.server_info = info if isinstance(info, dict) else {}
        return result

    def list_tools(self) -> list[dict]:
        tools, cursor, seen = [], None, set()
        for _ in range(MAX_TOOL_PAGES):
            result = self.request("tools/list", {"cursor": cursor} if cursor else {})
            page = result.get("tools", [])
            if isinstance(page, list):
                tools += [t for t in page if isinstance(t, dict) and isinstance(t.get("name"), str)]
            cursor = result.get("nextCursor")
            if not cursor:
                return tools
            if not isinstance(cursor, str) or cursor in seen:
                raise RpcError(-32603, f"upstream {self.name}: tools/list pagination does not end")
            seen.add(cursor)
        raise RpcError(-32603, f"upstream {self.name}: more than {MAX_TOOL_PAGES} pages of tools")

    def drain_notifications(self) -> list[dict]:
        out = []
        while not self.notifications.empty():
            try:
                out.append(self.notifications.get_nowait())
            except queue.Empty:
                break
        return out

    def close(self) -> None:
        with self._lock:
            self._dead = self._dead or "closed"
