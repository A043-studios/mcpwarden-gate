"""The HTTP side of the dashboard (docs/SPEC-ui.md, B2): ``http.server.ThreadingHTTPServer``, loopback only.

Rules the code keeps:

* only ``GET`` and ``HEAD`` (anything else: 405); no request body is ever read; nothing is written
  to disk anywhere. The one exception is ``--inbox`` (docs/SPEC-inbox.md, 5): then, and only then, one ``POST``
  endpoint exists (``/api/v1/inbox/<id>/decision``), guarded by the token, a CSRF value, a mandatory own ``Origin``,
  a JSON content type, a 1 KB body and a rate limit; it writes one signed decision file and nothing else;
* every request is checked against DNS rebinding and cross-site use (``Host``, ``Origin``,
  ``Sec-Fetch-Site``) before anything else; never a CORS header;
* every ``/api/`` path needs ``Authorization: Bearer <token>`` (exactly ``Bearer `` and the token, compared
  with ``hmac.compare_digest``, no blank is ignored), except ``/api/v1/handoff``, which trades the one-time
  code that the browser starter was given for the token (see ``Handoff``); the static files (a fixed list,
  read once at start) carry no data and need no token;
* every answer carries the same security headers, the HTML a CSP without ``unsafe-*``;
* errors are JSON ``{"error": "<code>"}``: never a traceback, a path or a part of the log;
* limits: request line 2 KB, header block 16 KB, 10 s to send a request, 64 connections, 8 streams;
* no access log (the server's own ``log_message`` is not used; nothing is printed per request).

The request is parsed here (not by ``BaseHTTPRequestHandler``) so that the limits hold exactly.
"""

from __future__ import annotations

import errno
import hashlib
import hmac
import json
import re
import secrets
import select
import socket
import socketserver
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

from mcpwarden_gate.inbox import DecisionError, load_json

from . import api, rbac
from .inbox import InboxService

MAX_REQUEST_LINE = 2048 + 32     # a path of 2 KB plus method and version
MAX_HEADERS = 16 * 1024
MAX_HEADER_COUNT = 100
READ_TIMEOUT = 10.0              # seconds to receive one whole request
MAX_CONNECTIONS = 64
MAX_STREAMS = 8
HEARTBEAT = 15.0                 # seconds between heartbeats on the stream
WRITE_TIMEOUT = 10.0             # seconds a client may block a write (a stalled stream is dropped)

STATIC_DIR = Path(__file__).resolve().parent / "static"
# The files that are served come from the checked-in build of the interface (``static/``, the content of
# ``ui/frontend/dist``): its ``manifest.json`` lists every file with size and sha256, and the allowlist of static
# paths is generated from it (``load_static``). The content type is fixed by the extension, never taken from a file.
CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".svg": "image/svg+xml",
    ".ico": "image/x-icon",
    ".png": "image/png",
    ".webp": "image/webp",
    ".woff2": "font/woff2",
    ".json": "application/json",
}
MANIFEST_NAME = "manifest.json"
MAX_MANIFEST_BYTES = 1_000_000
MAX_STATIC_FILES = 300
MAX_STATIC_BYTES = 16 * 1024 * 1024
_STATIC_PATH = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.\-]*(?:/[A-Za-z0-9_][A-Za-z0-9_.\-]*)*\Z")
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; "
       "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
SECURITY_HEADERS = (
    ("Cache-Control", "no-store"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("Cross-Origin-Resource-Policy", "same-origin"),
    ("X-Frame-Options", "DENY"),
)
_TOKEN_CHARS = re.compile(rb"[\x21-\x7e]+\Z")
_HEADER_NAME = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+\Z")
_METHOD = re.compile(rb"[A-Z]{1,16}\Z")
_DECISION_PATH = re.compile(r"/api/v1/inbox/([^/?#]{0,80})/decision\Z")
_REQUEST_ID = re.compile(r"[0-9a-f]{32}\Z")
MAX_POST_BODY = 1024
MAX_CONFIG_POST = 65536      # max body for any POST /api/v1/config/* endpoint (add_server worst-case: 32×500-byte args ≈ 16 KB)
_DECISION_STATUS = {"expired": 410, "not_found": 404, "already_decided": 409, "bad_request": 400, "unavailable": 503}
_MANAGE_PROPOSAL_APPLY = re.compile(r"/api/v1/manage/proposals/([0-9a-f]{32})/apply\Z")
_MANAGE_PROPOSAL_ID = re.compile(r"/api/v1/manage/proposals/([0-9a-f]{32})\Z")
_SERVER_PATH = re.compile(r"/api/v1/servers/([A-Za-z0-9_-]{1,80})\Z")
_TOOL_CALL_PATH = re.compile(r"/api/v1/servers/([A-Za-z0-9_-]{1,80})/tool-call\Z")
_OAUTH_PATH = re.compile(r"/api/v1/servers/([A-Za-z0-9_-]{1,80})/oauth\Z")
_OAUTH_START_PATH = re.compile(r"/api/v1/servers/([A-Za-z0-9_-]{1,80})/oauth/start\Z")
_POLICY_DRYRUN_PATH = "/api/v1/policy/dry-run"
MAX_PROBE_POST_BODY = 4096
MAX_MANAGE_POST_BODY = 16384
_MANAGE_RATE_LIMIT = 30
_MANAGE_RATE_WINDOW = 60.0
_CONFIG_POST_PATHS = frozenset({
    "/api/v1/config/servers",
    "/api/v1/config/servers/update",
    "/api/v1/config/gateway",
    "/api/v1/config/controls",
    "/api/v1/config/profiles",
    "/api/v1/config/profiles/update",
    "/api/v1/config/servers/delete",
    "/api/v1/config/profiles/delete",
    "/api/v1/config/tools",
    "/api/v1/config/tools/update",
    "/api/v1/config/custom-clients",
})
# Path prefixes that can legitimately receive POST requests; used to gate the RBAC
# pre-check so that POST to a completely unknown /api/v1/ path returns 404, not 403.
_KNOWN_POST_PREFIXES: tuple[str, ...] = (
    "/api/v1/inbox/",
    "/api/v1/config/",
    "/api/v1/manage/",
    "/api/v1/servers/",
    "/api/v1/policy/",
    "/api/v1/replay",
)


def _build_toml_snippet(name: str, transport: str, trust: str, command: list, url: str) -> str:
    lines = ["[[servers]]", f'name = "{name}"', f'trust = "{trust}"']
    if transport == "http":
        lines.append(f'transport = "http"')
        lines.append(f'url = "{url}"')
    else:
        cmd_parts = ", ".join(f'"{c}"' for c in command)
        lines.append(f"command = [{cmd_parts}]")
    return "\n".join(lines) + "\n"


def build_response(status: int, body: bytes = b"", *, content_type: str = "application/json",
                   extra: tuple = (), head_only: bool = False) -> bytes:
    """One complete HTTP/1.1 answer (the connection is closed after it)."""
    try:
        phrase = HTTPStatus(status).phrase
    except ValueError:
        phrase = "Error"
    lines = [f"HTTP/1.1 {status} {phrase}", f"Content-Type: {content_type}", f"Content-Length: {len(body)}",
             "Connection: close"]
    lines += [f"{k}: {v}" for k, v in SECURITY_HEADERS]
    if content_type.startswith(("text/html", "image/svg+xml")):      # an svg opened on its own must not run a script either
        lines.append(f"Content-Security-Policy: {CSP}")
    lines += [f"{k}: {v}" for k, v in extra]
    head = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")
    return head if head_only else head + body


def error_response(status: int, code: str, *, extra: tuple = (), head_only: bool = False) -> bytes:
    return build_response(status, json.dumps({"error": code}).encode("ascii"), extra=extra, head_only=head_only)


def _manage_err(exc) -> bytes:
    return error_response(getattr(exc, "http", 400), getattr(exc, "code", "manage_error"))


def _proposal_dict(p) -> dict:
    return {"id": p.id, "base_sha256": p.base_sha256, "new_sha256": p.new_sha256,
            "changes": p.changes, "notes": p.notes, "widening": p.widening, "unrated": p.unrated,
            "display_sha256": p.display_sha256, "confirm": p.confirm, "confirm_reason": p.confirm_reason,
            "expires_in_s": p.expires_in_s, "command": p.command}


def _escalation_dict(e) -> dict:
    return {"n": e.n, "z": e.z}


class StaticError(Exception):
    """The build of the interface is missing or does not match its manifest: the server does not start."""


def load_static(static_dir: Path | None = None) -> dict[str, tuple[bytes, str]]:
    """The static files of the interface: ``path -> (bytes, content type)``, from ``manifest.json``.

    Only the files that the manifest lists are served (plus ``/`` and ``/index.html`` for its entry page and
    ``/manifest.json``). Every file is read once, here, and must have the size and the sha256 that the manifest
    says; a missing manifest, a path that is not a plain relative one, a type without a fixed content type, a file
    that is missing, a link, or a checksum that does not match is a ``StaticError`` (exit 2, nothing is served).
    Files in the directory that the manifest does not list are never served."""
    root = Path(static_dir) if static_dir is not None else STATIC_DIR
    mpath = root / MANIFEST_NAME
    try:
        raw = mpath.read_bytes()
    except OSError:
        raise StaticError(f"the interface build is missing: no {MANIFEST_NAME} in the static directory") from None
    if len(raw) > MAX_MANIFEST_BYTES:
        raise StaticError(f"{MANIFEST_NAME} is too large")
    try:
        manifest = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeError):
        raise StaticError(f"{MANIFEST_NAME} is not valid JSON") from None
    if not isinstance(manifest, dict) or manifest.get("manifest_version") != 1 or not isinstance(manifest.get("files"), list):
        raise StaticError(f"{MANIFEST_NAME} has an unknown form")
    entries = manifest["files"]
    if not entries or len(entries) > MAX_STATIC_FILES:
        raise StaticError(f"{MANIFEST_NAME} lists no files or too many")
    out: dict[str, tuple[bytes, str]] = {}
    total = 0
    for item in entries:
        if not isinstance(item, dict):
            raise StaticError(f"{MANIFEST_NAME}: an entry is not an object")
        rel, size, digest = item.get("path"), item.get("size"), item.get("sha256")
        if not isinstance(rel, str) or not _STATIC_PATH.match(rel) or ".." in rel.split("/") or rel == MANIFEST_NAME:
            raise StaticError(f"{MANIFEST_NAME}: not an allowed path: {rel!r}"[:200])
        ctype = CONTENT_TYPES.get(Path(rel).suffix.lower())
        if ctype is None or Path(rel).suffix != Path(rel).suffix.lower() or ctype == CONTENT_TYPES[".json"]:
            raise StaticError(f"{MANIFEST_NAME}: no fixed content type for {rel!r}"[:200])
        if item.get("content_type") != ctype:
            raise StaticError(f"{MANIFEST_NAME}: content type of {rel} does not match its extension")
        if f"/{rel}" in out:
            raise StaticError(f"{MANIFEST_NAME}: {rel} is listed twice")
        if not isinstance(size, int) or isinstance(size, bool) or size < 0 or not isinstance(digest, str) or not _SHA256.match(digest):
            raise StaticError(f"{MANIFEST_NAME}: size or sha256 of {rel} is not valid")
        target = root / rel
        try:
            node = target
            while node != root:                       # the file and every directory below the static directory
                if node.is_symlink():
                    raise StaticError(f"{rel} is a link")
                node = node.parent
            data = target.read_bytes()
        except OSError:
            raise StaticError(f"the interface build is incomplete: {rel} is missing") from None
        if len(data) != size or hashlib.sha256(data).hexdigest() != digest:
            raise StaticError(f"the interface build does not match {MANIFEST_NAME}: {rel} has another size or sha256")
        total += len(data)
        if total > MAX_STATIC_BYTES:
            raise StaticError("the interface build is too large")
        out[f"/{rel}"] = (data, ctype)
    entry = manifest.get("entry", "index.html")
    if not isinstance(entry, str) or f"/{entry}" not in out or not entry.endswith(".html"):
        raise StaticError(f"{MANIFEST_NAME}: the entry page is not a listed html file")
    page = out[f"/{entry}"]
    out["/"] = page
    out["/index.html"] = page
    out["/" + MANIFEST_NAME] = (raw, CONTENT_TYPES[".json"])
    return out


class Handoff:
    """The one-time code that the browser starter gets instead of the token (the token would stand in the
    argument list of the starter and in the browser history). The page trades the code for the token once
    (``GET /api/v1/handoff`` with ``X-Handoff: <code>``).

    A code is ``secrets.token_urlsafe(16)``, valid for ``TTL`` seconds, redeemable once, compared in constant
    time; after ``MAX_FAIL`` wrong attempts it is void. A new ``issue`` replaces the old code."""
    TTL = 30.0
    MAX_FAIL = 5

    def __init__(self, clock=time.monotonic):
        self._clock = clock
        self._lock = threading.Lock()
        self._code: bytes | None = None
        self._issued = 0.0
        self._fails = 0

    def issue(self) -> str:
        code = secrets.token_urlsafe(16)
        with self._lock:
            self._code, self._issued, self._fails = code.encode("ascii"), self._clock(), 0
        return code

    def redeem(self, code) -> bool:
        with self._lock:
            if self._code is None:
                return False
            if self._clock() - self._issued > self.TTL:
                self._code = None
                return False
            try:
                given = code.encode("utf-8") if isinstance(code, str) and len(code) <= 256 else None
            except UnicodeError:
                given = None
            if given is not None and hmac.compare_digest(given, self._code):
                self._code = None
                return True
            self._fails += 1
            if self._fails >= self.MAX_FAIL:
                self._code = None
            return False


def port_taken(port: int) -> bool:
    """Does anything answer on this port on loopback? A listener on the wildcard address (0.0.0.0 or ::) holds
    the port for 127.0.0.1 too, but with ``SO_REUSEADDR`` the bind still succeeds, so we ask by connecting
    (a connect that times out means a full backlog: somebody listens)."""
    targets = [(socket.AF_INET, "127.0.0.1")]
    if socket.has_ipv6:
        targets.append((socket.AF_INET6, "::1"))
    for family, addr in targets:
        try:
            s = socket.socket(family, socket.SOCK_STREAM)
        except OSError:
            continue
        try:
            s.settimeout(0.5)
            s.connect((addr, port))
            return True
        except TimeoutError:
            return True
        except OSError:
            pass
        finally:
            s.close()
    return False


class UIServer(ThreadingHTTPServer):
    """Loopback only by default; ``bind_host="0.0.0.0"`` for container use (see ``--bind-in-container``).
    ``ctx`` is the shared state of the handlers."""
    daemon_threads = True
    block_on_close = False
    request_queue_size = 64

    def __init__(self, port: int, hub: api.Hub, token: str, policy_json: bytes, handoff: Handoff | None = None,
                 inbox: InboxService | None = None, static: dict[str, tuple[bytes, str]] | None = None,
                 config: api.ConfigService | None = None, registry: rbac.TokenRegistry | None = None,
                 *, bind_host: str = "127.0.0.1", manage=None, policy=None):
        if port and port_taken(port):
            raise OSError(errno.EADDRINUSE, "Address already in use")
        self.hub = hub
        self.inbox = inbox                                       # None: no POST anywhere, no key, no state directory
        self.config = config                                     # None: no TOML writes; set with --policy
        self.handoff = handoff
        self.token = token.encode("ascii")
        self.registry = registry                                 # None: single-token mode (backward compat)
        self.policy_json = policy_json
        self.policy = policy                                     # config.Policy | None; updated after apply/undo
        self.manage = manage                                     # manage.Manager | None; None means read-only
        self.csrf = secrets.token_urlsafe(16)                   # CSRF token for --manage write endpoints
        self._rate: list[float] = []
        self._rate_lock = threading.Lock()
        self.static = static if static is not None else load_static()   # StaticError: nothing is served
        self._slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        self._stream_lock = threading.Lock()
        self.streams = 0
        self.counters = {"requests": 0, "errors": 0, "rejected": 0}
        self._oauth_flows: dict = {}  # state -> {flow, server, token_endpoint, client_id, redirect_uri, created_at}
        self._bind_host = bind_host
        super().__init__((bind_host, port), Handler)
        self.port = self.server_address[1]
        # Host/Origin checks always use the loopback names the browser connects to,
        # regardless of the bind address (which may be 0.0.0.0 in a container).
        self.allowed_hosts = {
            f"127.0.0.1:{self.port}",
            f"localhost:{self.port}",
            f"[::1]:{self.port}",   # IPv6 loopback
        }
        self.allowed_origins = {
            f"http://127.0.0.1:{self.port}",
            f"http://localhost:{self.port}",
            f"http://[::1]:{self.port}",   # IPv6 loopback
        }

    def server_bind(self):
        """Like ``HTTPServer.server_bind`` without ``getfqdn`` (a reverse DNS lookup that can take seconds)."""
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self._bind_host, self.server_address[1]

    def acquire_stream(self) -> bool:
        with self._stream_lock:
            if self.streams >= MAX_STREAMS:
                return False
            self.streams += 1
            return True

    def release_stream(self) -> None:
        with self._stream_lock:
            self.streams -= 1

    # connection limit: over 64 open connections the newcomer gets a 503 and is closed at once
    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            self.counters["rejected"] += 1
            try:
                request.settimeout(1.0)
                request.sendall(error_response(503, "busy"))
            except OSError:
                pass
            self.shutdown_request(request)
            return
        super().process_request(request, client_address)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()

    def handle_error(self, request, client_address):             # no traceback, no address on stderr
        self.counters["errors"] += 1

    def _rate_ok(self) -> bool:
        """True when the write-rate limit has not been reached (at most _MANAGE_RATE_LIMIT per _MANAGE_RATE_WINDOW)."""
        now = time.monotonic()
        with self._rate_lock:
            self._rate = [t for t in self._rate if now - t < _MANAGE_RATE_WINDOW]
            if len(self._rate) >= _MANAGE_RATE_LIMIT:
                return False
            self._rate.append(now)
            return True

    def shutdown_all(self) -> None:
        self.hub.close()                                         # wakes the streams: they end by themselves
        self.shutdown()


class Handler(BaseHTTPRequestHandler):
    """One request per connection (``Connection: close``)."""

    def log_message(self, format, *args):                         # no access log
        pass

    def log_error(self, format, *args):
        pass

    # ------------------------------------------------------------------ reading the request
    def _read_head(self) -> bytes | None:
        """The request line and the headers (up to the empty line), or None when the client is gone
        or too slow. Raises ``_Bad`` for an oversized or broken request."""
        sock: socket.socket = self.request
        deadline = time.monotonic() + READ_TIMEOUT
        buf = b""
        limit = MAX_REQUEST_LINE + MAX_HEADERS + 8
        while True:
            for sep in (b"\r\n\r\n", b"\n\n"):
                cut = buf.find(sep)
                if cut >= 0:
                    self._rest = buf[cut + len(sep):]            # the start of a body, if the client already sent it
                    return buf[:cut]
            first = buf.find(b"\n")
            if first < 0 and len(buf) > MAX_REQUEST_LINE:
                raise _Bad(414, "uri_too_long")
            if len(buf) > limit:
                raise _Bad(431, "headers_too_large")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            sock.settimeout(remaining)
            try:
                chunk = sock.recv(4096)
            except (TimeoutError, OSError):
                return None
            if not chunk:
                return None
            buf += chunk

    def _parse(self, head: bytes):
        lines = head.replace(b"\r\n", b"\n").split(b"\n")
        request_line = lines[0]
        if len(request_line) > MAX_REQUEST_LINE:
            raise _Bad(414, "uri_too_long")
        if sum(len(x) + 2 for x in lines[1:]) > MAX_HEADERS or len(lines) - 1 > MAX_HEADER_COUNT:
            raise _Bad(431, "headers_too_large")
        parts = request_line.split(b" ")
        if len(parts) != 3 or not _METHOD.match(parts[0]) or not parts[2].startswith(b"HTTP/1."):
            raise _Bad(400, "bad_request")
        method, target = parts[0].decode("ascii"), parts[1]
        if len(target) > 2048:
            raise _Bad(414, "uri_too_long")
        if not target.startswith(b"/") or not _TOKEN_CHARS.match(target):
            raise _Bad(400, "bad_request")
        headers: dict[str, str] = {}
        for raw in lines[1:]:
            name, sep, value = raw.partition(b":")
            if not sep or not _HEADER_NAME.match(name):
                raise _Bad(400, "bad_request")
            key = name.decode("ascii").lower()
            if key in headers:
                raise _Bad(400, "bad_request")                    # a repeated header is never needed here
            if key == "authorization":                           # compared exactly: only the blank after the colon goes
                headers[key] = value.lstrip(b" \t").decode("latin-1")
            else:
                headers[key] = value.strip().decode("latin-1")
        return method, target.decode("ascii"), headers

    # ------------------------------------------------------------------ handling
    def handle(self) -> None:
        srv: UIServer = self.server
        srv.counters["requests"] += 1
        sock: socket.socket = self.request
        try:
            try:
                head = self._read_head()
                if head is None:
                    return
                method, target, headers = self._parse(head)
            except _Bad as bad:
                sock.sendall(error_response(bad.status, bad.code))
                return
            self._dispatch(srv, sock, method, target, headers)
        except OSError:
            pass                                                  # the peer is gone: nothing to answer
        except Exception:
            srv.counters["errors"] += 1
            try:
                sock.sendall(error_response(500, "internal"))
            except OSError:
                pass
        finally:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def _dispatch(self, srv: UIServer, sock: socket.socket, method: str, target: str, headers: dict) -> None:
        head_only = method == "HEAD"

        def send(data: bytes) -> None:
            sock.settimeout(WRITE_TIMEOUT)
            sock.sendall(data)

        # 1. who is asking, and from where (DNS rebinding, cross-site requests)
        host = headers.get("host", "").lower()
        if host not in srv.allowed_hosts:
            return send(error_response(421, "misdirected", head_only=head_only))
        if "origin" in headers and headers["origin"].lower() not in srv.allowed_origins:
            return send(error_response(403, "forbidden", head_only=head_only))
        if headers.get("sec-fetch-site", "").lower() == "cross-site":
            return send(error_response(403, "forbidden", head_only=head_only))
        # 2. the method: GET/HEAD always; POST and DELETE only on specific write endpoints
        path, _, query = target.partition("?")
        if method not in ("GET", "HEAD"):
            if method == "POST":
                # RBAC pre-check for POST to API paths (before routing to specific handlers).
                # Only run on paths that could match a real handler; unknown paths get 404 below.
                if srv.registry is not None and path.startswith("/api/v1/") and path != "/api/v1/handoff":
                    if not any(path.startswith(p) for p in _KNOWN_POST_PREFIXES):
                        return send(error_response(404, "not_found"))
                    _sent_post = headers.get("authorization", "")
                    _given_post = _sent_post[7:] if _sent_post[:7].lower() == "bearer " else ""
                    _role_post = srv.registry.lookup(_given_post)
                    if _role_post is None:
                        return send(error_response(401, "unauthorized",
                                                   extra=(("WWW-Authenticate", "Bearer"),)))
                    if not rbac.check_permission(_role_post, "POST", path):
                        _req_post = rbac.min_role_for("POST", path)
                        _body_post = json.dumps({"error": "forbidden", "required_role": _req_post}).encode("ascii")
                        return send(build_response(403, _body_post))
            # inbox decision (only with --inbox)
            if srv.inbox is not None and method == "POST":
                m = _DECISION_PATH.match(path)
                if m is not None:
                    return self._decision(srv, sock, m.group(1), query, headers, send)
                if path == "/api/v1/inbox" or path.startswith("/api/v1/inbox/"):
                    return send(error_response(404, "not_found"))
            # config write endpoints (only with --policy)
            if srv.config is not None and method == "POST" and path in _CONFIG_POST_PATHS:
                return self._config_post(srv, sock, path, query, headers, send)
            # manage write endpoints (only with --manage)
            if srv.manage is not None:
                if method == "POST" and path == "/api/v1/replay":
                    return self._replay_post(srv, sock, query, headers, send)
                if method == "POST" and path == "/api/v1/manage/proposals":
                    return self._manage_propose(srv, sock, query, headers, send)
                _m = _MANAGE_PROPOSAL_APPLY.match(path)
                if method == "POST" and _m:
                    return self._manage_apply(srv, sock, _m.group(1), query, headers, send)
                _m = _MANAGE_PROPOSAL_ID.match(path)
                if method == "DELETE" and _m:
                    return self._manage_discard(srv, sock, _m.group(1), query, headers, send)
                if method == "POST" and path == "/api/v1/manage/undo":
                    return self._manage_undo(srv, sock, query, headers, send)
                if method == "POST" and path == "/api/v1/servers/probe":
                    return self._servers_probe(srv, sock, query, headers, send)
                if method == "POST" and path == "/api/v1/servers/probe-config":
                    return self._probe_config(srv, sock, query, headers, send)
                if method == "POST" and path == _POLICY_DRYRUN_PATH:
                    return self._policy_dry_run(srv, sock, query, headers, send)
                _m = _SERVER_PATH.match(path)
                if method == "DELETE" and _m:
                    return self._server_delete(srv, sock, _m.group(1), query, headers, send)
                _m = _TOOL_CALL_PATH.match(path)
                if method == "POST" and _m:
                    return self._tool_call(srv, sock, _m.group(1), query, headers, send)
                _m = _OAUTH_PATH.match(path)
                if method == "DELETE" and _m:
                    return self._server_oauth_revoke(srv, sock, _m.group(1), query, headers, send)
                _m = _OAUTH_START_PATH.match(path)
                if method == "POST" and _m:
                    return self._server_oauth_start(srv, sock, _m.group(1), query, headers, send)
            return send(error_response(405, "method_not_allowed", extra=(("Allow", "GET, HEAD"),)))
        # 3. the API (token) or a static file (no token, no data)
        if path == "/api/v1/handoff":
            return self._handoff(srv, headers, head_only, send)
        if path == "/api/v1/oauth/callback":
            return self._oauth_callback(srv, query, head_only, send)
        if path.startswith("/api/") or path == "/api":
            sent = headers.get("authorization", "")
            given = sent[7:] if sent[:7].lower() == "bearer " else ""
            if srv.registry is not None:
                _role = srv.registry.lookup(given)
                if _role is None:
                    return send(error_response(401, "unauthorized", extra=(("WWW-Authenticate", "Bearer"),),
                                               head_only=head_only))
                if not rbac.check_permission(_role, method, path):
                    _req = rbac.min_role_for(method, path)
                    _body = json.dumps({"error": "forbidden", "required_role": _req}).encode("ascii")
                    return send(build_response(403, _body, head_only=head_only))
            elif not hmac.compare_digest(given.encode("latin-1", "replace"), srv.token):
                return send(error_response(401, "unauthorized", extra=(("WWW-Authenticate", "Bearer"),),
                                           head_only=head_only))
            if path == "/api/v1/stream":
                return self._stream(srv, sock, head_only, send)
            if srv.manage is not None:
                if path == "/api/v1/manage/csrf":
                    return self._manage_csrf(srv, head_only, send)
                if path == "/api/v1/manage/state":
                    return self._manage_state(srv, head_only, send)
            _m = _OAUTH_PATH.match(path)
            if _m:
                return self._server_oauth_status(srv, _m.group(1), head_only, send)
            try:
                body = api.route(srv.hub, srv.policy_json, path, query, srv.inbox, srv.config,
                                 registry=srv.registry, token=given, policy=srv.policy)
            except api.ApiError as exc:
                return send(error_response(exc.status, exc.code, head_only=head_only))
            except (ValueError, UnicodeError):                   # nothing ends without an answer
                return send(error_response(400, "bad_request", head_only=head_only))
            if len(body) > api.MAX_BODY:
                return send(error_response(500, "too_large", head_only=head_only))
            return send(build_response(200, body, head_only=head_only))
        entry = srv.static.get(path)                             # the query does not matter for a static file
        if entry is None:
            return send(error_response(404, "not_found", head_only=head_only))
        body, ctype = entry
        return send(build_response(200, body, content_type=ctype, head_only=head_only))

    def _read_body(self, sock: socket.socket, length: int) -> bytes | None:
        """Exactly ``length`` bytes of the request body (a part may have come with the head), or None when the client
        is gone or too slow."""
        data = bytes(getattr(self, "_rest", b""))[:length]
        deadline = time.monotonic() + READ_TIMEOUT
        while len(data) < length:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            sock.settimeout(remaining)
            try:
                chunk = sock.recv(length - len(data))
            except (TimeoutError, OSError):
                return None
            if not chunk:
                return None
            data += chunk
        return data

    def _decision(self, srv: UIServer, sock: socket.socket, rid: str, query: str, headers: dict, send) -> None:
        """``POST /api/v1/inbox/<id>/decision`` (only with ``--inbox``): a person's answer on one open request.
        Order of the checks: own Origin (a missing one is refused), bearer token, JSON content type, the CSRF value,
        the body (at most 1 KB, one field), the rate limit, the id, then the write. The answer is ``{"ok": true}`` or
        a code, never a detail."""
        inbox = srv.inbox
        assert inbox is not None
        host = headers.get("host", "").lower()
        if headers.get("origin", "").lower() != f"http://{host}":
            return send(error_response(403, "forbidden"))
        sent = headers.get("authorization", "")
        given = sent[7:] if sent[:7].lower() == "bearer " else ""
        if srv.registry is not None:
            if srv.registry.lookup(given) is None:
                return send(error_response(401, "unauthorized", extra=(("WWW-Authenticate", "Bearer"),)))
        elif not hmac.compare_digest(given.encode("latin-1", "replace"), srv.token):
            return send(error_response(401, "unauthorized", extra=(("WWW-Authenticate", "Bearer"),)))
        if headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
            return send(error_response(415, "unsupported_media_type"))
        if not hmac.compare_digest(headers.get("x-mwg-csrf", "").encode("latin-1", "replace"), inbox.csrf.encode("ascii")):
            return send(error_response(403, "forbidden"))
        length = headers.get("content-length", "")
        if query or "transfer-encoding" in headers or not (length.isascii() and length.isdigit()) or len(length) > 6 or int(length) > MAX_POST_BODY:
            return send(error_response(400, "bad_request"))
        body = self._read_body(sock, int(length))
        if body is None:
            return
        doc = load_json(body)                      # strict: no NaN, no repeated key
        if not (isinstance(doc, dict) and set(doc) == {"decision"} and doc["decision"] in ("grant", "deny")):
            return send(error_response(400, "bad_request"))
        if not inbox.rate_ok():
            return send(error_response(429, "too_many_requests", extra=(("Retry-After", "1"),)))
        if not _REQUEST_ID.match(rid):
            return send(error_response(404, "not_found"))
        try:
            inbox.decide(rid, doc["decision"])
        except DecisionError as exc:
            return send(error_response(_DECISION_STATUS.get(exc.code, 400), exc.code))
        return send(build_response(200, b'{"ok":true}'))

    def _config_post(self, srv: UIServer, sock: socket.socket, path: str, query: str, headers: dict, send) -> None:
        """Any ``POST /api/v1/config/*`` endpoint (only with ``--policy``).

        Shared security checks for all config write endpoints: own Origin, bearer token, JSON
        content type, CSRF value, body size, body parse; then dispatches to the specific operation."""
        config = srv.config
        assert config is not None
        host = headers.get("host", "").lower()
        if headers.get("origin", "").lower() != f"http://{host}":
            return send(error_response(403, "forbidden"))
        sent = headers.get("authorization", "")
        given = sent[7:] if sent[:7].lower() == "bearer " else ""
        if srv.registry is not None:
            if srv.registry.lookup(given) is None:
                return send(error_response(401, "unauthorized", extra=(("WWW-Authenticate", "Bearer"),)))
        elif not hmac.compare_digest(given.encode("latin-1", "replace"), srv.token):
            return send(error_response(401, "unauthorized", extra=(("WWW-Authenticate", "Bearer"),)))
        if headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
            return send(error_response(415, "unsupported_media_type"))
        if not hmac.compare_digest(headers.get("x-mwg-csrf", "").encode("latin-1", "replace"), config.csrf.encode("ascii")):
            return send(error_response(403, "forbidden"))
        length = headers.get("content-length", "")
        if query or "transfer-encoding" in headers or not (length.isascii() and length.isdigit()) or \
                len(length) > 6 or int(length) > MAX_CONFIG_POST:
            return send(error_response(400, "bad_request"))
        body = self._read_body(sock, int(length))
        if body is None:
            return
        try:
            doc = load_json(body)
        except Exception:
            return send(error_response(400, "bad_request"))
        if not isinstance(doc, dict):
            return send(error_response(400, "bad_request"))
        try:
            if path == "/api/v1/config/servers":
                config.add_server(doc)
            elif path == "/api/v1/config/servers/update":
                config.update_server(doc)
            elif path == "/api/v1/config/gateway":
                config.update_gateway(doc)
            elif path == "/api/v1/config/controls":
                config.update_controls(doc)
            elif path == "/api/v1/config/profiles":
                config.add_profile(doc)
            elif path == "/api/v1/config/profiles/update":
                config.update_profile(doc)
            elif path == "/api/v1/config/servers/delete":
                config.delete_server(doc)
            elif path == "/api/v1/config/profiles/delete":
                config.delete_profile(doc)
            elif path == "/api/v1/config/tools":
                config.add_tool_policy(doc)
            elif path == "/api/v1/config/tools/update":
                config.update_tool_policy(doc)
            elif path == "/api/v1/config/custom-clients":
                clients = doc.get("clients")
                if not isinstance(clients, list):
                    return send(error_response(400, "bad_request"))
                config.save_custom_clients(clients)
            else:
                return send(error_response(400, "bad_request"))
        except ValueError as exc:
            code = str(exc)
            if code == "already_exists":
                status = 409
            elif code == "not_found":
                status = 404
            else:
                status = 400
            return send(error_response(status, code))
        except OSError:
            return send(error_response(500, "write_failed"))
        return send(build_response(200, b'{"ok":true}'))

    def _handoff(self, srv: UIServer, headers: dict, head_only: bool, send) -> None:
        """The one door in ``/api/`` that needs no bearer token: the one-time code for the token."""
        if head_only:                                            # a HEAD must not use the code up
            return send(error_response(405, "method_not_allowed", extra=(("Allow", "GET"),), head_only=True))
        if srv.handoff is None or not srv.handoff.redeem(headers.get("x-handoff")):
            return send(error_response(401, "unauthorized", extra=(("WWW-Authenticate", "Bearer"),)))
        return send(build_response(200, json.dumps({"token": srv.token.decode("ascii")}).encode("ascii")))

    # ------------------------------------------------------------------ write guard helpers
    def _write_guards(self, srv: UIServer, query: str, headers: dict, send) -> bool:
        """Origin, bearer token, CSRF, no-query, rate limit. Returns True on pass, False after sending error."""
        host = headers.get("host", "").lower()
        if headers.get("origin", "").lower() != f"http://{host}":
            send(error_response(403, "forbidden"))
            return False
        sent = headers.get("authorization", "")
        given = sent[7:] if sent[:7].lower() == "bearer " else ""
        if not hmac.compare_digest(given.encode("latin-1", "replace"), srv.token):
            send(error_response(401, "unauthorized", extra=(("WWW-Authenticate", "Bearer"),)))
            return False
        if not hmac.compare_digest(headers.get("x-mwg-csrf", "").encode("latin-1", "replace"),
                                   srv.csrf.encode("ascii")):
            send(error_response(403, "forbidden"))
            return False
        if query:
            send(error_response(400, "bad_request"))
            return False
        if not srv._rate_ok():
            send(error_response(429, "too_many_requests", extra=(("Retry-After", "1"),)))
            return False
        return True

    def _get_body(self, sock: socket.socket, headers: dict, max_body: int, send) -> bytes | None:
        """Content-Type + Content-Length validation, then body read. Returns bytes or None (error sent or client gone)."""
        if headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
            send(error_response(415, "unsupported_media_type"))
            return None
        length = headers.get("content-length", "")
        if ("transfer-encoding" in headers or not (length.isascii() and length.isdigit())
                or len(length) > 7 or int(length) > max_body):
            send(error_response(400, "bad_request"))
            return None
        return self._read_body(sock, int(length))                # None if client gone (no error needed)

    def _reload_policy(self, srv: UIServer) -> None:
        """Reload policy and policy_json after a successful apply/undo."""
        try:
            from mcpwarden_gate.config import Policy
            from . import policyview
            new_policy = Policy.load(srv.manage._policy_arg)
            srv.policy = new_policy
            srv.policy_json = api.dumps(policyview.summarize(new_policy))
        except Exception:
            pass                                                  # stale view is better than a 500

    # ------------------------------------------------------------------ manage GET endpoints
    def _manage_csrf(self, srv: UIServer, head_only: bool, send) -> None:
        body = json.dumps({"csrf": srv.csrf}).encode("ascii")
        return send(build_response(200, body, head_only=head_only))

    def _manage_state(self, srv: UIServer, head_only: bool, send) -> None:
        try:
            from mcpwarden_gate.manage import ManageError
            sha = srv.manage.policy_sha256
            proposals = [_proposal_dict(p) for p in srv.manage.list_proposals()]
            esc = _escalation_dict(srv.manage.escalation_state())
            body = json.dumps({"policy_sha256": sha, "proposals": proposals, "escalation": esc}).encode()
            return send(build_response(200, body, head_only=head_only))
        except Exception as exc:
            from mcpwarden_gate.manage import ManageError
            if isinstance(exc, ManageError):
                return send(_manage_err(exc))
            return send(error_response(500, "internal", head_only=head_only))

    # ------------------------------------------------------------------ manage write endpoints
    def _manage_propose(self, srv: UIServer, sock: socket.socket, query: str, headers: dict, send) -> None:
        if not self._write_guards(srv, query, headers, send): return
        raw = self._get_body(sock, headers, MAX_MANAGE_POST_BODY, send)
        if raw is None: return
        try:
            doc = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeError):
            return send(error_response(400, "bad_request"))
        if not isinstance(doc, dict) or not isinstance(doc.get("base_sha256"), str) or not isinstance(doc.get("ops"), list):
            return send(error_response(400, "bad_request"))
        try:
            from mcpwarden_gate.manage import ManageError
            p = srv.manage.propose(doc["base_sha256"], doc["ops"])
            return send(build_response(200, json.dumps({"proposal": _proposal_dict(p)}).encode()))
        except ManageError as exc:
            return send(_manage_err(exc))
        except Exception:
            return send(error_response(500, "internal"))

    def _manage_apply(self, srv: UIServer, sock: socket.socket, rid: str, query: str, headers: dict, send) -> None:
        if not self._write_guards(srv, query, headers, send): return
        raw = self._get_body(sock, headers, MAX_MANAGE_POST_BODY, send)
        if raw is None: return
        try:
            doc = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeError):
            return send(error_response(400, "bad_request"))
        if not isinstance(doc, dict) or not isinstance(doc.get("display_sha256"), str):
            return send(error_response(400, "bad_request"))
        try:
            from mcpwarden_gate.manage import ManageError
            result = srv.manage.apply(rid, doc["display_sha256"])
            self._reload_policy(srv)
            return send(build_response(200, json.dumps({"ok": True, "new_sha256": result.new_sha256}).encode()))
        except ManageError as exc:
            return send(_manage_err(exc))
        except Exception:
            return send(error_response(500, "internal"))

    def _manage_discard(self, srv: UIServer, sock: socket.socket, rid: str, query: str, headers: dict, send) -> None:
        if not self._write_guards(srv, query, headers, send): return
        # DELETE: no body required
        try:
            from mcpwarden_gate.manage import ManageError
            srv.manage.discard(rid)
            return send(build_response(200, b'{"ok":true}'))
        except ManageError as exc:
            return send(_manage_err(exc))
        except Exception:
            return send(error_response(500, "internal"))

    def _manage_undo(self, srv: UIServer, sock: socket.socket, query: str, headers: dict, send) -> None:
        if not self._write_guards(srv, query, headers, send): return
        raw = self._get_body(sock, headers, 128, send)
        if raw is None: return
        try:
            from mcpwarden_gate.manage import ManageError
            p = srv.manage.undo()
            self._reload_policy(srv)
            return send(build_response(200, json.dumps({"proposal": _proposal_dict(p)}).encode()))
        except ManageError as exc:
            return send(_manage_err(exc))
        except Exception:
            return send(error_response(500, "internal"))

    # ------------------------------------------------------------------ server management endpoints
    def _servers_probe(self, srv: UIServer, sock: socket.socket, query: str, headers: dict, send) -> None:
        if not self._write_guards(srv, query, headers, send): return
        raw = self._get_body(sock, headers, MAX_PROBE_POST_BODY, send)
        if raw is None: return
        try:
            doc = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeError):
            return send(error_response(400, "bad_request"))
        if not isinstance(doc, dict) or not isinstance(doc.get("name"), str):
            return send(error_response(400, "bad_request"))
        name = doc["name"]
        if srv.policy is None:
            return send(error_response(503, "no_policy"))
        server_cfg = srv.policy.servers.get(name)
        if server_cfg is None:
            return send(error_response(404, "not_found"))
        try:
            from mcpwarden_gate.stdio import Upstream
            up = Upstream(name, server_cfg.command, env=server_cfg.env, cwd=str(srv.policy.base_dir),
                          env_passthrough=server_cfg.env_passthrough, timeout=30.0)
            try:
                up.initialize()
                tools = up.list_tools()
            finally:
                up.close()
            return send(build_response(200, json.dumps({"ok": True, "tools": tools}).encode()))
        except Exception as exc:
            return send(build_response(200, json.dumps({"ok": False, "error": str(exc)[:500]}).encode()))

    def _probe_config(self, srv: UIServer, sock: socket.socket, query: str, headers: dict, send) -> None:
        """POST /api/v1/servers/probe-config: probe a new (not-yet-configured) server and return tools + TOML snippet."""
        if not self._write_guards(srv, query, headers, send): return
        raw = self._get_body(sock, headers, MAX_PROBE_POST_BODY, send)
        if raw is None: return
        try:
            doc = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeError):
            return send(error_response(400, "bad_request"))
        if not isinstance(doc, dict):
            return send(error_response(400, "bad_request"))
        name = doc.get("name", "")
        if not isinstance(name, str) or not (1 <= len(name) <= 80) or not re.fullmatch(r'[A-Za-z0-9_-]+', name):
            return send(build_response(200, json.dumps({"ok": False, "error": "invalid name"}).encode()))
        transport = doc.get("transport", "stdio")
        if transport not in ("stdio", "http"):
            return send(build_response(200, json.dumps({"ok": False, "error": "invalid transport"}).encode()))
        trust = doc.get("trust", "third_party")
        if trust not in ("official", "community", "third_party"):
            trust = "third_party"
        command: list = []
        url: str = ""
        if transport == "stdio":
            command = doc.get("command", [])
            if not isinstance(command, list) or not command or not all(isinstance(c, str) for c in command):
                return send(build_response(200, json.dumps({"ok": False, "error": "invalid command"}).encode()))
        else:
            url = doc.get("url", "")
            if not isinstance(url, str):
                return send(build_response(200, json.dumps({"ok": False, "error": "invalid url"}).encode()))
            if not (url.startswith("https://") or url.startswith("http://127.") or url.startswith("http://localhost")):
                return send(build_response(200, json.dumps({"ok": False, "error": "invalid url"}).encode()))
        try:
            if transport == "stdio":
                from mcpwarden_gate.stdio import Upstream
                up = Upstream(name, command, timeout=20.0)
                try:
                    up.initialize()
                    tools = up.list_tools()
                finally:
                    up.close()
            else:
                from mcpwarden_gate.http_upstream import HttpUpstream
                up = HttpUpstream(name, url, {}, timeout=20.0)
                try:
                    up.initialize()
                    tools = up.list_tools()
                finally:
                    up.close()
            toml = _build_toml_snippet(name, transport, trust, command, url)
            return send(build_response(200, json.dumps({"ok": True, "tools": tools, "toml_snippet": toml}).encode()))
        except Exception as exc:
            return send(build_response(200, json.dumps({"ok": False, "error": str(exc)[:500]}).encode()))

    def _policy_dry_run(self, srv: UIServer, sock: socket.socket, query: str, headers: dict, send) -> None:
        """POST /api/v1/policy/dry-run: simulate policy decision for a tool call."""
        if not self._write_guards(srv, query, headers, send): return
        raw = self._get_body(sock, headers, MAX_PROBE_POST_BODY, send)
        if raw is None: return
        try:
            doc = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeError):
            return send(error_response(400, "bad_request"))
        if (not isinstance(doc, dict) or not isinstance(doc.get("tool"), str)
                or not isinstance(doc.get("profile"), str)
                or not isinstance(doc.get("arguments"), dict)):
            return send(error_response(400, "bad_request"))
        if srv.policy is None:
            return send(error_response(503, "no_policy"))
        try:
            from mcpwarden_gate.explain import dry_run, ExplainError
            policy_path = str(srv.manage._policy_arg) if srv.manage is not None else ""
            result = dry_run(
                srv.policy,
                policy_path,
                doc["profile"] or "default",
                doc["tool"],
                doc["arguments"],
                calls=int(doc.get("calls") or 0),
                calls_tool=int(doc.get("calls_tool") or 0),
            )
            return send(build_response(200, json.dumps({
                "ok": True,
                "decision": result.doc.get("decision", result.decision),
                "control": result.doc.get("control", ""),
                "reason": result.doc.get("reason", ""),
                "notes": result.doc.get("notes", []),
            }).encode()))
        except ExplainError as exc:
            return send(build_response(200, json.dumps({"ok": False, "error": str(exc)}).encode()))
        except Exception as exc:
            return send(build_response(200, json.dumps({"ok": False, "error": str(exc)[:500]}).encode()))

    def _replay_post(self, srv: UIServer, sock: socket.socket, query: str, headers: dict, send) -> None:
        """POST /api/v1/replay: re-evaluate recent audit log events against the current policy.

        Read-only: never connects to any MCP server.  Requires bearer token + CSRF + own Origin.
        Body: ``{"limit": int, "event_ids": [str]}``.  Returns ``{"results": [...], "total": int}``."""
        if not self._write_guards(srv, query, headers, send):
            return
        raw = self._get_body(sock, headers, MAX_PROBE_POST_BODY, send)
        if raw is None:
            return
        try:
            doc = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeError):
            return send(error_response(400, "bad_request"))
        if not isinstance(doc, dict):
            return send(error_response(400, "bad_request"))
        limit_raw = doc.get("limit", 200)
        try:
            limit = int(limit_raw)
        except (TypeError, ValueError):
            return send(error_response(400, "bad_request"))
        if not (1 <= limit <= api._REPLAY_LIMIT):
            limit = min(max(1, limit), api._REPLAY_LIMIT)
        try:
            body = api.replay_run(srv.hub, srv.policy, limit=limit)
            return send(build_response(200, body))
        except Exception:
            return send(error_response(500, "internal"))

    def _server_delete(self, srv: UIServer, sock: socket.socket, name: str, query: str, headers: dict, send) -> None:
        """DELETE /api/v1/servers/<name>: propose a remove_server op (requires --manage and --policy)."""
        if not self._write_guards(srv, query, headers, send): return
        # DELETE: no body required; name already validated by the path regex
        try:
            from mcpwarden_gate.manage import ManageError
            sha = srv.manage.policy_sha256
            p = srv.manage.propose(sha, [{"op": "remove_server", "server": name}])
            return send(build_response(200, json.dumps({"proposal": _proposal_dict(p)}).encode()))
        except ManageError as exc:
            return send(_manage_err(exc))
        except Exception:
            return send(error_response(500, "internal"))

    def _tool_call(self, srv: UIServer, sock: socket.socket, name: str, query: str, headers: dict, send) -> None:
        """POST /api/v1/servers/<name>/tool-call: start the server, call one tool, return result."""
        if not self._write_guards(srv, query, headers, send): return
        raw = self._get_body(sock, headers, MAX_PROBE_POST_BODY, send)
        if raw is None: return
        try:
            doc = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeError):
            return send(error_response(400, "bad_request"))
        if (not isinstance(doc, dict) or not isinstance(doc.get("tool"), str)
                or not isinstance(doc.get("arguments"), dict)):
            return send(error_response(400, "bad_request"))
        if srv.policy is None:
            return send(error_response(503, "no_policy"))
        server_cfg = srv.policy.servers.get(name)
        if server_cfg is None:
            return send(error_response(404, "not_found"))
        try:
            from mcpwarden_gate.stdio import Upstream, RpcError
            up = Upstream(name, server_cfg.command, env=server_cfg.env, cwd=str(srv.policy.base_dir),
                          env_passthrough=server_cfg.env_passthrough, timeout=30.0)
            try:
                up.initialize()
                result = up.request("tools/call", {"name": doc["tool"], "arguments": doc["arguments"]})
            finally:
                up.close()
            return send(build_response(200, json.dumps({"ok": True, "result": result}).encode()))
        except Exception as exc:
            from mcpwarden_gate.stdio import RpcError
            msg = exc.message if isinstance(exc, RpcError) else str(exc)[:500]
            return send(build_response(200, json.dumps({"ok": False, "error": msg}).encode()))

    # ------------------------------------------------------------------ OAuth status / revoke
    def _server_oauth_status(self, srv: UIServer, name: str, head_only: bool, send) -> None:
        """``GET /api/v1/servers/<name>/oauth``: OAuth token status for a server (read-only, no --manage needed)."""
        if srv.policy is None:
            return send(error_response(503, "no_policy", head_only=head_only))
        if name not in srv.policy.servers:
            return send(error_response(404, "not_found", head_only=head_only))
        try:
            state_dir = srv.policy.resolved_state_dir()
        except Exception:
            # No state_dir configured: respond with no token rather than an error
            body = json.dumps({"has_token": False}).encode()
            return send(build_response(200, body, head_only=head_only))
        try:
            from mcpwarden_gate import oauth_client
            td = oauth_client.get_token(state_dir, name)
        except Exception:
            body = json.dumps({"has_token": False}).encode()
            return send(build_response(200, body, head_only=head_only))
        if td is None:
            body = json.dumps({"has_token": False}).encode()
        else:
            expired = oauth_client.is_expired(td)
            expires_at = td.expires_at if td.expires_at != 0.0 else None
            body = json.dumps({"has_token": True, "expired": expired,
                               "expires_at": expires_at, "scope": td.scope}).encode()
        return send(build_response(200, body, head_only=head_only))

    def _server_oauth_revoke(self, srv: UIServer, sock: socket.socket, name: str, query: str,
                             headers: dict, send) -> None:
        """``DELETE /api/v1/servers/<name>/oauth``: revoke/delete the stored OAuth token (requires --manage)."""
        if not self._write_guards(srv, sock, query, headers, send):
            return
        if srv.policy is None:
            return send(error_response(503, "no_policy"))
        if name not in srv.policy.servers:
            return send(error_response(404, "not_found"))
        try:
            state_dir = srv.policy.resolved_state_dir()
        except Exception:
            return send(error_response(503, "no_state_dir"))
        try:
            from mcpwarden_gate import oauth_client
            oauth_client.delete_token(state_dir, name)
        except Exception as exc:
            return send(error_response(500, "internal_error"))
        return send(build_response(200, b'{"ok":true}'))

    def _server_oauth_start(self, srv: UIServer, sock: socket.socket, name: str, query: str,
                            headers: dict, send) -> None:
        """``POST /api/v1/servers/<name>/oauth/start``: begin a PKCE flow for the named server."""
        if not self._write_guards(srv, query, headers, send):
            return
        raw = self._get_body(sock, headers, MAX_PROBE_POST_BODY, send)
        if raw is None:
            return
        try:
            doc = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeError):
            return send(error_response(400, "bad_request"))
        if not isinstance(doc, dict):
            return send(error_response(400, "bad_request"))
        auth_endpoint = doc.get("auth_endpoint", "")
        token_endpoint = doc.get("token_endpoint", "")
        client_id = doc.get("client_id", "")
        scope = doc.get("scope", "")
        if not isinstance(auth_endpoint, str) or not auth_endpoint.startswith("https://"):
            return send(error_response(400, "bad_request"))
        if not isinstance(token_endpoint, str) or not token_endpoint.startswith("https://"):
            return send(error_response(400, "bad_request"))
        if not isinstance(client_id, str) or not client_id:
            return send(error_response(400, "bad_request"))
        if not isinstance(scope, str):
            scope = ""
        if srv.policy is None:
            return send(error_response(503, "no_policy"))
        server_cfg = srv.policy.servers.get(name)
        if server_cfg is None:
            return send(error_response(404, "not_found"))
        if server_cfg.transport != "http":
            return send(error_response(400, "not_http"))
        from mcpwarden_gate.oauth_client import PKCEFlow
        flow = PKCEFlow()
        redirect_uri = f"http://127.0.0.1:{srv.port}/api/v1/oauth/callback"
        auth_url = flow.auth_url(auth_endpoint, client_id, redirect_uri, scope)
        cutoff = time.time() - 600
        srv._oauth_flows = {k: v for k, v in srv._oauth_flows.items() if v["created_at"] > cutoff}
        srv._oauth_flows[flow.state] = {
            "flow": flow,
            "server": name,
            "token_endpoint": token_endpoint,
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "created_at": time.time(),
        }
        body = json.dumps({"auth_url": auth_url, "state": flow.state}).encode("ascii")
        return send(build_response(200, body))

    def _oauth_callback(self, srv: UIServer, query: str, head_only: bool, send) -> None:
        """``GET /api/v1/oauth/callback``: OAuth provider redirects here with code+state; no bearer needed."""
        params = urllib.parse.parse_qs(query)
        code_list = params.get("code", [])
        state_list = params.get("state", [])
        code = code_list[0] if code_list else ""
        state = state_list[0] if state_list else ""

        def _html(title: str, icon: str, body_html: str) -> bytes:
            return (
                f'<!DOCTYPE html><html lang="de"><head><meta charset="utf-8"><title>{title}</title>'
                '<style>body{font-family:sans-serif;display:flex;align-items:center;justify-content:center;'
                'height:100vh;margin:0}.card{text-align:center;padding:2rem;border:1px solid #ccc;'
                'border-radius:8px}</style></head>'
                f'<body><div class="card"><h1>{icon} {title}</h1>{body_html}'
                '<p>Du kannst diesen Tab schließen.</p></div></body></html>'
            ).encode("utf-8")

        entry = srv._oauth_flows.get(state)
        if not entry or not code:
            html = _html("Fehler", "\u2717", "<p>Unbekannter State oder fehlender Code.</p>")
            return send(build_response(400, html, content_type="text/html; charset=utf-8", head_only=head_only))
        try:
            from mcpwarden_gate.oauth_client import PKCEFlow, save_token, OAuthError
            td = entry["flow"].exchange(entry["token_endpoint"], entry["client_id"],
                                        entry["redirect_uri"], code)
        except Exception as exc:
            del srv._oauth_flows[state]
            msg = str(exc)[:200]
            html = _html("Fehler", "\u2717", f"<p>Token-Austausch fehlgeschlagen: {msg}</p>")
            return send(build_response(400, html, content_type="text/html; charset=utf-8", head_only=head_only))
        del srv._oauth_flows[state]
        server_name = entry["server"]
        try:
            if srv.policy:
                state_dir = srv.policy.resolved_state_dir()
                save_token(state_dir, server_name, td)
        except Exception:
            html = _html("Warnung", "\u26A0", f"<p>Token f\u00fcr <strong>{server_name}</strong> erhalten, aber nicht gespeichert.</p>")
            return send(build_response(200, html, content_type="text/html; charset=utf-8", head_only=head_only))
        html = _html("Angemeldet", "\u2713",
                     f"<p>Token f\u00fcr <strong>{server_name}</strong> wurde gespeichert.</p>")
        return send(build_response(200, html, content_type="text/html; charset=utf-8", head_only=head_only))

    # ------------------------------------------------------------------ the stream
    def _stream(self, srv: UIServer, sock: socket.socket, head_only: bool, send) -> None:
        if head_only:
            return send(build_response(200, b"", content_type="text/event-stream; charset=utf-8", head_only=True))
        if not srv.acquire_stream():
            return send(error_response(503, "too_many_streams"))
        try:
            lines = ["HTTP/1.1 200 OK", "Content-Type: text/event-stream; charset=utf-8", "Connection: close",
                     "X-Accel-Buffering: no"]
            lines += [f"{k}: {v}" for k, v in SECURITY_HEADERS]
            send(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1"))
            hub = srv.hub
            inbox = srv.inbox

            def hinted(h: dict, **more) -> dict:                 # with --inbox every update says how many are open
                h = dict(h, **more)
                if inbox is not None:
                    h["inbox"] = {"pending": inbox.pending()}
                return h

            version, rewrites, hint = hub.snapshot()
            send(_event("update", hinted(hint, initial=True)))    # the state now: the client may have missed some
            last_beat = time.monotonic()
            last_sig = inbox.signature() if inbox is not None else None
            while not hub.closed:
                new_version = hub.wait(version, 1.0)
                now = time.monotonic()
                sig = inbox.signature() if inbox is not None else None
                if new_version != version:
                    version, new_rewrites, hint = hub.snapshot()
                    if new_rewrites != rewrites:
                        rewrites = new_rewrites
                        send(_event("rewritten", dict(hint, rewritten=True, initial=False)))
                    send(_event("update", hinted(hint, initial=False)))
                    last_beat, last_sig = now, sig
                elif sig != last_sig:
                    send(_event("update", hinted(hint, initial=False)))
                    last_beat, last_sig = now, sig
                elif now - last_beat >= HEARTBEAT:
                    send(_event("heartbeat", {"ok": True}))
                    last_beat = now
                if _peer_closed(sock):
                    break
        finally:
            srv.release_stream()


class _Bad(Exception):
    def __init__(self, status: int, code: str):
        super().__init__(code)
        self.status, self.code = status, code


def _event(name: str, data: dict) -> bytes:
    return f"event: {name}\ndata: {api.dumps(data).decode('ascii')}\n\n".encode("ascii")


def _peer_closed(sock: socket.socket) -> bool:
    """True when the client has hung up (the socket is readable and gives end-of-file). A client
    that sends something while a stream runs is ignored: nothing is ever read as a request body."""
    try:
        readable, _, _ = select.select([sock], [], [], 0)
        if not readable:
            return False
        sock.setblocking(False)
        try:
            return sock.recv(1, socket.MSG_PEEK) == b""
        except BlockingIOError:
            return False
        finally:
            sock.settimeout(WRITE_TIMEOUT)
    except (OSError, ValueError):
        return True
