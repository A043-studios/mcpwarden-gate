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
from pathlib import Path

from mcpwarden_gate.inbox import DecisionError, load_json
from mcpwarden_gate.manage import ManageError

from . import api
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
_DECISION_STATUS = {"expired": 410, "not_found": 404, "already_decided": 409, "bad_request": 400, "unavailable": 503}
_MANAGE_PROPOSAL_APPLY = re.compile(r"/api/v1/manage/proposals/([0-9a-f]{32})/apply\Z")
_MANAGE_PROPOSAL_ID = re.compile(r"/api/v1/manage/proposals/([0-9a-f]{32})\Z")
MAX_MANAGE_POST_BODY = 16384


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


def error_response(status: int, code: str, *, reason=None, extra: tuple = (), head_only: bool = False) -> bytes:
    body = {"error": code}
    if reason is not None:
        body["reason"] = reason
    return build_response(status, json.dumps(body).encode("ascii"), extra=extra, head_only=head_only)


def _manage_error_response(exc: ManageError) -> bytes:
    body: dict = {"error": exc.code}
    if exc.reason is not None:
        body["reason"] = exc.reason
    if exc.line is not None:
        body["line"] = exc.line
    return build_response(exc.http, json.dumps(body).encode("ascii"))


def _proposal_to_dict(p) -> dict:
    return {"id": p.id, "base_sha256": p.base_sha256, "new_sha256": p.new_sha256,
            "changes": p.changes, "notes": p.notes, "widening": p.widening,
            "unrated": p.unrated, "display_sha256": p.display_sha256,
            "confirm": p.confirm, "confirm_reason": p.confirm_reason,
            "expires_in_s": p.expires_in_s}


def _escalation_to_dict(e) -> dict:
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

    def __init__(self, clock=time.monotonic, count_only: bool = False):
        self._clock = clock
        self._lock = threading.Lock()
        self._code: bytes | None = None
        self._issued = 0.0
        self._fails = 0
        self._count_only = count_only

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
            if not self._count_only and self._fails >= self.MAX_FAIL:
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
                 *, bind_host: str = "127.0.0.1", manage=None, policy=None):
        if port and port_taken(port):
            raise OSError(errno.EADDRINUSE, "Address already in use")
        self.hub = hub
        self.inbox = inbox                                       # None: no POST anywhere, no key, no state directory
        self.manage = manage                                     # None: no write endpoints; Manager: settings page active
        self.policy = policy                                     # Policy object for manage_confirm / manage_escalate_after
        self.handoff = handoff
        self._token_lock = threading.Lock()
        if manage is not None:
            self.token = secrets.token_urlsafe(32).encode("ascii")  # unknown initial token; replaced on first handoff
        else:
            self.token = token.encode("ascii")
        self.csrf = secrets.token_urlsafe(16)                   # process-bound CSRF token
        self._manage_has_session = False                        # for "previous session ended" message
        self._rate: dict = {}                                   # bucket_name -> (count, window_start)
        self._rate_lock = threading.Lock()
        self.policy_json = policy_json
        self.static = static if static is not None else load_static()   # StaticError: nothing is served
        self._slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        self._stream_lock = threading.Lock()
        self.streams = 0
        self.counters = {"requests": 0, "errors": 0, "rejected": 0}
        self._bind_host = bind_host
        super().__init__((bind_host, port), Handler)
        self.port = self.server_address[1]
        # Host/Origin checks always use the loopback names the browser connects to,
        # regardless of the bind address (which may be 0.0.0.0 in a container).
        self.allowed_hosts = {f"127.0.0.1:{self.port}", f"localhost:{self.port}"}
        self.allowed_origins = {f"http://127.0.0.1:{self.port}", f"http://localhost:{self.port}"}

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

    def rotate_token(self) -> str:
        """Generate a new session token (called on each successful handoff when --manage)."""
        new_tok = secrets.token_urlsafe(32)
        with self._token_lock:
            self.token = new_tok.encode("ascii")
        return new_tok

    def _rate_ok(self, bucket: str, limit: int, window: float = 1.0) -> bool:
        """Simple fixed-window rate limiter per bucket."""
        with self._rate_lock:
            now = time.monotonic()
            count, start = self._rate.get(bucket, (0, 0.0))
            if now - start >= window:
                count, start = 0, now
            if count >= limit:
                return False
            self._rate[bucket] = (count + 1, start)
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
        # 2. the method: only GET and HEAD, and with --inbox the one decision endpoint, with --manage the write endpoints
        path, _, query = target.partition("?")
        if method not in ("GET", "HEAD"):
            if srv.manage is not None and method in ("POST", "DELETE") and path.startswith("/api/v1/manage/"):
                return self._manage_write(srv, sock, method, path, query, headers, send)
            m = _DECISION_PATH.match(path) if (srv.inbox is not None and method == "POST") else None
            if m is None:
                if srv.inbox is not None and method == "POST" and (path == "/api/v1/inbox" or path.startswith("/api/v1/inbox/")):
                    return send(error_response(404, "not_found"))        # no such route under the inbox
                return send(error_response(405, "method_not_allowed", extra=(("Allow", "GET, HEAD"),)))
            return self._decision(srv, sock, m.group(1), query, headers, send)
        # 3. the API (token) or a static file (no token, no data)
        if path == "/api/v1/handoff":
            return self._handoff(srv, headers, head_only, send)
        if path.startswith("/api/") or path == "/api":
            sent = headers.get("authorization", "")
            given = sent[7:] if sent[:7].lower() == "bearer " else ""
            if not hmac.compare_digest(given.encode("latin-1", "replace"), srv.token):
                return send(error_response(401, "unauthorized", extra=(("WWW-Authenticate", "Bearer"),),
                                           head_only=head_only))
            if path == "/api/v1/stream":
                return self._stream(srv, sock, head_only, send)
            if srv.manage is not None and path.startswith("/api/v1/manage/"):
                return self._manage_read(srv, path, query, headers, head_only, send)
            if path == "/api/v1/stats" and not srv._rate_ok("stats", 120, window=10.0):
                return send(error_response(429, "too_many_requests", head_only=head_only))
            try:
                body = api.route(srv.hub, srv.policy_json, path, query, srv.inbox)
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
        if not hmac.compare_digest(given.encode("latin-1", "replace"), srv.token):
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

    def _handoff(self, srv: UIServer, headers: dict, head_only: bool, send) -> None:
        """The one door in ``/api/`` that needs no bearer token: the one-time code for the token."""
        if head_only:                                            # a HEAD must not use the code up
            return send(error_response(405, "method_not_allowed", extra=(("Allow", "GET"),), head_only=True))
        if srv.handoff is None or not srv.handoff.redeem(headers.get("x-handoff")):
            return send(error_response(401, "unauthorized", extra=(("WWW-Authenticate", "Bearer"),)))
        if srv.manage is not None:
            new_token = srv.rotate_token()
            with srv._token_lock:
                was_first = not srv._manage_has_session
                srv._manage_has_session = True
            suffix = "" if was_first else " (previous session ended)"
            msg = f"mcpwarden-ui: browser login {time.strftime('%H:%M:%S')}{suffix}\n"
            try:
                import sys as _sys
                _sys.stderr.write(msg)
                _sys.stderr.flush()
            except OSError:
                pass
            try:
                with open("/dev/tty", "w") as _tty:
                    _tty.write(msg)
            except OSError:
                pass
            return send(build_response(200, json.dumps({"token": new_token}).encode("ascii")))
        return send(build_response(200, json.dumps({"token": srv.token.decode("ascii")}).encode("ascii")))

    # ------------------------------------------------------------------ manage read (GET)
    def _manage_read(self, srv: UIServer, path: str, query: str, headers: dict, head_only: bool, send) -> None:
        """GET endpoints under /api/v1/manage/ (bearer token already verified by caller)."""
        if path == "/api/v1/manage/state":
            return self._manage_state(srv, head_only, send)
        if path == "/api/v1/manage/csrf":
            body = json.dumps({"csrf": srv.csrf}).encode("ascii")
            return send(build_response(200, body, head_only=head_only))
        # Known write-only paths: return 405
        if path == "/api/v1/manage/proposals":
            return send(error_response(405, "method_not_allowed", extra=(("Allow", "POST"),), head_only=head_only))
        if path == "/api/v1/manage/undo":
            return send(error_response(405, "method_not_allowed", extra=(("Allow", "POST"),), head_only=head_only))
        if _MANAGE_PROPOSAL_APPLY.match(path):
            return send(error_response(405, "method_not_allowed", extra=(("Allow", "POST"),), head_only=head_only))
        if _MANAGE_PROPOSAL_ID.match(path):
            return send(error_response(405, "method_not_allowed", extra=(("Allow", "DELETE"),), head_only=head_only))
        return send(error_response(404, "not_found", head_only=head_only))

    def _manage_state(self, srv: UIServer, head_only: bool, send) -> None:
        manager = srv.manage
        try:
            sha256 = manager.policy_sha256
            proposals = manager.list_proposals()
            esc = manager.escalation_state()
        except ManageError as exc:
            return send(_manage_error_response(exc))
        policy = srv.policy
        confirm = policy.manage_confirm if policy else "click"
        escalate = policy.manage_escalate_after if policy else 0
        body = json.dumps({
            "policy_sha256": sha256,
            "proposals": [_proposal_to_dict(p) for p in proposals],
            "manage_confirm": confirm,
            "manage_escalate_after": escalate,
            "escalation": _escalation_to_dict(esc),
        }).encode("ascii")
        return send(build_response(200, body, head_only=head_only))

    # ------------------------------------------------------------------ manage write (POST/DELETE)
    def _manage_write(self, srv: UIServer, sock: socket.socket, method: str, path: str, query: str,
                      headers: dict, send) -> None:
        """POST/DELETE endpoints under /api/v1/manage/."""
        # Determine path kind; return 405 for wrong method on known paths
        is_state_or_csrf = path in ("/api/v1/manage/state", "/api/v1/manage/csrf")
        is_proposals = path == "/api/v1/manage/proposals"
        is_undo = path == "/api/v1/manage/undo"
        m_apply = _MANAGE_PROPOSAL_APPLY.match(path)
        m_id = _MANAGE_PROPOSAL_ID.match(path)

        if is_state_or_csrf:
            return send(error_response(405, "method_not_allowed", extra=(("Allow", "GET, HEAD"),)))
        if is_proposals and method != "POST":
            return send(error_response(405, "method_not_allowed", extra=(("Allow", "POST"),)))
        if is_undo and method != "POST":
            return send(error_response(405, "method_not_allowed", extra=(("Allow", "POST"),)))
        if m_apply and method != "POST":
            return send(error_response(405, "method_not_allowed", extra=(("Allow", "POST"),)))
        if m_id and method != "DELETE":
            return send(error_response(405, "method_not_allowed", extra=(("Allow", "DELETE"),)))
        if not (is_proposals or is_undo or m_apply or m_id):
            return send(error_response(404, "not_found"))

        body, err = self._check_manage_write_guards(srv, sock, method, path, query, headers)
        if err is not None:
            return send(err)
        if body is None:
            return  # client disconnected while reading body

        if is_proposals:
            return self._manage_propose(srv, body, send)
        if m_apply:
            return self._manage_apply(srv, m_apply.group(1), body, send)
        if m_id:
            return self._manage_discard(srv, m_id.group(1), send)
        if is_undo:
            return self._manage_undo(srv, body, send)

    def _check_manage_write_guards(self, srv: UIServer, sock: socket.socket, method: str, path: str,
                                   query: str, headers: dict):
        """Check all write guards in spec order. Returns (body_bytes_or_none, error_response_or_none).
        body is None when client disconnected; body is b"" for DELETE (no body read)."""
        host = headers.get("host", "").lower()
        # 1. Origin must equal http://{host} exactly
        if headers.get("origin", "").lower() != f"http://{host}":
            return None, error_response(403, "forbidden")
        # 2. Bearer token
        sent = headers.get("authorization", "")
        given = sent[7:] if sent[:7].lower() == "bearer " else ""
        if not hmac.compare_digest(given.encode("latin-1", "replace"), srv.token):
            return None, error_response(401, "unauthorized", extra=(("WWW-Authenticate", "Bearer"),))
        # 3. Content-Type for POST
        if method == "POST" and headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
            return None, error_response(415, "unsupported_media_type")
        # 4. CSRF
        if not hmac.compare_digest(headers.get("x-mwg-csrf", "").encode("latin-1", "replace"),
                                   srv.csrf.encode("ascii")):
            return None, error_response(403, "forbidden")
        # 5. Sec-Fetch-Site must not be cross-site or same-site
        sfs = headers.get("sec-fetch-site", "").lower()
        if sfs in ("cross-site", "same-site"):
            return None, error_response(403, "forbidden")
        # 6. No query string
        if query:
            return None, error_response(400, "bad_request")
        # DELETE has no body
        if method == "DELETE":
            return b"", None
        # 7. Content-Length for POST: must be present, integer, <= 16384
        length = headers.get("content-length", "")
        if ("transfer-encoding" in headers or not (length.isascii() and length.isdigit())
                or len(length) > 6):
            return None, error_response(400, "bad_request")
        n = int(length)
        if n > MAX_MANAGE_POST_BODY:
            return None, error_response(413, "too_large")
        # 8. Read body
        body = self._read_body(sock, n)
        if body is not None and len(body) > MAX_MANAGE_POST_BODY:
            return None, error_response(413, "too_large")
        return body, None

    def _manage_propose(self, srv: UIServer, body: bytes, send) -> None:
        try:
            doc = json.loads(body.decode("utf-8")) if body else {}
        except (ValueError, UnicodeError):
            return send(error_response(400, "bad_request"))
        if not (isinstance(doc, dict) and isinstance(doc.get("base_sha256"), str)
                and isinstance(doc.get("ops"), list)):
            return send(error_response(400, "bad_request"))
        if not srv._rate_ok("proposals", 5):
            return send(error_response(429, "too_many_requests", extra=(("Retry-After", "1"),)))
        try:
            proposal = srv.manage.propose(doc["base_sha256"], doc["ops"])
        except ManageError as exc:
            return send(_manage_error_response(exc))
        return send(build_response(201, json.dumps(_proposal_to_dict(proposal)).encode("ascii")))

    def _manage_apply(self, srv: UIServer, proposal_id: str, body: bytes, send) -> None:
        try:
            doc = json.loads(body.decode("utf-8")) if body else {}
        except (ValueError, UnicodeError):
            return send(error_response(400, "bad_request"))
        if not (isinstance(doc, dict) and isinstance(doc.get("display_sha256"), str)):
            return send(error_response(400, "bad_request"))
        if not srv._rate_ok("apply", 2):
            return send(error_response(429, "too_many_requests", extra=(("Retry-After", "1"),)))
        try:
            result = srv.manage.apply(proposal_id, doc["display_sha256"])
        except ManageError as exc:
            return send(_manage_error_response(exc))
        return send(build_response(200, json.dumps({"new_sha256": result.new_sha256,
                                                    "log": result.log}).encode("ascii")))

    def _manage_discard(self, srv: UIServer, proposal_id: str, send) -> None:
        if not srv._rate_ok("proposals", 5):
            return send(error_response(429, "too_many_requests", extra=(("Retry-After", "1"),)))
        try:
            srv.manage.discard(proposal_id)
        except ManageError as exc:
            return send(_manage_error_response(exc))
        return send(build_response(200, b"{}"))

    def _manage_undo(self, srv: UIServer, body: bytes, send) -> None:
        if body:
            try:
                json.loads(body.decode("utf-8"))
            except (ValueError, UnicodeError):
                return send(error_response(400, "bad_request"))
        if not srv._rate_ok("proposals", 5):
            return send(error_response(429, "too_many_requests", extra=(("Retry-After", "1"),)))
        try:
            proposal = srv.manage.undo()
        except ManageError as exc:
            return send(_manage_error_response(exc))
        return send(build_response(201, json.dumps(_proposal_to_dict(proposal)).encode("ascii")))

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
