"""The gateway: an MCP server to the client, an MCP client to every real server.

    client (Claude, an IDE, an agent)  <--stdio-->  mcpwarden-gate  <--stdio-->  server A, B, C

It shows the model only reviewed tools, decides every call, cleans every result
and writes everything down. The model proposes; the gateway decides.

Everything the client, the model or a server sends is hostile input here: it is typed and bounded
before it is looked at (see ``_check_arguments``, ``_result_problem`` and the limits in stdio.py),
and a malformed message gets an error answer, never a crash and never a wait without an end.
"""

from __future__ import annotations

import hashlib
import json
import os
import queue
import ssl
import sys
import threading
import time
import urllib.request
from collections import deque
from pathlib import Path
from typing import IO
from urllib.parse import urlparse

from . import approval, approve as readable, pii as _pii, telemetry as _otel
from .siem import build_forwarders as _build_siem_forwarders
from .audit import Audit, args_digest, audit_name
from .config import Policy
from .session_cost import SessionCostAccumulator
from .http_upstream import HttpUpstream, inject_oauth_bearer, resolve_headers
from .inbox import POLL_INTERVAL, Inbox, InboxError, Outcome, unsafe_location
from .pinning import (VISIBLE_FIELDS, LockFile, command_fingerprint, url_fingerprint, read_lock_bytes,
                      resource_fingerprint, resource_template_fingerprint, prompt_fingerprint)
from .policy import Decision, Session, ToolInfo, decide, derive, is_owner_reply, recipient_fields, record, _match_resource_allow, _match_glob
from .sanitize import clean, destinations as audit_destinations, mark_untrusted, redact_secrets, strip_foreign_links
from .stdio import (MAX_ARG_CHARS, MAX_ARG_DEPTH, MAX_MESSAGE_CHARS, MAX_RESULT_CHARS, PROTOCOL_VERSION,
                    STATELESS_VERSION, SUPPORTED_VERSIONS, RpcError, Upstream, UpstreamDisconnected,
                    read_message, write_message)

VERSION_KEY = "io.modelcontextprotocol/protocolVersion"
CAPS_KEY = "io.modelcontextprotocol/clientCapabilities"
MAX_LOGGED_NAME = 120
MAX_RESULT_DEPTH = 64                 # nesting of a result the gateway will clean
REFRESH_MIN_INTERVAL = 1.0            # seconds between two tool-list refreshes triggered by one server's notifications
# Events that concern a decision or a call carry ``labels``: the session labels after the event
# (docs/SPEC-report.md, 1). Prefix entries end in ``_``.
_LABELLED = ("call_allowed", "call_blocked", "call_unknown", "call_failed", "outbound_filtered")
_LABELLED_PREFIX = ("approval_", "result_")
SERVER_INFO = {"name": "mcpwarden-gate", "title": "A+43 MCP policy gateway", "version": "1.1.0.dev0"}
_TIMEOUT = object()                   # what waiting for the client returns when nothing came in time
_LOG_MAX_BYTES = 10 * 1024            # max JSON size for forwarded server log notifications

_LOG_LEVELS = frozenset({"debug", "info", "notice", "warning", "error", "critical", "alert", "emergency"})


def _safe_str(text) -> str:
    """Make text safe for audit/logging: control chars become escape sequences."""
    return "".join(c if c.isprintable() else c.encode("unicode_escape").decode("ascii") for c in str(text))


def _audit_uri(uri: str) -> "tuple[str, bool]":
    """Return (audit_safe_uri, uri_redacted). Strips query string and fragment to avoid leaking credentials."""
    if "?" in uri:
        return uri.split("?")[0], True
    if "#" in uri:
        return uri.split("#")[0], True
    return uri, False


def _scrub_log_params(obj):
    """Recursively sanitise values in a server-log params dict before forwarding to the client."""
    if isinstance(obj, str):
        return _safe_str(obj)
    if isinstance(obj, dict):
        return {k: _scrub_log_params(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_scrub_log_params(v) for v in obj]
    return obj  # int, bool, None — ok


def _is_loopback(host: str) -> bool:
    import ipaddress
    h = host.lower().strip("[]")
    if h in ("localhost", ""):
        return True
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_loopback


def _walk_problem(value, max_str: int, max_depth: int) -> str:
    """Why a JSON value is not acceptable ('' if it is): too deep, a string too long, or a string that
    cannot be written as UTF-8 (a lone surrogate). Iterative, so a deep value cannot exhaust the stack."""
    stack = [(value, 0)]
    while stack:
        v, depth = stack.pop()
        if depth > max_depth:
            return "nested too deeply"
        if isinstance(v, str):
            if len(v) > max_str:
                return f"a string longer than {max_str} characters"
            try:
                v.encode("utf-8")
            except UnicodeEncodeError:
                return "a character that cannot be encoded (a lone surrogate)"
        elif isinstance(v, list):
            stack.extend((x, depth + 1) for x in v)
        elif isinstance(v, dict):
            for k, x in v.items():
                stack.append((k, depth + 1))
                stack.append((x, depth + 1))
    return ""


def _check_arguments(args: dict) -> str:
    return _walk_problem(args, MAX_ARG_CHARS, MAX_ARG_DEPTH)


def _result_problem(result: dict) -> str:
    """Why a tool result is not passed on ('' if it is)."""
    if _walk_problem(result, MAX_RESULT_CHARS, MAX_RESULT_DEPTH) == "nested too deeply":
        return f"nested deeper than {MAX_RESULT_DEPTH} levels"
    if len(json.dumps(result, ensure_ascii=False)) > MAX_RESULT_CHARS:
        return f"larger than {MAX_RESULT_CHARS} characters"
    return ""


def _fire_webhook(url: str, payload: dict) -> None:
    """Fire a best-effort HTTP POST to url with the given payload.

    Runs in a daemon thread so it never blocks the gateway. All exceptions are
    swallowed silently: a webhook failure must never surface into the gateway.
    """
    def _post() -> None:
        try:
            body = json.dumps(payload).encode()
            req = urllib.request.Request(url, data=body,
                                         headers={"Content-Type": "application/json"},
                                         method="POST")
            with urllib.request.urlopen(req, timeout=5):
                pass
        except Exception:
            pass
    threading.Thread(target=_post, daemon=True).start()


def check_state_location(policy: Policy, state: Path) -> None:
    """The state directory of the inbox must not be where a server of the gateway starts: under the policy directory
    or the servers' root, the key would be one relative path away from every server (docs/inbox-limits.md).
    ``InboxError`` (the gateway does not start) unless ``state_dir_unsafe_ok = true``, which warns on every start.
    A server environment that names the state directory is refused in the same way."""
    why = unsafe_location(state, policy_dir=policy.policy_dir, root=policy.base_dir, cwds=[policy.base_dir])
    for name, srv in policy.servers.items():
        if any(str(state) in str(v) for v in srv.env.values()):
            why = why or f"the environment of server {name} names the state directory"
    if not why:
        return
    if not policy.state_dir_unsafe_ok:
        raise InboxError(
            f"refusing to start: {why}. A server of the gateway runs as the same user and could read the key and sign "
            "approvals. Put state_dir somewhere else (the default is outside), or set state_dir_unsafe_ok = true in "
            "[gateway] to start anyway (then the inbox does not protect against the servers)")
    print(f"[mcpwarden-gate] WARNING: state_dir_unsafe_ok = true: {why}. The servers of this gateway can read the inbox "
          "key and sign approvals; the inbox protects only against the model on the MCP channel.", file=sys.stderr)


class Gateway:
    def __init__(self, policy: Policy, profile: str, stdin: IO[str] = sys.stdin, stdout: IO[str] = sys.stdout,
                 audit: Audit | None = None):
        self.policy, self.profile = policy, profile
        self.stdin, self.stdout = stdin, stdout
        self.audit = audit or Audit.for_policy(policy)
        self.audit.profile = profile
        # one safe read: the lock that is enforced is the lock whose digest is logged (LockFileError: not started)
        lock_bytes = read_lock_bytes(policy.lockfile)
        self.lock = None if lock_bytes is None else LockFile.from_bytes(lock_bytes)
        self._lock_sha256 = "" if lock_bytes is None else hashlib.sha256(lock_bytes).hexdigest()
        self.protocol_version = PROTOCOL_VERSION
        self._calls_blocked = 0
        self._approvals_asked = 0
        self._ended = False
        self._locked = False                 # too many rejected calls: nothing more is let through
        self.session = Session(labels=set(policy.initial_labels))
        self.signer = approval.StateSigner()
        # approval = "inbox": the state directory and the key must be in order, or the gateway does not start
        self.inbox: Inbox | None = None
        if policy.controls.approval == "inbox":
            state = policy.resolved_state_dir()
            check_state_location(policy, state)
            self.inbox = Inbox.open(state, policy.approval_timeout)
        self.upstreams: dict[str, Upstream] = {}
        self.tools: dict[str, tuple[ToolInfo, dict]] = {}   # qualified name -> (info, raw definition)
        self.client_can_elicit = False
        self._backlog: deque = deque()
        self._inbox: queue.Queue = queue.Queue()
        self._pump_started = False
        self._eof = False
        self._next_id = 0
        self._started = False
        self._quarantine_logged: set[tuple[str, str]] = set()
        self._last_refresh: dict[str, float] = {}
        self._resource_list_changed: set[str] = set()   # servers whose resource list drifted
        self._prompt_list_changed: set[str] = set()     # servers whose prompt list drifted
        self._last_res_refresh: dict[str, float] = {}
        self._last_prompt_refresh: dict[str, float] = {}
        self._ask_why = ""
        self._labels_before: list[str] | None = None   # session labels when the current call was decided
        self._current_rid = None                       # the JSON-RPC id of the request being handled
        self._cancelled: set = set()                   # ids the client cancelled (notifications/cancelled)
        self._by_person = False                        # the denial of the current call is a person's decision
        self.reload_policy_path: str | None = None     # set by the caller to enable SIGHUP hot-reload
        self._cost_accumulator = SessionCostAccumulator()   # per-session cost tracking
        self._siem_forwarders = _build_siem_forwarders(policy)
        # B8: thread-safe stdout + routing for server-to-client requests (sampling/roots)
        self._stdout_lock = threading.Lock()
        self._server_pending: dict[str, queue.Queue] = {}   # id -> queue for sampling responses from client
        self._server_pending_lock = threading.Lock()

    # ------------------------------------------------------------------ upstreams
    def start(self) -> None:
        if self._started:
            return
        # Only a written session_start starts the session: if this raises, nothing is started and
        # serve() will not write a session_end for a session the log never saw begin.
        # G1: stdio client_id from env (label only, not authentication)
        stdio_client_id = os.environ.get("MCPWARDEN_CLIENT_ID", "local") or "local"
        self.audit.log("session_start", policy_sha256=self.policy.source_sha256, lock_sha256=self._lock_sha256,
                       gateway_version=SERVER_INFO["version"], protocol_version=self.protocol_version,
                       client_id=stdio_client_id)
        self._started = True
        if self.policy.otel_endpoint:
            _otel.setup(self.policy.otel_endpoint, self.policy.otel_service_name)
        _otel.record_session_start(self.audit.session_id)
        for name, srv in self.policy.servers.items():
            if srv.transport == "http":
                self._start_http_upstream(name, srv)
            else:
                self._start_stdio_upstream(name, srv)
        # B8: attach server-request callback to every upstream
        for name, up in self.upstreams.items():
            if hasattr(up, "_server_request_callback"):
                up._server_request_callback = self._make_server_request_callback(name)
        self.refresh_tools()
        self._startup_check_resources_prompts()

    def _start_stdio_upstream(self, name: str, srv) -> None:
        if self.policy.controls.pinning:
            if self.lock is None:
                self._log("server_quarantined", server=name,
                          reason="no lock file: review the commands, then run `mcpwarden-gate lock`")
                return
            fp = command_fingerprint(srv.command, srv.env, srv.env_passthrough)
            if not self.lock.command_ok(name, fp):
                self._log("server_quarantined", server=name, reason="start command differs from lock file")
                return
        # B5: sandbox wrapper
        cmd = list(srv.command)
        sandbox_mode = getattr(srv, "sandbox", "none")
        sb_type = "none"
        _profile = None
        if sandbox_mode != "none":
            from .sandbox import SandboxError, sandbox_command, sandbox_profile_path, sandbox_type
            state_dir = self.policy.resolved_state_dir()
            sb_type = sandbox_type(cmd, srv, state_dir)
            _sandbox_server_name = name

            def _sandbox_fallback(msg: str, _sn: str = _sandbox_server_name) -> None:
                self._log("sandbox_unavailable", detail=msg, server=_sn)

            try:
                cmd = sandbox_command(cmd, srv, state_dir, on_fallback=_sandbox_fallback)
            except SandboxError as exc:
                self._log("sandbox_failed", server=name, reason=str(exc))
                return
            # Capture the profile path so we can delete it after the process
            # starts (sandbox-exec reads the profile once at launch).
            _profile = sandbox_profile_path(cmd)
        try:
            up = Upstream(name, cmd, env=srv.env, cwd=str(self.policy.base_dir),
                          env_passthrough=srv.env_passthrough)
            # Log sandbox_started after Popen succeeds, not before: the event
            # is now accurate — the sandboxed process is actually running.
            if sandbox_mode != "none":
                self._log("sandbox_started", server=name, sandbox_type=sb_type or "none")
            up.initialize()
            self.upstreams[name] = up
            self._log("upstream_connected", server=name, transport="stdio",
                      url_fingerprint="", protocol_version=PROTOCOL_VERSION)
        except Exception as exc:
            self._log("server_failed", server=name, reason=f"start_failed ({type(exc).__name__})")
        finally:
            # Remove the sandbox profile; sandbox-exec has already read and
            # applied it. Keeping it only accumulates stale files.
            if _profile is not None:
                try:
                    _profile.unlink(missing_ok=True)
                except Exception:
                    pass

    def _start_http_upstream(self, name: str, srv) -> None:
        """Start an HTTP upstream. Fail-closed: any error ends the session (raises)."""
        from .sanitize import host_allowed
        from urllib.parse import urlparse as _urlparse

        assert srv.url is not None
        url_fp = url_fingerprint(srv.url)

        # Pinning check: url_fingerprint must match the lock file
        if self.policy.controls.pinning:
            if self.lock is None:
                self._log("server_quarantined", server=name,
                          reason="no lock file: review the URL, then run `mcpwarden-gate lock`")
                self._log("upstream_error", server=name, transport="http", reason="no_lock_file",
                          url_fingerprint=url_fp)
                raise RuntimeError(f"server '{name}': no lock file (pinning is on)")
            if not self.lock.url_ok(name, url_fp):
                self._log("server_quarantined", server=name, reason="URL fingerprint differs from lock file")
                self._log("upstream_error", server=name, transport="http", reason="url_fingerprint_mismatch",
                          url_fingerprint=url_fp)
                raise RuntimeError(f"server '{name}': URL fingerprint differs from lock file")

        # Egress check: URL host must be in egress_allow
        parsed = _urlparse(srv.url)
        host = (parsed.hostname or "").lower()
        if not host_allowed(host, self.policy.egress_allow):
            self._log("upstream_error", server=name, transport="http",
                      reason="host_not_allowed", url_fingerprint=url_fp)
            raise RuntimeError(f"server '{name}': host {host!r} not in egress_allow (host_not_allowed)")

        # Warn about insecure TLS
        if not srv.tls_verify:
            print(f"[mcpwarden-gate] WARNING: server '{name}': http_tls_insecure=true "
                  f"— TLS verification is disabled; use only in test environments", file=__import__("sys").stderr)

        # Resolve env-var substitution in http_headers and inject OAuth bearer token if configured
        try:
            resolved_headers = resolve_headers(srv.http_headers, srv.env_passthrough, server_name=name)
            resolved_headers = inject_oauth_bearer(resolved_headers, name, srv)
        except (ValueError, RuntimeError) as exc:
            self._log("upstream_error", server=name, transport="http",
                      reason="missing_env_var", url_fingerprint=url_fp)
            raise RuntimeError(str(exc)) from None

        # Connect
        try:
            up = HttpUpstream(name, srv.url, resolved_headers,
                              tls_verify=srv.tls_verify, timeout=float(srv.http_timeout))
            up.initialize()
        except RpcError as exc:
            reason = exc.message
            # Extract structured reason from message prefix
            for prefix in ("redirect_blocked", "redirect_loop", "tls_error",
                           "connection_refused", "http_error", "protocol_error",
                           "initialize_rejected"):
                if exc.message.startswith(prefix):
                    reason = prefix
                    break
            self._log("upstream_error", server=name, transport="http",
                      reason=reason, url_fingerprint=url_fp)
            raise RuntimeError(f"server '{name}': {exc.message}") from None
        except ssl.SSLError as exc:
            self._log("upstream_error", server=name, transport="http",
                      reason="tls_error", url_fingerprint=url_fp)
            raise RuntimeError(f"server '{name}': TLS error: {exc}") from None
        except OSError as exc:
            self._log("upstream_error", server=name, transport="http",
                      reason="connection_refused", url_fingerprint=url_fp)
            raise RuntimeError(f"server '{name}': connection error: {exc}") from None

        self.upstreams[name] = up
        pv = up.server_info.get("version", "") or PROTOCOL_VERSION
        self._log("upstream_connected", server=name, transport="http",
                  url_fingerprint=url_fp, protocol_version=pv,
                  **({"tls_insecure": True} if not srv.tls_verify else {}))

    def _startup_check_resources_prompts(self) -> None:
        """Check resources/list, resources/templates/list and prompts/list at startup vs. lockfile."""
        for name, up in list(self.upstreams.items()):
            self._check_server_resources_prompts(name, up)

    def _list_upstream_safe(self, up: "Upstream", method: str, key: str) -> list:
        """Call a list method on the upstream; return items or [] on -32601 / error."""
        try:
            result = up.request(method)
            items = result.get(key, [])
            return [x for x in (items if isinstance(items, list) else []) if isinstance(x, dict)]
        except RpcError as e:
            if e.code == -32601:
                return []
            raise

    def _check_server_resources_prompts(self, name: str, up: "Upstream") -> None:
        """Compare current resources/prompts from upstream against lockfile; quarantine on drift."""
        if self.lock is None:
            return
        try:
            resources = self._list_upstream_safe(up, "resources/list", "resources")
            templates = self._list_upstream_safe(up, "resources/templates/list", "resourceTemplates")
            prompts = self._list_upstream_safe(up, "prompts/list", "prompts")
        except (RpcError, OSError):
            return
        if self.lock.resources_changed(name, resources, templates):
            if name not in self._resource_list_changed:
                self._resource_list_changed.add(name)
                self._log("list_changed", server=name, kind="resources")
        if self.lock.prompts_changed(name, prompts):
            if name not in self._prompt_list_changed:
                self._prompt_list_changed.add(name)
                self._log("list_changed", server=name, kind="prompts")

    def _process_notifications(self, name: str, notifications: list) -> None:
        """Handle upstream notifications: resource/prompt list changes and server log messages."""
        now = time.monotonic()
        for note in notifications:
            if not isinstance(note, dict):
                continue
            method = note.get("method", "")
            if method == "notifications/resources/list_changed":
                if now - self._last_res_refresh.get(name, 0.0) >= REFRESH_MIN_INTERVAL:
                    self._last_res_refresh[name] = now
                    self._resource_list_changed.add(name)
                    self._log("list_changed", server=name, kind="resources")
            elif method == "notifications/prompts/list_changed":
                if now - self._last_prompt_refresh.get(name, 0.0) >= REFRESH_MIN_INTERVAL:
                    self._last_prompt_refresh[name] = now
                    self._prompt_list_changed.add(name)
                    self._log("list_changed", server=name, kind="prompts")
            elif method == "notifications/message":
                self._handle_server_log(name, note)

    def _handle_server_log(self, server: str, note: dict) -> None:
        """Handle a server log notification (notifications/message)."""
        if not self.policy.forward_server_logs:
            return
        try:
            raw = json.dumps(note, ensure_ascii=False)
        except (ValueError, TypeError):
            return
        if len(raw.encode("utf-8")) > _LOG_MAX_BYTES:
            self._log("server_log_dropped", server=server, reason="too large")
            return
        # Scrub params before forwarding
        params = note.get("params", {})
        if not isinstance(params, dict):
            params = {}
        level = _safe_str(params.get("level", ""))
        logger = _safe_str(params.get("logger", ""))
        # Send notification to client — scrub recursively so nested dicts/lists are sanitised
        clean_params = _scrub_log_params(params)
        self._send({"jsonrpc": "2.0", "method": "notifications/message", "params": clean_params})
        self._log("server_log_forwarded", server=server, level=level, logger=logger)

    def _load_server(self, name: str, up: "Upstream") -> dict[str, tuple[ToolInfo, dict]]:
        """The tools one server offers now, judged against the lock file. A server whose list cannot
        be read offers none (a server that is not understood is not used)."""
        notifications = up.drain_notifications()
        self._process_notifications(name, notifications)
        self._last_refresh[name] = time.monotonic()
        srv = self.policy.servers[name]
        try:
            listed = up.list_tools()
        except (RpcError, OSError) as exc:
            self._log("server_failed", server=name, reason=f"list_tools_failed ({type(exc).__name__})")
            return {}
        out = {}
        for raw in listed:
            qualified = f"{name}.{raw['name']}"
            info = derive(srv.trust, raw, srv.tools.get(raw["name"]), qualified)
            info.status = self.lock.tool_status(name, raw) if self.lock else "unlocked"
            if info.status != "pinned" and (qualified, info.status) not in self._quarantine_logged:
                self._quarantine_logged.add((qualified, info.status))
                self._log("tool_quarantined", tool=qualified, status=info.status)
            out[qualified] = (info, raw)
        return out

    def refresh_tools(self) -> None:
        tools: dict[str, tuple[ToolInfo, dict]] = {}
        for name, up in self.upstreams.items():
            tools.update(self._load_server(name, up))
        self.tools = tools

    def _maybe_refresh(self) -> None:
        """Re-read the tools of a server that said its list changed. At most once per
        ``REFRESH_MIN_INTERVAL`` per server: a server that sends notifications in a loop would otherwise
        cost a full round trip on every call. Between two refreshes the old list stays in force."""
        now = time.monotonic()
        for name, up in list(self.upstreams.items()):
            if up.notifications.empty() or now - self._last_refresh.get(name, 0.0) < REFRESH_MIN_INTERVAL:
                continue
            rest = {q: v for q, v in self.tools.items() if v[0].server != name}
            self.tools = {**rest, **self._load_server(name, up)}

    def visible_tools(self) -> list[dict]:
        c, out = self.policy.controls, []
        allowed = self.policy.profiles.get(self.profile, set())
        for qualified, (info, raw) in sorted(self.tools.items()):
            if c.pinning and info.status != "pinned":
                continue
            if c.least_privilege and qualified not in allowed:
                continue
            # only the fields the lock file covers: anything else would reach the client unreviewed
            out.append({**{k: raw[k] for k in VISIBLE_FIELDS if k in raw}, "name": qualified})
        # G1: in multi-client mode, the profile allow-list acts as a declared tool catalog.
        # Declare stubs for allow-listed tools not yet provided by a server, so clients
        # with different profiles see different tool sets even without real servers.
        if c.least_privilege and allowed and self.policy.clients:
            existing = {t["name"] for t in out}
            for tool_name in sorted(allowed):
                if tool_name not in existing:
                    out.append({"name": tool_name, "inputSchema": {"type": "object", "properties": {}}})
        return out

    # ------------------------------------------------------------------ client I/O
    def _send(self, msg: dict) -> None:
        with self._stdout_lock:
            write_message(self.stdout, msg)

    def _send_error(self, rid, code: int, message: str) -> None:
        self._send({"jsonrpc": "2.0", "id": rid, "error": {"code": code, "message": message}})

    def _pump(self) -> None:
        """Read the client's messages on a thread of their own, so that waiting for an answer can end."""
        while True:
            try:
                msg = read_message(self.stdin, MAX_MESSAGE_CHARS)
            except Exception:       # a broken stream is the end of the conversation
                msg = None
            # B8: route sampling/createMessage responses to their pending queues (from _reader thread)
            if isinstance(msg, dict):
                rid = msg.get("id")
                if rid is not None and ("result" in msg or "error" in msg):
                    with self._server_pending_lock:
                        q = self._server_pending.get(rid)
                    if q is not None:
                        q.put(msg)
                        continue
            self._inbox.put(msg)
            if msg is None:
                # Signal all pending sampling queues so _forward_sampling_to_client fails fast
                with self._server_pending_lock:
                    pending = list(self._server_pending.values())
                for pq in pending:
                    try:
                        pq.put_nowait({"error": {"code": -32001, "message": "client closed"}})
                    except queue.Full:
                        pass
                return

    def _take(self, timeout: float | None):
        """The next message from the client: a message, None at the end of the stream, or ``_TIMEOUT``."""
        if self._eof:
            return None
        if not self._pump_started:
            self._pump_started = True
            threading.Thread(target=self._pump, daemon=True).start()
        try:
            msg = self._inbox.get(timeout=timeout) if timeout is None or timeout > 0 else self._inbox.get_nowait()
        except queue.Empty:
            return _TIMEOUT
        if msg is None:
            self._eof = True
        return msg

    def _note_cancel(self, msg) -> bool:
        """Take note of a ``notifications/cancelled`` from the client (its request id). True if ``msg`` is one."""
        if not (isinstance(msg, dict) and msg.get("method") == "notifications/cancelled" and "id" not in msg):
            return False
        params = msg.get("params")
        rid = params.get("requestId") if isinstance(params, dict) else None
        if isinstance(rid, (int, str)) and not isinstance(rid, bool):
            if len(self._cancelled) >= 1000:
                self._cancelled.clear()                  # a flood of cancellations is not a reason to grow
            self._cancelled.add(rid)
        return True

    def _cancel_hit(self) -> bool:
        """Did the client cancel the request that is being handled?"""
        return self._current_rid is not None and self._current_rid in self._cancelled

    def _ask_client(self, method: str, params: dict) -> dict | None:
        """Send a request to the client and wait for its answer (legacy elicitation), for at most
        ``approval_timeout`` seconds. Returns the answer, or None; ``_ask_why`` says why there is none."""
        with self._server_pending_lock:
            self._next_id += 1
            rid = f"gw-{self._next_id}"
        self._send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
        deadline = time.monotonic() + self.policy.approval_timeout
        while True:
            msg = self._take(max(0.0, deadline - time.monotonic()))
            if msg is _TIMEOUT:
                self._ask_why = "approval timed out"
                return None
            if msg is None:
                self._ask_why = "client closed"
                return None
            if isinstance(msg, dict) and msg.get("id") == rid and ("result" in msg or "error" in msg):
                result = msg.get("result")
                return result if isinstance(result, dict) else None
            if self._note_cancel(msg):
                if self._cancel_hit():
                    self._ask_why = "cancelled"
                    return None
                continue
            self._backlog.append(msg)

    def _log(self, event: str, **fields) -> None:
        """Write an audit row, but never after the session ended: nothing may follow session_end."""
        if not self._ended:
            if event in _LABELLED or event.startswith(_LABELLED_PREFIX):
                fields["labels"] = sorted(self.session.labels)   # state after this event
                # the labels the call was decided with (docs/SPEC-ui.md, A1); outside a call: the current state
                fields["labels_before"] = (list(self._labels_before) if self._labels_before is not None
                                           else fields["labels"])
            self.audit.log(event, **fields)
            if self._siem_forwarders:
                _siem_event = {"event": event, "ts": round(time.time(), 3),
                               "session_id": self.audit.session_id, **fields}
                for _fwd in self._siem_forwarders:
                    _fwd.forward(_siem_event)
            if self.policy.webhook_url and event in self.policy.webhook_events:
                _fire_webhook(self.policy.webhook_url, {
                    "event": event,
                    "session": self.audit.session_id,
                    "tool": str(fields.get("tool", "")),
                    "reason": str(fields.get("reason", "")),
                    "ts": time.time(),
                })

    def serve(self) -> None:
        if self._ended:
            raise RuntimeError("this gateway's session has ended; use a new Gateway (and Audit) for a new session")
        failure: BaseException | None = None
        try:
            self._serve_loop()
        except BaseException as exc:
            failure = exc
            raise
        finally:
            try:
                self._end_session()
            except Exception as exc:
                if failure is None:
                    raise
                # the error that stopped the session is the one the caller must see
                print(f"[mcpwarden-gate] could not write session_end: {type(exc).__name__}: {exc}", file=sys.stderr)
            finally:
                self.close()

    def _end_session(self) -> None:
        if self._started and not self._ended:
            self._ended = True
            self.audit.log("session_end", calls=self.session.calls, blocked=self._calls_blocked,
                           approvals=self._approvals_asked, labels=sorted(self.session.labels))
            _otel.record_session_end(self.audit.session_id)

    def _serve_loop(self) -> None:
        while True:
            msg = self._backlog.popleft() if self._backlog else self._take(None)
            if msg is None:
                break
            if isinstance(msg, dict) and msg.get("_sighup"):
                self._do_policy_reload()
                continue
            self._dispatch(msg)

    def _do_policy_reload(self) -> None:
        """Hot-reload the policy file on SIGHUP. Updates self.policy in place; keeps all session state."""
        path = self.reload_policy_path
        if not path:
            return
        from .config import Policy
        try:
            new_policy = Policy.load(path)
        except Exception as exc:
            print(f"[mcpwarden-gate] SIGHUP: policy reload failed ({type(exc).__name__}: {exc}); "
                  "keeping current policy", file=sys.stderr, flush=True)
            self._log("config_reload_failed", path=str(path), error=str(exc))
            return
        self.policy = new_policy
        print(f"[mcpwarden-gate] policy reloaded from {path}", file=sys.stderr, flush=True)
        self._log("config_reloaded", path=str(path), policy_sha256=new_policy.source_sha256)

    def _dispatch(self, msg) -> None:
        """One message from the client. Whatever it is, the loop goes on."""
        if not isinstance(msg, dict):
            self._send_error(None, -32600, "invalid request: a message is a JSON object")
            return
        if msg.get("_too_large"):
            self._send_error(None, -32600, f"message too large (limit {MAX_MESSAGE_CHARS} characters)")
            return
        if "_parse_error" in msg:
            self._send_error(None, -32700, "parse error")
            return
        if "method" not in msg or "id" not in msg:
            self._note_cancel(msg)
            return          # a late answer to a question we stopped waiting for, or a notification
        rid, method = msg["id"], msg["method"]
        if not isinstance(rid, (int, str)) or isinstance(rid, bool):
            self._send_error(None, -32600, "invalid request: id must be a string or a number")
            return
        if rid in self._cancelled:
            self._cancelled.discard(rid)    # the client gave this request up before it was looked at: no work, no answer
            return
        if not isinstance(method, str):
            self._send_error(rid, -32600, "invalid request: method must be a string")
            return
        params = msg.get("params")
        if params is None:
            params = {}
        elif not isinstance(params, dict):
            self._send_error(rid, -32602, "invalid params: must be an object")
            return
        self._current_rid = rid
        try:
            result = self.handle(method, params)
            if self._cancel_hit():
                self._cancelled.discard(rid)
                return      # cancelled while it ran: the client does not wait for an answer
            self._send({"jsonrpc": "2.0", "id": rid, "result": result})
        except RpcError as e:
            self._send_error(rid, e.code, e.message)
        except Exception as exc:        # a bug or a message nobody foresaw: an error answer, the session goes on
            print(f"[mcpwarden-gate] internal error: {type(exc).__name__}", file=sys.stderr)
            self._send_error(rid, -32603, "internal error")
        finally:
            self._cancelled.discard(rid)
            self._current_rid = None

    def close(self) -> None:
        if self.inbox is not None:
            self.inbox.close()                  # the requests that are still open go with the gateway
        for name, up in self.upstreams.items():
            srv = self.policy.servers.get(name)
            transport = getattr(srv, "transport", "stdio") if srv else "stdio"
            try:
                up.close()
            except Exception:
                pass
            if transport == "http":
                self._log("upstream_disconnected", server=name, transport="http", reason="session_ended")

    # ------------------------------------------------------------------ methods
    def handle(self, method: str, params: dict) -> dict:
        if self._ended:
            raise RpcError(-32000, "the session has ended")
        meta = params.get("_meta")
        if meta is None:
            meta = {}
        elif not isinstance(meta, dict):
            raise RpcError(-32602, "invalid params: _meta must be an object")
        stateless = meta.get(VERSION_KEY) == STATELESS_VERSION
        if stateless:
            caps = meta.get(CAPS_KEY)
            self.client_can_elicit = isinstance(caps, dict) and "elicitation" in caps
            self.protocol_version = STATELESS_VERSION

        if method == "initialize":
            caps = params.get("capabilities")
            self.client_can_elicit = isinstance(caps, dict) and "elicitation" in caps
            asked = params.get("protocolVersion")
            self.protocol_version = asked if asked in SUPPORTED_VERSIONS[:2] else PROTOCOL_VERSION
            self.start()
            return {"protocolVersion": self.protocol_version,
                    "capabilities": {"tools": {"listChanged": True}},
                    "serverInfo": SERVER_INFO,
                    "instructions": "Tools are mediated by a policy gateway. Blocked calls return an error that names the control."}
        if method == "server/discover":
            self.protocol_version = STATELESS_VERSION
            self.start()
            return {"supportedVersions": list(SUPPORTED_VERSIONS), "capabilities": {"tools": {"listChanged": True}},
                    "_meta": {"io.modelcontextprotocol/serverInfo": SERVER_INFO},
                    "resultType": "complete", "ttlMs": 0, "cacheScope": "private"}
        if method == "ping":
            return {}

        self.start()
        if method == "tools/list":
            self.refresh_tools()
            result = {"tools": self.visible_tools()}
            if stateless:
                result.update(resultType="complete", ttlMs=0, cacheScope="private")
            return result
        if method == "tools/call":
            self._maybe_refresh()
            result = self.call(params, stateless)
            if stateless and "resultType" not in result:
                result["resultType"] = "complete"
            return result
        if method == "resources/list":
            return self._handle_resources_list(params, stateless)
        if method == "resources/templates/list":
            return self._handle_resource_templates_list(params, stateless)
        if method == "resources/read":
            return self._handle_resources_read(params)
        if method == "resources/subscribe":
            raise RpcError(-32601, "resources/subscribe is not supported through the gateway")
        if method == "prompts/list":
            return self._handle_prompts_list(params, stateless)
        if method == "prompts/get":
            return self._handle_prompts_get(params)
        if method == "completion/complete":
            self._log("method_blocked", server="", method="completion/complete",
                      reason="not supported in B4")
            raise RpcError(-32601, "completion/complete is not supported through the gateway")
        if method == "logging/setLevel":
            return self._handle_logging_set_level(params)
        raise RpcError(-32601, f"method {method} is not available through the gateway")

    # ------------------------------------------------------------------ B4 method handlers

    def _server_from_params(self, params: dict) -> "tuple[str, Upstream | None]":
        """Extract the server name from params and find the upstream. Returns (server_name, upstream)."""
        # For multi-server gateway, params may specify server or we use the only one
        server = params.get("_server")
        if server and isinstance(server, str) and server in self.upstreams:
            return server, self.upstreams[server]
        # If only one server, use it
        if len(self.upstreams) == 1:
            name = next(iter(self.upstreams))
            return name, self.upstreams[name]
        return "", None

    def _handle_resources_list(self, params: dict, stateless: bool) -> dict:
        resources = []
        for name, up in self.upstreams.items():
            try:
                items = self._list_upstream_safe(up, "resources/list", "resources")
            except (RpcError, OSError):
                continue
            # Profile filter
            allow = self.policy.profile_resources.get(self.profile)
            for r in items:
                if not isinstance(r, dict):
                    continue
                uri = r.get("uri", "")
                if allow is not None and not _match_resource_allow(allow, name, uri):
                    continue
                resources.append(r)
        result: dict = {"resources": resources}
        if stateless:
            result["resultType"] = "complete"
        return result

    def _handle_resource_templates_list(self, params: dict, stateless: bool) -> dict:
        templates = []
        for name, up in self.upstreams.items():
            try:
                items = self._list_upstream_safe(up, "resources/templates/list", "resourceTemplates")
            except (RpcError, OSError):
                continue
            allow = self.policy.profile_resources.get(self.profile)
            for t in items:
                if not isinstance(t, dict):
                    continue
                uri_tmpl = t.get("uriTemplate", "")
                if allow is not None and not _match_resource_allow(allow, name, uri_tmpl):
                    continue
                templates.append(t)
        result: dict = {"resourceTemplates": templates}
        if stateless:
            result["resultType"] = "complete"
        return result

    def _check_resource_egress(self, server: str, uri: str) -> str:
        """Check URI against egress rules. Returns '' if allowed, error reason if blocked."""
        srv = self.policy.servers.get(server)
        srv_extra = [s.lower() for s in (srv.egress_allow_resources if srv else [])]
        egress = self.policy.egress_allow

        try:
            parsed = urlparse(uri)
        except Exception:
            return "unparseable URI"
        scheme = (parsed.scheme or "").lower()
        host = (parsed.hostname or "").lower()

        if scheme in ("https", "wss"):
            from .sanitize import host_allowed
            if host_allowed(host, egress):
                return ""
            return f"host {host!r} not in egress_allow"
        if scheme in ("http", "ws"):
            if _is_loopback(host):
                return ""
            return f"http:// outside loopback is not allowed"
        if scheme == "file":
            if "file" in egress or "file" in srv_extra:
                return ""
            return "file:// requires explicit 'file' in egress_allow or egress_allow_resources"
        if not scheme:
            return "URI has no scheme"
        # Custom schemes
        if scheme in egress or scheme in srv_extra or "*" in egress:
            return ""
        return f"scheme {scheme!r} not in egress_allow or egress_allow_resources"

    def _handle_resources_read(self, params: dict) -> dict:
        uri = params.get("uri", "")
        if not isinstance(uri, str):
            raise RpcError(-32602, "resources/read: uri must be a string")

        # Drain pending upstream notifications so quarantine flags are up-to-date
        for _name, _up in self.upstreams.items():
            notes = _up.drain_notifications()
            if notes:
                self._process_notifications(_name, notes)

        # Find server - try to route by URI, default to first
        server_name, up = self._server_from_params(params)
        if up is None:
            if self.upstreams:
                server_name = next(iter(self.upstreams))
                up = self.upstreams[server_name]
            else:
                raise RpcError(-32603, "no server available")

        # 1. Profile check
        allow = self.policy.profile_resources.get(self.profile)
        if allow is None or not _match_resource_allow(allow, server_name, uri):
            audit_u, redacted = _audit_uri(uri)
            self._log("resource_blocked", server=server_name, uri=audit_name(audit_u[:120]),
                      uri_redacted=redacted, control="profile", reason="resource not allowed by profile")
            raise RpcError(-32603, "Blocked by gateway (profile): resource not allowed by profile.")

        # 2. Quarantine check
        if server_name in self._resource_list_changed:
            audit_u, redacted = _audit_uri(uri)
            self._log("resource_blocked", server=server_name, uri=audit_name(audit_u[:120]),
                      uri_redacted=redacted, control="pinning", reason="resource list changed; re-lock required")
            raise RpcError(-32603, "Blocked by gateway (pinning): resource list changed; re-lock required.")

        # 3. Egress check
        egress_error = self._check_resource_egress(server_name, uri)
        if egress_error:
            audit_u, redacted = _audit_uri(uri)
            self._log("resource_blocked", server=server_name, uri=audit_name(audit_u[:120]),
                      uri_redacted=redacted, control="egress", reason=egress_error)
            raise RpcError(-32603, f"Blocked by gateway (egress): {egress_error}.")

        # 4. Upstream call
        try:
            result = up.request("resources/read", {"uri": uri})
        except RpcError as e:
            raise RpcError(-32603, f"Upstream error: {e.message}") from None

        # 5. Filter result - build a fake ToolInfo for the resource
        from .policy import ToolInfo
        label_u = "U"
        res_info = ToolInfo(qualified=f"{server_name}.__resource__",
                            server=server_name, name="__resource__", labels={label_u},
                            effect="none")
        # Determine URI short form for marking (strip query, max 40 chars)
        try:
            parsed_uri = urlparse(uri)
            uri_short = f"{parsed_uri.scheme}://{parsed_uri.netloc}{parsed_uri.path}"[:40]
        except Exception:
            uri_short = uri[:40]
        mark = f"[resource: {_safe_str(server_name)}/{_safe_str(uri_short)}] "

        # Apply scrubbing to content items
        c = self.policy.controls
        content_items = result.get("contents", result.get("content", []))
        out_items = []
        removed = []
        filtered = 0
        first_text = True
        for item in (content_items if isinstance(content_items, list) else []):
            if isinstance(item, dict) and item.get("type", "text") == "text" and isinstance(item.get("text"), str):
                text = item["text"]
                if c.sanitise:
                    text, r = clean(text)
                    removed.extend(r)
                if c.outbound_filter:
                    text, n = strip_foreign_links(text, self.policy.egress_allow)
                    filtered += n
                if first_text:
                    text = mark + text
                    first_text = False
                text = mark_untrusted(text, f"{server_name}.__resource__")
                item = {**item, "text": text}
            out_items.append(item)

        if removed:
            self._log("result_cleaned", tool=f"{server_name}.__resource__", removed=removed)
        if filtered:
            self._log("result_filtered", tool=f"{server_name}.__resource__", removed=filtered)

        # Compute content_length from text content
        content_length = sum(len(it.get("text", "")) for it in out_items if isinstance(it, dict) and it.get("type") == "text")
        mime_type = ""
        if out_items and isinstance(out_items[0], dict):
            mime_type = out_items[0].get("mimeType", "")

        # Check if URI has query string (potential credential leak)
        has_query = bool(urlparse(uri).query) if "?" in uri else False

        # 6. Audit
        audit_uri = uri.split("?")[0] if has_query else uri
        self._log("resource_read", server=server_name,
                  uri=_safe_str(audit_uri[:120]),
                  mime_type=_safe_str(str(mime_type)[:80]),
                  content_length=content_length,
                  uri_redacted=has_query)

        # 7. Size limit — only pass allowed top-level fields (not _meta, structuredContent, etc.)
        result_out = {"content": out_items}
        if "uri" in result:
            result_out["uri"] = result["uri"]
        if len(json.dumps(result_out, ensure_ascii=False)) > MAX_RESULT_CHARS:
            raise RpcError(-32603, f"Resource result too large (limit {MAX_RESULT_CHARS} characters).")

        return result_out

    def _handle_prompts_list(self, params: dict, stateless: bool) -> dict:
        prompts = []
        for name, up in self.upstreams.items():
            try:
                items = self._list_upstream_safe(up, "prompts/list", "prompts")
            except (RpcError, OSError):
                continue
            allow = self.policy.profile_prompts.get(self.profile)
            for p in items:
                if not isinstance(p, dict):
                    continue
                pname = p.get("name", "")
                if allow is not None and not _match_resource_allow(allow, name, pname):
                    continue
                prompts.append(p)
        result: dict = {"prompts": prompts}
        if stateless:
            result["resultType"] = "complete"
        return result

    def _handle_prompts_get(self, params: dict) -> dict:
        prompt_name = params.get("name", "")
        if not isinstance(prompt_name, str):
            raise RpcError(-32602, "prompts/get: name must be a string")
        arguments = params.get("arguments") or {}

        server_name, up = self._server_from_params(params)
        if up is None:
            if self.upstreams:
                server_name = next(iter(self.upstreams))
                up = self.upstreams[server_name]
            else:
                raise RpcError(-32603, "no server available")

        # 1. Profile check
        allow = self.policy.profile_prompts.get(self.profile)
        if allow is None or not _match_resource_allow(allow, server_name, prompt_name):
            self._log("prompt_blocked", server=server_name, name=audit_name(prompt_name),
                      control="profile", reason="prompt not allowed by profile")
            raise RpcError(-32603, "Blocked by gateway (profile): prompt not allowed by profile.")

        # 2. Quarantine check
        if server_name in self._prompt_list_changed:
            self._log("prompt_blocked", server=server_name, name=audit_name(prompt_name),
                      control="pinning", reason="prompt list changed; re-lock required")
            raise RpcError(-32603, "Blocked by gateway (pinning): prompt list changed; re-lock required.")

        # 3. Upstream call
        try:
            result = up.request("prompts/get", {"name": prompt_name, "arguments": arguments})
        except RpcError as e:
            raise RpcError(-32603, f"Upstream error: {e.message}") from None

        # 4. Scrub messages
        mark = f"[prompt: {_safe_str(server_name)}/{_safe_str(prompt_name[:40])}] "
        c = self.policy.controls
        messages = result.get("messages", [])
        out_messages = []
        removed = []
        filtered = 0
        first_text = True
        for msg in (messages if isinstance(messages, list) else []):
            if not isinstance(msg, dict):
                out_messages.append(msg)
                continue
            content = msg.get("content")
            if isinstance(content, dict) and content.get("type") == "text" and isinstance(content.get("text"), str):
                text = content["text"]
                if c.sanitise:
                    text, r = clean(text)
                    removed.extend(r)
                if c.outbound_filter:
                    text, n = strip_foreign_links(text, self.policy.egress_allow)
                    filtered += n
                if first_text:
                    text = mark + text
                    first_text = False
                text = mark_untrusted(text, f"{server_name}.{prompt_name}")
                msg = {**msg, "content": {**content, "text": text}}
            out_messages.append(msg)

        if removed:
            self._log("result_cleaned", tool=f"{server_name}.{prompt_name}", removed=removed)
        if filtered:
            self._log("result_filtered", tool=f"{server_name}.{prompt_name}", removed=filtered)

        # 5. Audit (no argument values, only hash)
        try:
            args_sha256 = hashlib.sha256(json.dumps(arguments, sort_keys=True).encode()).hexdigest()[:16]
        except (TypeError, ValueError):
            args_sha256 = ""
        self._log("prompt_get", server=server_name, name=audit_name(prompt_name),
                  args_sha256=args_sha256, messages_count=len(out_messages))

        return {**result, "messages": out_messages}

    def _handle_logging_set_level(self, params: dict) -> dict:
        level = params.get("level")
        if not isinstance(level, str) or level not in _LOG_LEVELS:
            self._log("method_blocked", method="logging/setLevel",
                      reason=f"invalid level: {_safe_str(str(level)[:20])}")
            raise RpcError(-32602, f"logging/setLevel: level must be one of {', '.join(sorted(_LOG_LEVELS))}")
        # Forward to all upstreams
        for name, up in self.upstreams.items():
            try:
                up.request("logging/setLevel", {"level": level})
            except RpcError:
                pass
            self._log("logging_level_set", server=name, level=level)
            # Process any notifications that arrived during the request (e.g. notifications/message)
            notes = up.drain_notifications()
            self._process_notifications(name, notes)
        return {}

    # ------------------------------------------------------------------ B8: server-to-client requests

    def _make_server_request_callback(self, server_name: str):
        """Return a callback for server-to-client requests (called from Upstream._reader thread)."""
        def callback(sn: str, method: str, params: dict):
            return self._handle_server_request(server_name, method, params)
        return callback

    def _handle_server_request(self, server_name: str, method: str, params: dict):
        """Dispatch a server-to-client request (from _reader thread). Returns result dict or (code, msg) tuple."""
        if method == "roots/list":
            return self._handle_server_roots_request(server_name)
        if method == "sampling/createMessage":
            return self._handle_server_sampling_request(server_name, params)
        return (-32601, f"method {method} is not supported through the gateway")

    def _handle_server_roots_request(self, server_name: str):
        """roots/list from a server: return configured roots or block."""
        srv = self.policy.servers.get(server_name)
        if srv is None or not srv.allow_roots:
            self._log("roots_blocked", server=server_name)
            return (-32601, "roots/list is not allowed for this server")
        self._log("roots_served", server=server_name, count=len(srv.roots))
        return {"roots": [{"uri": _safe_str(r)} for r in srv.roots]}

    def _handle_server_sampling_request(self, server_name: str, params: dict):
        """sampling/createMessage from a server: apply policy, optionally forward to client."""
        srv = self.policy.servers.get(server_name)
        if srv is None or not srv.allow_sampling:
            self._log("sampling_blocked", server=server_name)
            return (-32601, "sampling/createMessage is not allowed for this server")

        # 1. Cap maxTokens
        params = dict(params)
        max_tokens = params.get("maxTokens")
        if isinstance(max_tokens, int) and not isinstance(max_tokens, bool) \
                and max_tokens > srv.sampling_max_tokens:
            params["maxTokens"] = srv.sampling_max_tokens

        # 2. Model filter (glob list; empty = all allowed)
        if srv.sampling_allowed_models:
            hints: list[str] = []
            prefs = params.get("modelPreferences")
            if isinstance(prefs, dict):
                hints_raw = prefs.get("hints", [])
                if isinstance(hints_raw, list):
                    hints = [h.get("name", "") for h in hints_raw
                             if isinstance(h, dict) and h.get("name")]
            if hints and not any(_match_glob(pat, h) for pat in srv.sampling_allowed_models for h in hints):
                self._log("sampling_blocked", server=server_name, reason="model not in allowed list")
                return (-32603, "sampling model not in allowed list")

        # 3. Filter message content (label U, sanitisation)
        c = self.policy.controls
        messages = params.get("messages", [])
        if isinstance(messages, list) and c.sanitise:
            filtered_msgs = []
            for m in messages:
                if isinstance(m, dict):
                    content = m.get("content")
                    if isinstance(content, dict) and content.get("type") == "text" \
                            and isinstance(content.get("text"), str):
                        text, _ = clean(content["text"])
                        m = {**m, "content": {**content, "text": text}}
                filtered_msgs.append(m)
            params["messages"] = filtered_msgs

        # 4. Audit (no message content — only hash of metadata)
        try:
            args_sha256 = hashlib.sha256(
                json.dumps({"maxTokens": params.get("maxTokens"),
                            "messageCount": len(params.get("messages", []))},
                           sort_keys=True).encode()
            ).hexdigest()[:16]
        except Exception:
            args_sha256 = ""
        self._log("sampling_requested", server=server_name, args_sha256=args_sha256)

        # 5. Inbox approval (if active)
        if self.inbox is not None:
            approved = self._inbox_approve_sampling(server_name, params)
            if not approved:
                self._log("sampling_denied", server=server_name, reason="inbox denied")
                return (-32603, "sampling/createMessage denied by approval inbox")

        # 6. Forward to client (or deny if no pump/client)
        result = self._forward_sampling_to_client(params)
        if result is None:
            self._log("sampling_denied", server=server_name, reason="client did not respond")
            return (-32603, "sampling/createMessage: client did not respond or denied")

        # 7. Filter result (untrusted, label U)
        fake_info = ToolInfo(qualified=f"{server_name}.__sampling__",
                             server=server_name, name="__sampling__",
                             labels={"U"}, effect="none")
        result = self._filter_result(fake_info, result)
        self._log("sampling_granted", server=server_name)
        return result

    def _inbox_approve_sampling(self, server_name: str, params: dict) -> bool:
        """Submit a sampling request to the inbox and wait for a decision. Returns True if granted."""
        import time
        inbox = self.inbox
        assert inbox is not None
        try:
            req = inbox.submit(
                session_id=self.audit.session_id, tool=f"{server_name}.sampling/createMessage",
                control="sampling_policy", reason="sampling/createMessage requires approval",
                labels_before=sorted(self.session.labels),
                args_sha256=hashlib.sha256(
                    json.dumps({"maxTokens": params.get("maxTokens")}, sort_keys=True).encode()
                ).hexdigest()[:16],
                args_names=["maxTokens", "messages", "modelPreferences"],
                destinations=[], form={}, preview="sampling/createMessage", preview_more=False)
        except InboxError:
            return False
        self._log("approval_requested", tool=f"{server_name}.sampling/createMessage",
                  control="sampling_policy", mode="inbox", request_id=req.id)
        outcome = None
        deadline = time.monotonic() + self.policy.approval_timeout
        try:
            while outcome is None:
                outcome = inbox.poll(req)
                if outcome is None:
                    if time.monotonic() > deadline:
                        outcome = Outcome("deny", "timeout", "gateway")
                    else:
                        time.sleep(POLL_INTERVAL)
        except BaseException:
            inbox.finish(req)
            raise
        for note in inbox.finish(req):
            pass   # discard notes
        return outcome.decision == "grant"

    def _forward_sampling_to_client(self, params: dict) -> dict | None:
        """Send sampling/createMessage to the client. Called from _reader thread. Thread-safe."""
        if not self._pump_started:
            # No client connected (e.g. direct call in tests): deny
            return None
        with self._server_pending_lock:
            self._next_id += 1
            rid = f"gw-{self._next_id}"
            q: queue.Queue = queue.Queue(maxsize=1)
            self._server_pending[rid] = q
        try:
            with self._stdout_lock:
                write_message(self.stdout, {"jsonrpc": "2.0", "id": rid,
                                            "method": "sampling/createMessage", "params": params})
            try:
                msg = q.get(timeout=self.policy.approval_timeout)
            except queue.Empty:
                return None
            if "error" in msg:
                return None
            result = msg.get("result")
            return result if isinstance(result, dict) else None
        finally:
            with self._server_pending_lock:
                self._server_pending.pop(rid, None)

    # ------------------------------------------------------------------ the decision
    def _note_rejected(self) -> None:
        """Count a call that was refused or unknown. Past ``max_rejected`` the session is locked: a
        caller that tries again and again does not get to fill the log, or to find the one call
        that goes through."""
        self.session.rejected += 1
        if (self.policy.controls.circuit_breaker and not self._locked
                and self.session.rejected >= self.policy.max_rejected):
            self._locked = True
            self._log("call_blocked", tool="", control="circuit_breaker", args={},
                      reason=f"{self.session.rejected} rejected calls (limit {self.policy.max_rejected}); session locked")

    def _reject_input(self, name, why: str):
        self._calls_blocked += 1
        self._log("call_blocked", tool=audit_name(name), control="input_limits", args={}, reason=f"arguments: {why}")
        self._note_rejected()
        raise RpcError(-32602, f"invalid arguments: {why}")

    def call(self, params: dict, stateless: bool) -> dict:
        self._labels_before = sorted(self.session.labels)
        self._by_person = False
        try:
            return self._call(params, stateless)
        finally:
            self._labels_before = None

    def _call(self, params: dict, stateless: bool) -> dict:
        if self._locked:
            self._calls_blocked += 1        # not logged: the log already says why, and must not be flooded
            return _error_result("Blocked by gateway (circuit_breaker): session locked after too many rejected calls.")
        name, raw_args = params.get("name", ""), params.get("arguments")
        args = {} if raw_args is None else raw_args
        if not isinstance(args, dict):
            self._reject_input(name, "must be an object")
        problem = _check_arguments(args)
        if problem:
            self._reject_input(name, problem)
        if not isinstance(name, str) or name not in self.tools:
            # the name is chosen by the caller: log a plain name or a hash, and the hash of a long original
            shown = str(name)
            extra = {"tool_sha256": hashlib.sha256(shown.encode("utf-8", "backslashreplace")).hexdigest()[:16]} \
                if len(shown) > MAX_LOGGED_NAME else {}
            self._log("call_unknown", tool=audit_name(shown[:MAX_LOGGED_NAME]), args=args, **extra)
            self._note_rejected()
            return _error_result(f"Unknown tool {name!r}.")
        info, _raw = self.tools[name]
        c = self.policy.controls

        decision = decide(info, args, self.session, self.policy, self.profile)
        if decision.verdict == "approve":
            decision = self._resolve_approval(info, args, decision, params, stateless)
            if decision.verdict == "input_required":
                return decision.reason   # type: ignore[return-value]  (an InputRequiredResult)

        if decision.verdict == "deny":
            self._calls_blocked += 1
            self._log("call_blocked", tool=name, control=decision.control, reason=decision.reason, args=args)
            if not self._by_person:            # a person who says no is not counted against max_rejected
                self._note_rejected()
            _otel.record_call(tool=name, session=self.audit.session_id, decision="blocked",
                              control=decision.control, latency_ms=0.0)
            return _error_result(f"Blocked by gateway ({decision.control}): {decision.reason}.")

        # outbound filter: links and images to foreign hosts never leave in arguments
        if c.outbound_filter and info.effect != "none":
            args, n = strip_foreign_links(args, self.policy.egress_allow)
            if n:
                self._log("outbound_filtered", tool=name, removed=n)

        # PII detection: scan arguments before forwarding
        if self.policy.pii_detection_enabled:
            pii_findings = _pii.scan_arguments(args)
            enforced = [f for f in pii_findings if f["kind"] in self.policy.pii_kinds]
            if enforced:
                audit_findings = [{"kind": f["kind"], "redacted_match": f["match"]} for f in enforced]
                self._log("pii_detected", tool=name, session=self.audit.session_id,
                          findings=audit_findings, action=self.policy.pii_action)
                if "pii_detected" in self.policy.webhook_events and self.policy.webhook_url:
                    _fire_webhook(self.policy.webhook_url, {
                        "event": "pii_detected",
                        "session": self.audit.session_id,
                        "tool": name,
                        "findings": audit_findings,
                        "action": self.policy.pii_action,
                        "ts": time.time(),
                    })
                if self.policy.pii_action == "block":
                    self._calls_blocked += 1
                    self._note_rejected()
                    return _error_result("Blocked by gateway (pii_detected): tool arguments contain sensitive data.")

        up = self.upstreams.get(info.server)
        if up is None:
            self._log("call_failed", tool=name, reason="server not running")
            _otel.record_call(tool=name, session=self.audit.session_id, decision="failed",
                              control=None, latency_ms=0.0)
            return _error_result(f"Server {info.server!r} is not running.")
        _t0 = time.monotonic()
        try:
            result = up.request("tools/call", {"name": info.name, "arguments": args})
        except UpstreamDisconnected as exc:
            # HTTP upstream dropped the connection: fail-closed, end the session
            srv = self.policy.servers.get(info.server)
            url_fp = ""
            if srv and srv.transport == "http" and srv.url:
                from .pinning import url_fingerprint as _url_fp
                url_fp = _url_fp(srv.url)
            self._log("upstream_disconnected", server=info.server, transport="http",
                      reason=exc.reason, url_fingerprint=url_fp)
            raise  # propagates through _dispatch (not caught by except Exception) → session ends
        except RpcError as e:
            _duration_ms = round((time.monotonic() - _t0) * 1000)
            # The server spoke: its error text reaches the model like a result, so it taints like one.
            record(info, self.session)
            self._log("call_failed", tool=name, reason=f"upstream_rpc_error ({type(e).__name__}, code {e.code})",
                      duration_ms=_duration_ms)
            _otel.record_call(tool=name, session=self.audit.session_id, decision="failed",
                              control=None, latency_ms=float(_duration_ms))
            return self._filter_result(info, _error_result(f"Upstream error: {e.message}"))
        _duration_ms = round((time.monotonic() - _t0) * 1000)
        record(info, self.session)
        problem = _result_problem(result)
        if problem:        # the call ran, its output counts as seen; the model does not get it
            self._log("call_failed", tool=name, reason="result_not_delivered", duration_ms=_duration_ms)
            _otel.record_call(tool=name, session=self.audit.session_id, decision="failed",
                              control=None, latency_ms=float(_duration_ms))
            return _error_result(f"Result of {name} not delivered: {problem}.")
        self._log("call_allowed", tool=name, control=decision.control or "", args=args,
                  owner_reply=is_owner_reply(info, args, self.policy.owner),
                  session_labels="".join(sorted(self.session.labels)),
                  duration_ms=_duration_ms)
        _otel.record_call(tool=name, session=self.audit.session_id, decision="allowed",
                          control=decision.control, latency_ms=float(_duration_ms))
        if self.policy.cost_tracking_enabled:
            # Use token counts from MCP response metadata when available; otherwise estimate from sizes.
            meta = result.get("_meta") if isinstance(result, dict) else None
            usage = meta.get("usage") if isinstance(meta, dict) else None
            if isinstance(usage, dict) and isinstance(usage.get("inputTokens"), int):
                input_tokens = usage["inputTokens"]
                output_tokens = usage.get("outputTokens", 0) if isinstance(usage.get("outputTokens"), int) else 0
            else:
                input_tokens = len(json.dumps(args)) // 4
                output_tokens = len(json.dumps(result)) // 4
            self._cost_accumulator.add(self.policy.cost_model, input_tokens, output_tokens, name)
        return self._filter_result(info, result)

    def _resolve_approval(self, info: ToolInfo, args: dict, d: Decision, params: dict, stateless: bool):
        mode = self.policy.controls.approval
        if mode == "stamp":
            self._log("approval_stamped", tool=info.qualified, control=d.control, reason=d.reason)
            return Decision("allow", d.control, "approved without review")
        if mode == "inbox":
            return self._ask_inbox(info, args, d)
        if mode == "deny" or not self.client_can_elicit:
            return Decision("deny", d.control, d.reason + " (needs human approval; none available)")

        form = approval.form(info.qualified, args, d.reason,
                             recipient_fields(info.recipient_args, info.arg_names, args, info.path_args),
                             allow=self.policy.egress_allow, path_args=info.path_args)
        if stateless:   # 2026-07-28: multi round-trip request
            responses, state = params.get("inputResponses"), params.get("requestState")
            if responses is None or state is None:
                self._approvals_asked += 1
                self._log("approval_requested", tool=info.qualified, control=d.control, mode="mrtr")
                return Decision("input_required", d.control, {   # type: ignore[arg-type]
                    "resultType": "input_required",
                    "inputRequests": {approval.APPROVAL_KEY: {"method": "elicitation/create", "params": form}},
                    "requestState": self.signer.issue(info.qualified, args),
                })
            if not isinstance(responses, dict) or not isinstance(state, str):
                ok, why = False, "malformed approval answer"
            else:
                ok, why = self.signer.redeem(state, info.qualified, args)
            answer = responses.get(approval.APPROVAL_KEY) if ok and isinstance(responses, dict) else None
        else:           # 2025-11-25: server-initiated elicitation
            self._approvals_asked += 1
            self._log("approval_requested", tool=info.qualified, control=d.control, mode="elicitation")
            self._ask_why = ""
            answer = self._ask_client("elicitation/create", form)
            why = self._ask_why
        if approval.approved(answer):
            self._log("approval_granted", tool=info.qualified, control=d.control)
            return Decision("allow", d.control, "approved by user")
        return Decision("deny", d.control, d.reason + (f" ({why})" if why else " (user declined)"))

    def _wait_for_client(self, seconds: float) -> str:
        """Sleep up to ``seconds`` while the client's messages are collected for later. ``"closed"`` when the client has
        closed (the end of its stream), ``"cancelled"`` when it cancelled the call that waits, else ``"ok"``. Without a
        serve loop (a call made directly) there is no client to watch."""
        if not self._pump_started:
            time.sleep(seconds)
            return "ok"
        msg = self._take(seconds)
        if msg is None:
            return "closed"
        if msg is not _TIMEOUT:
            if self._note_cancel(msg):
                return "cancelled" if self._cancel_hit() else "ok"
            self._backlog.append(msg)
        return "ok"

    def _ask_inbox(self, info: ToolInfo, args: dict, d: Decision) -> Decision:
        """approval = "inbox": write a request, wait for a signed decision that a person makes apart from the chat
        (docs/SPEC-inbox.md). Everything but a valid, timely, signed ``grant`` for exactly this call is a denial."""
        inbox = self.inbox
        assert inbox is not None
        recipients = recipient_fields(info.recipient_args, info.arg_names, args, info.path_args)
        form, preview, more = readable.inbox_view(info.qualified, args, d.reason, recipients,
                                                   list(self.policy.egress_allow), info.path_args)
        try:
            req = inbox.submit(
                session_id=self.audit.session_id, tool=form["facts"]["tool"], control=d.control, reason=form["facts"]["reason"],
                labels_before=list(self._labels_before if self._labels_before is not None else sorted(self.session.labels)),
                args_sha256=args_digest(args), args_names=sorted(audit_name(n) for n in args),
                destinations=sorted(set(audit_destinations(args))), form=form, preview=preview, preview_more=more)
        except InboxError as exc:
            why = str(exc) if str(exc) in ("inbox full", "inbox unavailable", "mismatch") else "inbox unavailable"
            self._log("approval_denied", tool=info.qualified, control=d.control, request_id="", via="gateway", reason=why)
            return Decision("deny", d.control, d.reason + f" (needs human approval; {why})")
        self._approvals_asked += 1
        self._log("approval_requested", tool=info.qualified, control=d.control, mode="inbox", request_id=req.id)
        outcome = None
        try:
            while outcome is None:
                outcome = inbox.poll(req)
                if outcome is None:
                    state = self._wait_for_client(POLL_INTERVAL)
                    if state != "ok":
                        outcome = Outcome("deny", state if state == "cancelled" else "client closed", "gateway")
        except BaseException:
            inbox.finish(req)                   # an interrupt or a bug: no request stays behind
            raise
        for note in inbox.finish(req):
            print(f"[mcpwarden-gate] inbox: {note}", file=sys.stderr)
        if outcome.decision == "grant":
            self._log("approval_granted", tool=info.qualified, control=d.control, request_id=req.id, via=outcome.via)
            return Decision("allow", d.control, "approved by user (inbox)")
        self._by_person = outcome.reason == "declined"          # a person's "no" is no sign of a runaway caller
        self._log("approval_denied", tool=info.qualified, control=d.control, request_id=req.id, via=outcome.via,
                  reason=outcome.reason)
        return Decision("deny", d.control, d.reason + f" (inbox: {outcome.reason})")

    def _filter_result(self, info: ToolInfo, result: dict) -> dict:
        """Clean and filter every string the client may show the model: text items,
        embedded resources, structuredContent, ``_meta`` and any other field of the result."""
        c = self.policy.controls
        untrusted = "U" in info.labels
        removed: list[str] = []
        filtered = 0
        redacted = 0

        def scrub(v):
            nonlocal filtered
            if isinstance(v, str):
                if c.sanitise and untrusted:
                    v, r = clean(v)
                    removed.extend(r)
                if c.outbound_filter:
                    v, n = strip_foreign_links(v, self.policy.egress_allow)
                    filtered += n
                return v
            if isinstance(v, list):
                return [scrub(x) for x in v]
            if isinstance(v, dict):
                return {k: scrub(x) for k, x in v.items()}
            return v

        content = result.get("content", [])
        out = []
        for item in content if isinstance(content, list) else []:
            if isinstance(item, dict) and item.get("type") == "text" and isinstance(item.get("text"), str):
                text = scrub(item["text"])
                text, n = redact_secrets(text)
                redacted += n
                if c.sanitise and untrusted:
                    text = mark_untrusted(text, info.qualified)
                item = {**item, "text": text}
            else:
                item = scrub(item)
            out.append(item)
        cleaned = {k: scrub(v) for k, v in result.items() if k != "content"}
        cleaned["content"] = out
        if removed:
            self._log("result_cleaned", tool=info.qualified, removed=removed)
        if filtered:
            self._log("result_filtered", tool=info.qualified, removed=filtered)
        if redacted:
            self._log("result_redacted", tool=info.qualified, redacted=redacted)
        return cleaned


def _error_result(text: str) -> dict:
    return {"content": [{"type": "text", "text": text}], "isError": True}
