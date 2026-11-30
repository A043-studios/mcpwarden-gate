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
import queue
import sys
import threading
import time
from collections import deque
from pathlib import Path
from typing import IO

from . import approval, approve as readable
from .audit import Audit, args_digest, audit_name
from .config import Policy
from .inbox import POLL_INTERVAL, Inbox, InboxError, Outcome, unsafe_location
from .pinning import VISIBLE_FIELDS, LockFile, command_fingerprint, read_lock_bytes
from .policy import Decision, Session, ToolInfo, decide, derive, is_owner_reply, recipient_fields, record
from .sanitize import clean, destinations as audit_destinations, mark_untrusted, strip_foreign_links
from .stdio import (MAX_ARG_CHARS, MAX_ARG_DEPTH, MAX_MESSAGE_CHARS, MAX_RESULT_CHARS, PROTOCOL_VERSION,
                    STATELESS_VERSION, SUPPORTED_VERSIONS, RpcError, Upstream, read_message, write_message)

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
        self._ask_why = ""
        self._labels_before: list[str] | None = None   # session labels when the current call was decided
        self._current_rid = None                       # the JSON-RPC id of the request being handled
        self._cancelled: set = set()                   # ids the client cancelled (notifications/cancelled)
        self._by_person = False                        # the denial of the current call is a person's decision

    # ------------------------------------------------------------------ upstreams
    def start(self) -> None:
        if self._started:
            return
        # Only a written session_start starts the session: if this raises, nothing is started and
        # serve() will not write a session_end for a session the log never saw begin.
        self.audit.log("session_start", policy_sha256=self.policy.source_sha256, lock_sha256=self._lock_sha256,
                       gateway_version=SERVER_INFO["version"], protocol_version=self.protocol_version)
        self._started = True
        for name, srv in self.policy.servers.items():
            if self.policy.controls.pinning:
                if self.lock is None:
                    # Starting a server is running its command, and nobody has pinned any: not without a lock.
                    self._log("server_quarantined", server=name,
                              reason="no lock file: review the commands, then run `mcpwarden-gate lock`")
                    continue
                fp = command_fingerprint(srv.command, srv.env, srv.env_passthrough)
                if not self.lock.command_ok(name, fp):
                    self._log("server_quarantined", server=name, reason="start command differs from lock file")
                    continue
            try:
                up = Upstream(name, srv.command, env=srv.env, cwd=str(self.policy.base_dir),
                              env_passthrough=srv.env_passthrough)
                up.initialize()
                self.upstreams[name] = up
            except Exception as exc:   # a broken server must not take the gateway down
                self._log("server_failed", server=name, reason=f"start_failed ({type(exc).__name__})")
        self.refresh_tools()

    def _load_server(self, name: str, up: Upstream) -> dict[str, tuple[ToolInfo, dict]]:
        """The tools one server offers now, judged against the lock file. A server whose list cannot
        be read offers none (a server that is not understood is not used)."""
        up.drain_notifications()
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
        return out

    # ------------------------------------------------------------------ client I/O
    def _send(self, msg: dict) -> None:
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
            self._inbox.put(msg)
            if msg is None:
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

    def _serve_loop(self) -> None:
        while True:
            msg = self._backlog.popleft() if self._backlog else self._take(None)
            if msg is None:
                break
            self._dispatch(msg)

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
        for up in self.upstreams.values():
            up.close()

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
        if method in ("resources/list", "prompts/list", "resources/templates/list"):
            key = {"resources/list": "resources", "prompts/list": "prompts",
                   "resources/templates/list": "resourceTemplates"}[method]
            return {key: [], **({"resultType": "complete"} if stateless else {})}
        raise RpcError(-32601, f"method {method} is not available through the gateway")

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
            return _error_result(f"Blocked by gateway ({decision.control}): {decision.reason}.")

        # outbound filter: links and images to foreign hosts never leave in arguments
        if c.outbound_filter and info.effect != "none":
            args, n = strip_foreign_links(args, self.policy.egress_allow)
            if n:
                self._log("outbound_filtered", tool=name, removed=n)

        up = self.upstreams.get(info.server)
        if up is None:
            self._log("call_failed", tool=name, reason="server not running")
            return _error_result(f"Server {info.server!r} is not running.")
        try:
            result = up.request("tools/call", {"name": info.name, "arguments": args})
        except RpcError as e:
            # The server spoke: its error text reaches the model like a result, so it taints like one.
            record(info, self.session)
            self._log("call_failed", tool=name, reason=f"upstream_rpc_error ({type(e).__name__}, code {e.code})")
            return self._filter_result(info, _error_result(f"Upstream error: {e.message}"))
        record(info, self.session)
        problem = _result_problem(result)
        if problem:        # the call ran, its output counts as seen; the model does not get it
            self._log("call_failed", tool=name, reason="result_not_delivered")
            return _error_result(f"Result of {name} not delivered: {problem}.")
        self._log("call_allowed", tool=name, control=decision.control or "", args=args,
                  owner_reply=is_owner_reply(info, args, self.policy.owner),
                  session_labels="".join(sorted(self.session.labels)))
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
        return cleaned


def _error_result(text: str) -> dict:
    return {"content": [{"type": "text", "text": text}], "isError": True}
