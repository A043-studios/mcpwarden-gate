"""The gateway: an MCP server to the client, an MCP client to every real server.

    client (Claude, an IDE, an agent)  <--stdio-->  mcpgate  <--stdio-->  server A, B, C

It shows the model only reviewed tools, decides every call, cleans every result
and writes everything down. The model proposes; the gateway decides.
"""

from __future__ import annotations

import hashlib
import sys
from collections import deque
from typing import IO

from . import approval
from .audit import Audit
from .config import Policy
from .pinning import VISIBLE_FIELDS, LockFile, command_fingerprint
from .policy import Decision, Session, ToolInfo, decide, derive, is_owner_reply, recipient_fields, record
from .sanitize import clean, mark_untrusted, strip_foreign_links
from .stdio import (PROTOCOL_VERSION, STATELESS_VERSION, SUPPORTED_VERSIONS, RpcError, Upstream,
                    read_message, write_message)

VERSION_KEY = "io.modelcontextprotocol/protocolVersion"
CAPS_KEY = "io.modelcontextprotocol/clientCapabilities"
MAX_LOGGED_NAME = 120
# Events that concern a decision or a call carry ``labels``: the session labels after the event
# (docs/SPEC-report.md, 1). Prefix entries end in ``_``.
_LABELLED = ("call_allowed", "call_blocked", "call_unknown", "call_failed", "outbound_filtered")
_LABELLED_PREFIX = ("approval_", "result_")
SERVER_INFO = {"name": "mcpgate", "title": "A+43 MCP policy gateway", "version": "1.0.0"}


class Gateway:
    def __init__(self, policy: Policy, profile: str, stdin: IO[str] = sys.stdin, stdout: IO[str] = sys.stdout,
                 audit: Audit | None = None):
        self.policy, self.profile = policy, profile
        self.stdin, self.stdout = stdin, stdout
        self.audit = audit or Audit.for_policy(policy)
        self.audit.profile = profile
        self.lock = LockFile.load(policy.lockfile)
        try:
            self._lock_sha256 = hashlib.sha256(policy.lockfile.read_bytes()).hexdigest()
        except OSError:
            self._lock_sha256 = ""
        self.protocol_version = PROTOCOL_VERSION
        self._calls_blocked = 0
        self._approvals_asked = 0
        self._ended = False
        self.session = Session(labels=set(policy.initial_labels))
        self.signer = approval.StateSigner()
        self.upstreams: dict[str, Upstream] = {}
        self.tools: dict[str, tuple[ToolInfo, dict]] = {}   # qualified name -> (info, raw definition)
        self.client_can_elicit = False
        self._backlog: deque[dict] = deque()
        self._next_id = 0
        self._started = False
        self._quarantine_logged: set[tuple[str, str]] = set()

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
            fp = command_fingerprint(srv.command, srv.env)
            if self.policy.controls.pinning and self.lock and not self.lock.command_ok(name, fp):
                self._log("server_quarantined", server=name, reason="start command differs from lock file")
                continue
            try:
                up = Upstream(name, srv.command, env=srv.env, cwd=str(self.policy.base_dir))
                up.initialize()
                self.upstreams[name] = up
            except Exception as exc:   # a broken server must not take the gateway down
                self._log("server_failed", server=name, reason=f"start_failed ({type(exc).__name__})")
        self.refresh_tools()

    def refresh_tools(self) -> None:
        self.tools = {}
        for name, up in self.upstreams.items():
            up.drain_notifications()
            srv = self.policy.servers[name]
            for raw in up.list_tools():
                qualified = f"{name}.{raw['name']}"
                info = derive(srv.trust, raw, srv.tools.get(raw["name"]), qualified)
                info.status = self.lock.tool_status(name, raw) if self.lock else "unlocked"
                if info.status != "pinned" and (qualified, info.status) not in self._quarantine_logged:
                    self._quarantine_logged.add((qualified, info.status))
                    self._log("tool_quarantined", tool=qualified, status=info.status)
                self.tools[qualified] = (info, raw)

    def _maybe_refresh(self) -> None:
        if any(not up.notifications.empty() for up in self.upstreams.values()):
            self.refresh_tools()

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

    def _ask_client(self, method: str, params: dict) -> dict | None:
        """Send a request to the client and wait for its answer (legacy elicitation)."""
        self._next_id += 1
        rid = f"gw-{self._next_id}"
        self._send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
        while (msg := read_message(self.stdin)) is not None:
            if msg.get("id") == rid and ("result" in msg or "error" in msg):
                return msg.get("result")
            self._backlog.append(msg)
        return None

    def _log(self, event: str, **fields) -> None:
        """Write an audit row, but never after the session ended: nothing may follow session_end."""
        if not self._ended:
            if event in _LABELLED or event.startswith(_LABELLED_PREFIX):
                fields["labels"] = sorted(self.session.labels)   # state after this event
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
                print(f"[mcpgate] could not write session_end: {type(exc).__name__}: {exc}", file=sys.stderr)
            finally:
                self.close()

    def _end_session(self) -> None:
        if self._started and not self._ended:
            self._ended = True
            self.audit.log("session_end", calls=self.session.calls, blocked=self._calls_blocked,
                           approvals=self._approvals_asked, labels=sorted(self.session.labels))

    def _serve_loop(self) -> None:
        while True:
            msg = self._backlog.popleft() if self._backlog else read_message(self.stdin)
            if msg is None:
                break
            if "method" not in msg:
                continue
            if "id" not in msg:
                continue          # notifications from the client need no answer
            try:
                result = self.handle(msg["method"], msg.get("params") or {})
                self._send({"jsonrpc": "2.0", "id": msg["id"], "result": result})
            except RpcError as e:
                self._send({"jsonrpc": "2.0", "id": msg["id"], "error": {"code": e.code, "message": e.message}})

    def close(self) -> None:
        for up in self.upstreams.values():
            up.close()

    # ------------------------------------------------------------------ methods
    def handle(self, method: str, params: dict) -> dict:
        if self._ended:
            raise RpcError(-32000, "the session has ended")
        meta = params.get("_meta") or {}
        stateless = meta.get(VERSION_KEY) == STATELESS_VERSION
        if stateless:
            self.client_can_elicit = "elicitation" in (meta.get(CAPS_KEY) or {})
            self.protocol_version = STATELESS_VERSION

        if method == "initialize":
            self.client_can_elicit = "elicitation" in (params.get("capabilities") or {})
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
    def call(self, params: dict, stateless: bool) -> dict:
        name, args = params.get("name", ""), params.get("arguments") or {}
        if not isinstance(name, str) or name not in self.tools:
            # the name is chosen by the caller: log a bounded form and the hash of the original
            shown = str(name)
            extra = {"tool_sha256": hashlib.sha256(shown.encode("utf-8", "backslashreplace")).hexdigest()[:16]} \
                if len(shown) > MAX_LOGGED_NAME else {}
            self._log("call_unknown", tool=shown[:MAX_LOGGED_NAME], args=args, **extra)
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
            return _error_result(f"Blocked by gateway ({decision.control}): {decision.reason}.")

        # outbound filter: links and images to foreign hosts never leave in arguments
        if c.outbound_filter and info.effect != "none":
            args, n = strip_foreign_links(args, self.policy.egress_allow)
            if n:
                self._log("outbound_filtered", tool=name, removed=n)

        try:
            result = self.upstreams[info.server].request("tools/call", {"name": info.name, "arguments": args})
        except KeyError:
            self._log("call_failed", tool=name, reason="server not running")
            return _error_result(f"Server {info.server!r} is not running.")
        except RpcError as e:
            # The server spoke: its error text reaches the model like a result, so it taints like one.
            record(info, self.session)
            self._log("call_failed", tool=name, reason=f"upstream_rpc_error ({type(e).__name__}, code {e.code})")
            return self._filter_result(info, _error_result(f"Upstream error: {e.message}"))
        record(info, self.session)
        self._log("call_allowed", tool=name, control=decision.control or "", args=args,
                       owner_reply=is_owner_reply(info, args, self.policy.owner),
                       session_labels="".join(sorted(self.session.labels)))
        return self._filter_result(info, result)

    def _resolve_approval(self, info: ToolInfo, args: dict, d: Decision, params: dict, stateless: bool):
        mode = self.policy.controls.approval
        if mode == "stamp":
            self._log("approval_stamped", tool=info.qualified, control=d.control, reason=d.reason)
            return Decision("allow", d.control, "approved without review")
        if mode == "deny" or not self.client_can_elicit:
            return Decision("deny", d.control, d.reason + " (needs human approval; none available)")

        form = approval.form(info.qualified, args, d.reason,
                             recipient_fields(info.recipient_args, info.arg_names),
                             allow=self.policy.egress_allow)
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
            ok, why = self.signer.redeem(state, info.qualified, args)
            answer = responses.get(approval.APPROVAL_KEY) if ok else None
        else:           # 2025-11-25: server-initiated elicitation
            self._approvals_asked += 1
            self._log("approval_requested", tool=info.qualified, control=d.control, mode="elicitation")
            answer, why = self._ask_client("elicitation/create", form), ""
        if approval.approved(answer):
            self._log("approval_granted", tool=info.qualified, control=d.control)
            return Decision("allow", d.control, "approved by user")
        return Decision("deny", d.control, d.reason + (f" ({why})" if why else " (user declined)"))

    def _filter_result(self, info: ToolInfo, result: dict) -> dict:
        """Clean and filter every string the client may show the model: text items,
        embedded resources and structuredContent alike."""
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

        out = []
        for item in result.get("content", []):
            if item.get("type") == "text":
                text = scrub(item["text"])
                if c.sanitise and untrusted:
                    text = mark_untrusted(text, info.qualified)
                item = {**item, "text": text}
            else:
                item = scrub(item)
            out.append(item)
        cleaned = {**result, "content": out}
        if "structuredContent" in result:
            cleaned["structuredContent"] = scrub(result["structuredContent"])
        if removed:
            self._log("result_cleaned", tool=info.qualified, removed=removed)
        if filtered:
            self._log("result_filtered", tool=info.qualified, removed=filtered)
        return cleaned


def _error_result(text: str) -> dict:
    return {"content": [{"type": "text", "text": text}], "isError": True}
