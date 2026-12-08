"""``mcpwarden-gate explain``: why a call is (or was) allowed, denied or asked, and what would change that.

Two read-only modes:

* **dry run** (``--policy --profile --tool``): builds the ``ToolInfo`` from the policy (and the lock
  file, without starting any server) and calls the very same ``policy.decide`` the gateway calls. There
  is no second decision path here: what this module adds is the mapping of an ``approve`` verdict through
  the approval mode (as ``Gateway._resolve_approval`` does) and the explanation.
* **log look-back** (``--log --event ANCHOR [--policy]``): finds one row of the audit log by its anchor
  and explains it. The log holds no arguments, so no dry run is possible and none is made.

Nothing is ever written, and the policy is never changed: every suggestion is text, a policy line
shown as a TOML snippet for a person to review. Argument *values* are never printed, only names. Foreign
text (names, hosts, reasons) goes through ``scan.protect_free`` and ``logmodel.visible``.
"""

from __future__ import annotations

import errno
import json
import os
import re
import shlex
import stat
from dataclasses import dataclass, field
from pathlib import Path

from .config import LABELS, Policy
from .gateway import _check_arguments
from .logmodel import visible
from .pinning import LockFile, command_fingerprint
from .policy import Decision, Session, ToolInfo, decide, derive, recipient_fields
from .sanitize import destinations, path_hosts
from .scan import _tstr, protect_free
from .stdio import MAX_MESSAGE_CHARS

EXPLAIN_VERSION = 1
MAX_FILE_BYTES = MAX_MESSAGE_CHARS * 4          # an arguments or schema file (UTF-8): beyond this it is not one
MAX_TOOL_NAME = 160
MAX_NAMES = 100                                  # argument names listed in the output

# what the log's event kinds are called in the output (English, like the rest; the dashboard's labels are German)
KIND_EN = {
    "session_start": "session started", "session_end": "session ended", "call_allowed": "call allowed and forwarded",
    "call_blocked": "call blocked", "call_denied": "call blocked (older schema)",
    "call_unknown": "call to an unknown tool", "call_failed": "call failed", "approval_requested": "approval requested",
    "approval_granted": "approval granted", "approval_stamped": "approval stamped: let through without review",
    "approval_denied": "approval denied", "result_cleaned": "result cleaned",
    "result_filtered": "foreign links removed from the result", "result_not_delivered": "result not delivered",
    "outbound_filtered": "foreign links removed from the arguments",
    "server_failed": "server did not start or its tool list could not be read", "server_quarantined": "server quarantined",
    "tool_quarantined": "tool quarantined", "circuit_breaker": "session locked after too many rejected calls",
    "input_limits": "input limit violated", "input_required": "approval required (question to the client)",
    "owner_reply": "reply to the registered owner",
}

# the texts ``policy.decide`` writes (the explanation reads the cause from them, the decision never does)
P_DEST = "destination outside allowlist: "
P_SCHEMA = "argument outside the reviewed schema: "
P_UNCLEAR = "recipient not understood: "


class ExplainError(Exception):
    """A usage or input problem; the message is safe to print."""


def _v(text, limit: int = 300) -> str:
    return visible(protect_free(str(text)), limit)


# ----------------------------------------------------------------------------- inputs
def read_small_file(path: str, what: str) -> bytes:
    """A regular file of at most ``MAX_FILE_BYTES`` (no FIFO, device, directory or symbolic link at the end)."""
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ExplainError(f"cannot read {what} {_v(path)}: symlink not followed (name the file itself)") from None
        raise ExplainError(f"cannot read {what} {_v(path)}: {_v(exc.strerror or type(exc).__name__)}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ExplainError(f"{what} {_v(path)} is not a regular file")
        if st.st_size > MAX_FILE_BYTES:
            raise ExplainError(f"{what} {_v(path)} is too large")
        data = b""
        while True:
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                break
            data += chunk
            if len(data) > MAX_FILE_BYTES:
                raise ExplainError(f"{what} {_v(path)} is too large")
        return data
    except OSError as exc:
        raise ExplainError(f"cannot read {what} {_v(path)}: {_v(exc.strerror or type(exc).__name__)}") from None
    finally:
        os.close(fd)


def parse_json_object(data: bytes | str, what: str) -> dict:
    try:
        text = data.decode("utf-8") if isinstance(data, bytes) else data
        if len(text) > MAX_FILE_BYTES:
            raise ExplainError(f"{what} is too large")
        value = json.loads(text)
    except ExplainError:
        raise
    except RecursionError:
        raise ExplainError(f"{what} is nested too deeply") from None
    except (ValueError, UnicodeDecodeError) as exc:
        raise ExplainError(f"{what} is not valid JSON ({type(exc).__name__})") from None
    if not isinstance(value, dict):
        raise ExplainError(f"{what} must be a JSON object")
    return value


def parse_labels(text: str | None, default: set[str]) -> set[str]:
    if text is None:
        return set(default)
    items = [x.strip() for x in text.split(",") if x.strip()]
    if len(items) == 1 and items[0].lower() == "none":
        items = []
    for x in items:
        if x not in LABELS:
            raise ExplainError(f"--labels: a label is exactly U or D, got {_v(x, 40)}")
    return set(items)


def read_lock(policy: Policy) -> LockFile | None:
    """The lock file as the gateway reads it, but safely (no FIFO, bounded) and without a traceback."""
    path = policy.lockfile
    if not os.path.lexists(path):
        return None
    data = parse_json_object(read_small_file(str(path), "the lock file"), "the lock file")
    servers = data.get("servers", {})
    if not isinstance(servers, dict) or not all(isinstance(v, dict) for v in servers.values()):
        raise ExplainError("the lock file has no usable 'servers' table")
    return LockFile(servers)


def tool_status(policy: Policy, lock: LockFile | None, server: str, tool: str) -> tuple[str, str]:
    """(status, note) of a tool against the lock file, as far as it can be told without starting the server.

    * no lock file: ``unlocked`` (what the gateway sets);
    * the server's start command differs from the lock (or it is not in it): the gateway would not start
      the server, so the tool would not exist: ``changed`` / ``new``;
    * the tool is listed under the server in the lock: ``pinned``. Its definition is **not** compared (the
      lock holds only a fingerprint and the definition is the server's): a changed description is only
      seen by ``review``;
    * otherwise ``new``."""
    if lock is None:
        return "unlocked", "no lock file"
    srv = policy.servers[server]
    if server not in lock.servers:
        return "new", "the server is not in the lock file"
    if not lock.command_ok(server, command_fingerprint(srv.command, srv.env, srv.env_passthrough)):
        return "changed", "the start command differs from the lock file: the gateway would not start this server"
    tools = lock.servers[server].get("tools", {})
    if isinstance(tools, dict) and tool in tools:
        return "pinned", "listed in the lock file (the definition is not compared: the server is not started)"
    return "new", "the tool is not in the lock file"


def server_hint(policy: Policy, lock: LockFile | None, server: str) -> str | None:
    """The one thing ``decide()`` cannot say: with pinning on, the gateway does not start a server whose start
    command is new or differs from the lock file (or when there is no lock file), so its tools do not exist
    for a client and a call gets the answer ``unknown tool``. An extra line next to the reason: ``decide()`` and
    its reason are not touched."""
    if not policy.controls.pinning:
        return None
    answer = "(the gateway would answer: unknown tool)"
    if lock is None:
        return f"server not started: no lock file {answer}"
    if server not in lock.servers:
        return f"server not started: the server is not in the lock file {answer}"
    srv = policy.servers[server]
    if not lock.command_ok(server, command_fingerprint(srv.command, srv.env, srv.env_passthrough)):
        return f"server not started: start command differs from the lock file {answer}"
    return None


def resolve_approval(d: Decision, mode: str) -> tuple[str, str, str]:
    """(decision, control, reason) after the approval mode, as ``Gateway._resolve_approval`` does it
    (a client that can show a dialog is assumed): ``approve`` becomes ``ask`` (elicit), ``allow``
    (stamp: nobody looks) or ``deny`` (deny: nobody can approve)."""
    if d.verdict != "approve":
        return d.verdict, d.control, d.reason
    if mode == "stamp":
        return "allow", d.control, "approved without review"
    if mode == "deny":
        return "deny", d.control, d.reason + " (needs human approval; none available)"
    return "ask", d.control, d.reason          # elicit and inbox: a person decides


# ----------------------------------------------------------------------------- the suggestions
def _bare_or_quoted(name: str) -> str:
    return name if re.fullmatch(r"[A-Za-z0-9_-]+", name) else _tstr(name)


def _arr(items) -> str:
    return "[" + ", ".join(_tstr(x) for x in items) + "]"


def _opt(kind: str, text: str, cost: str, snippet: str | None = None, warning: str | None = None) -> dict:
    return {"kind": kind, "text": text, "cost": cost, "snippet": snippet, "warning": warning}


@dataclass
class Ctx:
    """What the suggestions may use; every field but ``control`` is optional (a log look-back has no
    arguments, and without ``--policy`` no policy)."""
    control: str
    reason: str = ""
    policy: Policy | None = None
    policy_path: str = ""
    profile: str = ""
    qualified: str = ""
    info: ToolInfo | None = None
    args: dict | None = None
    approval: str = ""


_PATH_START = ("/", "./", "../", "~/")


def looks_like_local_path(value) -> bool:
    """Whether a value reads as a local file path, judged here and never shown: it begins with ``/`` (not ``//``),
    ``./``, ``../``, ``~/`` or a drive such as ``C:\\``, holds no ``://`` and no line break, is at most two
    words and shorter than 1024 characters. Free text that happens to contain an address does not."""
    if not isinstance(value, str) or not 0 < len(value) < 1024:
        return False
    if "://" in value or "\n" in value or "\r" in value or len(value.split()) > 2:
        return False
    if value.startswith(("//", "\\\\")):
        return False                                  # a network location, not a local path
    return value.startswith(_PATH_START) or re.match(r"[A-Za-z]:[\\/]", value) is not None


def _snippet(header: str, exists: bool, line: str) -> str:
    """A TOML snippet for a table: with its header for a table that does not exist yet, else the line alone
    under a comment that names the table (a second header of the same table is invalid TOML)."""
    return f"# addition in {header}\n{line}" if exists else f"{header}\n{line}"


def _gateway_snippet(ctx, key: str, value: str) -> str:
    exists = ctx.policy is not None and bool(ctx.policy.egress_allow)      # the key lives in [gateway]
    return _snippet("[gateway]", exists, f"{key} = {value}")


def _flow_options(ctx: Ctx, rule_of_two: bool) -> list[dict]:
    held = "untrusted input (U) and private data (D)" if rule_of_two else "untrusted input (U)"
    does = "sends data out" if rule_of_two else "changes state"
    return [
        _opt("by_design", f"By design: the session holds {held} and this call {does}. This is what the flow "
                          "protection exists for; it is not a mistake to be switched off.",
             "none: nothing to change"),
        _opt("clean_session", "Use a session or a profile without the untrusted source (the server or tool that "
                              "brings U into the session).",
             "that source is not available in that session"),
        _opt("approve_call", "Let a person approve this one call (the approval dialog shows what the call does).",
             "a person must look at it each time; with controls.approval = deny nobody can"),
        _opt("check_effect", "Check the tool's effect: if the tool does not really change state or send, correct "
                             "`effect` in its tool policy.",
             "only after checking what the tool does: a lower effect widens the policy (`mcpwarden-gate diff` "
             "shows it as widening)"),
    ]


def _egress_options(ctx: Ctx) -> list[dict]:
    reason, out = ctx.reason, []
    if reason.startswith(P_SCHEMA):
        if ctx.info is not None and ctx.args is not None and ctx.info.arg_names is not None:
            names = sorted(set(ctx.args) - ctx.info.arg_names)
            shown = ", ".join(_v(n, 60) for n in names[:10]) + (f", and {len(names) - 10} more" if len(names) > 10 else "")
        else:
            shown = reason[len(P_SCHEMA):]
        tool = f" of {_v(ctx.qualified, 80)}" if ctx.qualified else ""
        out.append(_opt("schema_field",
                        f"Argument(s) not in the reviewed input schema{tool}: {shown}. Check the spelling; if the tool "
                        "takes the argument, the server's own input schema must list it. "
                        "recipient_args and path_args classify fields that exist in the schema; they do not make an "
                        "unknown field known.",
                        "the schema is the server's: a changed one has to be checked before it is pinned again"))
        return out
    if reason.startswith(P_UNCLEAR):
        out.append(_opt("readable_recipient",
                        "Make the recipient readable: a plain address or URL. Nothing is allowed by this; the value "
                        "was not understood (a relay or client might read it differently from the gateway).",
                        "none"))
        return out
    if not reason.startswith(P_DEST):
        return out
    hosts = [h for h in reason[len(P_DEST):].split(", ") if h]
    attributed = _attribute(ctx, hosts)
    allow = list(ctx.policy.egress_allow) if ctx.policy is not None else None
    for h in hosts:
        snippet = _gateway_snippet(ctx, "egress_allow", _arr(sorted(set(allow or ()) | {h.lower()}))) if allow is not None else None
        out.append(_opt("allow_host", f"Add the host {h} to egress_allow.",
                        "every session that uses this policy may then send data to that host, not only this call",
                        snippet,
                        "every host on the allowlist may receive data: add only a host you trust with what this tool carries"))
        for field_name, category in attributed.get(h, []):
            fname = _v(field_name, 60)
            if category == "path":
                out.append(_opt("path_value", f"The value of path field {fname} reads as a network location "
                                              "(a scheme, //host or \\\\host\\share). Pass a plain file path.", "none"))
            elif category in ("other", "path_like"):
                cur_p = list(ctx.info.path_args) if ctx.info else []
                cur_r = list(ctx.info.recipient_args) if ctx.info else []
                if category == "path_like":              # only a value that reads as a local path: never for free text
                    out.append(_opt("path_args", f"If {fname} is a file path, declare it in path_args of the tool.",
                                    "a path field is not checked as a recipient (a value that reads as a network location "
                                    "still is)",
                                    _tool_snippet(ctx, f"path_args = {_arr(sorted(set(cur_p) | {field_name}))}"),
                                    "addresses embedded in a path_args field are no longer detected: an address inside "
                                    "the value would pass"))
                else:
                    out.append(_opt("free_text", f"The value of {fname} does not read as a file path: path_args is not "
                                                 "suggested for it. An address in free text is a destination the gateway "
                                                 "checks.", "none"))
                out.append(_opt("recipient_args", f"If {fname} says where data goes, list it in recipient_args of the tool.",
                                "its values are then checked exactly and must be readable addresses; the host must still be "
                                "on the allowlist",
                                _tool_snippet(ctx, f"recipient_args = {_arr(sorted(set(cur_r) | {field_name}))}")))
    if ctx.args is None:
        out.append(_opt("classify_field", "If the destination came from a field that holds a local file path (not free text), "
                                           "declare the field in path_args of the tool; if from a field that says where data "
                                           "goes, in recipient_args.",
                        "path_args fields are not checked as recipients; recipient_args fields are checked exactly"))
    return out


def _tool_snippet(ctx: Ctx, line: str) -> str | None:
    """``line`` for the tool's table: with a header for a new table, as an addition to an existing one."""
    header = _tool_table(ctx)
    if not header:
        return None
    exists = False
    if ctx.policy is not None and "." in ctx.qualified:
        s, _, t = ctx.qualified.partition(".")
        exists = s in ctx.policy.servers and t in ctx.policy.servers[s].tools
    return _snippet(header, exists, line)


def _tool_table(ctx: Ctx) -> str:
    """The ``[servers.S.tools.T]`` header of the tool, or '' when it cannot be named from here."""
    if not ctx.qualified or "." not in ctx.qualified:
        return ""
    s, _, t = ctx.qualified.partition(".")
    return f"[servers.{_bare_or_quoted(s)}.tools.{_bare_or_quoted(t)}]"


def _attribute(ctx: Ctx, hosts: list[str]) -> dict[str, list[tuple[str, str]]]:
    """For each foreign host: the argument fields it came from and how the gateway classified the field
    (``recipient``, ``path`` or ``other``). Names only, never values. Explanation only: the decision
    itself was made by ``policy.decide``."""
    if ctx.info is None or ctx.args is None:
        return {}
    info, args = ctx.info, ctx.args
    named = set(recipient_fields(info.recipient_args, info.arg_names, args, info.path_args))
    scan_rest = not info.recipient_args or info.arg_names is None
    out: dict[str, list[tuple[str, str]]] = {}
    for name, value in sorted(args.items()):
        if name in named:
            found, cat = destinations({name: value}, strict=True), "recipient"
        elif name in info.path_args:
            found, cat = path_hosts({name: value}), "path"
        elif scan_rest:
            found, cat = destinations({name: value}), "other"
        else:
            continue
        path_like = cat == "other" and looks_like_local_path(value)
        for h in set(found):
            if h in hosts:
                out.setdefault(h, []).append((name, "path_like" if path_like else cat))
    return out


def options(ctx: Ctx) -> list[dict]:
    """What would change the outcome, each with its cost. Text only: nothing is applied."""
    c = ctx.control
    if c == "least_privilege":
        out = []
        prof = _v(ctx.profile, 80) if ctx.profile else "the profile"
        snippet = None
        if ctx.policy is not None and ctx.profile and ctx.qualified:
            allowed = sorted(set(ctx.policy.profiles.get(ctx.profile, set())) | {ctx.qualified})
            snippet = _snippet(f"[profiles.{_bare_or_quoted(ctx.profile)}]", ctx.profile in ctx.policy.profiles,
                               f"allow = {_arr(allowed)}")
        out.append(_opt("add_to_profile", f"Add the tool to profile {prof}.",
                        "widens the profile: every session that uses it may call this tool; it extends the profile",
                        snippet))
        if ctx.policy is not None and ctx.qualified:
            others = sorted(p for p, tools in ctx.policy.profiles.items() if ctx.qualified in tools and p != ctx.profile)
            if others:
                out.append(_opt("other_profile", "Use a profile that already allows the tool: "
                                + ", ".join(_v(p, 60) for p in others[:10]) + ".",
                                "check what else that profile allows"))
        return out
    if c == "egress_allowlist":
        return _egress_options(ctx)
    if c == "rule_of_two":
        return _flow_options(ctx, True)
    if c == "integrity":
        return _flow_options(ctx, False)
    if c == "pinning":
        pol = f" --policy {shlex.quote(_v(ctx.policy_path, 200))}" if ctx.policy_path else ""
        return [_opt("review_then_lock", f"Run `mcpwarden-gate review{pol}`, then `mcpwarden-gate lock{pol}`. If the start "
                                         "command changed, `lock --start-changed` after checking it.",
                     "locking pins what the server shows now: read what changed first, a changed description is text the "
                     "model follows")]
    if c == "circuit_breaker":
        r = ctx.reason
        if "rejected calls" in r:
            return [_opt("new_session", "The session was locked after too many rejected calls (max_rejected). Find out why "
                                         "calls were rejected, then start a new session.", "none"),
                    _opt("raise_limit", "Raise max_rejected in [gateway].", "a caller that keeps trying gets more tries")]
        key = "max_calls" if r.startswith("session limit") else "max_calls_per_tool"
        limit = "".join(ch for ch in r.split(" of ", 1)[-1].split(" ", 1)[0] if ch.isdigit()) if " of " in r else ""
        cur = f"{key} is {limit}" if limit else key
        return [_opt("new_session", "Start a new session: the counters are per session.", "none"),
                _opt("raise_limit", f"Raise the limit {key} in [gateway] ({cur} now), if the session is meant to run longer.",
                     "a runaway or manipulated session can make more calls before it is stopped (`mcpwarden-gate diff` "
                     "shows it as widening)")]
    if c == "destructive":
        return [_opt("approve_call", "The tool's effect is destructive: it always needs a person. Approve the call when "
                                      "asked.", "a person must look at it each time"),
                _opt("check_effect", "Check the tool's effect: if it is not destructive, correct `effect` in its tool policy.",
                     "only after checking what the tool does: a lower effect widens the policy")]
    if c == "input_limits":
        return [_opt("fix_arguments", "The arguments were refused before any control ran: they must be an object, with "
                                       "strings of at most 262144 characters and nesting of at most 32 levels.", "none")]
    return []


# ----------------------------------------------------------------------------- the dry run
@dataclass
class DryRun:
    doc: dict = field(default_factory=dict)
    decision: str = ""


def dry_run(policy: Policy, policy_path: str, profile: str, tool: str, args: dict, *, labels: set[str] | None = None,
            calls: int = 0, calls_tool: int = 0, schema: dict | None = None) -> DryRun:
    """The decision of ``policy.decide`` for one call and what would change it. Raises ``ExplainError``."""
    qualified = tool
    if (not isinstance(tool, str) or tool.count(".") < 1 or len(tool) > MAX_TOOL_NAME
            or not tool.isprintable() or tool.startswith(".") or tool.endswith(".")):
        raise ExplainError("--tool must be SERVER.TOOL (printable characters, at most %d)" % MAX_TOOL_NAME)
    sname, _, tname = qualified.partition(".")
    if sname not in policy.servers:
        raise ExplainError(f"unknown server {_v(sname, 80)} in --tool (servers of the policy: "
                           + (", ".join(_v(s, 60) for s in sorted(policy.servers)[:20]) or "none") + ")")
    problem = _check_arguments(args)
    if problem:
        raise ExplainError(f"the arguments are not acceptable: {problem}")
    lock = read_lock(policy)
    raw: dict = {"name": tname}
    if schema is not None:
        raw["inputSchema"] = schema
    srv = policy.servers[sname]
    info = derive(srv.trust, raw, srv.tools.get(tname), qualified)
    info.status, status_note = tool_status(policy, lock, sname, tname)
    session = Session(labels=set(policy.initial_labels if labels is None else labels), calls=calls,
                      per_tool={qualified: calls_tool} if calls_tool else {})
    labels_before = sorted(session.labels)
    verdict = decide(info, args, session, policy, profile)          # the one decision function
    decision, control, reason = resolve_approval(verdict, policy.controls.approval)
    notes = [f"status {info.status}: {status_note}"]
    hint = server_hint(policy, lock, sname)
    if srv.trust == "internal" and (srv.tools.get(tname) is None or srv.tools[tname].effect is None
                                    or srv.tools[tname].labels is None):
        notes.append("server annotations are unknown (the server is not started): for effect and labels the policy "
                     "does not state, the worst case is assumed")
    if profile not in policy.profiles:
        notes.append(f"profile {_v(profile, 80)} is not defined in the policy: it allows no tool")
    if schema is None:
        notes.append("no --schema: the input schema is unknown, as in a gateway that listed none "
                     "(every argument is scanned as a possible destination)")
    if verdict.verdict == "approve" and policy.controls.approval == "stamp":
        notes.append("approval = stamp: the call is let through without anybody looking")
    if decision == "ask" and policy.controls.approval == "inbox":
        notes.append("approval = inbox: a request goes to the local inbox and the gateway waits for a person "
                     "(mcpwarden-gate approve, or mcpwarden-ui --inbox); no decision in time is a refusal")
    elif decision == "ask":
        notes.append("approval = elicit: a person is asked; a client that cannot show the dialog gets a refusal")
    if calls_tool == 0 and calls:
        notes.append("--calls counts the session's calls; the per-tool counter is 0 (set --calls-tool to test it)")
    ctx = Ctx(control=control, reason=verdict.reason if verdict.verdict == "approve" else reason, policy=policy,
              policy_path=policy_path, profile=profile, qualified=qualified, info=info, args=args,
              approval=policy.controls.approval)
    opts = options(ctx) if decision != "allow" or verdict.verdict == "approve" else []
    names = sorted(args)
    doc = {
        "explain_version": EXPLAIN_VERSION, "mode": "dry_run",
        "tool": _v(qualified, 200), "profile": _v(profile, 80),
        "decision": decision, "verdict": verdict.verdict, "control": _v(control, 80), "reason": _v(reason, 600),
        "approval_mode": policy.controls.approval,
        "session": {"labels_before": labels_before, "calls": calls, "calls_tool": calls_tool},
        "tool_info": {"effect": info.effect, "labels": sorted(info.labels), "owner_reply_ok": info.owner_reply_ok,
                      "recipient_args": [_v(a, 80) for a in info.recipient_args],
                      "path_args": [_v(a, 80) for a in info.path_args], "status": info.status,
                      "schema": "known" if info.arg_names is not None else "unknown",
                      "schema_fields": sorted(_v(a, 80) for a in (info.arg_names or ()))[:MAX_NAMES]},
        "arguments": {"count": len(names), "names": [_v(n, 80) for n in names[:MAX_NAMES]],
                      "values_shown": False},
        "hints": [hint] if hint else [], "notes": notes, "options": opts}
    return DryRun(doc, decision)


# ----------------------------------------------------------------------------- the log look-back
def from_log(model: dict, anchor: str, policy: Policy | None, policy_path: str = "") -> dict:
    """Explain one row of the audit log (``model`` is ``logmodel.load_model``). Raises ``ExplainError``."""
    found = None
    sess = None
    alias = re.fullmatch(r"(s-[0-9a-z]{1,16})-i([0-9]{1,9})", anchor)    # s-<sid>-i<index>: the index-th row of the session
    for s in model["sessions"]:
        evs = model["events"].get(s["sid"], ())
        if alias and alias.group(1) == s["anchor"]:
            k = int(alias.group(2)) - s["events_truncated"]          # the timeline keeps only the last rows
            if 0 <= k < len(evs):
                found, sess = evs[k], s
                break
        for e in evs:
            if e["anchor"] == anchor:
                found, sess = e, s
                break
        if found:
            break
    if found is None:
        raise ExplainError(f"no event with the anchor {_v(anchor, 80)} in this log (anchors look like s-<sid>-<seq>)")
    control = found["control"]
    kind = found["kind"]
    tool = found["tool"]
    if not control and kind in ("tool_quarantined", "server_quarantined"):
        control = "pinning"
    profile = sess["profile"]
    # the tool name of a row is shown text (escapes for odd characters): no policy line is built from it then
    qualified = tool if kind != "server_quarantined" and "\\" not in tool and "…" not in tool else ""
    ctx = Ctx(control=control, reason=found["reason"], policy=policy, policy_path=policy_path,
              profile=profile if policy is not None else "", qualified=qualified,
              approval=policy.controls.approval if policy is not None else "")
    if found["group"] == "result" or not control:
        opts: list[dict] = []
    else:
        opts = options(ctx)
    notes = ["the audit log holds no arguments: no dry run is made, the explanation rests on control and reason"]
    if not control:
        notes.append("this row names no control (it is not a refusal or an approval)")
    if policy is None:
        notes.append("no --policy: the suggestions carry no policy lines")
    return {
        "explain_version": EXPLAIN_VERSION, "mode": "log",
        "event": {"sid": sess["sid"], "anchor": found["anchor"], "seq": found["seq"], "kind": found["kind"],
                  "label": KIND_EN.get(found["kind"], "other event") if isinstance(found["kind"], str) else "other event",
                  "tool": tool, "outcome": found["outcome"], "control": control,
                  "reason": found["reason"], "labels_before": found["labels_before"], "labels": found["labels"],
                  "mode": found["mode"], "profile": profile},
        "arguments": {"available": False},
        "notes": notes, "options": opts}


# ----------------------------------------------------------------------------- output
def render_json(doc: dict) -> str:
    return json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def _labels(v) -> str:
    return "unknown" if v is None else (",".join(v) or "none")


def _render_options(doc: dict, out: list[str]) -> None:
    out.append("")
    if not doc["options"]:
        out.append("what would change this: nothing to change" if doc.get("decision") == "allow"
                   else "what would change this: no suggestion for this control")
        return
    out.append("what would change this (suggestions; nothing is applied):")
    for i, o in enumerate(doc["options"], 1):
        out.append(f"  {i}. {o['text']}")
        out.append(f"     cost: {o['cost']}")
        if o["warning"]:
            out.append(f"     warning: {o['warning']}")
        if o["snippet"]:
            out.append("     policy line (review it, then edit the policy yourself):")
            out.extend("       " + line for line in o["snippet"].splitlines())


def render_text(doc: dict) -> str:
    out: list[str] = []
    if doc["mode"] == "dry_run":
        t = doc["tool_info"]
        out += [f"explain: {doc['tool']} (profile {doc['profile']})",
                f"decision: {doc['decision']}",
                f"control: {doc['control'] or '-'}",
                f"reason: {doc['reason'] or '-'}",
                *[f"hint: {h}" for h in doc.get("hints", [])],
                "",
                f"session labels before the call: {_labels(doc['session']['labels_before'])}; calls so far: "
                f"{doc['session']['calls']}",
                f"tool: effect {t['effect']}, output labels {_labels(t['labels'])}, status {t['status']}, "
                f"schema {t['schema']}",
                f"arguments: {doc['arguments']['count']} (names: "
                + (", ".join(doc["arguments"]["names"]) or "-") + "; values are never shown)"]
    else:
        e = doc["event"]
        out += [f"explain: event {e['anchor']}",
                f"event: {e['kind']} ({e['label']})",
                f"tool: {e['tool'] or '-'}",
                f"outcome: {e['outcome'] or '-'}",
                f"control: {e['control'] or '-'}",
                f"reason: {e['reason'] or '-'}",
                f"labels: {_labels(e['labels_before'])} -> {_labels(e['labels'])}"]
        if e["mode"]:
            out.append(f"approval mode: {e['mode']}")
        out.append("arguments: not in the audit log (no dry run is made)")
    for n in doc["notes"]:
        out.append(f"note: {n}")
    _render_options(doc, out)
    return "\n".join(out) + "\n"
