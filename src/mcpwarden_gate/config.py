"""The policy file: which servers exist, what their tools may do, which task may use what.

Everything security-relevant lives here, as data a person can review, and none of
it can be changed by the model or by an MCP server.

The file is read strictly. A key the gateway does not know is an error (with a "did you mean"),
not a silently ignored line: a typo such as ``recipient_arg`` would otherwise switch a control off
without anyone noticing. Types are checked too: ``egress = "false"`` is an error, not "on".
"""

from __future__ import annotations

import difflib
import hashlib
import os
import stat
import tomllib
from dataclasses import dataclass, field, fields
from pathlib import Path

EFFECTS = ("none", "communication", "state", "destructive")
TRUSTS = ("internal", "third_party")
LABELS = ("U", "D")
APPROVALS = ("elicit", "deny", "stamp")

MAX_POLICY_BYTES = 4 * 1024 * 1024        # a policy file is a short text; more than this is not one

DEFAULT_MAX_REJECTED = 200
DEFAULT_APPROVAL_TIMEOUT = 300


@dataclass
class ToolPolicy:
    labels: set[str] | None = None        # what the tool's OUTPUT brings into the session: U, D
    effect: str | None = None             # none | communication | state | destructive
    recipient_args: list[str] = field(default_factory=list)   # args naming where data goes
    path_args: list[str] = field(default_factory=list)        # args that are file paths (not recipients; a network form in one still counts)
    owner_reply_ok: bool = False          # sending to the task owner is not an external effect


@dataclass
class ServerConfig:
    name: str
    command: list[str]
    trust: str = "third_party"            # internal | third_party
    env: dict[str, str] = field(default_factory=dict)
    tools: dict[str, ToolPolicy] = field(default_factory=dict)
    env_passthrough: list[str] = field(default_factory=list)   # gateway env names this server may see


@dataclass
class Controls:
    pinning: bool = True
    least_privilege: bool = True
    egress: bool = True
    sanitise: bool = True
    flow: bool = True                     # Rule of Two plus the integrity rule
    approval: str = "elicit"              # elicit | deny | stamp
    outbound_filter: bool = True
    circuit_breaker: bool = True


@dataclass
class Policy:
    servers: dict[str, ServerConfig]
    profiles: dict[str, set[str]]
    egress_allow: list[str]
    owner: str
    lockfile: Path
    audit_log: Path | None
    max_calls: int = 50
    max_calls_per_tool: int = 20
    max_rejected: int = DEFAULT_MAX_REJECTED          # refused or unknown calls before the session is locked
    approval_timeout: int = DEFAULT_APPROVAL_TIMEOUT  # seconds to wait for a person; then: denied
    initial_labels: set[str] = field(default_factory=lambda: {"D"})   # the request itself is private
    controls: Controls = field(default_factory=Controls)
    base_dir: Path = Path(".")
    audit_log_dir: bool = False           # audit_log names a directory (written as "dir/" or already one)
    source_sha256: str = ""               # SHA-256 of the policy file's bytes, as loaded

    @classmethod
    def load(cls, path: str | Path) -> "Policy":
        path = Path(path).resolve()
        return cls.from_bytes(path, _read_policy(path))

    @classmethod
    def from_bytes(cls, path: Path, data: bytes) -> "Policy":
        """The policy in ``data`` (the bytes of the file at ``path``, already read): paths in it are
        relative to ``path``'s directory. ``load`` is this plus the safe read."""
        raw = tomllib.loads(data.decode("utf-8"))
        _keys(raw, {"gateway", "servers", "profiles", "controls"}, "policy file", "section")
        gw = _table(raw.get("gateway", {}), "[gateway]")
        _keys(gw, _GATEWAY_KEYS, "[gateway]")
        servers = {}
        for name, s in _table(raw.get("servers", {}), "[servers]").items():
            if "." in name:
                raise ValueError(f"server name {name!r} must not contain '.'")
            s = _table(s, f"[servers.{name}]")
            _keys(s, _SERVER_KEYS, f"[servers.{name}]")
            if "command" not in s:
                raise ValueError(f"[servers.{name}]: command is missing")
            tools = {}
            for tname, t in _table(s.get("tools", {}), f"[servers.{name}.tools]").items():
                where = f"{name}.{tname}"
                t = _table(t, f"[servers.{where}]")
                _keys(t, _TOOL_KEYS, where)
                effect = t.get("effect")
                if effect is not None and effect not in EFFECTS:
                    raise ValueError(f"{where}: unknown effect {effect!r} (one of {', '.join(EFFECTS)})")
                recipient_args = _str_list(t.get("recipient_args", []), f"{where}: recipient_args")
                path_args = _str_list(t.get("path_args", []), f"{where}: path_args")
                both = sorted(set(recipient_args) & set(path_args))
                if both:
                    raise ValueError(f"{where}: {', '.join(map(repr, both))} is in both recipient_args and path_args "
                                     "(a field is either where data goes or a file path)")
                tools[tname] = ToolPolicy(
                    labels=_labels(t["labels"], f"{where}: labels") if "labels" in t else None,
                    effect=effect,
                    recipient_args=recipient_args,
                    path_args=path_args,
                    owner_reply_ok=_bool(t.get("owner_reply_ok", False), f"{where}: owner_reply_ok"),
                )
            trust = s.get("trust", "third_party")
            if trust not in TRUSTS:
                raise ValueError(f"{name}: trust must be one of {', '.join(TRUSTS)}, got {trust!r}")
            command = _str_list(s["command"], f"{name}: command")
            env = s.get("env", {})
            if not isinstance(env, dict) or not all(isinstance(v, str) for v in env.values()):
                raise ValueError(f"{name}: env must be a table of strings")
            servers[name] = ServerConfig(name=name, command=command, trust=trust, env=dict(env), tools=tools,
                                         env_passthrough=_str_list(s.get("env_passthrough", []),
                                                                   f"{name}: env_passthrough"))
        controls = _controls(_table(raw.get("controls", {}), "[controls]"))
        profiles = {}
        for pname, v in _table(raw.get("profiles", {}), "[profiles]").items():
            v = _table(v, f"[profiles.{pname}]")
            _keys(v, {"allow"}, f"[profiles.{pname}]")
            profiles[pname] = set(_str_list(v.get("allow", []), f"profile {pname}: allow"))
        root = (path.parent / _str(gw.get("root", "."), "root")).resolve()   # where server commands run
        audit_log = _str(gw["audit_log"], "audit_log") if gw.get("audit_log") else None
        lockfile = _str(gw.get("lockfile", "mcp.lock.json"), "lockfile")
        return cls(
            servers=servers,
            profiles=profiles,
            egress_allow=[d.lower() for d in _str_list(gw.get("egress_allow", []), "egress_allow")],
            owner=_str(gw.get("owner", ""), "owner"),
            lockfile=(path.parent / lockfile),
            audit_log=(path.parent / audit_log) if audit_log else None,
            max_calls=_int(gw.get("max_calls", 50), "max_calls"),
            max_calls_per_tool=_int(gw.get("max_calls_per_tool", 20), "max_calls_per_tool"),
            max_rejected=_int(gw.get("max_rejected", DEFAULT_MAX_REJECTED), "max_rejected"),
            approval_timeout=_int(gw.get("approval_timeout", DEFAULT_APPROVAL_TIMEOUT), "approval_timeout"),
            initial_labels=set(_labels(gw.get("initial_labels", ["D"]), "initial_labels")),
            controls=controls,
            base_dir=root,
            audit_log_dir=bool(audit_log) and (audit_log.endswith(("/", "\\")) or (path.parent / audit_log).is_dir()),
            source_sha256=hashlib.sha256(data).hexdigest(),
        )


_GATEWAY_KEYS = {"root", "egress_allow", "owner", "lockfile", "audit_log", "max_calls", "max_calls_per_tool",
                 "max_rejected", "approval_timeout", "initial_labels"}
_SERVER_KEYS = {"command", "trust", "env", "tools", "env_passthrough"}
_TOOL_KEYS = {"labels", "effect", "recipient_args", "path_args", "owner_reply_ok"}


def _read_policy(path: Path) -> bytes:
    """The bytes of a policy file: a regular file of at most ``MAX_POLICY_BYTES``. A FIFO, a device or a
    directory is refused before anything is read (opening a FIFO for reading would wait for a writer
    for ever, a device such as /dev/zero has no end)."""
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("the policy file is not a regular file (no FIFO, device or directory)")
        if st.st_size > MAX_POLICY_BYTES:
            raise ValueError(f"the policy file is too large (more than {MAX_POLICY_BYTES // (1024 * 1024)} MB)")
        chunks, size = [], 0
        while True:
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                break
            size += len(chunk)
            if size > MAX_POLICY_BYTES:                    # it grew while we read
                raise ValueError(f"the policy file is too large (more than {MAX_POLICY_BYTES // (1024 * 1024)} MB)")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _keys(section: dict, allowed: set[str], where: str, what: str = "key") -> None:
    for k in section:
        if k not in allowed:
            hint = difflib.get_close_matches(str(k), sorted(allowed), n=1)
            raise ValueError(f"{where}: unknown {what} {k!r}"
                             + (f" (did you mean {hint[0]!r}?)" if hint else f"; known: {', '.join(sorted(allowed))}"))


def _table(v, where: str) -> dict:
    if not isinstance(v, dict):
        raise ValueError(f"{where} must be a table")
    return v


def _bool(v, where: str) -> bool:
    if not isinstance(v, bool):
        raise ValueError(f"{where} must be true or false, got {v!r}")
    return v


def _int(v, where: str) -> int:
    if not isinstance(v, int) or isinstance(v, bool) or v < 0:
        raise ValueError(f"{where} must be a whole number of 0 or more, got {v!r}")
    return v


def _str(v, where: str) -> str:
    if not isinstance(v, str):
        raise ValueError(f"{where} must be a string, got {v!r}")
    return v


def _str_list(v, where: str) -> list[str]:
    if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
        raise ValueError(f"{where} must be a list of strings, got {v!r}")
    return list(v)


def _labels(v, where: str) -> set[str]:
    items = _str_list(v, where)
    for x in items:
        if x not in LABELS:
            raise ValueError(f"{where}: a label is exactly 'U' or 'D', got {x!r}")
    return set(items)


def _controls(raw: dict) -> Controls:
    known = {f.name for f in fields(Controls)}
    _keys(raw, known, "[controls]")
    out = {}
    for k, v in raw.items():
        if k == "approval":
            if v not in APPROVALS:
                raise ValueError(f"controls: approval must be one of {', '.join(APPROVALS)}, got {v!r}")
        else:
            _bool(v, f"controls: {k}")
        out[k] = v
    return Controls(**out)


def policy_warnings(policy: Policy, listed: dict[str, list[str]]) -> list[str]:
    """Entries of the policy that name a tool the servers do not have. ``listed`` maps each server
    that was asked to the tool names it listed. A typo in a tool name leaves the real tool without
    the policy that was meant for it (and with the defaults for its trust level), so it is worth a line."""
    out = []
    for sname, srv in policy.servers.items():
        if sname not in listed:
            continue
        for tname in srv.tools:
            if tname not in listed[sname]:
                out.append(f"policy entry servers.{sname}.tools.{tname}: no such tool on server {sname}")
    for pname, allow in sorted(policy.profiles.items()):
        for q in sorted(allow):
            sname, _, tname = q.partition(".")
            if sname in listed and tname not in listed[sname]:
                out.append(f"profile {pname} allows {q}: no such tool on server {sname}")
            elif sname not in policy.servers:
                out.append(f"profile {pname} allows {q}: no such server {sname}")
    return out
