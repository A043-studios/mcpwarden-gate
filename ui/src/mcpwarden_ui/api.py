"""The data side of the dashboard: one background reader, a cache, and the JSON answers of ``/api/v1``.

Exactly one thread calls ``LogTail.poll()`` (once per interval) and keeps the model as bytes; every
request, however many clients there are, is answered from that cache.

The only write path is the optional ``ConfigService``: when the dashboard is started with ``--policy`` it
lets a person update gateway settings and add servers and profiles to the TOML file through the
``POST /api/v1/config/*`` endpoints (bearer token + CSRF, exactly like the inbox decision endpoint).
"""

from __future__ import annotations

import errno
import json
import re
import secrets
import threading
import time
from pathlib import Path
from urllib.parse import parse_qsl

from mcpwarden_gate import logmodel, logstats
from mcpwarden_gate.cost import estimate_cost
from mcpwarden_gate.logtail import LogTail

from . import __version__

MAX_PAGE = 500            # events per page of /sessions/<sid>
DEFAULT_PAGE = 200
MAX_BODY = 5 * 1024 * 1024
REFRESH_EVERY = 5.0       # seconds: rebuild the cached model even without news (live-check state, age of sessions)
_SID = re.compile(r"[0-9a-f]{16}\Z")
_DIGITS = re.compile(r"-?[0-9]{1,12}\Z")
_CURSOR = re.compile(r"[0-9]{1,12}\Z")
_EPOCH = re.compile(r"[0-9]{1,12}(\.[0-9]{1,6})?\Z")      # seconds since the epoch: no sign, no exponent, no NaN
STATS_MAX_AGE = 2.0       # seconds: a result for the same parameters younger than this is served again (stats_age_s)
MAX_STATS_CACHE = 32      # answers of /stats that are kept (one per state of the log and set of parameters)

# ------ config editor (optional, only with --policy) -------------------------
_SERVER_NAME_RE = re.compile(r"[a-zA-Z0-9_-]{1,50}\Z")
_SECTION_HEAD_RE = re.compile(r"^\[([^\]\n]+)\]", re.MULTILINE)
_TRUST_VALUES = frozenset(("third_party", "internal"))
MAX_CMD_ARGS = 32
MAX_CMD_ARG_LEN = 500
MAX_URL_LEN = 2000
_OWNER_MAX = 200
_DOMAIN_RE = re.compile(r'[a-zA-Z0-9*.\-]{1,200}\Z')
_LABEL_RE = re.compile(r'[A-Z]{1,8}\Z')
_CONTROL_BOOL_KEYS = frozenset(("pinning", "least_privilege", "egress", "sanitise", "flow",
                                 "outbound_filter", "circuit_breaker"))
_APPROVAL_VALUES = frozenset(("elicit", "deny", "stamp"))
_PROFILE_NAME_RE = re.compile(r'[a-zA-Z0-9_-]{1,50}\Z')
_ALLOW_ENTRY_RE = re.compile(r'[a-zA-Z0-9_-]{1,50}\.[a-zA-Z0-9_*-]{1,50}\Z')
_ARG_NAME_RE = re.compile(r'[a-zA-Z0-9_]{1,50}\Z')
_EFFECT_VALUES = frozenset(("none", "state", "destructive", "communication"))
MAX_LABELS = 20
MAX_EGRESS = 50
MAX_ALLOW_ENTRIES = 200
MAX_TOOL_ARGS = 20


def _server_block(name: str, transport: str, trust: str, **kw) -> str:
    lines = [f"[servers.{name}]"]
    if transport == "stdio":
        parts = ", ".join(json.dumps(c, ensure_ascii=True) for c in kw["command"])
        lines.append(f"command = [{parts}]")
    elif transport == "http":
        lines.append(f"url = {json.dumps(kw['url'], ensure_ascii=True)}")
    else:                                                        # sse
        lines.append(f"sse_url = {json.dumps(kw['sse_url'], ensure_ascii=True)}")
    lines.append(f'trust = "{trust}"')
    return "\n".join(lines) + "\n"


def _toml_str(v: str) -> str:
    return json.dumps(v, ensure_ascii=True)


def _toml_array_str(lst: list) -> str:
    return "[" + ", ".join(json.dumps(x, ensure_ascii=True) for x in lst) + "]"


def _profile_block(name: str, allow: list) -> str:
    return f"[profiles.{name}]\nallow = {_toml_array_str(allow)}\n"


def _delete_section_prefix(text: str, prefix: str) -> str:
    """Remove all TOML sections whose name equals ``prefix`` or starts with ``prefix.``."""
    lines = text.splitlines(keepends=True)
    result: list[str] = []
    in_delete = False
    for line in lines:
        m = re.match(r'^\[([^\]]+)\]', line)
        if m:
            sec = m.group(1).strip()
            in_delete = (sec == prefix or sec.startswith(f"{prefix}."))
        if not in_delete:
            result.append(line)
    return ''.join(result)


def _tool_policy_block(server: str, tool: str, policy: dict) -> str:
    lines = [f"[servers.{server}.tools.{tool}]"]
    if policy.get("effect"):
        lines.append(f'effect = "{policy["effect"]}"')
    if policy.get("labels"):
        lines.append(f"labels = {_toml_array_str(policy['labels'])}")
    if policy.get("recipient_args"):
        lines.append(f"recipient_args = {_toml_array_str(policy['recipient_args'])}")
    if policy.get("path_args"):
        lines.append(f"path_args = {_toml_array_str(policy['path_args'])}")
    if policy.get("owner_reply_ok"):
        lines.append("owner_reply_ok = true")
    if len(lines) == 1:
        lines.append("")   # keep at least one blank line after the header
    return "\n".join(lines) + "\n"


def _update_in_section(text: str, section: str, key: str, toml_val: str) -> str:
    """Replace ``key = toml_val`` in the ``[section]`` block, or create the section if absent."""
    lines = text.splitlines(keepends=True)
    in_section = False
    section_found = False
    key_found = False
    result: list[str] = []
    for line in lines:
        m = re.match(r'^\[([^\]]+)\]', line)
        if m:
            sec = m.group(1).strip()
            if sec == section:
                in_section = True
                section_found = True
            elif in_section:
                if not key_found:
                    result.append(f'{key} = {toml_val}\n')
                    key_found = True
                in_section = False
        elif in_section and re.match(rf'^{re.escape(key)}\s*=', line):
            result.append(f'{key} = {toml_val}\n')
            key_found = True
            continue
        result.append(line)
    if in_section and not key_found:          # section was the last block
        result.append(f'{key} = {toml_val}\n')
        key_found = True
    if not section_found:                     # section missing: append it
        if result and not result[-1].endswith('\n'):
            result.append('\n')
        result.append(f'\n[{section}]\n{key} = {toml_val}\n')
    return ''.join(result)


class ConfigService:
    """Manages editable writes to gateway.toml when ``--policy`` is given.

    Supported operations (all thread-safe, atomic temp-file rename):
    - ``add_server``:      append a ``[servers.NAME]`` block.
    - ``update_gateway``:  update scalar/array fields of ``[gateway]``.
    - ``update_controls``: update boolean and enum fields of ``[controls]``.
    - ``add_profile``:     append a ``[profiles.NAME]`` block.

    Existing named entries are never silently overwritten (raises ``ValueError("already_exists")``)."""

    def __init__(self, path: Path):
        self.path = path
        self.csrf = secrets.token_urlsafe(32)
        self._lock = threading.Lock()

    # ---- shared -----------------------------------------------------------
    def _atomic_write(self, text: str) -> None:
        """Write ``text`` atomically via rename, with fallback to direct write for bind-mounted files.

        Docker bind-mounts of individual files block ``rename()`` with EBUSY because the kernel
        holds the mount point inode.  When that happens we write in place (non-atomic but correct
        for a file that is only written from this lock-protected method)."""
        encoded = text.encode("utf-8")
        tmp = self.path.with_name(self.path.name + ".tmp")
        try:
            tmp.write_bytes(encoded)
            try:
                tmp.rename(self.path)
            except OSError as exc:
                if exc.errno in (errno.EBUSY, errno.EXDEV):
                    # bind-mounted single file or cross-device: overwrite in place
                    self.path.write_bytes(encoded)
                    try:
                        tmp.unlink(missing_ok=True)
                    except OSError:
                        pass
                else:
                    raise
        except OSError:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
            raise

    # ---- add_server -------------------------------------------------------
    def add_server(self, doc: dict) -> None:
        """Validate and append a server block.  Raises ``ValueError(code)`` or ``OSError``."""
        name = doc.get("name")
        transport = doc.get("transport")
        trust = doc.get("trust")

        if not isinstance(name, str) or not _SERVER_NAME_RE.match(name):
            raise ValueError("bad_name")
        if transport not in ("stdio", "http", "sse"):
            raise ValueError("bad_transport")
        if trust not in _TRUST_VALUES:
            raise ValueError("bad_trust")

        if transport == "stdio":
            command = doc.get("command")
            if not isinstance(command, list) or not (1 <= len(command) <= MAX_CMD_ARGS):
                raise ValueError("bad_command")
            for arg in command:
                if not isinstance(arg, str) or not (0 < len(arg.encode("utf-8", "replace")) <= MAX_CMD_ARG_LEN):
                    raise ValueError("bad_command")
            kw = {"command": command}
        elif transport == "http":
            url = doc.get("url")
            if not isinstance(url, str) or not (0 < len(url) <= MAX_URL_LEN):
                raise ValueError("bad_url")
            kw = {"url": url}
        else:
            sse_url = doc.get("sse_url")
            if not isinstance(sse_url, str) or not (0 < len(sse_url) <= MAX_URL_LEN):
                raise ValueError("bad_url")
            kw = {"sse_url": sse_url}

        block = _server_block(name, transport, trust, **kw)

        with self._lock:
            text = self.path.read_text("utf-8")
            target = f"servers.{name}"
            for m in _SECTION_HEAD_RE.finditer(text):
                sec = m.group(1).strip()
                if sec == target or sec.startswith(f"{target}."):
                    raise ValueError("already_exists")
            new_text = (text if text.endswith("\n") else text + "\n") + "\n" + block
            self._atomic_write(new_text)

    # ---- update_server ----------------------------------------------------
    def update_server(self, doc: dict) -> None:
        """Replace a server block while preserving tool subsections.  Raises ``ValueError(code)`` or ``OSError``."""
        name = doc.get("name")
        transport = doc.get("transport")
        trust = doc.get("trust")

        if not isinstance(name, str) or not _SERVER_NAME_RE.match(name):
            raise ValueError("bad_name")
        if transport not in ("stdio", "http", "sse"):
            raise ValueError("bad_transport")
        if trust not in _TRUST_VALUES:
            raise ValueError("bad_trust")

        if transport == "stdio":
            command = doc.get("command")
            if not isinstance(command, list) or not (1 <= len(command) <= MAX_CMD_ARGS):
                raise ValueError("bad_command")
            for arg in command:
                if not isinstance(arg, str) or not (0 < len(arg.encode("utf-8", "replace")) <= MAX_CMD_ARG_LEN):
                    raise ValueError("bad_command")
            kw: dict = {"command": command}
        elif transport == "http":
            url = doc.get("url")
            if not isinstance(url, str) or not (0 < len(url) <= MAX_URL_LEN):
                raise ValueError("bad_url")
            kw = {"url": url}
        else:
            sse_url = doc.get("sse_url")
            if not isinstance(sse_url, str) or not (0 < len(sse_url) <= MAX_URL_LEN):
                raise ValueError("bad_url")
            kw = {"sse_url": sse_url}

        block = _server_block(name, transport, trust, **kw)
        tool_prefix = f"servers.{name}.tools."

        with self._lock:
            text = self.path.read_text("utf-8")
            prefix = f"servers.{name}"
            if not any(
                m.group(1).strip() == prefix or m.group(1).strip().startswith(f"{prefix}.")
                for m in _SECTION_HEAD_RE.finditer(text)
            ):
                raise ValueError("not_found")
            # Preserve tool subsections
            lines = text.splitlines(keepends=True)
            tool_lines: list[str] = []
            in_tool = False
            for line in lines:
                m = re.match(r'^\[([^\]]+)\]', line)
                if m:
                    in_tool = m.group(1).strip().startswith(tool_prefix)
                if in_tool:
                    tool_lines.append(line)
            # Rebuild: delete server prefix, then re-append new block + saved tools
            base = _delete_section_prefix(text, prefix)
            new_text = (base if base.endswith("\n") else base + "\n") + "\n" + block
            if tool_lines:
                new_text += "\n" + "".join(tool_lines)
            self._atomic_write(new_text)

    # ---- update_gateway ---------------------------------------------------
    def update_gateway(self, doc: dict) -> None:
        """Update one or more ``[gateway]`` keys.  Raises ``ValueError(code)`` or ``OSError``."""
        allowed = {"owner", "egress_allow", "max_calls", "max_calls_per_tool", "initial_labels"}
        if not doc or not isinstance(doc, dict) or not (set(doc) <= allowed):
            raise ValueError("bad_request")
        updates: list[tuple[str, str]] = []
        if "owner" in doc:
            v = doc["owner"]
            if not isinstance(v, str) or len(v.encode("utf-8", "replace")) > _OWNER_MAX:
                raise ValueError("bad_owner")
            updates.append(("owner", _toml_str(v)))
        if "egress_allow" in doc:
            v = doc["egress_allow"]
            if not isinstance(v, list) or len(v) > MAX_EGRESS:
                raise ValueError("bad_egress_allow")
            for item in v:
                if not isinstance(item, str) or not _DOMAIN_RE.match(item):
                    raise ValueError("bad_egress_allow")
            updates.append(("egress_allow", _toml_array_str(v)))
        if "max_calls" in doc:
            v = doc["max_calls"]
            if not isinstance(v, int) or isinstance(v, bool) or not (1 <= v <= 10_000):
                raise ValueError("bad_max_calls")
            updates.append(("max_calls", str(v)))
        if "max_calls_per_tool" in doc:
            v = doc["max_calls_per_tool"]
            if not isinstance(v, int) or isinstance(v, bool) or not (1 <= v <= 10_000):
                raise ValueError("bad_max_calls_per_tool")
            updates.append(("max_calls_per_tool", str(v)))
        if "initial_labels" in doc:
            v = doc["initial_labels"]
            if not isinstance(v, list) or len(v) > MAX_LABELS:
                raise ValueError("bad_initial_labels")
            for item in v:
                if not isinstance(item, str) or not _LABEL_RE.match(item):
                    raise ValueError("bad_initial_labels")
            updates.append(("initial_labels", _toml_array_str(v)))
        with self._lock:
            text = self.path.read_text("utf-8")
            for key, toml_val in updates:
                text = _update_in_section(text, "gateway", key, toml_val)
            self._atomic_write(text)

    # ---- update_controls --------------------------------------------------
    def update_controls(self, doc: dict) -> None:
        """Update one or more ``[controls]`` keys.  Raises ``ValueError(code)`` or ``OSError``."""
        allowed = _CONTROL_BOOL_KEYS | {"approval"}
        if not doc or not isinstance(doc, dict) or not (set(doc) <= allowed):
            raise ValueError("bad_request")
        updates: list[tuple[str, str]] = []
        for k in _CONTROL_BOOL_KEYS:
            if k in doc:
                v = doc[k]
                if not isinstance(v, bool):
                    raise ValueError(f"bad_{k}")
                updates.append((k, "true" if v else "false"))
        if "approval" in doc:
            v = doc["approval"]
            if v not in _APPROVAL_VALUES:
                raise ValueError("bad_approval")
            updates.append(("approval", _toml_str(v)))
        with self._lock:
            text = self.path.read_text("utf-8")
            for key, toml_val in updates:
                text = _update_in_section(text, "controls", key, toml_val)
            self._atomic_write(text)

    # ---- add_profile ------------------------------------------------------
    def add_profile(self, doc: dict) -> None:
        """Validate and append a ``[profiles.NAME]`` block.  Raises ``ValueError(code)`` or ``OSError``."""
        name = doc.get("name")
        allow = doc.get("allow")
        if not isinstance(name, str) or not _PROFILE_NAME_RE.match(name):
            raise ValueError("bad_name")
        if not isinstance(allow, list) or len(allow) > MAX_ALLOW_ENTRIES:
            raise ValueError("bad_allow")
        for item in allow:
            if not isinstance(item, str) or not _ALLOW_ENTRY_RE.match(item):
                raise ValueError("bad_allow")
        block = _profile_block(name, allow)
        with self._lock:
            text = self.path.read_text("utf-8")
            target = f"profiles.{name}"
            for m in _SECTION_HEAD_RE.finditer(text):
                if m.group(1).strip() == target:
                    raise ValueError("already_exists")
            new_text = (text if text.endswith("\n") else text + "\n") + "\n" + block
            self._atomic_write(new_text)

    # ---- update_profile ---------------------------------------------------
    def update_profile(self, doc: dict) -> None:
        """Replace the ``allow`` list of an existing ``[profiles.NAME]`` block."""
        name = doc.get("name")
        allow = doc.get("allow")
        if not isinstance(name, str) or not _PROFILE_NAME_RE.match(name):
            raise ValueError("bad_name")
        if not isinstance(allow, list) or len(allow) > MAX_ALLOW_ENTRIES:
            raise ValueError("bad_allow")
        for item in allow:
            if not isinstance(item, str) or not _ALLOW_ENTRY_RE.match(item):
                raise ValueError("bad_allow")
        with self._lock:
            text = self.path.read_text("utf-8")
            target = f"profiles.{name}"
            if not any(m.group(1).strip() == target for m in _SECTION_HEAD_RE.finditer(text)):
                raise ValueError("not_found")
            text = _update_in_section(text, target, "allow", _toml_array_str(allow))
            self._atomic_write(text)

    # ---- delete_server ----------------------------------------------------
    def delete_server(self, doc: dict) -> None:
        """Remove all TOML sections for ``servers.NAME`` (including tool subsections)."""
        name = doc.get("name")
        if not isinstance(name, str) or not _SERVER_NAME_RE.match(name):
            raise ValueError("bad_name")
        with self._lock:
            text = self.path.read_text("utf-8")
            prefix = f"servers.{name}"
            if not any(
                m.group(1).strip() == prefix or m.group(1).strip().startswith(f"{prefix}.")
                for m in _SECTION_HEAD_RE.finditer(text)
            ):
                raise ValueError("not_found")
            self._atomic_write(_delete_section_prefix(text, prefix))

    # ---- delete_profile ---------------------------------------------------
    def delete_profile(self, doc: dict) -> None:
        """Remove the ``[profiles.NAME]`` section."""
        name = doc.get("name")
        if not isinstance(name, str) or not _PROFILE_NAME_RE.match(name):
            raise ValueError("bad_name")
        with self._lock:
            text = self.path.read_text("utf-8")
            target = f"profiles.{name}"
            if not any(m.group(1).strip() == target for m in _SECTION_HEAD_RE.finditer(text)):
                raise ValueError("not_found")
            self._atomic_write(_delete_section_prefix(text, target))

    # ---- add_tool_policy --------------------------------------------------
    def add_tool_policy(self, doc: dict) -> None:
        """Append a ``[servers.SERVER.tools.TOOL]`` block."""
        server, tool = doc.get("server"), doc.get("tool")
        if not isinstance(server, str) or not _SERVER_NAME_RE.match(server):
            raise ValueError("bad_server")
        if not isinstance(tool, str) or not _SERVER_NAME_RE.match(tool):
            raise ValueError("bad_tool")
        policy = ConfigService._validate_tool_policy(doc)
        section_name = f"servers.{server}.tools.{tool}"
        with self._lock:
            text = self.path.read_text("utf-8")
            if any(m.group(1).strip() == section_name for m in _SECTION_HEAD_RE.finditer(text)):
                raise ValueError("already_exists")
            new_text = (text if text.endswith("\n") else text + "\n") + "\n" + _tool_policy_block(server, tool, policy)
            self._atomic_write(new_text)

    # ---- update_tool_policy -----------------------------------------------
    def update_tool_policy(self, doc: dict) -> None:
        """Replace a ``[servers.SERVER.tools.TOOL]`` block (delete + re-append)."""
        server, tool = doc.get("server"), doc.get("tool")
        if not isinstance(server, str) or not _SERVER_NAME_RE.match(server):
            raise ValueError("bad_server")
        if not isinstance(tool, str) or not _SERVER_NAME_RE.match(tool):
            raise ValueError("bad_tool")
        policy = ConfigService._validate_tool_policy(doc)
        section_name = f"servers.{server}.tools.{tool}"
        block = _tool_policy_block(server, tool, policy)
        with self._lock:
            text = self.path.read_text("utf-8")
            text = _delete_section_prefix(text, section_name)
            new_text = (text if text.endswith("\n") else text + "\n") + "\n" + block
            self._atomic_write(new_text)

    @staticmethod
    def _validate_tool_policy(doc: dict) -> dict:
        policy: dict = {}
        if "effect" in doc:
            v = doc["effect"]
            if v is not None and v not in _EFFECT_VALUES:
                raise ValueError("bad_effect")
            if v:
                policy["effect"] = v
        if "labels" in doc:
            v = doc["labels"]
            if not isinstance(v, list) or len(v) > MAX_LABELS:
                raise ValueError("bad_labels")
            for item in v:
                if not isinstance(item, str) or not _LABEL_RE.match(item):
                    raise ValueError("bad_labels")
            policy["labels"] = v
        if "recipient_args" in doc:
            v = doc["recipient_args"]
            if not isinstance(v, list) or len(v) > MAX_TOOL_ARGS:
                raise ValueError("bad_recipient_args")
            for item in v:
                if not isinstance(item, str) or not _ARG_NAME_RE.match(item):
                    raise ValueError("bad_recipient_args")
            policy["recipient_args"] = v
        if "path_args" in doc:
            v = doc["path_args"]
            if not isinstance(v, list) or len(v) > MAX_TOOL_ARGS:
                raise ValueError("bad_path_args")
            for item in v:
                if not isinstance(item, str) or not _ARG_NAME_RE.match(item):
                    raise ValueError("bad_path_args")
            policy["path_args"] = v
        if "owner_reply_ok" in doc:
            v = doc["owner_reply_ok"]
            if not isinstance(v, bool):
                raise ValueError("bad_owner_reply_ok")
            policy["owner_reply_ok"] = v
        return policy

    # ---- custom client UI state -------------------------------------------
    _MAX_CUSTOM_CLIENTS = 50
    _MAX_CLIENT_ID_LEN = 80
    _MAX_CLIENT_NAME_LEN = 200
    _MAX_CLIENT_STR_LEN = 500

    @property
    def _ui_state_path(self) -> Path:
        return self.path.parent / ".mcpwarden_ui_state.json"

    def save_custom_clients(self, clients: list) -> None:
        """Save the custom-client list to a sidecar JSON file. Raises ValueError or OSError."""
        if not isinstance(clients, list) or len(clients) > self._MAX_CUSTOM_CLIENTS:
            raise ValueError("bad_clients")
        out = []
        for item in clients:
            if not isinstance(item, dict):
                raise ValueError("bad_clients")
            id_ = item.get("id", "")
            name = item.get("name", "")
            desc = item.get("description", "")
            cfg_path = item.get("configPath", "")
            if not isinstance(id_, str) or not (0 < len(id_) <= self._MAX_CLIENT_ID_LEN):
                raise ValueError("bad_clients")
            if not isinstance(name, str) or not (0 < len(name) <= self._MAX_CLIENT_NAME_LEN):
                raise ValueError("bad_clients")
            if not isinstance(desc, str) or len(desc) > self._MAX_CLIENT_STR_LEN:
                raise ValueError("bad_clients")
            if not isinstance(cfg_path, str) or len(cfg_path) > self._MAX_CLIENT_STR_LEN:
                raise ValueError("bad_clients")
            out.append({"id": id_, "name": name, "description": desc, "configPath": cfg_path})
        text = json.dumps({"custom_clients": out}, ensure_ascii=True, indent=2)
        with self._lock:
            self._ui_state_path.write_text(text, "utf-8")

    def load_custom_clients(self) -> list:
        """Return the saved custom-client list, or [] if the sidecar file is absent or corrupt."""
        try:
            raw = self._ui_state_path.read_text("utf-8")
            data = json.loads(raw)
            if isinstance(data, dict) and isinstance(data.get("custom_clients"), list):
                return data["custom_clients"]
        except (OSError, ValueError):
            pass
        return []


_REPLAY_LIMIT = 500        # hard cap on events replayed per request


def _load_replay_rows(log_path, limit: int) -> list[dict]:
    """Return the last *limit* call events from the flat audit log at *log_path*."""
    rows: list[dict] = []
    try:
        with open(log_path, encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    row = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(row, dict):
                    continue
                if row.get("event") not in ("call_allowed", "call_blocked", "call_unknown", "call_failed"):
                    continue
                if not row.get("tool"):
                    continue
                rows.append(row)
                # Keep a rolling window to avoid unbounded memory use.
                if len(rows) > limit * 2:
                    rows = rows[-limit:]
    except OSError:
        pass
    return rows[-limit:]


def _normalise_for_replay(row: dict) -> dict:
    """Turn a raw audit log row into the dict expected by ``replay_event``."""
    event_type = str(row.get("event", ""))
    if event_type == "call_allowed":
        original = "allow"
    elif event_type in ("call_blocked", "call_denied"):
        original = "deny"
    elif event_type == "approval_requested":
        original = "approve"
    else:
        original = str(row.get("decision") or "unknown")
    # Use labels_before (the state when the call was decided) if available.
    labels = row.get("labels_before") or row.get("labels") or []
    return {
        "tool": str(row.get("tool", "")),
        "arguments": {},        # audit log stores only arg names and a hash, not values
        "session": str(row.get("session_id", "")),
        "labels": labels,
        "profile": str(row.get("profile") or "default"),
        "original_decision": original,
        "ts": row.get("ts", 0),
    }


def replay_run(hub: "Hub", policy, limit: int = 200) -> bytes:
    """Body of ``POST /api/v1/replay``: replay the last *limit* call events.

    *policy* is the loaded ``mcpwarden_gate.config.Policy`` object; without it this
    returns an empty result list rather than raising.
    """
    from mcpwarden_gate import replay as _replay_mod
    limit = min(max(1, int(limit)), _REPLAY_LIMIT)
    if policy is None:
        return dumps({"results": [], "total": 0})
    rows = _load_replay_rows(hub.tail.path, limit)
    normalised = [_normalise_for_replay(r) for r in rows]
    results = _replay_mod.replay_events(normalised, policy)
    for i, r in enumerate(results):
        if i < len(normalised):
            r["ts"] = normalised[i]["ts"]
            r["session"] = normalised[i]["session"]
    return dumps({"results": results, "total": len(results)})


def replay_summary(hub: "Hub", policy, limit: int = 500) -> bytes:
    """Body of ``GET /api/v1/replay/summary``: aggregate stats over the last *limit* events."""
    from mcpwarden_gate import replay as _replay_mod
    limit = min(max(1, int(limit)), _REPLAY_LIMIT)
    if policy is None:
        return dumps({"total": 0, "changed": 0, "would_block": 0, "would_allow": 0})
    rows = _load_replay_rows(hub.tail.path, limit)
    normalised = [_normalise_for_replay(r) for r in rows]
    results = _replay_mod.replay_events(normalised, policy)
    total = len(results)
    changed = sum(1 for r in results if r["changed"])
    would_block = sum(1 for r in results if r["replay_decision"] == "deny")
    would_allow = sum(1 for r in results if r["replay_decision"] == "allow")
    return dumps({"total": total, "changed": changed, "would_block": would_block, "would_allow": would_allow})


def _pii_events(log_path) -> bytes:
    """Read the audit log and return the last 200 pii_detected events, newest first."""
    events: list[dict] = []
    try:
        with open(log_path, encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    row = json.loads(line)
                except (ValueError, KeyError):
                    continue
                if not isinstance(row, dict):
                    continue
                if row.get("event") != "pii_detected":
                    continue
                events.append({
                    "ts": row.get("ts", 0),
                    "session": str(row.get("session", "")),
                    "tool": str(row.get("tool", "")),
                    "findings": row.get("findings", []),
                    "action": str(row.get("action", "log")),
                })
    except OSError:
        pass
    events.sort(key=lambda e: e["ts"], reverse=True)
    return dumps({"events": events[:200]})


def dumps(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, ensure_ascii=True, allow_nan=False, separators=(",", ":")).encode("ascii")


class Hub:
    """Reads the log in the background and serves the cached state.

    ``version`` rises whenever the cached model changed; ``rewrites`` counts rewrites seen. Waiters
    (``wait``) are woken at every change and at ``close``."""

    def __init__(self, path, *, stale_after: float = 300.0, interval: float = 1.0, allow: list[str] | None = None,
                 policy_path=None):
        self.tail = LogTail(path, stale_after=stale_after)
        # names (never paths) of the log and of the policy file, made visible and cut like every string of the model; they
        # tell the page which source it shows (``source`` of the model). ``policy_name`` is None without --policy.
        self.source = {"log_name": logmodel.visible(Path(str(path)).name, logmodel.MAX_NAME),
                       "policy_name": None if policy_path is None else logmodel.visible(Path(str(policy_path)).name, logmodel.MAX_NAME)}
        self.allow = None if allow is None else sorted(str(a).lower() for a in allow)   # egress allowlist of the policy
        self.interval = interval
        self._cond = threading.Condition()
        self.version = 0
        self.rewrites = 0
        self.polls = 0
        self.errors = 0
        self._closed = False
        self._overview = dumps({"model_version": logmodel.MODEL_VERSION})
        self._events: dict[str, list] = {}
        self._sessions: dict[str, dict] = {}
        self._hint: dict = {"changed": True, "last_seq": {}, "chain_ok": True, "read_errors": 0}
        self._built = 0.0
        self._stats_lock = threading.Lock()
        self._stats_cache: dict = {}
        self.stats_max_age = STATS_MAX_AGE            # seconds an answer of /stats may be served again while the log grows
        self.clock = time.monotonic
        self.stats_builds = 0                       # how many times the statistics were computed (not served from the cache)
        self._stale_pending = False
        self._thread: threading.Thread | None = None

    # ------------------------------------------------------------------ the reader
    def start(self) -> None:
        self._step(first=True)                      # a first model before the first request
        self._thread = threading.Thread(target=self._run, name="mcpwarden-ui-reader", daemon=True)
        self._thread.start()

    def close(self) -> None:
        with self._cond:
            self._closed = True
            self._cond.notify_all()

    @property
    def closed(self) -> bool:
        return self._closed

    def _run(self) -> None:
        deadline = time.monotonic()
        while not self._closed:
            more = self._step()
            deadline += self.interval
            if more:                                    # a big log is still being read: no pause
                deadline = time.monotonic()
                continue
            wait = deadline - time.monotonic()
            if wait < -5 * self.interval:               # we fell behind (a slow rebuild): do not burst
                deadline = time.monotonic()
                wait = 0
            with self._cond:
                if not self._closed and wait > 0:
                    self._cond.wait(wait)

    def _step(self, first: bool = False) -> bool:
        """One poll and, if needed, one rebuild of the cache. Returns True while the log is still loading."""
        more = False
        try:
            update = self.tail.poll()
            self.polls += 1
            more = bool(update.more)
            now = time.monotonic()
            if first or update.model_changed or self._stale_pending or now - self._built >= REFRESH_EVERY \
                    or update.rewritten:
                self._rebuild(rewritten=bool(update.rewritten), force=first, throttle=more)
        except Exception:                               # the reader must never die: a failed round is counted
            self._read_failed()
        return more

    def _read_failed(self) -> None:
        """Count a failed round and tell the page (``read_errors``: no text, no path; the display may be stale).
        The stream hears of the first error and then of every tenth, so a log that fails every second does
        not make every client reload every second."""
        with self._cond:
            self.errors += 1
            self._hint = dict(self._hint, read_errors=self.errors)
            if self.errors == 1 or self.errors % 10 == 0:
                self.version += 1
                self._hint["version"] = self.version
                self._cond.notify_all()

    def _rebuild(self, *, rewritten: bool, force: bool, throttle: bool) -> None:
        if throttle and not force and not rewritten and time.monotonic() - self._built < 1.0:
            return                                       # loading a big log: at most one rebuild per second
        model = self.tail.model()
        self._built = time.monotonic()
        self._stale_pending = bool(model.get("chain", {}).get("stale_model"))
        events = model.pop("events", {})
        model["source"] = dict(self.source)
        if self.allow is not None:                         # LogTail knows no policy: the comparison is made here
            for row in model.get("egress", []):
                row["allowed"] = logmodel.host_allowed(row["host"], self.allow)
        overview = dumps(model)
        last_seq = {sid: (evs[-1].get("seq") if evs else None) for sid, evs in events.items()}
        sessions = {s["sid"]: s for s in model.get("sessions", [])}
        with self._cond:
            changed = overview != self._overview or any(self._events.get(k) != v for k, v in events.items()) \
                or set(events) != set(self._events)
            if rewritten:
                self.rewrites += 1
            if changed or rewritten:
                self._overview, self._events, self._sessions = overview, events, sessions
                self.version += 1
                self._hint = {"changed": True, "last_seq": last_seq, "chain_ok": bool(model["chain"]["ok"]),
                              "version": self.version, "read_errors": self.errors}
                self._cond.notify_all()

    def stats(self, from_, to, bucket: str | None, profile: str | None) -> bytes:
        """The body of ``/api/v1/stats`` for these parameters (``ValueError`` for a parameter that is not valid).

        Counted over every row the tail holds (``LogTail.records``), not over the model's timeline. For one set of
        parameters the newest answer is kept (at most ``MAX_STATS_CACHE`` sets). While the log does not change a
        repeated request is a dictionary lookup (``stats_age_s`` 0). While it grows, an answer that is younger than
        ``stats_max_age`` seconds (2) is served again, with ``stats_age_s`` = its age: under a steady stream of rows
        the page cannot make the server compute the statistics more than once in that time. Concurrent requests
        are served one after the other (a lock), the second finds the result of the first. The read is as old as
        the last poll (at most one interval)."""
        logstats.validate(from_, to, bucket, profile)               # a bad parameter costs nothing
        params = (from_, to, bucket, profile or None)
        with self._stats_lock:
            hit = self._stats_hit(params, self.tail.records_stamp())
            if hit is not None:
                return hit
            stamp, rows = self.tail.records()
            hit = self._stats_hit(params, stamp)
            if hit is not None:
                return hit
            data = logstats.build_stats(rows, from_=from_, to=to, bucket=bucket, profile=profile or None,
                                        allow=self.allow)
            rows = None
            data["stats_age_s"] = 0
            body = dumps(data)
            self.stats_builds += 1
            self._stats_cache.pop(params, None)
            self._stats_cache[params] = (stamp, self.clock(), body, data)
            while len(self._stats_cache) > MAX_STATS_CACHE:
                self._stats_cache.pop(next(iter(self._stats_cache)))          # the oldest
            return body

    def _stats_hit(self, params, stamp) -> bytes | None:
        entry = self._stats_cache.get(params)
        if entry is None:
            return None
        c_stamp, built, body, data = entry
        if c_stamp == stamp:
            return body
        age = self.clock() - built
        if age < self.stats_max_age:
            return dumps(dict(data, stats_age_s=round(max(age, 0.1), 1)))
        return None

    def cost(self, model: str = "") -> bytes:
        """The body of ``/api/v1/cost``: token usage and estimated cost from the audit log.

        Reads ``call_allowed`` events from the log tail and estimates token counts from
        argument/result sizes (4 chars ≈ 1 token).  When a model is specified, cost is
        estimated via ``estimate_cost``; otherwise the cost is 0.0 (no model known).
        """
        _stamp, rows = self.tail.records()
        total_input = 0
        total_output = 0
        total_cost = 0.0
        per_tool: dict[str, dict] = {}
        per_session: dict[str, dict] = {}
        for row in rows:
            if not isinstance(row, dict) or row.get("event") != "call_allowed":
                continue
            tool = str(row.get("tool", ""))
            sid = str(row.get("session_id", ""))
            args = row.get("args") or {}
            # Token estimation: 4 chars ≈ 1 token
            try:
                in_tok = len(json.dumps(args)) // 4
            except (TypeError, ValueError):
                in_tok = 0
            out_tok = 0  # result not stored in audit log; use 0 as conservative estimate
            call_cost = estimate_cost(model, in_tok, out_tok)
            total_input += in_tok
            total_output += out_tok
            total_cost += call_cost
            if tool not in per_tool:
                per_tool[tool] = {"input_tokens": 0, "output_tokens": 0, "cost_usd": 0.0}
            per_tool[tool]["input_tokens"] += in_tok
            per_tool[tool]["output_tokens"] += out_tok
            per_tool[tool]["cost_usd"] += call_cost
            if sid:
                if sid not in per_session:
                    per_session[sid] = {"total_cost_usd": 0.0, "total_tokens": 0}
                per_session[sid]["total_cost_usd"] += call_cost
                per_session[sid]["total_tokens"] += in_tok + out_tok
        return dumps({
            "total_cost_usd": total_cost,
            "total_tokens": total_input + total_output,
            "per_tool": per_tool,
            "per_session": per_session,
        })

    # ------------------------------------------------------------------ what clients read
    def wait(self, version: int, timeout: float) -> int:
        """Block until ``version`` has moved on (or the hub is closed or ``timeout`` ran out); the current version."""
        with self._cond:
            if self.version == version and not self._closed:
                self._cond.wait(timeout)
            return self.version

    def snapshot(self) -> tuple[int, int, dict]:
        """``(version, rewrites, hint)`` under one lock."""
        with self._cond:
            return self.version, self.rewrites, dict(self._hint)

    def overview(self) -> bytes:
        with self._cond:
            return self._overview

    def session_page(self, sid: str, after: int | None, limit: int, cursor: int | None = None) -> dict | None:
        """A page of the timeline of one session.

        ``cursor`` counts rows from the first row of the session (``events_truncated`` older rows are no
        longer held, so the first held row has the cursor ``first_cursor``): it is the index of the next row
        to deliver and does not depend on ``seq``, which a log can repeat, omit or garble. ``next_after``
        (the ``seq`` of the last row) stays for older clients; ``after`` pages by ``seq`` as before."""
        with self._cond:
            events = self._events.get(sid)
            sess = self._sessions.get(sid)
        if events is None or sess is None:
            return None
        offset = sess["events_truncated"] if isinstance(sess.get("events_truncated"), int) else 0
        start = 0
        if cursor is not None:
            start = min(len(events), max(0, cursor - offset))
        elif after is not None:                         # the first row whose seq is past ``after``
            start = len(events)
            for i, e in enumerate(events):
                q = e.get("seq")
                if isinstance(q, int) and q > after:
                    start = i
                    break
        page = events[start:start + limit]
        more = start + limit < len(events)
        next_after = page[-1].get("seq") if page else after
        return {"sid": sid, "state": sess["state"], "events": page, "next_after": next_after,
                "next_cursor": offset + start + len(page), "first_cursor": offset, "truncated": more,
                "total": sess["events"], "events_truncated": sess["events_truncated"],
                "first_kept_seq": sess["first_kept_seq"]}


# ---------------------------------------------------------------------------------- clients scan
_CLIENT_DISPLAY_NAMES: dict[str, str] = {
    "claude-desktop": "Claude Desktop",
    "claude-code": "Claude Code",
    "cursor": "Cursor",
    "vscode": "VS Code",
}
_CLIENT_ORDER = list(_CLIENT_DISPLAY_NAMES)


def _check_client_path(path: str) -> bytes:
    """Scan one specific file path and return its gateway-routing status.

    ``path`` is provided by the authenticated frontend user.  scan.read_config()
    validates it is a regular (non-symlink) file; we only check it is an
    absolute path of reasonable length before forwarding it."""
    import os
    if not path or not os.path.isabs(path) or len(path) > 1000:
        raise ValueError("invalid_path")
    from mcpwarden_gate import scan as scanmod
    home = os.path.expanduser("~")
    if not os.path.realpath(path).startswith(os.path.realpath(home) + os.sep) and \
            os.path.realpath(path) != os.path.realpath(home):
        raise ValueError("invalid_path")
    res = scanmod.scan(root=home, home=home, paths=[path])
    if not res.configs:
        cfg: dict = {"path": path, "exists": False, "readable": False,
                     "total_servers": 0, "gateway_servers": 0}
    else:
        c = res.configs[0]
        total = c.get("servers", 0)
        p008 = sum(1 for f in res.findings if f.id == "P008" and f.cfg == path)
        cfg = {
            "path": c["path"],
            "exists": True,
            "readable": c.get("status") in ("ok", "too_large"),
            "total_servers": total,
            "gateway_servers": max(0, total - p008),
        }
    return dumps({"config": cfg})


def _clients_data() -> bytes:
    """Scan all known AI-client config locations and return gateway-routing status per client.

    Uses ``mcpwarden_gate.scan`` public API (read-only, no sockets, no processes started).
    Returns ``{"clients": [...]}`` where each item has id, name, and a list of configs with
    exists/readable/total_servers/gateway_servers counts."""
    import os
    from mcpwarden_gate import scan as scanmod

    home = os.path.expanduser("~")
    all_sources = scanmod.sources(root=home, home=home, clients=_CLIENT_ORDER)
    res = scanmod.scan(root=home, home=home, clients=_CLIENT_ORDER)

    # count P008 (not routed through gateway) findings per config path
    p008_by_path: dict[str, int] = {}
    for f in res.findings:
        if f.id == "P008":
            p008_by_path[f.cfg] = p008_by_path.get(f.cfg, 0) + 1

    # configs that were scanned, keyed by path
    cfg_by_path = {cfg["path"]: cfg for cfg in res.configs}

    # build per-client config lists; track paths we've already added (sources may list a path twice)
    by_client: dict[str, list[dict]] = {c: [] for c in _CLIENT_ORDER}
    seen: set[str] = set()
    for path, cid in all_sources:
        if cid not in by_client or path in seen:
            continue
        seen.add(path)
        cfg = cfg_by_path.get(path)
        if cfg is None:
            # file does not exist (filtered out before scan)
            by_client[cid].append({"path": path, "exists": False, "readable": False,
                                   "total_servers": 0, "gateway_servers": 0})
        else:
            total = cfg.get("servers", 0)
            unrouted = p008_by_path.get(path, 0)
            by_client[cid].append({
                "path": path,
                "exists": True,
                "readable": cfg.get("status") in ("ok", "too_large"),
                "total_servers": total,
                "gateway_servers": max(0, total - unrouted),
            })

    clients = [{"id": cid, "name": _CLIENT_DISPLAY_NAMES[cid], "configs": by_client[cid]}
               for cid in _CLIENT_ORDER]
    return dumps({"clients": clients})


# ---------------------------------------------------------------------------------- routing
class ApiError(Exception):
    def __init__(self, status: int, code: str):
        super().__init__(code)
        self.status, self.code = status, code


def _query(raw: str) -> dict[str, str]:
    out: dict[str, str] = {}
    if len(raw) > 512:
        raise ApiError(400, "bad_request")
    try:
        pairs = parse_qsl(raw, keep_blank_values=True, max_num_fields=8)
    except ValueError:                                  # more than 8 fields, or text that cannot be read
        raise ApiError(400, "bad_request") from None
    for k, v in pairs:
        if k in out:
            raise ApiError(400, "bad_request")
        out[k] = v
    return out


def route(hub: Hub, policy_json: bytes, path: str, query: str, inbox=None, config: ConfigService | None = None,
          registry=None, token: str = "", policy=None) -> bytes:
    """The JSON body for ``path`` (below ``/api/v1``); raises ``ApiError``. ``inbox`` is the ``InboxService`` of
    ``--inbox``; without it the inbox paths do not exist. ``config`` is the ``ConfigService`` of ``--policy``.
    ``registry`` and ``token`` are used to include the caller's RBAC role in the ``/health`` response."""
    if inbox is not None and path == "/api/v1/inbox":
        return dumps(inbox.listing())
    if inbox is not None and path == "/api/v1/inbox/csrf":
        return dumps({"csrf": inbox.csrf})
    if config is not None and path == "/api/v1/config/csrf":
        return dumps({"csrf": config.csrf})
    if config is not None and path == "/api/v1/config/custom-clients":
        return dumps({"clients": config.load_custom_clients()})
    if path == "/api/v1/health":
        health: dict = {"ok": True, "model_version": logmodel.MODEL_VERSION, "version": __version__,
                        "read_errors": hub.errors, "config_editable": config is not None}
        if registry is not None and token:
            role = registry.lookup(token)
            if role:
                health["role"] = role
        return dumps(health)
    if path == "/api/v1/model":
        return hub.overview()
    if path == "/api/v1/policy":
        return policy_json
    if path == "/api/v1/clients":
        return _clients_data()
    if path == "/api/v1/clients/check":
        q = _query(query)
        p = q.get("path", "")
        try:
            return _check_client_path(p)
        except ValueError:
            raise ApiError(400, "bad_request") from None
    if path == "/api/v1/cost":
        q = _query(query)
        if set(q) - {"model"}:
            raise ApiError(400, "bad_request")
        model = q.get("model", "")
        if len(model) > 200:
            raise ApiError(400, "bad_request")
        return hub.cost(model)
    if path == "/api/v1/stats":
        q = _query(query)
        if set(q) - {"from", "to", "bucket", "profile"}:
            raise ApiError(400, "bad_request")
        times = {}
        for key in ("from", "to"):
            if key in q:
                if not _EPOCH.match(q[key]):
                    raise ApiError(400, "bad_request")
                num = float(q[key])
                times[key] = int(num) if num.is_integer() else num
        bucket = q.get("bucket")
        if bucket is not None and bucket not in logstats.BUCKETS:
            raise ApiError(400, "bad_request")
        profile = q.get("profile") or None
        if profile is not None and len(profile) > 200:
            raise ApiError(400, "bad_request")
        try:
            return hub.stats(times.get("from"), times.get("to"), bucket, profile)
        except ValueError:                                # from > to, a range over 366 days, a time out of range
            raise ApiError(400, "bad_request") from None
    if path == "/api/v1/compliance":
        q = _query(query)
        fmt = q.get("format", "")
        if fmt not in ("soc2", "dora"):
            raise ApiError(400, "bad_request")
        since_dt = None
        until_dt = None
        since_str = q.get("since")
        until_str = q.get("until")
        if since_str:
            try:
                from datetime import datetime, timezone as _tz
                since_dt = datetime.fromisoformat(since_str).replace(tzinfo=_tz.utc)
            except ValueError:
                raise ApiError(400, "bad_request") from None
        if until_str:
            try:
                from datetime import datetime, timezone as _tz
                until_dt = datetime.fromisoformat(until_str).replace(tzinfo=_tz.utc)
            except ValueError:
                raise ApiError(400, "bad_request") from None
        from mcpwarden_gate.compliance import generate_report
        try:
            report = generate_report(str(hub.tail.path), fmt, since=since_dt, until=until_dt)
        except (ValueError, OSError) as exc:
            raise ApiError(400, "bad_request") from None
        return dumps(report)
    if path == "/api/v1/pii-events":
        return _pii_events(hub.tail.path)
    if path == "/api/v1/siem/stats":
        _p = policy  # may be None when started without --policy
        return dumps({
            "splunk": {
                "configured": bool(_p and getattr(_p, "splunk_hec_url", "")),
                "forwarded": 0,
            },
            "elastic": {
                "configured": bool(_p and getattr(_p, "elastic_url", "")),
                "forwarded": 0,
            },
            "webhook": {
                "configured": bool(_p and getattr(_p, "siem_webhook_url", "")),
                "forwarded": 0,
            },
        })
    if path == "/api/v1/replay/summary":
        return replay_summary(hub, policy)
    if path.startswith("/api/v1/sessions/"):
        sid = path[len("/api/v1/sessions/"):]
        if not (_SID.match(sid) or sid == "n1"):
            raise ApiError(404, "not_found")
        q = _query(query)
        if set(q) - {"after", "limit", "cursor"} or ("cursor" in q and "after" in q):
            raise ApiError(400, "bad_request")
        cursor = None
        if "cursor" in q:
            if not _CURSOR.match(q["cursor"]):
                raise ApiError(400, "bad_request")
            cursor = int(q["cursor"])
        after = None
        if "after" in q:
            if not _DIGITS.match(q["after"]):
                raise ApiError(400, "bad_request")
            after = int(q["after"])
        limit = DEFAULT_PAGE
        if "limit" in q:
            if not _DIGITS.match(q["limit"]) or int(q["limit"]) < 1:
                raise ApiError(400, "bad_request")
            limit = min(int(q["limit"]), MAX_PAGE)
        page = hub.session_page(sid, after, limit, cursor)
        if page is None:
            raise ApiError(404, "not_found")
        return dumps(page)
    raise ApiError(404, "not_found")
