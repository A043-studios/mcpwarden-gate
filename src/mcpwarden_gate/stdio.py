"""JSON-RPC 2.0 over stdio, the way MCP frames it: one JSON object per line.

Two pieces: helpers to read and write messages on a stream, and ``Upstream``,
a client connection to one MCP server running as a child process.

Security note: the server is started from an argv list, never through a shell,
and the exact argv is pinned in the lock file (see pinning.py). Starting a
server is running code; the gateway refuses to start one whose command changed.
The server gets an allowlisted environment, not the gateway's (see ``build_env``).
"""

from __future__ import annotations

import itertools
import json
import os
import queue
import re
import subprocess
import sys
import threading
from typing import IO, Any

PROTOCOL_VERSION = "2025-11-25"
STATELESS_VERSION = "2026-07-28"
SUPPORTED_VERSIONS = ("2025-06-18", "2025-11-25", "2026-07-28")

# Limits on what an attacker can make the gateway read, scan and forward (docs/SPEC-base-hardening.md, 6).
# Sizes are characters of the decoded text. Beyond a limit there is a defined error, never a long wait.
MAX_MESSAGE_CHARS = 1_000_000        # one JSON-RPC line from the client
MAX_ARG_CHARS = 262_144              # one string inside the arguments of a call
MAX_ARG_DEPTH = 32                   # nesting of the arguments
MAX_RESULT_CHARS = 2_000_000         # the serialised result of one tool call
# tools/list responses for large servers (1000+ tools) can exceed 2 MB; give upstream lines more room
# than a tool-call result so that probing servers with many tools does not fail with "message too large"
MAX_UPSTREAM_LINE_CHARS = max(MAX_RESULT_CHARS, 10_000_000) + 100_000
MAX_TOOL_PAGES = 100                 # pages of tools/list from one server
MAX_NOTIFICATIONS = 100              # notifications kept per server (the rest are dropped)

# What a server process may inherit from the gateway's environment. Everything else (API keys,
# tokens, the user's other secrets) has to be declared in the policy: ``env`` sets a value,
# ``env_passthrough`` names a variable to hand on unchanged.
ENV_ALLOW = frozenset({
    "PATH", "HOME", "USER", "LOGNAME", "SHELL", "LANG", "LANGUAGE", "TMPDIR", "TEMP", "TMP", "TERM", "TZ",
    "PYTHONIOENCODING", "PYTHONUTF8",
    "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "PATHEXT", "COMSPEC", "USERPROFILE", "APPDATA", "LOCALAPPDATA",
    "PROGRAMDATA", "PROGRAMFILES", "PROGRAMFILES(X86)", "COMMONPROGRAMFILES", "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE", "OS",
})


def build_env(declared: dict[str, str] | None = None, passthrough: list[str] | tuple = (),
              base: dict[str, str] | None = None) -> dict[str, str]:
    """The environment of a server process: the allowlisted part of the gateway's, the names the
    policy passes through, and the values the policy declares (which win)."""
    base = os.environ if base is None else base
    pass_up = {n.upper() for n in passthrough}
    env = {k: v for k, v in base.items()
           if k.upper() in ENV_ALLOW or k.upper().startswith("LC_") or k.upper() in pass_up}
    env.update(declared or {})
    return env


def resolve_argv(argv: list[str]) -> list[str]:
    """``{python}`` stands for the interpreter running the gateway (portable demo configs).
    The lock file pins the unresolved argv, so it is the same on every machine."""
    return [sys.executable if a == "{python}" else a for a in argv]


class RpcError(Exception):
    def __init__(self, code: int, message: str, data: Any = None):
        super().__init__(message)
        self.code, self.message, self.data = code, message, data


class UpstreamDisconnected(BaseException):
    """An HTTP upstream connection was lost mid-request. Fail-closed: ends the gateway session."""
    def __init__(self, server: str, reason: str = "disconnected"):
        super().__init__(f"upstream {server} disconnected: {reason}")
        self.server = server
        self.reason = reason


def write_message(stream: IO[str], message: dict) -> None:
    # MCP stdio: messages are newline-delimited and MUST NOT contain embedded newlines.
    line = json.dumps(message, ensure_ascii=False, separators=(",", ":"))
    try:
        line.encode("utf-8")
    except UnicodeEncodeError:         # a lone surrogate: send it as the JSON escape it can be
        line = json.dumps(message, ensure_ascii=True, separators=(",", ":"))
    stream.write(line + "\n")
    stream.flush()


def read_message(stream: IO[str], limit: int = MAX_MESSAGE_CHARS) -> dict | None:
    """The next message, or None at the end of the stream. A line that is not JSON comes back as
    ``{"_parse_error": ...}`` and a line longer than ``limit`` (read and thrown away in pieces, so it
    never sits in memory) as ``{"_too_large": True}``. JSON that is not an object is returned as it is:
    the caller checks the type."""
    while True:
        line = stream.readline(limit + 1)
        if not line:
            return None
        if len(line) > limit and not line.endswith("\n"):
            while True:
                rest = stream.readline(65536)
                if not rest or rest.endswith("\n"):
                    break
            return {"_too_large": True}
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except (ValueError, RecursionError):
            return {"_parse_error": line[:200]}
        return msg if msg is not None else {"_parse_error": "null"}    # None means "end of stream" to a caller


_ID_PREFIX = re.compile(r'"id"\s*:\s*(\d+)')


class Upstream:
    """A connection to one MCP server child process (the gateway is its client)."""

    def __init__(self, name: str, argv: list[str], env: dict[str, str] | None = None,
                 cwd: str | None = None, timeout: float = 30.0, env_passthrough: list[str] | tuple = ()):
        self.name, self.argv, self.timeout = name, argv, timeout
        self._ids = itertools.count(1)
        self._pending: dict[int, queue.Queue] = {}
        self._lock = threading.Lock()
        self._dead = ""
        self.notifications: queue.Queue = queue.Queue(maxsize=MAX_NOTIFICATIONS)
        # B8: callback for server-to-client requests (sampling, roots).
        # Signature: (server_name, method, params) -> dict | tuple[int, str] | None
        self._server_request_callback = None
        self.proc = subprocess.Popen(
            resolve_argv(argv), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=sys.stderr,
            text=True, encoding="utf-8", errors="replace", bufsize=1, cwd=cwd,
            env=build_env(env, env_passthrough), shell=False,
        )
        threading.Thread(target=self._reader, daemon=True).start()
        self.server_info: dict = {}

    def _fail_all(self, reason: str) -> None:
        with self._lock:
            self._dead = self._dead or reason
            pending, self._pending = list(self._pending.values()), {}
        for q in pending:
            q.put({"error": {"code": -32001, "message": f"upstream {self.name} unavailable ({self._dead})"}})

    def _reader(self) -> None:
        """Read the server's messages. One damaged or hostile line never ends the reader: only the
        end of the stream does, or a line so long that the server is cut off."""
        assert self.proc.stdout is not None
        try:
            while True:
                msg = read_message(self.proc.stdout, MAX_UPSTREAM_LINE_CHARS)
                if msg is None:
                    break
                if not isinstance(msg, dict):
                    continue
                if msg.get("_too_large"):
                    self._fail_all("message too large")
                    self.proc.kill()
                    return
                if "_parse_error" in msg:
                    m = _ID_PREFIX.search(msg["_parse_error"])      # fail the request it answers, if we can tell
                    if m:
                        with self._lock:
                            q = self._pending.pop(int(m.group(1)), None)
                        if q is not None:
                            q.put({"error": {"code": -32603, "message": "unreadable response"}})
                    continue
                rid = msg.get("id")
                valid_id = isinstance(rid, (int, str)) and not isinstance(rid, bool)
                if "id" in msg and ("result" in msg or "error" in msg):
                    if valid_id:
                        with self._lock:
                            q = self._pending.pop(rid, None)
                        if q is not None:
                            q.put(msg)
                elif "method" in msg and "id" not in msg:
                    try:
                        self.notifications.put_nowait(msg)
                    except queue.Full:
                        pass
                # Server-to-client requests (sampling, roots): B8 applies policy.
                # The callback (set by the gateway) returns a result dict, an (int, str)
                # error tuple, or None for the default blocked response.
                elif "method" in msg and valid_id:
                    method_sr = msg.get("method", "")
                    params_sr = msg.get("params") or {}
                    cb = self._server_request_callback
                    resp = cb(self.name, method_sr, params_sr) if cb is not None else None
                    try:
                        if isinstance(resp, dict):
                            self._send({"jsonrpc": "2.0", "id": rid, "result": resp})
                        elif isinstance(resp, tuple) and len(resp) == 2:
                            code_sr, msg_sr = resp
                            self._send({"jsonrpc": "2.0", "id": rid,
                                        "error": {"code": code_sr, "message": msg_sr}})
                        else:
                            self._send({"jsonrpc": "2.0", "id": rid,
                                        "error": {"code": -32601,
                                                  "message": "not available through the gateway"}})
                    except OSError:
                        pass
        except Exception:                 # the stream broke: nothing more will come
            pass
        finally:
            self._fail_all("closed")

    def _send(self, message: dict) -> None:
        assert self.proc.stdin is not None
        with self._lock:
            write_message(self.proc.stdin, message)

    def request(self, method: str, params: dict | None = None) -> dict:
        rid = next(self._ids)
        q: queue.Queue = queue.Queue(maxsize=1)
        with self._lock:
            if self._dead:
                raise RpcError(-32001, f"upstream {self.name} unavailable ({self._dead})")
            self._pending[rid] = q
        try:
            self._send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}})
        except (OSError, ValueError) as exc:
            with self._lock:
                self._pending.pop(rid, None)
            raise RpcError(-32001, f"upstream {self.name} unavailable ({type(exc).__name__})") from None
        try:
            msg = q.get(timeout=self.timeout)
        except queue.Empty:
            with self._lock:
                self._pending.pop(rid, None)
            raise RpcError(-32001, f"upstream {self.name} timed out on {method}") from None
        if "error" in msg:
            err = msg["error"] if isinstance(msg["error"], dict) else {}
            code = err.get("code", -32603)
            message = err.get("message", "upstream error")
            raise RpcError(code if isinstance(code, int) and not isinstance(code, bool) else -32603,
                           message if isinstance(message, str) else "upstream error", err.get("data"))
        result = msg.get("result")
        if not isinstance(result, dict):
            raise RpcError(-32603, f"upstream {self.name} sent a result that is not an object")
        return result

    def notify(self, method: str, params: dict | None = None) -> None:
        self._send({"jsonrpc": "2.0", "method": method, "params": params or {}})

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
        """Every tool the server lists, over at most ``MAX_TOOL_PAGES`` pages. A cursor that comes
        back twice is a loop: RpcError. Entries that are not objects with a string name are dropped."""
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
        try:
            if self.proc.stdin:
                self.proc.stdin.close()
            self.proc.wait(timeout=3)
        except Exception:
            self.proc.kill()
