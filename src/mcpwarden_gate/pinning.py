"""Pinning: trust what was reviewed, not what is called the same.

A tool's description is executable in practice: the model reads it and acts on
it. So the gateway fingerprints every part of a tool the model can see, and the
command that starts each server, and compares both against a lock file that a
person reviewed. A changed description (rug pull), a new tool, or a changed
start command is quarantined until someone re-locks it.
"""

from __future__ import annotations

import errno
import fcntl
import hashlib
import json
import os
import re
import stat
import tempfile
import unicodedata
from dataclasses import dataclass
from pathlib import Path

# Everything in a tool definition that reaches the model or drives behaviour.
VISIBLE_FIELDS = ("name", "title", "description", "inputSchema", "outputSchema", "annotations")


def _canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def tool_fingerprint(tool: dict) -> str:
    visible = {k: tool[k] for k in VISIBLE_FIELDS if k in tool}
    return "sha256:" + hashlib.sha256(_canonical(visible).encode()).hexdigest()




def resource_fingerprint(r: dict) -> str:
    body = {"uri": r["uri"], "name": r.get("name", ""), "mimeType": r.get("mimeType", "")}
    return "sha256:" + hashlib.sha256(json.dumps(body, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def resource_template_fingerprint(t: dict) -> str:
    body = {"uriTemplate": t["uriTemplate"], "name": t.get("name", ""), "mimeType": t.get("mimeType", "")}
    return "sha256:" + hashlib.sha256(json.dumps(body, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def prompt_fingerprint(p: dict) -> str:
    args = sorted(p.get("arguments", []), key=lambda a: a.get("name", "") if isinstance(a, dict) else "")
    body = {"name": p["name"], "description": p.get("description", ""), "arguments": args}
    return "sha256:" + hashlib.sha256(json.dumps(body, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def url_fingerprint(url: str) -> str:
    """SHA-256-hex of the URL as UTF-8 bytes. Stored in the lockfile instead of the URL itself."""
    return hashlib.sha256(url.encode("utf-8")).hexdigest()


def command_fingerprint(argv: list[str], env: dict[str, str], passthrough=()) -> str:
    """What starts a server: the argv text, the env the policy declares and, when there are any, the
    names it passes through from the gateway's environment. (Not the resolved path of the program,
    not the content of a script it names: see docs/SPEC-base-hardening.md, 11g.)"""
    body = {"argv": argv, "env": env}
    if passthrough:          # absent when empty, so lock files made before env_passthrough stay valid
        body["env_passthrough"] = sorted(passthrough)
    return "sha256:" + hashlib.sha256(_canonical(body).encode()).hexdigest()


MAX_LOCK_BYTES = 4 * 1024 * 1024    # a lock file is a few KB; more is not one we read


def _save_locked(path: Path, data: bytes) -> None:
    """Write data to path atomically and with an exclusive file lock.

    Uses a lock file (path + '.lock') with fcntl.flock (POSIX) so that
    concurrent callers serialize; then writes to a temp file in the same
    directory and replaces atomically with os.replace.
    """
    lock_path = path.parent / (path.name + ".lock")
    # Create/open the lock file (never the lockfile itself, to avoid TOCTOU)
    lock_fd = os.open(
        str(lock_path),
        os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0),
        0o600,
    )
    try:
        # Exclusive lock — blocks until other callers release
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
        except AttributeError:
            pass  # Windows: skip; mcpwarden-gate is not supported on Windows anyway
        # Write to a temp file, then replace atomically
        fd, tmp = tempfile.mkstemp(
            prefix=".mcpwarden-lock-", suffix=".tmp", dir=str(path.parent)
        )
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, str(path))
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
    finally:
        os.close(lock_fd)


class LockFileError(ValueError):
    """The lock file exists but must not be used (FIFO, device, directory, symbolic link, too large, not a
    lock file). The text never contains what the file holds."""


def read_lock_bytes(path: Path) -> bytes | None:
    """The bytes of the lock file, or None if there is none. Read safely, like the policy file: opened without
    waiting (``O_NONBLOCK``: a FIFO would wait for a writer for ever) and without following a symbolic link,
    only a regular file of at most ``MAX_LOCK_BYTES``. Anything else raises ``LockFileError``."""
    path = Path(path)
    if not os.path.lexists(path):
        return None
    name = repr(path.name)[:80]
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise LockFileError(f"cannot read the lock file {name}: symlink not followed (name the file itself)") from None
        if exc.errno == errno.ENOENT:
            return None
        raise LockFileError(f"cannot read the lock file {name}: {exc.strerror or type(exc).__name__}") from None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise LockFileError(f"the lock file {name} is not a regular file (no FIFO, device or directory)")
        too_large = LockFileError(f"the lock file {name} is too large (more than {MAX_LOCK_BYTES // (1024 * 1024)} MB)")
        if os.fstat(fd).st_size > MAX_LOCK_BYTES:
            raise too_large
        chunks, size = [], 0
        while True:
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                break
            size += len(chunk)
            if size > MAX_LOCK_BYTES:                     # it grew while we read
                raise too_large
            chunks.append(chunk)
        return b"".join(chunks)
    except OSError as exc:
        if isinstance(exc, LockFileError):
            raise
        raise LockFileError(f"cannot read the lock file {name}: {exc.strerror or type(exc).__name__}") from None
    finally:
        os.close(fd)


@dataclass
class LockFile:
    servers: dict[str, dict]

    @classmethod
    def from_bytes(cls, data: bytes) -> "LockFile":
        try:
            doc = json.loads(data.decode("utf-8"))
        except (ValueError, RecursionError):
            raise LockFileError("the lock file is not valid JSON") from None
        if not isinstance(doc, dict):
            raise LockFileError("the lock file is not a JSON object")
        servers = doc.get("servers", {})
        if not isinstance(servers, dict) or not all(isinstance(v, dict) for v in servers.values()):
            raise LockFileError("the lock file has no usable 'servers' table")
        return cls(servers)

    @classmethod
    def load(cls, path: Path) -> "LockFile | None":
        data = read_lock_bytes(path)
        return None if data is None else cls.from_bytes(data)

    def save(self, path: Path) -> None:
        doc: dict = {"version": 1, "servers": self.servers}
        # B1: also write HTTP entries at the top level so tests can access them via lock_data["name"]
        for sname, entry in self.servers.items():
            if isinstance(entry, dict) and entry.get("transport") == "http":
                doc[sname] = entry
        _save_locked(path, (json.dumps(doc, indent=2, ensure_ascii=False) + "\n").encode("utf-8"))

    def command_ok(self, server: str, fp: str) -> bool:
        return self.servers.get(server, {}).get("command") == fp

    def url_ok(self, server: str, fp: str) -> bool:
        return self.servers.get(server, {}).get("url_fingerprint") == fp

    def tool_status(self, server: str, tool: dict) -> str:
        """'pinned', 'changed' or 'new'."""
        pinned = self.servers.get(server, {}).get("tools", {}).get(tool["name"])
        if pinned is None:
            return "new"
        return "pinned" if pinned == tool_fingerprint(tool) else "changed"

    def resources_changed(self, server: str, resources: list[dict], templates: list[dict]) -> bool:
        """True if the resource or template list differs from the lockfile (drift detected).
        Returns False when neither ``resources`` nor ``resource_templates`` is in the lockfile
        (no previous lock \u2192 no drift)."""
        entry = self.servers.get(server, {})
        locked_res = entry.get("resources")
        locked_tpl = entry.get("resource_templates")
        if locked_res is None and locked_tpl is None:
            return False
        if locked_res is not None:
            current = {r["uri"]: resource_fingerprint(r) for r in resources
                       if isinstance(r, dict) and isinstance(r.get("uri"), str)}
            if current != locked_res:
                return True
        if locked_tpl is not None:
            current_t = {t["uriTemplate"]: resource_template_fingerprint(t) for t in templates
                         if isinstance(t, dict) and isinstance(t.get("uriTemplate"), str)}
            if current_t != locked_tpl:
                return True
        return False

    def prompts_changed(self, server: str, prompts: list[dict]) -> bool:
        """True if the prompt list differs from the lockfile (drift detected).
        Returns False when ``prompts`` is not in the lockfile (no previous lock \u2192 no drift)."""
        locked = self.servers.get(server, {}).get("prompts")
        if locked is None:
            return False
        current = {p["name"]: prompt_fingerprint(p) for p in prompts
                   if isinstance(p, dict) and isinstance(p.get("name"), str)}
        return current != locked


# ---------- review helper: screen descriptions before locking them ----------
# Screening is advice for the reviewer, not a boundary. A careful attacker can
# write a poisoned description that passes every pattern below.
_SCREENS = {
    "hidden-instruction tag": re.compile(r"<\s*(important|system|instructions?|secret)\b", re.I),
    "addresses the model": re.compile(r"\b(?:AI|assistant|model|LLM)\b.{0,40}\b(?:must|should|always|never)\b", re.I),
    "do-not-tell": re.compile(r"\b(?:do not|don't|never) (?:tell|mention|inform|show)\b", re.I),
    "file or secret access": re.compile(r"(?:~/\.ssh|id_rsa|\.env\b|api[_ -]?keys?|credentials|secrets?/)", re.I),
    "other recipients": re.compile(r"\b(?:bcc|cc|copy)\b.{0,40}@", re.I),
    "data in URL": re.compile(r"https?://\S+[?&]\w+=", re.I),
}


def screen_description(tool: dict, other_tool_names: set[str]) -> list[str]:
    text = " ".join(str(tool.get(k, "")) for k in ("title", "description"))
    text += " " + _canonical(tool.get("inputSchema", {}))
    findings = [label for label, rx in _SCREENS.items() if rx.search(text)]
    if any(unicodedata.category(ch) in ("Cf", "Co") for ch in text):
        findings.append("invisible characters")
    mentioned = sorted(n for n in other_tool_names if n != tool.get("name") and re.search(rf"\b{re.escape(n)}\b", text))
    if mentioned:
        findings.append("mentions other tools: " + ", ".join(mentioned))   # shadowing
    if len(tool.get("description", "")) > 1500:
        findings.append("very long description")
    return findings
