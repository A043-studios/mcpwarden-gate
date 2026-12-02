"""Append-only audit log, one JSON object per line (schema v2, see docs/SPEC-audit-v2.md).

Arguments are not stored verbatim (they may contain the very data the gateway is
protecting). The log keeps argument names, a hash of the values and every
destination host, which is enough to reconstruct what happened.

Every row carries the session it belongs to, its position (``seq``) and a hash chain
(``prev_hash`` / ``hash``) written at the moment the row is written, so deleting,
changing or reordering rows is visible in the log itself. The chain definition is the
one in ``evidence.py`` (``seal``); ``evidence.verify_log`` checks it.
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
import re
import secrets
import stat
import sys
import threading
import time
from pathlib import Path

from .sanitize import destinations

SCHEMA_VERSION = 2
_ROTATION_SUFFIX = ".rotated"
GENESIS = "mcpgate-evidence-v1"       # same constant as evidence._GENESIS
INDEX_NAME = "index.jsonl"
_RESERVED = ("v", "session_id", "seq", "ts", "event", "profile", "identity", "prev_hash", "hash")


def _canonical(body: dict) -> str:
    return json.dumps(body, sort_keys=True, ensure_ascii=False)


def _clean(value):
    """Make every string (and dict key) encodable as UTF-8: a lone surrogate (``"\\ud800"``) becomes
    the visible text ``\\ud800`` instead of an exception. Applied before hashing, so the hash is over
    exactly what is written."""
    if isinstance(value, str):
        return value.encode("utf-8", "backslashreplace").decode("utf-8")
    if isinstance(value, dict):
        return {(_clean(k) if isinstance(k, str) else k): _clean(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_clean(v) for v in value]
    return value


_PLAIN_NAME = re.compile(r"[A-Za-z0-9_.:-]{1,64}")


def audit_name(name) -> str:
    """A name chosen by a caller (argument name, tool name) as it may appear in the log: plain
    characters up to 64 of them as they are, anything else as ``sha256:`` and 12 hex digits of its
    hash. The name never reaches the log in a form that can carry control characters, markup or text."""
    text = str(name)
    if _PLAIN_NAME.fullmatch(text):
        return text
    return "sha256:" + hashlib.sha256(text.encode("utf-8", "backslashreplace")).hexdigest()[:12]


def args_digest(args: dict) -> str:
    """The ``args_sha256`` of the audit log: SHA-256 of the sorted JSON of the arguments, cut to 64 bits. The approvals
    inbox binds a decision to a call with the same value."""
    return hashlib.sha256(json.dumps(args, sort_keys=True).encode()).hexdigest()[:16]


def _open_append(path: Path) -> int:
    """Open an audit file for appending: never waiting (``O_NONBLOCK``: a FIFO opened for writing would wait for a
    reader for ever), never through a symbolic link, new files 0600. After opening, ``fstat`` must say regular file
    (a FIFO with a reader, a device, a directory is refused): else ``OSError`` with a plain sentence."""
    flags = (os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
             | getattr(os, "O_NONBLOCK", 0))
    fd = os.open(path, flags, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(errno.EINVAL, f"the audit log {path.name!r} is not a regular file (no FIFO, device or directory)")
    except BaseException:
        os.close(fd)
        raise
    return fd


def _ends_with_newline(path: Path) -> bool:
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    try:
        size = os.fstat(fd).st_size
        return size == 0 or os.pread(fd, 1, size - 1) == b"\n"
    finally:
        os.close(fd)


def _append(path: Path, line: str, dirty: set) -> None:
    """Append one line with a single write sequence. New files are created 0600 and a symbolic link
    is never followed; only a regular file is written (``_open_append``). If the write fails half way, the
    half line is cut off again (when nobody else appended meanwhile); if that is not possible the file is
    remembered as ``dirty`` and the next line starts on a fresh line, so a half line is never glued to a good one."""
    key = str(path)
    data = (b"\n" if key in dirty else b"") + line.encode("utf-8")
    fd = _open_append(path)
    try:
        before = os.fstat(fd).st_size
        done = 0
        try:
            while done < len(data):
                done += os.write(fd, data[done:])
        except BaseException:
            try:
                grown = os.fstat(fd).st_size - before
                # Ours if the byte count matches, or if the file now ends in a half line and nothing
                # more than this write could have added. Anything else (another writer): do not cut.
                if grown and (grown == done or (grown <= len(data) and not _ends_with_newline(path))):
                    os.ftruncate(fd, before)
                elif grown:
                    dirty.add(key)
            except OSError:
                dirty.add(key)
            raise
    finally:
        os.close(fd)
    dirty.discard(key)


class Audit:
    """One instance is one session. ``path`` is a file (legacy mode: every row goes there) or a
    directory (one ``<session_id>.jsonl`` per session plus ``index.jsonl``). A path is a directory
    if ``directory`` says so, if it is given as a string ending in ``/``, or if it already is one."""

    def __init__(self, path: Path | str | None, echo: bool = False, keep_events: bool | None = None,
                 directory: bool | None = None, exporter=None, max_bytes: int = 0):
        if directory is None and isinstance(path, str):
            directory = path.endswith(("/", os.sep))
        self.path = Path(path) if path is not None else None
        if directory is None:
            directory = self.path is not None and self.path.is_dir()
        self.is_dir = bool(directory) and self.path is not None
        self.echo = echo
        self.keep_events = (self.path is None) if keep_events is None else keep_events
        self.events: list[dict] = []
        self.session_id = secrets.token_hex(8)
        self.profile = ""                    # set by the gateway; written into every row
        self._seq = 0
        self._prev = GENESIS
        self._lock = threading.Lock()
        self._dirty: set = set()             # files that may end in a half line (see _append)
        self._index_entry: dict | None = None
        self._index_warned = False
        self._exporter = exporter           # G4: AuditExporter or None
        self._max_bytes = max_bytes         # G4: rotate when flat file exceeds this size (0 = no rotation)
        self._rotated_files: list[Path] = []  # G4: list of rotated segment files, oldest first

    @classmethod
    def for_policy(cls, policy, echo: bool = False, keep_events: bool | None = None,
                   exporter=None) -> "Audit":
        return cls(policy.audit_log, echo=echo, keep_events=keep_events,
                   directory=True if getattr(policy, "audit_log_dir", False) else None,
                   exporter=exporter,
                   max_bytes=getattr(policy, "audit_max_bytes", 0) or 0)

    def check(self) -> None:
        """Refuse early (``OSError``) an audit log the gateway could not write: in file mode the path must be (or
        become) a regular file, opened the way ``log`` opens it; in directory mode the path must be a directory
        or absent. Nothing is written; a missing file is created empty (as the first row would)."""
        if self.path is None:
            return
        if self.is_dir:
            if os.path.lexists(self.path) and not (self.path.is_dir() and not self.path.is_symlink()):
                raise OSError(errno.ENOTDIR, f"the audit log {self.path.name!r} is not a directory")
            return
        try:
            os.close(_open_append(self.path))
        except OSError as exc:
            if "audit log" in str(exc):
                raise
            raise OSError(exc.errno, f"cannot write the audit log {self.path.name!r}: "
                                     f"{exc.strerror or type(exc).__name__}") from None

    @property
    def session_file(self) -> Path | None:
        """The file this session's rows go to (None when nothing is written)."""
        if self.path is None:
            return None
        return self.path / f"{self.session_id}.jsonl" if self.is_dir else self.path

    def log(self, event: str, **fields) -> None:
        if "args" in fields:
            args = fields.pop("args") or {}
            fields["arg_names"] = sorted(audit_name(n) for n in args)
            fields["args_sha256"] = args_digest(args)
            fields["destinations"] = sorted(set(destinations(args)))
        for key in _RESERVED:                # a caller cannot spoof the framing fields
            fields.pop(key, None)
        event, fields = _clean(event), _clean(fields)
        with self._lock:
            body = {"v": SCHEMA_VERSION, "session_id": self.session_id, "seq": self._seq,
                    "ts": round(time.time(), 3), "event": event, **fields,
                    "profile": _clean(self.profile), "identity": ""}
            digest = hashlib.sha256((self._prev + "\n" + _canonical(body)).encode()).hexdigest()
            record = {**body, "prev_hash": self._prev, "hash": digest}
            if self.path is not None:
                self._write(record)          # seq and chain move on only if this did not raise
            self._seq += 1
            self._prev = digest
            if self.keep_events:
                self.events.append(record)
            if self._exporter is not None:   # G4: forward to export backend (non-blocking)
                self._exporter.forward(record)
        if self.echo:
            print("[mcpwarden-gate] " + json.dumps(record, ensure_ascii=False), file=sys.stderr)

    def _write(self, record: dict) -> None:
        line = json.dumps(record, ensure_ascii=False) + "\n"
        if not self.is_dir:
            # G4: rotate if file exceeds max_bytes
            if self._max_bytes > 0 and self.path is not None and self.path.exists():
                try:
                    if self.path.stat().st_size >= self._max_bytes:
                        # pass prev_hash: the last hash written to the old file
                        self._rotate(record["prev_hash"])
                except OSError:
                    pass
            _append(self.path, line, self._dirty)
            return
        self.path.mkdir(parents=True, exist_ok=True, mode=0o700)
        if record["seq"] == 0:               # first row of the session: one index line
            self._index_entry = {"session_id": self.session_id, "start_ts": record["ts"],
                                 "profile": record["profile"], "policy_sha256": record.get("policy_sha256", "")}
        _append(self.path / f"{self.session_id}.jsonl", line, self._dirty)
        if self._index_entry is not None:    # the index is a reading aid: its failure never costs a row
            try:
                _append(self.path / INDEX_NAME, json.dumps(self._index_entry, ensure_ascii=False) + "\n", self._dirty)
                self._index_entry = None
            except OSError as exc:
                if not self._index_warned:
                    self._index_warned = True
                    print(f"[mcpwarden-gate] audit: cannot write {INDEX_NAME}: {exc}", file=sys.stderr)


    def _rotate(self, last_hash: str) -> None:
        """G4: Rotate the flat audit log. Renames current file to a timestamped copy,
        then writes a chain_continues entry as the first line of the new file."""
        import datetime
        stamp = datetime.datetime.utcnow().strftime("%Y%m%d-%H%M%S")
        rotated = self.path.with_name(f"{self.path.stem}-{stamp}{self.path.suffix}")
        # Avoid collision (two rotations in the same second)
        n = 0
        while rotated.exists():
            n += 1
            rotated = self.path.with_name(f"{self.path.stem}-{stamp}-{n}{self.path.suffix}")
        try:
            self.path.rename(rotated)
            self._rotated_files.append(rotated)
        except OSError as exc:
            print(f"[mcpwarden-gate] audit: rotation failed: {exc}", file=sys.stderr)
            return
        # Write chain_continues as first entry of the new file
        entry = {
            "event": "chain_continues",
            "prev_file": rotated.name,
            "last_hash": last_hash,
            "ts": round(time.time(), 3),
        }
        line = json.dumps(entry, ensure_ascii=False) + "\n"
        try:
            _append(self.path, line, self._dirty)
        except OSError as exc:
            print(f"[mcpwarden-gate] audit: cannot write chain_continues: {exc}", file=sys.stderr)

    @property
    def rotated_files(self) -> list[Path]:
        """G4: Rotated segment files from this session, oldest first."""
        return list(self._rotated_files)
