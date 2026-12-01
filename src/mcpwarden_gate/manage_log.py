"""The change log of the settings page: ``<manage_dir>/manage-log.jsonl`` (docs/SPEC-manage.md 5).

One line per event, hash chained (``prev`` is the SHA-256 of the previous line including its ``mac``) and signed
(``mac`` is an HMAC-SHA256 with ``manage.key`` over the line without the ``mac``). Every line is written with ONE
``os.write`` and an ``fsync``. All writers hold the file lock ``apply.lock``; this module does not take it.

The functions work on a directory descriptor (``dir_fd``) so a later swap of the path redirects nothing.
"""
from __future__ import annotations

import errno
import hashlib
import hmac
import json
import os
import stat
from dataclasses import dataclass, field
from typing import Callable

from .manage_types import HOOKS, ManageError

LOG_NAME = "manage-log.jsonl"
GENESIS = hashlib.sha256(b"mcpwarden-manage-v1").hexdigest()
MAX_LINE = 64 * 1024


def canonical(obj) -> bytes:
    """4.2: ``json.dumps(obj, ensure_ascii=True, sort_keys=True, separators=(",", ":"))`` as bytes."""
    return json.dumps(obj, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")


def _no_dups(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise ValueError("duplicate key")
        d[k] = v
    return d


def _no_float(text):
    raise ValueError("float")


def _no_const(name):
    raise ValueError("constant")


def strict_loads(raw: bytes):
    """Strict JSON: no duplicate keys, no floats, no NaN/Infinity."""
    return json.loads(raw.decode("utf-8"), object_pairs_hook=_no_dups, parse_float=_no_float,
                      parse_constant=_no_const)


def mac_of(key: bytes, rec: dict) -> str:
    body = {k: v for k, v in rec.items() if k != "mac"}
    return hmac.new(key, canonical(body), hashlib.sha256).hexdigest()


@dataclass
class LogRead:
    exists: bool = False
    entries: list[dict] = field(default_factory=list)        # the valid prefix, parsed
    raw: list[bytes] = field(default_factory=list)           # the lines (without the line end) of the valid prefix
    valid: bool = True
    reason: str | None = None
    bad_index: int | None = None                             # index of the first bad line
    torn_tail: bool = False
    torn_bytes: bytes = b""
    size: int = 0                                            # offset after the last complete line
    last_hash: str = GENESIS
    seq: int = 0
    any_mac_ok: bool = False                                 # did at least one line have a valid mac?


def read_log(dirfd: int, key: bytes | None, name: str = LOG_NAME) -> LogRead:
    """Read and verify the whole log (it is small). ``key`` None: the lines cannot be checked (reason ``no_key``)."""
    rd = LogRead()
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0), dir_fd=dirfd)
    except FileNotFoundError:
        return rd
    except OSError:
        rd.exists = True
        rd.valid, rd.reason = False, "parse"
        return rd
    try:
        rd.exists = True
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != os.geteuid():
            rd.valid, rd.reason = False, "parse"
            return rd
        chunks = []
        while True:
            c = os.read(fd, 1 << 20)
            if not c:
                break
            chunks.append(c)
        data = b"".join(chunks)
    finally:
        os.close(fd)
    last_nl = data.rfind(b"\n")
    complete = data[:last_nl + 1] if last_nl >= 0 else b""
    rd.size = len(complete)
    tail = data[last_nl + 1:]
    if tail:
        rd.torn_tail = True
        rd.torn_bytes = tail
    prev = GENESIS
    seq = 0
    first = True
    lines = complete.split(b"\n")[:-1] if complete else []
    for i, line in enumerate(lines):
        def fail(reason: str):
            rd.valid, rd.reason, rd.bad_index = False, reason, i
        try:
            rec = strict_loads(line)
        except (ValueError, UnicodeDecodeError, RecursionError):
            fail("parse")
            break
        if (not isinstance(rec, dict) or rec.get("v") != 1 or not isinstance(rec.get("mac"), str)
                or not isinstance(rec.get("prev"), str) or not isinstance(rec.get("seq"), int)
                or isinstance(rec.get("seq"), bool) or not isinstance(rec.get("event"), str)):
            fail("parse")
            break
        if key is None:
            fail("no_key")
            break
        if not hmac.compare_digest(rec["mac"], mac_of(key, rec)):
            fail("bad_mac")
            break
        rd.any_mac_ok = True
        if not hmac.compare_digest(rec["prev"], prev):
            fail("bad_prev")
            break
        if not first and rec["seq"] != seq + 1:
            fail("bad_prev")
            break
        rd.entries.append(rec)
        rd.raw.append(line)
        prev = hashlib.sha256(line).hexdigest()
        seq = rec["seq"]
        first = False
    rd.last_hash = prev
    rd.seq = seq
    if rd.valid and rd.reason is None:
        pass
    return rd


def _open_log(dirfd: int, create: bool = True) -> tuple[int, bool]:
    flags = os.O_RDWR | os.O_APPEND | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(LOG_NAME, flags, dir_fd=dirfd)
        created = False
    except FileNotFoundError:
        if not create:
            raise
        fd = os.open(LOG_NAME, flags | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=dirfd)
        created = True
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != os.geteuid():
        os.close(fd)
        raise ManageError("write_failed", "log_broken")
    return fd, created


def append(dirfd: int, key: bytes, rd: LogRead, fields: dict, ts: int) -> tuple[dict, LogRead]:
    """Append one line (the caller holds the file lock and has read ``rd`` under it). Returns the line and the
    updated ``rd``. Raises ``OSError`` if the line could not be written completely (the file is cut back to
    its previous length first)."""
    rec = {"v": 1, "ts": ts, "seq": rd.seq + 1}
    rec.update(fields)
    rec["prev"] = rd.last_hash
    rec["mac"] = mac_of(key, rec)
    line = canonical(rec)
    if len(line) + 1 > MAX_LINE:
        raise OSError(errno.EFBIG, "log line too long")
    data = line + b"\n"
    fd, created = _open_log(dirfd)
    try:
        before = os.fstat(fd).st_size
        writer: Callable[[int, bytes], int] = HOOKS.get("write") or os.write
        try:
            n = writer(fd, data)
            if n != len(data):
                raise OSError(errno.EIO, "short write")
            os.fsync(fd)
        except BaseException:
            try:
                os.ftruncate(fd, before)
            except OSError:
                pass
            raise
        if created:
            try:
                os.fsync(dirfd)
            except OSError:
                pass
    finally:
        os.close(fd)
    rd.entries.append(rec)
    rd.raw.append(line)
    rd.last_hash = hashlib.sha256(line).hexdigest()
    rd.seq = rec["seq"]
    rd.size += len(data)
    rd.exists = True
    return rec, rd


def cut_torn_tail(dirfd: int, rd: LogRead, torn_name: str) -> None:
    """Copy what follows the last line end to ``torn_name`` (0600, ``O_EXCL``) and cut the log back to it."""
    fd = os.open(torn_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0), 0o600,
                 dir_fd=dirfd)
    try:
        os.write(fd, rd.torn_bytes)
        os.fsync(fd)
    finally:
        os.close(fd)
    lfd, _ = _open_log(dirfd, create=False)
    try:
        os.ftruncate(lfd, rd.size)
        os.fsync(lfd)
    finally:
        os.close(lfd)
    rd.torn_tail = False
    rd.torn_bytes = b""
