"""``mcpwarden-gate apply-change`` and ``mcpwarden-gate manage-log`` (docs/SPEC-manage.md 4.5 and 5).

``main(argv)`` returns the exit code; ``argv[0]`` is the sub-command. Diff, notes and the question go ONLY to
``/dev/tty`` (opened, written, read there); stdin and stdout must be the controlling terminal itself.
"""
from __future__ import annotations

import argparse
import contextlib
import os
import sys
import time

from .logmodel import visible
from .manage import Manager, open_manage
from .manage_types import ManageError, ManageStartError

# exit codes (4.5)
OK, DECLINED, INVALID, NO_TTY, STALE, WRITE_FAILED, BUSY, REJECTED, TOO_MANY = 0, 1, 2, 3, 4, 5, 6, 7, 8


class _Tty:
    """The controlling terminal, opened as ``/dev/tty``."""

    def __init__(self, fd: int):
        self.fd = fd

    def write(self, text: str) -> None:
        os.write(self.fd, text.encode("utf-8", "replace"))

    def readline(self) -> str:
        buf = b""
        while True:
            ch = os.read(self.fd, 1)
            if not ch or ch == b"\n":
                break
            buf += ch
            if len(buf) > 1000:
                break
        return buf.decode("utf-8", "replace").strip()

    def close(self) -> None:
        with contextlib.suppress(OSError):
            os.close(self.fd)


def _terminal() -> _Tty | None:
    """The terminal of this process, or None: ``/dev/tty`` opens, stdin and stdout are on the same terminal (not
    just any terminal: a child with its own pty as stdin/stdout does not pass), and the process is in the
    foreground (4.5, R3-16)."""
    try:
        fd = os.open("/dev/tty", os.O_RDWR | os.O_NOCTTY)
    except OSError:
        return None
    try:
        if not (os.isatty(0) and os.isatty(1)):
            raise OSError
        fg = os.tcgetpgrp(fd)
        if fg != os.getpgrp() or os.tcgetpgrp(0) != fg or os.tcgetpgrp(1) != fg:
            raise OSError
        if os.ttyname(0) != os.ttyname(1):
            raise OSError
        return _Tty(fd)
    except OSError:
        with contextlib.suppress(OSError):
            os.close(fd)
        return None


def _code_for(exc: ManageError) -> int:
    c = exc.code
    if c in ("not_found", "bad_request") and exc.reason in (None, "mac", "id", "nothing_to_undo", "backup_missing",
                                                            "policy_load"):
        return INVALID
    if c == "not_found":
        return INVALID
    if c == "stale":
        return STALE
    if c == "write_failed":
        return WRITE_FAILED
    if c == "busy":
        return BUSY
    if c == "too_many":
        return TOO_MANY
    return REJECTED


def _render(p) -> str:
    lines = []
    lines.append(f"Proposed change {p.id}  (widening: {'yes' if p.widening else 'no'}, "
                 f"unrated: {'yes' if p.unrated else 'no'}, confirm: {p.confirm})")
    order = {"widening": 0, "changed": 1, "narrowing": 2}
    for c in sorted(p.changes, key=lambda c: order.get(c["severity"], 3)):
        lines.append(f"  [{c['severity']}] {c['kind']} {visible(c['path'], 1_000_000)}"
                     + (f": {visible(c['old'], 1_000_000)!s}" if c.get("old") is not None else "")
                     + (f" -> {visible(c['new'], 1_000_000)!s}" if c.get("new") is not None else "")
                     + (f"  ({visible(c['note'], 1000)})" if c.get("note") else ""))
    for n in p.notes:
        lines.append("  note: " + visible({k: v for k, v in n.items()}, 1_000_000))
    return "\n".join(lines) + "\n"


def _err(text: str) -> None:
    sys.stderr.write(text.rstrip("\n") + "\n")


def _common(ap: argparse.ArgumentParser) -> None:
    ap.add_argument("--policy", default="gateway.toml")
    ap.add_argument("--manage-dir", default=None)


def _apply_change(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="mcpwarden-gate apply-change", add_help=True)
    ap.add_argument("id", nargs="?")
    ap.add_argument("--list", action="store_true")
    _common(ap)
    try:
        a = ap.parse_args(argv)
    except SystemExit as exc:
        return INVALID if exc.code else OK
    if os.name != "posix":
        _err("apply-change is not supported on this platform")
        return INVALID
    try:
        mgr = open_manage(a.policy, manage_dir=a.manage_dir, via="terminal")
    except ManageStartError as exc:
        _err(f"apply-change: {visible(exc.message, 500)} ({exc.reason})")
        return INVALID
    try:
        if a.list:
            now = time.time()
            for p in mgr.list_proposals():
                sys.stdout.write(f"{p.id}  expires in {p.expires_in_s}s  widening={'yes' if p.widening else 'no'}  "
                                 f"confirm={p.confirm}\n")
            return OK
        if not a.id:
            _err("apply-change: give the id of a proposal (or --list)")
            return INVALID
        try:
            p = mgr.get_proposal(a.id)
        except ManageError as exc:
            _err(f"apply-change: proposal not usable ({exc.code}{': ' + exc.reason if exc.reason else ''})")
            return _code_for(exc)
        tty = _terminal()
        if tty is None:
            _err("apply-change needs a terminal: stdin and stdout must be the terminal this process is running in")
            return NO_TTY
        try:
            tty.write(_render(p))
            tty.write("Apply this change? [y/N] ")
            answer = tty.readline()
        finally:
            tty.close()
        if answer.lower() not in ("y", "yes"):
            _err("apply-change: not applied")
            return DECLINED
        try:
            res = mgr.apply(p.id, p.display_sha256)
        except ManageError as exc:
            _err(f"apply-change: {exc.code}{': ' + exc.reason if exc.reason else ''}")
            return _code_for(exc)
        if res.log == "pending":
            _err("apply-change: applied; the log line is pending (it is written at the next start)")
        else:
            _err(f"apply-change: applied, new sha256 {res.new_sha256[:12]}")
        return OK
    finally:
        mgr.close()


def _manage_log(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="mcpwarden-gate manage-log", add_help=True)
    ap.add_argument("--verify", action="store_true")
    ap.add_argument("--repair", action="store_true")
    ap.add_argument("--new-key", action="store_true")
    _common(ap)
    try:
        a = ap.parse_args(argv)
    except SystemExit as exc:
        return INVALID if exc.code else OK
    if os.name != "posix":
        _err("manage-log is not supported on this platform")
        return INVALID
    if a.verify == a.repair:
        _err("manage-log: give exactly one of --verify and --repair")
        return INVALID
    from .manage import Manager as M
    try:
        if a.verify:
            return _verify(a)
        tty = _terminal()
        mgr = M(a.policy, manage_dir=a.manage_dir, via="terminal", _repair=True)
    except ManageStartError as exc:
        _err(f"manage-log: {visible(exc.message, 500)} ({exc.reason})")
        return INVALID
    try:
        if tty is None:
            _err("manage-log --repair needs a terminal")
            return NO_TTY

        def confirm() -> bool:
            tty.write("The log chain is broken. Archive it and start a new chain"
                      + (" with a NEW key" if a.new_key else "") + "? [y/N] ")
            return tty.readline().lower() in ("y", "yes")

        try:
            mgr.repair_log(new_key=a.new_key, confirm=confirm)
        except ManageError as exc:
            _err(f"manage-log: {exc.code}{': ' + exc.reason if exc.reason else ''}")
            if exc.reason == "declined":
                return DECLINED
            if exc.code == "busy":
                return BUSY
            if exc.code == "write_failed":
                return WRITE_FAILED
            return INVALID
        _err("manage-log: repaired")
        return OK
    finally:
        if tty is not None:
            tty.close()
        mgr.close()


def _verify(a) -> int:
    """Read only: never creates the key or the directory."""
    from .manage import _real, _sha
    from . import manage_log as ML
    from pathlib import Path
    pol = Path(os.path.abspath(a.policy))
    if a.manage_dir is not None:
        d = os.path.normpath(a.manage_dir)
        if not os.path.isabs(d) or not os.path.isdir(d):
            _err("manage-log: the manage directory does not exist")
            return INVALID
    else:
        base = os.environ.get("XDG_STATE_HOME", "")
        if not (base and os.path.isabs(base)):
            base = os.path.join(os.path.expanduser("~"), ".local", "state")
        d = os.path.join(os.path.realpath(base), "mcpwarden-gate", "manage", _sha(_real(pol).encode())[:12])
        if not os.path.isdir(d):
            _err("manage-log: no manage directory for this policy")
            return INVALID
    try:
        dfd = os.open(d, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError:
        _err("manage-log: cannot open the manage directory")
        return INVALID
    try:
        try:
            kfd = os.open("manage.key", os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dfd)
            try:
                key = os.read(kfd, 64)
            finally:
                os.close(kfd)
        except OSError:
            _err("manage-log: manage.key is missing")
            return INVALID
        if len(key) != 32:
            _err("manage-log: manage.key has the wrong size")
            return INVALID
        rd = ML.read_log(dfd, key)
        if not rd.valid:
            _err(f"manage-log: the chain is broken at line {(rd.bad_index or 0) + 1} ({rd.reason})")
            return DECLINED
        if rd.torn_tail:
            _err("manage-log: the last line is incomplete; it is repaired at the next apply")
        sys.stdout.write(f"manage-log: chain valid, {len(rd.entries)} lines\n")
        return OK
    finally:
        os.close(dfd)


def main(argv: list[str]) -> int:
    """Return the exit code (4.5). ``argv[0]`` is ``apply-change`` or ``manage-log``."""
    if not argv:
        _err("usage: mcpwarden-gate apply-change <id> | manage-log --verify|--repair")
        return INVALID
    if os.name != "posix":
        _err(f"{argv[0]} is not supported on Windows")
        return INVALID
    if argv[0] == "apply-change":
        return _apply_change(argv[1:])
    if argv[0] == "manage-log":
        return _manage_log(argv[1:])
    _err("usage: mcpwarden-gate apply-change <id> | manage-log --verify|--repair")
    return INVALID
