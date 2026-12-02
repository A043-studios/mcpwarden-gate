"""Settings page, library part (docs/SPEC-manage.md, stage M2a, public interface in section 10.3).

No HTTP and no user interface: a ``Manager`` proposes typed changes to the policy file, shows them as the
difference the gateway itself computes (``policydiff``), and applies them after confirmation, with a backup,
an undo, a two-phase hash-chained log and escalation. See the spec for the reasons; the section numbers in the
comments point there.
"""
from __future__ import annotations

import base64
import contextlib
import errno
try:
    import fcntl
except ImportError:                      # Windows: the settings page is refused at the start (_require_posix)
    fcntl = None                         # type: ignore[assignment]
import hashlib
import hmac
import json
import os
import re
import secrets
import shlex
import signal
import stat
import sys
import threading
import time
try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib  # type: ignore[no-redef]
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional, TextIO

from . import manage_grammar as G
from . import manage_log as ML
from . import manage_model as MM
from . import manage_oracle as MO
from . import policydiff as PD
from .audit import audit_name
from .config import Policy
from .logmodel import visible
from .manage_lexer import lex
from .manage_types import (HOOKS, ApplyResult, EditResult, Editor, Escalation, LogStatus, ManageError,
                           ManageStartError, Model, Proposal)

# the public classes live here, whatever module defines them
for _cls in (ManageError, ManageStartError, Proposal, ApplyResult, Escalation, LogStatus, EditResult):
    _cls.__module__ = __name__

__all__ = ["ManageStartError", "ManageError", "Proposal", "ApplyResult", "Escalation", "LogStatus", "EditResult",
           "Editor", "Model", "HOOKS", "resolve_manage_dir", "open_manage", "display_sha256", "canonical", "Manager"]

LOCK_TIMEOUT_S = 10.0
MAX_POLICY_BYTES = 256 * 1024
PROPOSAL_TTL_S = 900
MAX_PROPOSAL_FILE = 400 * 1024
MAX_OPEN_PROPOSALS = 50
MAX_USED_FILES = 200
MAX_USED_BYTES = 40 * 1024 * 1024
BACKUPS_KEEP = 50
BACKUPS_WIDENING_DAYS = 30
BACKUPS_MAX_FILES = 300
BACKUPS_MAX_BYTES = 64 * 1024 * 1024
TEMP_MAX_AGE_S = 600
ORPHAN_MAX_AGE_S = 3600
DISPLAY_FAIL_LIMIT = 5
DISPLAY_FAIL_WINDOW_S = 60
MAX_OPS = 20
MAX_OPS_BYTES = 16 * 1024
LOG_CHANGES_MAX = 100
MESSAGE_MAX = 200
ID_RE = re.compile(r"[0-9a-f]{32}")
BACKUP_RE = re.compile(r"(\d{10,17})-(\d{1,2})-([0-9a-f]{12})\.toml")
CHANNEL = "mcpwarden-gate/manage/proposal/v1"

ENABLED_OPS = {"allow_tool": {"profile", "tool"}, "disallow_tool": {"profile", "tool"}, "add_egress": {"domain"},
               "remove_egress": {"domain"}, "remove_server": {"server"}}
LATER_OPS = {"set_limits": {"max_calls", "max_calls_per_tool", "approval_timeout"}, "set_approval": {"mode"},
             "set_tool_policy": {"tool", "effect", "labels", "recipient_args", "path_args", "owner_reply_ok"},
             "add_server": {"scan_ref"}, "lock_server": {"server", "probe_id"}}


def canonical(obj) -> bytes:
    """4.2: UTF-8 (ASCII) of ``json.dumps(obj, ensure_ascii=True, sort_keys=True, separators=(",", ":"))``."""
    return ML.canonical(obj)


def display_sha256(base_sha256: str, new_sha256: str, changes: list[dict], notes: list[dict]) -> str:
    """4.2: SHA-256 over what the person is shown."""
    return hashlib.sha256(canonical({"v": 1, "base_sha256": base_sha256, "new_sha256": new_sha256,
                                     "changes": changes, "notes": notes})).hexdigest()


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _hook(name: str) -> None:
    fn = HOOKS.get(name)
    if fn is not None:
        fn()


def _require_posix() -> None:
    if os.name != "posix" or not hasattr(os, "geteuid") or not hasattr(os, "O_NOFOLLOW"):
        raise ManageStartError("windows", "the settings page is not supported on Windows (it needs flock, "
                                          "O_NOFOLLOW and dir_fd)")


def _under(path: str, base: str) -> bool:
    return path == base or path.startswith(base.rstrip(os.sep) + os.sep)


def _real(p) -> str:
    return os.path.realpath(os.fspath(p))


# --------------------------------------------------------------------------------------------- manage_dir
def _default_base(environ) -> str:
    env = os.environ if environ is None else environ
    base = env.get("XDG_STATE_HOME", "")
    if not (base and os.path.isabs(base)):
        home = env.get("HOME") or os.path.expanduser("~")
        if not home or home == "~" or not os.path.isabs(home):
            raise ManageStartError("not_absolute", "cannot find the default manage directory: pass --manage-dir "
                                                   "or set HOME / XDG_STATE_HOME")
        base = os.path.join(home, ".local", "state")
    return base


def resolve_manage_dir(policy_path, manage_dir=None, *, state_dir=None, scan_root=None,
                       cwd=None, environ=None) -> Path:
    """1.2 points 1 to 4: the directory for key, proposals, backups and log. Created empty (0700) if missing."""
    _require_posix()
    policy_real = _real(policy_path)
    explicit = manage_dir is not None
    if explicit:
        md = os.fspath(manage_dir)
        if not os.path.isabs(md):
            raise ManageStartError("not_absolute", "--manage-dir must be an absolute path")
        target = os.path.normpath(md)
        if _real(target) != target:
            raise ManageStartError("symlink", "no part of --manage-dir may be a symbolic link: give the real path")
    else:
        base_real = _real(_default_base(environ))
        target = os.path.join(base_real, "mcpwarden-gate", "manage", _sha(policy_real.encode())[:12])
    try:
        pol = Policy.load(policy_real)
    except Exception:
        raise ManageStartError("policy_load", "the policy does not load: fix it first") from None
    bases = [("the directory of the policy file", os.path.dirname(policy_real)),
             ("the root directory of the policy", str(pol.base_dir))]
    try:
        bases.append(("the state directory of the policy", str(pol.resolved_state_dir())))
    except Exception:
        pass
    if state_dir is not None:
        bases.append(("--state-dir", os.fspath(state_dir)))
    bases.append(("the working directory", os.fspath(cwd) if cwd is not None else os.getcwd()))
    if scan_root is not None:
        bases.append(("--scan-root", os.fspath(scan_root)))
    if pol.audit_log is not None:
        bases.append(("the directory of the audit log",
                      str(pol.audit_log) if pol.audit_log_dir else str(Path(pol.audit_log).parent)))
    t_real = _real(target)
    for label, base in bases:
        b = _real(base)
        if _under(t_real, b) or _under(b, t_real):
            raise ManageStartError("location", f"the manage directory must not be inside or above {label}: start from "
                                               "another working directory or set --manage-dir")
    if not explicit:
        # below the base only real directories (the base itself may be a link: stow, Nix, chezmoi)
        rel = os.path.relpath(target, base_real).split(os.sep)
        cur = base_real
        for part in rel:
            cur = os.path.join(cur, part)
            if os.path.islink(cur):
                raise ManageStartError("symlink", "a symbolic link below the state directory: remove it or use --manage-dir")
    # create what is missing, 0700
    path = Path(target)
    missing = []
    cur = target
    while not os.path.lexists(cur):
        missing.append(cur)
        cur = os.path.dirname(cur)
    for p in reversed(missing):
        try:
            os.mkdir(p, 0o700)
            os.chmod(p, 0o700)
        except FileExistsError:
            pass
        except OSError as exc:
            raise ManageStartError("mode", f"cannot create the manage directory: {exc.strerror}") from None
    try:
        st = os.lstat(target)
    except OSError:
        raise ManageStartError("mode", "cannot read the manage directory") from None
    if not stat.S_ISDIR(st.st_mode) or stat.S_ISLNK(st.st_mode):
        raise ManageStartError("symlink", "the manage directory is not a real directory")
    if st.st_uid != os.geteuid():
        raise ManageStartError("owner", "the manage directory belongs to someone else")
    if stat.S_IMODE(st.st_mode) != 0o700:
        raise ManageStartError("mode", "the manage directory must have mode 0700 (chmod 700), or use a named Docker "
                                       "volume for it where the file system cannot set modes")
    return path


# --------------------------------------------------------------------------------------------- mountinfo
def _unescape_mount(s: str) -> str:
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), s)


def _mountpoints(text: str) -> set[str]:
    out = set()
    for line in text.splitlines():
        parts = line.split(" ")
        if len(parts) > 4:
            out.add(_unescape_mount(parts[4]))
    return out


def _is_mountpoint(path: str, text: str | None = None) -> bool:
    if text is None:
        try:
            text = Path("/proc/self/mountinfo").read_text(encoding="utf-8", errors="replace")
        except OSError:
            return False
    return path in _mountpoints(text)


# --------------------------------------------------------------------------------------------- the Manager
@dataclass
class _Built:
    old: bytes
    new: bytes
    edits: list
    ops: list
    changes: list
    notes: list
    widening: bool
    unrated: bool
    side_alt: PD.Side
    side_neu: PD.Side
    raw_old: dict
    restore: dict | None
    raws: list | None = None         # per change: the element of a set change, unescaped (the log cuts it by audit_name)


def _l2_timeout() -> float:
    return LOCK_TIMEOUT_S


class _Pending:
    """Signals that arrive while a change is being applied are kept and delivered afterwards (4.4)."""
    flag = False
    signums: list[int] = []


class Manager:
    """One open settings session on one policy file (create it with ``open_manage``)."""

    manage_dir: Path
    policy_sha256: str           # fresh from the file (a property)

    # ------------------------------------------------------------------ start
    def __init__(self, policy_path, *, manage_dir=None, state_dir=None, inbox: bool = False, via: str = "ui",
                 clock: Callable[[], float] = time.time, editor: Editor | None = None, model: Model | None = None,
                 stderr: TextIO | None = None, _repair: bool = False):
        _require_posix()
        from .manage_edit import edit as default_edit
        self.via = via
        self.clock = clock
        self.editor: Editor = editor or default_edit
        self.model: Model = model or MM.apply_ops_model
        self._stderr = stderr
        self._explicit_dir = manage_dir is not None
        self._policy_arg = os.fspath(policy_path)
        self._closed = False
        self._l1 = threading.Lock()
        self._bad_lock = threading.Lock()
        self._bad_display: dict[str, list[float]] = {}
        self._bad_until: dict[str, float] = {}
        self._own_seqs: set[int] = set()
        self._seen_seq = 0                      # lines up to this seq were seen (4.5: foreign widening lines are reported)
        self.created_key = False
        self._fds: list[int] = []
        self.mfd = self.pdirfd = self.propfd = self.usedfd = self.bakfd = -1
        self.key = b""
        p = Path(os.path.abspath(os.fspath(policy_path)))
        self.policy_name = p.name
        try:
            self._start(p, manage_dir, state_dir, inbox, _repair)
        except BaseException:
            self._close_fds()
            raise

    def _start(self, p: Path, manage_dir, state_dir, inbox: bool, repair: bool) -> None:
        self._check_policy_start(p)
        self.policy_dirpath = _real(p.parent)
        self.policy_path = Path(self.policy_dirpath) / self.policy_name
        self.policy_path_sha = _sha(str(self.policy_path).encode())
        data = self._read_policy_start()
        try:
            pol = Policy.from_bytes(self.policy_path, data)
        except Exception:
            raise ManageStartError("policy_load", "the policy does not load: fix it first") from None
        if inbox and pol.state_dir is None:
            raise ManageStartError("state_dir_required", "--manage together with --inbox needs an explicit state_dir "
                                                         "in the policy (the default moves with every change)")
        self.inbox = inbox
        self.state_dir_arg = state_dir
        if sys.platform.startswith("linux") and _is_mountpoint(str(self.policy_path)):
            raise ManageStartError("mountpoint", "the policy file is a mount point (a single-file mount): mount its "
                                                 "directory instead, a file mount cannot be replaced")
        mdir = resolve_manage_dir(self.policy_path, manage_dir, state_dir=state_dir)
        self.manage_dir = mdir
        self.mfd = self._open_dir(str(mdir))
        st = os.fstat(self.mfd)
        if st.st_uid != os.geteuid():
            raise ManageStartError("owner", "the manage directory belongs to someone else")
        if stat.S_IMODE(st.st_mode) != 0o700:
            raise ManageStartError("mode", "the manage directory must have mode 0700")
        if not repair:
            self._load_or_create_key()
        else:
            try:
                self.key = self._read_key()
            except ManageStartError:
                self.key = b""
        self.propfd = self._subdir("proposals")
        self.usedfd = self._subdir("used", parent=self.propfd)
        self.bakfd = self._subdir("backups")
        if not repair:
            self._start_routine()
            with contextlib.suppress(Exception):
                self._seen_seq = self._read_log().seq              # what is there at the start counts as seen

    def _open_dir(self, path: str, dir_fd: int | None = None) -> int:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0),
                     dir_fd=dir_fd)
        self._fds.append(fd)
        return fd

    def _subdir(self, name: str, parent: int | None = None) -> int:
        pfd = self.mfd if parent is None else parent
        try:
            os.mkdir(name, 0o700, dir_fd=pfd)
        except FileExistsError:
            pass
        fd = self._open_dir(name, pfd)
        st = os.fstat(fd)
        if st.st_uid != os.geteuid() or not stat.S_ISDIR(st.st_mode):
            raise ManageStartError("owner", f"{name}/ in the manage directory belongs to someone else")
        return fd

    def _close_fds(self) -> None:
        for fd in self._fds:
            with contextlib.suppress(OSError):
                os.close(fd)
        self._fds = []

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            self._close_fds()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    # ------------------------------------------------------------------ the policy file (1.3)
    def _check_policy_start(self, p: Path) -> None:
        try:
            st = os.lstat(p)
        except OSError:
            raise ManageStartError("policy_not_regular", "the policy file cannot be read") from None
        if not stat.S_ISREG(st.st_mode):
            raise ManageStartError("policy_not_regular", "the policy must be a regular file, not a link or a device")
        if st.st_uid != os.geteuid():
            raise ManageStartError("policy_owner", "the policy file belongs to someone else")
        if st.st_nlink != 1:
            raise ManageStartError("policy_nlink", "the policy file has more than one hard link")
        if st.st_size > MAX_POLICY_BYTES:
            raise ManageStartError("policy_size", "the policy is larger than 256 KB: edit it by hand")
        if st.st_mode & 0o200 == 0:
            raise ManageStartError("policy_read_only", "the policy file is write-protected (chmod u+w to allow changes)")

    def _read_policy_start(self) -> bytes:
        pdirfd = os.open(self.policy_dirpath, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0))
        self._fds.append(pdirfd)
        self.pdirfd = pdirfd
        st = os.fstat(pdirfd)
        self.policy_dir_id = (st.st_dev, st.st_ino)
        data, _ = self._read_policy(strict_start=True)
        return data

    def _read_policy(self, strict_start: bool = False) -> tuple[bytes, os.stat_result]:
        """Read the policy through the directory descriptor (A3). Raises ``write_failed`` (``ManageStartError`` at the
        start)."""
        def fail(reason: str, msg: str = ""):
            if strict_start:
                raise ManageStartError(reason, msg or reason)
            raise ManageError("write_failed", reason)

        try:
            cur = os.lstat(self.policy_dirpath)
        except OSError:
            fail("path_changed")
        if (cur.st_dev, cur.st_ino) != self.policy_dir_id:
            fail("path_changed")
        try:
            fd = os.open(self.policy_name, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0), dir_fd=self.pdirfd)
        except OSError as exc:
            fail("path_changed" if exc.errno in (errno.ELOOP, errno.ENOENT) else "policy_not_regular")
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                fail("policy_not_regular")
            if st.st_uid != os.geteuid():
                fail("policy_owner")
            if st.st_nlink != 1:
                fail("policy_nlink")
            if st.st_size > MAX_POLICY_BYTES:
                fail("policy_size")
            if st.st_mode & 0o200 == 0:
                fail("policy_read_only")
            chunks = []
            total = 0
            while True:
                c = os.read(fd, 1 << 16)
                if not c:
                    break
                total += len(c)
                if total > MAX_POLICY_BYTES:
                    fail("policy_size")
                chunks.append(c)
            return b"".join(chunks), st
        finally:
            os.close(fd)

    @property
    def policy_sha256(self) -> str:
        try:
            data = self._peek_policy()
        except Exception:
            return ""
        return _sha(data)

    def _peek_policy(self) -> bytes:
        fd = os.open(self.policy_name, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0), dir_fd=self.pdirfd)
        try:
            return os.read(fd, MAX_POLICY_BYTES + 1)
        finally:
            os.close(fd)

    # ------------------------------------------------------------------ the key (1.2)
    def _read_key(self) -> bytes:
        deadline = time.monotonic() + 1.0
        while True:
            try:
                fd = os.open("manage.key", os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0), dir_fd=self.mfd)
            except FileNotFoundError:
                raise ManageStartError("key_missing", "manage.key is missing: restore it, or run "
                                                      "`mcpwarden-gate manage-log --repair --new-key`") from None
            except OSError as exc:
                raise ManageStartError("symlink", "manage.key must be a regular file, not a link") from None
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    raise ManageStartError("symlink", "manage.key must be a regular file")
                if st.st_uid != os.geteuid():
                    raise ManageStartError("owner", "manage.key belongs to someone else")
                if stat.S_IMODE(st.st_mode) != 0o600:
                    raise ManageStartError("mode", "manage.key must have mode 0600")
                if st.st_nlink == 2 and time.monotonic() < deadline:
                    pass                                          # the short window between link and unlink
                elif st.st_nlink != 1:
                    raise ManageStartError("symlink", "manage.key has more than one hard link")
                elif st.st_size != 32:
                    raise ManageStartError("key_size", "manage.key must be exactly 32 bytes")
                else:
                    data = os.read(fd, 64)
                    if len(data) != 32:
                        raise ManageStartError("key_size", "manage.key must be exactly 32 bytes")
                    return data
            finally:
                os.close(fd)
            time.sleep(0.02)

    def _key_exists(self) -> bool:
        try:
            os.stat("manage.key", dir_fd=self.mfd, follow_symlinks=False)
            return True
        except FileNotFoundError:
            return False

    def _dir_has_content(self) -> bool:
        names = os.listdir(self.mfd)
        return any(n in ("manage-log.jsonl", "proposals", "backups") for n in names)

    def _load_or_create_key(self) -> None:
        self.created_key = False
        if not self._key_exists():
            if self._dir_has_content() and not self._key_exists():
                raise ManageStartError("key_missing", "manage.key is missing but the manage directory holds data: "
                                                      "run `mcpwarden-gate manage-log --repair --new-key`")
            self.created_key = self._create_key()
        self.key = self._read_key()

    def _create_key(self) -> bool:
        """Publish a new key; True if this process won (False: another starter was first)."""
        tmp = f".manage.key.{secrets.token_hex(8)}.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0), 0o600,
                     dir_fd=self.mfd)
        try:
            os.write(fd, secrets.token_bytes(32))
            os.fsync(fd)
        finally:
            os.close(fd)
        try:
            try:
                _hook("K1")
                os.link(tmp, "manage.key", src_dir_fd=self.mfd, dst_dir_fd=self.mfd)
            except FileExistsError:
                return False                                        # someone else was first: read theirs
            except OSError:
                raise ManageStartError("key_missing", "cannot publish manage.key with a hard link on this file "
                                                      "system; use a directory on a normal file system") from None
            with contextlib.suppress(OSError):
                os.fsync(self.mfd)
            return True
        finally:
            with contextlib.suppress(OSError):
                os.unlink(tmp, dir_fd=self.mfd)

    # ------------------------------------------------------------------ locks
    @contextlib.contextmanager
    def _locks(self):
        """L1 (threads of this process), then L2 (``apply.lock``, between processes); both with a time limit."""
        if not self._l1.acquire(timeout=LOCK_TIMEOUT_S):
            raise ManageError("busy")
        fd = -1
        try:
            fd = os.open("apply.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0), 0o600,
                         dir_fd=self.mfd)
            deadline = time.monotonic() + LOCK_TIMEOUT_S
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except OSError as exc:
                    if exc.errno not in (errno.EWOULDBLOCK, errno.EAGAIN, errno.EACCES):
                        raise ManageError("write_failed", "lock_failed") from None
                    if time.monotonic() > deadline:
                        raise ManageError("busy") from None
                    time.sleep(0.02)
            yield
        finally:
            if fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(fd)
            self._l1.release()

    # ------------------------------------------------------------------ the log
    def _now(self) -> int:
        return int(self.clock())

    def _read_log(self) -> ML.LogRead:
        return ML.read_log(self.mfd, self.key or None)

    def _log(self, rd: ML.LogRead, fields: dict) -> dict:
        rec, _ = ML.append(self.mfd, self.key, rd, fields, self._now())
        self._own_seqs.add(rec["seq"])
        return rec

    def _repair_tail(self, rd: ML.LogRead) -> None:
        """A last line without a line end (a killed write): the rest goes to ``manage-log.torn-*``, the log is cut
        back, a ``log_repaired`` line is written (5, Reparatur 1)."""
        if not rd.torn_tail or not rd.valid:
            return
        name = f"manage-log.torn-{int(self.clock() * 1000)}"
        n = len(rd.torn_bytes)
        k = 0
        while True:
            try:
                ML.cut_torn_tail(self.mfd, rd, name if k == 0 else f"{name}-{k}")
                break
            except FileExistsError:
                k += 1
                if k > 99:
                    raise ManageError("write_failed", "log_broken") from None
        self._log(rd, {"event": "log_repaired", "torn_bytes": n, "torn_file": name if k == 0 else f"{name}-{k}"})

    def _check_chain(self, rd: ML.LogRead) -> None:
        if not rd.valid:
            raise ManageError("write_failed", "log_broken")

    def _announce_foreign(self, rd: ML.LogRead) -> None:
        """4.5: report every widening ``policy_changed`` line this process did not write (the CLI, another dashboard
        on the same ``manage_dir``). Only the dashboard (``via="ui"``) does; the line goes to ``stderr``."""
        if self.via != "ui":
            return
        try:
            for rec in rd.entries:
                if rec["seq"] <= self._seen_seq:
                    continue
                if (rec["event"] == "policy_changed" and rec.get("widening") and rec["seq"] not in self._own_seqs):
                    self._say_foreign(rec)
            if rd.seq > self._seen_seq:
                self._seen_seq = rd.seq
        except Exception:
            pass                                           # a message never fails the caller

    def _say_foreign(self, rec: dict) -> None:
        wide = [c for c in rec.get("changes", []) if c.get("severity") == "widening"]
        items = "; ".join(self._item(c) for c in wide[:8]) or "?"
        if len(wide) > 8:
            items += f"; +{len(wide) - 8} more"
        line = (f"mcpwarden-ui: POLICY WIDENED via {rec.get('via', '?')} (seen in log): {items}; "
                f"new sha256 {str(rec.get('new_sha256', ''))[:12]}")
        out = self._stderr if self._stderr is not None else sys.stderr
        out.write(line[:MESSAGE_MAX + 40] + "\n")
        out.flush()

    def verify_log(self) -> LogStatus:
        rd = self._read_log()
        if not self.key:
            return LogStatus(False, len(rd.entries), rd.torn_tail, "no_key")
        return LogStatus(rd.valid, len(rd.entries), rd.torn_tail, rd.reason)

    # ------------------------------------------------------------------ start routine (5)
    def _start_routine(self) -> None:
        """Reconcile the log with the policy, repair a torn last line, note a foreign change, tidy up."""
        try:
            if not self.created_key:
                self._wait_for_first_log()
            with self._locks():
                data = self._peek_policy()
                rd = self._read_log()
                if rd.valid:
                    self._repair_tail(rd)
                    self._reconcile(rd, data)
                    self._observe(rd, data)
                self._cleanup(rd)
        except (ManageError, OSError):
            pass                                    # busy: the next apply does it; a broken chain shows in verify_log

    def _wait_for_first_log(self) -> ML.LogRead:
        """Another starter may have just created the key and not yet written its first line: wait a moment."""
        rd = self._read_log()
        if rd.exists or self.created_key:
            return rd
        try:
            age = time.time() - os.stat("manage.key", dir_fd=self.mfd).st_mtime
        except OSError:
            return rd
        if age > 5 or os.listdir(self.propfd) or os.listdir(self.bakfd):
            return rd
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline and not rd.exists:
            time.sleep(0.05)
            rd = self._read_log()
        return rd

    def _known_hash(self, rd: ML.LogRead) -> str | None:
        for rec in reversed(rd.entries):
            if rec["event"] == "policy_changed":
                return rec.get("new_sha256")
            if rec["event"] == "policy_observed":
                return rec.get("sha256")
        return None

    def _observe(self, rd: ML.LogRead, data: bytes) -> None:
        cur = _sha(data)
        if not rd.entries:
            if rd.exists and rd.entries == [] and not self.created_key:
                pass
            if self.created_key:
                self._log(rd, {"event": "policy_observed", "sha256": cur, "expected": True, "first_run": True})
            else:
                self._log(rd, {"event": "policy_observed", "sha256": cur, "expected": False, "log_missing": True})
            return
        known = self._known_hash(rd)
        if known is not None and known != cur:
            self._log(rd, {"event": "policy_observed", "sha256": cur, "expected": False, "last_new_sha256": known})

    def _open_intent(self, rd: ML.LogRead) -> dict | None:
        """The last ``policy_change_intent`` line that no ``policy_changed`` / ``policy_change_aborted`` answers."""
        for i in range(len(rd.entries) - 1, -1, -1):
            rec = rd.entries[i]
            if rec["event"] == "policy_change_intent":
                for later in rd.entries[i + 1:]:
                    if later["event"] == "policy_changed" and later.get("backup") == rec.get("backup"):
                        return None
                    if later["event"] == "policy_change_aborted" and later.get("intent_seq") == rec["seq"]:
                        return None
                return rec
        return None

    def _reconcile(self, rd: ML.LogRead, data: bytes) -> None:
        """5 Abgleich: an ``intent`` without an answer is settled by the hash of the policy."""
        intent = self._open_intent(rd)
        if intent is None:
            return
        cur = _sha(data)
        if cur == intent.get("new_sha256"):
            f = {k: intent[k] for k in ("kind", "confirm", "confirm_reason", "widening", "unrated", "changes",
                                        "changes_truncated", "ops", "backup", "evicted", "base_sha256", "new_sha256")
                 if k in intent}
            f.update({"event": "policy_changed", "via": "startup", "late": True, "dir_fsync": None})
            self._log(rd, f)
        elif cur == intent.get("base_sha256"):
            self._log(rd, {"event": "policy_change_aborted", "reason": "not_replaced", "intent_seq": intent["seq"]})
        else:
            self._log(rd, {"event": "policy_change_aborted", "reason": "not_replaced", "intent_seq": intent["seq"]})
            self._log(rd, {"event": "policy_observed", "sha256": cur, "expected": False,
                           "last_new_sha256": intent.get("new_sha256")})

    # ------------------------------------------------------------------ tidying up (4.4)
    def _cleanup(self, rd: ML.LogRead) -> None:
        now = self.clock()
        self._cleanup_temp(now)
        if rd.valid:                       # on a broken chain the lines that name backups are not known: keep them all
            self._cleanup_backups(rd, now)
        with contextlib.suppress(Exception):
            self._sweep_used(now)

    def _cleanup_temp(self, now: float) -> None:
        pat = re.compile(r"\." + re.escape(self.policy_name) + r"\.mwg-[0-9a-f]{16}\.tmp")
        try:
            names = os.listdir(self.pdirfd)
        except OSError:
            return
        for n in names:
            if not pat.fullmatch(n):
                continue
            try:
                st = os.stat(n, dir_fd=self.pdirfd, follow_symlinks=False)
            except OSError:
                continue
            if stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid() and now - st.st_mtime > TEMP_MAX_AGE_S:
                with contextlib.suppress(OSError):
                    os.unlink(n, dir_fd=self.pdirfd)

    def _backup_names(self) -> list[tuple[int, str]]:
        """(time in ms from the name, name), oldest first; equal times by the file time (a fixed clock in tests)."""
        out = []
        for n in os.listdir(self.bakfd):
            m = BACKUP_RE.fullmatch(n)
            if m:
                try:
                    mt = os.stat(n, dir_fd=self.bakfd, follow_symlinks=False).st_mtime_ns
                except OSError:
                    continue
                out.append((int(m.group(1)), mt, n))
        out.sort()
        return [(ms, n) for ms, _, n in out]

    def _referenced_backups(self, rd: ML.LogRead) -> tuple[set[str], set[str]]:
        """(every backup a log line names, those named by a widening line)."""
        every, wide = set(), set()
        for rec in rd.entries:
            if rec["event"] in ("policy_change_intent", "policy_changed") and rec.get("backup"):
                every.add(rec["backup"])
                if rec.get("widening"):
                    wide.add(rec["backup"])
        return every, wide

    def _last_changed_backup(self, rd: ML.LogRead) -> str | None:
        for rec in reversed(rd.entries):
            if rec["event"] == "policy_changed":
                return rec.get("backup")
        return None

    def _backup_age(self, name: str, ms: int, now: float) -> float:
        """Age in seconds by the file time (as for temp files, 4.4); the time in the name when the file is gone."""
        try:
            return now - os.stat(name, dir_fd=self.bakfd, follow_symlinks=False).st_mtime
        except OSError:
            return now - ms / 1000.0

    def _cleanup_backups(self, rd: ML.LogRead, now: float) -> None:
        every, wide = self._referenced_backups(rd)
        names = self._backup_names()
        reset_ts = next((int(r.get("ts", 0)) for r in rd.entries if r["event"] == "log_reset"), None)
        if reset_ts is not None:            # backups from before a repair belong to the archived log: kept like widening ones
            for ms, n in names:
                if ms < reset_ts * 1000 and n not in every:
                    every.add(n)
                    wide.add(n)
        protect = {self._last_changed_backup(rd)}
        keep = {n for _, n in names[-BACKUPS_KEEP:]}
        for ms, n in names:
            if n in protect:
                continue
            if n not in every:
                drop = self._backup_age(n, ms, now) > ORPHAN_MAX_AGE_S      # an orphan: kept for an hour, whatever its rank
            elif n in keep:
                continue
            elif n in wide:
                drop = self._backup_age(n, ms, now) > BACKUPS_WIDENING_DAYS * 86400
            else:
                drop = True
            if drop:
                with contextlib.suppress(OSError):
                    os.unlink(n, dir_fd=self.bakfd)

    def _used_files(self) -> list[tuple[float, str, int]]:
        """(expiry, name, size) of the files in ``used/``."""
        out = []
        for n in os.listdir(self.usedfd):
            if not n.endswith(".prop.json"):
                continue
            try:
                st = os.stat(n, dir_fd=self.usedfd, follow_symlinks=False)
            except OSError:
                continue
            exp = self._expiry_of(self.usedfd, n, st)
            out.append((exp, n, st.st_size))
        return sorted(out)

    def _expiry_of(self, dirfd: int, name: str, st) -> float:
        try:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dirfd)
            try:
                rec = json.loads(os.read(fd, MAX_PROPOSAL_FILE + 1).decode("utf-8"))
            finally:
                os.close(fd)
            exp = rec.get("expires_ts")
            if isinstance(exp, int) and not isinstance(exp, bool):
                return float(exp)
        except Exception:
            pass
        return st.st_mtime + PROPOSAL_TTL_S

    def _sweep_used(self, now: float) -> None:
        for exp, n, _ in self._used_files():
            if exp + 3600 < now:
                with contextlib.suppress(OSError):
                    os.unlink(n, dir_fd=self.usedfd)

    # ------------------------------------------------------------------ operations: schema, grammar, state (2)
    def _validate_ops(self, ops, raw: dict, policy: Policy) -> list[dict]:
        if not isinstance(ops, list):
            raise ManageError("bad_request", "schema")
        if not ops:
            raise ManageError("bad_request", "empty_diff")
        if len(ops) > MAX_OPS:
            raise ManageError("bad_request", "schema")
        try:
            if len(json.dumps(ops)) > MAX_OPS_BYTES:
                raise ManageError("too_large")
        except (TypeError, ValueError):
            raise ManageError("bad_request", "schema") from None
        norm: list[dict] = []
        for op in ops:
            if not isinstance(op, dict) or not isinstance(op.get("op"), str):
                raise ManageError("bad_request", "schema")
            name = op["op"]
            if name == "restore":
                raise ManageError("not_allowed", "not_enabled")
            if name in ENABLED_OPS:
                allowed = ENABLED_OPS[name]
            elif name in LATER_OPS:
                allowed = LATER_OPS[name]
            else:
                raise ManageError("not_allowed", "unknown_op")
            extra = set(op) - {"op"}
            if extra - allowed:
                raise ManageError("bad_request", "schema")
            if name in LATER_OPS:
                raise ManageError("not_allowed", "not_enabled")
            if extra != allowed:
                raise ManageError("bad_request", "schema")
            for k in allowed:
                if not isinstance(op[k], str):
                    raise ManageError("bad_request", "schema")
            if name in ("allow_tool", "disallow_tool"):
                G.check_name(op["profile"])
                G.split_tool(op["tool"])
            elif name == "add_egress":
                G.check_domain(op["domain"])
            elif name == "remove_egress":
                if not 1 <= len(op["domain"]) <= 10_000:
                    raise ManageError("bad_request", "name_grammar")
            elif name == "remove_server":
                G.check_name(op["server"])
            norm.append(dict(op))
        # keys must be disjoint (3.4 C2, package rule)
        seen: set[tuple] = set()
        profiles = raw.get("profiles") if isinstance(raw.get("profiles"), dict) else {}
        for op in norm:
            keys: list[tuple] = []
            name = op["op"]
            if name in ("add_egress", "remove_egress"):
                keys.append(("egress", op["domain"].lower()))
            elif name in ("allow_tool", "disallow_tool"):
                keys.append(("allow", op["profile"], op["tool"]))
            elif name == "remove_server":
                s = op["server"]
                keys.append(("server", s))
                for p, tbl in profiles.items():
                    for t in (tbl.get("allow", []) if isinstance(tbl, dict) and isinstance(tbl.get("allow"), list) else []):
                        if isinstance(t, str) and t.startswith(s + "."):
                            keys.append(("allow", p, t))
            for k in keys:
                if k in seen:
                    raise ManageError("bad_request", "conflict")
            seen.update(keys)
        # ``remove_server s`` owns ("allow", *, "s.*"): every allow_tool/disallow_tool of a tool of ``s`` overlaps (2.3 No. 2)
        removed = {op["server"] for op in norm if op["op"] == "remove_server"}
        for op in norm:
            if op["op"] in ("allow_tool", "disallow_tool") and any(op["tool"].startswith(s + ".") for s in removed):
                raise ManageError("bad_request", "conflict")
        # one after the other on the intermediate state
        cur = json.loads(json.dumps(raw))
        for op in norm:
            name = op["op"]
            if name in ("allow_tool", "disallow_tool"):
                profs = cur.get("profiles") if isinstance(cur.get("profiles"), dict) else {}
                if op["profile"] not in profs:
                    raise ManageError("not_found", "profile")
                have = profs[op["profile"]].get("allow", []) if isinstance(profs[op["profile"]], dict) else []
                have = have if isinstance(have, list) else []
                if name == "allow_tool":
                    server, tool = G.split_tool(op["tool"])
                    servers = cur.get("servers") if isinstance(cur.get("servers"), dict) else {}
                    if server not in servers:
                        raise ManageError("not_found", "server")
                    self._check_in_lock(policy, server, tool)
                    if op["tool"] in have:
                        raise ManageError("bad_request", "no_effect")
                elif op["tool"] not in have:
                    raise ManageError("bad_request", "no_effect")
            elif name == "add_egress":
                gw = cur.get("gateway") if isinstance(cur.get("gateway"), dict) else {}
                have = [e.lower() for e in gw.get("egress_allow", []) if isinstance(e, str)] \
                    if isinstance(gw.get("egress_allow"), list) else []
                if op["domain"].lower() in have:
                    raise ManageError("bad_request", "no_effect")
            elif name == "remove_egress":
                gw = cur.get("gateway") if isinstance(cur.get("gateway"), dict) else {}
                have = [e.lower() for e in gw.get("egress_allow", []) if isinstance(e, str)] \
                    if isinstance(gw.get("egress_allow"), list) else []
                if op["domain"].lower() not in have:
                    raise ManageError("bad_request", "no_effect")
            elif name == "remove_server":
                servers = cur.get("servers") if isinstance(cur.get("servers"), dict) else {}
                if op["server"] not in servers:
                    raise ManageError("not_found", "server")
            cur = MM.apply_ops_model(cur, [op])
        if MM.prune_empty(cur) == MM.prune_empty(raw):
            raise ManageError("bad_request", "empty_diff")
        return norm

    def _check_in_lock(self, policy: Policy, server: str, tool: str) -> None:
        from .pinning import LockFile, LockFileError
        try:
            lock = LockFile.load(policy.lockfile)
        except (LockFileError, OSError):
            lock = None
        tools = (lock.servers.get(server, {}).get("tools") if lock is not None else None) or {}
        if tool not in tools:
            raise ManageError("bad_request", "not_in_lock")

    # ------------------------------------------------------------------ building a change (3.4, 4.2, 4.3)
    def _build(self, old: bytes, ops: list, restore: dict | None = None, restore_bytes: bytes | None = None) -> _Built:
        try:
            raw_old = tomllib.loads(old.decode("utf-8"))
            side_alt = PD.side_from_bytes(self.policy_path, old)
        except (tomllib.TOMLDecodeError, UnicodeDecodeError, RecursionError, PD.DiffError):
            if restore is None:
                lex(old)             # BOM, lone CR, bad UTF-8: "the editor refuses" (3.2), with the line, not "does not load"
            raise ManageError("bad_request", "policy_load") from None
        if restore is None:
            ops_n = self._validate_ops(ops, raw_old, side_alt.policy)
            try:
                res = self.editor(old, ops_n, self.policy_path)
            except ManageError:
                raise
            new, edits = res.text, list(res.edits)
        else:
            ops_n = [restore]
            new = restore_bytes if restore_bytes is not None else b""
            edits = [(0, len(old), new)]
        if len(new) > MAX_POLICY_BYTES:
            raise ManageError("too_large")
        self._selfcheck_c1(raw_old, new, ops_n, restore is not None)
        try:
            side_neu = PD.side_from_bytes(self.policy_path, new)
        except PD.DiffError:
            raise ManageError("bad_request", "selfcheck_c4") from None
        changes = PD.compare(side_alt, side_neu, manage=True)
        if restore is None:
            got = {(c.kind, c.path, c.severity) for c in changes}
            if got != MO.expected(raw_old, ops_n):
                raise ManageError("bad_request", "selfcheck_c2")
        self._selfcheck_c3(old, edits, new, restore is not None)
        self._selfcheck_c4(side_alt.policy, side_neu.policy)
        if not changes and restore is None:
            raise ManageError("bad_request", "empty_diff")
        chg = [{"kind": c.kind, "severity": c.severity, "path": c.path, "old": c.old, "new": c.new, "note": c.note}
               for c in changes]
        notes = self._notes(old, edits, ops_n, raw_old, side_alt, side_neu, restore is not None)
        unrated = any(n["kind"] == "comments_removed" for n in notes)
        return _Built(old, new, edits, ops_n, chg, notes, any(c["severity"] == "widening" for c in chg), unrated,
                      side_alt, side_neu, raw_old, restore, [c.raw for c in changes])

    def _selfcheck_c1(self, raw_old: dict, new: bytes, ops: list, restore: bool) -> dict:
        try:
            raw_new = tomllib.loads(new.decode("utf-8"))
        except (tomllib.TOMLDecodeError, UnicodeDecodeError, RecursionError):
            raise ManageError("bad_request", "selfcheck_c1") from None
        if restore:
            return raw_new
        try:
            expect = self.model(raw_old, ops)
        except Exception:
            raise ManageError("bad_request", "selfcheck_c1") from None
        if MM.prune_empty(raw_new) != MM.prune_empty(expect):
            raise ManageError("bad_request", "selfcheck_c1")
        allowed = MM.allowed_paths(ops, raw_old)
        for p in MM.changed_paths(MM.prune_empty(raw_old), MM.prune_empty(raw_new)):
            if not MM.is_under(p, allowed):
                raise ManageError("bad_request", "selfcheck_c1")
        return raw_new

    def _selfcheck_c3(self, old: bytes, edits: list, new: bytes, restore: bool) -> None:
        from .manage_check import check_edits
        if not check_edits(old, edits, new, restore):
            raise ManageError("bad_request", "selfcheck_c3")

    def _selfcheck_c4(self, pol_old: Policy, pol_new: Policy) -> None:
        """1.5: a change that moves the default state directory must not hurt a user of it."""
        try:
            moved = pol_old.resolved_state_dir() != pol_new.resolved_state_dir()
        except Exception:
            moved = False
        if not moved:
            return
        inbox = pol_old.controls.approval == "inbox" or pol_new.controls.approval == "inbox"
        sandboxed = any(s.sandbox != "none" for s in list(pol_old.servers.values()) + list(pol_new.servers.values()))
        if inbox or self.inbox or sandboxed:
            raise ManageError("bad_request", "state_dir_would_move")

    def _notes(self, old: bytes, edits: list, ops: list, raw_old: dict, side_alt, side_neu, restore: bool) -> list[dict]:
        notes: list[dict] = []
        try:
            moved = side_alt.policy.resolved_state_dir() != side_neu.policy.resolved_state_dir()
        except Exception:
            moved = False
        if moved:
            notes.append({"kind": "state_dir_moves"})
        if restore:
            return notes
        deleted = [(s, e) for s, e, r in edits if r == b"" and e > s]
        if deleted:
            try:
                lx = lex(old)
                from .manage_edit import comments_in
                found = comments_in(lx, deleted)
            except ManageError:
                found = []
            if found:
                notes.append({"kind": "comments_removed",
                              "lines": [{"line": ln, "text": visible(t, 400)} for ln, t in sorted(found)]})
        created = []
        for s, e, r in edits:
            if s == e:
                for m in re.finditer(rb"^\[([^\]\r\n]+)\][ \t]*\r?$", r, re.M):
                    created.append(m.group(1).decode("ascii", "replace"))
        if created:
            notes.append({"kind": "tables_created", "tables": sorted(created)})
        profiles = raw_old.get("profiles") if isinstance(raw_old.get("profiles"), dict) else {}
        for op in ops:
            name = op["op"]
            if name == "add_egress":
                notes.append({"kind": "scheme_also", "domain": op["domain"]})
                suf = G.under_public_suffix(op["domain"])
                if suf:
                    notes.append({"kind": "tenant_domain", "domain": op["domain"], "suffix": suf})
            elif name == "remove_server":
                s = op["server"]
                notes.append({"kind": "lock_entry_remains", "server": s})
                for p in sorted(profiles):
                    tbl = profiles[p]
                    if not isinstance(tbl, dict):
                        continue
                    for key in ("allow_resources", "allow_prompts"):
                        vals = [e for e in tbl.get(key, []) if isinstance(e, str)] if isinstance(tbl.get(key), list) else []
                        gone = sorted(e for e in vals if e.startswith(s + "."))
                        stay = sorted(e for e in vals if e.startswith("*"))
                        if gone:
                            notes.append({"kind": "pattern_removed", "profile": p, "key": key, "patterns": gone})
                        if stay:
                            notes.append({"kind": "pattern_remains", "profile": p, "key": key, "patterns": stay})
        notes.sort(key=lambda n: json.dumps(n, sort_keys=True))
        return notes

    # ------------------------------------------------------------------ escalation (4.6)
    def _escalation(self, rd: ML.LogRead, policy: Policy) -> Escalation:
        n = policy.manage_escalate_after
        z = 0
        inf = False
        for rec in reversed(rd.entries):
            ev = rec["event"]
            if ev == "policy_changed":
                if rec.get("confirm") == "terminal":
                    break
                z += sum(1 for c in rec.get("changes", []) if c.get("severity") == "widening")
            elif ev == "log_reset" or (ev == "policy_observed" and rec.get("log_missing")):
                inf = True
                break
        if n > 0 and inf:
            return Escalation(n, None)
        return Escalation(n, z)

    def escalation_state(self) -> Escalation:
        rd = self._read_log()
        self._announce_foreign(rd)
        data = self._peek_policy()
        try:
            policy = Policy.from_bytes(self.policy_path, data)
        except Exception:
            raise ManageError("bad_request", "policy_load") from None
        return self._escalation(rd, policy)

    def _needs_terminal(self, esc: Escalation, built: _Built) -> bool:
        if esc.n <= 0:
            return False
        w = sum(1 for c in built.changes if c["severity"] == "widening")
        if w == 0 and not built.unrated:
            return False
        return esc.z is None or esc.z + w > esc.n

    # ------------------------------------------------------------------ proposals (4.1, 4.3)
    def _command(self, pid: str) -> str:
        cmd = f"mcpwarden-gate apply-change {pid}"
        if self._policy_arg != "gateway.toml":
            cmd += f" --policy {shlex.quote(visible(self._policy_arg, 500))}"
        if self._explicit_dir:
            cmd += f" --manage-dir {shlex.quote(visible(str(self.manage_dir), 500))}"
        return cmd

    def _mac_input(self, rec: dict) -> dict:
        return {"channel": CHANNEL, "v": rec["v"], "id": rec["id"], "created_ts": rec["created_ts"],
                "expires_ts": rec["expires_ts"], "confirm": rec["confirm"], "policy_path_sha256": rec["policy_path_sha256"],
                "base_sha256": rec["base_sha256"], "new_sha256": rec["new_sha256"], "ops": rec["ops"],
                "notes_sha256": rec["notes_sha256"]}

    def _proposal_mac(self, rec: dict) -> str:
        return hmac.new(self.key, canonical(self._mac_input(rec)), hashlib.sha256).hexdigest()

    def _move_to_used(self, name: str) -> bool:
        try:
            os.rename(name, name, src_dir_fd=self.propfd, dst_dir_fd=self.usedfd)
            return True
        except OSError:
            return False

    def _load_proposal(self, pid, now: float | None = None, *, consume_expired: bool = True) -> dict:
        if not isinstance(pid, str) or not ID_RE.fullmatch(pid):
            raise ManageError("bad_request", "id")
        name = f"{pid}.prop.json"
        try:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0), dir_fd=self.propfd)
        except OSError:
            raise ManageError("not_found") from None
        try:
            st = os.fstat(fd)
            if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) != 0o600
                    or st.st_nlink != 1 or st.st_size > MAX_PROPOSAL_FILE):
                raise ManageError("bad_request", "mac")
            raw = os.read(fd, MAX_PROPOSAL_FILE + 1)
        finally:
            os.close(fd)
        try:
            rec = ML.strict_loads(raw)
        except (ValueError, UnicodeDecodeError, RecursionError):
            raise ManageError("bad_request", "mac") from None
        need = {"v", "id", "created_ts", "expires_ts", "confirm", "ops", "policy_path_sha256", "base_sha256",
                "new_sha256", "new_text_b64", "notes_sha256", "mac"}
        if not isinstance(rec, dict) or need - set(rec):      # more fields are ignored: never shown, never used (4.1)
            raise ManageError("bad_request", "mac")
        for k in ("created_ts", "expires_ts"):
            if not isinstance(rec[k], int) or isinstance(rec[k], bool):
                raise ManageError("bad_request", "mac")
        for k in ("id", "confirm", "policy_path_sha256", "base_sha256", "new_sha256", "new_text_b64", "notes_sha256",
                  "mac"):
            if not isinstance(rec[k], str):
                raise ManageError("bad_request", "mac")
        if rec["v"] != 1 or rec["id"] != pid or rec["confirm"] not in ("click", "terminal") \
                or not isinstance(rec["ops"], list):
            raise ManageError("bad_request", "mac")
        if not hmac.compare_digest(rec["mac"], self._proposal_mac(rec)):
            raise ManageError("bad_request", "mac")
        try:
            text = base64.b64decode(rec["new_text_b64"].encode("ascii"), validate=True)
        except Exception:
            raise ManageError("bad_request", "mac") from None
        if _sha(text) != rec["new_sha256"] or rec["expires_ts"] - rec["created_ts"] != PROPOSAL_TTL_S:
            raise ManageError("bad_request", "mac")
        if rec["policy_path_sha256"] != self.policy_path_sha:
            raise ManageError("bad_request", "mac")
        t = self.clock() if now is None else now
        if rec["created_ts"] > t + 60:
            raise ManageError("bad_request", "mac")
        if rec["expires_ts"] <= t:
            if consume_expired:
                self._move_to_used(name)
            raise ManageError("not_found")
        rec["_text"] = text
        return rec

    def _sweep_expired(self) -> None:
        now = self.clock()
        for n in os.listdir(self.propfd):
            if not n.endswith(".prop.json"):
                continue
            try:
                fd = os.open(n, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=self.propfd)
                try:
                    rec = json.loads(os.read(fd, MAX_PROPOSAL_FILE + 1).decode("utf-8"))
                finally:
                    os.close(fd)
                exp = rec.get("expires_ts")
            except Exception:
                continue
            if isinstance(exp, int) and not isinstance(exp, bool) and exp <= now:
                self._move_to_used(n)

    def _open_proposal_names(self) -> list[str]:
        return [n for n in os.listdir(self.propfd) if n.endswith(".prop.json") and ID_RE.fullmatch(n[:-10])]

    def _make_proposal_view(self, rec: dict, built: _Built, policy: Policy, now: float) -> Proposal:
        confirm_reason = "escalation" if (rec["confirm"] == "terminal" and policy.manage_confirm == "click") else "policy"
        return Proposal(
            id=rec["id"], base_sha256=rec["base_sha256"], new_sha256=rec["new_sha256"], changes=built.changes,
            notes=built.notes, widening=built.widening, unrated=built.unrated,
            display_sha256=display_sha256(rec["base_sha256"], rec["new_sha256"], built.changes, built.notes),
            confirm=rec["confirm"], confirm_reason=confirm_reason, expires_in_s=max(0, int(rec["expires_ts"] - now)),
            command=self._command(rec["id"]) if rec["confirm"] == "terminal" else None)

    def _rebuild(self, rec: dict, old: bytes, strict: bool = True) -> _Built:
        ops = rec["ops"]
        if len(ops) == 1 and isinstance(ops[0], dict) and ops[0].get("op") == "restore":
            return self._build_restore(old, ops[0], strict=strict)
        return self._build(old, ops)

    def _build_restore(self, old: bytes, op: dict, rd: ML.LogRead | None = None, strict: bool = True) -> _Built:
        """The inner operation ``restore`` (4.7): the gate is the last ``policy_changed`` line. Only a VIEW
        (``strict=False``) reads a broken chain: open proposals stay readable (5, point 2); ``apply`` never does."""
        rd = rd or self._read_log()
        if strict:
            self._check_chain(rd)
        last = next((r for r in reversed(rd.entries) if r["event"] == "policy_changed"), None)
        if last is None or last.get("new_sha256") != _sha(old):
            raise ManageError("not_found", "nothing_to_undo")
        name = last.get("backup")
        if (not isinstance(name, str) or not BACKUP_RE.fullmatch(name) or op.get("backup") != name
                or op.get("sha256") != last.get("base_sha256")):
            raise ManageError("not_found", "backup_missing")
        try:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=self.bakfd)
        except OSError:
            raise ManageError("not_found", "backup_missing") from None
        try:
            data = os.read(fd, MAX_POLICY_BYTES + 1)
        finally:
            os.close(fd)
        if _sha(data) != last.get("base_sha256") or len(data) > MAX_POLICY_BYTES:
            raise ManageError("not_found", "backup_missing")
        return self._build(old, [], restore=dict(op), restore_bytes=data)

    def _store_proposal(self, built: _Built, base_sha: str, confirm: str) -> dict:
        now = self._now()
        pid = secrets.token_hex(16)
        notes_sha = _sha(canonical(built.notes))
        rec = {"v": 1, "id": pid, "created_ts": now, "expires_ts": now + PROPOSAL_TTL_S, "confirm": confirm,
               "ops": built.ops, "policy_path_sha256": self.policy_path_sha, "base_sha256": base_sha,
               "new_sha256": _sha(built.new), "new_text_b64": base64.b64encode(built.new).decode("ascii"),
               "notes_sha256": notes_sha}
        rec["mac"] = self._proposal_mac(rec)
        data = json.dumps(rec, sort_keys=True, separators=(",", ":")).encode("ascii")
        if len(data) > MAX_PROPOSAL_FILE:
            raise ManageError("too_large")
        tmp = f".tmp-{secrets.token_hex(8)}"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0), 0o600,
                     dir_fd=self.propfd)
        try:
            os.write(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        try:
            os.replace(tmp, f"{pid}.prop.json", src_dir_fd=self.propfd, dst_dir_fd=self.propfd)
        except OSError:
            with contextlib.suppress(OSError):
                os.unlink(tmp, dir_fd=self.propfd)
            raise ManageError("write_failed", "proposal_write") from None
        return rec

    def propose(self, base_sha256: str, ops: list[dict]) -> Proposal:
        """4.3: check, edit, self-check, compare, store. Nothing but the proposal file is written."""
        if not isinstance(base_sha256, str):
            raise ManageError("bad_request", "schema")
        with self._locks():
            data, _ = self._read_policy()
            if _sha(data) != base_sha256:
                raise ManageError("stale")
            built = self._build(data, ops)
            return self._finish_proposal(data, built)

    def _finish_proposal(self, data: bytes, built: _Built, undo: bool = False) -> Proposal:
        rd = self._read_log()
        self._check_chain(rd)
        self._sweep_expired()
        policy = Policy.from_bytes(self.policy_path, data)
        if policy.manage_confirm == "terminal":
            confirm = "terminal"
        else:
            esc = self._escalation(rd, policy)
            confirm = "terminal" if self._needs_terminal(esc, built) else "click"
        if len(self._open_proposal_names()) >= MAX_OPEN_PROPOSALS:
            raise ManageError("too_many", "open_proposals")
        # used/ and backups/ under pressure (R3-14): only widening proposals are refused
        widening = (built.widening or built.unrated) and not undo
        self._make_room_used(widening)
        if widening and self._backups_full():
            raise ManageError("too_many", "backups_full")
        rec = self._store_proposal(built, _sha(data), confirm)
        return self._make_proposal_view(rec, built, policy, self._now())

    def _make_room_used(self, widening: bool) -> None:
        """4.1: ``used/`` is only tidying-up stock (a missing file is ``not_found`` as well). Over the limit: the
        oldest expired files go first; if it is still over, a proposal that is NOT widening (and every undo) removes the
        oldest file, also an unexpired one; a widening proposal is refused (``used_full``)."""
        def over(files):
            return len(files) > MAX_USED_FILES or sum(f[2] for f in files) > MAX_USED_BYTES

        files = self._used_files()
        if not over(files):
            return
        now = self.clock()
        stages = [lambda f: f[0] <= now]
        if not widening:
            stages.append(lambda f: True)
        for pick in stages:
            for f in list(files):
                if not over(files):
                    return
                if pick(f):
                    with contextlib.suppress(OSError):
                        os.unlink(f[1], dir_fd=self.usedfd)
                    files.remove(f)
        if over(files):
            raise ManageError("too_many", "used_full")

    def _backups_full(self) -> bool:
        names = self._backup_names()
        if len(names) >= BACKUPS_MAX_FILES:
            return True
        total = 0
        for _, n in names:
            with contextlib.suppress(OSError):
                total += os.stat(n, dir_fd=self.bakfd).st_size
        return total >= BACKUPS_MAX_BYTES

    def get_proposal(self, proposal_id: str) -> Proposal:
        """The proposal, with the difference RECOMPUTED from the current policy and the stored new text."""
        with self._locks():
            return self._view(proposal_id)

    def _view(self, proposal_id: str) -> Proposal:
        rec = self._load_proposal(proposal_id)
        data, _ = self._read_policy()
        if _sha(data) != rec["base_sha256"]:
            raise ManageError("stale")
        built = self._rebuild(rec, data, strict=False)
        if built.new != rec["_text"]:
            raise ManageError("bad_request", "mac")
        policy = Policy.from_bytes(self.policy_path, data)
        return self._make_proposal_view(rec, built, policy, self.clock())

    def diff_text(self, proposal_id: str) -> str:
        """4.5: the difference of a RECOMPUTATION from the current bytes, in the representation of
        ``mcpwarden-gate diff`` (``policydiff.render_text``), every line through ``visible()``; the notes verbatim."""
        with self._locks():
            rec = self._load_proposal(proposal_id)
            data, _ = self._read_policy()
            if _sha(data) != rec["base_sha256"]:
                raise ManageError("stale")
            built = self._rebuild(rec, data, strict=False)
            if built.new != rec["_text"]:
                raise ManageError("bad_request", "mac")
            changes = [PD.Change(c["kind"], c["severity"], c["path"], c["old"], c["new"], c["note"])
                       for c in built.changes]
            text = PD.render_text(built.side_alt, built.side_neu, changes)
            lines = [visible(ln, 1_000_000) for ln in text.splitlines()]
            for n in built.notes:
                lines.append("note: " + visible(n, 1_000_000))
            return "\n".join(lines) + "\n"

    def list_proposals(self) -> list[Proposal]:
        out = []
        with self._locks():
            self._announce_foreign(self._read_log())
            self._sweep_expired()
            for n in sorted(self._open_proposal_names()):
                try:
                    out.append(self._view(n[:-10]))
                except ManageError:
                    continue
        return out

    def discard(self, proposal_id: str) -> None:
        if not isinstance(proposal_id, str) or not ID_RE.fullmatch(proposal_id):
            raise ManageError("bad_request", "id")
        with self._locks():
            if not self._move_to_used(f"{proposal_id}.prop.json"):
                raise ManageError("not_found")

    # ------------------------------------------------------------------ undo (4.7)
    def undo(self) -> Proposal:
        with self._locks():
            data, _ = self._read_policy()
            rd = self._read_log()
            self._check_chain(rd)
            last = next((r for r in reversed(rd.entries) if r["event"] == "policy_changed"), None)
            if last is None or last.get("new_sha256") != _sha(data):
                raise ManageError("not_found", "nothing_to_undo")
            op = {"op": "restore", "backup": last.get("backup"), "sha256": last.get("base_sha256")}
            built = self._build_restore(data, op, rd)
            return self._finish_proposal(data, built, undo=True)

    # ------------------------------------------------------------------ apply (4.4)
    def apply(self, proposal_id: str, display_sha256: str) -> ApplyResult:
        """4.4: the binding sequence A0 to A13."""
        if not isinstance(display_sha256, str):
            raise ManageError("bad_request", "schema")
        # A0: cheap checks without a lock
        rec0 = self._load_proposal(proposal_id)
        if rec0["confirm"] == "terminal" and self.via == "ui":
            raise ManageError("not_allowed", "terminal_only")
        if self._display_locked(proposal_id):
            raise ManageError("too_many", "display_locked")
        if _Pending.flag:
            raise ManageError("busy")
        guard = _SignalGuard()
        guard.__enter__()
        try:
            with self._locks():
                try:
                    return self._apply_locked(proposal_id, display_sha256)
                except ManageError:
                    raise
                except Exception:                     # a hook or the system failed in a step without its own handler
                    raise ManageError("write_failed", "io_error") from None
        finally:
            guard.__exit__(None, None, None)

    def _display_locked(self, proposal_id: str) -> bool:
        with self._bad_lock:
            until = self._bad_until.get(proposal_id, 0.0)
            if until and self.clock() >= until:
                self._bad_until.pop(proposal_id, None)
                self._bad_display.pop(proposal_id, None)
                return False
            return bool(until)

    def _note_bad_display(self, proposal_id: str) -> None:
        """5: five wrong ``display_sha256`` for the SAME proposal within 60 s lock only that proposal for 60 s."""
        now = self.clock()
        with self._bad_lock:
            hits = [t for t in self._bad_display.get(proposal_id, []) if now - t < DISPLAY_FAIL_WINDOW_S]
            hits.append(now)
            self._bad_display[proposal_id] = hits
            if len(hits) >= DISPLAY_FAIL_LIMIT:
                self._bad_until[proposal_id] = now + DISPLAY_FAIL_WINDOW_S
            if len(self._bad_display) > 500:         # bounded: forget the oldest ids
                for k in list(self._bad_display)[:100]:
                    self._bad_display.pop(k, None)
                    self._bad_until.pop(k, None)

    def _fail_wf(self, reason: str, exc: BaseException | None = None) -> ManageError:
        return ManageError("write_failed", reason)

    def _apply_locked(self, proposal_id: str, display: str) -> ApplyResult:
        # A2
        rec = self._load_proposal(proposal_id)
        rd = self._read_log()
        self._check_chain(rd)
        self._announce_foreign(rd)
        # A3
        _hook("H1")
        try:
            B, st = self._read_policy()
        except ManageError:
            raise
        except OSError:
            raise self._fail_wf("read_failed") from None
        try:
            policy = Policy.from_bytes(self.policy_path, B)
        except Exception:
            raise ManageError("bad_request", "policy_load") from None
        if self.via == "ui" and rec["confirm"] == "click" and policy.manage_confirm == "terminal":
            raise ManageError("not_allowed", "terminal_only")
        base_sha = _sha(B)
        if base_sha != rec["base_sha256"]:
            raise ManageError("stale")
        ident = (st.st_dev, st.st_ino)
        self._repair_tail(rd)
        self._reconcile(rd, B)
        self._cleanup(rd)
        rd = self._read_log()
        self._check_chain(rd)
        # A4
        _hook("H2")
        built = self._rebuild(rec, B)
        if built.new != rec["_text"]:
            raise ManageError("bad_request", "selfcheck_c3")
        if _sha(canonical(built.notes)) != rec["notes_sha256"]:
            raise ManageError("bad_request", "notes_mismatch")
        shown = display_sha256(rec["base_sha256"], rec["new_sha256"], built.changes, built.notes)
        if not hmac.compare_digest(shown, display):
            self._note_bad_display(proposal_id)
            raise ManageError("display_mismatch")
        # A5
        _hook("H3")
        if self.via == "ui" and rec["confirm"] == "click":
            esc = self._escalation(rd, policy)
            if self._needs_terminal(esc, built):
                raise ManageError("not_allowed", "escalated_terminal_only")
        # A6: consume
        _hook("H4")
        try:
            os.rename(f"{proposal_id}.prop.json", f"{proposal_id}.prop.json", src_dir_fd=self.propfd,
                      dst_dir_fd=self.usedfd)
        except OSError:
            raise ManageError("not_found") from None
        # from here on the proposal is spent
        undo = built.restore is not None
        widening = built.widening
        confirm_log = "terminal" if self.via == "terminal" else rec["confirm"]
        confirm_reason = "escalation" if (rec["confirm"] == "terminal" and policy.manage_confirm == "click") else "policy"
        # A7: backup of the bytes read
        _hook("H5")
        evicted = 0
        try:
            bname, evicted = self._write_backup(B, rd, widening or built.unrated, undo)
        except ManageError:
            raise
        except Exception:
            raise self._fail_wf("backup_failed") from None
        # A8: intent
        _hook("H6")
        log_changes, trunc = self._log_changes(built)
        base_line = {"kind": "undo" if undo else "change", "via": self.via if self.via == "terminal" else "ui",
                     "base_sha256": base_sha, "new_sha256": rec["new_sha256"], "confirm": confirm_log,
                     "confirm_reason": confirm_reason, "widening": widening, "unrated": built.unrated,
                     "changes": log_changes, "changes_truncated": trunc, "ops": built.ops, "backup": bname,
                     "evicted": evicted}
        try:
            intent = self._log(rd, {"event": "policy_change_intent", **base_line})
        except Exception:
            raise self._fail_wf("intent_failed") from None
        # A9: temp file in the policy directory
        tmp = f".{self.policy_name}.mwg-{secrets.token_hex(8)}.tmp"
        tmp_made = False
        try:
            _hook("H7")
            tfd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_WRONLY | getattr(os, "O_CLOEXEC", 0), 0o600,
                          dir_fd=self.pdirfd)
            tmp_made = True
            try:
                os.write(tfd, built.new)
                os.fsync(tfd)                         # still 0600: the mode of the old file follows in A11
            finally:
                os.close(tfd)
        except Exception:
            self._drop_tmp(tmp, tmp_made)
            self._abort(rd, intent, "temp_failed")
            raise self._fail_wf("temp_failed") from None
        # A10: the policy must still be what we read
        try:
            _hook("H8")
            B2, st2 = self._read_policy()
        except ManageError as exc:
            self._drop_tmp(tmp, True)
            self._abort(rd, intent, "stale")
            if exc.reason == "path_changed":
                raise ManageError("stale") from None
            raise
        except Exception:
            self._drop_tmp(tmp, True)
            self._abort(rd, intent, "stale")
            raise self._fail_wf("read_failed") from None
        if B2 != B or (st2.st_dev, st2.st_ino) != ident:
            self._drop_tmp(tmp, True)
            self._abort(rd, intent, "stale")
            raise ManageError("stale")
        # A11: replace
        try:
            _hook("H9")
            tfd = os.open(tmp, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0), dir_fd=self.pdirfd)
            try:
                os.fchmod(tfd, stat.S_IMODE(st.st_mode))
                os.fsync(tfd)
            finally:
                os.close(tfd)
            os.replace(tmp, self.policy_name, src_dir_fd=self.pdirfd, dst_dir_fd=self.pdirfd)
        except Exception as exc:
            busy = getattr(exc, "errno", None) == errno.EBUSY
            self._drop_tmp(tmp, True)
            self._abort(rd, intent, "EBUSY" if busy else "replace_failed")
            raise self._fail_wf("EBUSY" if busy else "replace_failed") from None
        dir_fsync = True
        try:
            os.fsync(self.pdirfd)
        except OSError:
            dir_fsync = False
        # A12: the second phase of the log
        log_state = "written"
        try:
            _hook("H10")
            rec_changed = self._log(rd, {"event": "policy_changed", "dir_fsync": dir_fsync, **base_line})
        except Exception:
            log_state = "pending"
            rec_changed = None
        # A13
        self._after_apply(built, rec["new_sha256"], confirm_log)
        return ApplyResult(rec["new_sha256"], log_state, dir_fsync)

    def _drop_tmp(self, name: str, made: bool) -> None:
        if made:
            with contextlib.suppress(OSError):
                os.unlink(name, dir_fd=self.pdirfd)

    def _abort(self, rd: ML.LogRead, intent: dict, reason: str) -> None:
        try:
            self._log(rd, {"event": "policy_change_aborted", "reason": reason, "intent_seq": intent["seq"]})
        except (OSError, ManageError):
            pass                                        # the next start settles it (5, Abgleich)

    def _write_backup(self, data: bytes, rd: ML.LogRead, widening: bool, undo: bool) -> tuple[str, int]:
        evicted = 0
        names = self._backup_names()
        if self._backups_full():
            if widening and not undo:
                raise ManageError("too_many", "backups_full")
            every, wide = self._referenced_backups(rd)
            protect = {self._last_changed_backup(rd)}
            while self._backups_full():
                cands = [n for _, n in names if n not in protect and n not in wide] \
                    or [n for _, n in names if n not in protect]
                if not cands:
                    raise ManageError("too_many", "backups_full")
                victim = cands[0]
                with contextlib.suppress(OSError):
                    os.unlink(victim, dir_fd=self.bakfd)
                names = [x for x in names if x[1] != victim]
                evicted += 1
        ms = int(self.clock() * 1000)
        sha12 = _sha(data)[:12]
        for n in range(100):
            name = f"{ms}-{n}-{sha12}.toml"
            try:
                fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0),
                             0o600, dir_fd=self.bakfd)
            except FileExistsError:
                continue
            try:
                os.write(fd, data)
                os.fsync(fd)
            finally:
                os.close(fd)
            with contextlib.suppress(OSError):
                os.fsync(self.bakfd)
            return name, evicted
        raise ManageError("write_failed", "backup_failed")

    def _log_changes(self, built: _Built) -> tuple[list[dict], int]:
        out = []
        for i, c in enumerate(built.changes[:LOG_CHANGES_MAX]):
            kind = c["kind"]
            raw = built.raws[i] if built.raws and i < len(built.raws) else None
            path = ".".join(audit_name(part) for part in c["path"].split("."))
            e = {"kind": kind, "severity": c["severity"], "path": path}
            if kind.startswith(("egress_allow_", "profile_tool_", "profile_resource_", "profile_prompt_")):
                shown = raw if isinstance(raw, str) else None
                e["old"] = audit_name(shown if shown is not None else c["old"]) if isinstance(c["old"], str) else None
                e["new"] = audit_name(shown if shown is not None else c["new"]) if isinstance(c["new"], str) else None
            elif kind in ("server_removed", "server_added"):
                name = c["path"].split(".")[1] if "." in c["path"] else ""
                side = built.side_alt if kind == "server_removed" else built.side_neu
                s = side.policy.servers.get(name)
                summ = None
                if s is not None:
                    summ = {"trust": s.trust, "tools": len(s.tools), "env_names": len(s.env),
                            "command_sha256": _sha(json.dumps(list(s.command)).encode())}
                e["old"], e["new"] = (summ, None) if kind == "server_removed" else (None, summ)
            elif kind.startswith("limit_"):
                e["old"] = c["old"] if isinstance(c["old"], int) and not isinstance(c["old"], bool) else None
                e["new"] = c["new"] if isinstance(c["new"], int) and not isinstance(c["new"], bool) else None
            elif kind.startswith("approval_"):
                e["old"] = c["old"] if isinstance(c["old"], str) else None
                e["new"] = c["new"] if isinstance(c["new"], str) else None
            out.append(e)
        return out, max(0, len(built.changes) - LOG_CHANGES_MAX)

    # ------------------------------------------------------------------ message and refresh (4.6)
    def _after_apply(self, built: _Built, new_sha: str, confirm: str) -> None:
        try:
            if built.widening:
                self._warn(built, new_sha, confirm)
        except Exception:
            pass                                        # a message that cannot be written is never an apply error

    def _item(self, c: dict) -> str:
        kind = c["kind"]
        path = c["path"].split(".")
        if kind.endswith("_added") or kind.endswith("_removed"):
            sign = "+" if kind.endswith("_added") else "-"
            base = kind.rsplit("_", 1)[0]
            val = c["new"] if sign == "+" else c["old"]
            text = self._shown(val) if isinstance(val, str) else "?"
            where = f"@{audit_name(path[1])}" if base.startswith("profile_") and len(path) > 1 else ""
            return f"{base} {sign}{text}{where}"
        return f"{kind} {'.'.join(audit_name(p) for p in path)}"

    @staticmethod
    def _shown(v: str) -> str:
        if re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", v):
            return v
        if len(v) > 64 and re.fullmatch(r"[a-z0-9.-]+", v):
            return "…" + v[-64:]
        return audit_name(v)

    def _warn(self, built: _Built, new_sha: str, confirm: str) -> None:
        wide = [c for c in built.changes if c["severity"] == "widening"]
        if self.via == "terminal":
            prefix, head = "mcpwarden-gate", "POLICY WIDENED via terminal"
        else:
            prefix, head = "mcpwarden-ui", f"POLICY WIDENED via ui ({confirm})"
        tail = f"; new sha256 {new_sha[:12]}"
        budget = MESSAGE_MAX - len(prefix) - len(head) - len(tail) - 4
        items: list[str] = []
        used = 0
        for i, c in enumerate(wide):
            it = self._item(c)
            more = len(wide) - i - 1
            reserve = len(f"; +{len(wide)} more") if more else 0
            if used + len(it) + 2 + reserve > budget and items:
                items.append(f"+{len(wide) - i} more")
                break
            if used + len(it) + 2 > budget:
                it = it[:max(1, budget - used - 2)]
            items.append(it)
            used += len(it) + 2
        line = f"{prefix}: {head}: {'; '.join(items)}{tail}"
        out = self._stderr if self._stderr is not None else sys.stderr
        out.write(line[:MESSAGE_MAX + 40] + "\n")
        out.flush()

    # ------------------------------------------------------------------ repair (5, Reparatur 2)
    def repair_log(self, *, new_key: bool = False, confirm: Callable[[], bool]) -> None:
        with self._locks():
            rd = self._read_log()
            has_key = bool(self.key)
            if has_key and rd.valid:
                raise ManageError("bad_request", "nothing_to_repair")
            if (not has_key or not rd.any_mac_ok) and not new_key:
                raise ManageError("bad_request", "new_key_required")
            if not confirm():
                raise ManageError("not_allowed", "declined")
            last_seq = rd.seq
            last_hash = rd.last_hash if rd.entries else ML.GENESIS
            ts_ms = int(self.clock() * 1000)
            archive = None
            archive_sha = None
            if rd.exists:
                archive = f"manage-log.broken-{ts_ms}"
                fd = os.open(ML.LOG_NAME, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=self.mfd)
                try:
                    blob = b""
                    while True:
                        c = os.read(fd, 1 << 20)
                        if not c:
                            break
                        blob += c
                finally:
                    os.close(fd)
                archive_sha = _sha(blob)
                os.rename(ML.LOG_NAME, archive, src_dir_fd=self.mfd, dst_dir_fd=self.mfd)
            if new_key:
                self._replace_key()
                for n in self._open_proposal_names():
                    self._move_to_used(n)
            fresh = ML.LogRead(exists=False, entries=[], valid=True, last_hash=ML.GENESIS, seq=last_seq)
            self._log(fresh, {"event": "log_reset", "archive": archive, "archive_sha256": archive_sha,
                              "last_valid_seq": last_seq, "last_valid_line_sha256": last_hash, "reason": "repair"})
            try:
                data = self._peek_policy()
                self._log(fresh, {"event": "policy_observed", "sha256": _sha(data), "expected": False,
                                  "reset": True})
            except OSError:
                pass

    def _replace_key(self) -> None:
        tmp = f".manage.key.{secrets.token_hex(8)}.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=self.mfd)
        key = secrets.token_bytes(32)
        try:
            os.write(fd, key)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, "manage.key", src_dir_fd=self.mfd, dst_dir_fd=self.mfd)
        with contextlib.suppress(OSError):
            os.fsync(self.mfd)
        self.key = key


class _SignalGuard:
    """4.4 Signale: SIGINT/SIGTERM/SIGHUP that arrive during ``apply`` are kept until it is done, then delivered
    again (so the process ends AFTER the change). Only in the main thread (``signal.signal`` needs it)."""

    def __init__(self):
        self.old: dict[int, object] = {}
        self.got: list[int] = []
        self.active = threading.current_thread() is threading.main_thread()

    def _handler(self, signum, frame):
        self.got.append(signum)
        _Pending.flag = True

    def __enter__(self):
        if self.active:
            for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
                try:
                    self.old[s] = signal.signal(s, self._handler)
                except (ValueError, OSError):
                    pass
        return self

    def __exit__(self, *exc):
        if not self.active:
            return
        for s, h in self.old.items():
            with contextlib.suppress(ValueError, OSError):
                signal.signal(s, h)
        if self.got:
            _Pending.flag = False
            for s in self.got[:1]:
                os.kill(os.getpid(), s)


def open_manage(policy_path, *, manage_dir=None, state_dir=None, inbox: bool = False,
                via: str = "ui", clock: Callable[[], float] = time.time,
                editor: Optional[Editor] = None, model: Optional[Model] = None,
                stderr: Optional[TextIO] = None) -> Manager:
    """Start: key, reconcile, policy_observed, clean up (4.4, 5)."""
    return Manager(policy_path, manage_dir=manage_dir, state_dir=state_dir, inbox=inbox, via=via, clock=clock,
                   editor=editor, model=model, stderr=stderr)
