"""Read an audit log while it is being written: ``LogTail`` (docs/SPEC-ui.md, A4).

``LogTail(path).poll()`` reads only the bytes that are new since the last call, checks the new rows
against the state it keeps per session (the same rules and codes as ``evidence.verify_log``: it runs
the very same ``evidence.LogChecker``) and says what changed. ``model()`` is the current
``logmodel`` model without touching the files again.

The log is expected to be append-only. A file that shrinks, is replaced (another inode) or no longer
holds the bytes that were read from it is a finding (``log_rewritten``), not an ordinary event: the
tail starts from the beginning and says so.

It only reads: files are opened ``O_RDONLY`` (never for writing, never creating), a symbolic link is
not followed as a log file (``O_NOFOLLOW``), only regular files are read (no FIFO, no device; the
open is non-blocking so that even a FIFO cannot hold the reader), and everything is bounded: at most
8 MB per ``poll()``, at most 1000 files, one line at most 1 MB.
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
import stat
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import evidence as ev
from . import logmodel

MAX_POLL_BYTES = 8 * 1024 * 1024     # bytes read by one poll(); the rest waits for the next one
MAX_FILES = 1000                     # session files of a directory that are read
MAX_LINE = 1024 * 1024               # characters of one line; a longer line is an unreadable line
MAX_INDEX_BYTES = 4 * 1024 * 1024    # bytes of index.jsonl that are read
CHECK_BYTES = 4096                   # bytes of the start and of the end of the consumed part that are compared again
MAX_REFS = 10                        # unreadable lines named in the model
MAX_REWRITES = 20                    # rewrites remembered

_OPEN_FLAGS = (os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
               | getattr(os, "O_CLOEXEC", 0))


@dataclass
class TailUpdate:
    """What one ``poll()`` found. ``new_records`` are the complete rows read in this call (after a
    rewrite: every row read again). ``model_changed`` is True when ``model()`` is not what it was
    before (new rows, a finding, a session that went stale, ...). ``more`` says that the byte budget
    of the call was used up: poll again for the rest."""
    new_records: list = field(default_factory=list)
    model_changed: bool = False
    rewritten: bool = False
    more: bool = False


class _Rewritten(Exception):
    def __init__(self, name: str, why: str):
        super().__init__(name)
        self.name, self.why = name, why


class _File:
    """What is known of one log file: where reading stopped, the held half line, and the records."""

    def __init__(self, name: str, directory: bool):
        self.name = name
        self.ino = self.dev = None
        self.consumed = 0                         # bytes up to the end of the last whole line
        self.partial = b""                        # bytes after that, up to a newline that has not come yet
        self.partial_since: float | None = None
        self.skipping = False                     # inside a line over MAX_LINE: discarded up to its newline
        self.line_no = 0                          # lines consumed (numbers lines like load_log)
        self.head = b""                           # the first bytes of the consumed part (up to CHECK_BYTES)
        self.head_frozen = False
        self.tail = b""                           # the last bytes of the consumed part (up to CHECK_BYTES)
        self.sha = hashlib.sha256()               # over every byte read
        self.records: list[dict] = []
        self.origins: list[tuple[str, int]] = []
        self.bad_n = 0
        self.bad_refs: list[str] = []
        self.checker = ev.LogChecker(directory)
        self.removed = False
        self.skipped = ""                         # why the file is not read (non-empty: it is not)
        self.flagged = False                      # the held half line counts as unreadable
        self.read_any = False

    def advance(self, span: bytes) -> None:
        """``span`` (bytes right after the consumed part) has been consumed."""
        if not span:
            return
        if not self.head_frozen and len(self.head) < CHECK_BYTES:
            self.head += span[:CHECK_BYTES - len(self.head)]
        self.tail = (self.tail + span)[-CHECK_BYTES:]
        self.consumed += len(span)

    @property
    def tail_start(self) -> int:
        return self.consumed - len(self.tail)

    def bad(self, line_no: int) -> None:
        self.bad_n += 1
        if len(self.bad_refs) < MAX_REFS:
            self.bad_refs.append(f"{self.name}:{line_no}")


class LogTail:
    """Incremental reader of an audit log: a file (legacy mode) or a directory of session files.

    ``path`` need not exist yet; until it does the model is empty. ``stale_after`` (seconds) is the
    age after which a session without ``session_end`` is shown as ``stale`` and a held half line is
    reported as unreadable (the ``clock`` is ``time.time`` unless given)."""

    def __init__(self, path, *, stale_after: float = 300.0, clock=time.time):
        self.path = Path(path)
        self.stale_after = float(stale_after)
        self._clock = clock
        self._lock = threading.RLock()
        self._files: dict[str, _File] = {}
        self._mode: str | None = None             # "file" or "directory"
        self._index_sig = None
        self._index_starts: dict = {}
        self._rewrites: list[str] = []
        self._gone: set[str] = set()              # files that vanished (kept over a restart from zero)
        self._notes: list[str] = []               # warnings of the last scan (skipped files, too many files)
        self._last_ts: dict[str, float] = {}      # open session -> ts of its last row
        self._ended: set[str] = set()
        self._stale: frozenset = frozenset()
        self._flags: frozenset = frozenset()
        self._now = float(clock())
        self._version = 0
        self._model: dict | None = None
        self._model_version = -1

    # ------------------------------------------------------------------ public
    def poll(self) -> TailUpdate:
        """Read what is new. Never raises for a problem with the log: it becomes a finding."""
        with self._lock:
            before = self._version
            rewritten = False
            new: list[dict] = []
            more = False
            for _attempt in range(3):
                budget = [MAX_POLL_BYTES]
                new = []
                try:
                    more = self._scan(budget, new)
                    break
                except _Rewritten as exc:
                    self._reset(exc)
                    rewritten = True
            self._update_time_state()
            return TailUpdate(new_records=new, model_changed=self._version != before or rewritten,
                              rewritten=rewritten, more=more)

    def model(self) -> dict:
        """The model of what has been read so far (like ``logmodel.build_model``), without reading
        any file. The object is shared until the next change: do not modify it."""
        with self._lock:
            if self._model is None or self._model_version != self._version:
                self._model = self._build()
                self._model_version = self._version
            return self._model

    # ------------------------------------------------------------------ scanning
    def _scan(self, budget: list, new: list) -> bool:
        """One pass over the log. Returns True if the byte budget ran out before all was read."""
        now = float(self._clock())
        self._now = now
        mode, listing = self._list()
        if self._mode is not None and mode is not None and mode != self._mode:
            raise _Rewritten(self.path.name, "type")
        if mode is not None:
            self._mode = mode
        directory = self._mode == "directory"
        more = False
        seen = set()
        for name, why in listing:
            seen.add(name)
            fs = self._files.get(name)
            if fs is None:
                fs = self._files[name] = _File(name, directory)
                self._gone.discard(name)
                self._version += 1
            if why:
                if fs.skipped != why:
                    fs.skipped = why
                    self._version += 1
                continue
            if budget[0] <= 0:
                more = True
                continue
            if self._read(fs, now, budget, new):
                more = True
        for name, fs in self._files.items():
            if name not in seen and not fs.removed and fs.read_any:
                fs.removed = True
                self._version += 1
            elif name in seen and fs.removed:
                fs.removed = False
                self._version += 1
        return more

    def _list(self) -> tuple[str | None, list[tuple[str, str]]]:
        """``(mode, [(file name, why not read)])`` in reading order; ``mode`` None if the path is gone."""
        try:
            st = os.stat(self.path)               # the path itself may be a link to a directory
        except OSError:
            if self._notes:
                self._notes = []
                self._version += 1
            return None, []
        notes: list[str] = []
        if stat.S_ISDIR(st.st_mode):
            names: list[tuple[str, str]] = []
            try:
                with os.scandir(self.path) as it:
                    for entry in it:
                        if not entry.name.endswith(".jsonl") or entry.name == ev.INDEX_NAME:
                            continue
                        try:
                            ok = stat.S_ISREG(entry.stat(follow_symlinks=False).st_mode)
                        except OSError:
                            ok = False
                        names.append((entry.name, "" if ok else "not a regular file or a symbolic link"))
            except OSError:
                names = []
            self._refresh_index()
            names.sort(key=lambda it: ev._log_sort_key(it[0], self._index_starts))
            if len(names) > MAX_FILES:
                notes.append(f"too_many_files: {len(names)} files, only the first {MAX_FILES} are read")
                names = names[:MAX_FILES]
            result = ("directory", names)
        else:
            result = ("file", [(self.path.name, "")])
        if notes != self._notes:
            self._notes = notes
            self._version += 1
        return result

    def _refresh_index(self) -> None:
        """Re-read ``index.jsonl`` when it changed (it only orders the files; nothing is vouched for)."""
        path = self.path / ev.INDEX_NAME
        try:
            fd = os.open(path, _OPEN_FLAGS)
        except OSError:
            if self._index_sig is not None:
                self._index_sig, self._index_starts = None, {}
                self._version += 1
            return
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                return
            sig = (st.st_ino, st.st_dev, st.st_size, st.st_mtime_ns)
            if sig == self._index_sig:
                return
            data = _pread_all(fd, min(st.st_size, MAX_INDEX_BYTES), 0)
            starts = ev._index_starts(data)
            if starts != self._index_starts:
                self._version += 1                    # the order of the files may have changed
            self._index_sig, self._index_starts = sig, starts
        except OSError:
            pass
        finally:
            os.close(fd)

    def _read(self, fs: _File, now: float, budget: list, new: list) -> bool:
        """Read the new bytes of one file. Returns True if the budget stopped the reading."""
        path = self.path / fs.name if self._mode == "directory" else self.path
        try:
            fd = os.open(path, _OPEN_FLAGS)
        except OSError as exc:
            if fs.read_any and not fs.removed and isinstance(exc, FileNotFoundError):
                return False                          # _scan marks it removed
            why = "a symbolic link" if getattr(exc, "errno", None) in _ELOOP else f"cannot be opened ({type(exc).__name__})"
            if fs.skipped != why:
                fs.skipped = why
                self._version += 1
            return False
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                if fs.skipped != "not a regular file":
                    fs.skipped = "not a regular file"
                    self._version += 1
                return False
            if fs.skipped:
                fs.skipped = ""
                self._version += 1
            if fs.ino is None:
                fs.ino, fs.dev = st.st_ino, st.st_dev
            elif (st.st_ino, st.st_dev) != (fs.ino, fs.dev):
                raise _Rewritten(fs.name, "replaced")
            self._check_unchanged(fs, fd, st.st_size)
            size = st.st_size
            changed = False
            if fs.skipping:
                pos = fs.consumed
            else:
                pos = fs.consumed + len(fs.partial)
            while pos < size and budget[0] > 0:
                chunk = _pread_all(fd, min(size - pos, budget[0], 1 << 20), pos)
                if not chunk:
                    break
                pos += len(chunk)
                budget[0] -= len(chunk)
                fs.sha.update(chunk)
                fs.read_any = True
                changed |= self._ingest(fs, chunk, now, new)
            fs.read_any = True
            if changed:
                self._version += 1
            return pos < size
        finally:
            os.close(fd)

    def _check_unchanged(self, fs: _File, fd: int, size: int) -> None:
        """The file must still hold what was read: not shorter, same start, same last consumed bytes."""
        if size < fs.consumed:
            raise _Rewritten(fs.name, "shorter")
        if fs.head and _pread_all(fd, len(fs.head), 0) != fs.head:
            raise _Rewritten(fs.name, "changed")
        if fs.tail and _pread_all(fd, len(fs.tail), fs.tail_start) != fs.tail:
            raise _Rewritten(fs.name, "changed")
        if not fs.skipping and fs.partial and size < fs.consumed + len(fs.partial):
            fs.partial, fs.partial_since = b"", None  # the writer cut its half line off again (append rollback)
            self._version += 1

    def _ingest(self, fs: _File, data: bytes, now: float, new: list) -> bool:
        """Take new bytes: whole lines are parsed and checked, a half line is held. True if anything
        that shows in the model changed."""
        changed = False
        buf = fs.partial + data if fs.partial else data
        held_before = bool(fs.partial)
        fs.partial = b""
        pos = 0
        if fs.skipping:                               # the rest of a line over the limit: discarded
            nl = buf.find(b"\n")
            if nl < 0:
                fs.advance(buf)
                return False
            fs.advance(buf[:nl + 1])
            fs.skipping = False
            pos = nl + 1
        start = pos
        while True:
            nl = buf.find(b"\n", pos)
            if nl < 0:
                break
            changed |= self._line(fs, buf[pos:nl], new)
            pos = nl + 1
        fs.advance(buf[start:pos])
        rest = buf[pos:]
        if len(rest) > MAX_LINE:                      # a line that is already too long: counted, the rest skipped
            fs.line_no += 1
            fs.bad(fs.line_no)
            fs.consumed += len(rest)
            fs.tail = b""
            fs.head_frozen = True
            fs.skipping = True
            rest = b""
            changed = True
        fs.partial = rest
        if rest:
            if not held_before or pos > start:        # a new half line starts when the one before was finished
                fs.partial_since = now
        else:
            fs.partial_since = None
        return changed

    def _line(self, fs: _File, raw: bytes, new: list) -> bool:
        fs.line_no += 1
        raw = raw.rstrip(b"\r")
        if not raw.strip(b" \t"):
            return False
        rec = None
        if len(raw) <= MAX_LINE:
            try:
                rec = json.loads(raw.decode("utf-8"))
            except (ValueError, RecursionError):
                rec = None
        if not isinstance(rec, dict):
            fs.bad(fs.line_no)
            return True
        origin = (fs.name, fs.line_no)
        fs.records.append(rec)
        fs.origins.append(origin)
        fs.checker.feed(rec, origin)
        new.append(rec)
        self._note_session(rec)
        return True

    def _note_session(self, rec: dict) -> None:
        """Keep, per open session, the time of its last row (to notice a session that went quiet)."""
        sid = rec.get("session_id")
        if "v" not in rec or not ev._valid_sid(sid):
            return
        ts = logmodel._num(rec.get("ts"))
        if ts is not None and sid not in self._ended:
            self._last_ts[sid] = ts
        if rec.get("event") == "session_end":
            self._ended.add(sid)
            self._last_ts.pop(sid, None)

    def _reset(self, exc: _Rewritten) -> None:
        """Forget everything that was read and start again: the log was changed behind our back."""
        for name, fs in self._files.items():
            if fs.removed:
                self._gone.add(name)
        self._files = {}
        self._index_sig, self._index_starts = None, {}
        self._last_ts, self._ended, self._stale, self._flags = {}, set(), frozenset(), frozenset()
        if len(self._rewrites) < MAX_REWRITES:
            self._rewrites.append(f"{exc.name} ({exc.why})")
        self._mode = None
        self._version += 1

    def _update_time_state(self) -> None:
        """Changes that come from the clock, not from the files: a session that went quiet, a half line
        that has been held for too long."""
        now = self._now
        stale = frozenset(sid for sid, ts in self._last_ts.items() if now - ts > self.stale_after)
        flags = frozenset(name for name, fs in self._files.items()
                          if fs.partial and fs.partial_since is not None and now - fs.partial_since > self.stale_after)
        for name, fs in self._files.items():
            fs.flagged = name in flags
        if stale != self._stale or flags != self._flags:
            self._stale, self._flags = stale, flags
            self._version += 1

    # ------------------------------------------------------------------ the model
    def _ordered_files(self) -> list[_File]:
        key = lambda name: ev._log_sort_key(name, self._index_starts)  # noqa: E731
        if self._mode == "directory":
            return [self._files[n] for n in sorted(self._files, key=key)]
        return list(self._files.values())

    def _build(self) -> dict:
        files = [f for f in self._ordered_files()]
        directory = self._mode == "directory"
        records: list[dict] = []
        origins: list[tuple[str, int]] = []
        for fs in files:
            records.extend(fs.records)
            origins.extend(fs.origins)
        try:
            res = ev._combine([fs.checker for fs in files], directory)
        except ev._Overlap:                           # one session in more than one file: check it all again
            res = ev.verify_log(records, directory=directory, origins=origins if directory else None)
        problems: list[str] = []
        warnings: list[str] = []
        for text in self._rewrites:
            problems.append(f"log_rewritten: the file was changed since it was last read ({text}); read again from the start")
        for name in sorted({fs.name for fs in files if fs.removed} | self._gone):
            problems.append(f"file_removed: {name}")
        for fs in files:
            if fs.skipped:
                warnings.append(f"file_skipped: {fs.name} ({fs.skipped})")
        warnings += self._notes
        refs = [r for fs in files for r in fs.bad_refs]
        flagged = [fs for fs in files if fs.flagged]
        for fs in flagged:
            refs.append(f"{fs.name}:{fs.line_no + 1}")
        unparsable = sum(fs.bad_n for fs in files) + len(flagged)
        sha = ""
        if not directory and len(files) == 1 and not files[0].partial and not files[0].skipping and files[0].removed is False:
            sha = files[0].sha.hexdigest()
        return logmodel.build_model(
            records, origin={"kind": "directory" if directory else "file", "sha256": sha},
            now=self._now, stale_after=self.stale_after, origins=origins, directory=directory,
            extra_problems=problems, extra_warnings=warnings, unparsable=unparsable, unparsable_refs=refs,
            _verified=(res["problems"], res["warnings"], 0))


_ELOOP = {errno.ELOOP, getattr(errno, "EMLINK", errno.ELOOP)}


def _pread_all(fd: int, n: int, pos: int) -> bytes:
    """``n`` bytes at ``pos`` (fewer at the end of the file)."""
    out = []
    while n > 0:
        chunk = os.pread(fd, n, pos)
        if not chunk:
            break
        out.append(chunk)
        n -= len(chunk)
        pos += len(chunk)
    return b"".join(out)
