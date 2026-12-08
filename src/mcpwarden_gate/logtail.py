"""Read an audit log while it is being written: ``LogTail`` (docs/SPEC-ui.md, A4 and "Entscheidungen
(Review 4a)").

``LogTail(path).poll()`` reads only the bytes that are new since the last call, checks the new rows
against the state it keeps per session (the same rules and codes as ``evidence.verify_log``: it runs
the very same ``evidence.LogChecker``) and says what changed. ``model()`` is the current
``logmodel`` model without touching the files again.

The log is expected to be append-only. A file that shrinks, is replaced (another inode) or no longer
holds the bytes that were read from it is a finding (``log_rewritten``), not an ordinary event: the
tail starts from the beginning and says so. Three checks look for such a change: every ``poll()``
compares the first and the last 4 KB of what was read; every ``recheck_every`` seconds a full check
reads the whole consumed part again and compares a checksum per 64 KB block (``chain.live_check`` says
whether the last such check was complete); and a file that was read and is then replaced by a link, a
FIFO, a directory or something unreadable is ``file_replaced``. A change in the middle of a file is
therefore found at the next full check, not at once.

It only reads: files are opened ``O_RDONLY`` (never for writing, never creating), a symbolic link is
not followed as a log file (``O_NOFOLLOW``), only regular files are read (no FIFO, no device; the
open is non-blocking so that even a FIFO cannot hold the reader), and everything is bounded: at most
8 MB per ``poll()`` (shared between the files in turn), 5000 files (the newest), 1,000,000 rows and
256 MB in all, a line at most 1 MB and nesting at most 100 deep. ``poll()`` never raises: what goes
wrong inside it becomes the finding ``tail_error``.

Memory: the checks see every row once while it is read; what is kept for the model is a slim copy of
each row (only the fields the model shows, equal strings shared), not the parsed row.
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
MAX_FILES = 5000                     # session files of a directory that are read (the newest ones)
MAX_SCAN = 200_000                   # directory entries that are looked at (more are only counted)
MAX_LINE = 1024 * 1024               # characters of one line; a longer line is an unreadable line
MAX_INDEX_BYTES = 4 * 1024 * 1024    # bytes of index.jsonl that are read (the rest is not seen)
MAX_RECORDS = 1_000_000              # rows (readable or not) held in all; reading stops there
MAX_TOTAL_BYTES = 256 * 1024 * 1024  # bytes read in all; reading stops there
CHECK_BYTES = 4096                   # bytes of the start and of the end of the consumed part that are compared again
BLOCK_BYTES = 64 * 1024              # block size of the checksums of the full check
MAX_CHECK_BYTES = 64 * 1024 * 1024   # bytes one full check reads; above that it samples blocks in turn
MIN_SHARE = 64 * 1024                # least a file gets of the poll budget per turn
MAX_REFS = 10                        # unreadable lines named in the model
MAX_REWRITES = 20                    # rewrites remembered
MAX_ERRORS = 5                       # distinct internal errors remembered
_CACHE_MAX = 100_000                 # distinct values shared between the slim rows

_OPEN_FLAGS = (os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
               | getattr(os, "O_CLOEXEC", 0))

# the fields of a row that the model reads (everything else is checked at reading time and dropped)
_KEEP = ("v", "session_id", "seq", "ts", "event", "profile", "policy_sha256", "lock_sha256", "gateway_version",
         "control", "tool", "server", "reason", "status", "mode", "labels", "labels_before", "destinations",
         "duration_ms")

_WHY = {"midfile": "in der Mitte der Datei verändert", "shorter": "Datei ist kürzer geworden",
        "changed": "Anfang oder Ende der Datei verändert", "replaced": "Datei wurde ersetzt",
        "type": "Datei und Verzeichnis vertauscht"}


@dataclass
class TailUpdate:
    """What one ``poll()`` found. ``new_records`` are the complete rows read in this call (after a
    rewrite: every row read again); they are the caller's own copies. ``model_changed`` is True when
    ``model()`` is not what it was before (new rows, a finding, a session that went stale, ...).
    ``more`` says that the byte budget of the call was used up: poll again for the rest."""
    new_records: list = field(default_factory=list)
    model_changed: bool = False
    rewritten: bool = False
    more: bool = False


class _Rewritten(Exception):
    def __init__(self, name: str, why: str):
        super().__init__(name)
        self.name, self.why = name, why


def _slim(rec: dict, cache: dict) -> dict:
    """The part of a row the model needs. Equal short strings and equal label lists are shared."""
    out = {}
    for key in _KEEP:
        if key in rec:
            val = rec[key]
            if isinstance(val, str):
                if len(val) <= 200:
                    val = cache.setdefault(val, val) if len(cache) < _CACHE_MAX or val in cache else val
            elif isinstance(val, list) and len(val) <= 64 and all(isinstance(x, str) for x in val):
                tk = tuple(val)
                val = cache.setdefault(tk, val) if len(cache) < _CACHE_MAX or tk in cache else val
            out[key] = val
    return out


class _File:
    """What is known of one log file: where reading stopped, the held half line, and the slim rows."""

    def __init__(self, name: str, directory: bool):
        self.name = name
        self.ino = self.dev = None
        self.consumed = 0                         # bytes up to the end of the last whole line
        self.partial = b""                        # bytes after that, up to a newline that has not come yet
        self.partial_since: float | None = None
        self.skipping = False                     # inside a line over MAX_LINE: discarded up to its newline
        self.line_no = 0                          # lines consumed (numbers lines like load_log)
        self.head = b""                           # the first bytes of the consumed part (up to CHECK_BYTES)
        self.tail = b""                           # the last bytes of the consumed part (up to CHECK_BYTES)
        self.sha = None if directory else hashlib.sha256()   # over the consumed bytes (single file only)
        self.block = BLOCK_BYTES
        self.blocks: list[bytes] = []             # checksum of every whole block of the consumed part
        self.blk = hashlib.blake2b(digest_size=8)  # checksum so far of the block in progress
        self.blk_len = 0
        self.records: list[dict] = []             # slim rows (``logtail._slim``)
        self.rows = 0                             # non-blank lines seen (rows and unreadable lines)
        self.read_bytes = 0
        self.bad_n = 0
        self.bad_refs: list[str] = []
        self.checker = ev.LogChecker(directory)
        self.last_ts: dict[str, float] = {}       # open session -> ts of its last row
        self.ended: set[str] = set()
        self.removed = False
        self.skipped = ""                         # why the file is not read (non-empty: it is not)
        self.flagged = False                      # the held half line counts as unreadable
        self.read_any = False
        self.limited = False                      # reading stopped at a total limit
        self.unread = 0                           # bytes that were not read because of that

    def advance(self, span: bytes) -> None:
        """``span`` (bytes right after the consumed part) has been consumed: it is the one place where
        the consumed part grows, so the windows, the digest and the block checksums never disagree."""
        if not span:
            return
        if len(self.head) < CHECK_BYTES:
            self.head += span[:CHECK_BYTES - len(self.head)]
        self.tail = (self.tail + span)[-CHECK_BYTES:]
        if self.sha is not None:
            self.sha.update(span)
        n, pos = len(span), 0
        while pos < n:
            piece = span[pos:pos + self.block - self.blk_len]
            self.blk.update(piece)
            self.blk_len += len(piece)
            pos += len(piece)
            if self.blk_len == self.block:
                self.blocks.append(self.blk.digest())
                self.blk, self.blk_len = hashlib.blake2b(digest_size=8), 0
        self.consumed += n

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
    reported as unreadable (the ``clock`` is ``time.time`` unless given). ``recheck_every`` (seconds,
    None: never) is the time between two full checks of what was read. ``min_interval`` (seconds) is
    the least time between two rebuilds of the model while a rebuild is expensive (it took more than
    ``cheap_build`` seconds); in between ``model()`` gives the last model with ``chain.stale_model``
    true. ``max_records`` and ``max_bytes`` are the totals after which reading stops."""

    def __init__(self, path, *, stale_after: float = 300.0, clock=time.time, recheck_every: float | None = 60.0,
                 min_interval: float = 1.0, cheap_build: float = 0.02, max_records: int | None = None,
                 max_bytes: int | None = None):
        self.path = Path(path)
        self.stale_after = float(stale_after)
        self._clock = clock
        self._recheck = None if recheck_every is None else float(recheck_every)
        self._min_interval = float(min_interval)
        self._cheap = float(cheap_build)
        self._max_records = int(MAX_RECORDS if max_records is None else max_records)
        self._max_bytes = int(MAX_TOTAL_BYTES if max_bytes is None else max_bytes)
        self._lock = threading.RLock()
        self._files: dict[str, _File] = {}
        self._mode: str | None = None             # "file" or "directory"
        self._index_sig = None
        self._index_starts: dict = {}
        self._rewrites: list[tuple[str, str]] = []
        self._reset_count = 0                     # acknowledge() calls
        self._gone: set[str] = set()              # files that vanished (kept over a restart from zero)
        self._replaced: dict[str, str] = {}       # files that were read and then replaced -> what they are now
        self._errors: list[str] = []              # internal errors (poll never raises)
        self._notes: list[str] = []               # problems of the last scan that are not about one file
        self._outside = 0                         # files of the directory that are not read (too many)
        self._scanned_out = 0                     # of which entries that were not even looked at
        self._sid_owner: dict[str, str] = {}      # session -> first file that holds it (directory mode)
        self._overlap = False                     # a session is in more than one file
        self._overlap_res: dict | None = None
        self._overlap_version = -1
        self._cache: dict = {}
        self._rows_total = 0
        self._bytes_total = 0
        self._rr = 0                              # where the next poll starts handing out its byte budget
        self._stale: frozenset = frozenset()
        self._flags: frozenset = frozenset()
        self._now = float(clock())
        self._loading = False
        self._initial_done = False
        self._full_at: float | None = None        # when the whole consumed part was last known unchanged
        self._last_check: float | None = None
        self._rot = 0                             # where the sampling full check goes on
        self._version = 0
        self._epoch = 0                           # restarts from zero (a stamp of the held rows changes with it)
        self._text: str | None = None            # the model, as JSON
        self._text_version = -1
        self._text_key = None
        self._built_at = 0.0
        self._build_secs = 0.0
        self._stale_model = False

    # ------------------------------------------------------------------ public
    def poll(self) -> TailUpdate:
        """Read what is new. Never raises: a problem with the log, or inside the reader, becomes a finding."""
        with self._lock:
            before = self._version
            rewritten = False
            new: list[dict] = []
            more = False
            try:
                now = float(self._clock())
                for _attempt in range(3):
                    new = []
                    try:
                        more = self._scan(now, new)
                        self._after_scan(now, more)
                        break
                    except _Rewritten as exc:
                        self._record_rewrite(exc)
                        self._hard_reset()
                        rewritten = True
                self._loading = more
                self._refresh_overlap()
                self._update_time_state()
            except Exception as exc:                  # the reader itself failed: say so, keep what is consistent
                self._error(exc)
            return TailUpdate(new_records=new, model_changed=self._version != before or rewritten,
                              rewritten=rewritten, more=self._loading)

    def acknowledge(self) -> TailUpdate:
        """Accept that the log was changed: forget the findings about it (``log_rewritten``,
        ``file_removed``, ``file_replaced``, ``tail_error``), start the history again from the first
        byte and read everything anew. The model counts this in ``chain.reset_count``."""
        with self._lock:
            self._reset_count += 1
            self._rewrites, self._gone, self._replaced, self._errors = [], set(), {}, []
            self._hard_reset()
            return self.poll()

    def model(self) -> dict:
        """The model of what has been read so far (like ``logmodel.build_model``), without reading
        any file. The caller gets its own copy. While rebuilding is expensive the last model may be
        given again (``chain.stale_model``)."""
        with self._lock:
            now = float(self._clock())
            key = (self._live_check(now), self._full_at, self._loading, self._reset_count)
            pending = self._text is None or self._text_version != self._version or self._text_key != key
            if pending:
                throttled = (self._text is not None and 0 <= now - self._built_at < self._min_interval
                             and self._build_secs > self._cheap)
                if throttled:
                    self._stale_model = True
                else:
                    self._rebuild(now, key)
                    self._stale_model = False
            else:
                self._stale_model = False
            m = json.loads(self._text)
            m["chain"]["stale_model"] = self._stale_model
            return m

    def records_stamp(self) -> tuple:
        """What the held rows are, as a small value that changes exactly when they do (``records()`` of two
        equal stamps are the same rows): the number of restarts from zero and, per file in reading order, its
        name and the number of rows held. Cheap (no copy of the rows): a cache of anything computed from
        ``records()`` is valid for one stamp."""
        with self._lock:
            return self._stamp()

    def records(self) -> tuple[tuple, list]:
        """``(stamp, rows)``: all held rows in the order of the model (files in reading order). The rows are
        the slim copies the model is built from (``_KEEP`` fields only: no argument value, no raw line), shared
        with the tail and **not to be changed** by the caller; the list is the caller's own. This is the way to
        count over every row, not over the model's timeline cut to the last 2000 events per session; the
        total stays bounded by ``MAX_RECORDS`` and ``MAX_TOTAL_BYTES``, the list only holds references."""
        with self._lock:
            rows: list[dict] = []
            for fs in self._ordered_files():
                rows.extend(fs.records)
            return self._stamp(), rows

    def _stamp(self) -> tuple:
        return (self._epoch, tuple((fs.name, len(fs.records)) for fs in self._ordered_files()))

    # ------------------------------------------------------------------ scanning
    def _scan(self, now: float, new: list) -> bool:
        """One pass over the log. Returns True if the byte budget ran out before all was read."""
        self._now = now
        mode, listing, outside = self._list()
        if self._mode is not None and mode is not None and mode != self._mode:
            raise _Rewritten(self.path.name, "type")
        if mode is not None:
            self._mode = mode
        directory = self._mode == "directory"
        for name in [n for n in self._files if n in outside]:   # fell out of the window of the newest files
            del self._files[name]
            self._version += 1
        self._rows_total = sum(f.rows for f in self._files.values())
        self._bytes_total = sum(f.read_bytes for f in self._files.values())
        seen = set()
        todo: list[_File] = []
        for name, why in listing:
            seen.add(name)
            fs = self._files.get(name)
            if fs is None:
                fs = self._files[name] = _File(name, directory)
                self._gone.discard(name)
                self._version += 1
            if why:
                self._unreadable(fs, why)
                continue
            todo.append(fs)
        more = False
        if todo:
            order = todo[self._rr % len(todo):] + todo[:self._rr % len(todo)]
            left = MAX_POLL_BYTES
            pending = order
            served = 0
            for round_no in range(8):
                if not pending or left <= 0:
                    break
                share = max(MIN_SHARE, left // len(pending))
                again = []
                for fs in pending:
                    if left <= 0:
                        again.append(fs)
                        continue
                    if round_no == 0:
                        served += 1
                    pulled, wants_more = self._read(fs, now, min(share, left), new)
                    left -= pulled
                    if wants_more:
                        again.append(fs)
                pending = again
            more = bool(pending)
            self._rr = (self._rr + served) % len(todo)
        for name, fs in self._files.items():
            if name not in seen and not fs.removed and fs.read_any:
                fs.removed = True
                self._version += 1
            elif name in seen and fs.removed:
                fs.removed = False
                self._version += 1
        return more

    def _list(self) -> tuple[str | None, list[tuple[str, str]], set]:
        """``(mode, [(file name, why not read)], names outside the window)`` in reading order;
        ``mode`` None if the path is gone. A directory with more than ``MAX_FILES`` session files is
        read through its newest ones (by the start time of the index, else the modification time)."""
        try:
            st = os.stat(self.path)               # the path itself may be a link to a directory
        except OSError:
            self._set_notes([], 0, 0)
            return None, [], set()
        if not stat.S_ISDIR(st.st_mode):
            self._set_notes([], 0, 0)
            return "file", [(self.path.name, "")], set()
        entries: list[tuple[str, str, float]] = []
        unseen = 0
        try:
            with os.scandir(self.path) as it:
                for entry in it:
                    if not entry.name.endswith(".jsonl") or entry.name == ev.INDEX_NAME:
                        continue
                    if len(entries) >= MAX_SCAN:
                        unseen += 1
                        continue
                    try:
                        est = entry.stat(follow_symlinks=False)
                        ok, mtime = stat.S_ISREG(est.st_mode), est.st_mtime
                    except OSError:
                        ok, mtime = False, 0.0
                    entries.append((entry.name, "" if ok else "not a regular file or a symbolic link", mtime))
        except OSError:
            entries = []
        self._refresh_index()
        outside: set = set()
        if len(entries) > MAX_FILES:
            def newest(item):
                name = item[0]
                stem = name[:-len(".jsonl")]
                start = self._index_starts.get(stem)
                return (start[0] if start is not None else item[2], name)
            entries.sort(key=newest, reverse=True)
            outside = {e[0] for e in entries[MAX_FILES:]}
            entries = entries[:MAX_FILES]
        names = [(n, why) for n, why, _m in entries]
        names.sort(key=lambda it: ev._log_sort_key(it[0], self._index_starts))
        self._set_notes(names, len(outside), unseen)
        return "directory", names, outside

    def _set_notes(self, names, outside: int, unseen: int) -> None:
        notes = []
        if outside or unseen:
            notes.append(f"too_many_files: {len(names) + outside + unseen} files, only the newest {len(names)} are read; "
                         f"{outside + unseen} older ones are not")
        if (outside + unseen, notes) != (self._outside, self._notes):
            self._outside, self._notes = outside + unseen, notes
            self._version += 1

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

    def _unreadable(self, fs: _File, why: str) -> None:
        """A file cannot be read (it is a link, a FIFO, a directory, unreadable...). One that was read
        before and is now like this has been replaced: a problem. One that never was read is only skipped."""
        if fs.read_any:
            if self._replaced.get(fs.name) != why:
                self._replaced[fs.name] = why
                self._version += 1
        elif fs.skipped != why:
            fs.skipped = why
            self._version += 1

    def _read(self, fs: _File, now: float, allow: int, new: list) -> tuple[int, bool]:
        """Read the new bytes of one file, at most ``allow``. Returns ``(bytes read, wants more)``."""
        path = self.path / fs.name if self._mode == "directory" else self.path
        try:
            fd = os.open(path, _OPEN_FLAGS)
        except OSError as exc:
            if fs.read_any and not fs.removed and isinstance(exc, FileNotFoundError):
                return 0, False                       # _scan marks it removed
            why = "a symbolic link" if getattr(exc, "errno", None) in _ELOOP else f"cannot be opened ({type(exc).__name__})"
            self._unreadable(fs, why)
            return 0, False
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                self._unreadable(fs, "not a regular file")
                return 0, False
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
            fs.limited, fs.unread = False, 0
            pos = fs.consumed if fs.skipping else fs.consumed + len(fs.partial)
            used = 0
            while pos < size and used < allow and not fs.limited:
                room = self._max_bytes - self._bytes_total
                if room <= 0 or self._rows_total >= self._max_records:
                    fs.limited = True                 # a total limit: what is left of the file stays unread
                    break
                chunk = _pread_all(fd, min(size - pos, allow - used, 1 << 20, room), pos)
                if not chunk:
                    break
                pos += len(chunk)
                used += len(chunk)
                self._bytes_total += len(chunk)
                fs.read_bytes += len(chunk)
                fs.read_any = True
                changed |= self._ingest(fs, chunk, now, new)
            fs.read_any = True
            if fs.limited:
                fs.unread = max(0, size - fs.consumed)
                changed = True
            if changed:
                self._version += 1
            return used, pos < size and not fs.limited
        finally:
            os.close(fd)

    def _check_unchanged(self, fs: _File, fd: int, size: int) -> None:
        """The file must still hold what was read: not shorter, same start, same last consumed bytes.
        A held half line must still be what the file holds there (the writer may have cut it off and
        written another row)."""
        if size < fs.consumed:
            raise _Rewritten(fs.name, "shorter")
        if fs.head and _pread_all(fd, len(fs.head), 0) != fs.head:
            raise _Rewritten(fs.name, "changed")
        if fs.tail and _pread_all(fd, len(fs.tail), fs.tail_start) != fs.tail:
            raise _Rewritten(fs.name, "changed")
        if fs.partial and not fs.skipping:
            avail = max(0, min(len(fs.partial), size - fs.consumed))
            if avail < len(fs.partial) or _pread_all(fd, avail, fs.consumed) != fs.partial:
                fs.partial, fs.partial_since = b"", None   # the writer cut its half line off again (append rollback)
                self._version += 1                         # (what is there now is read again from ``consumed``)

    def _ingest(self, fs: _File, data: bytes, now: float, new: list) -> bool:
        """Take new bytes: whole lines are parsed and checked, a half line is held. True if anything
        that shows in the model changed. Progress is committed per line (``advance`` in ``finally``)."""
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
        try:
            while True:
                nl = buf.find(b"\n", pos)
                if nl < 0:
                    break
                if self._rows_total >= self._max_records:
                    fs.limited = True                 # the total limit: the rest of the file is left unread
                    break
                try:
                    changed |= self._line(fs, buf[pos:nl], new)
                except Exception as exc:              # one bad row must not stop the reader
                    self._error(exc)
                    fs.bad_n += 1
                    changed = True
                pos = nl + 1
        finally:
            fs.advance(buf[start:pos])
        if fs.limited:
            fs.partial, fs.partial_since = b"", None
            return True
        rest = buf[pos:]
        if len(rest) > MAX_LINE:                      # a line that is already too long: counted, the rest skipped
            fs.line_no += 1
            fs.rows += 1
            self._rows_total += 1
            fs.bad(fs.line_no)
            fs.advance(rest)                          # (the windows and checksums go on over these bytes)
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
        fs.rows += 1
        self._rows_total += 1
        rec = ev.parse_line(raw) if len(raw) <= MAX_LINE else None
        if rec is None:                               # not JSON, not an object, nested too deep, too long
            fs.bad(fs.line_no)
            return True
        fs.checker.feed(rec, (fs.name, fs.line_no))   # the row is kept only after the check took it
        fs.records.append(_slim(rec, self._cache))
        new.append(rec)
        self._note_session(fs, rec)
        return True

    def _note_session(self, fs: _File, rec: dict) -> None:
        """Keep, per open session, the time of its last row (to notice a session that went quiet), and
        which file holds which session (a session in two files is checked as a whole again)."""
        sid = rec.get("session_id")
        if "v" not in rec or not ev._valid_sid(sid):
            return
        if self._mode == "directory":
            owner = self._sid_owner.setdefault(sid, fs.name)
            if owner != fs.name and not self._overlap:
                self._overlap = True
                self._version += 1
        ts = logmodel._num(rec.get("ts"))
        if ts is not None and sid not in fs.ended:
            fs.last_ts[sid] = ts
        if rec.get("event") == "session_end":
            fs.ended.add(sid)
            fs.last_ts.pop(sid, None)

    def _error(self, exc: BaseException) -> None:
        text = type(exc).__name__
        if text not in self._errors and len(self._errors) < MAX_ERRORS:
            self._errors.append(text)
        self._version += 1

    def _record_rewrite(self, exc: _Rewritten) -> None:
        if len(self._rewrites) < MAX_REWRITES:
            self._rewrites.append((exc.name, exc.why))

    def _hard_reset(self) -> None:
        """Forget everything that was read and start again: the log was changed behind our back (or
        the change was acknowledged). The findings about it stay (``acknowledge`` clears them)."""
        for name, fs in self._files.items():
            if fs.removed:
                self._gone.add(name)
        self._files = {}
        self._epoch += 1
        self._index_sig, self._index_starts = None, {}
        self._stale, self._flags = frozenset(), frozenset()
        self._sid_owner, self._overlap, self._overlap_res, self._overlap_version = {}, False, None, -1
        self._cache = {}
        self._rows_total = self._bytes_total = 0
        self._initial_done, self._full_at, self._last_check, self._rot = False, None, None, 0
        self._outside = 0
        self._notes = []
        self._mode = None
        self._version += 1

    def _update_time_state(self) -> None:
        """Changes that come from the clock, not from the files: a session that went quiet, a half line
        that has been held for too long."""
        now = self._now
        last: dict[str, float] = {}
        ended: set[str] = set()
        for fs in self._files.values():
            ended |= fs.ended
            for sid, ts in fs.last_ts.items():
                if ts > last.get(sid, ts - 1):
                    last[sid] = ts
        stale = frozenset(sid for sid, ts in last.items() if sid not in ended and now - ts > self.stale_after)
        flags = frozenset(name for name, fs in self._files.items()
                          if fs.partial and fs.partial_since is not None and now - fs.partial_since > self.stale_after)
        for name, fs in self._files.items():
            fs.flagged = name in flags
        if stale != self._stale or flags != self._flags:
            self._stale, self._flags = stale, flags
            self._version += 1

    # ------------------------------------------------------------------ the full check
    def _after_scan(self, now: float, more: bool) -> None:
        """Count the first complete reading as a check, then re-check every ``recheck_every`` seconds."""
        if more or self._recheck is None:
            return
        if not self._initial_done:
            self._initial_done = True
            self._note_check(now, self._consumed_total() <= MAX_CHECK_BYTES)
        elif self._last_check is None or now - self._last_check >= self._recheck:
            self._check_pass(now)

    def _consumed_total(self) -> int:
        return sum(f.consumed for f in self._files.values() if self._checkable(f))

    def _checkable(self, fs: _File) -> bool:
        return (fs.ino is not None and fs.consumed > 0 and not fs.removed and not fs.skipped
                and fs.name not in self._replaced)

    def _note_check(self, now: float, full: bool) -> None:
        self._last_check = now
        if full:
            self._full_at = now
        self._version += 1

    def _check_pass(self, now: float) -> None:
        """Read the consumed part again and compare the checksum of every 64 KB block with what was
        read the first time. Everything when that is at most ``MAX_CHECK_BYTES``; otherwise a
        stretch of blocks, the next stretch at the next check (so every block comes up in turn).
        A difference is ``log_rewritten``: the file was changed in the middle."""
        files = [f for f in (self._files[n] for n in sorted(self._files)) if self._checkable(f)]
        plan = []
        for fs in files:
            plan.extend((fs, i) for i in range(len(fs.blocks) + (1 if fs.blk_len else 0)))
        full = sum(f.consumed for f in files) <= MAX_CHECK_BYTES
        if not plan:
            self._note_check(now, full)
            return
        if not full:
            start = self._rot % len(plan)
            take = min(len(plan), max(1, MAX_CHECK_BYTES // BLOCK_BYTES))
            chosen = [plan[(start + i) % len(plan)] for i in range(take)]
            self._rot = (start + take) % len(plan)
        else:
            chosen = plan
        per_file: dict[str, list[int]] = {}
        order: list[_File] = []
        for fs, i in chosen:
            if fs.name not in per_file:
                per_file[fs.name] = []
                order.append(fs)
            per_file[fs.name].append(i)
        for fs in order:
            path = self.path / fs.name if self._mode == "directory" else self.path
            try:
                fd = os.open(path, _OPEN_FLAGS)
            except OSError:
                continue                               # the next scan says what happened to it
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    continue
                if (st.st_ino, st.st_dev) != (fs.ino, fs.dev):
                    raise _Rewritten(fs.name, "replaced")
                if st.st_size < fs.consumed:
                    raise _Rewritten(fs.name, "shorter")
                for i in per_file[fs.name]:
                    whole = i < len(fs.blocks)
                    want = fs.blocks[i] if whole else fs.blk.digest()
                    length = fs.block if whole else fs.blk_len
                    data = _pread_all(fd, length, i * fs.block)
                    if len(data) != length or hashlib.blake2b(data, digest_size=8).digest() != want:
                        raise _Rewritten(fs.name, "midfile")
            finally:
                os.close(fd)
        self._note_check(now, full)

    def _live_check(self, now: float) -> str:
        if (self._recheck is not None and self._full_at is not None
                and now - self._full_at <= 2 * self._recheck):
            return "full"
        return "partial"

    # ------------------------------------------------------------------ sessions in more than one file
    def _refresh_overlap(self) -> None:
        if self._overlap and self._overlap_version != self._version:
            self._overlap_res = self._reverify()
            self._overlap_version = self._version

    def _reverify(self) -> dict:
        """The check of the whole log in one go, read from the files again: used only when one session
        is in more than one file (then the per-file checks cannot be added up). Reads at most what was
        consumed of every file, by the same rules as the incremental reading."""
        checker = ev.LogChecker(True)
        for fs in self._ordered_files():
            if not fs.consumed:
                continue
            try:
                fd = os.open(self.path / fs.name, _OPEN_FLAGS)
            except OSError:
                continue
            try:
                line_no, pos, carry, skipping = 0, 0, b"", False
                while pos < fs.consumed:
                    chunk = _pread_all(fd, min(4 << 20, fs.consumed - pos), pos)
                    if not chunk:
                        break
                    pos += len(chunk)
                    buf, i = carry + chunk, 0
                    carry = b""
                    while True:
                        nl = buf.find(b"\n", i)
                        if nl < 0:
                            break
                        raw, i = buf[i:nl], nl + 1
                        if skipping:
                            skipping = False
                            continue
                        line_no += 1
                        raw = raw.rstrip(b"\r")
                        if not raw.strip(b" \t") or len(raw) > MAX_LINE:
                            continue
                        rec = ev.parse_line(raw)
                        if rec is not None:
                            checker.feed(rec, (fs.name, line_no))
                    carry = buf[i:]
                    if len(carry) > MAX_LINE:
                        line_no += 1
                        carry, skipping = b"", True
            finally:
                os.close(fd)
        return checker.result()

    # ------------------------------------------------------------------ the model
    def _ordered_files(self) -> list[_File]:
        key = lambda name: ev._log_sort_key(name, self._index_starts)  # noqa: E731
        if self._mode == "directory":
            return [self._files[n] for n in sorted(self._files, key=key)]
        return list(self._files.values())

    def _rebuild(self, now: float, key) -> None:
        began = time.perf_counter()
        try:
            text = json.dumps(self._build(now), allow_nan=False)
        except Exception as exc:                      # never hand the caller an exception for a log's content
            self._error(exc)
            text = json.dumps(logmodel.build_model(
                [], extra_problems=[f"tail_error: the model could not be built ({type(exc).__name__})"]))
        self._text, self._text_version, self._text_key = text, self._version, key
        self._built_at = now
        self._build_secs = time.perf_counter() - began

    def _build(self, now: float) -> dict:
        files = self._ordered_files()
        directory = self._mode == "directory"
        records: list[dict] = []
        origins: list[tuple[str, int]] = []
        for fs in files:
            records.extend(fs.records)
            origins.extend([(fs.name, 0)] * len(fs.records))
        if self._overlap and self._overlap_res is not None:
            res = self._overlap_res
        else:
            try:
                res = ev._combine([fs.checker for fs in files], directory)
            except ev._Overlap:                       # one session in more than one file, not seen so far
                self._overlap = True
                res = self._reverify()
        problems: list[str] = []
        warnings: list[str] = []
        for name, why in self._rewrites:
            problems.append(f"log_rewritten: Datei wurde ersetzt oder verändert ({name}: {_WHY.get(why, why)}); "
                            "alles neu gelesen")
        for name in sorted({fs.name for fs in files if fs.removed} | self._gone):
            problems.append(f"file_removed: {name}")
        for name, why in sorted(self._replaced.items()):
            problems.append(f"file_replaced: {name} (now: {why})")
        if self._errors:
            problems.append("tail_error: internal error while reading (" + ", ".join(self._errors) + ")")
        limited = [fs for fs in files if fs.limited]
        unread = sum(fs.unread for fs in limited)
        if limited:
            problems.append(f"log_limit_reached: reading stopped at {self._rows_total} rows and {self._bytes_total} bytes "
                            f"(limits: {self._max_records} rows, {self._max_bytes} bytes); {unread} bytes are not read")
        problems += self._notes                       # too_many_files
        skipped = [fs for fs in files if fs.skipped]
        for fs in skipped:
            warnings.append(f"file_skipped: {fs.name} ({fs.skipped})")
        refs = [r for fs in files for r in fs.bad_refs]
        flagged = [fs for fs in files if fs.flagged]
        for fs in flagged:
            refs.append(f"{fs.name}:{fs.line_no + 1}")
        unparsable = sum(fs.bad_n for fs in files) + len(flagged)
        sha = ""
        if not directory and len(files) == 1 and not files[0].partial and not files[0].skipping \
                and files[0].removed is False and files[0].sha is not None:
            sha = files[0].sha.hexdigest()
        truncated = {"files": self._outside, "skipped_files": len(skipped), "unread_bytes": unread}
        live = {"live_check": self._live_check(now), "live_checked_at": self._full_at,
                "rewritten_files": sorted({n for n, _w in self._rewrites}), "reset_count": self._reset_count,
                "loading": self._loading}
        return logmodel.build_model(
            records, origin={"kind": "directory" if directory else "file", "sha256": sha},
            now=self._now, stale_after=self.stale_after, origins=origins, directory=directory,
            extra_problems=problems, extra_warnings=warnings, unparsable=unparsable, unparsable_refs=refs,
            extra_truncated=truncated, live=live, _verified=res)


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
