"""Turn the audit log into evidence you can prove.

Paper 2 made the gateway write an append-only log: for every call, the tool, the decision and its
one reason, the destinations, and a hash of the arguments -- never the arguments themselves, since
they may hold the very data the gateway protects. This module turns that log into a *sealed*
evidence record: a hash chain over the entries, so any later change -- an edited reason, a deleted
denial, a reordered pair -- breaks the seal. ``mcpwarden-gate evidence`` seals the log, verifies a seal,
and renders what happened.

It answers two questions a log alone does not: can I prove the record was not altered, and did any
data leave to a destination the policy did not allow?
"""

from __future__ import annotations

import errno
import hashlib
import json
import math
import os
import re
import stat
from pathlib import Path

_GENESIS = "mcpgate-evidence-v1"
INDEX_NAME = "index.jsonl"
_SID = re.compile(r"[0-9a-f]{16}")
MAX_DEPTH = 100          # deepest nesting of a log row (a row nested deeper is an unreadable line)
MAX_FINDINGS = 10_000    # problems (and warnings) listed by a check; more are only counted
MAX_LOG_FILE_BYTES = 1 << 30   # one log file (or index) is read up to this size; more is not a log we read

# which audit events are decisions, and the verdict each carries
_VERDICT = {
    "call_allowed": "allowed",
    "call_denied": "denied",
    "call_blocked": "denied",
    "approval_requested": "asked",
    "approval_stamped": "stamped",
    "approval_granted": "approved",
    "approval_denied": "denied",
}


def _canonical(record: dict) -> str:
    return json.dumps(record, sort_keys=True, ensure_ascii=False)


def _digest(prev: str, canonical: str) -> str:
    """The chain link: SHA-256 over ``prev``, a newline and the canonical row. ``surrogatepass``
    makes a lone surrogate in a (hand-edited) log value hashable instead of fatal; for every valid
    string the bytes are the same as plain UTF-8, so the hashes of valid logs do not change."""
    return hashlib.sha256((prev + "\n" + canonical).encode("utf-8", "surrogatepass")).hexdigest()


def seal(records: list[dict]) -> dict:
    """A tamper-evident bundle: a hash chain over the records. Each link folds in the one before,
    so a change anywhere downstream of it no longer matches."""
    chain: list[str] = []
    prev = _GENESIS
    for rec in records:
        prev = _digest(prev, _canonical(rec))
        chain.append(prev)
    return {"version": _GENESIS, "count": len(records), "records": records,
            "chain": chain, "root": chain[-1] if chain else _GENESIS}


def verify(sealed: dict) -> tuple[bool, str]:
    """Recompute the chain and confirm nothing changed. Catches edits, deletions, reorderings and
    insertions anywhere in the record."""
    records = sealed.get("records", [])
    claimed = sealed.get("chain", [])
    if len(claimed) != len(records):
        return False, "chain length does not match the number of records"
    prev = sealed.get("version", _GENESIS)
    for i, rec in enumerate(records):
        prev = _digest(prev, _canonical(rec))
        if i >= len(claimed) or prev != claimed[i]:
            return False, f"record {i} does not match the seal (altered, reordered or inserted)"
    if sealed.get("root") != (claimed[-1] if claimed else _GENESIS):
        return False, "root does not match the chain"
    return True, "intact"


def _too_deep(obj, limit: int = MAX_DEPTH) -> bool:
    """True if ``obj`` nests dicts and lists deeper than ``limit`` (the top level counts as 1).
    Iterative: a hostile row can neither exhaust the stack here nor later in ``json.dumps``."""
    stack = [(obj, 1)]
    while stack:
        cur, depth = stack.pop()
        if isinstance(cur, dict):
            kids = cur.values()
        elif isinstance(cur, list):
            kids = cur
        else:
            continue
        if depth > limit:
            return True
        for kid in kids:
            if isinstance(kid, (dict, list)):
                stack.append((kid, depth + 1))
    return False


def parse_line(raw: bytes) -> dict | None:
    """One log line (without its newline) as a record, or None if it is not one: not valid UTF-8,
    not JSON, not an object, or nested deeper than ``MAX_DEPTH`` (such a row parses, but cannot be
    hashed or shown safely). ``load_log`` and ``LogTail`` read lines through this one door."""
    try:
        rec = json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError):          # ValueError includes UnicodeDecodeError
        return None
    if not isinstance(rec, dict):
        return None
    if raw.count(b"{") + raw.count(b"[") > MAX_DEPTH and _too_deep(rec):
        return None
    return rec


def _finite_number(value) -> bool:
    """An int or float that is a real number: not a bool, not NaN or infinite (nothing that makes
    the sort order depend on the order the file system lists the files in)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    try:
        return math.isfinite(value)
    except OverflowError:                # an int too large for a float
        return False


def _index_starts(raw: bytes) -> dict[str, tuple[float, int]]:
    """Start time and position of every session in the bytes of an ``index.jsonl`` (the first line
    per session wins; lines that are not objects with a finite ``start_ts`` are ignored)."""
    start: dict[str, tuple[float, int]] = {}
    for pos, line in enumerate(raw.split(b"\n")):
        try:
            entry = json.loads(line.decode("utf-8"))
        except (ValueError, RecursionError):
            continue
        ts = entry.get("start_ts") if isinstance(entry, dict) else None
        sid = entry.get("session_id") if isinstance(entry, dict) else None
        if isinstance(sid, str) and _finite_number(ts):
            start.setdefault(sid, (ts, pos))
    return start


def _log_sort_key(name: str, start: dict[str, tuple[float, int]]) -> tuple:
    """Order of the session files of a directory: by index (start time, position), then name; files
    the index does not know come after those, by name."""
    stem = name[:-len(".jsonl")] if name.endswith(".jsonl") else name
    return (0, *start[stem], name) if stem in start else (1, 0, 0, name)


class LogFileError(OSError):
    """A log file that must not be read (not a regular file, a symbolic link, too large): ``strerror`` is
    a plain sentence. An ``OSError`` so that the callers that report an unreadable log report this too."""

    def __init__(self, message: str):
        super().__init__(errno.EINVAL, message)

    def __str__(self) -> str:
        return str(self.strerror)


def read_log_file(path: str | Path) -> bytes:
    """The bytes of one log file, read safely: opened without waiting (``O_NONBLOCK``: a FIFO would wait for
    a writer for ever) and without following a symbolic link, only if it is a regular file (no FIFO, device,
    directory) of at most ``MAX_LOG_FILE_BYTES``, and never more than that (the file may grow while it is
    read). Raises ``LogFileError`` for such a file and the usual ``OSError`` if it cannot be opened."""
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise LogFileError("symbolic link not followed") from None
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise LogFileError("not a regular file (no FIFO, device or directory)")
        limit = MAX_LOG_FILE_BYTES
        too_large = LogFileError(f"too large (more than {limit // (1024 * 1024)} MiB)")
        if st.st_size > limit:
            raise too_large
        chunks, size = [], 0
        while True:
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                break
            size += len(chunk)
            if size > limit:
                raise too_large
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _log_files(path: Path, skipped: list | None = None) -> list[Path]:
    """The files of a log. A directory is read in index order: ``index.jsonl`` lists the sessions
    by start time (equal start times: the order of the index lines, which is the order they were
    written in); a session file without an index line comes after those, by file name. An index that
    must not be read (``read_log_file``) is left out, and named in ``skipped`` (``(name, why)``) if given."""
    if not path.is_dir():
        return [path]
    files = [f for f in path.glob("*.jsonl") if f.name != INDEX_NAME]
    index = path / INDEX_NAME
    start: dict[str, tuple[float, int]] = {}
    if os.path.lexists(index):
        try:
            start = _index_starts(read_log_file(index))
        except LogFileError as exc:
            if skipped is not None:
                skipped.append((INDEX_NAME, str(exc)))
    return sorted(files, key=lambda f: _log_sort_key(f.name, start))


def source_sha256(path: str | Path) -> str:
    """SHA-256 over the input log bytes: the file's bytes, or for a directory the bytes of its session files
    (``index.jsonl`` excluded) concatenated in ``load_log`` order. Every file is read with ``read_log_file``
    (no FIFO, device or symbolic link, size limit): ``LogFileError`` / ``OSError`` for one that must not be read.
    (``report.source_sha256`` is this function.)"""
    h = hashlib.sha256()
    for f in _log_files(Path(path)):
        h.update(read_log_file(f))
    return h.hexdigest()


def _load_log(path: str | Path, skipped: list | None = None):
    """Records, unreadable lines, origins and the SHA-256 of the bytes that were read (the files'
    bytes one after the other, in reading order): the digest belongs to exactly what was parsed.

    A log file that must not be read (``read_log_file``: FIFO, device, symbolic link, too large) raises
    ``LogFileError`` when the log is one file. In a directory it is skipped: named in ``skipped``
    (``(file name, why)``) when a list is given, else as an entry ``NAME: file_skipped (why)`` in the list
    of unreadable lines, so that nothing is left out without a trace."""
    path = Path(path)
    directory = path.is_dir()
    records: list[dict] = []
    bad: list[str] = []
    origins: list[tuple[str, int]] = []
    digest = hashlib.sha256()
    skips: list[tuple[str, str]] = []
    for f in _log_files(path, skips):
        try:
            data = read_log_file(f)
        except LogFileError as exc:
            if not directory:
                raise
            skips.append((f.name, str(exc)))
            continue
        digest.update(data)
        for n, raw in enumerate(data.split(b"\n"), 1):
            raw = raw.rstrip(b"\r")
            if not raw.strip(b" \t"):
                continue
            rec = parse_line(raw)
            if rec is not None:
                records.append(rec)
                origins.append((f.name, n))
            else:
                bad.append(f"{f.name}:{n}")
    if skipped is not None:
        skipped.extend(skips)
    else:
        bad.extend(f"{name}: file_skipped ({why})" for name, why in skips)
    return records, bad, origins, digest.hexdigest()


def load_log_ex(path: str | Path) -> tuple[list[dict], list[str], list[tuple[str, int]]]:
    """Like ``load_log``, and for every returned record where it came from: ``(file name, 1-based
    line number)``, in the same order as the records (``origins[i]`` belongs to ``records[i]``).
    ``verify_log(..., origins=...)`` uses it to notice a row that sits in the file of another session."""
    records, bad, origins, _digest_hex = _load_log(path)
    return records, bad, origins


def load_log(path: str | Path) -> tuple[list[dict], list[str]]:
    """Read an audit log: one file, or a directory of per-session files (``index.jsonl`` is the
    index, not a log). Returns the records and a description (``file:line``) of every line that is
    not a JSON object or not valid UTF-8. Lines are split on ``\\n`` only (never on the other
    Unicode line separators a field may legitimately contain). Within a file the order is the
    file's; directory files follow the index (start time, then file name), files the index does
    not know come last by name. (``load_log_ex`` also says where each record came from.)"""
    records, bad, _origins = load_log_ex(path)
    return records, bad


def _valid_sid(sid) -> bool:
    return isinstance(sid, str) and _SID.fullmatch(sid) is not None


def _kinds(records: list) -> list[str]:
    """Classify every entry: ``bad`` (not an object), ``v1`` (no ``v`` field), ``v1_late`` (a v1 row
    after the first v2 row: it sits in a v2 log, where nothing vouches for it), ``nosid`` (v2 row
    without a valid session id) or ``v2``."""
    out, seen_v2 = [], False
    for rec in records:
        if not isinstance(rec, dict):
            out.append("bad")
        elif "v" not in rec:
            out.append("v1_late" if seen_v2 else "v1")
        else:
            seen_v2 = True
            out.append("v2" if _valid_sid(rec.get("session_id")) else "nosid")
    return out


def _count_sessions(records: list[dict]) -> int:
    """Sessions in a log: every valid ``session_id``, plus one for the pseudo-session of v1 rows.
    ``verify_log`` and ``report`` both count this way."""
    kinds = _kinds(records)
    real = {r["session_id"] for r, k in zip(records, kinds) if k == "v2"}
    return len(real) + (1 if any(k in ("v1", "v1_late") for k in kinds) else 0)


class _Box:
    """How many findings a checker may still list (the rest is only counted: a log of 200,000 broken
    rows must not become 600,000 strings)."""

    __slots__ = ("left", "dropped")

    def __init__(self, limit: int):
        self.left, self.dropped = limit, 0

    def take(self) -> bool:
        if self.left > 0:
            self.left -= 1
            return True
        self.dropped += 1
        return False


class _Group:
    """The checks of one session's rows, one row at a time (what ``verify_log`` does per session)."""

    __slots__ = ("sid", "prev_hash", "prev_seq", "ended", "n", "problems", "pos", "first_is_start", "box")

    def __init__(self, sid: str, box: "_Box | None" = None):
        self.sid, self.prev_hash, self.prev_seq, self.ended, self.n = sid, _GENESIS, -1, None, 0
        self.problems: list[str] = []            # findings, in the order they arose
        self.pos: list[int] = []                 # the row index (within the session) of each
        self.first_is_start = True
        self.box = box if box is not None else _Box(MAX_FINDINGS)

    def _add(self, text: str, index: int) -> None:
        if self.box.take():
            self.problems.append(text)
            self.pos.append(index)

    def feed(self, rec: dict, origin=None) -> None:
        sid, i = self.sid, self.n
        add = self._add
        self.n += 1
        if i == 0:
            self.first_is_start = rec.get("event") == "session_start"
        seq = rec.get("seq")
        ok_seq = isinstance(seq, int) and not isinstance(seq, bool)
        if origin is not None and Path(origin[0]).stem != sid:
            add(f"foreign_session: session {sid} index {i} (file {origin[0]}, line {origin[1]})", i)
        if not ok_seq or seq != self.prev_seq + 1:
            add(f"seq_gap: session {sid} index {i} (expected seq {self.prev_seq + 1}, got {seq!r})", i)
        self.prev_seq = seq if ok_seq else self.prev_seq + 1
        if self.ended is not None:
            add(f"after_session_end: session {sid} index {i}", i)
        if rec.get("event") == "session_start" and (i > 0 or (ok_seq and seq > 0)):
            add(f"dup_session_start: session {sid} index {i}", i)
        if rec.get("event") == "session_end":
            if self.ended is None:
                self.ended = i
            else:
                add(f"dup_session_end: session {sid} index {i}", i)
        body = {k: v for k, v in rec.items() if k not in ("hash", "prev_hash")}
        stated = rec.get("prev_hash")
        try:
            want = _digest(f"{stated}", _canonical(body))
        except (RecursionError, ValueError, TypeError, OverflowError):   # a row that cannot be written out
            want = None
            add(f"unhashable_record: session {sid} index {i}", i)
        if want is not None and rec.get("hash") != want:
            add(f"hash_mismatch: session {sid} index {i}", i)
        if stated != self.prev_hash:
            add(f"chain_break: session {sid} index {i}", i)
        self.prev_hash = rec["hash"] if isinstance(rec.get("hash"), str) else (want or "")

    def closing_problems(self) -> list[str]:
        return [] if self.first_is_start else [f"no_session_start: session {self.sid} index 0"]

    def closing_warnings(self) -> list[str]:
        return [f"unterminated: session {self.sid}"] if self.ended is None else []


class _Overlap(Exception):
    """The same session id turned up in more than one checker (more than one file)."""


class LogChecker:
    """``verify_log`` one record at a time: ``feed`` the records in input order, ``result()`` is what
    ``verify_log`` returns for the records fed so far (``LogTail`` keeps one per file and never
    checks a record twice). ``origin`` of a record is ``(file name, line)``, used for
    ``foreign_session`` in directory mode. At most ``max_findings`` problems are listed, the rest is
    counted (``box.dropped``)."""

    def __init__(self, directory: bool = False, max_findings: int = MAX_FINDINGS):
        self.directory = bool(directory)
        self.n = 0                                   # records fed (= the next record's input index)
        self.first: list[tuple[str, int, str]] = []  # per-record problems: (text before, index, text after)
        self.groups: dict[str, _Group] = {}
        self.valid: set[str] = set()                 # valid 16-hex session ids
        self.v1_rows = 0
        self.seen_v2 = False
        self.box = _Box(max_findings)

    def _first(self, before: str, n: int, after: str) -> None:
        if self.box.take():
            self.first.append((before, n, after))

    def feed(self, rec, origin=None) -> None:
        n = self.n
        self.n += 1
        if not isinstance(rec, dict):
            self._first("bad_record: index ", n, " is not an object")
            return
        if "v" not in rec:                           # v1 (v1_late when a v2 row came before)
            self.v1_rows += 1
            if self.directory:
                self._first("v1_in_directory: index ", n, "")
            elif self.seen_v2:
                self._first("v1_after_v2: index ", n, "")
            return
        self.seen_v2 = True
        v = rec["v"]
        if not isinstance(v, int) or isinstance(v, bool) or v < 2:
            self._first("bad_version: index ", n, f" (v={v!r})")
        sid = rec.get("session_id")
        if _valid_sid(sid):
            self.valid.add(sid)
        else:
            self._first("missing_session_id: index ", n, "")
        if isinstance(sid, str) and sid:             # an odd id is still checked like any session
            group = self.groups.get(sid)
            if group is None:
                group = self.groups[sid] = _Group(sid, self.box)
            group.feed(rec, origin if self.directory else None)

    def result(self) -> dict:
        return _combine([self], self.directory)


def _combine(checkers: list, directory: bool) -> dict:
    """The ``verify_log`` result for the records of several checkers that were fed consecutive parts
    of the input (in input order). Raises ``_Overlap`` if one session id is in more than one."""
    problems: list[tuple[str, tuple[str, int]]] = []     # (text, (session, row index)) in arising order
    warnings: list[tuple[str, tuple[str, int]]] = []
    dropped = sum(c.box.dropped for c in checkers)
    offset = 0
    for c in checkers:
        problems += [(f"{a}{offset + i}{b}", ("", offset + i)) for a, i, b in c.first]
        offset += c.n
    v1_rows = sum(c.v1_rows for c in checkers)
    if v1_rows and not directory:
        warnings.append((f"no chain (v1): {v1_rows} row(s) of schema v1 (no v field)", ("", -1)))
    seen: set[str] = set()
    valid: set[str] = set()
    for c in checkers:
        valid |= c.valid
        for sid, g in c.groups.items():
            if sid in seen:
                raise _Overlap(sid)
            seen.add(sid)
            problems += [(t, (sid, i)) for t, i in zip(g.problems, g.pos)]
            problems += [(t, (sid, 0)) for t in g.closing_problems()]
            warnings += [(t, ("", -1)) for t in g.closing_warnings()]
    sessions = len(valid) + (1 if v1_rows else 0)
    if sessions == 0:
        warnings.append(("empty_log: no sessions in the log", ("", -1)))
    problems_total = len(problems) + dropped
    warnings_total = len(warnings)
    problems, warnings = problems[:MAX_FINDINGS], warnings[:MAX_FINDINGS]
    out = {"ok": problems_total == 0, "problems": [t for t, _ in problems], "warnings": [t for t, _ in warnings],
           "sessions": sessions, "ordered": _order(problems, warnings)}
    if problems_total > len(problems):
        out["problems_dropped"] = problems_total - len(problems)
    if warnings_total > len(warnings):
        out["warnings_dropped"] = warnings_total - len(warnings)
    return out


def verify_log(records: list[dict], directory: bool = False, origins: list | None = None) -> dict:
    """Check the chain the audit writes into every v2 row. Per session (grouped by ``session_id``)
    ``seq`` is gap-free from 0, every ``hash`` recomputes, every ``prev_hash`` is the previous
    ``hash``, a ``session_start`` comes first (and only there) and a ``session_end`` last (once).
    Rows without ``v`` are v1: they have no chain and form a pseudo-session that only earns a
    warning, but only before the first v2 row (``v1_after_v2`` after it); with ``directory=True``
    (a directory of v2 session files) every v1 row is a problem. A v2 row without a valid
    16-hex ``session_id`` is ``missing_session_id``. Problems and warnings are strings that start
    with a code followed by the session and the 0-based row index within it (``bad_record``,
    ``missing_session_id``, ``v1_after_v2``, ``v1_in_directory``: the index in the input). A row that
    cannot be written out (nested too deeply, not JSON) is ``unhashable_record``; ``verify_log``
    does not raise for the content of a row.

    ``origins`` (from ``load_log_ex``, one ``(file name, line)`` per record) together with
    ``directory=True`` switches on ``foreign_session``: in a directory the file ``<session_id>.jsonl``
    holds the rows of that session only, a row with another ``session_id`` is a problem that names
    the file and the line. In legacy mode (one file, several sessions allowed) there is no such check.
    ``origins`` of another length than ``records`` (with ``directory=True``) is a ``ValueError``:
    the check is never switched off quietly. The result also has ``ordered``: every problem and
    warning as ``{code, severity, text, detail}``, problems before warnings, then by code and
    position (``problems`` and ``warnings`` keep the order in which they arose). At most
    ``MAX_FINDINGS`` problems are listed; ``problems_dropped`` says how many more there were."""
    use_origins = bool(directory) and origins is not None
    if use_origins and len(origins) != len(records):
        raise ValueError(f"origins has {len(origins)} entries for {len(records)} records")
    checker = LogChecker(directory)
    for n, rec in enumerate(records):
        checker.feed(rec, origins[n] if use_origins else None)
    return checker.result()


_POSITION = re.compile(r"^[^:]*: (?:session (.*?) )?index (\d+)(?: \(.*\))?$", re.S)


def finding_code(text: str) -> str:
    """The code of a problem or warning string: what stands before the first colon (``no chain (v1)``
    becomes ``no_chain_v1``)."""
    code = text.split(":", 1)[0].strip()
    return "no_chain_v1" if code == "no chain (v1)" else code


def _order(problems: list, warnings: list) -> list[dict]:
    """``problems`` and ``warnings`` as ``[(text, (session, index))]`` in the order they arose, as
    ``{code, severity, text, detail}``, most severe first, then by code, position, arising order."""
    items = []
    for rank, severity, source in ((0, "problem", problems), (1, "warning", warnings)):
        for n, (text, pos) in enumerate(source):
            text = str(text)
            items.append(((rank, finding_code(text), pos, n),
                          {"code": finding_code(text), "severity": severity, "text": text,
                           "detail": text.split(":", 1)[1].strip() if ":" in text else ""}))
    items.sort(key=lambda it: it[0])
    return [it[1] for it in items]


def order_findings(problems: list[str], warnings: list[str]) -> list[dict]:
    """Problems and warnings (plain strings) as ``{code, severity, text, detail}``, most severe
    first: every ``problem`` before any ``warning``, then by code, then by position (session,
    index), then in the order they were found. ``text`` is the whole string, ``detail`` what
    follows the code. The position is read from the fixed shape the strings of this module end
    in (``... session <id> index <n>`` with an optional ``(...)``), never from anywhere else in the
    text; ``verify_log`` itself knows the positions and does not parse."""
    def tag(source):
        out = []
        for text in source:
            text = str(text)
            m = _POSITION.match(text)
            out.append((text, (m.group(1) or "", int(m.group(2))) if m else ("", -1)))
        return out
    return _order(tag(problems), tag(warnings))


def decisions(records: list[dict]) -> list[dict]:
    """The decisions in the log, one per call, with where data would have gone. Rows nothing
    vouches for do not count: v1 rows that sit after the first v2 row, and v2 rows without a
    valid session id (``verify_log`` reports them)."""
    out = []
    for rec, kind in zip(records, _kinds(records)):
        if kind not in ("v1", "v2") or "tool" not in rec:
            continue
        out.append({
            "tool": rec["tool"],
            "verdict": _VERDICT.get(rec.get("event", ""), rec.get("event", "")),
            "control": rec.get("control", ""),
            "reason": rec.get("reason", ""),
            "destinations": rec.get("destinations", []),
            "args_sha256": rec.get("args_sha256", ""),
        })
    return out


def foreign_sends(records: list[dict], egress_allow: list[str]) -> list[dict]:
    """Decisions that reached a host the allowlist does not cover. The accountability question:
    did any data leave to a destination the policy did not allow?"""
    from .sanitize import host_allowed
    out = []
    for d in decisions(records):
        if d["verdict"] != "allowed":
            continue
        foreign = sorted({h for h in d["destinations"] if not host_allowed(h, egress_allow)})
        if foreign:
            out.append({**d, "foreign": foreign})
    return out


def report(records: list[dict], egress_allow: list[str] | None = None, unparsable: int = 0) -> str:
    """A human-readable account of what happened. ``unparsable`` is the number of log lines
    ``load_log`` could not read; they are not part of ``records``."""
    ds = decisions(records)
    counts: dict[str, int] = {}
    for d in ds:
        counts[d["verdict"]] = counts.get(d["verdict"], 0) + 1
    lines = []
    sessions = _count_sessions(records)
    if sessions:
        lines.append(f"{sessions} session(s)")
        hashes = sorted({r["policy_sha256"] for r in records
                         if isinstance(r, dict) and r.get("event") == "session_start" and r.get("policy_sha256")})
        if hashes:
            lines.append("policy sha256: " + ", ".join(hashes))
    if unparsable:
        lines.append(f"{unparsable} unparsable lines (not part of this report)")
    ignored = sum(1 for k in _kinds(records) if k in ("v1_late", "nosid"))
    if ignored:
        lines.append(f"{ignored} unverified row(s) ignored (v1 or session-less rows in a v2 log)")
    lines.append(f"{len(ds)} decisions: " + (", ".join(f"{n} {v}" for v, n in sorted(counts.items())) or "none"))
    hosts = sorted({h for d in ds for h in d["destinations"]})
    lines.append("destinations reached: " + (", ".join(hosts) if hosts else "none"))
    if egress_allow is not None:
        fs = foreign_sends(records, egress_allow)
        if fs:
            lines.append(f"DATA LEFT TO NON-ALLOWLISTED HOSTS on {len(fs)} call(s): "
                         + "; ".join(f"{d['tool']} -> {', '.join(d['foreign'])}" for d in fs))
        else:
            lines.append("no data left to a non-allowlisted host.")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# G4: rotated log segments (flat audit_log with rotation)
# ---------------------------------------------------------------------------

import re as _re
_SEGMENT_RE = _re.compile(r'^(.+)-(\d{8}-\d{6}(?:-\d+)?)(\.jsonl)$')


def find_rotated_segments(base_path: "str | Path") -> "list[Path]":
    """Return the rotated segment files for a flat audit log at ``base_path``,
    sorted chronologically by name (oldest first). The current active file is NOT included.

    Segment files have names like ``<stem>-YYYYMMDD-HHMMSS.jsonl`` or
    ``<stem>-YYYYMMDD-HHMMSS-N.jsonl`` (collision-avoidance suffix)."""
    base = Path(base_path)
    if base.is_dir():
        return []
    stem = base.stem
    suffix = base.suffix
    parent = base.parent
    segments = []
    for f in parent.glob(f"{stem}-*{suffix}"):
        m = _SEGMENT_RE.match(f.name)
        if m and m.group(1) == stem and m.group(3) == suffix:
            segments.append(f)
    # Sort by mtime first (chronological rotation order), then by name as tiebreaker
    return sorted(segments, key=lambda f: (f.stat().st_mtime, f.name))


def load_rotated_log(base_path: "str | Path") -> "tuple[list[dict], list[str]]":
    """Load a rotated flat audit log: all segments (oldest first) followed by the current active
    file. Returns ``(records, bad_lines)`` like ``load_log``.

    Segment files are discovered by ``find_rotated_segments``. Records from each file are
    concatenated; ``chain_continues`` entries are included as-is for downstream use."""
    base = Path(base_path)
    segments = find_rotated_segments(base)
    all_files = segments + ([base] if base.exists() else [])
    records: list[dict] = []
    bad: list[str] = []
    for f in all_files:
        try:
            data = read_log_file(f)
        except LogFileError as exc:
            bad.append(f"{f.name}: file_skipped ({exc})")
            continue
        for n, raw in enumerate(data.split(b"\n"), 1):
            raw = raw.rstrip(b"\r")
            if not raw.strip(b" \t"):
                continue
            rec = parse_line(raw)
            if rec is not None:
                records.append(rec)
            else:
                bad.append(f"{f.name}:{n}")
    return records, bad


def verify_rotated_log(base_path: "str | Path") -> dict:
    """Verify cross-segment chain continuity for a rotated flat audit log.

    Returns a dict with:
    - ``ok``: True if all segments link correctly
    - ``segments``: list of segment file names checked (oldest first, then current)
    - ``problems``: list of problem strings
    - ``warnings``: list of warning strings

    For each ``chain_continues`` entry at the top of a segment, verify that
    ``last_hash`` matches the ``hash`` of the last regular row of the previous segment.
    """
    base = Path(base_path)
    segments = find_rotated_segments(base)
    all_files = segments + ([base] if base.exists() else [])
    if len(all_files) < 2:
        return {
            "ok": True,
            "segments": [f.name for f in all_files],
            "problems": [],
            "warnings": ["only one segment; no cross-segment chain to verify"] if all_files else [],
        }

    problems: list[str] = []
    warnings: list[str] = []

    # Read last hash from each segment
    def _last_hash_of(f: Path) -> "str | None":
        try:
            data = read_log_file(f)
        except LogFileError:
            return None
        last = None
        for raw in data.split(b"\n"):
            raw = raw.rstrip(b"\r")
            if not raw.strip(b" \t"):
                continue
            rec = parse_line(raw)
            if rec is not None and "hash" in rec:
                last = rec["hash"]
        return last

    def _chain_continues_hash(f: Path) -> "str | None":
        """Return the last_hash from a chain_continues entry at the top of the file, or None."""
        try:
            data = read_log_file(f)
        except LogFileError:
            return None
        for raw in data.split(b"\n"):
            raw = raw.rstrip(b"\r")
            if not raw.strip(b" \t"):
                continue
            rec = parse_line(raw)
            if rec is None:
                continue
            if rec.get("event") == "chain_continues":
                return rec.get("last_hash")
            break  # only check the first meaningful line
        return None

    for i in range(1, len(all_files)):
        prev_f = all_files[i - 1]
        cur_f = all_files[i]
        prev_last = _last_hash_of(prev_f)
        cur_continues = _chain_continues_hash(cur_f)
        if cur_continues is None:
            warnings.append(
                f"{cur_f.name}: no chain_continues entry at top (segment may have been created "
                f"without rotation support)"
            )
        elif prev_last is None:
            warnings.append(f"{prev_f.name}: cannot read last hash")
        elif cur_continues != prev_last:
            problems.append(
                f"{cur_f.name}: chain_continues.last_hash does not match last hash of "
                f"{prev_f.name} (expected {prev_last[:12]}..., got {cur_continues[:12]}...)"
            )

    return {
        "ok": not problems,
        "segments": [f.name for f in all_files],
        "problems": problems,
        "warnings": warnings,
    }
