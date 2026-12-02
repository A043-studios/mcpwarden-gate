"""A small TOML v1.0 lexer for the text surgery of the settings page (docs/SPEC-manage.md 3.1).

It turns bytes into headers, key/value entries, comments and arrays with byte offsets. It runs in one forward
pass (no backtracking regular expressions), with a token budget and a time budget. Anything it does not
understand raises ``ManageError("cannot_edit_safely", line=N)``; the message never holds file content.

Line ends are only ``\\n`` and ``\\r\\n`` (``str.splitlines`` is never used).
"""
from __future__ import annotations

import bisect
import re
import time
try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib  # type: ignore[no-redef]
from dataclasses import dataclass, field

from .manage_types import ManageError

MAX_TOKENS = 1_000_000
TIME_BUDGET_S = 2.0
MAX_DEPTH = 100

_WS = b" \t"
_BARE = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-")
_SCALAR_END = frozenset(b" \t\r\n,]}#")
_SIMPLE_HEADER = re.compile(rb'(?:[A-Za-z0-9_-]+|"[^"\\\n\r]*")(?:\.(?:[A-Za-z0-9_-]+|"[^"\\\n\r]*"))*')


def unsafe(line: int | None = None) -> ManageError:
    return ManageError("cannot_edit_safely", None, line if line and line > 0 else 1)


@dataclass
class Elem:
    start: int
    end: int
    kind: str                    # "str" | "mlstr" | "arr" | "inl" | "other"
    value: str | None            # the decoded text of a string
    line: int                    # 1-based line of the first byte
    end_line: int


@dataclass
class Arr:
    start: int                   # offset of "["
    end: int                     # offset after "]"
    elems: list[Elem] = field(default_factory=list)
    comments: list[tuple[int, int, int]] = field(default_factory=list)    # (start, end, line) inside the array
    line: int = 1
    end_line: int = 1


@dataclass
class Comment:
    start: int
    end: int
    line: int
    own_line: bool


@dataclass
class Header:
    path: tuple[str, ...]
    is_array: bool
    start: int                   # offset of the first byte of the header line
    end: int                     # offset after the closing bracket(s)
    line_end: int                # offset after the line end of the header line
    line: int
    simple: bool


@dataclass
class Entry:
    table: int                   # index into headers, -1 for the root table
    key: tuple[str, ...]
    simple: bool                 # one key, bare or double-quoted without escapes
    start: int                   # offset of the first byte of the first line
    val_start: int
    val_end: int
    line_end: int                # offset after the line end of the last line of the statement
    line: int
    end_line: int
    kind: str
    arr: Arr | None
    indent: bytes


@dataclass
class Lexed:
    data: bytes
    eol: bytes
    line_starts: list[int]
    headers: list[Header] = field(default_factory=list)
    entries: list[Entry] = field(default_factory=list)
    comments: list[Comment] = field(default_factory=list)
    dotted: dict[tuple[str, ...], int] = field(default_factory=dict)       # D: path -> first line
    keyed: set = field(default_factory=set)         # the paths of D that a dotted KEY (not only an inline table) defines
    array_tables: dict[tuple[str, ...], int] = field(default_factory=dict)  # A: path -> first line

    def line_of(self, pos: int) -> int:
        return bisect.bisect_right(self.line_starts, pos)

    def line_start(self, line: int) -> int:
        return self.line_starts[line - 1]


class _Scanner:
    """The part of the lexer that works on any buffer (a whole file or the span of one array)."""

    def __init__(self, buf: bytes, deadline: float | None = None):
        self.b = buf
        self.n = len(buf)
        self.tokens = 0
        self.deadline = deadline if deadline is not None else time.monotonic() + TIME_BUDGET_S
        self.line_starts = [0] + [i + 1 for i, c in enumerate(buf) if c == 10]
        self.comments: list[Comment] = []
        self.dotted: dict[tuple, int] = {}
        self.keyed: set = set()

    # --- helpers
    def line_of(self, pos: int) -> int:
        return bisect.bisect_right(self.line_starts, pos)

    def err(self, pos: int) -> ManageError:
        return unsafe(self.line_of(min(max(pos, 0), max(self.n - 1, 0))))

    def tick(self, pos: int) -> None:
        self.tokens += 1
        if self.tokens > MAX_TOKENS:
            raise self.err(pos)
        if self.tokens & 255 == 0 and time.monotonic() > self.deadline:
            raise self.err(pos)

    def skip_ws(self, i: int) -> int:
        b, n = self.b, self.n
        while i < n and b[i] in _WS:
            i += 1
        return i

    def eol_at(self, i: int) -> int:
        """Length of the line end at ``i`` (0 if none); a lone CR is an error."""
        b = self.b
        if i < self.n and b[i] == 10:
            return 1
        if i < self.n and b[i] == 13:
            if i + 1 < self.n and b[i + 1] == 10:
                return 2
            raise self.err(i)
        return 0

    def comment_end(self, i: int) -> int:
        """End of a comment that starts at ``i`` (the line end is not part of it)."""
        b, n = self.b, self.n
        j = i
        while j < n and b[j] != 10 and b[j] != 13:
            j += 1
        if j < n and b[j] == 13 and not (j + 1 < n and b[j + 1] == 10):
            raise self.err(j)
        return j

    # --- keys
    def parse_key(self, i: int) -> tuple[str, bool, int]:
        """One key at ``i``: (text, simple, end)."""
        b, n = self.b, self.n
        if i >= n:
            raise self.err(i)
        c = b[i]
        if c in _BARE:
            j = i
            while j < n and b[j] in _BARE:
                j += 1
            return b[i:j].decode("ascii"), True, j
        if c == 34:                                   # "
            j = self.basic_end(i)
            tok = b[i:j]
            return self.decode_string(tok, i), b"\\" not in tok, j
        if c == 39:                                   # '
            j = self.literal_end(i)
            return b[i + 1:j - 1].decode("utf-8"), False, j
        raise self.err(i)

    def parse_keypath(self, i: int) -> tuple[tuple[str, ...], bool, int, bool]:
        """A dotted key: (parts, all_simple_without_space, end, had_space)."""
        parts: list[str] = []
        simple = True
        space = False
        while True:
            j = self.skip_ws(i)
            if j != i:
                space = True
            i = j
            text, s, i = self.parse_key(i)
            simple = simple and s
            parts.append(text)
            j = self.skip_ws(i)
            if j < self.n and self.b[j] == 46:        # .
                if j != i:
                    space = True
                i = j + 1
                continue
            if j != i:
                space = True
            return tuple(parts), simple, j, space

    # --- strings
    def basic_end(self, i: int) -> int:
        """End (after the closing quote) of a basic string at ``i``."""
        b, n = self.b, self.n
        j = i + 1
        while j < n:
            c = b[j]
            if c == 92:
                j += 2
                continue
            if c == 34:
                return j + 1
            if c == 10 or c == 13:
                raise self.err(j)
            j += 1
        raise self.err(i)

    def literal_end(self, i: int) -> int:
        b, n = self.b, self.n
        j = i + 1
        while j < n:
            c = b[j]
            if c == 39:
                return j + 1
            if c == 10 or c == 13:
                raise self.err(j)
            j += 1
        raise self.err(i)

    def multi_end(self, i: int, quote: int) -> int:
        """End of a multi-line string at ``i`` (``\"\"\"`` or ``'''``); up to two quotes may touch the delimiter."""
        b, n = self.b, self.n
        j = i + 3
        while j < n:
            c = b[j]
            if c == 92 and quote == 34:
                j += 2
                continue
            if c == quote:
                k = j
                while k < n and b[k] == quote:
                    k += 1
                run = k - j
                if run >= 3:
                    if run > 5:
                        raise self.err(j)
                    return k
                j = k
                continue
            j += 1
        raise self.err(i)

    def decode_string(self, tok: bytes, pos: int) -> str:
        """The value of a basic string token (escapes resolved by ``tomllib``)."""
        if b"\\" not in tok:
            try:
                return tok[1:-1].decode("utf-8")
            except UnicodeDecodeError:
                raise self.err(pos) from None
        try:
            v = tomllib.loads("v = " + tok.decode("utf-8"))["v"]
        except (tomllib.TOMLDecodeError, UnicodeDecodeError, RecursionError):
            raise self.err(pos) from None
        if not isinstance(v, str):
            raise self.err(pos)
        return v

    # --- values
    def parse_value(self, i: int, depth: int, base: tuple | None, in_array: bool = False):
        """The value at ``i``: (end, kind, decoded, arr). ``base`` is the table path an inline table would define
        (for ``D``), None where that does not matter."""
        if depth > MAX_DEPTH or i >= self.n:
            raise self.err(i)
        self.tick(i)
        b = self.b
        c = b[i]
        if c == 34:
            if b[i:i + 3] == b'"""':
                return self.multi_end(i, 34), "mlstr", None, None
            j = self.basic_end(i)
            return j, "str", self.decode_string(b[i:j], i), None
        if c == 39:
            if b[i:i + 3] == b"'''":
                return self.multi_end(i, 39), "mlstr", None, None
            j = self.literal_end(i)
            try:
                return j, "str", b[i + 1:j - 1].decode("utf-8"), None
            except UnicodeDecodeError:
                raise self.err(i) from None
        if c == 91:                                   # [
            arr = self.parse_array(i, depth)
            return arr.end, "arr", None, arr
        if c == 123:                                  # {
            j = self.parse_inline(i, depth, base)
            return j, "inl", None, None
        j = i
        n = self.n
        while j < n and b[j] not in _SCALAR_END:
            j += 1
        if j == i:
            raise self.err(i)
        # a date and time with a space: 1979-05-27 07:32:00
        if (j + 1 < n and b[j] == 32 and b[j + 1] in b"0123456789" and j - i == 10 and b[i + 4:i + 5] == b"-"
                and b[i + 7:i + 8] == b"-"):
            k = j + 1
            while k < n and b[k] not in _SCALAR_END:
                k += 1
            j = k
        return j, "other", None, None

    def skip_ws_nl_comments(self, i: int, sink: list | None) -> int:
        """Whitespace, line ends and comments (inside an array)."""
        b, n = self.b, self.n
        while i < n:
            c = b[i]
            if c in _WS:
                i += 1
            elif c == 10:
                i += 1
            elif c == 13:
                i += self.eol_at(i)
            elif c == 35:
                self.tick(i)
                j = self.comment_end(i)
                if sink is not None:
                    sink.append((i, j, self.line_of(i)))
                self.comments.append(Comment(i, j, self.line_of(i), False))
                i = j
            else:
                break
        return i

    def parse_array(self, i: int, depth: int) -> Arr:
        b = self.b
        arr = Arr(start=i, end=i, line=self.line_of(i))
        i += 1
        while True:
            i = self.skip_ws_nl_comments(i, arr.comments)
            if i >= self.n:
                raise self.err(i - 1)
            if b[i] == 93:
                arr.end = i + 1
                arr.end_line = self.line_of(i)
                return arr
            j, kind, val, _ = self.parse_value(i, depth + 1, None, True)
            arr.elems.append(Elem(i, j, kind, val, self.line_of(i), self.line_of(max(j - 1, i))))
            i = self.skip_ws_nl_comments(j, arr.comments)
            if i >= self.n:
                raise self.err(i - 1)
            if b[i] == 44:
                i += 1
                continue
            if b[i] == 93:
                arr.end = i + 1
                arr.end_line = self.line_of(i)
                return arr
            raise self.err(i)

    def record_dotted(self, base: tuple | None, kp: tuple[str, ...], inline_value: bool) -> None:
        """``D``: the tables a dotted key and an inline table define (3.1)."""
        if base is None:
            return
        line = self.line_of(self.pos_hint)
        for j in range(1, len(kp)):
            self.dotted.setdefault(base + kp[:j], line)
            self.keyed.add(base + kp[:j])
        if inline_value:
            self.dotted.setdefault(base + kp, line)

    pos_hint = 0

    def parse_inline(self, i: int, depth: int, base: tuple | None) -> int:
        b = self.b
        i += 1
        i = self.skip_ws(i)
        if i < self.n and b[i] == 125:
            return i + 1
        while True:
            i = self.skip_ws(i)
            kp, _, i, _ = self.parse_keypath(i)
            i = self.skip_ws(i)
            if i >= self.n or b[i] != 61:
                raise self.err(i)
            i = self.skip_ws(i + 1)
            self.pos_hint = i
            j, kind, _, _ = self.parse_value(i, depth + 1, (base + kp) if base is not None else None)
            self.pos_hint = i
            self.record_dotted(base, kp, kind == "inl")
            i = self.skip_ws(j)
            if i >= self.n:
                raise self.err(i - 1)
            if b[i] == 44:
                i += 1
                continue
            if b[i] == 125:
                return i + 1
            raise self.err(i)


def parse_array_span(buf: bytes) -> Arr:
    """The array that makes up the whole of ``buf`` (it starts with ``[``). Used on the span of one array."""
    sc = _Scanner(buf)
    if not buf.startswith(b"["):
        raise unsafe(1)
    arr = sc.parse_array(0, 0)
    if arr.end != len(buf):
        raise unsafe(1)
    return arr


def lex(data: bytes) -> Lexed:
    """Lex a policy file. Raises ``ManageError(cannot_edit_safely)`` with the line of the first problem."""
    if data.startswith(b"\xef\xbb\xbf"):
        raise unsafe(1)
    try:
        data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise unsafe(data.count(b"\n", 0, exc.start) + 1) from None
    sc = _Scanner(data)
    n = sc.n
    b = data
    # line ends: only \n and \r\n, one kind in the whole file
    crlf = lf = 0
    first_other = None
    i = 0
    while True:
        i = data.find(b"\r", i)
        if i < 0:
            break
        if not (i + 1 < n and b[i + 1] == 10):
            raise sc.err(i)
        crlf += 1
        i += 2
    total_nl = data.count(b"\n")
    lf = total_nl - crlf
    if crlf and lf:
        # the line of the first line end that differs from the first one
        want_crlf = data.find(b"\n") > 0 and b[data.find(b"\n") - 1] == 13
        pos = 0
        while True:
            k = data.find(b"\n", pos)
            if k < 0:
                break
            is_crlf = k > 0 and b[k - 1] == 13
            if is_crlf != want_crlf:
                first_other = k
                break
            pos = k + 1
        raise sc.err(first_other if first_other is not None else 0)
    eol = b"\r\n" if crlf else b"\n"
    lx = Lexed(data=data, eol=eol, line_starts=sc.line_starts)
    table = -1
    i = 0
    while i < n:
        ls = i
        i = sc.skip_ws(i)
        if i >= n:
            break
        c = b[i]
        if c == 10:
            i += 1
            continue
        if c == 13:
            i += sc.eol_at(i)
            continue
        if c == 35:
            sc.tick(i)
            j = sc.comment_end(i)
            sc.comments.append(Comment(i, j, sc.line_of(i), True))
            i = j
            continue
        sc.tick(i)
        if c == 91:                                   # table header
            is_arr = i + 1 < n and b[i + 1] == 91
            k = i + (2 if is_arr else 1)
            body_start = k
            kp, simple, k, space = sc.parse_keypath(k)
            if is_arr:
                if b[k:k + 2] != b"]]":
                    raise sc.err(k)
                k += 2
            else:
                if k >= n or b[k] != 93:
                    raise sc.err(k)
                k += 1
            hdr_end = k
            # "simply written": nothing but bare or plain double-quoted keys and dots between the brackets
            inner = b[body_start:hdr_end - (2 if is_arr else 1)]
            is_simple = bool(_SIMPLE_HEADER.fullmatch(inner)) and simple and not space
            k = sc.skip_ws(k)
            if k < n and b[k] == 35:
                sc.tick(k)
                j = sc.comment_end(k)
                sc.comments.append(Comment(k, j, sc.line_of(k), False))
                k = j
            e = sc.eol_at(k) if k < n else 0
            if k < n and e == 0:
                raise sc.err(k)
            line_end = k + e
            if is_arr:
                lx.array_tables.setdefault(kp, sc.line_of(i))
            lx.headers.append(Header(kp, is_arr, ls, hdr_end, line_end, sc.line_of(i), is_simple))
            table = len(lx.headers) - 1
            i = line_end
            continue
        # key = value
        kp, simple, k, _space = sc.parse_keypath(i)
        k = sc.skip_ws(k)
        if k >= n or b[k] != 61:
            raise sc.err(k)
        k = sc.skip_ws(k + 1)
        vstart = k
        sc.pos_hint = vstart
        base = lx.headers[table].path if table >= 0 else ()
        j, kind, _val, arr = sc.parse_value(vstart, 0, base + kp)
        sc.pos_hint = vstart
        if table < 0 or not _under_array(lx, lx.headers[table].path):
            sc.record_dotted(base, kp, kind == "inl")
        k = sc.skip_ws(j)
        if k < n and b[k] == 35:
            sc.tick(k)
            j2 = sc.comment_end(k)
            sc.comments.append(Comment(k, j2, sc.line_of(k), False))
            k = j2
        e = sc.eol_at(k) if k < n else 0
        if k < n and e == 0:
            raise sc.err(k)
        line_end = k + e
        lx.entries.append(Entry(table, kp, simple and len(kp) == 1, ls, vstart, j, line_end, sc.line_of(i),
                                sc.line_of(max(j - 1, vstart)), kind, arr, b[ls:i]))
        i = line_end
    lx.comments = sorted(sc.comments, key=lambda c: c.start)
    lx.dotted = {p: ln for p, ln in sc.dotted.items()}
    lx.keyed = set(sc.keyed)
    return lx


def _under_array(lx: Lexed, path: tuple) -> bool:
    return any(path[:j] in lx.array_tables for j in range(1, len(path) + 1))


def under_array(lx: Lexed, path: tuple) -> bool:
    """Is ``path`` an array table or below one?"""
    return _under_array(lx, path)


def line_kinds(lx: Lexed) -> dict[int, str]:
    """For each line: ``"code"`` (a header or part of an entry), ``"comment"`` or ``"blank"``."""
    nl = len(lx.line_starts)
    kinds = {ln: "blank" for ln in range(1, nl + 1)}
    for c in lx.comments:
        if c.own_line:
            kinds[c.line] = "comment"
    for h in lx.headers:
        kinds[h.line] = "code"
    for e in lx.entries:
        for ln in range(e.line, e.end_line + 1):
            kinds[ln] = "code"
    return kinds


def check_consistency(lx: Lexed, raw: dict) -> None:
    """The lexer check against ``tomllib`` (3.1): ``H ⊆ T`` and ``T ⊆ H ∪ P(H) ∪ D``. ``raw`` is
    ``tomllib.loads`` of the same bytes. Raises ``cannot_edit_safely``."""
    T: set[tuple] = set()
    stack: list[tuple[tuple, dict]] = [((), raw)]
    while stack:
        prefix, d = stack.pop()
        for k, v in d.items():
            if isinstance(v, dict):
                p = prefix + (k,)
                T.add(p)
                stack.append((p, v))
    A = lx.array_tables
    H = {h.path: h.line for h in lx.headers if not h.is_array and not _under_array(lx, h.path)}
    D = {p: ln for p, ln in lx.dotted.items() if not _under_array(lx, p)}
    P: set[tuple] = set()
    for p in list(H) + list(A):
        for j in range(1, len(p)):
            P.add(p[:j])
    for p, ln in sorted(H.items(), key=lambda kv: kv[1]):
        if p not in T:
            raise unsafe(ln)
    covered = set(H) | P | set(D)
    missing = [t for t in T if t not in covered]
    if missing:
        # the line of the first header that touches the missing table, else 1
        lines = [h.line for h in lx.headers if any(h.path[:len(m)] == m or m[:len(h.path)] == h.path for m in missing)]
        raise unsafe(min(lines) if lines else 1)


def related(a: tuple, b: tuple) -> bool:
    """Equal, prefix or extension."""
    m = min(len(a), len(b))
    return a[:m] == b[:m]
