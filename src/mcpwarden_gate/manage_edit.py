"""Text surgery for ``gateway.toml`` (docs/SPEC-manage.md 3).

Three primitives only: (A) replace or add the value of a key in a simply written table (arrays by the rules of
3.2), (B) append a whole new table at the end, (C) delete a whole table with its sub-tables. Everything else is
``cannot_edit_safely`` with the line number. The editor returns the new bytes and the list of edits
``(start, end, replacement)`` over the OLD bytes, so the caller can check that nothing else changed (C3).
"""
from __future__ import annotations

import re
try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib  # type: ignore[no-redef]
from pathlib import Path

from . import manage_grammar as G
from .manage_lexer import (Arr, Lexed, check_consistency, lex, line_kinds, parse_array_span,
                           related, unsafe, under_array)
from .manage_types import EditResult, ManageError

ARRAY_KEYS = ("allow", "allow_resources", "allow_prompts")
_SEPARATOR = re.compile(rb"[ \t]*#[ \t]*-{3,}")
_AFTER_ELEM = re.compile(rb"[ \t]*,?[ \t]*\r?")


# ------------------------------------------------------------------------------------------- planning
class _Target:
    """The edits of one array: the key ``key`` of the table ``table`` and the actions on it, in order."""

    def __init__(self, table: tuple[str, ...], key: str):
        self.table = table
        self.key = key
        self.actions: list[tuple] = []        # ("add", v) | ("remove_eq", v, fold) | ("remove_prefix", p)


def plan(raw: dict, ops: list) -> tuple[dict, list[tuple[str, ...]], list[tuple[str, ...]]]:
    """(targets by (table, key), tables to delete, touched paths)."""
    targets: dict[tuple, _Target] = {}
    deletes: list[tuple[str, ...]] = []
    touched: list[tuple[str, ...]] = []

    def tgt(table, key) -> _Target:
        t = targets.get((table, key))
        if t is None:
            t = targets[(table, key)] = _Target(table, key)
            touched.append(table + (key,))
        return t

    for op in ops:
        name = op.get("op")
        if name in ("allow_tool", "disallow_tool"):
            G.check_name(op["profile"])
            G.split_tool(op["tool"])
            profiles = raw.get("profiles")
            if not isinstance(profiles, dict) or op["profile"] not in profiles:
                raise ManageError("not_found", "profile")          # a profile is never created (2.3 point 3)
            action = ("add", op["tool"]) if name == "allow_tool" else ("remove_eq", op["tool"], False)
            tgt(("profiles", op["profile"]), "allow").actions.append(action)
        elif name == "add_egress":
            G.check_domain(op["domain"])
            tgt(("gateway",), "egress_allow").actions.append(("add", op["domain"]))
        elif name == "remove_egress":
            d = op["domain"]
            if not isinstance(d, str) or not d:
                raise ManageError("bad_request", "name_grammar")
            tgt(("gateway",), "egress_allow").actions.append(("remove_eq", d, True))
        elif name == "remove_server":
            s = G.check_name(op["server"])
            deletes.append(("servers", s))
            touched.append(("servers", s))
            profiles = raw.get("profiles", {})
            if isinstance(profiles, dict):
                for p, tbl in profiles.items():
                    if not isinstance(tbl, dict):
                        continue
                    for key in ARRAY_KEYS:
                        v = tbl.get(key)
                        if isinstance(v, list) and any(isinstance(e, str) and e.startswith(s + ".") for e in v):
                            tgt(("profiles", p), key).actions.append(("remove_prefix", s + "."))
        else:
            raise ManageError("not_allowed", "unknown_op")
    return targets, deletes, touched


# ------------------------------------------------------------------------------------------- arrays
def _quote(value: str) -> bytes:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_.-]+", value):
        raise ManageError("bad_request", "name_grammar")
    return b'"' + value.encode("ascii") + b'"'


def _line_start(text: bytes, pos: int) -> int:
    return text.rfind(b"\n", 0, pos) + 1


def _line_end(text: bytes, pos: int) -> int:
    """Offset after the line end of the line that holds ``pos`` (or the end of the text)."""
    k = text.find(b"\n", pos)
    return len(text) if k < 0 else k + 1


def _classify(text: bytes, arr: Arr, base_line: int) -> str:
    """"empty" | "single" | "multi"; raises ``cannot_edit_safely`` (absolute line = relative + base_line - 1)."""
    def bad(rel: int) -> ManageError:
        return unsafe(rel + base_line - 1)

    if arr.comments:
        raise bad(arr.comments[0][2])
    for e in arr.elems:
        if e.kind != "str":
            raise bad(e.line)
    inner = text[1:-1]
    newline = b"\n" in inner
    if not arr.elems:
        if newline:
            raise bad(arr.line)
        return "empty"
    if not newline:
        return "single"
    # multi-line: one element per line, "[" and "]" without an element in their lines
    if text[1:text.find(b"\n")].strip(b" \t\r"):
        raise bad(arr.line)
    prev_line = arr.line
    for e in arr.elems:
        if e.line <= arr.line or e.end_line >= arr.end_line or e.line != e.end_line or e.line == prev_line:
            raise bad(e.line)
        ls, le = _line_start(text, e.start), _line_end(text, e.start)
        if text[ls:e.start].strip(b" \t"):
            raise bad(e.line)
        if not _AFTER_ELEM.fullmatch(text[e.end:le].rstrip(b"\n")):
            raise bad(e.line)
        prev_line = e.line
    close = text.rfind(b"]")
    if text[_line_start(text, close):close].strip(b" \t"):
        raise bad(arr.end_line)
    return "multi"


def _matches(action: tuple, value: str) -> bool:
    kind = action[0]
    if kind == "remove_eq":
        return value.lower() == action[1].lower() if action[2] else value == action[1]
    return value.startswith(action[1])          # remove_prefix


def _apply_one(text: bytes, action: tuple, eol: bytes, base_line: int) -> bytes:
    try:
        arr = parse_array_span(text)
    except ManageError as exc:
        raise unsafe((exc.line or 1) + base_line - 1) from None
    cls = _classify(text, arr, base_line)
    if action[0] == "add":
        item = _quote(action[1])
        if cls == "empty":
            return b"[" + item + b"]"
        last = arr.elems[-1]
        if cls == "single":
            return text[:last.end] + b", " + item + text[last.end:]
        ls, le = _line_start(text, last.start), _line_end(text, last.start)
        indent = text[ls:last.start]
        after = text[last.end:le]
        if b"," in after:
            return text[:le] + indent + item + b"," + eol + text[le:]
        return text[:last.end] + b"," + text[last.end:le] + indent + item + eol + text[le:]
    # removal: the LAST matching element first (back to front), re-reading after each cut
    idx = [i for i, e in enumerate(arr.elems) if _matches(action, e.value or "")]
    if not idx:
        return text
    k = idx[-1]
    elems = arr.elems
    if len(elems) == 1:
        return b"[]"
    if cls == "single":
        if k < len(elems) - 1:
            return text[:elems[k].start] + text[elems[k + 1].start:]
        return text[:elems[k - 1].end] + text[elems[k].end:]
    # multi-line: the whole element line goes
    e = elems[k]
    ls, le = _line_start(text, e.start), _line_end(text, e.start)
    has_comma = b"," in text[e.end:le]
    out = text[:ls] + text[le:]
    if k == len(elems) - 1 and not has_comma:
        p = elems[k - 1]
        ple = _line_end(text, p.start)
        comma = text.find(b",", p.end, ple)
        if comma >= 0:
            out = text[:comma] + text[comma + 1:ls] + text[le:]
    return out


def _remove_all(text: bytes, action: tuple, base_line: int) -> bytes:
    """Remove EVERY element that matches, in one pass over one parse (linear). The result is byte-identical to cutting
    the matches one at a time from the back (3.2 "Arrays im Einzelnen"; ``_remove_all_slow``, kept as the reference of
    the differential test): a run of neighbours that are cut together is one cut, as the sequence of single cuts would
    leave it."""
    try:
        arr = parse_array_span(text)
    except ManageError as exc:
        raise unsafe((exc.line or 1) + base_line - 1) from None
    cls = _classify(text, arr, base_line)
    elems = arr.elems
    idx = [i for i, e in enumerate(elems) if _matches(action, e.value or "")]
    if not idx:
        return text
    if len(idx) == len(elems):
        return b"[]"
    runs: list[tuple[int, int]] = []
    for i in idx:
        if runs and runs[-1][1] == i - 1:
            runs[-1] = (runs[-1][0], i)
        else:
            runs.append((i, i))
    cuts: list[tuple[int, int]] = []
    n = len(elems)
    for a, z in runs:
        if cls == "single":
            if z + 1 < n:
                cuts.append((elems[a].start, elems[z + 1].start))
            else:
                cuts.append((elems[a - 1].end, elems[z].end))
            continue
        for k in range(a, z + 1):
            e = elems[k]
            cuts.append((_line_start(text, e.start), _line_end(text, e.start)))
        if z == n - 1:
            e = elems[z]
            le = _line_end(text, e.start)
            if b"," not in text[e.end:le]:             # the last line had no comma: the line before the run loses its own
                p = elems[a - 1]
                comma = text.find(b",", p.end, _line_end(text, p.start))
                if comma >= 0:
                    cuts.append((comma, comma + 1))
    cuts.sort()
    out = bytearray()
    pos = 0
    for s_, e_ in cuts:
        out += text[pos:s_]
        pos = max(pos, e_)
    out += text[pos:]
    return bytes(out)


def _remove_all_slow(text: bytes, action: tuple, eol: bytes, base_line: int) -> bytes:
    """The reference: one cut at a time, each time from a new parse (quadratic). Only the differential test uses it."""
    while True:
        new = _apply_one(text, action, eol, base_line)
        if new == text:
            return text
        text = new


def transform_array(text: bytes, actions: list[tuple], eol: bytes, base_line: int) -> bytes:
    """Apply ``actions`` one after the other to the text of one array (``[`` to ``]``)."""
    for action in actions:
        if action[0] == "add":
            text = _apply_one(text, action, eol, base_line)
        else:
            text = _remove_all(text, action, base_line)
    return text


# ------------------------------------------------------------------------------------------- tables
def _block_start(lx: Lexed, kinds: dict[int, str], i: int) -> int:
    """The first byte of what belongs to header ``i`` above it: the comment block right above, or (separator rule,
    3.3) the separator line and everything blank or comment that follows it up to the header."""
    h = lx.headers[i]
    ln = h.line - 1
    while ln >= 1 and kinds[ln] != "code":
        ln -= 1
    first = ln + 1
    for k in range(first, h.line):
        if kinds[k] == "comment":
            s = lx.line_start(k)
            e = lx.data.find(b"\n", s)
            e = len(lx.data) if e < 0 else e
            if _SEPARATOR.match(lx.data[s:e]):
                return s
    k = h.line - 1
    while k >= first and kinds[k] == "comment":
        k -= 1
    return lx.line_start(k + 1)


def _spans(lx: Lexed, kinds: dict[int, str], table: tuple[str, ...]) -> list[tuple[int, int]]:
    """The byte ranges of the table ``table`` and of every sub-table (wherever they stand)."""
    hs = [i for i, h in enumerate(lx.headers) if h.path[:len(table)] == table]
    main = [i for i in hs if lx.headers[i].path == table]
    if len(main) != 1 or lx.headers[main[0]].is_array:
        raise unsafe(lx.headers[main[1]].line if len(main) > 1 else 1)
    out = []
    for i in hs:
        h = lx.headers[i]
        if not h.simple:
            raise unsafe(h.line)
        start = _block_start(lx, kinds, i)
        end = _block_start(lx, kinds, i + 1) if i + 1 < len(lx.headers) else len(lx.data)
        out.append((start, end))
    return out


def _check_touched(lx: Lexed, touched: list[tuple[str, ...]], deletes: list[tuple[str, ...]] | None = None) -> None:
    """3.1 rule (3): an element of ``D`` in a prefix relation with a touched path refuses the change. Exception (3.1.1,
    Fassung 4.1): a table that is DELETED whole takes the inline tables (``key = {...}`` as a value) written inside
    its own spans with it, so those do not refuse (a server with ``http_headers = {...}`` is removable). A table that
    a dotted KEY defines, one defined from outside the spans, and the table itself or above it, still refuse."""
    spans: dict[tuple[str, ...], list[tuple[int, int]]] = {}
    for t in deletes or []:
        try:
            spans[t] = _spans(lx, line_kinds(lx), t)
        except ManageError:
            pass
    for t in touched:
        for p, ln in lx.dotted.items():
            if under_array(lx, p) or not related(t, p):
                continue
            if len(p) > len(t) and p not in lx.keyed and t in spans and any(s <= lx.line_start(ln) < e for s, e in spans[t]):
                continue
            raise unsafe(ln)
        for p, ln in lx.array_tables.items():
            if related(t, p):
                raise unsafe(ln)


def _insert_line(lx: Lexed, at: int, text: bytes) -> tuple[int, int, bytes]:
    """An insertion of whole lines at the line start ``at`` (or at the end of a file without a final line end)."""
    data = lx.data
    if at == len(data) and data and not data.endswith(b"\n"):
        return (at, at, lx.eol + text)
    return (at, at, text)


def edit(old: bytes, ops: list, policy_path: Path) -> EditResult:
    """Default ``Editor``: apply ``ops`` to the bytes of the policy; raises ``ManageError(cannot_edit_safely)``."""
    lx = lex(old)
    try:
        raw = tomllib.loads(old.decode("utf-8"))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError, RecursionError):
        raise unsafe(1) from None
    check_consistency(lx, raw)
    targets, deletes, touched = plan(raw, ops)
    _check_touched(lx, touched, deletes)
    kinds = line_kinds(lx)
    eol = lx.eol
    edits: list[tuple[int, int, bytes]] = []
    new_tables: dict[tuple[str, ...], list[tuple[str, bytes]]] = {}
    for (table, key), t in targets.items():
        hs = [(i, h) for i, h in enumerate(lx.headers) if h.path == table]
        if any(h.is_array for _, h in hs):
            raise unsafe(hs[0][1].line)
        if len(hs) > 1:
            raise unsafe(hs[1][1].line)
        if not hs:
            arr_text = transform_array(b"[]", t.actions, eol, 1)
            if arr_text == b"[]":
                continue                       # nothing to add: a removal never creates a key
            new_tables.setdefault(table, []).append((key, arr_text))
            continue
        ti, h = hs[0]
        if not h.simple:
            raise unsafe(h.line)
        mine = [e for e in lx.entries if e.table == ti and e.key[0] == key]
        for e in mine:
            if len(e.key) > 1 or not e.simple:
                raise unsafe(e.line)
        if mine:
            e = mine[0]
            if e.kind != "arr" or e.arr is None:
                raise unsafe(e.line)
            span = old[e.arr.start:e.arr.end]
            new = transform_array(span, t.actions, eol, e.arr.line)
            if new != span:
                edits.append((e.arr.start, e.arr.end, new))
            continue
        arr_text = transform_array(b"[]", t.actions, eol, 1)
        if arr_text == b"[]":
            continue
        body = [e for e in lx.entries if e.table == ti]
        at = body[-1].line_end if body else h.line_end
        indent = body[-1].indent if body else b""
        edits.append(_insert_line(lx, at, indent + key.encode("ascii") + b" = " + arr_text + eol))
    if new_tables:
        text = b""
        if old.strip():
            text += eol
        for table, items in new_tables.items():
            text += b"[" + b".".join(_bare(p) for p in table) + b"]" + eol
            for key, arr_text in items:
                text += key.encode("ascii") + b" = " + arr_text + eol
        edits.append(_insert_line(lx, len(old), text))
    for table in deletes:
        for s, e in _spans(lx, kinds, table):
            edits.append((s, e, b""))
    edits.sort(key=lambda x: (x[0], x[1]))
    for a, b in zip(edits, edits[1:]):
        if a[1] > b[0]:
            raise unsafe(lx.line_of(b[0]))
    out = bytearray()
    pos = 0
    for s, e, r in edits:
        out += old[pos:s]
        out += r
        pos = e
    out += old[pos:]
    return EditResult(bytes(out), edits)


def _bare(part: str) -> bytes:
    if not re.fullmatch(r"[A-Za-z0-9_-]+", part):
        raise unsafe(1)
    return part.encode("ascii")


def comments_in(lx: Lexed, ranges: list[tuple[int, int]]) -> list[tuple[int, str]]:
    """The comments (line, text) whose first byte lies inside one of the byte ``ranges`` of the old file."""
    out = []
    for c in lx.comments:
        if any(s <= c.start < e for s, e in ranges):
            out.append((c.line, lx.data[c.start:c.end].decode("utf-8", "replace")))
    return out
