"""The byte check C3 of the settings page (docs/SPEC-manage.md 3.4).

``check_edits(old, edits, new)`` re-assembles the new bytes from the old bytes and the edits, and checks that every
edit has the expected form: (A) a replaced array value of strings, (B) a table appended at the end or a key line
inserted, (C) a deleted table. Nothing may carry a comment. It does not trust the editor that produced the edits.
"""
from __future__ import annotations

import re

from .manage_lexer import lex, parse_array_span
from .manage_types import ManageError

_NAME = rb"[A-Za-z0-9_-]+"
_STR = rb'"[A-Za-z0-9_.-]+"'
_HEADER = re.compile(rb"\[" + _NAME + rb"(?:\." + _NAME + rb")*\]")
_KEYLINE = re.compile(rb"[ \t]*" + _NAME + rb" = \[(?:" + _STR + rb"(?:, " + _STR + rb")*)?\]")


def check_edits(old: bytes, edits, new: bytes, restore: bool = False) -> bool:
    """True if ``new`` is exactly ``old`` with ``edits`` applied and every edit has an allowed form."""
    try:
        return _check(old, list(edits), new, restore)
    except (ManageError, ValueError, TypeError, IndexError):
        return False


def _check(old: bytes, edits: list, new: bytes, restore: bool) -> bool:
    # (i) re-assemble
    pos = 0
    out = bytearray()
    for item in edits:
        s, e, r = item
        if not (isinstance(s, int) and isinstance(e, int) and isinstance(r, (bytes, bytearray))):
            return False
        if s < pos or e < s or e > len(old):
            return False
        out += old[pos:s]
        out += r
        pos = e
    out += old[pos:]
    if bytes(out) != new:
        return False
    if restore:
        return True
    lx = lex(old)
    eol = lx.eol
    for s, e, r in edits:
        r = bytes(r)
        if s == e:
            if not r or not _insertion_ok(old, lx, s, r, eol):
                return False
        elif r == b"":
            if not _deletion_ok(old, lx, s, e):
                return False
        else:
            if not _array_ok(old, s, e, r):
                return False
    return True


def _insertion_ok(old: bytes, lx, s: int, r: bytes, eol: bytes) -> bool:
    at_end = s == len(old)
    if at_end:
        lead = old != b"" and not old.endswith(b"\n")
    else:
        if s != 0 and old[s - 1:s] != b"\n":
            return False
        lead = False
    if not r.endswith(eol):
        return False
    body = r
    if lead:
        if not body.startswith(eol):
            return False
        body = body[len(eol):]
    # a new table: one optional blank line, the header, key lines; or: exactly one key line
    lines = body.split(eol)[:-1]
    if any(b"\r" in ln or b"\n" in ln for ln in lines):
        return False
    if len(lines) == 1 and _KEYLINE.fullmatch(lines[0]):
        return True
    if at_end:
        i = 0
        if lines and lines[0] == b"":
            i = 1
        if i < len(lines) and _HEADER.fullmatch(lines[i]) and len(lines) - i >= 2:
            return all(_KEYLINE.fullmatch(ln) and not ln.startswith((b" ", b"\t")) for ln in lines[i + 1:])
    return False


def _deletion_ok(old: bytes, lx, s: int, e: int) -> bool:
    if s != 0 and old[s - 1:s] != b"\n":
        return False
    if e != len(old) and old[e - 1:e] != b"\n":
        return False
    hdrs = [(i, h) for i, h in enumerate(lx.headers) if s <= h.start < e]
    if not hdrs:
        return False
    base = min((h.path for _, h in hdrs), key=len)
    if not all(h.path[:len(base)] == base for _, h in hdrs):
        return False
    inside = {i for i, _ in hdrs}
    for ent in lx.entries:
        if s <= ent.start < e and ent.table not in inside:
            return False
    return True


def _array_ok(old: bytes, s: int, e: int, r: bytes) -> bool:
    span = old[s:e]
    if not (span.startswith(b"[") and span.endswith(b"]") and r.startswith(b"[") and r.endswith(b"]")):
        return False
    a_old = parse_array_span(span)
    a_new = parse_array_span(r)
    if a_new.comments:
        return False
    old_texts = [span[x.start:x.end] for x in a_old.elems]
    new_texts = []
    for x in a_new.elems:
        if x.kind != "str":
            return False
        new_texts.append(r[x.start:x.end])
    # old elements keep their text and their order; new ones are plain whitelisted strings
    i = 0
    fresh = 0
    for t in new_texts:
        try:
            k = old_texts.index(t, i)
        except ValueError:
            k = -1
        if k >= 0:
            i = k + 1
        elif re.fullmatch(_STR, t):
            fresh += 1
        else:
            return False
    if r.count(b"\n") > span.count(b"\n") + fresh:
        return False
    if _blank_lines(r) > _blank_lines(span):
        return False
    return True


def _blank_lines(text: bytes) -> int:
    return sum(1 for ln in text.replace(b"\r", b"").split(b"\n")[1:-1] if not ln.strip(b" \t"))
