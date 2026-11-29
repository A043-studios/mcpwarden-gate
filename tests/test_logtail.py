"""`mcpwarden_gate.logtail.LogTail`, written from docs/SPEC-ui.md section A4 (and A5.6) and
docs/SPEC-audit-v2.md only. The implementation of logmodel.py / logtail.py was not read.

Assumed API (from the spec text):
- ``LogTail(path, *, stale_after=300.0)``; ``poll()`` returns an object (attributes, or a dict) with
  ``new_records`` (list of dicts), ``model_changed`` (bool), ``rewritten`` (bool).
- ``model()`` returns the model dict of ``logmodel.build_model`` (``chain.ordered`` entries have
  ``code`` / ``severity``; ``chain.unparsable`` counts unreadable lines).
- Problem codes: ``unparsable_line``, ``log_rewritten``, ``file_removed``, ``foreign_session`` and the
  ``verify_log`` codes (the verify_log warning ``no chain (v1)`` is compared by normalised code).

Where the spec leaves something open the test is marked xfail(strict=False, reason="spec unclear: ...").
"""

import builtins
import contextlib
import hashlib
import io
import json
import os
import random
import re
import stat
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

import pytest

from mcpwarden_gate import evidence as ev
from mcpwarden_gate.audit import Audit


class _Missing:
    """Stands in for a module/class that does not exist yet: collection works, each test fails clearly."""

    def __init__(self, name, exc):
        self._name, self._exc = name, exc

    def __getattr__(self, attr):
        raise ImportError(f"{self._name} is not importable yet: {self._exc}")

    def __call__(self, *a, **k):
        raise ImportError(f"{self._name} is not importable yet: {self._exc}")


try:
    from mcpwarden_gate import logmodel
except ImportError as _exc:
    logmodel = _Missing("mcpwarden_gate.logmodel", _exc)
from mcpwarden_gate import logtail as logtail_mod
try:
    from mcpwarden_gate.logtail import LogTail
except ImportError as _exc:
    LogTail = _Missing("mcpwarden_gate.logtail.LogTail", _exc)

ROOT = Path(__file__).resolve().parents[1]
_VENV_PY = Path("/Users/t.gelzleichter/Claude/A043_Paper/mcpgate-ops/.venv/bin/python")
PY = str(_VENV_PY) if _VENV_PY.exists() else sys.executable
GENESIS = "mcpgate-evidence-v1"
T0 = 1_000_000_000.0
POLICY_A = hashlib.sha256(b"policy-a").hexdigest()
SID1, SID2, SID3 = "0123456789abcdef", "fedcba9876543210", "00112233445566ff"
MB = 1024 * 1024


# --------------------------------------------------------------------------- builders (SPEC-audit-v2 section 2)
def _canon(body: dict) -> str:
    return json.dumps(body, sort_keys=True, ensure_ascii=False)


def rows(sid, n=3, ts0=T0, end=True, start=True, pad=0, text="ok"):
    specs = []
    if start:
        specs.append(("session_start", {"policy_sha256": POLICY_A, "lock_sha256": "", "gateway_version": "1.0.0",
                                        "protocol_version": "2025-11-25"}))
    for i in range(n):
        specs.append(("call_allowed", {"tool": f"mail.send_{i}", "control": "egress",
                                       "reason": text + ("x" * pad), "destinations": ["yourcompany.example"],
                                       "args_sha256": "0" * 16}))
    if end:
        specs.append(("session_end", {"calls": n, "blocked": 0, "approvals": 0, "labels": ["D"]}))
    out, prev = [], GENESIS
    for seq, (event, fields) in enumerate(specs):
        body = {"v": 2, "session_id": sid, "seq": seq, "ts": ts0 + seq, "event": event, **fields,
                "profile": "inbox_summary", "identity": ""}
        digest = hashlib.sha256((prev + "\n" + _canon(body)).encode("utf-8")).hexdigest()
        out.append({**body, "prev_hash": prev, "hash": digest})
        prev = digest
    return out


def ser(recs, ensure_ascii=False) -> bytes:
    return b"".join(json.dumps(r, ensure_ascii=ensure_ascii).encode("utf-8") + b"\n" for r in recs)


def get(update, name):
    return update[name] if isinstance(update, dict) else getattr(update, name)


def norm(code) -> str:
    c = re.sub(r"[^a-z0-9]+", "_", str(code).lower()).strip("_")
    return "no_chain" if c.startswith("no_chain") else c


def ordered_counter(model) -> Counter:
    skip = {"unparsable_line", "log_rewritten"}
    return Counter((norm(o["code"]), o["severity"]) for o in model["chain"]["ordered"] if norm(o["code"]) not in skip)


def expected(path, directory=False):
    records, bad = ev.load_log(path)
    res = ev.verify_log(records, directory=directory)
    items = Counter([(norm(p.split(":")[0]), "problem") for p in res["problems"]]
                    + [(norm(w.split(":")[0]), "warning") for w in res["warnings"]])
    return records, bad, items, res


def codes(model):
    return [norm(o["code"]) for o in model["chain"]["ordered"]]


def sid_set(model):
    return {s["sid"] for s in model["sessions"]}


def strip_volatile(m):
    m = json.loads(json.dumps(m))
    m.pop("origin", None)
    m["chain"].pop("live_checked_at", None)      # Review 4a: the clock time of the last full check of a live reader
    return m


# --------------------------------------------------------------------------- instrumentation
class Meter:
    n = 0


class _Proxy:
    def __init__(self, f, meter):
        self._f, self._m = f, meter

    def read(self, *a):
        d = self._f.read(*a)
        self._m.n += len(d) if d else 0
        return d

    def read1(self, *a):
        d = self._f.read1(*a)
        self._m.n += len(d) if d else 0
        return d

    def readline(self, *a):
        d = self._f.readline(*a)
        self._m.n += len(d) if d else 0
        return d

    def readlines(self, *a):
        d = self._f.readlines(*a)
        self._m.n += sum(len(x) for x in d)
        return d

    def readinto(self, b):
        n = self._f.readinto(b)
        self._m.n += n or 0
        return n

    def __iter__(self):
        for line in self._f:
            self._m.n += len(line)
            yield line

    def __enter__(self):
        self._f.__enter__()
        return self

    def __exit__(self, *a):
        return self._f.__exit__(*a)

    def __getattr__(self, name):
        return getattr(self._f, name)


@contextlib.contextmanager
def count_reads():
    """Bytes read through open(), io.open, os.fdopen, os.read and os.pread inside the block."""
    meter = Meter()
    real = (builtins.open, io.open, os.fdopen, os.read, os.pread)

    def wrap(fn):
        def inner(*a, **k):
            f = fn(*a, **k)
            mode = k.get("mode", a[1] if len(a) > 1 and isinstance(a[1], str) else "r")
            return _Proxy(f, meter) if "r" in str(mode) and "+" not in str(mode) else f
        return inner

    def cread(fd, n):
        d = real[3](fd, n)
        meter.n += len(d)
        return d

    def cpread(fd, n, off):
        d = real[4](fd, n, off)
        meter.n += len(d)
        return d

    # os.fdopen calls io.open internally, so wrapping io.open covers it (wrapping both would count twice)
    builtins.open, io.open, os.read, os.pread = wrap(real[0]), wrap(real[1]), cread, cpread
    try:
        yield meter
    finally:
        builtins.open, io.open, os.fdopen, os.read, os.pread = real


_WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND


@contextlib.contextmanager
def forbid_writes():
    """Any attempt to open for writing, or to change, remove or rename a file, raises inside the block."""
    real = (builtins.open, io.open, os.open, os.fdopen, os.remove, os.unlink, os.rename, os.replace, os.truncate,
            os.utime, os.chmod, os.mkdir, os.rmdir)
    attempts = []

    def deny(what):
        def inner(*a, **k):
            attempts.append(what)
            raise AssertionError(f"LogTail must not call {what}")
        return inner

    def guard_open(fn, what):
        def inner(*a, **k):
            mode = k.get("mode", a[1] if len(a) > 1 and isinstance(a[1], str) else "r")
            if any(c in str(mode) for c in "wax+"):
                attempts.append(f"{what}({mode!r})")
                raise AssertionError(f"LogTail must not open for writing: {what}({mode!r})")
            return fn(*a, **k)
        return inner

    def guard_os_open(*a, **k):
        flags = k.get("flags", a[1] if len(a) > 1 else os.O_RDONLY)
        if flags & _WRITE_FLAGS:
            attempts.append(f"os.open(flags={flags})")
            raise AssertionError("LogTail must not os.open for writing")
        return real[2](*a, **k)

    builtins.open, io.open = guard_open(real[0], "open"), guard_open(real[1], "io.open")
    os.open, os.fdopen = guard_os_open, guard_open(real[3], "os.fdopen")
    os.remove, os.unlink, os.rename, os.replace = deny("os.remove"), deny("os.unlink"), deny("os.rename"), deny("os.replace")
    os.truncate, os.utime, os.chmod, os.mkdir, os.rmdir = (deny("os.truncate"), deny("os.utime"), deny("os.chmod"),
                                                           deny("os.mkdir"), deny("os.rmdir"))
    try:
        yield attempts
    finally:
        builtins.open, io.open, os.open, os.fdopen = real[0], real[1], real[2], real[3]
        os.remove, os.unlink, os.rename, os.replace, os.truncate, os.utime, os.chmod, os.mkdir, os.rmdir = real[4:]


@contextlib.contextmanager
def forbid_reads():
    real = (builtins.open, io.open, os.open, os.fdopen, os.read, os.pread, os.scandir, os.listdir)

    def deny(what):
        def inner(*a, **k):
            raise AssertionError(f"model() must not touch the disk: {what}")
        return inner
    builtins.open, io.open, os.open, os.fdopen = deny("open"), deny("io.open"), deny("os.open"), deny("os.fdopen")
    os.read, os.pread, os.scandir, os.listdir = deny("os.read"), deny("os.pread"), deny("os.scandir"), deny("os.listdir")
    try:
        yield
    finally:
        builtins.open, io.open, os.open, os.fdopen, os.read, os.pread, os.scandir, os.listdir = real


def append(path, data: bytes):
    with open(path, "ab") as f:
        f.write(data)


# =========================================================================== basics
def test_poll_reads_a_whole_log_and_models_it(tmp_path):
    p = tmp_path / "audit.jsonl"
    recs = rows(SID1, 3) + rows(SID2, 2, ts0=T0 + 50)
    p.write_bytes(ser(recs))
    t = LogTail(p)
    u = t.poll()
    assert get(u, "new_records") == recs
    assert get(u, "model_changed") is True and get(u, "rewritten") is False
    m = t.model()
    assert m["model_version"] == 1 and sid_set(m) == {SID1, SID2}
    assert m["chain"]["ok"] is True and m["chain"]["unparsable"] == 0 and m["chain"]["ordered"] == []


def test_an_idle_poll_changes_nothing(tmp_path):
    p = tmp_path / "audit.jsonl"
    p.write_bytes(ser(rows(SID1, 2)))
    t = LogTail(p)
    t.poll()
    before = json.dumps(t.model(), sort_keys=True)
    u = t.poll()
    assert get(u, "new_records") == [] and get(u, "model_changed") is False and get(u, "rewritten") is False
    assert json.dumps(t.model(), sort_keys=True) == before


def test_new_rows_are_returned_once_and_change_the_model(tmp_path):
    p = tmp_path / "audit.jsonl"
    r1 = rows(SID1, 2, end=False)
    p.write_bytes(ser(r1))
    t = LogTail(p, clock=lambda: T0 + 5)     # the rows are old: a real clock would call the session stale
    assert get(t.poll(), "new_records") == r1
    assert session_state(t.model(), SID1) == "open"
    more = rows(SID1, 3)[len(r1):]
    append(p, ser(more))
    u = t.poll()
    assert get(u, "new_records") == more and get(u, "model_changed") is True
    assert session_state(t.model(), SID1) == "ended"
    assert get(t.poll(), "new_records") == []


def session_state(m, sid):
    return next(s for s in m["sessions"] if s["sid"] == sid)["state"]


def test_an_empty_file_is_fine(tmp_path):
    p = tmp_path / "audit.jsonl"
    p.write_bytes(b"")
    t = LogTail(p)
    u = t.poll()
    assert get(u, "new_records") == [] and get(u, "rewritten") is False
    assert t.model()["sessions"] == []


def test_tail_model_equals_load_model_for_a_complete_log(tmp_path):
    p = tmp_path / "audit.jsonl"
    p.write_bytes(ser(rows(SID1, 4) + rows(SID2, 2, ts0=T0 + 80)))
    t = LogTail(p)
    t.poll()
    assert json.dumps(strip_volatile(t.model()), sort_keys=True) == \
        json.dumps(strip_volatile(logmodel.load_model(p)), sort_keys=True)


def test_stale_state_uses_stale_after(tmp_path):
    p = tmp_path / "audit.jsonl"
    p.write_bytes(ser(rows(SID1, 2, ts0=T0, end=False)))               # years in the past, no session_end
    t = LogTail(p, stale_after=300.0)
    t.poll()
    assert session_state(t.model(), SID1) in ("stale", "open")          # never "crashed" and never an error
    assert "crash" not in json.dumps(t.model()).lower()


@pytest.mark.xfail(strict=False, reason="spec unclear: LogTail takes 'now' from the wall clock; whether a very old "
                                        "unterminated session must then be 'stale' is only implied")
def test_an_old_unterminated_session_is_stale_with_the_default_clock(tmp_path):
    p = tmp_path / "audit.jsonl"
    p.write_bytes(ser(rows(SID1, 2, ts0=T0, end=False)))
    t = LogTail(p, stale_after=300.0)
    t.poll()
    assert session_state(t.model(), SID1) == "stale"


# =========================================================================== partial lines
def test_a_half_written_last_line_is_held_not_counted_and_completed_later(tmp_path):
    p = tmp_path / "audit.jsonl"
    recs = rows(SID1, 3, end=False, text="äöü€😀")
    data = ser(recs)
    cut = len(data) - 40                                               # inside the last line
    p.write_bytes(data[:cut])
    t = LogTail(p)
    u = t.poll()
    assert get(u, "new_records") == recs[:-1]
    assert t.model()["chain"]["unparsable"] == 0
    assert "unparsable_line" not in codes(t.model())
    append(p, data[cut:])
    u2 = t.poll()
    assert get(u2, "new_records") == [recs[-1]]
    assert t.model()["chain"]["unparsable"] == 0 and "unparsable_line" not in codes(t.model())


def test_a_cut_inside_a_multibyte_character_is_held(tmp_path):
    p = tmp_path / "audit.jsonl"
    recs = rows(SID1, 2, end=False, text="é€😀")
    data = ser(recs)
    pos = data.rfind("😀".encode("utf-8")) + 2                         # in the middle of the 4-byte emoji
    p.write_bytes(data[:pos])
    t = LogTail(p)
    assert get(t.poll(), "new_records") == recs[:-1]
    assert t.model()["chain"]["unparsable"] == 0
    append(p, data[pos:])
    assert get(t.poll(), "new_records") == [recs[-1]]


def test_polls_that_only_see_a_half_line_hold_it(tmp_path):
    p = tmp_path / "audit.jsonl"
    data = ser(rows(SID1, 1, end=False))
    first, rest = data.split(b"\n", 1)
    p.write_bytes(first[:20])
    t = LogTail(p)
    for chunk in (first[20:40], first[40:60]):
        assert get(t.poll(), "new_records") == []
        append(p, chunk)
    append(p, first[60:] + b"\n" + rest)
    got = get(t.poll(), "new_records")
    assert got == ev.load_log(p)[0] and t.model()["chain"]["unparsable"] == 0


@pytest.mark.xfail(strict=False, reason="spec unclear: whether a poll that only holds a half line reports "
                                        "model_changed False (assumed: nothing in the model changed)")
def test_holding_a_half_line_is_not_a_model_change(tmp_path):
    p = tmp_path / "audit.jsonl"
    data = ser(rows(SID1, 1, end=False))
    p.write_bytes(data)
    t = LogTail(p)
    t.poll()
    append(p, b'{"v": 2, "session_id": "' + SID1.encode())
    assert get(t.poll(), "model_changed") is False


def test_a_complete_garbage_line_is_unparsable_immediately(tmp_path):
    p = tmp_path / "audit.jsonl"
    p.write_bytes(ser(rows(SID1, 1, end=False)) + b"this is not json\n")
    t = LogTail(p)
    assert get(t.poll(), "new_records") == ev.load_log(p)[0]
    m = t.model()
    assert m["chain"]["unparsable"] == 1


def test_a_permanently_incomplete_line_over_one_megabyte_becomes_unparsable(tmp_path):
    p = tmp_path / "audit.jsonl"
    good = rows(SID1, 2, end=False)
    p.write_bytes(ser(good) + b'{"v": 2, "junk": "' + b"x" * (MB + 100_000))      # no newline, ever
    t = LogTail(p)
    t.poll()
    m = t.model()
    assert m["chain"]["unparsable"] == 1
    assert sid_set(m) == {SID1}


@pytest.mark.xfail(strict=False, reason="spec unclear: what 'older than stale_after seconds' is measured against "
                                        "(first sighting by LogTail, or the file's mtime); both are tried here")
def test_a_half_line_older_than_stale_after_becomes_unparsable(tmp_path):
    p = tmp_path / "audit.jsonl"
    p.write_bytes(ser(rows(SID1, 1, end=False)) + b'{"v": 2, "session_id"')
    old = time.time() - 3600
    os.utime(p, (old, old))
    t = LogTail(p, stale_after=0.2)
    t.poll()
    time.sleep(0.5)
    t.poll()
    assert t.model()["chain"]["unparsable"] == 1


def test_a_fresh_half_line_is_not_unparsable_within_stale_after(tmp_path):
    p = tmp_path / "audit.jsonl"
    p.write_bytes(ser(rows(SID1, 1, end=False)) + b'{"v": 2, "session_id"')
    t = LogTail(p, stale_after=300.0)
    t.poll()
    t.poll()
    assert t.model()["chain"]["unparsable"] == 0


# =========================================================================== equivalence with verify_log
def hostile_text(rng):
    return rng.choice(["ok", "ä€😀", "line sep", "tab\there", "quote\"back\\slash", "퟿"])


def make_sessions(rng, n_sessions=None):
    n_sessions = n_sessions or rng.choice([1, 2, 3])
    sids = rng.sample(["0123456789abcdef", "fedcba9876543210", "00112233445566ff", "aaaaaaaaaaaaaaaa"], n_sessions)
    return [rows(sid, rng.randint(0, 5), ts0=T0 + 100 * i, end=rng.random() < 0.7, text=hostile_text(rng))
            for i, sid in enumerate(sids)]


def mutate(rng, flat, badsid=True):
    """A few typical corruptions of a flat list of records."""
    for _ in range(rng.choice([0, 0, 1, 1, 2, 3])):
        if not flat:
            break
        kind = rng.choice(["delete", "modify", "swap", "dup", "drophash", "strseq", "v1_front", "v1_mid", "badsid",
                           "after_end", "dupstart"])
        if kind == "badsid" and not badsid:
            continue
        i = rng.randrange(len(flat))
        if kind == "delete":
            del flat[i]
        elif kind == "modify":
            flat[i] = {**flat[i], "reason": "tampered"}
        elif kind == "swap" and i + 1 < len(flat):
            flat[i], flat[i + 1] = flat[i + 1], flat[i]
        elif kind == "dup":
            flat.insert(i, dict(flat[i]))
        elif kind == "drophash":
            flat[i] = {k: v for k, v in flat[i].items() if k != "hash"}
        elif kind == "strseq":
            flat[i] = {**flat[i], "seq": "7"}
        elif kind == "v1_front":
            flat.insert(0, {"ts": T0 - 1, "event": "call_allowed", "tool": "old.v1"})
        elif kind == "v1_mid":
            flat.insert(i, {"ts": T0 + 1, "event": "call_allowed", "tool": "mid.v1"})
        elif kind == "badsid":
            flat[i] = {**flat[i], "session_id": "zzz"}
        elif kind == "after_end":
            flat.append({**flat[i], "seq": 99})
        elif kind == "dupstart":
            starts = [r for r in flat if r.get("event") == "session_start"]
            if starts:
                flat.insert(i, dict(starts[0]))
    return flat


def to_lines(rng, flat):
    lines = []
    for r in flat:
        lines.append(json.dumps(r, ensure_ascii=rng.random() < 0.5).encode("utf-8"))
        if rng.random() < 0.05:
            lines.append(rng.choice([b"not json at all", b"[1, 2]", b"", b"\xff\xfe\xfd", b"   ", b"123", b"null"]))
    return lines


def chunked_write(rng, path, data: bytes, tail, polls):
    """Append ``data`` in random pieces, polling at random moments, finally once more."""
    pos = 0
    while pos < len(data):
        step = rng.choice([1, 2, 3, 7, 16, 50, 200, 1000, 5000])
        append(path, data[pos:pos + step])
        pos += step
        if rng.random() < 0.6:
            polls.append(tail.poll())
    polls.append(tail.poll())


@pytest.mark.parametrize("seed", range(60))
def test_incremental_reading_in_random_pieces_equals_verify_log_over_the_whole_file(tmp_path, seed):
    rng = random.Random(seed)
    sessions = make_sessions(rng)
    if rng.random() < 0.5:                                                # interleave sessions (legacy mode allows it)
        flat, queues = [], [list(s) for s in sessions]
        while any(queues):
            flat.append(rng.choice([q for q in queues if q]).pop(0))
    else:
        flat = [r for s in sessions for r in s]
    flat = mutate(rng, flat)
    lines = to_lines(rng, flat)
    data = b"\n".join(lines) + b"\n"
    p = tmp_path / "audit.jsonl"
    p.write_bytes(b"")
    t = LogTail(p)
    polls = []
    chunked_write(rng, p, data, t, polls)
    records, bad, items, res = expected(p)
    got = [r for u in polls for r in get(u, "new_records")]
    assert got == records
    m = t.model()
    assert m["chain"]["unparsable"] == len(bad)
    assert ordered_counter(m) == items, (seed, ordered_counter(m), items)
    if not bad:
        assert m["chain"]["ok"] is res["ok"]
    assert not any(get(u, "rewritten") for u in polls)
    assert "log_rewritten" not in codes(m)


def test_byte_by_byte_reading_equals_verify_log(tmp_path):
    flat = rows(SID1, 3, text="é😀") + rows(SID2, 2, ts0=T0 + 50)
    flat[4] = {**flat[4], "reason": "tampered"}                           # one hash_mismatch
    data = ser(flat)
    p = tmp_path / "audit.jsonl"
    p.write_bytes(b"")
    t = LogTail(p)
    got = []
    for i in range(len(data)):
        append(p, data[i:i + 1])
        got += get(t.poll(), "new_records")
    records, bad, items, _ = expected(p)
    assert got == records and ordered_counter(t.model()) == items and ("hash_mismatch", "problem") in items


@pytest.mark.parametrize("seed", range(20))
def test_directory_reading_in_random_pieces_equals_verify_log(tmp_path, seed):
    rng = random.Random(1000 + seed)
    d = tmp_path / "logs"
    d.mkdir()
    pending = {}
    for recs in make_sessions(rng, rng.choice([2, 3])):
        f = d / f"{recs[0]['session_id']}.jsonl"                           # the file name is the real session id
        recs = mutate(rng, list(recs), badsid=False)                       # (a foreign id is a tail-only finding)
        pending[f] = b"\n".join(to_lines(rng, recs)) + b"\n"
        f.write_bytes(b"")
    t = LogTail(d)
    polls = []
    offs = {f: 0 for f in pending}
    while any(offs[f] < len(pending[f]) for f in pending):
        f = rng.choice([f for f in pending if offs[f] < len(pending[f])])
        step = rng.choice([1, 5, 30, 300, 3000])
        append(f, pending[f][offs[f]:offs[f] + step])
        offs[f] += step
        if rng.random() < 0.5:
            polls.append(t.poll())
    polls.append(t.poll())
    records, bad, items, res = expected(d, directory=True)
    got = [r for u in polls for r in get(u, "new_records")]
    assert sorted(json.dumps(r, sort_keys=True) for r in got) == sorted(json.dumps(r, sort_keys=True) for r in records)
    m = t.model()
    assert m["chain"]["unparsable"] == len(bad)
    assert ordered_counter(m) == items, (seed, ordered_counter(m), items)


# =========================================================================== only new bytes
def test_only_the_new_bytes_are_read(tmp_path):
    p = tmp_path / "audit.jsonl"
    p.write_bytes(ser(rows(SID1, 1100, pad=250, end=False)))
    size = p.stat().st_size
    assert size > 300_000
    t = LogTail(p)
    with count_reads() as first:
        t.poll()
    assert first.n >= size * 0.9                                           # the first poll reads the file once
    more = ser(rows(SID1, 1101, pad=250, end=False)[-1:])
    append(p, more)
    with count_reads() as second:
        u = get(t.poll(), "new_records")
    assert len(u) == 1
    assert second.n <= len(more) + 32 * 1024, (second.n, len(more))      # slack for re-checking the last line
    with count_reads() as third:
        t.poll()
    assert third.n <= 32 * 1024, third.n


def test_directory_poll_reads_only_the_new_bytes_of_each_file(tmp_path):
    d = tmp_path / "logs"
    d.mkdir()
    for sid, ts in ((SID1, T0), (SID2, T0 + 5000)):
        (d / f"{sid}.jsonl").write_bytes(ser(rows(sid, 700, ts0=ts, pad=250, end=False)))
    total = sum(f.stat().st_size for f in d.iterdir())
    t = LogTail(d)
    t.poll()
    append(d / f"{SID1}.jsonl", ser(rows(SID1, 701, pad=250, end=False)[-1:]))
    with count_reads() as m:
        got = get(t.poll(), "new_records")
    assert len(got) == 1 and m.n < total / 4, (m.n, total)


# =========================================================================== rewriting, truncating, rotation
def rewritten_model(t):
    return "log_rewritten" in codes(t.model())


def test_truncating_the_file_is_reported_as_rewritten(tmp_path):
    p = tmp_path / "audit.jsonl"
    full = rows(SID1, 8)
    p.write_bytes(ser(full))
    t = LogTail(p)
    t.poll()
    p.write_bytes(ser(full[:4]))                                           # shrinks
    u = t.poll()
    assert get(u, "rewritten") is True
    assert rewritten_model(t)
    assert get(u, "model_changed") is True


def test_after_a_rewrite_the_model_is_a_fresh_full_read(tmp_path):
    p = tmp_path / "audit.jsonl"
    p.write_bytes(ser(rows(SID1, 8) + rows(SID2, 3, ts0=T0 + 50)))
    t = LogTail(p)
    t.poll()
    new = rows(SID3, 2, ts0=T0 + 900)
    p.write_bytes(ser(new))
    t.poll()
    m = t.model()
    assert sid_set(m) == {SID3}
    fresh = LogTail(p)
    fresh.poll()
    a, b = strip_volatile(m), strip_volatile(fresh.model())
    for k in ("sessions", "events", "summary", "blocks", "egress"):
        assert json.dumps(a[k], sort_keys=True) == json.dumps(b[k], sort_keys=True), k


@pytest.mark.xfail(strict=False, reason="spec unclear: whether the poll after a rewrite returns the whole file again "
                                        "as new_records ('liest vollständig neu') or nothing")
def test_after_a_rewrite_the_new_records_are_the_whole_new_content(tmp_path):
    p = tmp_path / "audit.jsonl"
    p.write_bytes(ser(rows(SID1, 8)))
    t = LogTail(p)
    t.poll()
    new = rows(SID3, 2, ts0=T0 + 900)
    p.write_bytes(ser(new))
    assert get(t.poll(), "new_records") == new


def test_rewritten_is_true_only_for_the_poll_that_noticed(tmp_path):
    p = tmp_path / "audit.jsonl"
    p.write_bytes(ser(rows(SID1, 8)))
    t = LogTail(p)
    t.poll()
    p.write_bytes(ser(rows(SID1, 3)))
    assert get(t.poll(), "rewritten") is True
    assert get(t.poll(), "rewritten") is False


def test_replacing_the_file_by_another_inode_is_rewritten(tmp_path):
    p = tmp_path / "audit.jsonl"
    old = rows(SID1, 3)
    p.write_bytes(ser(old))
    t = LogTail(p)
    t.poll()
    other = tmp_path / "other.jsonl"
    other.write_bytes(ser(rows(SID2, 6, ts0=T0 + 70)))                    # larger, so it does not even shrink
    os.replace(other, p)
    u = t.poll()
    assert get(u, "rewritten") is True and rewritten_model(t)
    assert sid_set(t.model()) == {SID2}


def test_rotation_is_rewritten(tmp_path):
    p = tmp_path / "audit.jsonl"
    p.write_bytes(ser(rows(SID1, 5)))
    t = LogTail(p)
    t.poll()
    os.rename(p, tmp_path / "audit.jsonl.1")
    p.write_bytes(ser(rows(SID2, 1, ts0=T0 + 99)))
    u = t.poll()
    assert get(u, "rewritten") is True and rewritten_model(t) and sid_set(t.model()) == {SID2}


def test_overwriting_the_last_line_in_place_with_the_same_size_is_rewritten(tmp_path):
    p = tmp_path / "audit.jsonl"
    recs = rows(SID1, 4, end=False)
    data = ser(recs)
    p.write_bytes(data)
    t = LogTail(p)
    t.poll()
    last_nl = data.rstrip(b"\n").rfind(b"\n")
    tampered = bytearray(data)
    i = data.rfind(b'"ok')                                                 # inside the last line
    assert i > last_nl
    tampered[i + 1:i + 3] = b"KO"                                          # same size, different bytes
    with open(p, "r+b") as f:                                              # the test (not LogTail) writes
        f.write(bytes(tampered))
    u = t.poll()
    assert get(u, "rewritten") is True and rewritten_model(t)


def test_append_only_growth_is_never_a_rewrite(tmp_path):
    p = tmp_path / "audit.jsonl"
    p.write_bytes(b"")
    t = LogTail(p)
    for i in range(6):
        recs = rows(SID1, i + 1, end=False)
        p.write_bytes(ser(recs)) if i == 0 else append(p, ser(recs[-1:]))
        u = t.poll()
        assert get(u, "rewritten") is False
    assert "log_rewritten" not in codes(t.model())


@pytest.mark.xfail(strict=False, reason="spec unclear: severity of log_rewritten ('Problem' in the model, "
                                        "'sichtbar als Warnung' in the text)")
def test_log_rewritten_severity(tmp_path):
    p = tmp_path / "audit.jsonl"
    p.write_bytes(ser(rows(SID1, 8)))
    t = LogTail(p)
    t.poll()
    p.write_bytes(ser(rows(SID1, 2)))
    t.poll()
    sev = {o["severity"] for o in t.model()["chain"]["ordered"] if norm(o["code"]) == "log_rewritten"}
    assert sev == {"warning"}


def test_rewrite_message_is_human_readable(tmp_path):
    p = tmp_path / "audit.jsonl"
    p.write_bytes(ser(rows(SID1, 8)))
    t = LogTail(p)
    t.poll()
    p.write_bytes(ser(rows(SID1, 2)))
    t.poll()
    o = next(o for o in t.model()["chain"]["ordered"] if norm(o["code"]) == "log_rewritten")
    assert isinstance(o["text"], str) and o["text"].strip()


# =========================================================================== directory mode
def write_session(audit: Audit, calls=3, end=True):
    audit.log("session_start", policy_sha256=POLICY_A, lock_sha256="", gateway_version="1.0.0",
              protocol_version="2025-11-25")
    for i in range(calls):
        audit.log("call_allowed", tool=f"mail.send_{i}", control="egress", reason="ok",
                  destinations=["yourcompany.example"])
    if end:
        audit.log("session_end", calls=calls, blocked=0, approvals=0, labels=["D"])


def test_directory_mode_reads_session_files_and_ignores_the_index_as_a_log(tmp_path):
    d = tmp_path / "logs"
    a1, a2 = Audit(d, directory=True), Audit(d, directory=True)
    write_session(a1, 2)
    write_session(a2, 3)
    assert (d / "index.jsonl").exists()
    t = LogTail(d)
    u = t.poll()
    assert len(get(u, "new_records")) == 4 + 5                            # index lines are not records
    assert all(r.get("session_id") in (a1.session_id, a2.session_id) for r in get(u, "new_records"))
    m = t.model()
    assert sid_set(m) == {a1.session_id, a2.session_id} and m["chain"]["ok"] is True
    assert not any(c in codes(m) for c in ("foreign_session", "file_removed", "log_rewritten"))


def test_directory_mode_with_a_trailing_slash_path(tmp_path):
    d = tmp_path / "logs"
    write_session(Audit(d, directory=True), 1)
    t = LogTail(str(d) + "/")
    assert len(get(t.poll(), "new_records")) == 3


def test_new_session_files_appear_at_the_next_poll(tmp_path):
    d = tmp_path / "logs"
    a1 = Audit(d, directory=True)
    write_session(a1, 2)
    t = LogTail(d)
    t.poll()
    assert sid_set(t.model()) == {a1.session_id}
    a2 = Audit(d, directory=True)
    write_session(a2, 1)
    u = t.poll()
    assert get(u, "model_changed") is True and len(get(u, "new_records")) == 3
    assert sid_set(t.model()) == {a1.session_id, a2.session_id}


def test_an_open_session_file_grows_between_polls(tmp_path):
    d = tmp_path / "logs"
    a = Audit(d, directory=True)
    a.log("session_start", policy_sha256=POLICY_A, lock_sha256="", gateway_version="1", protocol_version="2025-11-25")
    t = LogTail(d)
    t.poll()
    assert session_state(t.model(), a.session_id) == "open"
    a.log("call_allowed", tool="t", control="c", reason="r")
    a.log("session_end", calls=1, blocked=0, approvals=0, labels=["D"])
    u = t.poll()
    assert len(get(u, "new_records")) == 2 and session_state(t.model(), a.session_id) == "ended"


def test_a_vanished_session_file_is_a_problem(tmp_path):
    d = tmp_path / "logs"
    a1, a2 = Audit(d, directory=True), Audit(d, directory=True)
    write_session(a1, 1)
    write_session(a2, 1)
    t = LogTail(d)
    t.poll()
    (d / f"{a1.session_id}.jsonl").unlink()
    u = t.poll()
    m = t.model()
    assert "file_removed" in codes(m)
    assert m["chain"]["ok"] is False
    assert get(u, "model_changed") is True
    removed = [o for o in m["chain"]["ordered"] if norm(o["code"]) == "file_removed"]
    assert any(a1.session_id in (str(o.get("text", "")) + str(o.get("detail", ""))) for o in removed)


def test_foreign_session_in_a_session_file_is_found_by_the_tail(tmp_path):
    d = tmp_path / "logs"
    d.mkdir()
    a, b = rows(SID1, 2), rows(SID2, 1, ts0=T0 + 40)
    (d / f"{SID1}.jsonl").write_bytes(ser(a[:2] + [b[1]] + a[2:]))
    (d / f"{SID2}.jsonl").write_bytes(ser(b))
    t = LogTail(d)
    t.poll()
    found = [o for o in t.model()["chain"]["ordered"] if norm(o["code"]) == "foreign_session"]
    assert found and all(o["severity"] == "problem" for o in found)
    assert f"{SID1}.jsonl" in " ".join(str(o.get("text", "")) + str(o.get("detail", "")) for o in found)


def test_a_foreign_row_arriving_later_is_found_too(tmp_path):
    d = tmp_path / "logs"
    d.mkdir()
    a, b = rows(SID1, 2, end=False), rows(SID2, 1, ts0=T0 + 40)
    (d / f"{SID1}.jsonl").write_bytes(ser(a))
    (d / f"{SID2}.jsonl").write_bytes(ser(b))
    t = LogTail(d)
    t.poll()
    assert "foreign_session" not in codes(t.model())
    append(d / f"{SID1}.jsonl", ser([b[1]]))
    t.poll()
    assert "foreign_session" in codes(t.model())


def test_legacy_file_with_several_sessions_has_no_foreign_session(tmp_path):
    p = tmp_path / "audit.jsonl"
    p.write_bytes(ser(rows(SID1, 2) + rows(SID2, 2, ts0=T0 + 40)))
    t = LogTail(p)
    t.poll()
    assert "foreign_session" not in codes(t.model()) and t.model()["chain"]["ok"] is True


def test_v1_row_in_a_directory_log_is_a_problem(tmp_path):
    d = tmp_path / "logs"
    d.mkdir()
    (d / f"{SID1}.jsonl").write_bytes(ser([{"ts": T0, "event": "call_allowed", "tool": "x"}]))
    t = LogTail(d)
    t.poll()
    assert "v1_in_directory" in codes(t.model())


def test_non_log_files_in_the_directory_are_ignored(tmp_path):
    d = tmp_path / "logs"
    write_session(Audit(d, directory=True), 1)
    (d / "notes.txt").write_text("not a log\n")
    (d / "x.jsonl.bak").write_text("{}\n")
    (d / "sub").mkdir()
    (d / "dir.jsonl").mkdir()                                              # a directory with a log-like name
    t = LogTail(d)
    u = t.poll()
    assert len(get(u, "new_records")) == 3 and t.model()["chain"]["unparsable"] == 0


@pytest.mark.xfail(strict=False, reason="spec unclear: whether a tail on a directory orders sessions by the index "
                                        "(start_ts) in the model; 'nur Anzeige der Reihenfolge' is stated")
def test_the_index_gives_the_display_order_of_the_sessions(tmp_path):
    d = tmp_path / "logs"
    d.mkdir()
    late, early = rows(SID1, 1, ts0=T0 + 900), rows(SID2, 1, ts0=T0)
    (d / f"{SID1}.jsonl").write_bytes(ser(late))
    (d / f"{SID2}.jsonl").write_bytes(ser(early))
    (d / "index.jsonl").write_bytes(
        json.dumps({"session_id": SID2, "start_ts": T0, "profile": "p", "policy_sha256": POLICY_A}).encode() + b"\n"
        + json.dumps({"session_id": SID1, "start_ts": T0 + 900, "profile": "p", "policy_sha256": POLICY_A}).encode() + b"\n")
    t = LogTail(d)
    t.poll()
    assert [s["sid"] for s in t.model()["sessions"]] == [SID2, SID1]


# =========================================================================== limits
def test_at_most_eight_megabytes_are_read_per_poll(tmp_path):
    p = tmp_path / "audit.jsonl"
    n = 24_000
    recs = rows(SID1, n, pad=400)
    data = ser(recs)
    assert len(data) > 12 * MB
    p.write_bytes(data)
    t = LogTail(p)
    with count_reads() as first:
        u = get(t.poll(), "new_records")
    assert first.n <= 8 * MB + MB, first.n
    assert 0 < len(u) < len(recs)
    got = list(u)
    for _ in range(8):
        got += get(t.poll(), "new_records")
        if len(got) == len(recs):
            break
    assert got == recs
    m = t.model()
    assert m["chain"]["ok"] is True and m["chain"]["unparsable"] == 0 and m["chain"]["ordered"] == []


def test_a_line_over_one_megabyte_is_unparsable_and_reading_continues(tmp_path):
    p = tmp_path / "audit.jsonl"
    huge = b'{"v": 2, "junk": "' + b"x" * (MB + 5000) + b'"}\n'
    good = rows(SID1, 2)
    p.write_bytes(huge + ser(good))
    t = LogTail(p)
    got = []
    for _ in range(4):
        got += get(t.poll(), "new_records")
    assert t.model()["chain"]["unparsable"] == 1
    assert got == good
    assert sid_set(t.model()) == {SID1}


def test_at_most_a_thousand_files_are_read(tmp_path, monkeypatch):
    monkeypatch.setattr(logtail_mod, "MAX_FILES", 1000)      # Review 4a: the default is 5000 now (the newest are read)
    d = tmp_path / "logs"
    d.mkdir()
    for i in range(1050):
        sid = f"{i:016x}"
        (d / f"{sid}.jsonl").write_bytes(ser(rows(sid, 0, ts0=T0 + i)))
    t = LogTail(d)
    for _ in range(3):
        t.poll()
    m = t.model()
    assert m["summary"]["sessions"] <= 1000                                # (the table itself shows 500 at most)
    assert m["summary"]["sessions"] >= 900                                 # not silently almost nothing


@pytest.mark.xfail(strict=False, reason="spec unclear: how exceeding 1.000 files is made visible in the model "
                                        "(code/counter is not specified); assumed: some problem or warning appears")
def test_exceeding_the_file_limit_is_visible(tmp_path, monkeypatch):
    monkeypatch.setattr(logtail_mod, "MAX_FILES", 1000)      # Review 4a: the default is 5000 now
    d = tmp_path / "logs"
    d.mkdir()
    for i in range(1010):
        sid = f"{i:016x}"
        (d / f"{sid}.jsonl").write_bytes(ser(rows(sid, 0, ts0=T0 + i)))
    t = LogTail(d)
    t.poll()
    assert any(re.search(r"limit|file|trunc|omit", str(o["code"]) + str(o["text"]), re.I)
               for o in t.model()["chain"]["ordered"])


# =========================================================================== read-only
def test_no_write_is_ever_attempted(tmp_path):
    d = tmp_path / "logs"
    a = Audit(d, directory=True)
    write_session(a, 3, end=False)
    p = tmp_path / "audit.jsonl"
    p.write_bytes(ser(rows(SID1, 3, end=False)))
    ft, dt = LogTail(p), LogTail(d)
    with forbid_writes() as attempts:
        ft.poll()
        dt.poll()
        ft.model(), dt.model()
    assert attempts == []


def test_no_write_while_following_growth_rewrites_and_removals(tmp_path):
    d = tmp_path / "logs"
    a = Audit(d, directory=True)
    write_session(a, 2, end=False)
    t = LogTail(d)
    with forbid_writes() as attempts:
        t.poll()
    a.log("call_allowed", tool="t", control="c", reason="r")
    with forbid_writes() as attempts2:
        t.poll()
    (d / f"{a.session_id}.jsonl").write_bytes(b"")                          # the test truncates
    with forbid_writes() as attempts3:
        t.poll()
    (d / f"{a.session_id}.jsonl").unlink()
    with forbid_writes() as attempts4:
        t.poll()
    assert attempts == attempts2 == attempts3 == attempts4 == []


def test_read_only_files_and_directories_are_readable_and_untouched(tmp_path):
    d = tmp_path / "logs"
    write_session(Audit(d, directory=True), 2)
    files = sorted(d.iterdir())
    for f in files:
        f.chmod(0o400)
    d.chmod(0o500)
    try:
        before = {f.name: (f.stat().st_mtime_ns, f.stat().st_size, f.read_bytes()) for f in files}
        listing = sorted(x.name for x in d.iterdir())
        t = LogTail(d)
        u = t.poll()
        t.poll()
        assert len(get(u, "new_records")) == 4
        after = {f.name: (f.stat().st_mtime_ns, f.stat().st_size, f.read_bytes()) for f in files}
        assert before == after and sorted(x.name for x in d.iterdir()) == listing
    finally:
        d.chmod(0o700)
        for f in files:
            f.chmod(0o600)


def test_a_read_only_single_file_log_is_readable(tmp_path):
    p = tmp_path / "audit.jsonl"
    p.write_bytes(ser(rows(SID1, 2)))
    p.chmod(0o400)
    try:
        t = LogTail(p)
        assert len(get(t.poll(), "new_records")) == 4
        assert stat.S_IMODE(p.stat().st_mode) == 0o400
    finally:
        p.chmod(0o600)


# =========================================================================== symlinks, FIFOs, non-regular files
def tail_result(path):
    """(records, model) of a LogTail over ``path``; None for the model when it refuses with OSError/ValueError."""
    try:
        t = LogTail(path)
        u = t.poll()
        return get(u, "new_records"), t.model()
    except (OSError, ValueError):
        return [], None


def test_a_symlink_as_the_log_file_is_never_followed(tmp_path):
    real = tmp_path / "real.jsonl"
    real.write_bytes(ser(rows(SID1, 2) + [{"v": 2, "marker": "OUTSIDE-MARKER"}]))
    link = tmp_path / "audit.jsonl"
    link.symlink_to(real)
    recs, model = tail_result(link)
    assert recs == []
    if model is not None:
        assert "OUTSIDE-MARKER" not in json.dumps(model) and model["sessions"] == []


def test_a_symlink_swapped_in_for_the_log_after_the_first_poll_is_not_followed(tmp_path):
    p = tmp_path / "audit.jsonl"
    p.write_bytes(ser(rows(SID1, 2, end=False)))
    t = LogTail(p)
    t.poll()
    real = tmp_path / "real.jsonl"
    real.write_bytes(ser(rows(SID2, 9, ts0=T0 + 70) + [{"v": 2, "marker": "OUTSIDE-MARKER"}]))
    p.unlink()
    p.symlink_to(real)
    try:
        u = t.poll()
        new = get(u, "new_records")
        model = t.model()
    except (OSError, ValueError):
        return
    assert all(r.get("marker") != "OUTSIDE-MARKER" for r in new)
    assert "OUTSIDE-MARKER" not in json.dumps(model) and SID2 not in sid_set(model)


def test_a_symlinked_session_file_in_a_directory_is_not_followed(tmp_path):
    outside = tmp_path / "outside.jsonl"
    outside.write_bytes(ser(rows(SID2, 2, ts0=T0 + 70) + [{"v": 2, "marker": "OUTSIDE-MARKER"}]))
    d = tmp_path / "logs"
    d.mkdir()
    (d / f"{SID1}.jsonl").write_bytes(ser(rows(SID1, 2)))
    (d / f"{SID2}.jsonl").symlink_to(outside)
    t = LogTail(d)
    u = t.poll()
    model = t.model()
    assert all(r.get("marker") != "OUTSIDE-MARKER" and r.get("session_id") != SID2 for r in get(u, "new_records"))
    assert "OUTSIDE-MARKER" not in json.dumps(model)
    assert SID2 not in sid_set(model) and SID1 in sid_set(model)


FIFO_SCRIPT = r'''
import json, sys
from mcpwarden_gate.logtail import LogTail
path = sys.argv[1]
try:
    t = LogTail(path)
    u = t.poll()
    recs = u["new_records"] if isinstance(u, dict) else u.new_records
    m = t.model()
    print(json.dumps({"records": len(recs), "sessions": [s["sid"] for s in m["sessions"]]}))
except (OSError, ValueError) as e:
    print(json.dumps({"records": 0, "sessions": [], "raised": type(e).__name__}))
'''


def run_isolated(path, timeout=30):
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
    return subprocess.run([PY, "-c", FIFO_SCRIPT, str(path)], env=env, capture_output=True, text=True,
                          timeout=timeout, cwd=str(path.parent), stdin=subprocess.DEVNULL)


def test_a_fifo_as_the_log_file_is_never_opened(tmp_path):
    fifo = tmp_path / "audit.jsonl"
    os.mkfifo(fifo)
    try:
        r = run_isolated(fifo)                                              # a blocking open would hang here
    except subprocess.TimeoutExpired:
        pytest.fail("LogTail blocked on a FIFO: it must not open non-regular files")
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout.strip().splitlines()[-1])
    assert out["records"] == 0 and out["sessions"] == []


def test_a_fifo_inside_a_log_directory_is_skipped(tmp_path):
    d = tmp_path / "logs"
    d.mkdir()
    (d / f"{SID1}.jsonl").write_bytes(ser(rows(SID1, 2)))
    os.mkfifo(d / f"{SID2}.jsonl")
    try:
        r = run_isolated(d)
    except subprocess.TimeoutExpired:
        pytest.fail("LogTail blocked on a FIFO inside the log directory")
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout.strip().splitlines()[-1])
    assert out["records"] == 4 and out["sessions"] == [SID1]


def test_a_fifo_replacing_the_log_between_polls_is_never_opened(tmp_path):
    script = r'''
import json, os, sys
from pathlib import Path
from mcpwarden_gate.logtail import LogTail
p = Path(sys.argv[1])
t = LogTail(p)
t.poll()
p.unlink()
os.mkfifo(p)
try:
    u = t.poll()
    m = t.model()
    print(json.dumps({"done": True}))
except (OSError, ValueError):
    print(json.dumps({"done": True}))
'''
    p = tmp_path / "audit.jsonl"
    p.write_bytes(ser(rows(SID1, 2, end=False)))
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
    try:
        r = subprocess.run([PY, "-c", script, str(p)], env=env, capture_output=True, text=True, timeout=30,
                           cwd=str(tmp_path), stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        pytest.fail("LogTail blocked on a FIFO that replaced the log file")
    assert r.returncode == 0, r.stderr


def test_a_directory_given_as_a_legacy_file_is_not_read_as_a_file(tmp_path):
    d = tmp_path / "logs"
    d.mkdir()
    (d / f"{SID1}.jsonl").write_bytes(ser(rows(SID1, 1)))
    t = LogTail(d)                                                         # a directory is directory mode, not an error
    assert len(get(t.poll(), "new_records")) == 3


# =========================================================================== model() without re-reading
def test_model_does_not_touch_the_disk(tmp_path):
    p = tmp_path / "audit.jsonl"
    p.write_bytes(ser(rows(SID1, 3)))
    d = tmp_path / "logs"
    write_session(Audit(d, directory=True), 2)
    ft, dt = LogTail(p), LogTail(d)
    ft.poll()
    dt.poll()
    with forbid_reads():
        m1, m2 = ft.model(), dt.model()
    assert sid_set(m1) == {SID1} and len(m2["sessions"]) == 1


def test_model_is_the_state_of_the_last_poll_not_of_the_file(tmp_path):
    p = tmp_path / "audit.jsonl"
    p.write_bytes(ser(rows(SID1, 2, end=False)))
    t = LogTail(p)
    t.poll()
    before = json.dumps(t.model(), sort_keys=True)
    append(p, ser(rows(SID2, 2, ts0=T0 + 70)))
    assert json.dumps(t.model(), sort_keys=True) == before                 # not re-read until the next poll
    p.unlink()
    assert json.dumps(t.model(), sort_keys=True) == before                 # and a deleted file does not matter
    assert json.dumps(t.model(), sort_keys=True) == before                 # repeatable


def test_model_is_deterministic_and_pure_json(tmp_path):
    p = tmp_path / "audit.jsonl"
    p.write_bytes(ser(rows(SID1, 3) + rows(SID2, 1, ts0=T0 + 70)))
    t = LogTail(p)
    t.poll()
    a = json.dumps(t.model(), sort_keys=True, allow_nan=False)
    assert a == json.dumps(t.model(), sort_keys=True, allow_nan=False)
    t2 = LogTail(p)
    t2.poll()
    assert json.dumps(strip_volatile(t2.model()), sort_keys=True) == json.dumps(strip_volatile(t.model()), sort_keys=True)
