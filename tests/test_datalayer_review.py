"""Review of stage 4a (data layer): one test group per finding (docs/SPEC-ui.md, "Entscheidungen
(Review 4a)"). Everything that can hang or eat memory runs in a subprocess with a hard timeout."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from mcpwarden_gate import evidence as ev
from mcpwarden_gate import logmodel, logtail, report
from mcpwarden_gate.audit import Audit
from mcpwarden_gate.logtail import LogTail

ROOT = Path(__file__).resolve().parents[1]
SRC = str(Path(ev.__file__).resolve().parents[1])      # where the imported package lives
_VENV_PY = Path(__file__).resolve().parents[1] / ".venv" / "bin" / "python"
PY = str(_VENV_PY) if _VENV_PY.exists() else sys.executable
GENESIS = "mcpgate-evidence-v1"
T0 = 1_000_000_000.0
POLICY = hashlib.sha256(b"policy").hexdigest()
SID1, SID2 = "0123456789abcdef", "fedcba9876543210"


# --------------------------------------------------------------------------- helpers
def _canon(body: dict) -> str:
    return json.dumps(body, sort_keys=True, ensure_ascii=False)


def rows(sid, n=3, ts0=T0, end=True, events=None, control="egress", labels=None):
    """A valid v2 chain: session_start, ``n`` rows (``events`` = list of event names), session_end."""
    specs = [("session_start", {"policy_sha256": POLICY, "lock_sha256": "", "gateway_version": "1.0.0"})]
    for i in range(n):
        name = events[i] if events else "call_allowed"
        f = {"tool": f"mail.send_{i}", "control": control, "reason": "ok", "destinations": ["a.example"]}
        if labels is not None:
            f["labels"], f["labels_before"] = labels, labels
        specs.append((name, f))
    if end:
        specs.append(("session_end", {"labels": ["D"]}))
    out, prev = [], GENESIS
    for seq, (event, fields) in enumerate(specs):
        body = {"v": 2, "session_id": sid, "seq": seq, "ts": ts0 + seq, "event": event, **fields,
                "profile": "p", "identity": ""}
        digest = hashlib.sha256((prev + "\n" + _canon(body)).encode("utf-8")).hexdigest()
        out.append({**body, "prev_hash": prev, "hash": digest})
        prev = digest
    return out


def ser(recs) -> bytes:
    return b"".join(json.dumps(r, ensure_ascii=False).encode("utf-8") + b"\n" for r in recs)


def append(path, data: bytes):
    with open(path, "ab") as f:
        f.write(data)


def sid_n(i: int) -> str:
    return "%016x" % (0x1000 + i)


def codes(m):
    return [o["code"] for o in m["chain"]["ordered"]]


def finding(m, code):
    return next((o for o in m["chain"]["ordered"] if o["code"] == code), None)


def sub(script: str, timeout: float = 120.0) -> dict:
    """Run ``script`` in a fresh interpreter (src on the path) with a hard timeout; the last stdout
    line must be JSON."""
    env = dict(os.environ, PYTHONPATH=SRC)
    try:
        r = subprocess.run([PY, "-c", textwrap.dedent(script)], capture_output=True, text=True, timeout=timeout,
                           env=env, cwd=str(ROOT))
    except subprocess.TimeoutExpired:
        pytest.fail(f"subprocess hung for more than {timeout} s")
    assert r.returncode == 0, r.stderr[-2000:]
    return json.loads(r.stdout.strip().splitlines()[-1])


def deep_line(depth: int, seq: int = 0, sid: str = SID1) -> bytes:
    return (b'{"v":2,"session_id":"%s","seq":%d,"event":"session_start","x":' % (sid.encode(), seq)
            + b"[" * depth + b"]" * depth + b"}\n")


class Clock:
    def __init__(self, t=1000.0):
        self.t = t

    def __call__(self):
        return self.t


def read_all(t: LogTail):
    while t.poll().more:
        pass


# =========================================================================== 1: depth, poll never raises
def test_parse_line_depth_limit_is_100():
    assert ev.MAX_DEPTH == 100
    ok = b'{"a":' + b"[" * 99 + b"]" * 99 + b"}"            # top level + 99 lists = depth 100
    bad = b'{"a":' + b"[" * 100 + b"]" * 100 + b"}"          # depth 101
    assert ev.parse_line(ok) is not None
    assert ev.parse_line(bad) is None
    assert ev.parse_line(b"[1]") is None and ev.parse_line(b"\xff\xfe") is None and ev.parse_line(b"{") is None


def test_poll_survives_a_line_nested_980_deep(tmp_path):
    out = sub(f"""
        import json, sys
        from mcpwarden_gate.logtail import LogTail
        p = {str(tmp_path / 'a.jsonl')!r}
        line = (b'{{"v":2,"session_id":"0123456789abcdef","seq":0,"event":"session_start","x":'
                + b"[" * 980 + b"]" * 980 + b"}}\\n")
        open(p, "wb").write(line)
        t = LogTail(p)
        res = []
        for i in range(3):
            u = t.poll()
            res.append(len(u.new_records))
        open(p, "ab").write(b'{{"v":2,"session_id":"0123456789abcdef","seq":1,"event":"call_allowed"}}\\n')
        u = t.poll()
        m = t.model()
        print(json.dumps({{"new": res, "after": len(u.new_records), "unparsable": m["chain"]["unparsable"],
                          "codes": [o["code"] for o in m["chain"]["ordered"]]}}))
    """, timeout=60)
    assert out["new"] == [0, 0, 0]                  # the deep row is an unreadable line, never a record
    assert out["unparsable"] == 1 and "unparsable_line" in out["codes"]
    assert out["after"] == 1                         # later rows are still read


def test_deep_lines_are_unparsable_in_load_log_and_tail_alike(tmp_path):
    p = tmp_path / "a.jsonl"
    good = rows(SID1, 2)
    p.write_bytes(ser(good[:1]) + deep_line(150, 1) + deep_line(60, 1)[:0] + ser(good[1:]))
    recs, bad = ev.load_log(p)
    assert len(bad) == 1 and len(recs) == len(good)
    m = logmodel.load_model(p)
    assert m["chain"]["unparsable"] == 1
    t = LogTail(p)
    read_all(t)
    assert t.model()["chain"]["unparsable"] == 1
    assert len(t.model()["sessions"]) == 1


def test_verify_log_and_build_model_do_not_raise_for_hostile_depth():
    node = []
    for _ in range(1500):
        node = [node]
    rec = {"v": 2, "session_id": SID1, "seq": 0, "ts": 1.0, "event": "session_start", "x": node,
           "prev_hash": GENESIS, "hash": "0" * 64}
    res = ev.verify_log([rec])
    # Python 3.11 cannot hash a list nested 1500 deep (RecursionError, reported as unhashable_record); from 3.12 on
    # the C encoder copes, and the record is then simply a hash mismatch. Either way: no exception, chain not ok.
    flagged = ("unhashable_record", "hash_mismatch")
    assert res["ok"] is False and any(p.startswith(flagged) for p in res["problems"])
    m = logmodel.build_model([rec])
    assert m["chain"]["ok"] is False and any(c in codes(m) for c in flagged)
    json.dumps(m)


def test_a_failure_inside_poll_becomes_a_finding_and_state_stays_consistent(tmp_path, monkeypatch):
    p = tmp_path / "a.jsonl"
    recs = rows(SID1, 4)
    p.write_bytes(ser(recs[:3]))
    t = LogTail(p)
    real = ev.LogChecker.feed
    state = {"n": 0}

    def flaky(self, rec, origin=None):
        state["n"] += 1
        if state["n"] == 2:
            raise RuntimeError("boom")
        return real(self, rec, origin)
    monkeypatch.setattr(ev.LogChecker, "feed", flaky)
    u = t.poll()                                      # must not raise
    assert isinstance(u.new_records, list)
    assert "tail_error" in codes(t.model())
    seen = [r["seq"] for r in u.new_records]
    append(p, ser(recs[3:]))
    u2 = t.poll()
    again = [r["seq"] for r in u2.new_records]
    assert not set(seen) & set(again)                 # nothing is returned twice
    assert len(set(seen + again)) == len(seen + again)


def test_a_failing_scan_is_caught_by_the_generic_guard(tmp_path, monkeypatch):
    p = tmp_path / "a.jsonl"
    p.write_bytes(ser(rows(SID1, 2)))
    t = LogTail(p)

    def boom(self, *a, **k):
        raise ValueError("scan failed")
    monkeypatch.setattr(LogTail, "_scan", boom)
    u = t.poll()
    assert u.rewritten is False
    assert "tail_error" in codes(t.model()) and t.model()["chain"]["ok"] is False


# =========================================================================== 2: more than the limit of files
def _session_dir(d: Path, n: int, indexed=True):
    d.mkdir(parents=True, exist_ok=True)
    idx = []
    for i in range(n):
        sid = sid_n(i)
        (d / f"{sid}.jsonl").write_bytes(ser(rows(sid, 1, ts0=T0 + i * 10)))
        idx.append({"session_id": sid, "start_ts": T0 + i * 10})
    if indexed:
        (d / "index.jsonl").write_bytes(ser(idx))


def test_default_limits_are_raised():
    assert logtail.MAX_FILES == 5000
    assert logtail.MAX_RECORDS == 1_000_000 and logtail.MAX_TOTAL_BYTES == 256 * 1024 * 1024


def test_over_the_file_limit_the_newest_files_are_read_and_it_is_said(tmp_path, monkeypatch):
    monkeypatch.setattr(logtail, "MAX_FILES", 20)
    d = tmp_path / "log"
    _session_dir(d, 25)
    t = LogTail(d)
    read_all(t)
    m = t.model()
    shown = {s["sid"] for s in m["sessions"]}
    assert shown == {sid_n(i) for i in range(5, 25)}          # the 20 newest, not the 20 oldest
    assert m["summary"]["truncated"]["files"] == 5
    f = finding(m, "too_many_files")
    assert f is not None and f["severity"] == "problem" and m["chain"]["ok"] is False


def test_the_window_slides_without_claiming_files_were_removed(tmp_path, monkeypatch):
    monkeypatch.setattr(logtail, "MAX_FILES", 20)
    d = tmp_path / "log"
    _session_dir(d, 25)
    t = LogTail(d)
    read_all(t)
    sid = sid_n(25)
    (d / f"{sid}.jsonl").write_bytes(ser(rows(sid, 1, ts0=T0 + 250)))
    append(d / "index.jsonl", ser([{"session_id": sid, "start_ts": T0 + 250}]))
    read_all(t)
    m = t.model()
    assert sid in {s["sid"] for s in m["sessions"]} and sid_n(5) not in {s["sid"] for s in m["sessions"]}
    assert m["summary"]["truncated"]["files"] == 6
    assert "file_removed" not in codes(m)


def test_without_an_index_the_newest_by_modification_time_win(tmp_path, monkeypatch):
    monkeypatch.setattr(logtail, "MAX_FILES", 5)
    d = tmp_path / "log"
    _session_dir(d, 8, indexed=False)
    for i in range(8):                                       # name order and age order are opposite
        os.utime(d / f"{sid_n(i)}.jsonl", (T0 + (8 - i), T0 + (8 - i)))
    t = LogTail(d)
    read_all(t)
    assert {s["sid"] for s in t.model()["sessions"]} == {sid_n(i) for i in range(5)}
    assert t.model()["summary"]["truncated"]["files"] == 3


def test_5001_files_in_a_subprocess(tmp_path):
    out = sub(f"""
        import json, os
        from mcpwarden_gate.logtail import LogTail
        d = {str(tmp_path / 'big')!r}
        os.makedirs(d)
        import hashlib
        GEN = "mcpgate-evidence-v1"
        for i in range(5001):
            sid = "%016x" % (0x1000 + i)
            body = {{"v": 2, "session_id": sid, "seq": 0, "ts": 1.0 + i, "event": "session_start", "profile": "p",
                    "identity": ""}}
            from mcpwarden_gate import evidence as ev
            h = ev._digest(GEN, ev._canonical(body))
            open(os.path.join(d, sid + ".jsonl"), "w").write(json.dumps({{**body, "prev_hash": GEN, "hash": h}}) + "\\n")
        with open(os.path.join(d, "index.jsonl"), "w") as f:
            for i in range(5001):
                f.write(json.dumps({{"session_id": "%016x" % (0x1000 + i), "start_ts": 1.0 + i}}) + "\\n")
        t = LogTail(d)
        while t.poll().more:
            pass
        m = t.model()
        print(json.dumps({{"sessions": m["summary"]["sessions"], "shown": len(m["sessions"]),
                          "files": m["summary"]["truncated"].get("files"),
                          "newest": "%016x" % (0x1000 + 5000) in {{s["sid"] for s in m["sessions"]}},
                          "codes": [o["code"] for o in m["chain"]["ordered"]], "ok": m["chain"]["ok"]}}))
    """, timeout=120)
    assert out["sessions"] == 5000 and out["shown"] == 500 and out["files"] == 1 and out["newest"] is True
    assert "too_many_files" in out["codes"] and out["ok"] is False


# =========================================================================== 3: rollback race
def test_a_rollback_followed_by_a_longer_row_loses_nothing(tmp_path):
    p = tmp_path / "audit.jsonl"
    scratch = tmp_path / "scratch"
    a = Audit(p)
    a.log("session_start", policy_sha256="ab" * 32)
    a.log("call_allowed", tool="t", labels=["U"], labels_before=[])
    base = p.read_bytes()
    t = LogTail(p, clock=lambda: 0.0)
    t.poll()
    st = (a._seq, a._prev)
    a.path, a.is_dir = scratch, False
    a.log("call_blocked", tool="t", control="rule_of_two", reason="first attempt", labels=["U"], labels_before=["U"])
    row_a = scratch.read_bytes()
    scratch.unlink()
    a._seq, a._prev = st
    a.log("call_failed", tool="t", reason="second attempt, different row and longer than the half",
          labels=["U"], labels_before=["U"])
    row_b = scratch.read_bytes()
    half = row_a[:len(row_a) // 2]
    assert len(row_b) > len(half)
    append(p, half)
    t.poll()
    os.truncate(p, len(base))                         # the writer rolled its half row back ...
    append(p, row_b)                                  # ... and wrote another row, longer than the half
    t.poll()
    recs, bad, _ = ev.load_log_ex(p)
    assert not bad and ev.verify_log(recs)["ok"] is True
    m = t.model()
    assert m["chain"]["ok"] is True and m["chain"]["unparsable"] == 0
    assert "log_rewritten" not in codes(m)
    assert m["sessions"][0]["events"] == len(recs)
    assert m["origin"]["sha256"] == hashlib.sha256(p.read_bytes()).hexdigest()
    fresh = LogTail(p, clock=lambda: 0.0)
    fresh.poll()
    assert json.dumps(fresh.model()["sessions"], sort_keys=True) == json.dumps(m["sessions"], sort_keys=True)


# =========================================================================== 4: replaced files
def _two_session_dir(tmp_path):
    d = tmp_path / "log"
    d.mkdir()
    for i in range(2):
        sid = sid_n(i)
        (d / f"{sid}.jsonl").write_bytes(ser(rows(sid, 2, ts0=T0 + i * 10)))
    return d


@pytest.mark.parametrize("kind", ["symlink", "dir", "fifo"])
def test_a_file_that_was_read_and_is_replaced_is_a_problem(tmp_path, kind):
    d = _two_session_dir(tmp_path)
    t = LogTail(d, clock=lambda: 0.0)
    read_all(t)
    assert t.model()["chain"]["ok"] is True or all(o["code"] == "unterminated" for o in t.model()["chain"]["ordered"])
    fp = d / f"{sid_n(0)}.jsonl"
    fp.unlink()
    if kind == "symlink":
        other = tmp_path / "other.jsonl"
        other.write_bytes(b"")
        os.symlink(other, fp)
    elif kind == "dir":
        fp.mkdir()
    else:
        os.mkfifo(fp)
    read_all(t)
    m = t.model()
    f = finding(m, "file_replaced")
    assert f is not None and f["severity"] == "problem" and fp.name in f["text"]
    assert m["chain"]["ok"] is False


@pytest.mark.skipif(os.geteuid() == 0, reason="root can read mode 000")
def test_a_read_file_that_becomes_unreadable_is_a_problem(tmp_path):
    d = _two_session_dir(tmp_path)
    t = LogTail(d, clock=lambda: 0.0)
    read_all(t)
    fp = d / f"{sid_n(0)}.jsonl"
    os.chmod(fp, 0)
    try:
        read_all(t)
        assert finding(t.model(), "file_replaced") is not None
    finally:
        os.chmod(fp, 0o600)


def test_a_file_that_was_replaced_in_file_mode_is_a_problem(tmp_path):
    p = tmp_path / "a.jsonl"
    p.write_bytes(ser(rows(SID1, 2)))
    t = LogTail(p, clock=lambda: 0.0)
    read_all(t)
    os.rename(p, tmp_path / "orig")
    os.symlink(tmp_path / "orig", p)
    read_all(t)
    assert finding(t.model(), "file_replaced") is not None and t.model()["chain"]["ok"] is False


def test_a_never_read_unreadable_file_stays_a_warning_with_a_counter(tmp_path):
    d = _two_session_dir(tmp_path)
    other = tmp_path / "other.jsonl"
    other.write_bytes(b"")
    os.symlink(other, d / f"{sid_n(5)}.jsonl")
    t = LogTail(d, clock=lambda: 0.0)
    read_all(t)
    m = t.model()
    f = finding(m, "file_skipped")
    assert f is not None and f["severity"] == "warning"
    assert "file_replaced" not in codes(m)
    assert m["summary"]["truncated"]["skipped_files"] == 1


# =========================================================================== 5: change in the middle
def _mid_log(tmp_path, n=120):
    p = tmp_path / "audit.jsonl"
    a = Audit(p)
    a.log("session_start", policy_sha256="ab" * 32)
    for _ in range(n):
        a.log("call_blocked", tool="t", control="rule_of_two", reason="blocked", labels=["U", "D"],
              labels_before=["U", "D"])
    return p


def _flip_mid(p, row=60):
    data = p.read_bytes()
    lines = data.split(b"\n")
    start = sum(len(x) + 1 for x in lines[:row])
    new = lines[row].replace(b"call_blocked", b"call_allowed")
    assert len(new) == len(lines[row])
    with open(p, "r+b") as f:
        f.seek(start)
        f.write(new)


def test_a_change_in_the_middle_is_found_by_the_periodic_full_check(tmp_path):
    p = _mid_log(tmp_path)
    clock = Clock()
    t = LogTail(p, clock=clock, recheck_every=60.0)
    t.poll()
    m0 = t.model()
    assert m0["chain"]["live_check"] == "full" and m0["chain"]["live_checked_at"] == 1000.0
    _flip_mid(p)
    clock.t += 30
    assert t.poll().rewritten is False                  # documented: no real-time protection against this
    clock.t += 40
    u = t.poll()
    assert u.rewritten is True
    m = t.model()
    f = finding(m, "log_rewritten")
    assert f is not None and "in der Mitte der Datei verändert" in f["text"]
    assert m["chain"]["ok"] is False and m["chain"]["rewritten_files"] == [p.name]
    assert m["summary"]["blocked"] == 119 and m["summary"]["allowed"] == 1     # re-read: the flipped row is seen
    assert any(o["code"] == "hash_mismatch" for o in m["chain"]["ordered"])


def test_the_full_check_passes_quietly_and_reports_when(tmp_path):
    p = _mid_log(tmp_path)
    clock = Clock()
    t = LogTail(p, clock=clock, recheck_every=60.0)
    t.poll()
    clock.t += 61
    u = t.poll()
    assert u.rewritten is False
    m = t.model()
    assert m["chain"]["ok"] is True
    assert m["chain"]["live_check"] == "full" and m["chain"]["live_checked_at"] == 1061.0


def test_an_oversize_cap_makes_the_check_partial_and_rotating(tmp_path, monkeypatch):
    monkeypatch.setattr(logtail, "BLOCK_BYTES", 4096)
    monkeypatch.setattr(logtail, "MAX_CHECK_BYTES", 8192)         # two blocks per check
    p = _mid_log(tmp_path, n=120)                                 # about 45 KB: 11 blocks
    size = p.stat().st_size
    assert size > 8 * 4096
    clock = Clock()
    t = LogTail(p, clock=clock, recheck_every=10.0)
    t.poll()
    assert t.model()["chain"]["live_check"] == "partial"
    data = bytearray(p.read_bytes())
    pos = 5 * 4096 + 100                                          # inside block 5, away from head and tail
    data[pos] = ord("Q") if data[pos] != ord("Q") else ord("R")
    p.write_bytes(bytes(data))
    found = False
    for _ in range(8):
        clock.t += 11
        if t.poll().rewritten:
            found = True
            break
    assert found, "a rotating sample must reach every block within a few checks"
    assert finding(t.model(), "log_rewritten") is not None


def test_an_oversize_line_does_not_blind_the_tail_window(tmp_path):
    p = tmp_path / "a.jsonl"
    good = rows(SID1, 3, end=False)
    p.write_bytes(ser(good))
    t = LogTail(p, clock=lambda: 0.0)
    t.poll()
    append(p, b"x" * (logtail.MAX_LINE + 1000))                   # a line over the limit, no newline yet
    t.poll()
    data = bytearray(p.read_bytes())
    last = ser(good).rstrip(b"\n").rfind(b"call_allowed")
    data[last + 5] = ord("X")                                      # a byte of the last good row: same size
    p.write_bytes(bytes(data))
    assert t.poll().rewritten is True


# =========================================================================== 6: totals, memory, time
def test_total_limits_stop_the_reading_and_say_so(tmp_path):
    p = tmp_path / "many.jsonl"
    p.write_bytes(b"{}\n" * 5000)
    t = LogTail(p, max_records=1000)
    read_all(t)
    m = t.model()
    f = finding(m, "log_limit_reached")
    assert f is not None and f["severity"] == "problem" and m["chain"]["ok"] is False
    assert m["summary"]["truncated"]["unread_bytes"] > 0
    assert m["sessions"][0]["events"] <= 1000 and m["chain"]["loading"] is False


def test_the_byte_limit_stops_the_reading_too(tmp_path):
    p = tmp_path / "a.jsonl"
    p.write_bytes(ser(rows(SID1, 200, end=False)))
    t = LogTail(p, max_bytes=20_000)
    read_all(t)
    assert finding(t.model(), "log_limit_reached") is not None
    assert t.model()["sessions"][0]["events"] < 200


def test_tiny_lines_do_not_amplify_memory(tmp_path):
    out = sub(f"""
        import json, resource, sys, time
        from mcpwarden_gate.logtail import LogTail
        p = {str(tmp_path / 'tiny.jsonl')!r}
        open(p, "wb").write(b"{{}}\\n" * 2_500_000)
        t = LogTail(p, clock=lambda: 0.0)
        t0 = time.time()
        while t.poll().more:
            pass
        m = t.model()
        rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        rss_mb = rss / 1e6 if sys.platform == "darwin" else rss / 1e3
        print(json.dumps({{"rss_mb": rss_mb, "secs": time.time() - t0,
                          "codes": [o["code"] for o in m["chain"]["ordered"]]}}))
    """, timeout=180)
    assert out["rss_mb"] < 400, out
    assert "log_limit_reached" in out["codes"]


def test_many_broken_rows_are_counted_not_listed(tmp_path):
    out = sub(f"""
        import json, resource, sys
        from mcpwarden_gate import evidence as ev, logmodel
        from mcpwarden_gate.logtail import LogTail
        p = {str(tmp_path / 'bad.jsonl')!r}
        with open(p, "w") as f:
            for i in range(200000):
                f.write(json.dumps({{"v": 2, "session_id": "%016x" % (i % 7 + 1), "seq": (i * 3) % 11, "ts": 1.0,
                                    "event": "call_blocked", "tool": "t", "control": "c", "reason": "r",
                                    "prev_hash": "x", "hash": "y"}}) + "\\n")
        recs, bad = ev.load_log(p)
        res = ev.verify_log(recs)
        t = LogTail(p, clock=lambda: 0.0)
        while t.poll().more:
            pass
        m = t.model()
        rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        rss_mb = rss / 1e6 if sys.platform == "darwin" else rss / 1e3
        print(json.dumps({{"listed": len(res["problems"]), "dropped": res.get("problems_dropped", 0), "ok": res["ok"],
                          "shown": len(m["chain"]["ordered"]), "tr": m["summary"]["truncated"].get("findings", 0),
                          "chain_ok": m["chain"]["ok"], "rss_mb": rss_mb}}))
    """, timeout=240)
    assert out["listed"] <= 10_000 and out["dropped"] > 0 and out["ok"] is False
    assert out["shown"] <= 500 and out["tr"] > 0 and out["chain_ok"] is False
    assert out["rss_mb"] < 1200, out


def _many_sessions(n):
    recs = []
    for i in range(n):
        recs += rows(sid_n(i), 1, ts0=T0 + i * 10)
    return recs


def test_the_session_table_is_cut_to_500_newest_and_counted():
    m = logmodel.build_model(_many_sessions(600))
    assert len(m["sessions"]) == 500 and m["summary"]["sessions"] == 600
    assert m["summary"]["truncated"]["sessions"] == 100
    shown = {s["sid"] for s in m["sessions"]}
    assert sid_n(599) in shown and sid_n(0) not in shown and sid_n(100) in shown and sid_n(99) not in shown
    assert set(m["events"]) == shown
    assert m["summary"]["calls"] == 600                          # the totals still include every session
    starts = [s["start_ts"] for s in m["sessions"]]
    assert starts == sorted(starts)


def test_a_small_log_is_not_cut():
    m = logmodel.build_model(_many_sessions(5))
    assert len(m["sessions"]) == 5 and "sessions" not in m["summary"]["truncated"]


def _count_builds(monkeypatch):
    calls = []
    real = logmodel.build_model

    def counting(*a, **k):
        calls.append(1)
        return real(*a, **k)
    monkeypatch.setattr(logmodel, "build_model", counting)
    return calls


def test_the_model_is_rebuilt_at_most_once_per_interval(tmp_path, monkeypatch):
    p = tmp_path / "a.jsonl"
    recs = rows(SID1, 8, end=False)
    p.write_bytes(ser(recs[:3]))
    clock = Clock()
    t = LogTail(p, clock=clock, min_interval=1.0, cheap_build=0.0)
    calls = _count_builds(monkeypatch)
    t.poll()
    m1 = t.model()
    assert m1["chain"]["stale_model"] is False and len(calls) == 1
    append(p, ser(recs[3:6]))
    t.poll()
    for _ in range(5):
        m2 = t.model()
    assert m2["chain"]["stale_model"] is True and len(calls) == 1
    assert m2["sessions"][0]["events"] == 3
    clock.t += 1.5
    m3 = t.model()
    assert m3["chain"]["stale_model"] is False and len(calls) == 2
    assert m3["sessions"][0]["events"] == 6


def test_cheap_models_are_always_fresh(tmp_path):
    p = tmp_path / "a.jsonl"
    recs = rows(SID1, 8, end=False)
    p.write_bytes(ser(recs[:3]))
    t = LogTail(p, clock=Clock())
    t.poll()
    t.model()
    append(p, ser(recs[3:6]))
    t.poll()
    m = t.model()
    assert m["chain"]["stale_model"] is False and m["sessions"][0]["events"] == 6


def test_findings_beyond_10000_are_only_counted():
    recs = [{"v": 2, "session_id": SID1, "seq": i * 2, "ts": 1.0, "event": "call_allowed", "hash": "x",
             "prev_hash": "y"} for i in range(6000)]
    res = ev.verify_log(recs)
    assert res["ok"] is False and len(res["problems"]) == 10_000
    assert res["problems_dropped"] > 0
    m = logmodel.build_model(recs, verify=None)
    assert m["chain"]["ok"] is False and len(m["chain"]["ordered"]) == 500
    assert m["summary"]["truncated"]["findings"] > 0


# =========================================================================== 7: timeline keeps the last events
def _long_session(n, r2_at=None):
    recs = rows(SID1, n, end=False)
    if r2_at is not None:
        recs[r2_at]["control"] = "rule_of_two"
        prev = GENESIS                                   # chain the edited rows again
        for r in recs:
            body = {k: v for k, v in r.items() if k not in ("hash", "prev_hash")}
            r["prev_hash"] = prev
            r["hash"] = hashlib.sha256((prev + "\n" + _canon(body)).encode("utf-8")).hexdigest()
            prev = r["hash"]
    return recs


def test_the_timeline_keeps_the_last_2000_events():
    m = logmodel.build_model(_long_session(2499, r2_at=3))         # 2500 rows with the start
    s = m["sessions"][0]
    evs = m["events"][SID1]
    assert len(evs) == 2000 and s["events"] == 2500 and s["events_truncated"] == 500
    assert s["first_kept_seq"] == 500 and evs[0]["seq"] == 500 and evs[-1]["seq"] == 2499
    assert s["rule_of_two_seq"] == 3 and s["rule_of_two_in_view"] is False
    assert m["summary"]["truncated"]["events"] == 500


def test_the_rule_of_two_anchor_in_view_is_marked():
    m = logmodel.build_model(_long_session(2499, r2_at=2400))
    s = m["sessions"][0]
    assert s["rule_of_two_seq"] == 2400 and s["rule_of_two_in_view"] is True


def test_a_short_session_is_unchanged():
    m = logmodel.build_model(_long_session(5, r2_at=2))
    s = m["sessions"][0]
    assert s["events_truncated"] == 0 and s["first_kept_seq"] == 0 and s["rule_of_two_in_view"] is True
    assert len(m["events"][SID1]) == 6
    m = logmodel.build_model(rows(SID1, 3))
    assert m["sessions"][0]["rule_of_two_seq"] is None and m["sessions"][0]["rule_of_two_in_view"] is False


def test_the_report_is_unchanged():
    sys.path.insert(0, str(ROOT / "docs/examples"))
    import make_report_demo as demo
    assert (ROOT / "docs/examples/report-demo.html").read_bytes() == demo.build().encode("utf-8")


# =========================================================================== 8: anchors
def test_anchors_are_unique_and_deterministic():
    recs = [{"v": 2, "session_id": SID1, "seq": s, "ts": 1.0, "event": "call_allowed", "labels": ["U"],
             "labels_before": []} for s in (0, 1, 1, 1, -5, 10 ** 12, True, None)]
    m = logmodel.build_model(recs)
    anchors = [e["anchor"] for e in m["events"][SID1]]
    assert anchors == [f"s-{SID1}-0", f"s-{SID1}-1", f"s-{SID1}-1-2", f"s-{SID1}-1-3", f"s-{SID1}-i4",
                       f"s-{SID1}-i5", f"s-{SID1}-i6", f"s-{SID1}-i7"]
    assert len(set(anchors)) == len(anchors)
    assert json.dumps(logmodel.build_model(recs), sort_keys=True) == json.dumps(m, sort_keys=True)


# =========================================================================== 9
def test_9a_unvouched_rows_and_sessions():
    recs = [{"v": 2, "session_id": "zz", "seq": 0, "ts": 1, "event": "call_allowed"}] * 3
    m = logmodel.build_model(recs)
    assert m["summary"]["sessions"] == 0 and m["summary"]["sessions_unvouched"] == 1
    assert m["summary"]["unvouched_rows"] == 3
    recs = rows(SID1, 1) + [{"ts": 9, "event": "call_allowed", "tool": "x"}] * 2
    m = logmodel.build_model(recs)
    assert m["summary"]["sessions_unvouched"] == 1 and m["summary"]["unvouched_rows"] == 2
    recs = rows(SID1, 1) + [{"v": 2, "session_id": s, "seq": 0, "ts": 1, "event": "x"} for s in ("zz", "yy", "zz")]
    recs += [{"ts": 9, "event": "call_allowed"}]
    m = logmodel.build_model(recs)
    assert m["summary"]["sessions_unvouched"] == 3 and m["summary"]["unvouched_rows"] == 4
    clean = logmodel.build_model(rows(SID1, 2))
    assert clean["summary"]["sessions_unvouched"] == 0 and clean["summary"]["unvouched_rows"] == 0


def test_9b_the_pseudo_session_has_no_strip_no_rule_of_two_and_is_never_stale():
    recs = [{"ts": 1, "event": "call_allowed", "tool": "x", "labels": ["U"]},
            {"ts": 2, "event": "call_blocked", "tool": "y", "control": "rule_of_two", "labels": ["U", "D"]}]
    m = logmodel.build_model(recs, now=10 ** 9, stale_after=1)
    s = m["sessions"][0]
    assert s["sid"] == "n1" and s["state"] == "open"
    assert s["strip"]["known"] is False and s["strip"]["segments"] == []
    assert s["rule_of_two_seq"] is None and s["rule_of_two_in_view"] is False


def test_9c_acknowledge_restarts_the_history(tmp_path):
    p = tmp_path / "a.jsonl"
    p.write_bytes(ser(rows(SID1, 3)))
    t = LogTail(p, clock=lambda: 0.0)
    t.poll()
    new = rows(SID2, 2)
    p.write_bytes(ser(new))                                       # replaced by another log
    assert t.poll().rewritten is True
    m = t.model()
    assert finding(m, "log_rewritten") is not None and m["chain"]["ok"] is False
    assert m["chain"]["rewritten_files"] == [p.name] and m["chain"]["reset_count"] == 0
    assert "ersetzt oder verändert" in finding(m, "log_rewritten")["text"]
    u = t.acknowledge()
    assert len(u.new_records) == len(new)
    m = t.model()
    assert m["chain"]["ok"] is True and "log_rewritten" not in codes(m)
    assert m["chain"]["rewritten_files"] == [] and m["chain"]["reset_count"] == 1
    assert {s["sid"] for s in m["sessions"]} == {SID2}
    t.poll()
    assert t.model()["chain"]["ok"] is True


def test_9d_origins_of_the_wrong_length_are_an_error():
    recs = rows(SID1, 2)
    with pytest.raises(ValueError):
        ev.verify_log(recs, directory=True, origins=[("a.jsonl", 1)])
    with pytest.raises(ValueError):
        logmodel.build_model(recs, origins=[("a.jsonl", 1)], directory=True)
    with pytest.raises(ValueError):
        logmodel.build_model(recs, origins=[("a.jsonl", 1)])
    ev.verify_log(recs, directory=False, origins=[("a.jsonl", 1)])   # legacy mode ignores origins
    ev.verify_log(recs, directory=True)


def test_9e_vis_tells_a_real_bidi_character_from_its_text():
    assert logmodel._vis("a\u202eb") == "a\\u202eb"                 # the real U+202E: one backslash
    assert logmodel._vis("a\\u202eb") == "a\\\\u202eb"              # the text \u202e: the backslash is doubled
    assert logmodel._vis("a\u202eb") != logmodel._vis("a\\u202eb")
    assert logmodel._vis("C:\\dir") == "C:\\\\dir"
    for ch in ("\ufe0f", "\ufe00", "\U000e0100", "\U000e01ef", "\u180b", "\u180f", "\u17b4", "\u17b5", "\u2d7f",
               "\U0001d167", "\U0001d169"):
        out = logmodel._vis("a" + ch + "b")
        assert ch not in out and ("\\u" in out or "\\U" in out)
    assert report._visible("a\\b") == "a\\b"                         # the report is untouched


def test_9e_the_model_has_no_raw_variation_selectors():
    recs = rows(SID1, 2)
    recs[1]["tool"] = "x\ufe0fy\U000e0101z\\u202e"
    m = logmodel.build_model(recs)
    text = json.dumps(m, ensure_ascii=False)
    assert "\ufe0f" not in text and "\U000e0101" not in text


def test_9f_positions_come_from_the_fixed_shape_at_the_end():
    a = "seq_gap: session a index 1 index 9 (expected seq 0, got 5)"
    b = "seq_gap: session a index 1 index 0 (expected seq 0, got 5)"
    out = ev.order_findings([a, b], [])
    assert [o["text"] for o in out] == [b, a]
    # a hostile value inside the parentheses does not move the position
    c = "seq_gap: session s index 2 (expected seq 0, got ' index 7 (x)')"
    d = "seq_gap: session s index 3 (expected seq 0, got 1)"
    assert [o["text"] for o in ev.order_findings([d, c], [])] == [c, d]


def test_9f_verify_log_orders_by_the_real_position_even_for_an_odd_session_id():
    sid = "a index 1"
    recs = [{"v": 2, "session_id": sid, "seq": s, "ts": 1.0, "event": "call_allowed", "hash": "h", "prev_hash": "p"}
            for s in (0, 5, 1, 9)]
    res = ev.verify_log(recs)
    gaps = [o["text"] for o in res["ordered"] if o["code"] == "seq_gap"]
    idx = [int(t.split("index ")[-1].split(" ")[0]) for t in gaps]
    assert idx == sorted(idx)


def test_9g_u_and_d_survive_a_long_label_set_and_it_is_counted_once():
    labels = ["U", "D"] + [f"L{i:02d}" for i in range(40)] + ["A", "B"]
    recs = rows(SID1, 2, labels=labels)
    m = logmodel.build_model(recs)
    ev0 = m["events"][SID1][1]
    assert "U" in ev0["labels"] and "D" in ev0["labels"] and len(ev0["labels"]) == 32
    assert "U" in ev0["labels_before"] and "D" in ev0["labels_before"]
    seg = m["sessions"][0]["strip"]["segments"][0]
    assert "U" in seg["labels"] and "D" in seg["labels"] and seg["state"] == "other"
    assert m["sessions"][0]["labels_end"] == ["D"]
    n_rows = 2                                                    # two rows carry the long set, twice each field
    assert m["summary"]["truncated"]["labels"] == 2 * n_rows      # labels and labels_before of each row, once


def test_9h_fair_byte_budget_and_the_loading_flag(tmp_path, monkeypatch):
    monkeypatch.setattr(logtail, "MAX_POLL_BYTES", 64 * 1024)
    monkeypatch.setattr(logtail, "MIN_SHARE", 4096)
    d = tmp_path / "log"
    d.mkdir()
    big, small = sid_n(0), sid_n(1)
    (d / f"{big}.jsonl").write_bytes(ser(rows(big, 1500, end=False)))
    (d / f"{small}.jsonl").write_bytes(ser(rows(small, 3, ts0=T0 + 100)))
    assert (d / f"{big}.jsonl").stat().st_size > 5 * 64 * 1024
    t = LogTail(d, clock=lambda: T0)
    u = t.poll()
    assert u.more is True and t.model()["chain"]["loading"] is True
    got = {r["session_id"] for r in u.new_records}
    assert small in got                                           # the small file is not starved by the big one
    read_all(t)
    assert t.model()["chain"]["loading"] is False


def test_9k_new_records_and_models_are_copies(tmp_path):
    p = tmp_path / "a.jsonl"
    p.write_bytes(ser(rows(SID1, 3)))
    t = LogTail(p, clock=lambda: T0)
    u = t.poll()
    for r in u.new_records:
        r["event"] = "tampered"
        r.clear()
    m = t.model()
    before = json.dumps(m, sort_keys=True)
    m["sessions"].clear()
    m["chain"]["ok"] = "tampered"
    m["summary"]["calls"] = -1
    assert json.dumps(t.model(), sort_keys=True) == before
    assert t.model() is not t.model()


def test_9_the_chain_carries_the_new_fields_for_every_model():
    m = logmodel.build_model(rows(SID1, 2))
    for key in ("live_check", "live_checked_at", "rewritten_files", "reset_count", "loading", "stale_model"):
        assert key in m["chain"], key
    assert m["chain"]["loading"] is False and m["chain"]["stale_model"] is False
    json.dumps(m, allow_nan=False)


def test_docs_name_the_review_decisions():
    spec = (ROOT / "docs/dev/SPEC-ui.md").read_text()
    limits = (ROOT / "docs/ui-data-limits.md").read_text()
    assert "Entscheidungen (Review 4a)" in spec
    assert "4 MB" in limits and "kein echtzeitschutz" in limits.lower()
    assert "0,2 s" not in limits
