"""`mcpwarden-ui` against hostile and huge logs (docs/SPEC-ui.md B6 item 3, A3 "alle Zeichenketten sind bereits
sichtbar gemacht"). The log is untrusted input: no traceback, no raw dangerous characters in any API answer,
bounded response times, one processing pass per interval.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import socket
import subprocess
import threading
import time
from pathlib import Path

import pytest

from uihelpers import (ENTRY_CSS, ENTRY_JS, FAVICON, GENESIS, SID1, SID2, SID3, SessionWriter, T0, allowed, blocked, dangerous, digest, dumps_rows,
                       ev_row, http_raw, rows, run_cli, start_server, walk_strings, write_dir_log, write_log, canon)

EXTRA_INVISIBLE = ([chr(c) for c in range(0xFE00, 0xFE10)] + [chr(c) for c in range(0xE0100, 0xE01F0)]
                   + [chr(c) for c in range(0x180B, 0x1810)] + ["឴", "឵", "⵿"]
                   + [chr(c) for c in range(0x1D167, 0x1D16A)])
ANCHOR_RE = re.compile(r"^s-([0-9a-f]{16}|n1)(-(\d+|i\d+)(-\d+)?)?$")
HOSTILE = ("evil‮<script>alert(1)</script>\x00\x1b[31m  ​﻿⁦⁩؜\x85 "
           "\"><img src=x onerror=alert(1)>­️\U000e0100‏⁠\\u202e `${7*7}` {{7*7}} javascript:alert(1)")
SCRIPT = "<script>alert(1)</script>"
CALL = dict(control="egress", reason="ok", destinations=[], args_sha256="0" * 16)


def raw_dangerous(s: str):
    return dangerous(s) + [c for c in s if c in EXTRA_INVISIBLE]


def timed(srv, path, **kw):
    t0 = time.perf_counter()
    r = srv.api(path, **kw)
    return r, time.perf_counter() - t0


def check_api_clean(srv, sids=None, max_seconds=5.0, check_policy=True):
    """Every endpoint answers 200 in time, strings are free of raw dangerous characters, no traceback."""
    assert srv.alive(), srv.stderr_text
    paths = ["/health", "/model"] + (["/policy"] if check_policy else [])
    m = None
    for p in paths:
        r, dt = timed(srv, p)
        assert r.status == 200, (p, r.status, r.text[:300])
        assert dt < max_seconds, (p, dt)
        assert len(r.body) <= 5 * 1024 * 1024, (p, len(r.body))
        obj = r.json()
        for s in walk_strings(obj):
            bad = raw_dangerous(s)
            assert not bad, (p, repr(s)[:200], [hex(ord(c)) for c in bad])
        if p == "/model":
            m = obj
    sids = sids if sids is not None else [s["sid"] for s in m["sessions"] if re.fullmatch(r"[0-9a-f]{16}", s["sid"])]
    for sid in sids[:20]:
        r, dt = timed(srv, f"/sessions/{sid}?limit=500")
        assert r.status == 200, (sid, r.status)
        assert dt < max_seconds
        obj = r.json()
        for s in walk_strings(obj):
            assert not raw_dangerous(s), (sid, repr(s)[:200])
        for e in obj["events"]:
            assert ANCHOR_RE.match(e["anchor"]), e["anchor"]
    for s in m["sessions"]:
        assert ANCHOR_RE.match(s["anchor"]), s["anchor"]
    assert "Traceback" not in srv.stderr_text, srv.stderr_text
    assert srv.alive()
    return m


def hostile_rows(sid, **overrides):
    f = dict(tool=HOSTILE, control=HOSTILE, reason=HOSTILE, destinations=[HOSTILE, "evil‮.example"],
             args_sha256="0" * 16, labels=["D", HOSTILE], labels_before=[HOSTILE], mode=HOSTILE)
    f.update(overrides)
    return rows(sid, [
        ("call_allowed", dict(f)),
        ("call_blocked", dict(f)),
        ("call_unknown", dict(f)),
        ("approval_requested", dict(f)),
        ("approval_granted", dict(f)),
        ("approval_stamped", dict(f)),
        ("server_failed", dict(f, server=HOSTILE)),
        ("server_quarantined", dict(f, server=HOSTILE)),
        ("tool_quarantined", dict(f, server=HOSTILE)),
        ("result_cleaned", dict(f)),
        ("outbound_filtered", dict(f)),
        ("circuit_breaker", dict(f)),
        ("input_limits", dict(f)),
        ("owner_reply", dict(f)),
        ("x‮<b>unknown-kind</b>\x1b[2J", dict(f)),
        ("", dict(f)),
    ], profile=HOSTILE, policy="<script>" + "0" * 20, ts0=time.time() - 60)


# =========================================================================== characters
@pytest.mark.parametrize("ascii_only", [True, False], ids=["escaped-json", "raw-utf8"])
def test_hostile_strings_in_every_field_come_out_visible(tmp_path, server_factory, ascii_only):
    recs = hostile_rows(SID1) + rows(SID2, [allowed(0, host=HOSTILE)], profile="ok", ts0=time.time() - 30)
    log = write_log(tmp_path / "h.jsonl", recs, ascii_only=ascii_only)
    srv = server_factory(log)
    m = check_api_clean(srv)
    text = json.dumps(m)
    assert "\\u202e" in text.lower() or "\\\\u202e" in text.lower() or "u202e" in text.lower(), \
        "the bidi override must be shown as an escape, not dropped"
    assert m["summary"]["sessions"] == 2


def test_hostile_values_are_escaped_not_dropped(tmp_path, server_factory):
    f = dict(tool="a‮b\x1bc​d", control="egress", reason="r s", destinations=["h‮e.example"],
             args_sha256="0" * 16)
    log = write_log(tmp_path / "h.jsonl", rows(SID1, [("call_blocked", f)], ts0=time.time() - 5))
    srv = server_factory(log)
    evs = srv.api(f"/sessions/{SID1}").json()["events"]
    blk = next(e for e in evs if e["kind"] == "call_blocked")
    assert blk["tool"] == "a\\u202eb\\u001bc\\u200bd", repr(blk["tool"])
    assert blk["reason"] == "r\\u2028s"


def test_markup_characters_in_the_log_do_not_appear_as_html_in_any_static_or_api_text_the_server_builds(tmp_path, server_factory):
    f = dict(tool=SCRIPT, control="egress", reason="<img src=x onerror=alert(1)>", destinations=["<b>x</b>.example"],
             args_sha256="0" * 16)
    log = write_log(tmp_path / "h.jsonl", rows(SID1, [("call_blocked", f)], ts0=time.time() - 5))
    srv = server_factory(log)
    for p in ("/", ENTRY_JS, ENTRY_CSS, FAVICON):
        r = srv.get(p, auth=False)
        assert "onerror=alert" not in r.text and SCRIPT not in r.text
    r = srv.api("/model")
    assert r.header("content-type", "").startswith("application/json")
    assert r.header("x-content-type-options") == "nosniff"
    assert r.text.lstrip().startswith("{")                       # JSON, never HTML, whatever the log says


def test_api_json_is_not_sniffable_as_html(tmp_path, server_factory):
    f = dict(tool="</script><script>alert(1)</script>", control="x", reason="<!--", destinations=[], args_sha256="0" * 16)
    log = write_log(tmp_path / "h.jsonl", rows(SID1, [("call_blocked", f)], ts0=time.time() - 5))
    srv = server_factory(log)
    for p in ("/model", f"/sessions/{SID1}"):
        r = srv.api(p)
        assert r.header("content-type", "").startswith("application/json") and r.header("x-content-type-options") == "nosniff"


def test_overlong_values_are_cut_with_an_ellipsis(tmp_path, server_factory):
    f = dict(tool="A" * 100_000, control="C" * 50_000, reason="B" * 80_000, destinations=["h" * 5000 + ".example"],
             args_sha256="0" * 16)
    recs = rows(SID1, [("call_blocked", f), ("call_allowed", dict(f))], profile="P" * 30_000, ts0=time.time() - 5)
    log = write_log(tmp_path / "h.jsonl", recs)
    srv = server_factory(log)
    m = check_api_clean(srv)
    for t in (f"/model", f"/sessions/{SID1}"):
        for s in walk_strings(srv.api(t).json()):
            assert len(s) <= 400, (t, len(s), s[:40])
    evs = srv.api(f"/sessions/{SID1}").json()["events"]
    blk = next(e for e in evs if e["kind"] == "call_blocked")
    assert blk["tool"].startswith("A" * 100) and blk["tool"].endswith("…") and len(blk["tool"]) <= 210
    assert blk["reason"].endswith("…")
    assert len(srv.api("/model").body) < 1_000_000


def test_unknown_and_odd_event_names_are_group_other(tmp_path, server_factory):
    odd = [("weird_new_event", dict(CALL)), ("call_allowed_v9", dict(CALL)), ("CALL_ALLOWED", dict(CALL)),
           ("x" * 5000, dict(CALL)), ("a‮b", dict(CALL)), ("", dict(CALL)), ("<b>bold</b>", dict(CALL))]
    log = write_log(tmp_path / "h.jsonl", rows(SID1, odd, ts0=time.time() - 5))
    srv = server_factory(log)
    check_api_clean(srv)
    evs = srv.api(f"/sessions/{SID1}").json()["events"]
    others = [e for e in evs if e["kind"] not in ("session_start", "session_end")]
    assert len(others) == len(odd)
    for e in others:
        assert e["group"] == "other", e
        assert isinstance(e["label"], str) and e["label"]
        assert not raw_dangerous(e["label"]) and not raw_dangerous(e["kind"])
    assert srv.model()["summary"]["calls"] == 0, "unknown events are not calls"


def test_non_string_event_names_and_fields_do_not_crash(tmp_path, server_factory):
    body = rows(SID1, [("call_allowed", dict(CALL))], ts0=time.time() - 5)
    weird = []
    extras = [{"event": 123}, {"event": None}, {"event": ["a"]}, {"event": {"k": "v"}},
              {"tool": 5, "reason": ["x"], "control": {"a": 1}}, {"destinations": "notalist"},
              {"destinations": [1, None, {"a": 1}]}, {"labels": "DU"}, {"labels": [1, 2]}, {"labels": {"D": 1}},
              {"ts": "yesterday"}, {"ts": None}, {"ts": 1e308}, {"seq": "x"}, {"seq": -5}, {"seq": 1.5},
              {"seq": 10**30}, {"profile": 5}]
    for i, extra in enumerate(extras):
        rec = {"v": 2, "session_id": SID1, "seq": 100 + i, "ts": time.time(), "event": "call_allowed", **CALL,
               "profile": "x", "identity": "", **extra, "prev_hash": body[-1]["hash"], "hash": "0" * 64}
        weird.append(rec)
    log = write_log(tmp_path / "h.jsonl", body + weird)
    srv = server_factory(log)
    check_api_clean(srv)
    assert srv.model()["chain"]["ok"] is False


def test_invalid_session_ids_never_become_anchors_or_endpoints(tmp_path, server_factory):
    recs = rows(SID1, [allowed(0)], ts0=time.time() - 5)
    bad = []
    for sid in ("<script>alert(1)</script>", "../../etc/passwd", "n1", "", None, 5, "ABCDEF0123456789", "0123456789abcdeg",
                "0123456789abcdef\n", "x" * 5000, "0123456789abcde", "‮" + "0" * 15):
        for r in rows("0123456789abcdef", [allowed(1)], start=False, end=False):
            r = dict(r)
            r["session_id"] = sid
            bad.append(r)
    log = write_log(tmp_path / "h.jsonl", recs + bad)
    srv = server_factory(log)
    m = check_api_clean(srv)
    assert m["summary"]["sessions_unvouched"] >= 1
    for s in m["sessions"]:
        assert ANCHOR_RE.match(s["anchor"])
    for sid in ("<script>alert(1)</script>", "..", "n1", "ABCDEF0123456789"):
        assert srv.api(f"/sessions/{sid}").status == 404


# =========================================================================== junk lines
def junk_log(tmp_path, name="junk.jsonl"):
    good = rows(SID1, [allowed(0), allowed(1)], ts0=time.time() - 5)
    lines = [json.dumps(r) for r in good[:2]]
    lines += ["this is not json", "{not json either", "[", "}", "\x00\x00\x00", "{" * 300 + "}" * 300,
              '{"a":' * 500 + "1" + "}" * 500, "[" * 5000 + "]" * 5000, '"just a string"', "12345", "null", "true", "[]", "{}",
              '{"seq": NaN, "ts": Infinity, "x": -Infinity}', '{"seq": 1e999}', '{"a": "\\ud800"}', '{"a": "\\udfff\\ud800"}',
              json.dumps({"v": 2, "session_id": SID1, "event": "call_allowed", "big": "x" * (2 * 1024 * 1024)}),
              "﻿" + json.dumps(good[2]), "   ", "\t", json.dumps(good[2])]
    data = ("\n".join(lines) + "\n").encode("utf-8", "surrogatepass")
    data += b"\xff\xfe\xfd broken utf8\n" + b"\x80" * 100 + b"\n"
    p = tmp_path / name
    p.write_bytes(data)
    return p


def test_junk_lines_do_not_crash_anything(tmp_path, server_factory):
    srv = server_factory(junk_log(tmp_path))
    m = check_api_clean(srv)
    assert m["chain"]["unparsable"] >= 5
    assert m["summary"]["sessions"] >= 1


def test_plain_text_garbage_lines_are_counted_exactly(tmp_path, server_factory):
    good = rows(SID1, [allowed(0)], ts0=time.time() - 5)
    p = tmp_path / "g.jsonl"
    p.write_text(json.dumps(good[0]) + "\nnot json one\nnot json two\n" + "\n".join(json.dumps(r) for r in good[1:]) +
                 "\nnot json three\n")
    srv = server_factory(p)
    m = srv.model()
    assert m["chain"]["unparsable"] == 3
    assert m["chain"]["ok"] is True                              # unparsable lines are warnings
    assert m["summary"]["calls"] == 1


def test_empty_log_file_is_served(tmp_path, server_factory):
    p = tmp_path / "empty.jsonl"
    p.write_bytes(b"")
    srv = server_factory(p)
    m = check_api_clean(srv)
    assert m["summary"]["sessions"] == 0 and m["summary"]["first_ts"] is None


def test_log_of_only_garbage_is_served(tmp_path, server_factory):
    p = tmp_path / "garbage.jsonl"
    p.write_bytes(os.urandom(200_000))
    srv = server_factory(p)
    m = check_api_clean(srv)
    assert m["summary"]["sessions"] == 0 and m["chain"]["unparsable"] >= 1


def test_crlf_line_endings_and_bom(tmp_path, server_factory):
    good = rows(SID1, [allowed(0), allowed(1)], ts0=time.time() - 5)
    p = tmp_path / "crlf.jsonl"
    p.write_bytes("﻿".encode() + "".join(json.dumps(r) + "\r\n" for r in good).encode())
    srv = server_factory(p)
    check_api_clean(srv)


def test_log_ending_in_a_half_written_hostile_line(tmp_path, server_factory):
    recs = hostile_rows(SID1)
    text = dumps_rows(recs, ascii_only=True)
    last = json.dumps({**recs[-1], "tool": HOSTILE}, ensure_ascii=True)
    p = tmp_path / "h.jsonl"
    p.write_text(text + last[:len(last) // 2])
    srv = server_factory(p)
    m = check_api_clean(srv)
    assert m["chain"]["unparsable"] == 0, "the half line must be held, not counted"


def test_hostile_policy_names_in_the_policy_view(tmp_path, server_factory):
    toml = tmp_path / "gateway.toml"
    toml.write_text('''
[gateway]
owner = "o\\u202e@evil.example"
egress_allow = ["evil\\u202e.example", "<b>x</b>.example"]

[servers."a\\u202eb"]
command = ["python3", "x\\u202e.py", "--token", "TOPSECRETHOSTILE"]
trust = "internal"

[profiles."p\\u202eq"]
allow = ["a\\u202eb.tool"]
''')
    log = write_log(tmp_path / "h.jsonl", rows(SID1, [allowed(0)], ts0=time.time() - 5))
    try:
        srv = server_factory(log, policy=toml)
    except AssertionError as exc:
        pytest.skip(f"policy with hostile names rejected at start (acceptable): {str(exc)[:120]}")
    r = srv.api("/policy")
    assert r.status == 200
    for s in walk_strings(r.json()):
        assert not raw_dangerous(s), repr(s)
    assert "TOPSECRETHOSTILE" not in r.text


# =========================================================================== directories
def test_directory_with_symlinks_fifos_and_odd_files(tmp_path, server_factory):
    outside = tmp_path / "outside.jsonl"
    write_log(outside, rows(SID3, [allowed(0, tool="SYMLINK-MARKER.tool")], ts0=time.time() - 5))
    d = write_dir_log(tmp_path / "dlog", {SID1: rows(SID1, [allowed(0)], ts0=time.time() - 5)})
    os.symlink(outside, d / f"{SID3}.jsonl")
    os.symlink("/etc/passwd", d / "passwd.jsonl")
    os.symlink("/dev/zero", d / "zero.jsonl")
    os.symlink(d / "loop.jsonl", d / "loop.jsonl")
    os.mkfifo(d / f"{SID2}.jsonl")
    (d / "dir.jsonl").mkdir()
    (d / "notes.txt").write_text("not a log")
    (d / ("<b>‮bold.jsonl")).write_text("garbage\n")          # no "/" in a file name
    t0 = time.time()
    srv = server_factory(d)
    m = check_api_clean(srv, max_seconds=5)
    assert time.time() - t0 < 25
    allt = srv.api("/model").text + srv.api(f"/sessions/{SID3}").text + srv.api(f"/sessions/{SID2}").text
    assert "SYMLINK-MARKER" not in allt, "a symlink was followed"
    assert "root:" not in allt
    assert SID1 in {s["sid"] for s in m["sessions"]}


@pytest.mark.xfail(strict=False, reason="spec unclear: what the command line does with a symlink as --log (A4 only says "
                                        "LogTail never follows symlinks as a log file)")
def test_symlink_as_the_log_argument_does_not_crash_or_leak(tmp_path):
    real = write_log(tmp_path / "real.jsonl", rows(SID1, [allowed(0, tool="LINKMARK.tool")], ts0=time.time() - 5))
    link = tmp_path / "link.jsonl"
    os.symlink(real, link)
    srv = start_server(link, wait=False)
    ready = srv.wait_ready(10)
    leaked = False
    if ready:
        leaked = "LINKMARK" in srv.api("/model").text + srv.api(f"/sessions/{SID1}").text
    srv.stop()
    assert "Traceback" not in srv.stderr_text
    assert not leaked, "the symlinked log was followed"


def test_fifo_as_the_log_argument_does_not_hang(tmp_path):
    """A FIFO as --log is never opened for reading (LogTail reads regular files only): the server starts as
    planned, says `file_skipped`, answers, and ends on SIGTERM. (The process does not end by itself: it is a
    server.)"""
    fifo = tmp_path / "fifo.jsonl"
    os.mkfifo(fifo)
    t0 = time.time()
    srv = start_server(fifo, timeout=5)
    try:
        assert time.time() - t0 < 5
        assert srv.api("/health").status == 200
        m = srv.model()
        codes = [f["code"] for f in m["chain"]["ordered"]]
        assert "file_skipped" in codes, codes
        assert m["summary"]["sessions"] == 0
        assert "Traceback" not in srv.stderr_text
    finally:
        t1 = time.time()
        rc = srv.stop(timeout=5)
    assert time.time() - t1 < 3, "SIGTERM did not end the server within 3 s"
    assert rc == 0


def test_many_small_session_files_in_a_directory(tmp_path, server_factory):
    d = tmp_path / "dlog"
    d.mkdir()
    now = time.time()
    for i in range(300):
        sid = f"{i:016x}"
        write_log(d / f"{sid}.jsonl", rows(sid, [allowed(i)], ts0=now - 1000 + i))
    srv = server_factory(d)
    m = srv.wait_model(lambda m: m["summary"]["sessions"] == 300, timeout=30)
    assert len(m["sessions"]) == 300 and m["chain"]["ok"] is True
    check_api_clean(srv)


def test_session_table_is_capped_but_counts_everything(tmp_path, server_factory):
    now = time.time()
    recs = []
    for i in range(1200):
        recs += rows(f"{i:016x}", [allowed(i)], ts0=now - 5000 + i * 3)
    log = write_log(tmp_path / "many.jsonl", recs)
    srv = server_factory(log)
    m = srv.wait_model(lambda m: m["summary"]["sessions"] == 1200, timeout=40)
    assert len(m["sessions"]) <= 500
    assert m["summary"]["calls"] == 1200 and m["summary"]["allowed"] == 1200
    newest = {s["sid"] for s in m["sessions"]}
    assert f"{1199:016x}" in newest and f"{0:016x}" not in newest
    assert len(srv.api("/model").body) < 5 * 1024 * 1024


# =========================================================================== 100,000 lines
@pytest.fixture(scope="module")
def huge_single(tmp_path_factory):
    base = tmp_path_factory.mktemp("huge1")
    now = time.time()
    n = 100_000
    recs = rows(SID1, [allowed(i % 977, host=f"h{i % 50}.example") for i in range(n)], ts0=now - n * 0.01 - 10, step=0.01)
    log = write_log(base / "huge.jsonl", recs)
    srv = start_server(log)
    m = srv.wait_model(lambda m: m["summary"]["calls"] == n and not m["chain"].get("loading", False), timeout=120,
                       interval=1.0)
    yield srv, log, m, n
    srv.stop()


def test_huge_log_is_loaded_and_counted(huge_single):
    srv, _, m, n = huge_single
    assert m["summary"]["calls"] == n and m["summary"]["allowed"] == n and m["summary"]["sessions"] == 1
    assert m["chain"]["ok"] is True and m["chain"]["unparsable"] == 0


def test_huge_log_every_endpoint_answers_in_under_5_seconds(huge_single):
    srv, _, m, n = huge_single
    sid = m["sessions"][0]["sid"]
    for p in ("/health", "/model", "/policy", f"/sessions/{sid}", f"/sessions/{sid}?limit=500",
              f"/sessions/{sid}?after=99000&limit=500", f"/sessions/{sid}?after=5&limit=500"):
        r, dt = timed(srv, p)
        assert r.status == 200 and dt < 5, (p, r.status, dt)
        assert len(r.body) <= 5 * 1024 * 1024
    for p in ("/", ENTRY_JS, ENTRY_CSS):
        t0 = time.perf_counter()
        assert srv.get(p, auth=False).status == 200
        assert time.perf_counter() - t0 < 5


def test_huge_log_keeps_only_the_last_2000_events_of_a_session(huge_single):
    srv, _, m, n = huge_single
    sid = m["sessions"][0]["sid"]
    s = m["sessions"][0]
    assert s["events_truncated"] == n + 2 - 2000
    seen, after = [], None
    for _ in range(10):
        body = srv.api(f"/sessions/{sid}?limit=500" + (f"&after={after}" if after is not None else "")).json()
        if not body["events"]:
            break
        seen += [e["seq"] for e in body["events"]]
        after = body["events"][-1]["seq"]
    assert len(seen) <= 2000 and seen == sorted(set(seen))
    assert seen[-1] == n + 1, seen[-3:]                         # the session_end row is the newest event


def test_huge_model_overview_stays_small(huge_single):
    srv, *_ = huge_single
    r = srv.api("/model")
    assert len(r.body) < 2 * 1024 * 1024
    assert "events" not in r.json()


def test_huge_log_20_parallel_model_requests_are_fast_and_consistent(huge_single):
    srv, *_ = huge_single
    results, errors = [], []

    def worker():
        try:
            t0 = time.perf_counter()
            r = srv.api("/model")
            results.append((r.status, time.perf_counter() - t0, r.body))
        except Exception as exc:                                 # noqa: BLE001
            errors.append(repr(exc))

    ts = [threading.Thread(target=worker) for _ in range(20)]
    t0 = time.perf_counter()
    for t in ts:
        t.start()
    for t in ts:
        t.join(30)
    wall = time.perf_counter() - t0
    assert not errors, errors
    assert len(results) == 20 and all(s == 200 for s, _, _ in results)
    assert max(dt for _, dt, _ in results) < 5, [round(dt, 2) for _, dt, _ in results]
    assert wall < 10
    bodies = {b for _, _, b in results}
    assert len(bodies) == 1, "20 parallel requests on an unchanged log must see one consistent model"
    assert "Traceback" not in srv.stderr_text


def _cpu_seconds(pid):
    out = subprocess.run(["ps", "-o", "time=", "-p", str(pid)], capture_output=True, text=True).stdout.strip()
    parts = out.replace("-", ":").split(":")
    secs = 0.0
    for p in parts:
        secs = secs * 60 + float(p)
    return secs


def test_idle_huge_log_is_not_reread_every_interval(huge_single):
    srv, *_ = huge_single
    time.sleep(1.5)
    c0 = _cpu_seconds(srv.proc.pid)
    time.sleep(5)
    c1 = _cpu_seconds(srv.proc.pid)
    assert c1 - c0 < 2.5, f"{c1 - c0:.2f}s CPU in 5 idle seconds: the log seems to be processed again every interval"


def test_idle_huge_log_with_many_clients_does_not_multiply_the_work(huge_single):
    srv, *_ = huge_single
    stop = threading.Event()

    def hammer():
        while not stop.is_set():
            srv.api("/health")
            srv.api("/model")

    c0 = _cpu_seconds(srv.proc.pid)
    ts = [threading.Thread(target=hammer, daemon=True) for _ in range(6)]
    for t in ts:
        t.start()
    time.sleep(4)
    stop.set()
    for t in ts:
        t.join(10)
    c1 = _cpu_seconds(srv.proc.pid)
    assert srv.api("/health").status == 200
    assert c1 - c0 < 20


def test_huge_log_memory_stays_bounded(huge_single):
    srv, *_ = huge_single
    rss_kb = int(subprocess.run(["ps", "-o", "rss=", "-p", str(srv.proc.pid)], capture_output=True, text=True)
                 .stdout.strip() or 0)
    assert 0 < rss_kb < 1_500_000, f"{rss_kb / 1024:.0f} MB resident for a log of 100,000 lines"


def test_appending_to_a_huge_log_is_followed_quickly(huge_single, tmp_path):
    srv, log, m, n = huge_single
    sid = m["sessions"][0]["sid"]
    # the session already has its session_end row; appending a row after it is a finding but must be seen quickly
    last = json.loads(log.read_text().rstrip("\n").rsplit("\n", 1)[1])
    w = SessionWriter(log)
    w.sid, w.seq, w.prev = last["session_id"], last["seq"] + 1, last["hash"]
    w.ts = last["ts"] + 1
    w.profile = last["profile"]
    t0 = time.time()
    w.append("call_allowed", tool="late.tool", **CALL)
    got = srv.wait_model(lambda mm: mm["chain"]["ok"] is False or mm["summary"]["calls"] > n, timeout=8)
    assert time.time() - t0 < 8
    assert got["summary"]["calls"] in (n, n + 1)
    assert srv.api("/health").status == 200


@pytest.fixture(scope="module")
def huge_multi(tmp_path_factory):
    base = tmp_path_factory.mktemp("huge2")
    now = time.time()
    d = base / "dlog"
    d.mkdir()
    sids = [f"{i:016x}" for i in range(50)]
    total = 0
    for i, sid in enumerate(sids):
        recs = rows(sid, [allowed(j % 31, host=f"h{j % 20}.example") if j % 7 else blocked(host="evil.example")
                          for j in range(1998)], ts0=now - 4000 + i * 50, step=0.01)
        write_log(d / f"{sid}.jsonl", recs)
        total += len(recs)
    (d / "index.jsonl").write_text("".join(json.dumps({"session_id": s, "start_ts": now - 4000 + i * 50, "profile": "inbox_summary",
                                                       "policy_sha256": ""}) + "\n" for i, s in enumerate(sids)))
    srv = start_server(d)
    m = srv.wait_model(lambda m: m["summary"]["sessions"] == 50 and not m["chain"].get("loading", False), timeout=120,
                       interval=1.0)
    yield srv, m, sids, total
    srv.stop()


def test_many_sessions_of_2000_events_each(huge_multi):
    srv, m, sids, total = huge_multi
    assert m["summary"]["sessions"] == 50
    assert m["summary"]["calls"] == 50 * 1998
    assert m["chain"]["ok"] is True
    for p in ("/model", f"/sessions/{sids[0]}?limit=500", f"/sessions/{sids[-1]}?limit=500"):
        r, dt = timed(srv, p)
        assert r.status == 200 and dt < 5, (p, dt)
        assert len(r.body) <= 5 * 1024 * 1024
    blocks = srv.model()["blocks"]
    assert blocks and sum(b["count"] for b in blocks) == 50 * len([j for j in range(1998) if j % 7 == 0])
    check_api_clean(srv)


def test_many_sessions_20_parallel_model_requests(huge_multi):
    srv, *_ = huge_multi
    out = []

    def worker():
        t0 = time.perf_counter()
        r = srv.api("/model")
        out.append((r.status, time.perf_counter() - t0, r.body))

    ts = [threading.Thread(target=worker) for _ in range(20)]
    for t in ts:
        t.start()
    for t in ts:
        t.join(30)
    assert len(out) == 20 and all(s == 200 and dt < 5 for s, dt, _ in out)
    assert len({b for _, _, b in out}) == 1


# =========================================================================== hostile content, 20 parallel requests
def test_20_parallel_model_requests_on_a_hostile_log(tmp_path, server_factory):
    recs = hostile_rows(SID1) + rows(SID2, [allowed(i) for i in range(500)], ts0=time.time() - 30)
    srv = server_factory(write_log(tmp_path / "h.jsonl", recs))
    out = []

    def worker():
        t0 = time.perf_counter()
        r = srv.api("/model")
        out.append((r.status, time.perf_counter() - t0, r.body))

    ts = [threading.Thread(target=worker) for _ in range(20)]
    t0 = time.perf_counter()
    for t in ts:
        t.start()
    for t in ts:
        t.join(30)
    assert len(out) == 20 and all(s == 200 for s, _, _ in out)
    assert max(dt for _, dt, _ in out) < 5 and time.perf_counter() - t0 < 8
    assert len({b for _, _, b in out}) == 1
    assert "Traceback" not in srv.stderr_text


def test_server_output_never_echoes_hostile_log_content(tmp_path, server_factory):
    recs = hostile_rows(SID1)
    p = write_log(tmp_path / "h.jsonl", recs)
    with open(p, "ab") as f:
        f.write(b"MARKER-GARBAGE-LINE-9911 not json\n")
    srv = server_factory(p)
    check_api_clean(srv)
    time.sleep(1.5)
    text = srv.output_after_first_line
    assert "MARKER-GARBAGE-LINE-9911" not in text and "<script>" not in text
    # the line ending of the start line is the one control character the server prints
    assert not raw_dangerous(srv.stdout_text.replace("\n", "")) and not raw_dangerous(srv.stderr_text.replace("\n", ""))
