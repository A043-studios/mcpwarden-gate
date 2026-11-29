"""Live behaviour of `mcpwarden-ui`: the event stream (`/api/v1/stream`) and live reading of a growing log.
Written from docs/SPEC-ui.md (B3 stream, B6 items 2 and 3) only.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import time
from pathlib import Path

import pytest

from uihelpers import (GENESIS, SessionWriter, allowed, digest, http_raw, rows, write_dir_log, write_log, ev_row,
                       dumps_rows, SID1, SID2)

KNOWN_EVENTS = {"update", "rewritten", "heartbeat"}
CALL = dict(control="egress", reason="ok", destinations=[], args_sha256="0" * 16)


def _live(tmp_path, server_factory, **kw):
    w = SessionWriter(tmp_path / "live.jsonl")
    w.start()
    srv = server_factory(w.path, **kw)
    return w, srv


def _codes(model):
    return [str(x.get("code")) for x in model["chain"]["ordered"]]


# =========================================================================== stream basics
def test_stream_needs_a_token(small_log, server_factory):
    srv = server_factory(small_log)
    r = http_raw(srv.port, "GET", "/api/v1/stream", timeout=3)
    assert r.status == 401 and "event-stream" not in r.header("content-type", "")


def test_stream_headers(small_log, server_factory):
    srv = server_factory(small_log)
    st = srv.stream()
    try:
        assert st.status == 200
        assert st.headers["content-type"].lower().startswith("text/event-stream")
        assert "no-store" in st.headers["cache-control"].lower()
        assert "content-length" not in st.headers
    finally:
        st.close()


def test_stream_only_emits_the_documented_events_with_json_data(tmp_path, server_factory):
    w, srv = _live(tmp_path, server_factory)
    st = srv.stream()
    try:
        for i in range(3):
            w.append("call_allowed", tool=f"t.{i}", **CALL)
            time.sleep(0.4)
        st.collect(3)
        assert st.events, "no stream event at all after three appended lines"
        for name, data in st.events:
            assert name in KNOWN_EVENTS, name
            if data:
                json.loads(data)
    finally:
        st.close()


def test_heartbeat_arrives_within_20_seconds(small_log, server_factory):
    srv = server_factory(small_log)
    st = srv.stream()
    try:
        data = st.wait_for("heartbeat", timeout=20)
        assert data is not None, "no heartbeat event within 20 s (spec: every 15 s)"
        if data:
            json.loads(data)
    finally:
        st.close()


def test_idle_stream_stays_open_and_quiet_besides_heartbeats(small_log, server_factory):
    srv = server_factory(small_log)
    st = srv.stream()
    try:
        st.collect(4)
        assert not st.closed
        # exactly one `update` (the state on connecting, marked initial), after it nothing but heartbeats
        updates = [(n, d) for n, d in st.events if n == "update"]
        assert len(updates) == 1 and json.loads(updates[0][1])["initial"] is True, st.events
        assert all(n in ("heartbeat", "update") for n, _ in st.events), st.events
        assert st.events[0][0] == "update"
    finally:
        st.close()


# =========================================================================== update
def wait_update(st, timeout):
    """The data of the next `update` that is not the initial one (the first update on connecting says where
    the log stands, it is no news)."""
    end = time.time() + timeout
    while time.time() < end:
        data = st.wait_for("update", timeout=max(0.1, end - time.time()))
        if data is None:
            return None
        if json.loads(data).get("initial") is not True:
            return data
    return None


def test_update_after_appending_a_line(tmp_path, server_factory):
    w, srv = _live(tmp_path, server_factory)
    st = srv.stream()
    try:
        time.sleep(0.5)
        w.append("call_allowed", tool="mail.send_1", **CALL)
        data = wait_update(st, timeout=8)
        assert data is not None, "no update event within 8 s after a line was appended"
        d = json.loads(data)
        assert d["changed"] is True and d["chain_ok"] is True
        assert isinstance(d["last_seq"], dict)
    finally:
        st.close()


@pytest.mark.xfail(strict=False, reason="spec unclear: shape of last_seq (a mapping session id -> last seq is the natural reading)")
def test_update_last_seq_maps_session_to_last_sequence_number(tmp_path, server_factory):
    w, srv = _live(tmp_path, server_factory)
    st = srv.stream()
    try:
        time.sleep(0.5)
        for _ in range(3):
            w.append("call_allowed", tool="mail.send_1", **CALL)
        deadline = time.time() + 8
        last = None
        while time.time() < deadline:
            d = st.wait_for("update", timeout=2)
            if d:
                last = json.loads(d)["last_seq"]
                if last.get(w.sid) == w.seq - 1:
                    break
        assert last and last.get(w.sid) == w.seq - 1, last
    finally:
        st.close()


def test_update_reports_a_broken_chain(tmp_path, server_factory):
    w, srv = _live(tmp_path, server_factory)
    st = srv.stream()
    try:
        time.sleep(0.5)
        good = w.line("call_allowed", tool="a.b", **CALL)
        tampered = good.replace('"ok"', '"tampered"')
        assert tampered != good
        with open(w.path, "ab") as f:
            f.write(tampered.encode() + b"\n")
        data = wait_update(st, timeout=8)           # the first update with initial == false: no race with the state on connecting
        assert data is not None
        assert json.loads(data)["chain_ok"] is False
    finally:
        st.close()
    m = srv.wait_model(lambda m: m["chain"]["ok"] is False, timeout=8)
    assert any(c in ("hash_mismatch", "chain_break", "seq_gap") or "hash" in c for c in _codes(m)), _codes(m)


def test_two_clients_both_get_the_update(tmp_path, server_factory):
    w, srv = _live(tmp_path, server_factory)
    a, b = srv.stream(), srv.stream()
    try:
        time.sleep(0.5)
        w.append("call_allowed", tool="x.y", **CALL)
        assert a.wait_for("update", 8) is not None
        assert b.wait_for("update", 8) is not None
    finally:
        a.close()
        b.close()


def test_stream_never_carries_raw_data(tmp_path, server_factory):
    w, srv = _live(tmp_path, server_factory)
    st = srv.stream()
    marker_tool, marker_reason, marker_host = "LEAKTOOL.zz9plural", "LEAKREASON-zz9plural", "leakhost-zz9plural.example"
    try:
        time.sleep(0.5)
        lines = []
        for i in range(4):
            lines.append(w.append("call_blocked", tool=marker_tool, control="egress", reason=marker_reason,
                                  destinations=[marker_host], args_sha256="ab" * 8, labels=["D", "U"],
                                  labels_before=["D"]))
            time.sleep(0.3)
        st.collect(4)
        payload = st.raw.decode("utf-8", "replace")
        for needle in (marker_tool, marker_reason, marker_host, "args_sha256", "prev_hash", "destinations", "reason",
                       "call_blocked", "tool"):
            assert needle not in payload.split("\r\n\r\n", 1)[-1], needle
        for ln in lines:
            rec = json.loads(ln)
            assert rec["hash"] not in payload and rec["prev_hash"] not in payload
    finally:
        st.close()


def test_stream_data_stays_small(tmp_path, server_factory):
    w, srv = _live(tmp_path, server_factory)
    st = srv.stream()
    try:
        time.sleep(0.5)
        for i in range(20):
            w.append("call_allowed", tool="t." + "x" * 5000, **CALL)
        st.collect(4)
        for name, data in st.events:
            assert len(data) < 4096, (name, len(data))
    finally:
        st.close()


# =========================================================================== live model
def test_appended_lines_show_up_in_the_model_within_a_few_seconds(tmp_path, server_factory):
    w, srv = _live(tmp_path, server_factory)
    m0 = srv.model()
    assert m0["summary"]["calls"] == 0
    for i in range(3):
        w.append("call_allowed", tool=f"mail.send_{i}", **CALL)
    m = srv.wait_model(lambda m: m["summary"]["calls"] == 3, timeout=6)
    assert m["summary"]["allowed"] == 3 and m["sessions"][0]["state"] == "open"
    w.append("call_blocked", tool="mail.send_email", control="egress", reason="nope")
    m = srv.wait_model(lambda m: m["summary"]["blocked"] == 1, timeout=6)
    assert any(b["control"] == "egress" for b in m["blocks"])


def test_new_events_are_visible_via_the_session_endpoint_with_after(tmp_path, server_factory):
    w, srv = _live(tmp_path, server_factory)
    first = srv.api(f"/sessions/{w.sid}").json()
    last_seq = first["events"][-1]["seq"]
    w.append("call_allowed", tool="mail.send_9", **CALL)
    w.append("call_allowed", tool="mail.send_10", **CALL)
    end = time.time() + 6
    got = []
    while time.time() < end:
        got = srv.api(f"/sessions/{w.sid}?after={last_seq}").json()["events"]
        if len(got) == 2:
            break
        time.sleep(0.3)
    assert [e["seq"] for e in got] == [last_seq + 1, last_seq + 2]
    assert got[0]["tool"] == "mail.send_9"


def test_session_end_turns_open_into_ended_live(tmp_path, server_factory):
    w, srv = _live(tmp_path, server_factory)
    assert srv.model()["sessions"][0]["state"] == "open"
    w.end()
    srv.wait_model(lambda m: m["sessions"][0]["state"] == "ended", timeout=6)


def test_a_second_session_appearing_later_is_picked_up(tmp_path, server_factory):
    w, srv = _live(tmp_path, server_factory)
    w2 = SessionWriter(w.path, profile="assistant")
    w2.start()
    m = srv.wait_model(lambda m: m["summary"]["sessions"] == 2, timeout=6)
    assert {s["sid"] for s in m["sessions"]} == {w.sid, w2.sid}


def test_new_file_in_a_directory_log_is_picked_up(tmp_path, server_factory):
    d = write_dir_log(tmp_path / "dlog", {SID1: rows(SID1, [allowed(0)])})
    srv = server_factory(d)
    assert srv.model()["summary"]["sessions"] == 1
    write_log(d / f"{SID2}.jsonl", rows(SID2, [allowed(1)], ts0=time.time()))
    srv.wait_model(lambda m: m["summary"]["sessions"] == 2, timeout=6)


def test_removed_file_in_a_directory_log_is_a_finding(tmp_path, server_factory):
    d = write_dir_log(tmp_path / "dlog", {SID1: rows(SID1, [allowed(0)]), SID2: rows(SID2, [allowed(1)], ts0=time.time())})
    srv = server_factory(d)
    assert srv.model()["chain"]["ok"] is True
    (d / f"{SID1}.jsonl").unlink()
    m = srv.wait_model(lambda m: m["chain"]["ok"] is False, timeout=8)
    assert "file_removed" in _codes(m), _codes(m)
    assert m["summary"]["sessions"] == 2                       # what was read stays in the model


def test_foreign_session_in_a_directory_file_is_a_finding(tmp_path, server_factory):
    a = rows(SID1, [allowed(0)])
    foreign = rows(SID2, [allowed(1)], ts0=time.time())
    d = tmp_path / "dlog"
    d.mkdir()
    write_log(d / f"{SID1}.jsonl", a + foreign)
    srv = server_factory(d)
    m = srv.model()
    assert m["chain"]["ok"] is False and "foreign_session" in _codes(m), _codes(m)


def test_findings_are_ordered_problem_before_warning(tmp_path, server_factory):
    d = tmp_path / "dlog"
    d.mkdir()
    foreign = rows(SID2, [allowed(1)], ts0=time.time())
    (d / f"{SID1}.jsonl").write_bytes(b"not json at all\n" + dumps_rows(rows(SID1, [allowed(0)]) + foreign).encode())
    srv = server_factory(d)
    m = srv.model()
    sev = [x["severity"] for x in m["chain"]["ordered"]]
    assert "problem" in sev and "warning" in sev, m["chain"]["ordered"]
    assert sev == sorted(sev, key=lambda s: 0 if s == "problem" else 1), sev


# =========================================================================== rewriting while running
def _rewrite_truncate(w: SessionWriter):
    data = w.path.read_bytes()
    w.path.write_bytes(data[:len(data) // 2 - 7])                  # cut inside a line


def _rewrite_replace(w: SessionWriter):
    other = SessionWriter(w.path)
    lines = [other.line("session_start", policy_sha256="0" * 64, lock_sha256="", gateway_version="1.0.0",
                        protocol_version="2025-11-25")]
    for i in range(12):
        lines.append(other.line("call_allowed", tool=f"other.{i}", **CALL))
    w.path.write_text("\n".join(lines) + "\n")


def _rewrite_rotate(w: SessionWriter):
    old = w.path.with_name("live.jsonl.1")
    os.rename(w.path, old)
    other = SessionWriter(w.path)
    other.start()
    other.append("call_allowed", tool="fresh", **CALL)


def _rewrite_same_size_in_the_middle(w: SessionWriter):
    data = bytearray(w.path.read_bytes())
    i = data.find(b"mail.send_3")
    assert i > 0
    data[i:i + 11] = b"mail.send_X"                                # same length, different content
    w.path.write_bytes(bytes(data))


@pytest.mark.parametrize("how", [_rewrite_truncate, _rewrite_replace, _rewrite_rotate])
def test_rewriting_the_log_is_reported_via_stream_and_model(tmp_path, server_factory, how):
    w, srv = _live(tmp_path, server_factory)
    for i in range(10):
        w.append("call_allowed", tool=f"mail.send_{i}", **CALL)
    srv.wait_model(lambda m: m["summary"]["calls"] == 10, timeout=6)
    st = srv.stream()
    try:
        time.sleep(0.6)
        how(w)
        assert st.wait_for("rewritten", timeout=10) is not None, "no 'rewritten' event within 10 s"
    finally:
        st.close()
    m = srv.wait_model(lambda m: "log_rewritten" in _codes(m), timeout=8)
    assert m["chain"]["ok"] is False
    assert "Traceback" not in srv.stderr_text
    assert srv.api("/health").status == 200


def test_rewritten_event_carries_no_raw_data(tmp_path, server_factory):
    w, srv = _live(tmp_path, server_factory)
    for i in range(6):
        w.append("call_allowed", tool="REWRITEMARK.tool", **CALL)
    srv.wait_model(lambda m: m["summary"]["calls"] == 6, timeout=6)
    st = srv.stream()
    try:
        time.sleep(0.6)
        _rewrite_replace(w)
        data = st.wait_for("rewritten", timeout=10)
        assert data is not None
        assert "REWRITEMARK" not in data and "other." not in data and len(data) < 4096
    finally:
        st.close()


@pytest.mark.xfail(strict=False, reason="spec unclear: a same-size change in the middle is only found at the next full "
                                        "check (spec for LogTail: every 60 s), the UI may not surface it within seconds")
def test_same_size_change_in_the_middle_is_found(tmp_path, server_factory):
    w, srv = _live(tmp_path, server_factory)
    for i in range(10):
        w.append("call_allowed", tool=f"mail.send_{i}", **CALL)
    srv.wait_model(lambda m: m["summary"]["calls"] == 10, timeout=6)
    _rewrite_same_size_in_the_middle(w)
    srv.wait_model(lambda m: "log_rewritten" in _codes(m), timeout=75, interval=1.0)


def test_log_keeps_being_followed_after_a_rewrite(tmp_path, server_factory):
    w, srv = _live(tmp_path, server_factory)
    for i in range(4):
        w.append("call_allowed", tool=f"mail.send_{i}", **CALL)
    srv.wait_model(lambda m: m["summary"]["calls"] == 4, timeout=6)
    _rewrite_replace(w)
    srv.wait_model(lambda m: "log_rewritten" in _codes(m), timeout=8)
    other = SessionWriter(w.path)
    # continue the replaced session's chain: rebuild its state from the file
    last = json.loads(w.path.read_text().strip().splitlines()[-1])
    other.sid, other.seq, other.prev = last["session_id"], last["seq"] + 1, last["hash"]
    other.append("call_allowed", tool="after.rewrite", **CALL)
    m = srv.wait_model(lambda m: m["summary"]["calls"] >= 13, timeout=8)
    assert m["summary"]["calls"] == 13                                # 12 replaced + 1 new, never double counted


def test_rewrite_loop_while_clients_hammer_the_api(tmp_path, server_factory):
    import threading
    w, srv = _live(tmp_path, server_factory)
    for i in range(20):
        w.append("call_allowed", tool=f"mail.send_{i}", **CALL)
    stop = threading.Event()
    statuses = []

    def hammer():
        while not stop.is_set():
            for p in ("/model", f"/sessions/{w.sid}", "/health"):
                r = srv.api(p)
                statuses.append(r.status)

    ts = [threading.Thread(target=hammer, daemon=True) for _ in range(4)]
    for t in ts:
        t.start()
    try:
        for i in range(8):
            if i % 3 == 0:
                w.path.write_bytes(w.path.read_bytes()[:-5])
            elif i % 3 == 1:
                _rewrite_replace(w)
            else:
                with open(w.path, "ab") as f:
                    f.write(b'{"half":')
            time.sleep(0.5)
    finally:
        stop.set()
        for t in ts:
            t.join(5)
    assert statuses and set(statuses) <= {200, 404}, set(statuses)
    assert 500 not in statuses
    assert "Traceback" not in srv.stderr_text, srv.stderr_text
    assert srv.api("/health").status == 200


# =========================================================================== half-written lines
def test_half_written_last_line_is_held_not_counted_then_completed(tmp_path, server_factory):
    w, srv = _live(tmp_path, server_factory)
    line = w.line("call_allowed", tool="mail.half", **CALL)
    cut = len(line) // 2
    with open(w.path, "ab") as f:
        f.write(line[:cut].encode())
    time.sleep(2.5)                                                # at least two polling intervals
    m = srv.model()
    assert m["chain"]["unparsable"] == 0 and m["summary"]["calls"] == 0
    assert m["chain"]["ok"] is True
    with open(w.path, "ab") as f:
        f.write(line[cut:].encode() + b"\n")
    m = srv.wait_model(lambda m: m["summary"]["calls"] == 1, timeout=6)
    assert m["chain"]["unparsable"] == 0 and m["chain"]["ok"] is True


def test_log_that_starts_with_a_half_line_at_the_end_is_not_counted_as_unparsable(tmp_path, server_factory):
    w = SessionWriter(tmp_path / "live.jsonl")
    w.start()
    line = w.line("call_allowed", tool="mail.half", **CALL)
    with open(w.path, "ab") as f:
        f.write(line[:30].encode())
    srv = server_factory(w.path)
    time.sleep(1.5)
    m = srv.model()
    assert m["chain"]["unparsable"] == 0
    assert m["summary"]["calls"] == 0


def test_valid_json_without_newline_is_not_taken_until_the_newline_arrives(tmp_path, server_factory):
    w, srv = _live(tmp_path, server_factory)
    line = w.line("call_allowed", tool="mail.nonl", **CALL)
    with open(w.path, "ab") as f:
        f.write(line.encode())
    time.sleep(2.2)
    assert srv.model()["summary"]["calls"] == 0
    with open(w.path, "ab") as f:
        f.write(b"\n")
    srv.wait_model(lambda m: m["summary"]["calls"] == 1, timeout=6)


def test_garbage_line_in_the_middle_is_counted_but_does_not_stop_the_follow(tmp_path, server_factory):
    w, srv = _live(tmp_path, server_factory)
    with open(w.path, "ab") as f:
        f.write(b"this is not json\n")
    w.append("call_allowed", tool="mail.after", **CALL)
    m = srv.wait_model(lambda m: m["summary"]["calls"] == 1, timeout=6)
    assert m["chain"]["unparsable"] == 1
    assert m["chain"]["ok"] is True                              # an unparsable line is a warning, not a chain problem
    assert any(x["severity"] == "warning" for x in m["chain"]["ordered"])


def test_burst_of_appended_lines_is_fully_counted(tmp_path, server_factory):
    w, srv = _live(tmp_path, server_factory)
    with open(w.path, "ab") as f:
        for _ in range(500):
            f.write(w.line("call_allowed", tool="burst.x", **CALL).encode() + b"\n")
    m = srv.wait_model(lambda m: m["summary"]["calls"] == 500, timeout=10)
    assert m["chain"]["ok"] is True and m["chain"]["unparsable"] == 0


def test_lines_appended_in_small_pieces_are_assembled(tmp_path, server_factory):
    w, srv = _live(tmp_path, server_factory)
    for _ in range(5):
        line = w.line("call_allowed", tool="piece.x", **CALL).encode() + b"\n"
        for i in range(0, len(line), 17):
            with open(w.path, "ab") as f:
                f.write(line[i:i + 17])
            time.sleep(0.02)
    m = srv.wait_model(lambda m: m["summary"]["calls"] == 5, timeout=8)
    assert m["chain"]["ok"] is True and m["chain"]["unparsable"] == 0
