"""Builder smoke tests for stage 4a (docs/SPEC-ui.md, part A): labels_before, foreign_session, the
model and the tail. The full suite is the spec tester's; these only keep the builder honest."""

from __future__ import annotations

import json
import os
import random
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "docs/examples"))

import make_report_demo as demo  # noqa: E402
from mcpwarden_gate import evidence as ev  # noqa: E402
from mcpwarden_gate import logmodel, report  # noqa: E402
from mcpwarden_gate.config import Policy  # noqa: E402
from mcpwarden_gate.logtail import LogTail  # noqa: E402


@pytest.fixture()
def demo_dir(tmp_path):
    d = tmp_path / "log"
    d.mkdir()
    demo.build_log(d)
    return d


def _dump(model) -> str:
    return json.dumps(model, sort_keys=True)


def _same(model) -> dict:
    """The model without what differs between two readers of the same bytes: the origin digest and,
    since Review 4a, the time of the last full check of a live reader (``chain.live_checked_at``)."""
    m = json.loads(json.dumps({k: v for k, v in model.items() if k != "origin"}))
    m["chain"].pop("live_checked_at", None)
    return m


def test_labels_before_is_the_state_the_call_was_decided_with(demo_dir):
    records, bad = ev.load_log(demo_dir)
    assert not bad
    sid = demo.SESSION_IDS[0]
    rows = [r for r in records if r["session_id"] == sid]
    by_seq = {r["seq"]: r for r in rows}
    assert by_seq[2]["event"] == "call_allowed" and by_seq[2]["labels_before"] == [] and by_seq[2]["labels"] == ["D"]
    assert by_seq[3]["labels_before"] == ["D"] and by_seq[3]["labels"] == ["D", "U"]     # taint is in "after" only
    for r in rows:
        if r["event"] != "session_end":              # session_end carries ``labels`` (the final state) only
            assert ("labels_before" in r) == ("labels" in r)
        if "labels_before" in r:
            assert r["labels_before"] == sorted(r["labels_before"])
    assert "labels_before" not in by_seq[0] and "labels_before" not in rows[-1]          # session_start / session_end


def test_foreign_session_in_a_directory_names_file_and_line(demo_dir):
    a, b = (demo_dir / f"{s}.jsonl" for s in demo.SESSION_IDS)
    with a.open("a") as fh:
        fh.write(b.read_text().splitlines()[0] + "\n")        # a row of session B in the file of session A
    records, bad, origins = ev.load_log_ex(demo_dir)
    res = ev.verify_log(records, directory=True, origins=origins)
    foreign = [p for p in res["problems"] if p.startswith("foreign_session:")]
    assert foreign and a.name in foreign[0] and "line" in foreign[0]
    # legacy mode and plain verify_log (no origins) never say it
    assert not [p for p in ev.verify_log(records, directory=True)["problems"] if p.startswith("foreign_session")]
    assert not [p for p in ev.verify_log(records, origins=origins)["problems"] if p.startswith("foreign_session")]
    assert ev.load_log(demo_dir)[0] == records                  # load_log is unchanged


def test_ordered_puts_problems_before_warnings():
    res = ev.verify_log([{"v": 2, "session_id": "a" * 16, "seq": 0, "event": "x", "prev_hash": "p", "hash": "h"},
                         {"event": "old"}], directory=False)
    sev = [f["severity"] for f in res["ordered"]]
    assert sev == sorted(sev, key=lambda s: s != "problem") and "problem" in sev and "warning" in sev
    assert {f["code"] for f in res["ordered"]} >= {"hash_mismatch", "unterminated"}
    assert [f["text"] for f in res["ordered"] if f["severity"] == "problem"] != []


def test_model_is_deterministic_versioned_and_matches_the_report(demo_dir):
    policy = Policy.load(ROOT / "tests" / "fixture.toml")
    m = logmodel.load_model(demo_dir, policy=policy)
    assert _dump(m) == _dump(logmodel.load_model(demo_dir, policy=policy))
    assert m["model_version"] == 1 and m["origin"]["kind"] == "directory"
    assert m["origin"]["sha256"] == report.source_sha256(demo_dir)
    assert set(m) == {"model_version", "origin", "chain", "summary", "sessions", "events", "blocks", "egress",
                      "approvals", "quarantine", "limits"}
    html = report.render(*[ev.load_log(demo_dir)[0]], verify=None, policy=policy)
    s = m["summary"]
    assert (s["sessions"], s["calls"], s["blocked"], s["asked"], s["granted"]) == (2, 9, 3, 2, 1)
    for label, key in (("Aufrufe", "calls"), ("blockiert", "blocked"), ("freigegeben", "granted")):
        assert f'<th scope="row">{label}</th><td class="n">{s[key]}</td>' in html
    assert [e["host"] for e in m["egress"]] == ["attacker.example", "yourcompany.example"]
    assert [e["allowed"] for e in m["egress"]] == [False, True]
    assert m["sessions"][0]["strip"]["segments"][-1]["state"] == "UD"
    assert all(e["anchor"] == f"s-{sid}-{e['seq']}" for sid, evs in m["events"].items() for e in evs)


def test_model_rejects_a_check_result_that_does_not_belong_to_the_records(demo_dir):
    records, _bad = ev.load_log(demo_dir)
    other = ev.verify_log(records[:-1], directory=True)
    with pytest.raises(ValueError):
        logmodel.build_model(records, verify=other, directory=True)
    forged = {**ev.verify_log(records, directory=True), "problems": ["hash_mismatch: session x index 0"], "ok": False}
    with pytest.raises(ValueError):
        logmodel.build_model(records, verify=forged, directory=True)
    assert logmodel.build_model(records, verify=ev.verify_log(records, directory=True), directory=True)["chain"]["ok"]


def test_hostile_strings_are_made_visible_and_unknown_events_are_other():
    sid = "0123456789abcdef"
    evil = "x‮\x00​<script>\ud800" + "y" * 500
    rows, prev = [], "mcpgate-evidence-v1"
    for seq, (event, extra) in enumerate([("session_start", {"policy_sha256": evil}), (evil, {"tool": evil}),
                                          ("call_blocked", {"tool": evil, "control": evil, "reason": evil}),
                                          ("session_end", {})]):
        body = {"v": 2, "session_id": sid, "seq": seq, "ts": 1.0 + seq, "event": event, **extra,
                "profile": evil, "identity": ""}
        h = ev._digest(prev, ev._canonical(body))
        rows.append({**body, "prev_hash": prev, "hash": h})
        prev = h
    m = logmodel.build_model(rows)

    def strings(x):
        if isinstance(x, str):
            yield x
        elif isinstance(x, dict):
            for k, v in x.items():
                yield k
                yield from strings(v)
        elif isinstance(x, list):
            for v in x:
                yield from strings(v)
    bad = [s for s in strings(m) if any(c in s for c in "‮\x00​\ud800")]
    assert not bad and json.dumps(m).count("NaN") == 0
    assert max(len(s) for s in strings(m)) <= 2 * logmodel.MAX_FINDING
    other = [e for e in m["events"][sid] if e["group"] == "other"]
    assert len(other) == 1 and other[0]["label"] == other[0]["kind"] and "\\u202e" in other[0]["kind"]


def test_v1_log_has_a_pseudo_session_and_no_labels():
    m = logmodel.build_model([{"ts": 1.0, "event": "call_allowed", "tool": "t", "destinations": ["h.example"]}])
    assert m["chain"]["has_v1"] and m["sessions"][0]["anchor"] == "s-n1" and not m["sessions"][0]["strip"]["known"]
    assert m["events"]["n1"][0]["labels"] is None and m["events"]["n1"][0]["labels_before"] is None


def test_timeline_event_carries_duration_ms_when_log_row_has_it():
    sid = "0123456789abcdef"
    rows, prev = [], "mcpgate-evidence-v1"
    for seq, (event, extra) in enumerate([
        ("session_start", {"policy_sha256": "a" * 64, "lock_sha256": "", "gateway_version": "1.0"}),
        ("call_allowed", {"tool": "a.b", "control": "policy", "duration_ms": 42}),
        ("call_failed",  {"tool": "a.b", "reason": "err",    "duration_ms": 7}),
        ("call_allowed", {"tool": "a.b", "control": "policy"}),     # no duration_ms
        ("session_end",  {"calls": 2, "blocked": 0, "approvals": 0, "labels": []}),
    ]):
        body = {"v": 2, "session_id": sid, "seq": seq, "ts": 1.0 + seq, "event": event, **extra,
                "profile": "test", "identity": ""}
        h = ev._digest(prev, ev._canonical(body))
        rows.append({**body, "prev_hash": prev, "hash": h})
        prev = h
    m = logmodel.build_model(rows)
    evs = {e["seq"]: e for e in m["events"][sid]}
    assert evs[1]["duration_ms"] == 42
    assert evs[2]["duration_ms"] == 7
    assert evs[3]["duration_ms"] is None


def test_timeline_event_duration_ms_null_for_invalid_values():
    sid = "0123456789abcdef"
    rows, prev = [], "mcpgate-evidence-v1"
    for seq, (event, extra) in enumerate([
        ("session_start", {"policy_sha256": "a" * 64, "lock_sha256": "", "gateway_version": "1.0"}),
        ("call_allowed", {"tool": "a.b", "control": "policy", "duration_ms": "fast"}),
        ("call_allowed", {"tool": "a.b", "control": "policy", "duration_ms": -1}),
        ("call_allowed", {"tool": "a.b", "control": "policy", "duration_ms": True}),
        ("session_end",  {"calls": 3, "blocked": 0, "approvals": 0, "labels": []}),
    ]):
        body = {"v": 2, "session_id": sid, "seq": seq, "ts": 1.0 + seq, "event": event, **extra,
                "profile": "test", "identity": ""}
        h = ev._digest(prev, ev._canonical(body))
        rows.append({**body, "prev_hash": prev, "hash": h})
        prev = h
    m = logmodel.build_model(rows)
    evs = {e["seq"]: e for e in m["events"][sid]}
    assert evs[1]["duration_ms"] is None
    assert evs[2]["duration_ms"] is None
    assert evs[3]["duration_ms"] is None


def _write_chunks(path: Path, data: bytes, rng: random.Random, tail: LogTail):
    """Append ``data`` in random pieces and poll after each; returns every new record."""
    got, pos = [], 0
    with path.open("ab") as fh:
        while pos < len(data):
            n = rng.randint(1, 90)
            fh.write(data[pos:pos + n])
            fh.flush()
            pos += n
            got += tail.poll().new_records
    return got


@pytest.mark.parametrize("seed", range(6))
def test_tail_in_random_pieces_equals_verify_log(tmp_path, demo_dir, seed):
    rng = random.Random(seed)
    legacy = tmp_path / "legacy.jsonl"
    data = b"".join((demo_dir / f"{s}.jsonl").read_bytes() for s in demo.SESSION_IDS)
    tail = LogTail(legacy)
    got = _write_chunks(legacy, data, rng, tail)
    records, bad = ev.load_log(legacy)
    assert got == records and not bad
    m = tail.model()
    want = ev.verify_log(records)
    assert m["chain"]["ordered"] == [{**f, "detail": f["detail"]} for f in want["ordered"]] and m["chain"]["ok"] == want["ok"]
    assert m["chain"]["unparsable"] == 0
    assert _dump(_same(m)) == _dump(_same(logmodel.load_model(legacy)))


def test_tail_holds_a_half_line_and_does_not_count_it(tmp_path):
    p = tmp_path / "a.jsonl"
    line = json.dumps({"v": 2, "session_id": "a" * 16, "seq": 0, "event": "session_start", "ts": 1.0}) + "\n"
    p.write_text(line[:20])
    t = LogTail(p, stale_after=300)
    assert t.poll().new_records == [] and t.model()["chain"]["unparsable"] == 0
    with p.open("a") as fh:
        fh.write(line[20:])
    assert len(t.poll().new_records) == 1 and t.model()["chain"]["unparsable"] == 0
    # a half line that stays half for longer than stale_after is reported as unreadable (and goes when completed)
    now = [1000.0]
    q = tmp_path / "b.jsonl"
    q.write_text(line[:20])
    t2 = LogTail(q, stale_after=5, clock=lambda: now[0])
    t2.poll()
    now[0] += 6
    assert t2.poll().model_changed and t2.model()["chain"]["unparsable"] == 1
    with q.open("a") as fh:
        fh.write(line[20:])
    t2.poll()
    assert t2.model()["chain"]["unparsable"] == 0


def test_tail_reports_truncation_and_replacement_as_log_rewritten(tmp_path, demo_dir):
    p = tmp_path / "l.jsonl"
    data = (demo_dir / f"{demo.SESSION_IDS[0]}.jsonl").read_bytes()
    p.write_bytes(data)
    t = LogTail(p)
    assert len(t.poll().new_records) == 11
    p.write_bytes(data[:len(data) // 2])                    # truncated
    up = t.poll()
    assert up.rewritten and up.model_changed
    assert "log_rewritten" in [f["code"] for f in t.model()["chain"]["ordered"]] and not t.model()["chain"]["ok"]
    p2 = tmp_path / "l2.jsonl"
    p2.write_bytes(data)
    t2 = LogTail(p)
    t2.poll()
    os.replace(p2, p)                                       # replaced by another file (new inode)
    assert t2.poll().rewritten


def test_tail_directory_mode_files_appear_and_vanish(tmp_path, demo_dir):
    d = tmp_path / "live"
    d.mkdir()
    t = LogTail(d)
    assert t.poll().new_records == [] and t.model()["summary"]["sessions"] == 0
    first = demo.SESSION_IDS[0]
    (d / f"{first}.jsonl").write_bytes((demo_dir / f"{first}.jsonl").read_bytes())
    assert t.poll().model_changed and t.model()["sessions"][0]["file"] == f"{first}.jsonl"
    (d / f"{first}.jsonl").unlink()
    assert t.poll().model_changed
    assert "file_removed" in [f["code"] for f in t.model()["chain"]["ordered"]]


def test_tail_never_opens_for_writing_and_skips_links_and_fifos(tmp_path, demo_dir, monkeypatch):
    d = tmp_path / "live"
    d.mkdir()
    real = (demo_dir / f"{demo.SESSION_IDS[0]}.jsonl")
    (d / "real.jsonl").write_bytes(real.read_bytes())
    os.symlink(real, d / "link.jsonl")
    os.mkfifo(d / "fifo.jsonl")
    flags = []
    orig = os.open
    monkeypatch.setattr(os, "open", lambda path, fl, *a, **k: (flags.append(fl), orig(path, fl, *a, **k))[1])
    t = LogTail(d)
    t.poll()
    codes = [f["text"] for f in t.model()["chain"]["ordered"] if f["code"] == "file_skipped"]
    assert len(codes) == 2 and len(t.model()["events"]) == 1
    assert flags and all(not fl & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND) for fl in flags)
