"""Smoke tests of the builder for ``logstats.build_stats`` and ``GET /api/v1/stats`` (the real suite is the spec tester's)."""

from __future__ import annotations

import json
import time

import pytest

from mcpwarden_gate import logmodel, logstats
from mcpwarden_gate.logtail import LogTail

SID1, SID2 = "a" * 16, "b" * 16
T0 = 1_700_000_000.0          # a Tuesday, 22:13:20 UTC


def row(sid, seq, event, ts, **kw):
    r = {"v": 2, "session_id": sid, "seq": seq, "ts": ts, "event": event}
    r.update(kw)
    return r


def sample():
    return [
        row(SID1, 0, "session_start", T0, profile="assistant"),
        row(SID1, 1, "call_allowed", T0 + 10, tool="mail.read_inbox", labels=["U"]),
        row(SID1, 2, "call_allowed", T0 + 20, tool="web.get", destinations=["good.example", "evil.example"]),
        row(SID1, 3, "call_blocked", T0 + 30, tool="mail.send", control="rule_of_two", reason="r"),
        row(SID1, 4, "approval_requested", T0 + 40, tool="mail.send", control="approval"),
        row(SID1, 5, "approval_granted", T0 + 50, tool="mail.send", control="approval"),
        row(SID1, 6, "call_failed", T0 + 60, tool="mail.send"),
        row(SID1, 7, "session_end", T0 + 70),
        row(SID2, 0, "session_start", T0 + 3700, profile="coder"),
        row(SID2, 1, "call_unknown", T0 + 3710, tool="nope"),
        row(SID2, 2, "approval_stamped", T0 + 3720, control="approval"),
        row(SID2, 3, "call_blocked", T0 + 3730, tool="mail.send", control="rule_of_two"),
    ]


def test_totals_equal_the_model_for_all_time():
    recs = sample()
    s = logstats.build_stats(recs, allow=["good.example"])
    m = logmodel.build_model(recs)
    t = s["totals"]
    assert (t["sessions"], t["calls"], t["allowed"], t["blocked"], t["asked"], t["granted"], t["stamped"]) == (
        m["summary"]["sessions"], m["summary"]["calls"], m["summary"]["allowed"], m["summary"]["blocked"],
        m["summary"]["asked"], m["summary"]["granted"], m["summary"]["stamped"])
    assert (t["unknown"], t["failed"], t["denied"]) == (1, 1, 0)
    assert t["foreign_destinations"] == 1 and s["previous"] is None
    assert s["totals_untimed"]["calls"] == 0
    assert s["range"]["buckets"] == len(s["series"]) and s["stats_version"] == 1


def test_series_is_dense_utc_aligned_and_sums_to_the_totals():
    s = logstats.build_stats(sample(), from_=T0, to=T0 + 7200, bucket="hour")
    assert all(r["t"] % 3600 == 0 for r in s["series"])
    assert [r["t"] for r in s["series"]] == [1699999200 + 3600 * i for i in range(3)]
    for key in ("allowed", "blocked", "asked", "unknown", "failed"):
        assert sum(r[key] for r in s["series"]) == (s["totals"][key])
    assert s["series"][0]["allowed"] == 2 and s["series"][1]["blocked"] == 1


def test_tables_and_strings_are_visible():
    recs = sample() + [row(SID1, 8, "call_blocked", T0 + 80, tool="x‮\x1bevil", control="c\u0000")]
    s = logstats.build_stats(recs, allow=["good.example"])
    assert {"control": "rule_of_two", "count": 2} in s["by_control"]
    assert s["tools"][0]["tool"] == "mail.send" and s["tools"][0]["calls"] == 3 and s["tools"][0]["blocked"] == 2
    assert {"host": "evil.example", "count": 1, "allowed": False} in s["hosts"]
    text = json.dumps(s, ensure_ascii=False)
    assert "‮" not in text and "\x1b" not in text and "\x00" not in text and "\\u202e" in text
    assert s["profiles"] == ["assistant", "coder"]


def test_previous_period_and_profile_filter():
    s = logstats.build_stats(sample(), from_=T0 + 3600, to=T0 + 7200)
    assert s["totals"]["calls"] == 2 and s["previous"]["calls"] == 4 and s["previous"]["sessions"] == 1
    assert logstats.build_stats(sample(), from_=T0 - 7200, to=T0 - 3600)["previous"] is None
    only = logstats.build_stats(sample(), profile="coder")
    assert only["totals"]["sessions"] == 1 and only["totals"]["calls"] == 2
    assert only["range"]["from"] == T0 + 3700


def test_rows_without_a_valid_time_are_only_untimed():
    recs = sample() + [row(SID1, 9, "call_allowed", None), row(SID1, 10, "call_allowed", "x"),
                       row(SID1, 11, "call_allowed", float("nan")), row(SID1, 12, "call_allowed", -5)]
    s = logstats.build_stats(recs)
    assert s["totals_untimed"]["allowed"] == 4 and s["totals"]["allowed"] == 2
    assert sum(r["allowed"] for r in s["series"]) == 2


def test_bad_parameters_raise_value_error():
    for kw in ({"bucket": "year"}, {"from_": 10, "to": 5}, {"from_": -1}, {"from_": True}, {"to": float("nan")},
               {"from_": 0, "to": 400 * 86400}, {"profile": 5}):
        with pytest.raises(ValueError):
            logstats.build_stats(sample(), **kw)


def test_fine_bucket_is_made_coarser_and_says_so():
    s = logstats.build_stats(sample(), from_=T0, to=T0 + 100 * 86400, bucket="hour")
    assert s["range"]["bucket"] == "day" and s["truncated"]["bucket_coarsened"] == 1 and s["range"]["buckets"] <= 500
    s = logstats.build_stats(sample(), from_=T0, to=T0 + 3600, bucket="hour")
    assert "bucket_coarsened" not in s["truncated"]


def test_rows_that_are_not_rows_and_unvouched_rows_do_not_count():
    recs = sample() + ["x", None, row("zz", 0, "call_allowed", T0), {"event": "call_allowed", "ts": T0}]
    s = logstats.build_stats(recs)
    assert s["totals"]["calls"] == logmodel.build_model(recs)["summary"]["calls"]


def test_top_lists_are_bounded():
    recs = [row(SID1, i, "call_allowed", T0 + i, tool=f"t{i}", destinations=[f"h{i}.example"]) for i in range(60)]
    s = logstats.build_stats(recs)
    assert len(s["tools"]) == 20 and s["truncated"]["tools"] == 40
    assert len(s["hosts"]) == 20 and s["truncated"]["hosts"] == 40 and all(h["allowed"] is None for h in s["hosts"])


def test_many_rows_are_fast():
    recs = [row(f"{i % 500:016x}", i, "call_allowed" if i % 3 else "call_blocked", T0 + i * 0.1, tool="t", control="c")
            for i in range(300_000)]
    began = time.perf_counter()
    s = logstats.build_stats(recs, from_=T0, to=T0 + 40000, bucket="hour")
    assert time.perf_counter() - began < 2.0
    assert s["totals"]["calls"] == 300_000


def test_duration_p50_and_p95_present_when_calls_carry_duration_ms():
    recs = [
        row(SID1, 0, "session_start", T0, profile="assistant"),
        row(SID1, 1, "call_allowed", T0 + 1, tool="a.b", duration_ms=10),
        row(SID1, 2, "call_allowed", T0 + 2, tool="a.b", duration_ms=20),
        row(SID1, 3, "call_allowed", T0 + 3, tool="a.b", duration_ms=100),
        row(SID1, 4, "call_failed",  T0 + 4, tool="a.b", duration_ms=5),
    ]
    s = logstats.build_stats(recs)
    tools = {e["tool"]: e for e in s["tools"]}
    assert "a.b" in tools
    t = tools["a.b"]
    assert "duration_p50_ms" in t and "duration_p95_ms" in t
    assert isinstance(t["duration_p50_ms"], int) and isinstance(t["duration_p95_ms"], int)
    # p50 of [5, 10, 20, 100] = 10 (nearest rank: ceil(0.5*4)=2 -> index 1 -> 10)
    assert t["duration_p50_ms"] == 10
    assert t["duration_p95_ms"] == 100


def test_duration_percentiles_absent_when_no_duration_ms_in_calls():
    recs = [
        row(SID1, 0, "session_start", T0, profile="assistant"),
        row(SID1, 1, "call_allowed", T0 + 1, tool="a.b"),
        row(SID1, 2, "call_blocked", T0 + 2, tool="a.b", control="egress"),
    ]
    s = logstats.build_stats(recs)
    tools = {e["tool"]: e for e in s["tools"]}
    assert "a.b" in tools
    assert "duration_p50_ms" not in tools["a.b"]
    assert "duration_p95_ms" not in tools["a.b"]


def test_duration_percentiles_absent_for_blocked_only_calls():
    # blocked calls don't carry duration_ms (no upstream call happens for allowed decisions)
    recs = [
        row(SID1, 0, "session_start", T0, profile="assistant"),
        row(SID1, 1, "call_blocked", T0 + 1, tool="a.b", control="egress", duration_ms=5),
    ]
    s = logstats.build_stats(recs)
    # blocked calls are not tracked for duration (only allowed/failed reach upstream)
    tools = {e["tool"]: e for e in s["tools"]}
    if "a.b" in tools:
        assert "duration_p50_ms" not in tools["a.b"]


def test_duration_ms_field_ignored_if_not_int():
    recs = [
        row(SID1, 0, "session_start", T0, profile="assistant"),
        row(SID1, 1, "call_allowed", T0 + 1, tool="a.b", duration_ms="fast"),
        row(SID1, 2, "call_allowed", T0 + 2, tool="a.b", duration_ms=None),
        row(SID1, 3, "call_allowed", T0 + 3, tool="a.b", duration_ms=-1),
    ]
    s = logstats.build_stats(recs)
    tools = {e["tool"]: e for e in s["tools"]}
    if "a.b" in tools:
        assert "duration_p50_ms" not in tools["a.b"]


def _write(path, recs):
    path.write_text("".join(json.dumps(r) + "\n" for r in recs))


def test_endpoint_computes_once_per_state_and_rejects_bad_parameters(tmp_path):
    from mcpwarden_ui import api
    log = tmp_path / "audit.jsonl"
    _write(log, sample())
    hub = api.Hub(log)
    hub.start()
    hub.close()
    body = json.loads(api.route(hub, b"{}", "/api/v1/stats", "bucket=hour&profile=assistant"))
    assert body["totals"]["sessions"] == 1 and body["range"]["bucket"] == "hour"
    api.route(hub, b"{}", "/api/v1/stats", "bucket=hour&profile=assistant")
    assert hub.stats_builds == 1
    hub.stats_max_age = 0          # review V3: otherwise an answer younger than 2 s is served again (own tests)
    with log.open("a") as fh:
        fh.write(json.dumps(row(SID1, 8, "call_allowed", T0 + 90)) + "\n")
    hub.tail.poll()
    again = json.loads(api.route(hub, b"{}", "/api/v1/stats", "bucket=hour&profile=assistant"))
    assert hub.stats_builds == 2 and again["totals"]["allowed"] == body["totals"]["allowed"] + 1
    for query in ("bucket=year", "from=abc", "from=10&to=5", "from=-1", "to=1e9", "from=1&from=2", "x=1",
                  "from=0&to=99999999999", "from=", "profile=" + "p" * 300):
        with pytest.raises(api.ApiError) as exc:
            api.route(hub, b"{}", "/api/v1/stats", query)
        assert exc.value.status == 400, query


def test_records_stamp_changes_exactly_with_the_rows(tmp_path):
    log = tmp_path / "audit.jsonl"
    _write(log, sample())
    tail = LogTail(log)
    tail.poll()
    stamp, rows = tail.records()
    assert stamp == tail.records_stamp() and len(rows) == len(sample())
    tail.poll()
    assert tail.records_stamp() == stamp
    with log.open("a") as fh:
        fh.write(json.dumps(row(SID1, 8, "call_allowed", T0 + 90)) + "\n")
    tail.poll()
    assert tail.records_stamp() != stamp and len(tail.records()[1]) == len(sample()) + 1
