"""Review of Dashboard 2, core part (V1, V2a): `logstats` under many distinct names and implausible times.

Decisions: docs/SPEC-ui2.md, section "Entscheidungen (Review Dashboard 2)"."""

from __future__ import annotations

import random

import pytest

from mcpwarden_gate import logmodel, logstats

SID = "a" * 16
T0 = 1_700_000_000.0


def row(seq, event, ts, **kw):
    r = {"v": 2, "session_id": SID, "seq": seq, "ts": ts, "event": event}
    r.update(kw)
    return r


# ---------------------------------------------------------------- V1: foreign hosts have priority
def test_one_foreign_host_after_100000_allowed_ones_is_still_counted():
    recs = [row(i, "call_allowed", T0 + i * 0.001, tool="t", destinations=[f"h{i}.corp.example"])
            for i in range(100_000)]
    recs.append(row(100_000, "call_blocked", T0 + 200, tool="t", control="egress", destinations=["evil.attacker.test"]))
    s = logstats.build_stats(recs, allow=["corp.example"])
    assert s["totals"]["foreign_destinations"] == 1
    model = logmodel.build_model(recs, policy=["corp.example"])
    assert [h["host"] for h in model["egress"] if h["allowed"] is False] == ["evil.attacker.test"]


def test_foreign_hosts_are_counted_exactly_up_to_the_limit_and_then_reported(monkeypatch):
    monkeypatch.setattr(logstats, "MAX_KEYS", 50)
    recs = [row(i, "call_allowed", T0 + i, tool="t", destinations=[f"x{i}.bad.test"]) for i in range(80)]
    s = logstats.build_stats(recs, allow=["corp.example"])
    assert s["totals"]["foreign_destinations"] == 50
    assert s["truncated"]["foreign_untracked"] == 30


def test_allowed_hosts_may_be_dropped_at_the_limit_but_foreign_ones_never(monkeypatch):
    monkeypatch.setattr(logstats, "MAX_KEYS", 50)
    recs = [row(i, "call_allowed", T0 + i, tool="t", destinations=[f"h{i}.corp.example"]) for i in range(200)]
    recs += [row(300 + i, "call_blocked", T0 + 300 + i, tool="t", control="c", destinations=[f"e{i}.bad.test"])
             for i in range(10)]
    s = logstats.build_stats(recs, allow=["corp.example"])
    assert s["totals"]["foreign_destinations"] == 10


def test_foreign_count_in_other_windows_is_bounded_too(monkeypatch):
    monkeypatch.setattr(logstats, "MAX_KEYS", 20)
    recs = [row(i, "call_allowed", None, tool="t", destinations=[f"x{i}.bad.test"]) for i in range(40)]
    recs.append(row(99, "call_allowed", T0, tool="t"))
    s = logstats.build_stats(recs, allow=["corp.example"], now=T0 + 10)
    assert s["totals_untimed"]["foreign_destinations"] == 20
    assert s["truncated"]["foreign_untracked"] >= 20


# ---------------------------------------------------------------- V1: heavy hitters instead of "first seen"
def test_the_busiest_tool_survives_100000_junk_tools():
    recs = [row(i, "call_allowed", T0 + i * 0.001, tool=f"junk{i}") for i in range(100_000)]
    recs += [row(100_000 + i, "call_allowed", T0 + 500 + i * 0.001, tool="real.busy") for i in range(1000)]
    s = logstats.build_stats(recs)
    top = s["tools"][0]
    assert top["tool"] == "real.busy"
    assert top["calls"] - top.get("error", 0) <= 1000 <= top["calls"]
    assert s["truncated"].get("tools_untracked", 0) > 0


def test_the_busiest_host_survives_junk_hosts():
    recs = [row(i, "call_allowed", T0 + i * 0.001, tool="t", destinations=[f"j{i}.corp.example"]) for i in range(30_000)]
    recs += [row(30_000 + i, "call_allowed", T0 + 100 + i * 0.001, tool="t", destinations=["busy.corp.example"])
             for i in range(500)]
    s = logstats.build_stats(recs, allow=["corp.example"])
    top = s["hosts"][0]
    assert top["host"] == "busy.corp.example" and top["allowed"] is True
    assert top["count"] - top.get("error", 0) <= 500 <= top["count"]


def test_exact_below_the_table_size_has_no_error_field():
    recs = [row(i, "call_allowed", T0 + i, tool=f"t{i % 30}", destinations=[f"h{i % 30}.corp.example"]) for i in range(300)]
    s = logstats.build_stats(recs, allow=["corp.example"])
    assert all("error" not in t for t in s["tools"]) and all("error" not in h for h in s["hosts"])
    assert s["tools"][0]["calls"] == 10


@pytest.mark.parametrize("seed", range(5))
def test_space_saving_guarantees_against_a_brute_force_count(monkeypatch, seed):
    monkeypatch.setattr(logstats, "SS_K", 8)
    rnd = random.Random(seed)
    names = [f"t{i}" for i in range(60)]
    weights = [1 / (i + 1) for i in range(60)]
    recs, truth = [], {}
    for i in range(1500):
        n = rnd.choices(names, weights)[0]
        truth[n] = truth.get(n, 0) + 1
        recs.append(row(i, "call_allowed", T0 + i, tool=n))
    s = logstats.build_stats(recs)
    listed = {t["tool"]: t for t in s["tools"]}
    assert len(listed) == 8
    for name, t in listed.items():
        err = t.get("error", 0)
        assert t["calls"] - err <= truth[name] <= t["calls"]
    for name, c in truth.items():                     # anything above N/k is tracked (the Space-Saving guarantee)
        if c > len(recs) / 8:
            assert name in listed


# ---------------------------------------------------------------- V2a: implausible times
NOW = 1_800_000_000.0


def test_implausible_times_are_untimed_with_a_reason():
    recs = [row(0, "call_allowed", T0, tool="t"),
            row(1, "call_allowed", 1.0, tool="t"),                      # 1970
            row(2, "call_allowed", 946684799, tool="t"),                # 1999-12-31
            row(3, "call_allowed", NOW + 2 * 86400, tool="t"),          # too far in the future
            row(4, "call_allowed", 253402300000, tool="t"),             # year 9999
            row(5, "call_allowed", None, tool="t"),
            {"v": 2, "session_id": SID, "seq": 6, "event": "call_allowed", "tool": "t"},   # no ts at all
            row(7, "call_allowed", "x", tool="t"),
            row(8, "call_allowed", float("nan"), tool="t"),
            row(9, "call_allowed", -4, tool="t")]
    s = logstats.build_stats(recs, now=NOW)
    assert s["totals"]["calls"] == 1 and s["totals_untimed"]["calls"] == 9
    assert s["untimed_reasons"] == {"missing": 2, "invalid": 3, "implausible": 4}
    assert s["range"]["from"] == s["range"]["to"] == T0
    assert sum(r["allowed"] for r in s["series"]) == 1


def test_one_wrong_time_does_not_blow_up_the_series_for_all_time():
    recs = [row(i, "call_allowed", T0 + i * 3600, tool="t") for i in range(10)] + [row(10, "call_allowed", 5.0, tool="t")]
    s = logstats.build_stats(recs, now=NOW)
    assert s["range"]["buckets"] <= 10 and s["range"]["bucket"] == "hour"
    assert s["totals"]["calls"] == 10 and s["totals_untimed"]["calls"] == 1


def test_boundaries_of_the_plausible_window():
    y2000 = 946684800
    recs = [row(0, "call_allowed", y2000, tool="t"), row(1, "call_allowed", NOW + 86400, tool="t"),
            row(2, "call_allowed", NOW + 86400.5, tool="t")]
    s = logstats.build_stats(recs, now=NOW)
    assert s["totals"]["calls"] == 2 and s["untimed_reasons"]["implausible"] == 1


def test_reasons_are_always_present_and_zero_without_untimed_rows():
    s = logstats.build_stats([row(0, "call_allowed", T0, tool="t")], now=NOW)
    assert s["untimed_reasons"] == {"missing": 0, "invalid": 0, "implausible": 0}


def test_default_clock_is_the_real_one():
    import time
    s = logstats.build_stats([row(0, "call_allowed", time.time() + 3600, tool="t"),
                              row(1, "call_allowed", time.time() + 3 * 86400, tool="t")])
    assert s["totals"]["calls"] == 1 and s["untimed_reasons"]["implausible"] == 1
