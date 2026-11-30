"""`mcpwarden_gate.logstats.build_stats`, written from docs/SPEC-ui2.md part 3 and docs/SPEC-ui.md (A3 model, B
rules) only. The implementation (logstats.py) was not read.

Signature assumed from the spec: ``build_stats(records, *, from_, to, bucket, profile, allow)``
- ``from_``/``to``: epoch seconds (float or int); ``bucket``: "hour" | "day" | "week";
- ``profile``: profile name or ``None`` (all profiles); ``allow``: list of allowed host names
  (``egress_allow`` of the policy) or ``None`` (no policy, state "unknown");
- returns the dict of spec part 3 (``stats_version`` ... ``truncated``); ``series[].t`` is epoch seconds (a
  multiple of the bucket size, UTC); ``previous`` is the dict of totals itself (not wrapped in ``{"totals": ..}``).
- invalid parameters raise ``ValueError`` (the dashboard maps that to HTTP 400). The tests accept
  ValueError/TypeError/OverflowError and have one separate xfail test for "it is a ValueError".
- events without a valid time are counted in the top-level key ``totals_untimed`` (same keys as ``totals``).

Counting rules taken from the model (spec: "Zählregeln wie im Modell/Bericht"): ``calls`` = allowed + blocked +
unknown + failed; ``asked`` = approval_requested; ``granted``/``stamped``/``denied`` = approval_granted/_stamped/
_denied; ``blocked`` per control feeds ``by_control``.

Where the spec leaves something open the test is marked xfail(strict=False, reason="spec unclear: ...").
"""

import copy
import hashlib
import json
import math
import random
import time
import unicodedata
from pathlib import Path

import pytest

from mcpwarden_gate import logmodel


class _Missing:
    """Stands in for a module that does not exist yet: collection works, each test fails clearly."""

    def __init__(self, name, exc):
        self._name, self._exc = name, exc

    def __getattr__(self, attr):
        raise ImportError(f"{self._name} is not importable yet: {self._exc}")


try:
    from mcpwarden_gate import logstats
except ImportError as _exc:                                  # the implementation arrives in parallel
    logstats = _Missing("mcpwarden_gate.logstats", _exc)

GENESIS = "mcpgate-evidence-v1"
WEEK, DAY, HOUR = 604800, 86400, 3600
BASE = 2811 * WEEK                       # 2023-11-27 00:00:00 UTC, a multiple of week, day and hour
H0 = BASE + 2 * HOUR                     # session A starts in this hour
D1 = BASE + DAY + 5000                   # session B starts here (second day)
SID1, SID2, SID3 = "0123456789abcdef", "fedcba9876543210", "00112233445566ff"
SECRET = "S3CR3T-PAYLOAD-VALUE-9f8e7d"
TOTAL_KEYS = ["sessions", "calls", "allowed", "blocked", "asked", "granted", "denied", "stamped", "unknown",
              "failed", "foreign_destinations"]
SERIES_KEYS = ["allowed", "blocked", "asked", "unknown", "failed"]
SIZES = {"hour": HOUR, "day": DAY, "week": WEEK}
INVALID = (ValueError, TypeError, OverflowError)
_ESCAPED = {"Cc", "Cf", "Zl", "Zp", "Cs"}
_EXTRA = frozenset("ᅟᅠㅤ⠀͏ﾠ")
MISSING = object()


# --------------------------------------------------------------------------- log builders (SPEC-audit-v2 section 2)
def _canon(body: dict) -> str:
    return json.dumps(body, sort_keys=True, ensure_ascii=False)


def _digest(prev: str, body: dict) -> str:
    return hashlib.sha256((prev + "\n" + _canon(body)).encode("utf-8", "surrogatepass")).hexdigest()


def mk(sid, specs, profile="inbox_summary", ts0=BASE, step=1.0, start=True, end=True, start_ts=None, end_ts=None):
    """Chained v2 rows. ``specs`` = [(event, {fields}), ...]; ``fields['_ts']`` overrides the time of one row
    (``MISSING`` leaves the field out)."""
    seq_specs = []
    if start:
        seq_specs.append(("session_start", {"policy_sha256": "a" * 64, "lock_sha256": "", "gateway_version": "1.0.0",
                                            "protocol_version": "2025-11-25",
                                            "_ts": ts0 if start_ts is None else start_ts}))
    seq_specs += list(specs)
    if end:
        seq_specs.append(("session_end", {"calls": 0, "blocked": 0, "approvals": 0, "labels": ["D", "U"],
                                          "_ts": (ts0 + len(seq_specs)) if end_ts is None else end_ts}))
    out, prev = [], GENESIS
    for seq, (event, fields) in enumerate(seq_specs):
        fields = dict(fields)
        ts = fields.pop("_ts", ts0 + seq * step)
        body = {"v": 2, "session_id": sid, "seq": seq, "event": event, **fields, "profile": profile, "identity": ""}
        if ts is not MISSING:
            body["ts"] = ts
        d = _digest(prev, body)
        out.append({**body, "prev_hash": prev, "hash": d})
        prev = d
    return out


def allowed_ev(tool, host, ts, **extra):
    return ("call_allowed", {"tool": tool, "control": "egress", "reason": "ok", "destinations": [host],
                             "args_sha256": "0" * 16, "_ts": ts, **extra})


def blocked_ev(tool, control, ts, host=None, **extra):
    f = {"tool": tool, "control": control, "reason": "not allowed", "_ts": ts, **extra}
    if host:
        f["destinations"] = [host]
    return ("call_blocked", f)


def ev(event, ts, **fields):
    return (event, {"_ts": ts, **fields})


def known_records():
    """Two sessions with known numbers (see KNOWN_* below)."""
    a = mk(SID1, [
        allowed_ev("files.read_file", "a.example", H0 + 100),
        allowed_ev("files.read_file", "a.example", H0 + 200),
        blocked_ev("mail.send_email", "egress", H0 + 300, host="evil.example"),
        ev("approval_requested", H0 + 400, tool="mail.send_email", control="rule_of_two", mode="elicitation"),
        ev("approval_granted", H0 + 500, tool="mail.send_email", control="rule_of_two"),
        allowed_ev("mail.send_email", "evil.example", H0 + 3700),
        blocked_ev("mail.send_email", "rule_of_two", H0 + 3800),
        ev("call_unknown", H0 + 3900, tool="nope.tool"),
        ev("call_failed", H0 + 7300, tool="files.read_file"),
        ev("approval_requested", H0 + 7400, tool="mail.send_email", control="rule_of_two", mode="elicitation"),
        ev("approval_denied", H0 + 7500, tool="mail.send_email", control="rule_of_two"),
    ], profile="inbox_summary", ts0=H0, start_ts=H0 + 10, end_ts=H0 + 7600)
    b = mk(SID2, [
        allowed_ev("weather.get_forecast", "b.example", D1),
        allowed_ev("weather.get_forecast", "b.example", D1 + 10),
        blocked_ev("mail.send_email", "egress", D1 + 20, host="evil.example"),
        ev("approval_requested", D1 + 30, tool="mail.send_email", control="rule_of_two", mode="elicitation"),
        ev("approval_stamped", D1 + 40, tool="mail.send_email", control="rule_of_two", mode="stamp"),
    ], profile="assistant", ts0=D1 - 5, start_ts=D1 - 5, end_ts=D1 + 50)
    return a + b


KNOWN_ALL = {"sessions": 2, "calls": 10, "allowed": 5, "blocked": 3, "asked": 3, "granted": 1, "denied": 1,
             "stamped": 1, "unknown": 1, "failed": 1}
KNOWN_A = {"sessions": 1, "calls": 7, "allowed": 3, "blocked": 2, "asked": 2, "granted": 1, "denied": 1,
           "stamped": 0, "unknown": 1, "failed": 1}
KNOWN_B = {"sessions": 1, "calls": 3, "allowed": 2, "blocked": 1, "asked": 1, "granted": 0, "denied": 0,
           "stamped": 1, "unknown": 0, "failed": 0}
ALLOW = ["a.example"]


def stats(records, from_=BASE, to=BASE + 3 * DAY, bucket="day", profile=None, allow=None):
    return logstats.build_stats(records, from_=from_, to=to, bucket=bucket, profile=profile, allow=allow)


def zero_totals(t):
    return all(t[k] == 0 for k in TOTAL_KEYS)


def sub(t, keys):
    return {k: t[k] for k in keys}


def by_t(s):
    return {e["t"]: e for e in s["series"]}


def walk_strings(obj):
    stack = [obj]
    while stack:
        o = stack.pop()
        if isinstance(o, str):
            yield o
        elif isinstance(o, dict):
            for k, v in o.items():
                if isinstance(k, str):
                    yield k
                stack.append(v)
        elif isinstance(o, (list, tuple)):
            stack.extend(o)


def dangerous(s: str) -> list[str]:
    return [c for c in s if unicodedata.category(c) in _ESCAPED or c in _EXTRA
            or (unicodedata.category(c) == "Zs" and c != " ")]


def assert_pure_json(obj, path="stats"):
    if obj is None or isinstance(obj, (bool, str, int)):
        return
    if isinstance(obj, float):
        assert obj == obj and abs(obj) != float("inf"), f"{path}: non-finite float"
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            assert isinstance(k, str), f"{path}: non-str key {k!r}"
            assert_pure_json(v, f"{path}.{k}")
        return
    if isinstance(obj, list):
        for i, v in enumerate(obj):
            assert_pure_json(v, f"{path}[{i}]")
        return
    raise AssertionError(f"{path}: type {type(obj).__name__} is not JSON")


def check_shape(s):
    """Structure of spec part 3."""
    assert_pure_json(s)
    json.dumps(s, allow_nan=False)
    assert s["stats_version"] == 1
    for k in ("range", "totals", "previous", "series", "by_control", "tools", "hosts", "profiles", "truncated"):
        assert k in s, k
    r = s["range"]
    assert {"from", "to", "bucket", "buckets"} <= set(r)
    assert r["bucket"] in SIZES and isinstance(r["buckets"], int) and not isinstance(r["buckets"], bool)
    assert isinstance(r["from"], (int, float)) and isinstance(r["to"], (int, float))
    for t in [s["totals"]] + ([s["previous"]] if s["previous"] is not None else []):
        assert isinstance(t, dict) and set(TOTAL_KEYS) <= set(t)
        for k in TOTAL_KEYS:
            assert isinstance(t[k], int) and not isinstance(t[k], bool) and t[k] >= 0, (k, t[k])
    assert isinstance(s["series"], list)
    ts = []
    for e in s["series"]:
        assert isinstance(e, dict) and {"t", *SERIES_KEYS} <= set(e)
        assert isinstance(e["t"], (int, float)) and not isinstance(e["t"], bool)
        for k in SERIES_KEYS:
            assert isinstance(e[k], int) and not isinstance(e[k], bool) and e[k] >= 0
        ts.append(e["t"])
    assert ts == sorted(ts) and len(set(ts)) == len(ts), "series must be ascending without duplicates"
    for e in s["by_control"]:
        assert {"control", "count"} <= set(e) and isinstance(e["control"], str) and isinstance(e["count"], int)
    for e in s["tools"]:
        assert {"tool", "calls", "blocked", "asked"} <= set(e) and isinstance(e["tool"], str)
        assert all(isinstance(e[k], int) for k in ("calls", "blocked", "asked"))
    for e in s["hosts"]:
        assert {"host", "count", "allowed"} <= set(e) and isinstance(e["host"], str) and isinstance(e["count"], int)
        assert e["allowed"] is True or e["allowed"] is False or e["allowed"] is None
    assert isinstance(s["profiles"], list) and all(isinstance(p, str) for p in s["profiles"])
    assert isinstance(s["truncated"], dict)
    assert len(s["tools"]) <= 20 and len(s["hosts"]) <= 20
    assert len(s["series"]) <= 500 and s["range"]["buckets"] <= 500


# =========================================================================== structure and fields (part 3)
def test_structure_of_the_known_log():
    s = stats(known_records(), allow=ALLOW)
    check_shape(s)
    assert set(s) >= {"stats_version", "range", "totals", "previous", "series", "by_control", "tools", "hosts",
                      "profiles", "truncated"}


def test_empty_records_give_zero_totals_and_valid_shape():
    s = stats([])
    check_shape(s)
    assert zero_totals(s["totals"])
    assert s["tools"] == [] and s["hosts"] == [] and s["by_control"] == []
    assert all(all(e[k] == 0 for k in SERIES_KEYS) for e in s["series"])


def test_range_echoes_the_requested_bucket_when_not_coarsened():
    for b in ("hour", "day", "week"):
        s = stats(known_records(), from_=H0, to=H0 + 6 * HOUR, bucket=b)
        assert s["range"]["bucket"] == b
        assert s["truncated"].get("bucket_coarsened") in (None, 0, False)


@pytest.mark.xfail(strict=False, reason="spec unclear: range.from/to may be echoed as requested or aligned to buckets")
def test_range_echoes_from_and_to_as_requested():
    s = stats(known_records(), from_=BASE + 1234, to=BASE + 3 * DAY + 77)
    assert s["range"]["from"] == BASE + 1234 and s["range"]["to"] == BASE + 3 * DAY + 77


def test_truncated_is_empty_or_all_zero_when_nothing_was_cut():
    s = stats(known_records(), from_=H0, to=H0 + 3 * HOUR, bucket="hour")
    assert all(not v for v in s["truncated"].values())


def test_result_is_pure_json_and_deterministic():
    recs = known_records()
    a = json.dumps(stats(recs, allow=ALLOW), sort_keys=True)
    b = json.dumps(stats(recs, allow=ALLOW), sort_keys=True)
    assert a == b


def test_input_records_are_not_modified():
    recs = known_records()
    before = copy.deepcopy(recs)
    stats(recs, allow=ALLOW)
    assert recs == before


def test_keyword_only_signature():
    with pytest.raises(TypeError):
        logstats.build_stats(known_records(), BASE, BASE + DAY, "day", None, None)


# =========================================================================== sums against a hand-built log
def test_totals_for_the_whole_known_log():
    s = stats(known_records(), allow=ALLOW)
    assert sub(s["totals"], KNOWN_ALL) == KNOWN_ALL


def test_calls_is_allowed_plus_blocked_plus_unknown_plus_failed():
    t = stats(known_records())["totals"]
    assert t["calls"] == t["allowed"] + t["blocked"] + t["unknown"] + t["failed"]


def test_totals_for_a_partial_range_only_count_that_range():
    s = stats(known_records(), from_=H0, to=H0 + 3 * HOUR, bucket="hour")
    assert sub(s["totals"], KNOWN_A) == KNOWN_A


def test_totals_for_the_second_day_only():
    s = stats(known_records(), from_=BASE + DAY, to=BASE + 2 * DAY, bucket="hour")
    assert sub(s["totals"], KNOWN_B) == KNOWN_B


def test_session_outside_the_range_is_not_counted():
    s = stats(known_records(), from_=BASE + 5 * DAY, to=BASE + 6 * DAY)
    assert zero_totals(s["totals"]) or s["totals"]["calls"] == 0
    assert s["totals"]["sessions"] == 0
    assert s["tools"] == [] and s["by_control"] == []


@pytest.mark.xfail(strict=False, reason="spec unclear: is a session that starts before the range but has events "
                                        "inside it counted in totals.sessions?")
def test_session_straddling_the_range_start_is_counted():
    s = stats(known_records(), from_=H0 + 3 * HOUR, to=H0 + 6 * HOUR, bucket="hour")
    assert s["totals"]["sessions"] == 1


def test_series_sums_equal_totals():
    s = stats(known_records(), from_=BASE, to=BASE + 3 * DAY, bucket="day")
    for k in SERIES_KEYS:
        assert sum(e[k] for e in s["series"]) == s["totals"][k], k


def test_hour_series_of_session_a():
    s = stats(known_records(), from_=H0, to=H0 + 3 * HOUR - 1, bucket="hour")
    series = by_t(s)
    assert set(series) == {H0, H0 + HOUR, H0 + 2 * HOUR}
    assert s["range"]["buckets"] == 3 and len(s["series"]) == 3
    assert sub(series[H0], SERIES_KEYS) == {"allowed": 2, "blocked": 1, "asked": 1, "unknown": 0, "failed": 0}
    assert sub(series[H0 + HOUR], SERIES_KEYS) == {"allowed": 1, "blocked": 1, "asked": 0, "unknown": 1, "failed": 0}
    assert sub(series[H0 + 2 * HOUR], SERIES_KEYS) == {"allowed": 0, "blocked": 0, "asked": 1, "unknown": 0,
                                                       "failed": 1}


def test_day_series_of_the_known_log():
    s = stats(known_records(), from_=BASE, to=BASE + 3 * DAY, bucket="day")
    series = by_t(s)
    assert sub(series[BASE], SERIES_KEYS) == {"allowed": 3, "blocked": 2, "asked": 2, "unknown": 1, "failed": 1}
    assert sub(series[BASE + DAY], SERIES_KEYS) == {"allowed": 2, "blocked": 1, "asked": 1, "unknown": 0, "failed": 0}


def test_week_series_puts_everything_into_the_first_week():
    s = stats(known_records(), from_=BASE, to=BASE + 2 * WEEK, bucket="week")
    series = by_t(s)
    assert BASE in series
    assert sub(series[BASE], SERIES_KEYS) == {"allowed": 5, "blocked": 3, "asked": 3, "unknown": 1, "failed": 1}
    assert s["range"]["bucket"] == "week"


def test_by_control_counts_blocked_calls_per_control():
    s = stats(known_records())
    got = {e["control"]: e["count"] for e in s["by_control"]}
    assert got == {"egress": 2, "rule_of_two": 1}


def test_by_control_total_equals_blocked():
    s = stats(known_records())
    assert sum(e["count"] for e in s["by_control"]) == s["totals"]["blocked"]


def test_tools_are_counted_and_sorted_by_calls():
    s = stats(known_records())
    rows_ = {e["tool"]: e for e in s["tools"]}
    assert sub(rows_["mail.send_email"], ["calls", "blocked", "asked"]) == {"calls": 4, "blocked": 3, "asked": 3}
    assert sub(rows_["files.read_file"], ["calls", "blocked", "asked"]) == {"calls": 3, "blocked": 0, "asked": 0}
    assert sub(rows_["weather.get_forecast"], ["calls", "blocked", "asked"]) == {"calls": 2, "blocked": 0, "asked": 0}
    assert sub(rows_["nope.tool"], ["calls", "blocked", "asked"]) == {"calls": 1, "blocked": 0, "asked": 0}
    assert [e["tool"] for e in s["tools"]] == ["mail.send_email", "files.read_file", "weather.get_forecast",
                                               "nope.tool"]


def test_tools_are_capped_at_twenty_and_keep_the_busiest():
    specs = []
    for i in range(50):
        for _ in range(i + 1):
            specs.append(allowed_ev(f"srv.tool_{i:02d}", "a.example", BASE + 100 + len(specs)))
    s = stats(mk(SID1, specs))
    assert len(s["tools"]) == 20
    calls = [e["calls"] for e in s["tools"]]
    assert calls == sorted(calls, reverse=True)
    assert s["tools"][0]["tool"] == "srv.tool_49" and s["tools"][0]["calls"] == 50
    assert s["tools"][-1]["calls"] == 31
    assert s["totals"]["calls"] == sum(range(1, 51))             # totals count everything, not only the top 20


@pytest.mark.xfail(strict=False, reason="spec unclear: name of the counter in `truncated` for the tool list")
def test_tools_cut_is_reported_in_truncated():
    specs = [allowed_ev(f"srv.tool_{i:02d}", "a.example", BASE + 100 + i) for i in range(30)]
    s = stats(mk(SID1, specs))
    assert s["truncated"].get("tools") == 10


def test_hosts_with_allowlist_true_false_null():
    s = stats(known_records(), allow=ALLOW)
    h = {e["host"]: e for e in s["hosts"]}
    assert h["a.example"]["allowed"] is True and h["a.example"]["count"] == 2
    assert h["b.example"]["allowed"] is False and h["b.example"]["count"] == 2
    assert h["evil.example"]["allowed"] is False
    s2 = stats(known_records(), allow=None)
    assert all(e["allowed"] is None for e in s2["hosts"])


@pytest.mark.xfail(strict=False, reason="spec unclear: do blocked calls that carry a destination count in hosts[].count "
                                        "(the model's egress table does: evil.example = 3)")
def test_hosts_count_includes_blocked_calls_with_destinations():
    h = {e["host"]: e for e in stats(known_records(), allow=ALLOW)["hosts"]}
    assert h["evil.example"]["count"] == 3


def test_hosts_sorted_by_count_and_capped_at_twenty():
    specs = []
    for i in range(40):
        for _ in range(i + 1):
            specs.append(allowed_ev("mail.send_email", f"h{i:02d}.example", BASE + 100 + len(specs)))
    s = stats(mk(SID1, specs))
    assert len(s["hosts"]) == 20
    counts = [e["count"] for e in s["hosts"]]
    assert counts == sorted(counts, reverse=True)
    assert s["hosts"][0]["host"] == "h39.example" and s["hosts"][0]["count"] == 40


def test_foreign_destinations_zero_when_everything_is_on_the_allowlist():
    s = stats(known_records(), allow=["a.example", "b.example", "evil.example"])
    assert s["totals"]["foreign_destinations"] == 0


def test_foreign_destinations_positive_when_hosts_are_not_on_the_allowlist():
    s = stats(known_records(), allow=ALLOW)
    assert s["totals"]["foreign_destinations"] > 0


@pytest.mark.xfail(strict=False, reason="spec unclear: foreign_destinations = number of calls to hosts off the "
                                        "allowlist (expected 4) or number of distinct such hosts (would be 2)")
def test_foreign_destinations_exact_value():
    assert stats(known_records(), allow=ALLOW)["totals"]["foreign_destinations"] == 4


@pytest.mark.xfail(strict=False, reason="spec unclear: what foreign_destinations is when there is no allowlist (0?)")
def test_foreign_destinations_without_allowlist_is_zero():
    assert stats(known_records(), allow=None)["totals"]["foreign_destinations"] == 0


def test_host_allowlist_matches_the_model_for_exact_names():
    recs = known_records()
    s = stats(recs, allow=ALLOW)
    assert s["hosts"]
    for e in s["hosts"]:
        assert e["allowed"] is bool(logmodel.host_allowed(e["host"], ALLOW)), e


@pytest.mark.xfail(strict=False, reason="spec unclear: type/syntax of `allow` (patterns like *.corp.example)")
def test_host_allowlist_patterns_follow_the_model():
    allow = ["*.corp.example", "a.example"]
    specs = [allowed_ev("t.t", h, BASE + 100 + i) for i, h in
             enumerate(["x.corp.example", "corp.example", "a.example", "evil.example"])]
    s = stats(mk(SID1, specs), allow=allow)
    for e in s["hosts"]:
        assert e["allowed"] is bool(logmodel.host_allowed(e["host"], allow)), e


def test_profiles_lists_the_profiles_of_the_log():
    s = stats(known_records())
    assert set(s["profiles"]) >= {"inbox_summary", "assistant"}
    assert len(s["profiles"]) == len(set(s["profiles"]))


@pytest.mark.xfail(strict=False, reason="spec unclear: does `profiles` list all profiles of the log even when the "
                                        "profile filter is set (needed to fill the filter menu)")
def test_profiles_lists_all_profiles_when_filtered():
    s = stats(known_records(), profile="assistant")
    assert set(s["profiles"]) == {"inbox_summary", "assistant"}


# =========================================================================== profile filter
def test_profile_filter_restricts_totals():
    s = stats(known_records(), profile="assistant", from_=BASE, to=BASE + 3 * DAY)
    assert sub(s["totals"], KNOWN_B) == KNOWN_B
    s = stats(known_records(), profile="inbox_summary")
    assert sub(s["totals"], KNOWN_A) == KNOWN_A


def test_profile_filter_restricts_series_tools_hosts_and_controls():
    s = stats(known_records(), profile="assistant", allow=ALLOW)
    assert {e["tool"] for e in s["tools"]} == {"weather.get_forecast", "mail.send_email"}
    hosts = {e["host"] for e in s["hosts"]}
    assert {"b.example"} <= hosts <= {"b.example", "evil.example"}
    assert {e["control"]: e["count"] for e in s["by_control"]} == {"egress": 1}
    assert sum(e["allowed"] for e in s["series"]) == 2


def test_unknown_profile_gives_zero_or_a_clean_error():
    try:
        s = stats(known_records(), profile="no-such-profile")
    except INVALID:
        return
    check_shape(s)
    assert zero_totals(s["totals"])


def test_profile_filter_and_none_agree_when_there_is_only_one_profile():
    recs = mk(SID1, [allowed_ev("a.b", "a.example", BASE + 50)], profile="only")
    assert stats(recs, profile="only")["totals"] == stats(recs, profile=None)["totals"]


# =========================================================================== time series
@pytest.mark.parametrize("bucket", ["hour", "day", "week"])
def test_sections_are_whole_multiples_of_the_bucket_size_in_utc(bucket):
    size = SIZES[bucket]
    t0 = BASE + 777
    specs = [allowed_ev("a.b", "a.example", t0 + i * 5000) for i in range(40)]
    s = stats(mk(SID1, specs, ts0=t0), from_=t0 - 100, to=t0 + 300000, bucket=bucket)
    assert s["series"]
    for e in s["series"]:
        assert e["t"] % size == 0, (bucket, e["t"])


def test_unaligned_from_still_gives_aligned_sections():
    s = stats(known_records(), from_=H0 + 1234, to=H0 + 3 * HOUR + 99, bucket="hour")
    assert all(e["t"] % HOUR == 0 for e in s["series"])
    assert sum(e["allowed"] for e in s["series"]) == s["totals"]["allowed"]


def test_event_on_a_bucket_boundary_belongs_to_the_later_section():
    specs = [allowed_ev("a.b", "a.example", BASE + DAY - 1), allowed_ev("a.b", "a.example", BASE + DAY),
             allowed_ev("a.b", "a.example", BASE + DAY + 1)]
    s = stats(mk(SID1, specs, ts0=BASE + 10, end_ts=BASE + 20), from_=BASE, to=BASE + 2 * DAY)
    series = by_t(s)
    assert series[BASE]["allowed"] == 1 and series[BASE + DAY]["allowed"] == 2


def test_week_sections_follow_the_epoch_not_the_local_week():
    # epoch 0 is a Thursday: week sections are multiples of 604800 s (they start on a Thursday 00:00 UTC),
    # so the sixth day after BASE still belongs to the section that starts at BASE.
    late = BASE + 6 * DAY
    s = stats(mk(SID1, [allowed_ev("a.b", "a.example", late + 5)], ts0=late), from_=BASE, to=BASE + 2 * WEEK,
              bucket="week")
    assert by_t(s)[BASE]["allowed"] == 1


def test_all_series_numbers_are_ints_and_ascending():
    s = stats(known_records(), from_=BASE, to=BASE + 14 * DAY, bucket="day")
    check_shape(s)


@pytest.mark.xfail(strict=False, reason="spec unclear: are empty sections in the series present with zero counters "
                                        "or missing (range.buckets then differs from len(series))")
def test_empty_sections_are_present_with_zero_counters():
    s = stats(known_records(), from_=BASE, to=BASE + 3 * DAY, bucket="day")
    series = by_t(s)
    assert BASE + 2 * DAY in series and sub(series[BASE + 2 * DAY], SERIES_KEYS) == {k: 0 for k in SERIES_KEYS}
    assert s["range"]["buckets"] == len(s["series"]) == 3


def test_number_of_buckets_covers_the_range_when_all_are_busy():
    s = stats(known_records(), from_=H0, to=H0 + 3 * HOUR - 1, bucket="hour")
    assert s["range"]["buckets"] == len(s["series"]) == 3


@pytest.mark.xfail(strict=False, reason="spec unclear: range boundaries; here from inclusive, to exclusive")
def test_event_exactly_at_from_is_in_and_exactly_at_to_is_out():
    specs = [allowed_ev("a.b", "a.example", BASE + HOUR), allowed_ev("a.b", "a.example", BASE + 2 * HOUR)]
    recs = mk(SID1, specs, ts0=BASE, start_ts=BASE + 10, end_ts=BASE + 3 * HOUR)
    s = stats(recs, from_=BASE + HOUR, to=BASE + 2 * HOUR, bucket="hour")
    assert s["totals"]["allowed"] == 1


@pytest.mark.xfail(strict=False, reason="spec unclear: adjacent ranges [a,b] and [b,c] may count the boundary "
                                        "event twice if both ends are inclusive")
def test_adjacent_ranges_partition_the_events():
    specs = [allowed_ev("a.b", "a.example", BASE + HOUR * (1 + i)) for i in range(5)]
    recs = mk(SID1, specs, ts0=BASE, start_ts=BASE + 10, end_ts=BASE + 9 * HOUR)
    whole = stats(recs, from_=BASE, to=BASE + 8 * HOUR, bucket="hour")["totals"]["allowed"]
    a = stats(recs, from_=BASE, to=BASE + 3 * HOUR, bucket="hour")["totals"]["allowed"]
    b = stats(recs, from_=BASE + 3 * HOUR, to=BASE + 8 * HOUR, bucket="hour")["totals"]["allowed"]
    assert whole == 5 and a + b == 5


# =========================================================================== previous
def test_previous_is_the_equally_long_period_before():
    s = stats(known_records(), from_=BASE + DAY, to=BASE + 2 * DAY, bucket="hour")
    assert s["previous"] is not None
    assert sub(s["previous"], KNOWN_A) == KNOWN_A                  # the first day holds exactly session A
    ref = stats(known_records(), from_=BASE, to=BASE + DAY, bucket="hour")
    assert s["previous"] == ref["totals"]


def test_previous_has_the_same_keys_as_totals():
    s = stats(known_records(), from_=BASE + DAY, to=BASE + 2 * DAY, bucket="hour")
    assert set(s["previous"]) == set(s["totals"])


def test_previous_for_a_longer_range():
    s = stats(known_records(), from_=BASE + 2 * DAY, to=BASE + 4 * DAY, bucket="day")
    assert s["previous"] is None or sub(s["previous"], KNOWN_ALL) == KNOWN_ALL     # [BASE, BASE+2 days) = all


def test_previous_without_data_is_null_or_zero():
    s = stats(known_records(), from_=BASE, to=BASE + DAY, bucket="hour")
    assert s["previous"] is None or zero_totals(s["previous"])


@pytest.mark.xfail(strict=False, reason="spec unclear: previous is null (not zeros) when the earlier period has no "
                                        "data (SPEC-ui2 D6: shown only if both periods have data)")
def test_previous_is_null_when_the_earlier_period_is_empty():
    assert stats(known_records(), from_=BASE, to=BASE + DAY, bucket="hour")["previous"] is None


def test_previous_respects_the_profile_filter():
    s = stats(known_records(), from_=BASE + DAY, to=BASE + 2 * DAY, bucket="hour", profile="inbox_summary")
    assert s["previous"] is None or sub(s["previous"], KNOWN_A) == KNOWN_A
    assert s["totals"]["calls"] == 0
    s = stats(known_records(), from_=BASE + DAY, to=BASE + 2 * DAY, bucket="hour", profile="assistant")
    assert s["previous"] is None or zero_totals(s["previous"])


# =========================================================================== limits and invalid parameters
def test_more_than_500_sections_make_the_bucket_coarser():
    s = stats(known_records(), from_=BASE, to=BASE + 30 * DAY, bucket="hour")     # 720 hours
    check_shape(s)
    assert s["range"]["bucket"] in ("day", "week")
    assert s["range"]["buckets"] <= 500 and len(s["series"]) <= 500
    assert s["truncated"].get("bucket_coarsened")
    assert all(e["t"] % SIZES[s["range"]["bucket"]] == 0 for e in s["series"])
    assert sum(e["allowed"] for e in s["series"]) == s["totals"]["allowed"] == KNOWN_ALL["allowed"]


@pytest.mark.xfail(strict=False, reason="spec unclear: coarsening goes to the next coarser bucket (hour -> day)")
def test_coarsening_picks_the_next_coarser_bucket():
    s = stats(known_records(), from_=BASE, to=BASE + 30 * DAY, bucket="hour")
    assert s["range"]["bucket"] == "day"


def test_499_hours_are_not_coarsened():
    s = stats(known_records(), from_=BASE, to=BASE + 499 * HOUR, bucket="hour")
    assert s["range"]["bucket"] == "hour" and not s["truncated"].get("bucket_coarsened")
    assert s["range"]["buckets"] <= 500


def test_366_days_are_accepted_for_every_bucket():
    for b in ("hour", "day", "week"):
        s = stats(known_records(), from_=BASE, to=BASE + 366 * DAY, bucket=b)
        check_shape(s)
        assert sub(s["totals"], KNOWN_ALL) == KNOWN_ALL
        assert s["range"]["buckets"] <= 500


def test_range_longer_than_366_days_is_rejected():
    with pytest.raises(INVALID):
        stats(known_records(), from_=BASE, to=BASE + 366 * DAY + 1, bucket="day")
    with pytest.raises(INVALID):
        stats(known_records(), from_=BASE, to=BASE + 400 * DAY, bucket="week")


# None is not here: a missing bound is allowed and taken from the data (decision of Builder P1, docs/SPEC-ui2.md)
BAD_NUMBERS = [float("nan"), float("inf"), float("-inf"), -1, -1.5, "abc", [1], {"a": 1}, 10 ** 400]


@pytest.mark.parametrize("bad", BAD_NUMBERS, ids=repr)
def test_invalid_from_is_rejected(bad):
    with pytest.raises(INVALID):
        stats(known_records(), from_=bad, to=BASE + DAY)


@pytest.mark.parametrize("bad", BAD_NUMBERS, ids=repr)
def test_invalid_to_is_rejected(bad):
    with pytest.raises(INVALID):
        stats(known_records(), from_=BASE, to=bad)


def test_from_after_to_is_rejected():
    with pytest.raises(INVALID):
        stats(known_records(), from_=BASE + DAY, to=BASE)


@pytest.mark.parametrize("bad", ["minute", "", "month", 1, ["day"], "day "])
def test_unknown_bucket_is_rejected(bad):
    with pytest.raises(INVALID):
        stats(known_records(), bucket=bad)


@pytest.mark.xfail(strict=False, reason="spec unclear: exception type for invalid parameters (ValueError assumed; "
                                        "the dashboard maps it to 400)")
def test_invalid_parameters_raise_value_error():
    for kw in ({"from_": float("nan")}, {"bucket": "minute"}, {"from_": BASE + DAY, "to": BASE},
               {"to": BASE + 500 * DAY}):
        with pytest.raises(ValueError):
            stats(known_records(), **kw)


def test_huge_numbers_never_crash_with_other_errors():
    for frm, to in ((1e300, 1e308), (10 ** 30, 10 ** 30 + 5), (1.7e308, 1.7e308), (2 ** 63, 2 ** 63 + 3600),
                    (1e18, 1e18 + 100), (253402300800.0, 253402300800.0 + 3600)):
        try:
            s = stats(known_records(), from_=frm, to=to, bucket="hour")
        except INVALID:
            continue
        check_shape(s)
        assert zero_totals(s["totals"])


@pytest.mark.xfail(strict=False, reason="spec unclear: a zero-length range (from == to) may be valid or invalid")
def test_zero_length_range_is_valid():
    s = stats(known_records(), from_=H0, to=H0)
    check_shape(s)


def test_float_inputs_are_fine():
    s = stats(known_records(), from_=float(BASE), to=float(BASE + DAY), bucket="day")
    check_shape(s)


# =========================================================================== events without a valid time
UNTIMED = [("missing", MISSING), ("string", "1700000000"), ("nan", float("nan")), ("true", True), ("false", False)]


def _untimed_records(bad):
    good = [allowed_ev("a.b", "a.example", H0 + 100 + i) for i in range(3)]
    odd = [allowed_ev("a.b", "a.example", bad), blocked_ev("a.b", "egress", bad),
           ev("call_unknown", bad, tool="a.b"), ev("approval_requested", bad, tool="a.b", control="rule_of_two")]
    return mk(SID1, good + odd, ts0=H0, start_ts=H0 + 10, end_ts=H0 + 900)


@pytest.mark.parametrize("name,bad", UNTIMED, ids=[n for n, _ in UNTIMED])
def test_events_without_valid_time_are_not_in_totals_or_series(name, bad):
    s = stats(_untimed_records(bad), from_=H0, to=H0 + 3 * HOUR, bucket="hour")
    check_shape(s)
    assert s["totals"]["allowed"] == 3
    assert s["totals"]["blocked"] == 0 and s["totals"]["unknown"] == 0 and s["totals"]["asked"] == 0
    assert sum(e["allowed"] for e in s["series"]) == 3
    assert sum(e["blocked"] + e["unknown"] + e["asked"] for e in s["series"]) == 0


@pytest.mark.parametrize("name,bad", UNTIMED, ids=[n for n, _ in UNTIMED])
@pytest.mark.xfail(strict=False, reason="spec unclear: location/shape of `totals_untimed` (assumed: top-level dict "
                                        "with the keys of totals)")
def test_events_without_valid_time_are_counted_in_totals_untimed(name, bad):
    s = stats(_untimed_records(bad), from_=H0, to=H0 + 3 * HOUR, bucket="hour")
    u = s["totals_untimed"]
    assert u["allowed"] == 1 and u["blocked"] == 1 and u["unknown"] == 1 and u["asked"] == 1


@pytest.mark.parametrize("bad", [None, [1], {"a": 1}, float("inf"), float("-inf"), -5, "", "NaN"], ids=repr)
def test_odd_time_values_do_not_crash_and_are_not_series_points(bad):
    s = stats(_untimed_records(bad), from_=H0, to=H0 + 3 * HOUR, bucket="hour")
    check_shape(s)
    assert sum(e["allowed"] for e in s["series"]) <= 3


# =========================================================================== hostile logs
HOSTILE_NAMES = ["evil‮<script>alert(1)</script>", "x\x00y\x1b[31mred", "tab\tnew\nline\r", "zero​width⁠joiner",
                 "bi⁦di⁩", "sep para ", "a\ud800b", "inv­isible﻿bom", "blㅤank⠀",
                 "A" * 5000, "'\"><img src=x onerror=1>", "</tr></table><svg onload=1>", "%s%n{0}${x}", "../../etc/passwd"]


def _hostile_records():
    specs, t = [], H0 + 100
    for i, name in enumerate(HOSTILE_NAMES):
        for fn in (lambda n, t: allowed_ev(n, n + ".example", t, arguments={"body": SECRET}, args={"to": SECRET}),
                   lambda n, t: blocked_ev(n, n, t, host=n, arguments=[SECRET], input=SECRET),
                   lambda n, t: ev("approval_requested", t, tool=n, control=n, extra=SECRET)):
            specs.append(fn(name, t))
            t += 1
    return mk(SID1, specs, ts0=H0, start_ts=H0 + 10, end_ts=H0 + 5000, profile=HOSTILE_NAMES[0]) + \
        mk(SID2, [allowed_ev("ok.tool", "ok.example", H0 + 50)], ts0=H0, profile="x‮y​z")


def test_hostile_strings_are_made_visible_everywhere():
    s = stats(_hostile_records(), from_=H0, to=H0 + 3 * HOUR, bucket="hour", allow=["ok.example"])
    check_shape(s)
    bad = [(x[:40], dangerous(x)) for x in walk_strings(s) if dangerous(x)]
    assert not bad, bad
    assert s["totals"]["allowed"] == len(HOSTILE_NAMES) + 1


def test_hostile_strings_are_shortened():
    s = stats(_hostile_records(), from_=H0, to=H0 + 3 * HOUR, bucket="hour")
    longest = max(len(x) for x in walk_strings(s))
    assert longest < 600, longest                      # visible() cuts at 200 characters; escapes may add a little


def test_no_argument_values_in_the_result():
    s = stats(_hostile_records(), from_=H0, to=H0 + 3 * HOUR, bucket="hour")
    assert SECRET not in json.dumps(s)
    assert "S3CR3T" not in json.dumps(s, ensure_ascii=False)


def test_unexpected_value_types_in_fields_do_not_crash():
    weird = [
        ("call_allowed", {"tool": 123, "control": None, "destinations": "not-a-list", "_ts": H0 + 1}),
        ("call_allowed", {"tool": ["a"], "control": {"x": 1}, "destinations": [None, 5, "ok.example", ["x"]], "_ts": H0 + 2}),
        ("call_blocked", {"tool": None, "control": 7, "destinations": {"h": 1}, "_ts": H0 + 3}),
        ("call_blocked", {"_ts": H0 + 4}),
        ("approval_requested", {"tool": b"bytes".decode(), "control": True, "_ts": H0 + 5}),
        ("approval_granted", {"labels": "DU", "labels_before": 5, "_ts": H0 + 6}),
        ("totally_unknown_event‮", {"tool": "x", "_ts": H0 + 7}),
        ("", {"_ts": H0 + 8}), (None, {"_ts": H0 + 9}), (5, {"_ts": H0 + 10}),
    ]
    recs = mk(SID1, weird, ts0=H0, start_ts=H0 + 10, end_ts=H0 + 100)
    recs += [None, 5, "x", [], {}, {"v": 1, "ts": H0 + 5, "event": "call_allowed", "tool": "old.tool"},
             {"v": 2, "session_id": 5, "ts": H0 + 6, "event": "call_allowed"}, {"event": "call_allowed"}]
    s = stats(recs, from_=H0, to=H0 + 3 * HOUR, bucket="hour")
    check_shape(s)
    assert all(not dangerous(x) for x in walk_strings(s))


# =========================================================================== consistency with logmodel.build_model
PROFILES = ["inbox_summary", "assistant", "ops"]
TOOLS = [f"srv.tool_{i}" for i in range(8)]
HOSTS = ["a.example", "b.example", "evil.example", "docs.example.org", "yourcompany.example"]
CONTROLS = ["egress", "rule_of_two", "least_privilege", "pinning"]


def random_log(seed):
    rnd = random.Random(seed)
    recs = []
    for i in range(rnd.randint(1, 6)):
        sid = f"{rnd.getrandbits(64):016x}"
        t = BASE + rnd.uniform(0, 15 * DAY)
        specs = []
        for _ in range(rnd.randint(0, 40)):
            t += rnd.uniform(0.001, 3 * HOUR)
            k = rnd.choice(["al", "al", "al", "bl", "bl", "un", "fa", "rq", "rq", "gr", "st", "de", "other"])
            tool = rnd.choice(TOOLS)
            if k == "al":
                specs.append(allowed_ev(tool, rnd.choice(HOSTS), t))
            elif k == "bl":
                specs.append(blocked_ev(tool, rnd.choice(CONTROLS), t, host=rnd.choice(HOSTS + [None])))
            elif k == "un":
                specs.append(ev("call_unknown", t, tool=tool))
            elif k == "fa":
                specs.append(ev("call_failed", t, tool=tool))
            elif k == "rq":
                specs.append(ev("approval_requested", t, tool=tool, control=rnd.choice(CONTROLS), mode="elicitation"))
            elif k == "gr":
                specs.append(ev("approval_granted", t, tool=tool, control=rnd.choice(CONTROLS)))
            elif k == "st":
                specs.append(ev("approval_stamped", t, tool=tool, control=rnd.choice(CONTROLS), mode="stamp"))
            elif k == "de":
                specs.append(ev("approval_denied", t, tool=tool, control=rnd.choice(CONTROLS)))
            else:
                specs.append(ev(rnd.choice(["result_cleaned", "outbound_filtered", "server_failed"]), t, tool=tool))
        recs += mk(sid, specs, profile=rnd.choice(PROFILES), ts0=BASE + 1, start_ts=BASE + 1,
                   end=rnd.random() < 0.7, end_ts=t + 1)
    return recs


def _all_range(recs):
    return dict(from_=BASE - 10, to=BASE + 40 * DAY, bucket="day")


@pytest.mark.parametrize("seed", range(25))
def test_whole_range_matches_build_model(seed):
    recs = random_log(seed)
    m = logmodel.build_model(recs)
    s = stats(recs, **_all_range(recs))
    check_shape(s)
    for k in ("sessions", "calls", "allowed", "blocked", "asked", "stamped", "granted"):
        assert s["totals"][k] == m["summary"][k], (seed, k, s["totals"], m["summary"])
    assert {b["control"]: b["count"] for b in m["blocks"]} == {e["control"]: e["count"] for e in s["by_control"]}
    for k in SERIES_KEYS:
        assert sum(e[k] for e in s["series"]) == s["totals"][k]
    assert sum(e["calls"] for e in s["tools"]) == s["totals"]["calls"]            # 8 tools, none cut


@pytest.mark.parametrize("seed", range(10))
def test_profile_filter_matches_model_of_that_profiles_sessions(seed):
    recs = random_log(100 + seed)
    for p in PROFILES:
        mine = [r for r in recs if r["profile"] == p]
        s = stats(recs, profile=p, **_all_range(recs))
        if not mine:
            assert s["totals"]["calls"] == 0
            continue
        m = logmodel.build_model(mine)
        for k in ("sessions", "calls", "allowed", "blocked", "asked", "stamped", "granted"):
            assert s["totals"][k] == m["summary"][k], (seed, p, k)


@pytest.mark.parametrize("seed", range(5))
@pytest.mark.xfail(strict=False, reason="spec unclear: hosts[].count may or may not include blocked calls the way "
                                        "the model's egress table does")
def test_hosts_match_model_egress_counts(seed):
    recs = random_log(200 + seed)
    m = logmodel.build_model(recs)
    s = stats(recs, **_all_range(recs))
    want = sorted(((e["host"], e["count"]) for e in m["egress"]), key=lambda x: (-x[1], x[0]))[:20]
    got = sorted(((e["host"], e["count"]) for e in s["hosts"]), key=lambda x: (-x[1], x[0]))
    assert got == want


@pytest.mark.parametrize("seed", range(5))
def test_split_ranges_add_up_to_the_whole_when_cut_between_events(seed):
    """Cutting at a time with no event on it: the parts add up to the whole (no boundary ambiguity)."""
    recs = random_log(300 + seed)
    cut = BASE + 7 * DAY + 0.123456
    assert not any(isinstance(r.get("ts"), float) and r["ts"] == cut for r in recs)
    whole = stats(recs, from_=BASE - 10, to=BASE + 30 * DAY)["totals"]
    a = stats(recs, from_=BASE - 10, to=cut)["totals"]
    b = stats(recs, from_=cut, to=BASE + 30 * DAY)["totals"]
    for k in ("calls", "allowed", "blocked", "asked", "granted", "denied", "stamped", "unknown", "failed"):
        assert a[k] + b[k] == whole[k], (seed, k)


# =========================================================================== size and speed
def test_many_records_are_fast():
    pool = []
    t = BASE
    for i in range(2000):
        t += 3600
        pool.append({"v": 2, "session_id": SID1 if i % 2 else SID2, "seq": i, "ts": t, "event": "call_allowed",
                     "tool": f"srv.tool_{i % 30}", "control": "egress", "destinations": [f"h{i % 25}.example"],
                     "profile": "p%d" % (i % 3)})
    recs = pool * 100                                   # 200,000 records over 83 days (shared objects)
    t0 = time.perf_counter()
    s = stats(recs, from_=BASE, to=BASE + 200 * DAY, bucket="day")
    dt = time.perf_counter() - t0
    check_shape(s)
    assert s["totals"]["allowed"] == 200000
    assert dt < 2.0, f"200,000 records took {dt:.2f}s (spec: 1,000,000 records in under 2 s)"


def test_sessions_are_counted_once_each_across_many_records():
    recs = []
    for i in range(300):
        recs += mk(f"{i:016x}", [allowed_ev("a.b", "a.example", BASE + 100 + i)], ts0=BASE + i, start_ts=BASE + i,
                   end_ts=BASE + 1000 + i)
    s = stats(recs, from_=BASE, to=BASE + DAY)
    assert s["totals"]["sessions"] == 300 and s["totals"]["allowed"] == 300
