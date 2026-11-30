"""`GET /api/v1/stats` of `mcpwarden-ui`, written from docs/SPEC-ui2.md part 3 and docs/SPEC-ui.md (B2, B3, B6)
only. The implementation (logstats.py, api.py/server.py changes) was not read. The server runs as a subprocess
(see uihelpers); nothing from `mcpwarden_ui` is imported.

Assumptions (see the report of the spec tester):
- query: ``from`` and ``to`` are epoch seconds (decimal numbers), ``bucket`` is hour|day|week, ``profile`` optional.
- ``series[].t`` are epoch seconds (multiples of the bucket size); ``previous`` is the dict of totals itself.
- untimed events show up in the top-level key ``totals_untimed`` (spec: "``totals_untimed``", place not given).
- error answers are JSON ``{"error": "<short>"}`` with status 400 (B3 error format), never a traceback.

Where the spec leaves something open the test is marked xfail(strict=False, reason="spec unclear: ...").
"""

from __future__ import annotations

import hashlib
import json
import threading
import time
import unicodedata
from urllib.parse import urlencode

import pytest

from uihelpers import (SessionWriter, http_raw, start_server, write_dir_log, write_log)

GENESIS = "mcpgate-evidence-v1"
WEEK, DAY, HOUR = 604800, 86400, 3600
BASE = 2811 * WEEK                       # multiple of week, day and hour (2023-11-27 00:00:00 UTC)
H0 = BASE + 2 * HOUR
D1 = BASE + DAY + 5000
SID1, SID2 = "0123456789abcdef", "fedcba9876543210"
SECRET = "S3CR3T-PAYLOAD-VALUE-9f8e7d"
TOTAL_KEYS = ["sessions", "calls", "allowed", "blocked", "asked", "granted", "denied", "stamped", "unknown",
              "failed", "foreign_destinations"]
SERIES_KEYS = ["allowed", "blocked", "asked", "unknown", "failed"]
SIZES = {"hour": HOUR, "day": DAY, "week": WEEK}
REQUIRED_HEADERS = {
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "cross-origin-resource-policy": "same-origin",
    "x-frame-options": "DENY",
}
_ESCAPED = {"Cc", "Cf", "Zl", "Zp", "Cs"}
_EXTRA = frozenset("ᅟᅠㅤ⠀͏ﾠ")
MISSING = object()


# --------------------------------------------------------------------------- log builders (SPEC-audit-v2 section 2)
def _canon(body: dict) -> str:
    return json.dumps(body, sort_keys=True, ensure_ascii=False)


def _digest(prev: str, body: dict) -> str:
    return hashlib.sha256((prev + "\n" + _canon(body)).encode("utf-8", "surrogatepass")).hexdigest()


def mk(sid, specs, profile="inbox_summary", ts0=BASE, step=1.0, start=True, end=True, start_ts=None, end_ts=None):
    """Chained v2 rows; ``fields['_ts']`` overrides the time of one row (``MISSING`` leaves it out)."""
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


# --------------------------------------------------------------------------- inspection helpers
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


def check_shape(s):
    assert s["stats_version"] == 1
    for k in ("range", "totals", "previous", "series", "by_control", "tools", "hosts", "profiles", "truncated"):
        assert k in s, k
    r = s["range"]
    assert {"from", "to", "bucket", "buckets"} <= set(r)
    assert r["bucket"] in SIZES and isinstance(r["buckets"], int) and not isinstance(r["buckets"], bool)
    for t in [s["totals"]] + ([s["previous"]] if s["previous"] is not None else []):
        assert isinstance(t, dict) and set(TOTAL_KEYS) <= set(t)
        for k in TOTAL_KEYS:
            assert isinstance(t[k], int) and not isinstance(t[k], bool) and t[k] >= 0, (k, t[k])
    ts = []
    for e in s["series"]:
        assert {"t", *SERIES_KEYS} <= set(e) and isinstance(e["t"], (int, float))
        assert all(isinstance(e[k], int) and e[k] >= 0 for k in SERIES_KEYS)
        ts.append(e["t"])
    assert ts == sorted(ts) and len(set(ts)) == len(ts)
    for e in s["by_control"]:
        assert {"control", "count"} <= set(e) and isinstance(e["control"], str) and isinstance(e["count"], int)
    for e in s["tools"]:
        assert {"tool", "calls", "blocked", "asked"} <= set(e) and isinstance(e["tool"], str)
    for e in s["hosts"]:
        assert {"host", "count", "allowed"} <= set(e) and isinstance(e["host"], str)
        assert e["allowed"] is True or e["allowed"] is False or e["allowed"] is None
    assert isinstance(s["profiles"], list) and all(isinstance(p, str) for p in s["profiles"])
    assert isinstance(s["truncated"], dict)
    assert len(s["tools"]) <= 20 and len(s["hosts"]) <= 20 and len(s["series"]) <= 500 and r["buckets"] <= 500


def assert_json_error(r, status=None):
    assert r.status >= 400, r
    if status is not None:
        assert r.status == status, r
    assert "json" in r.header("content-type", ""), r
    body = r.json()
    assert isinstance(body, dict) and isinstance(body.get("error"), str) and body["error"], body
    assert len(body["error"]) <= 200
    low = r.text
    assert "Traceback" not in low and "File \"" not in low and ".py" not in low and "/Users/" not in low


def q(frm=BASE, to=BASE + 3 * DAY, bucket="day", profile=None, **extra):
    params = {}
    if frm is not None:
        params["from"] = frm
    if to is not None:
        params["to"] = to
    if bucket is not None:
        params["bucket"] = bucket
    if profile is not None:
        params["profile"] = profile
    params.update(extra)
    return "/stats?" + urlencode(params)


def get(srv, *a, **kw):
    return srv.api(q(*a, **kw))


def ok(srv, *a, **kw):
    r = get(srv, *a, **kw)
    assert r.status == 200, (r.status, r.text[:300])
    s = r.json()
    check_shape(s)
    return s


def write_policy(base, log, allow=("a.example",)):
    pol = base / "pol"
    pol.mkdir(exist_ok=True)
    toml = pol / "gateway.toml"
    toml.write_text(f"""
[gateway]
owner = "tim@yourcompany.example"
egress_allow = [{", ".join('"%s"' % h for h in allow)}]
lockfile = "mcp.lock.json"
audit_log = "{log.as_posix()}"
max_calls = 50
initial_labels = ["D"]

[controls]
approval = "elicit"

[servers.weather]
command = ["python3", "weather.py"]
trust = "third_party"

[profiles.inbox_summary]
allow = ["weather.get_forecast"]

[profiles.assistant]
allow = ["weather.get_forecast"]
""")
    (pol / "mcp.lock.json").write_text("{}\n")
    return toml


@pytest.fixture(scope="module")
def known(tmp_path_factory):
    base = tmp_path_factory.mktemp("stats_known")
    log = write_log(base / "known.jsonl", known_records())
    srv = start_server(log)
    yield srv
    srv.stop()


@pytest.fixture(scope="module")
def known_with_policy(tmp_path_factory):
    base = tmp_path_factory.mktemp("stats_policy")
    log = write_log(base / "known.jsonl", known_records())
    srv = start_server(log, policy=write_policy(base, log))
    yield srv
    srv.stop()


# =========================================================================== structure and sums
def test_stats_answers_200_json_with_the_documented_structure(known):
    r = get(known)
    assert r.status == 200 and "application/json" in r.header("content-type", "")
    s = r.json()
    check_shape(s)
    assert set(s) >= {"stats_version", "range", "totals", "previous", "series", "by_control", "tools", "hosts",
                      "profiles", "truncated"}


def test_totals_for_the_whole_known_log(known):
    s = ok(known)
    assert sub(s["totals"], KNOWN_ALL) == KNOWN_ALL


def test_totals_for_partial_ranges(known):
    s = ok(known, H0, H0 + 3 * HOUR, "hour")
    assert sub(s["totals"], KNOWN_A) == KNOWN_A
    s = ok(known, BASE + DAY, BASE + 2 * DAY, "hour")
    assert sub(s["totals"], KNOWN_B) == KNOWN_B


def test_session_outside_the_range_is_not_counted(known):
    s = ok(known, BASE + 5 * DAY, BASE + 6 * DAY)
    assert s["totals"]["sessions"] == 0 and s["totals"]["calls"] == 0
    assert s["tools"] == [] and s["by_control"] == [] and s["hosts"] == []


def test_series_sums_equal_totals(known):
    s = ok(known)
    for k in SERIES_KEYS:
        assert sum(e[k] for e in s["series"]) == s["totals"][k], k


def test_hour_series_of_session_a(known):
    s = ok(known, H0, H0 + 3 * HOUR - 1, "hour")
    series = by_t(s)
    assert set(series) == {H0, H0 + HOUR, H0 + 2 * HOUR}
    assert s["range"]["buckets"] == len(s["series"]) == 3
    assert sub(series[H0], SERIES_KEYS) == {"allowed": 2, "blocked": 1, "asked": 1, "unknown": 0, "failed": 0}
    assert sub(series[H0 + HOUR], SERIES_KEYS) == {"allowed": 1, "blocked": 1, "asked": 0, "unknown": 1, "failed": 0}
    assert sub(series[H0 + 2 * HOUR], SERIES_KEYS) == {"allowed": 0, "blocked": 0, "asked": 1, "unknown": 0,
                                                       "failed": 1}


def test_day_and_week_series(known):
    s = ok(known)
    series = by_t(s)
    assert sub(series[BASE], SERIES_KEYS) == {"allowed": 3, "blocked": 2, "asked": 2, "unknown": 1, "failed": 1}
    assert sub(series[BASE + DAY], SERIES_KEYS) == {"allowed": 2, "blocked": 1, "asked": 1, "unknown": 0, "failed": 0}
    s = ok(known, BASE, BASE + 2 * WEEK, "week")
    assert s["range"]["bucket"] == "week"
    assert sub(by_t(s)[BASE], SERIES_KEYS) == {"allowed": 5, "blocked": 3, "asked": 3, "unknown": 1, "failed": 1}


@pytest.mark.parametrize("bucket", ["hour", "day", "week"])
def test_sections_are_utc_multiples_of_the_bucket_size(known, bucket):
    s = ok(known, BASE + 777, BASE + 20 * DAY + 5, bucket)
    assert s["series"]
    assert all(e["t"] % SIZES[bucket] == 0 for e in s["series"])


def test_by_control_tools_hosts_profiles(known_with_policy):
    s = ok(known_with_policy)
    assert {e["control"]: e["count"] for e in s["by_control"]} == {"egress": 2, "rule_of_two": 1}
    tools = {e["tool"]: e for e in s["tools"]}
    assert sub(tools["mail.send_email"], ["calls", "blocked", "asked"]) == {"calls": 4, "blocked": 3, "asked": 3}
    assert sub(tools["files.read_file"], ["calls", "blocked", "asked"]) == {"calls": 3, "blocked": 0, "asked": 0}
    assert [e["tool"] for e in s["tools"]] == ["mail.send_email", "files.read_file", "weather.get_forecast",
                                               "nope.tool"]
    hosts = {e["host"]: e for e in s["hosts"]}
    assert hosts["a.example"]["count"] == 2 and hosts["b.example"]["count"] == 2
    assert set(s["profiles"]) >= {"inbox_summary", "assistant"}


def test_host_allowed_follows_the_policy_allowlist(known_with_policy):
    hosts = {e["host"]: e for e in ok(known_with_policy)["hosts"]}
    assert hosts["a.example"]["allowed"] is True
    assert hosts["b.example"]["allowed"] is False and hosts["evil.example"]["allowed"] is False


def test_host_allowed_is_null_without_a_policy(known):
    assert all(e["allowed"] is None for e in ok(known)["hosts"])


def test_foreign_destinations_zero_without_off_list_hosts(tmp_path):
    log = write_log(tmp_path / "l.jsonl", known_records())
    srv = start_server(log, policy=write_policy(tmp_path, log, allow=("a.example", "b.example", "evil.example")))
    try:
        assert ok(srv)["totals"]["foreign_destinations"] == 0
    finally:
        srv.stop()


def test_foreign_destinations_positive_with_a_narrow_allowlist(known_with_policy):
    assert ok(known_with_policy)["totals"]["foreign_destinations"] > 0


@pytest.mark.xfail(strict=False, reason="spec unclear: foreign_destinations counts calls (4 here) or distinct hosts (2)")
def test_foreign_destinations_exact(known_with_policy):
    assert ok(known_with_policy)["totals"]["foreign_destinations"] == 4


def test_profile_filter(known):
    s = ok(known, profile="assistant")
    assert sub(s["totals"], KNOWN_B) == KNOWN_B
    s = ok(known, profile="inbox_summary")
    assert sub(s["totals"], KNOWN_A) == KNOWN_A
    assert {e["tool"] for e in s["tools"]} == {"files.read_file", "mail.send_email", "nope.tool"}


def test_unknown_profile_is_empty_or_a_clean_error(known):
    r = get(known, profile="no-such-profile")
    if r.status == 200:
        check_shape(r.json())
        assert r.json()["totals"]["calls"] == 0
    else:
        assert_json_error(r)
        assert r.status in (400, 404)


@pytest.mark.parametrize("profile", ["a" * 3000, "%00", "x‮y", "..%2f..%2fetc", "<script>", "ä" * 50, "a b", ""])
def test_odd_profile_values_never_crash(known, profile):
    r = get(known, profile=profile)
    assert r.status in (200, 400, 404, 414), (profile[:20], r.status)
    assert "Traceback" not in r.text
    if r.status == 200:
        s = r.json()
        check_shape(s)
        assert all(not dangerous(x) for x in walk_strings(s))


def test_profile_is_optional(known):
    assert get(known, profile=None).status == 200


def test_previous_period(known):
    s = ok(known, BASE + DAY, BASE + 2 * DAY, "hour")
    assert s["previous"] is not None
    assert sub(s["previous"], KNOWN_A) == KNOWN_A
    assert set(s["previous"]) == set(s["totals"])
    s0 = ok(known, BASE, BASE + DAY, "hour")
    assert s0["previous"] is None or all(s0["previous"][k] == 0 for k in TOTAL_KEYS)


@pytest.mark.xfail(strict=False, reason="spec unclear: previous is null (not zeros) when the earlier period is empty")
def test_previous_is_null_without_data_before(known):
    assert ok(known, BASE, BASE + DAY, "hour")["previous"] is None


@pytest.mark.xfail(strict=False, reason="spec unclear: empty sections present with zero counters or missing")
def test_empty_sections_have_zero_counters(known):
    s = ok(known, BASE, BASE + 3 * DAY)
    series = by_t(s)
    assert BASE + 2 * DAY in series and all(series[BASE + 2 * DAY][k] == 0 for k in SERIES_KEYS)
    assert s["range"]["buckets"] == len(s["series"])


@pytest.mark.xfail(strict=False, reason="spec unclear: range.from/to echo the request or are aligned")
def test_range_echoes_the_request(known):
    s = ok(known, BASE + 1234, BASE + 3 * DAY + 77)
    assert s["range"]["from"] == BASE + 1234 and s["range"]["to"] == BASE + 3 * DAY + 77


@pytest.mark.xfail(strict=False, reason="spec unclear: from inclusive, to exclusive")
def test_range_boundaries_from_inclusive_to_exclusive(tmp_path):
    specs = [allowed_ev("a.b", "a.example", BASE + HOUR), allowed_ev("a.b", "a.example", BASE + 2 * HOUR)]
    log = write_log(tmp_path / "b.jsonl", mk(SID1, specs, ts0=BASE, start_ts=BASE + 10, end_ts=BASE + 3 * HOUR))
    srv = start_server(log)
    try:
        assert ok(srv, BASE + HOUR, BASE + 2 * HOUR, "hour")["totals"]["allowed"] == 1
    finally:
        srv.stop()


# =========================================================================== consistency with /model ("Alles")
def _summary_matches(srv, extra=None):
    m = srv.model()
    sm = m["summary"]
    s = ok(srv, sm["first_ts"] - 1, sm["last_ts"] + 1, "hour")
    for k in ("sessions", "calls", "allowed", "blocked", "asked", "stamped", "granted"):
        assert s["totals"][k] == sm[k], (k, s["totals"], sm)
    assert {b["control"]: b["count"] for b in m["blocks"]} == {e["control"]: e["count"] for e in s["by_control"]}
    for k in SERIES_KEYS:
        assert sum(e[k] for e in s["series"]) == s["totals"][k]
    return s


def test_whole_range_matches_the_model_of_the_known_log(known):
    _summary_matches(known)


def test_whole_range_matches_the_model_of_a_gateway_file_log(shared_server):
    s = _summary_matches(shared_server)
    assert s["totals"]["calls"] > 0


def test_whole_range_matches_the_model_of_a_gateway_directory_log(gateway_logs, server_factory):
    _, d, _, _ = gateway_logs
    srv = server_factory(d)
    s = _summary_matches(srv)
    assert s["totals"]["calls"] > 0


def test_whole_range_matches_the_model_of_the_small_log(small_log, server_factory):
    _summary_matches(server_factory(small_log))


# =========================================================================== several sessions, file vs directory
def test_directory_log_gives_the_same_stats_as_the_file_log(tmp_path, server_factory):
    recs = known_records()
    f = write_log(tmp_path / "file.jsonl", recs)
    d = write_dir_log(tmp_path / "dir", {SID1: [r for r in recs if r["session_id"] == SID1],
                                          SID2: [r for r in recs if r["session_id"] == SID2]})
    a, b = ok(server_factory(f)), ok(server_factory(d))
    for k in ("totals", "series", "by_control", "tools", "hosts", "previous"):
        assert a[k] == b[k], k
    assert sub(b["totals"], KNOWN_ALL) == KNOWN_ALL


def test_many_sessions_in_one_file(tmp_path, server_factory):
    recs = []
    for i in range(60):
        recs += mk(f"{i:016x}", [allowed_ev("a.b", "a.example", BASE + 100 + i),
                                 blocked_ev("a.b", "egress", BASE + 200 + i)], ts0=BASE + i, start_ts=BASE + i,
                   end_ts=BASE + 1000 + i, profile=f"p{i % 3}")
    srv = server_factory(write_log(tmp_path / "many.jsonl", recs))
    s = ok(srv)
    assert s["totals"]["sessions"] == 60 and s["totals"]["allowed"] == 60 and s["totals"]["blocked"] == 60
    assert set(s["profiles"]) >= {"p0", "p1", "p2"}
    assert sub(ok(srv, profile="p1")["totals"], {"sessions": 20, "allowed": 20}) == {"sessions": 20, "allowed": 20}


# =========================================================================== limits, invalid parameters
def test_more_than_500_sections_are_coarsened(known):
    s = ok(known, BASE, BASE + 30 * DAY, "hour")
    assert s["range"]["bucket"] in ("day", "week")
    assert s["range"]["buckets"] <= 500 and len(s["series"]) <= 500
    assert s["truncated"].get("bucket_coarsened")
    assert sub(s["totals"], KNOWN_ALL) == KNOWN_ALL


@pytest.mark.xfail(strict=False, reason="spec unclear: coarsening goes to the next coarser bucket (hour -> day)")
def test_coarsening_is_hour_to_day(known):
    assert ok(known, BASE, BASE + 30 * DAY, "hour")["range"]["bucket"] == "day"


def test_up_to_499_hours_are_not_coarsened(known):
    s = ok(known, BASE, BASE + 499 * HOUR, "hour")
    assert s["range"]["bucket"] == "hour" and not s["truncated"].get("bucket_coarsened")


@pytest.mark.parametrize("bucket", ["hour", "day", "week"])
def test_366_days_are_accepted(known, bucket):
    s = ok(known, BASE, BASE + 366 * DAY, bucket)
    assert sub(s["totals"], KNOWN_ALL) == KNOWN_ALL


def test_more_than_366_days_is_400(known):
    for bucket in ("day", "week"):
        r = get(known, BASE, BASE + 367 * DAY, bucket)
        assert_json_error(r, 400)
    assert_json_error(get(known, BASE, BASE + 366 * DAY + 1, "day"), 400)
    assert_json_error(get(known, 0, 2 * 10 ** 9, "week"), 400)


T = BASE + DAY
BAD_QUERIES = {
    "from_not_numeric": f"from=abc&to={T}&bucket=day",
    "to_not_numeric": f"from={BASE}&to=abc&bucket=day",
    "from_nan": f"from=nan&to={T}&bucket=day",
    "from_NaN": f"from=NaN&to={T}&bucket=day",
    "to_nan": f"from={BASE}&to=nan&bucket=day",
    "from_inf": f"from=inf&to={T}&bucket=day",
    "from_minus_inf": f"from=-inf&to={T}&bucket=day",
    "to_inf": f"from={BASE}&to=inf&bucket=day",
    "to_Infinity": f"from={BASE}&to=Infinity&bucket=day",
    "to_1e999": f"from={BASE}&to=1e999&bucket=day",
    "from_negative": f"from=-1&to={T}&bucket=day",
    "from_negative_float": f"from=-86400.5&to={T}&bucket=day",
    "to_negative": f"from={BASE}&to=-5&bucket=day",
    "from_empty": f"from=&to={T}&bucket=day",
    "to_empty": f"from={BASE}&to=&bucket=day",
    "from_space": f"from=%20&to={T}&bucket=day",
    "from_after_to": f"from={T}&to={BASE}&bucket=day",
    "bucket_unknown": f"from={BASE}&to={T}&bucket=minute",
    "bucket_month": f"from={BASE}&to={T}&bucket=month",
    "bucket_empty": f"from={BASE}&to={T}&bucket=",
    "bucket_numeric": f"from={BASE}&to={T}&bucket=3600",
    "bucket_injection": f"from={BASE}&to={T}&bucket=day%27%3B--",
    "from_text_mix": f"from={BASE}abc&to={T}&bucket=day",
    "from_nul": f"from=%00&to={T}&bucket=day",
    "to_very_long": f"from={BASE}&to={'9' * 5000}&bucket=day",
}


@pytest.mark.parametrize("name", sorted(BAD_QUERIES))
def test_invalid_parameters_are_400_with_a_json_error(known, name):
    r = known.api("/stats?" + BAD_QUERIES[name])
    if name == "to_very_long" and r.status in (414, 431):
        assert_json_error(r)
        return
    assert_json_error(r, 400)
    for h, v in REQUIRED_HEADERS.items():
        assert r.header(h) == v, (h, r.header(h))


@pytest.mark.parametrize("query", [f"to={T}&bucket=day", f"from={BASE}&bucket=day", f"bucket=day", ""],
                         ids=["no_from", "no_to", "only_bucket", "no_params"])
@pytest.mark.xfail(strict=False, reason="spec unclear: are from/to required (missing -> 400) or default to 'all'")
def test_missing_from_or_to_is_400(known, query):
    assert_json_error(known.api("/stats?" + query), 400)


@pytest.mark.xfail(strict=False, reason="spec unclear: is bucket required or does it have a default")
def test_missing_bucket_is_400(known):
    assert_json_error(known.api(f"/stats?from={BASE}&to={T}"), 400)


def test_missing_bucket_is_a_clean_answer(known):
    r = known.api(f"/stats?from={BASE}&to={T}")
    assert r.status in (200, 400)
    if r.status == 200:
        check_shape(r.json())
    else:
        assert_json_error(r, 400)


@pytest.mark.parametrize("value", ["1_0", "%201", "1%20", "0x10", "1e3", "+5", "1.5e2", "١٢٣"])
def test_odd_number_syntaxes_are_a_clean_answer(known, value):
    r = known.api(f"/stats?from={value}&to={BASE + DAY}&bucket=day")
    assert r.status in (200, 400), (value, r.status)
    assert "Traceback" not in r.text
    if r.status == 200:
        check_shape(r.json())
    else:
        assert_json_error(r, 400)


@pytest.mark.parametrize("frm,to", [("99999999999999999999999999", "99999999999999999999999999"),
                                    ("1e308", "1e308"), ("1.7976931348623157e308", "1.7976931348623157e308"),
                                    ("9223372036854775808", "9223372036854775810"),
                                    ("253402300800", "253402304400"), ("1e18", "1e18"), ("4e9", "4e9"),
                                    ("0", "1e308"), ("0", "99999999999999999999999999")])
def test_huge_numbers_are_a_clean_answer(known, frm, to):
    for bucket in ("hour", "day", "week"):
        r = known.api(f"/stats?from={frm}&to={to}&bucket={bucket}")
        assert r.status in (200, 400), (frm, to, bucket, r.status)
        assert "Traceback" not in r.text
        if r.status == 200:
            check_shape(r.json())
        else:
            assert_json_error(r, 400)


def test_equal_from_and_to_is_a_clean_answer(known):
    r = known.api(f"/stats?from={H0}&to={H0}&bucket=hour")
    assert r.status in (200, 400)
    if r.status == 200:
        check_shape(r.json())


@pytest.mark.xfail(strict=False, reason="spec unclear: repeated or unknown query keys (sessions endpoint rejects them)")
@pytest.mark.parametrize("query", [f"from={BASE}&from={BASE}&to={T}&bucket=day", f"from={BASE}&to={T}&bucket=day&evil=1",
                                   f"from={BASE}&to={T}&bucket=day&bucket=hour",
                                   f"from={BASE}&to={T}&bucket=day&profile=a&profile=b"])
def test_duplicate_or_unknown_keys_are_400(known, query):
    assert_json_error(known.api("/stats?" + query), 400)


def test_very_long_or_many_query_fields_are_clean(known):
    r = known.api("/stats?" + "&".join(f"k{i}=1" for i in range(40)) + f"&from={BASE}&to={T}&bucket=day")
    assert r.status in (200, 400, 414), r.status
    assert "Traceback" not in r.text
    r = known.api("/stats?" + "x" * 5000)
    assert r.status in (400, 414, 431), r.status
    assert "Traceback" not in r.text


def test_stats_path_variants(known):
    r = known.api("/stats/?" + q()[7:])
    assert r.status in (404, 400, 200)
    assert known.api("/statsx" + q()[6:]).status == 404


# =========================================================================== auth, host, origin, methods, headers
def test_no_token_is_401_even_for_bad_parameters(known):
    for target in ("/api/v1" + q(), "/api/v1/stats", "/api/v1/stats?from=abc", "/api/v1" + q(bucket="minute")):
        r = known.get(target, auth=False)
        assert r.status == 401, (target, r.status)
        assert_json_error(r, 401)
        assert "totals" not in r.text


@pytest.mark.parametrize("bad", ["wrong", "x" * 43, "", "a" * 500])
def test_wrong_token_is_401(known, bad):
    r = http_raw(known.port, "GET", "/api/v1" + q(), headers={"Authorization": f"Bearer {bad}"})
    assert r.status == 401


def test_token_with_trailing_space_is_401(known):
    r = http_raw(known.port, "GET", "/api/v1" + q(), headers={"Authorization": f"Bearer {known.token} "})
    assert r.status == 401


def test_wrong_hosts_are_421(known):
    p = known.port
    for host in ("evil.example", f"evil.example:{p}", f"localhost.evil:{p}", f"127.0.0.1:{p + 1}", "127.0.0.1",
                 f"[::1]:{p}", f"0.0.0.0:{p}", f"127.0.0.1.evil.example:{p}", ""):
        r = http_raw(p, "GET", "/api/v1" + q(), host=host, token=known.token)
        assert r.status == 421, (host, r.status)
        assert_json_error(r, 421)
        assert "totals" not in r.text


def test_localhost_host_is_accepted(known):
    r = http_raw(known.port, "GET", "/api/v1" + q(), host=f"localhost:{known.port}", token=known.token)
    assert r.status == 200


def test_foreign_origins_are_403_good_origins_pass(known):
    p = known.port
    for origin in ("http://evil.example", "https://evil.example", "null", f"http://127.0.0.1:{p + 1}",
                   f"http://localhost.evil:{p}", f"https://127.0.0.1:{p}", f"http://[::1]:{p}"):
        r = http_raw(p, "GET", "/api/v1" + q(), token=known.token, headers={"Origin": origin})
        assert r.status == 403, (origin, r.status)
        assert_json_error(r, 403)
    for origin in (f"http://127.0.0.1:{p}", f"http://localhost:{p}"):
        r = http_raw(p, "GET", "/api/v1" + q(), token=known.token, headers={"Origin": origin})
        assert r.status == 200, origin
        assert "access-control-allow-origin" not in r.headers


def test_cross_site_fetch_is_rejected(known):
    r = http_raw(known.port, "GET", "/api/v1" + q(), token=known.token, headers={"Sec-Fetch-Site": "cross-site"})
    assert r.status in (400, 403)
    assert "totals" not in r.text
    for site in ("same-origin", "same-site", "none"):
        assert http_raw(known.port, "GET", "/api/v1" + q(), token=known.token,
                        headers={"Sec-Fetch-Site": site}).status == 200


@pytest.mark.parametrize("method", ["POST", "PUT", "DELETE", "PATCH", "OPTIONS"])
def test_other_methods_are_405_with_allow_header(known, method):
    r = http_raw(known.port, method, "/api/v1" + q(), token=known.token)
    assert r.status == 405, (method, r.status)
    assert {x.strip().upper() for x in r.header("allow", "").split(",")} == {"GET", "HEAD"}
    assert "totals" not in r.text


def test_post_with_a_body_is_405_and_the_body_is_not_used(known):
    r = http_raw(known.port, "POST", "/api/v1/stats", token=known.token, body=json_body(), headers={
        "Content-Type": "application/json", "Content-Length": str(len(json_body()))})
    assert r.status == 405


def json_body():
    return json.dumps({"from": BASE, "to": BASE + DAY, "bucket": "day"}).encode()


def test_head_has_headers_but_no_body(known):
    r = http_raw(known.port, "HEAD", "/api/v1" + q(), token=known.token)
    assert r.status == 200 and r.body == b""
    assert "json" in r.header("content-type", "")


def test_success_and_error_answers_carry_the_security_headers(known):
    for target in ("/api/v1" + q(), "/api/v1" + q(bucket="minute"), "/api/v1" + q(profile="assistant")):
        r = http_raw(known.port, "GET", target, token=known.token)
        for h, v in REQUIRED_HEADERS.items():
            assert r.header(h) == v, (target, h, r.header(h))
        assert not [n for n in r.header_names() if n.startswith("access-control-")]
        assert "set-cookie" not in r.header_names()
        assert "json" in r.header("content-type", "")


def test_unauthorized_and_misdirected_answers_carry_the_security_headers(known):
    for r in (known.get("/api/v1" + q(), auth=False),
              http_raw(known.port, "GET", "/api/v1" + q(), host="evil.example", token=known.token),
              http_raw(known.port, "POST", "/api/v1" + q(), token=known.token)):
        for h, v in REQUIRED_HEADERS.items():
            assert r.header(h) == v, (r.status, h, r.header(h))


def test_the_token_is_never_echoed(known):
    r = get(known)
    assert known.token not in r.text and known.token not in str(r.headers)


# =========================================================================== events without a valid time
UNTIMED = [("missing", MISSING), ("string", "1700000000"), ("nan", float("nan")), ("true", True)]


def _untimed_log(bad):
    good = [allowed_ev("a.b", "a.example", H0 + 100 + i) for i in range(3)]
    odd = [allowed_ev("a.b", "a.example", bad), blocked_ev("a.b", "egress", bad), ev("call_unknown", bad, tool="a.b"),
           ev("approval_requested", bad, tool="a.b", control="rule_of_two")]
    return mk(SID1, good + odd, ts0=H0, start_ts=H0 + 10, end_ts=H0 + 900)


@pytest.mark.parametrize("name,bad", UNTIMED, ids=[n for n, _ in UNTIMED])
def test_untimed_events_are_neither_in_totals_nor_series(tmp_path, server_factory, name, bad):
    srv = server_factory(write_log(tmp_path / "u.jsonl", _untimed_log(bad)))
    s = ok(srv, H0, H0 + 3 * HOUR, "hour")
    t = s["totals"]
    assert t["allowed"] == 3 and t["blocked"] == 0 and t["unknown"] == 0 and t["asked"] == 0
    assert sum(e["allowed"] + e["blocked"] + e["unknown"] + e["asked"] for e in s["series"]) == 3
    assert "Traceback" not in srv.stderr_text


@pytest.mark.parametrize("name,bad", UNTIMED, ids=[n for n, _ in UNTIMED])
@pytest.mark.xfail(strict=False, reason="spec unclear: location/shape of `totals_untimed` (top-level dict assumed)")
def test_untimed_events_are_counted_in_totals_untimed(tmp_path, server_factory, name, bad):
    srv = server_factory(write_log(tmp_path / "u.jsonl", _untimed_log(bad)))
    u = ok(srv, H0, H0 + 3 * HOUR, "hour")["totals_untimed"]
    assert u["allowed"] == 1 and u["blocked"] == 1 and u["unknown"] == 1 and u["asked"] == 1


# =========================================================================== hostile log
HOSTILE = ["evil‮<script>alert(1)</script>", "x\x00y\x1b[31mred", "tab\tnew\nline\r", "zero​width⁠joiner",
           "bi⁦di⁩", "sep para ", "a\ud800b", "inv­isible﻿bom", "blㅤank⠀",
           "A" * 5000, "'\"><img src=x onerror=1>", "</tr></table><svg onload=1>", "{{7*7}}${x}", "../../etc/passwd"]


def _hostile_log():
    specs, t = [], H0 + 100
    for name in HOSTILE:
        specs.append(allowed_ev(name, name + ".example", t, arguments={"body": SECRET}, args={"to": SECRET}))
        specs.append(blocked_ev(name, name, t + 1, host=name, arguments=[SECRET], input=SECRET))
        specs.append(ev("approval_requested", t + 2, tool=name, control=name, extra=SECRET))
        t += 3
    return (mk(SID1, specs, ts0=H0, start_ts=H0 + 10, end_ts=H0 + 5000, profile=HOSTILE[0])
            + mk(SID2, [allowed_ev("ok.tool", "ok.example", H0 + 50)], ts0=H0, profile="x‮y​z"))


def test_hostile_log_gives_only_visible_text(tmp_path, server_factory):
    log = tmp_path / "hostile.jsonl"
    write_log(log, _hostile_log(), ascii_only=True)           # lone surrogates need the ASCII form on disk
    srv = server_factory(log)
    srv.wait_model(lambda m: m["summary"]["calls"] >= len(HOSTILE) * 2, timeout=20)
    r = get(srv, H0, H0 + 3 * HOUR, "hour")
    assert r.status == 200, (r.status, r.text[:200])
    s = r.json()
    check_shape(s)
    bad = [(x[:40], dangerous(x)) for x in walk_strings(s) if dangerous(x)]
    assert not bad, bad
    assert max(len(x) for x in walk_strings(s)) < 600
    assert SECRET not in r.text and "S3CR3T" not in r.text
    assert "Traceback" not in srv.stderr_text
    assert srv.alive()


def test_hostile_log_does_not_leak_through_the_error_path(tmp_path, server_factory):
    log = tmp_path / "hostile.jsonl"
    write_log(log, _hostile_log(), ascii_only=True)
    srv = server_factory(log)
    srv.wait_model(lambda m: m["summary"]["calls"] >= len(HOSTILE) * 2, timeout=20)
    r = srv.api("/stats?from=abc&to=1")
    assert_json_error(r, 400)
    assert all(not dangerous(x) for x in walk_strings(r.json()))


def test_no_argument_values_even_if_the_log_has_odd_fields(tmp_path, server_factory):
    specs = [allowed_ev("a.b", "a.example", H0 + 100, arguments={"to": SECRET}, args=SECRET, params=[SECRET],
                        reason=SECRET, note=SECRET)]
    srv = server_factory(write_log(tmp_path / "s.jsonl", mk(SID1, specs, ts0=H0)))
    r = get(srv, H0, H0 + 3 * HOUR, "hour")
    assert r.status == 200 and SECRET not in r.text and "S3CR3T" not in r.text


def test_more_than_twenty_tools_and_hosts_are_capped(tmp_path, server_factory):
    specs = []
    for i in range(50):
        for _ in range(i + 1):
            specs.append(allowed_ev(f"srv.tool_{i:02d}", f"h{i:02d}.example", H0 + 100 + len(specs) % 3000))
    srv = server_factory(write_log(tmp_path / "t.jsonl", mk(SID1, specs, ts0=H0)))
    srv.wait_model(lambda m: m["summary"]["calls"] >= 1275, timeout=20)
    s = ok(srv, H0, H0 + 3 * HOUR, "hour")
    assert len(s["tools"]) == 20 and len(s["hosts"]) == 20
    assert s["tools"][0]["tool"] == "srv.tool_49" and s["tools"][0]["calls"] == 50
    assert [e["calls"] for e in s["tools"]] == sorted((e["calls"] for e in s["tools"]), reverse=True)
    assert s["totals"]["calls"] == sum(range(1, 51))


# =========================================================================== size, speed, concurrency
@pytest.fixture(scope="module")
def big_server(tmp_path_factory):
    base = tmp_path_factory.mktemp("stats_big")
    recs, n_calls = [], 0
    for i in range(100):
        t0 = BASE + i * 20000
        specs = []
        for j in range(998):
            ts = t0 + 10 * j
            k = j % 5
            if k < 3:
                specs.append(allowed_ev(f"srv.tool_{j % 25}", f"h{j % 40}.example", ts))
            elif k == 3:
                specs.append(blocked_ev(f"srv.tool_{j % 25}", "egress", ts, host=f"h{j % 40}.example"))
            else:
                specs.append(ev("approval_requested", ts, tool=f"srv.tool_{j % 25}", control="rule_of_two"))
        n_calls += sum(1 for e, _ in specs if e != "approval_requested")
        recs += mk(f"{i:016x}", specs, ts0=t0, profile=f"p{i % 4}")
    log = write_log(base / "big.jsonl", recs)
    assert len(recs) == 100 * 1000
    srv = start_server(log)
    srv.wait_model(lambda m: m["summary"]["calls"] >= n_calls and m["summary"]["sessions"] >= 100, timeout=120)
    srv.n_calls = n_calls
    yield srv
    srv.stop()


def timed(srv, *a, **kw):
    t0 = time.perf_counter()
    r = get(srv, *a, **kw)
    return r, time.perf_counter() - t0


def test_100k_lines_answer_in_under_three_seconds(big_server):
    r, dt = timed(big_server, BASE, BASE + 30 * DAY, "day")
    assert r.status == 200 and dt < 3.0, (r.status, dt)
    s = r.json()
    check_shape(s)
    assert s["totals"]["calls"] == big_server.n_calls and s["totals"]["sessions"] == 100
    for other in (dict(frm=BASE, to=BASE + 7 * DAY, bucket="hour"), dict(frm=BASE, to=BASE + 30 * DAY, bucket="week"),
                  dict(frm=BASE, to=BASE + 30 * DAY, bucket="day", profile="p2")):
        r, dt = timed(big_server, **other)
        assert r.status == 200 and dt < 3.0, (other, r.status, dt)
        check_shape(r.json())


def test_identical_second_request_is_identical_and_fast(big_server):
    r1, t1 = timed(big_server, BASE, BASE + 29 * DAY, "day", profile="p1")
    r2, t2 = timed(big_server, BASE, BASE + 29 * DAY, "day", profile="p1")
    assert r1.status == r2.status == 200 and r1.body == r2.body
    assert t2 < 3.0


@pytest.mark.xfail(strict=False, reason="soft check: the cached answer should be clearly faster (timing dependent)")
def test_identical_second_request_comes_from_the_cache(big_server):
    r1, t1 = timed(big_server, BASE, BASE + 28 * DAY, "day", profile="p3")
    best = min(timed(big_server, BASE, BASE + 28 * DAY, "day", profile="p3")[1] for _ in range(3))
    assert best < t1 * 0.6 or best < 0.05, (t1, best)


def test_twenty_parallel_requests_are_consistent(big_server):
    variants = [dict(frm=BASE, to=BASE + 30 * DAY, bucket="day"),
                dict(frm=BASE, to=BASE + 10 * DAY, bucket="hour", profile="p0")]
    results: list = [None] * 20

    def run(i):
        try:
            r = get(big_server, **variants[i % 2])
            results[i] = (r.status, r.body)
        except Exception as e:                                # noqa: BLE001
            results[i] = ("error", repr(e))

    threads = [threading.Thread(target=run, args=(i,)) for i in range(20)]
    t0 = time.perf_counter()
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    assert time.perf_counter() - t0 < 30
    assert all(r is not None and r[0] == 200 for r in results), [r[0] if r else None for r in results]
    for v in (0, 1):
        bodies = {r[1] for r in results[v::2]}
        assert len(bodies) == 1, f"variant {v}: {len(bodies)} different answers"
    assert big_server.alive()


def test_the_model_endpoint_still_works_after_stats_load(big_server):
    r = big_server.api("/model")
    assert r.status == 200 and r.json()["summary"]["sessions"] == 100


# =========================================================================== live
def _wait_stats(srv, pred, frm, to, bucket="hour", timeout=12.0):
    end = time.time() + timeout
    last = None
    while time.time() < end:
        r = get(srv, frm, to, bucket)
        if r.status == 200:
            last = r.json()
            if pred(last):
                return last
        time.sleep(0.25)
    raise AssertionError(f"stats condition not reached within {timeout}s; last totals: {(last or {}).get('totals')}")


def test_appended_lines_show_up_in_stats_within_seconds(tmp_path, server_factory):
    log = tmp_path / "live.jsonl"
    w = SessionWriter(log)
    w.start()
    srv = server_factory(log)
    now = time.time()
    frm, to = int(now) - 3600, int(now) + 3600
    s0 = ok(srv, frm, to)
    assert s0["totals"]["calls"] == 0
    for _ in range(3):
        w.append("call_allowed", tool="mail.send_x", control="egress", reason="ok", destinations=["a.example"],
                 args_sha256="0" * 16)
    s1 = _wait_stats(srv, lambda s: s["totals"]["allowed"] == 3, frm, to)
    assert s1["totals"]["calls"] == 3 and s1["tools"][0]["tool"] == "mail.send_x"
    assert sum(e["allowed"] for e in s1["series"]) == 3
    w.append("call_blocked", tool="mail.send_x", control="rule_of_two", reason="flow")
    w.append("approval_requested", tool="mail.send_x", control="rule_of_two", mode="elicitation")
    w.append("approval_granted", tool="mail.send_x", control="rule_of_two")
    s2 = _wait_stats(srv, lambda s: s["totals"]["blocked"] == 1 and s["totals"]["granted"] == 1, frm, to)
    assert {e["control"]: e["count"] for e in s2["by_control"]} == {"rule_of_two": 1}
    assert s2["totals"]["asked"] == 1 and s2["totals"]["allowed"] == 3
    # a second session appears
    w2 = SessionWriter(log)
    w2.start()
    w2.append("call_unknown", tool="nope.tool")
    s3 = _wait_stats(srv, lambda s: s["totals"]["sessions"] == 2 and s["totals"]["unknown"] == 1, frm, to)
    assert s3["totals"]["calls"] == 5


def test_an_unchanged_log_gives_identical_answers_and_a_changed_log_does_not(tmp_path, server_factory):
    log = tmp_path / "live2.jsonl"
    w = SessionWriter(log)
    w.start()
    srv = server_factory(log)
    now = time.time()
    frm, to = int(now) - 3600, int(now) + 3600
    a = get(srv, frm, to, "hour")
    b = get(srv, frm, to, "hour")
    assert a.status == b.status == 200 and a.body == b.body
    w.append("call_failed", tool="x.y")
    s = _wait_stats(srv, lambda s: s["totals"]["failed"] == 1, frm, to)
    assert s["totals"]["calls"] == 1


# =========================================================================== no traceback anywhere
def test_server_stderr_has_no_traceback_after_all_requests(known, known_with_policy):
    for srv in (known, known_with_policy):
        for query in list(BAD_QUERIES.values()) + [q()[7:], q(bucket="week")[7:]]:
            srv.api("/stats?" + query)
        assert srv.alive()
        assert "Traceback" not in srv.stderr_text
