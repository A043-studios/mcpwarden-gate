"""Review of Dashboard 2, server part (V2a, V3): a result for the same parameters that is younger than 2 s is served
again (``stats_age_s``), untimed reasons reach the API.

Decisions: docs/SPEC-ui2.md, section "Entscheidungen (Review Dashboard 2)"."""

from __future__ import annotations

import json
import time

from mcpwarden_ui import api

SID = "a" * 16
T0 = time.time() - 3600


def row(seq, event, ts, **kw):
    r = {"v": 2, "session_id": SID, "seq": seq, "ts": ts, "event": event}
    r.update(kw)
    return r


def write(path, recs, mode="w"):
    with open(path, mode) as fh:
        fh.write("".join(json.dumps(r) + "\n" for r in recs))


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def make(tmp_path):
    log = tmp_path / "audit.jsonl"
    write(log, [row(0, "call_allowed", T0, tool="t")])
    hub = api.Hub(log)
    hub.start()
    hub.close()
    hub.clock = Clock()
    return log, hub


def get(hub, query=""):
    return json.loads(api.route(hub, b"{}", "/api/v1/stats", query))


def test_a_growing_log_does_not_make_every_request_a_computation(tmp_path):
    log, hub = make(tmp_path)
    first = get(hub, "bucket=hour")
    assert first["stats_age_s"] == 0 and hub.stats_builds == 1
    for i in range(1, 6):                                        # one new row per "second" of an ongoing log
        write(log, [row(i, "call_allowed", T0 + i, tool="t")], "a")
        hub.tail.poll()
        hub.clock.t += 0.3
        again = get(hub, "bucket=hour")
        assert again["totals"]["allowed"] == 1                   # the answer of 1.5 s ago
        assert 0 < again["stats_age_s"] < 2
    assert hub.stats_builds == 1


def test_an_answer_older_than_two_seconds_is_computed_again(tmp_path):
    log, hub = make(tmp_path)
    get(hub)
    write(log, [row(1, "call_allowed", T0 + 1, tool="t")], "a")
    hub.tail.poll()
    hub.clock.t += 2.5
    body = get(hub)
    assert body["totals"]["allowed"] == 2 and body["stats_age_s"] == 0 and hub.stats_builds == 2


def test_other_parameters_are_not_served_from_the_answer_of_others(tmp_path):
    log, hub = make(tmp_path)
    get(hub, "bucket=hour")
    write(log, [row(1, "call_allowed", T0 + 1, tool="t")], "a")
    hub.tail.poll()
    assert get(hub, "bucket=day")["totals"]["allowed"] == 2 and hub.stats_builds == 2


def test_an_unchanged_log_is_always_age_zero(tmp_path):
    log, hub = make(tmp_path)
    get(hub)
    hub.clock.t += 60
    assert get(hub)["stats_age_s"] == 0 and hub.stats_builds == 1


def test_age_is_a_top_level_field_and_not_in_range(tmp_path):
    log, hub = make(tmp_path)
    body = get(hub)
    assert "stats_age_s" in body and "stale" not in body["range"] and "stats_age_s" not in body["range"]


def test_untimed_reasons_reach_the_api(tmp_path):
    log, hub = make(tmp_path)
    write(log, [row(1, "call_allowed", 5.0, tool="t"), row(2, "call_allowed", None, tool="t")], "a")
    hub.tail.poll()
    hub.stats_max_age = 0
    body = get(hub)
    assert body["untimed_reasons"] == {"missing": 1, "invalid": 0, "implausible": 1}
    assert body["totals_untimed"]["calls"] == 2
