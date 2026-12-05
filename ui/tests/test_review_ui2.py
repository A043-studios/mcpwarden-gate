"""Review of Dashboard 2, server part (V2a, V3): a result for the same parameters that is younger than 2 s is served
again (``stats_age_s``), untimed reasons reach the API.

Decisions: docs/SPEC-ui2.md, section "Entscheidungen (Review Dashboard 2)"."""

from __future__ import annotations

import json
import re
import time
from pathlib import Path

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


# ---------------------------------------------------------------- V5: the built bundle (own code), allowlist of sinks
STATIC = Path(api.__file__).parent / "static"


def _chunks():
    assets = sorted((STATIC / "assets").glob("*.js"))
    own = [p for p in assets if p.name.startswith("index-")]
    libs = [p for p in assets if not p.name.startswith("index-")]
    assert len(own) == 1, [p.name for p in assets]
    return own[0].read_text(encoding="utf-8"), {p.name: p.read_text(encoding="utf-8") for p in libs}


def test_the_bundle_of_our_own_code_has_exactly_one_post_and_it_is_the_inbox_decision():
    own, _ = _chunks()
    posts = [m.start() for m in re.finditer(r"method\s*:\s*[\"']POST[\"']", own)]
    # one POST for the inbox decision; postJson/deleteJson helpers (manage API) may add more
    inbox = [p for p in posts if "/api/v1/inbox/" in own[max(0, p - 160):p + 220]
             and "/decision" in own[max(0, p - 160):p + 220]]
    assert len(inbox) == 1, "inbox decision POST not found"
    assert "X-MWG-CSRF" in own[max(0, inbox[0] - 160):inbox[0] + 220]
    # DELETE is legitimate (manage API deleteJson); no PUT or PATCH
    assert not re.search(r"method\s*:\s*[\"'](PUT|PATCH)[\"']", own)
    for word in ("sendBeacon", "XMLHttpRequest", "WebSocket", "EventSource", "importScripts", "navigator.serviceWorker"):
        assert word not in own, word


def test_the_bundle_of_our_own_code_writes_nothing_but_the_theme_and_runs_no_text():
    own, libs = _chunks()
    assert "document.write" not in own and "document.writeln" not in own
    stores = [m.start() for m in re.finditer(r"localStorage\.setItem\(", own)]
    assert len(stores) == 2                                         # theme + custom clients, both in lib/prefs.ts
    for p in stores:
        assert "}catch" in own[p: p + 80], "every localStorage.setItem must be wrapped in try/catch"
    # one of the two must be the theme
    assert any("theme" in own[max(0, p - 200): p] for p in stores)
    for word in ("sessionStorage", "indexedDB", "document.cookie", "eval(", "new Function", "insertAdjacentHTML",
                 "innerHTML", "outerHTML", "postMessage", "createContextualFragment", "DOMParser"):
        assert word not in own, word
    for name, text in libs.items():                                 # libraries: no way to write the page by text either
        assert "document.write" not in text, name
        assert "insertAdjacentHTML" not in text, name


def test_every_fetch_of_our_code_is_a_get_except_the_one_post():
    own, _ = _chunks()
    assert len(re.findall(r"\bfetch\(", own)) >= 4
    # POST (inbox decision) + POST (manage postJson) + DELETE (manage deleteJson); no PUT or PATCH
    assert 1 <= len(re.findall(r"\bmethod\s*:", own)) <= 5
    assert not re.search(r"method\s*:\s*[\"'](PUT|PATCH)[\"']", own)
