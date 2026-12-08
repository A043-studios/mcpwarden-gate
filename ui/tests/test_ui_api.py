"""API contracts of `mcpwarden-ui` (docs/SPEC-ui.md B3 and the model structure of A3): status codes, JSON shape,
error format, paging, sid validation, policy masking, no argument values anywhere.

The implementation was not read. Where the spec leaves a shape open the assertion is loose or xfail.
"""

from __future__ import annotations

import json
import time

import pytest

from conftest import SECRET_ARG
from uihelpers import (SID1, SID2, SID3, SECRET, allowed, blocked, dangerous, ev_row, http_raw, rows, start_server,
                       walk_strings, write_dir_log, write_log, SessionWriter)

GROUPS = {"session", "call", "decision", "approval", "result", "egress", "quarantine", "server", "limit", "other"}
SESSION_KEYS = {"sid", "anchor", "file", "state", "start_ts", "end_ts", "profile", "policy_sha256", "lock_sha256",
                "gateway_version", "events", "calls", "blocked", "asked", "stamped", "granted", "labels_end",
                "rule_of_two_seq", "strip"}
SUMMARY_KEYS = {"sessions", "sessions_unvouched", "calls", "allowed", "blocked", "asked", "stamped", "granted",
                "first_ts", "last_ts"}
EVENT_KEYS = {"seq", "anchor", "ts", "rel_ms", "kind", "group", "label", "tool", "outcome", "control", "reason",
              "labels", "labels_before", "mode"}


def err(r, status):
    assert r.status == status, r
    assert "json" in r.header("content-type", ""), r
    body = r.json()
    assert set(body) == {"error"} or "error" in body
    assert isinstance(body["error"], str) and 0 < len(body["error"]) <= 200
    assert "Traceback" not in r.text and ".py" not in r.text and "/Users/" not in r.text and "/tmp" not in r.text


# =========================================================================== a known log
@pytest.fixture(scope="module")
def known(tmp_path_factory):
    base = tmp_path_factory.mktemp("known")
    now = time.time()
    a = rows(SID1, [
        allowed(0, labels=["D"], before=["D"]),
        allowed(1, labels=["D", "U"], before=["D"], host="attacker.example"),
        blocked(labels=["D", "U"], before=["D", "U"], host="attacker.example"),
        blocked(control="rule_of_two", tool="mail.delete_emails", reason="rule of two: U and D together",
                labels=["D", "U"], before=["D", "U"]),
        ev_row("call_unknown", tool="nope.tool", labels=["D", "U"], before=["D", "U"]),
        ev_row("server_quarantined", server="weather", reason="start command changed"),
        ev_row("tool_quarantined", server="weather", tool="get_forecast", reason="definition changed"),
    ], ts0=now - 100)
    b = rows(SID2, [
        allowed(2, host="yourcompany.example"),
        ev_row("approval_requested", tool="mail.send_email", control="rule_of_two", mode="elicitation"),
        ev_row("approval_granted", tool="mail.send_email", control="rule_of_two", mode="elicitation"),
        ev_row("approval_stamped", tool="mail.send_email", control="rule_of_two", mode="stamp"),
    ], ts0=now - 50, profile="assistant", end=False)
    log = write_log(base / "known.jsonl", a + b)
    srv = start_server(log)
    yield srv, log
    srv.stop()


@pytest.fixture(scope="module")
def policy_server(tmp_path_factory, known):
    _, log = known
    base = tmp_path_factory.mktemp("policy")
    pol = base / "pol"
    pol.mkdir()
    toml = pol / "gateway.toml"
    toml.write_text(f"""
[gateway]
owner = "tim@yourcompany.example"
egress_allow = ["yourcompany.example", "docs.example.org"]
lockfile = "mcp.lock.json"
audit_log = "{log.as_posix()}"
max_calls = 50
initial_labels = ["D"]

[controls]
approval = "elicit"

[servers.mail]
command = ["node", "mail-server.js", "--api-key", "SECRETARG1xyz", "--password=SECRETARG2xyz",
           "https://admin:SECRETARG3xyz@mail.example.com/mcp", "ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]
trust = "internal"
env = {{ MAIL_API_KEY = "SECRETENV1xyz", DB_URL = "postgres://u:SECRETENV2xyz@db/x" }}
env_passthrough = ["WORKSPACE"]

[servers.mail.tools.read_inbox]
labels = ["U", "D"]
effect = "none"

[servers.mail.tools.send_email]
effect = "communication"
recipient_args = ["to", "cc"]
owner_reply_ok = true

[servers.weather]
command = ["python3", "weather.py"]
trust = "third_party"

[profiles.inbox_summary]
allow = ["mail.read_inbox", "mail.send_email"]

[profiles.assistant]
allow = ["mail.read_inbox", "weather.get_forecast"]
""")
    (pol / "mcp.lock.json").write_text("{}\n")
    srv = start_server(log, policy=toml)
    yield srv, pol, log
    srv.stop()


SECRETS_IN_POLICY = ["SECRETARG1xyz", "SECRETARG2xyz", "SECRETARG3xyz", "ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                     "SECRETENV1xyz", "SECRETENV2xyz"]


# =========================================================================== health
def test_health_shape(known):
    srv, _ = known
    r = srv.api("/health")
    assert r.status == 200 and r.header("content-type", "").startswith("application/json")
    body = r.json()
    assert body["ok"] is True and body["model_version"] == 1
    assert isinstance(body["version"], str) and body["version"]
    assert {"ok", "model_version", "version", "read_errors"} <= set(body)      # read_errors: review 4b, A14a; config_editable: config edit UI
    assert body["read_errors"] == 0


def test_health_ignores_query_string(known):
    srv, _ = known
    assert srv.get("/api/v1/health?foo=bar").status == 200


def test_unknown_api_paths_are_404_json(known):
    srv, _ = known
    for p in ("/api/v1/nope", "/api/v1/", "/api/v1/model/extra", "/api/v1/health/x", "/api/v2/health", "/api/health",
              "/api/v1/sessions", "/api/v1/sessions/", "/api/v1/policy/x", "/api/v1/stream/x"):
        r = srv.get(p)
        assert r.status == 404, (p, r.status)
        err(r, 404)


# =========================================================================== model
def test_model_overview_shape(known):
    srv, _ = known
    r = srv.api("/model")
    assert r.status == 200 and r.header("content-type", "").startswith("application/json")
    m = r.json()
    assert m["model_version"] == 1
    assert "events" not in m, "the overview must not carry the events"
    for key in ("origin", "chain", "summary", "sessions", "blocks", "egress", "approvals", "quarantine"):
        assert key in m, key
    assert SUMMARY_KEYS <= set(m["summary"])
    assert {"ok", "ordered", "unparsable", "has_v1", "policy_hashes"} <= set(m["chain"])
    for s in m["sessions"]:
        assert SESSION_KEYS <= set(s), SESSION_KEYS - set(s)
        assert {"known", "segments", "truncated"} <= set(s["strip"])
    assert m["origin"]["kind"] in ("file", "directory")


def test_model_is_much_smaller_than_the_event_lists(known):
    srv, _ = known
    assert len(srv.api("/model").body) < 5 * 1024 * 1024


def test_model_values_for_the_known_log(known):
    srv, _ = known
    m = srv.model()
    s = m["summary"]
    assert s["sessions"] == 2 and s["sessions_unvouched"] == 0
    assert s["allowed"] == 3 and s["blocked"] == 2 and s["calls"] == 6
    assert s["asked"] == 1 and s["granted"] == 1 and s["stamped"] == 1
    # the second session has no session_end: that is the warning `unterminated` (correct), never a problem
    ordered = m["chain"]["ordered"]
    assert m["chain"]["ok"] is True and m["chain"]["unparsable"] == 0
    assert [f for f in ordered if f["severity"] == "problem"] == []
    assert [f["code"] for f in ordered] == ["unterminated"] and ordered[0]["severity"] == "warning"
    by = {x["sid"]: x for x in m["sessions"]}
    assert set(by) == {SID1, SID2}
    a, b = by[SID1], by[SID2]
    assert a["state"] == "ended" and b["state"] == "open"
    assert a["profile"] == "inbox_summary" and b["profile"] == "assistant"
    assert a["anchor"] == f"s-{SID1}" and b["anchor"] == f"s-{SID2}"
    assert a["calls"] == 5 and a["blocked"] == 2 and a["asked"] == 0
    assert b["asked"] == 1 and b["granted"] == 1 and b["stamped"] == 1
    assert a["labels_end"] == ["D", "U"]
    assert a["events"] == 9 and b["events"] == 5


def test_sessions_are_ordered_by_start(known):
    srv, _ = known
    starts = [s["start_ts"] for s in srv.model()["sessions"]]
    assert starts == sorted(starts) or starts == sorted(starts, reverse=True)


def test_blocks_section(known):
    srv, _ = known
    blocks = {b["control"]: b for b in srv.model()["blocks"]}
    assert set(blocks) == {"egress", "rule_of_two"}
    e = blocks["egress"]
    assert e["count"] == 1 and "mail.send_email" in e["tools"]
    assert {"text": "recipient not allowed", "count": 1} == {k: e["reasons"][0][k] for k in ("text", "count")}
    assert blocks["rule_of_two"]["count"] == 1 and "mail.delete_emails" in blocks["rule_of_two"]["tools"]


def test_egress_section_without_policy_has_unknown_allowlist_state(known):
    srv, _ = known
    eg = {e["host"]: e for e in srv.model()["egress"]}
    assert set(eg) == {"yourcompany.example", "attacker.example"}
    assert eg["yourcompany.example"]["count"] == 2
    assert eg["attacker.example"]["count"] >= 2
    assert eg["yourcompany.example"]["first"] == {"sid": SID1, "seq": 1}
    for e in eg.values():
        assert e["allowed"] is None, "without --policy the allowlist comparison must say unknown (null)"


def test_approvals_section(known):
    srv, _ = known
    rows_ = {a["control"]: a for a in srv.model()["approvals"]}
    a = rows_["rule_of_two"]
    assert a["asked"] == 1 and a["granted"] == 1 and a["stamped"] == 1
    assert isinstance(a["fatigue"], bool) and isinstance(a["unreviewed"], bool)
    assert isinstance(a["rate_percent"], (int, float)) and 0 <= a["rate_percent"] <= 100


@pytest.mark.xfail(strict=False, reason="spec unclear: exact meaning of 'unreviewed' (stamped > 0 is the natural reading "
                                        "of 'ohne Pruefung durchgelassen')")
def test_stamped_approvals_are_flagged_unreviewed(known):
    srv, _ = known
    a = {x["control"]: x for x in srv.model()["approvals"]}["rule_of_two"]
    assert a["unreviewed"] is True


def test_quarantine_section(known):
    srv, _ = known
    q = srv.model()["quarantine"]
    assert len(q) == 2
    assert {x["server"] for x in q} == {"weather"}
    assert {x["sid"] for x in q} == {SID1}
    assert any(x["tool"] == "get_forecast" and x["reason"] == "definition changed" for x in q)
    assert any(x["reason"] == "start command changed" for x in q)
    kinds = " ".join(x["kind"] for x in q)
    assert "server" in kinds and "tool" in kinds


def test_label_strip_of_a_session(known):
    srv, _ = known
    a = {s["sid"]: s for s in srv.model()["sessions"]}[SID1]
    strip = a["strip"]
    assert strip["known"] is True and isinstance(strip["segments"], list) and strip["segments"]
    states = [seg["state"] for seg in strip["segments"]]
    assert set(states) <= {"none", "U", "D", "UD", "other"}
    assert "D" in states and "UD" in states
    for seg in strip["segments"]:
        assert isinstance(seg["from_seq"], int) and isinstance(seg["to_seq"], int) and seg["from_seq"] <= seg["to_seq"]
    assert [s["from_seq"] for s in strip["segments"]] == sorted(s["from_seq"] for s in strip["segments"])


@pytest.mark.xfail(strict=False, reason="spec unclear: exact definition of rule_of_two_seq (first event whose labels "
                                        "contain both U and D is the natural reading)")
def test_rule_of_two_seq_points_at_first_u_and_d(known):
    srv, _ = known
    a = {s["sid"]: s for s in srv.model()["sessions"]}[SID1]
    assert a["rule_of_two_seq"] == 2


def test_rule_of_two_seq_is_int_or_null(known):
    srv, _ = known
    for s in srv.model()["sessions"]:
        assert s["rule_of_two_seq"] is None or isinstance(s["rule_of_two_seq"], int)


def test_model_is_stable_between_two_requests(known):
    srv, _ = known
    a, b = srv.api("/model").text, srv.api("/model").text
    assert a == b


def test_model_is_valid_json_with_str_keys_only(known):
    srv, _ = known

    def check(o):
        if isinstance(o, dict):
            assert all(isinstance(k, str) for k in o)
            for v in o.values():
                check(v)
        elif isinstance(o, list):
            for v in o:
                check(v)
        else:
            assert o is None or isinstance(o, (str, int, float, bool))
            if isinstance(o, float):
                assert o == o and abs(o) != float("inf")
    check(srv.model())


def test_model_never_says_crashed(known):
    srv, _ = known
    low = srv.api("/model").text.lower()
    assert "crash" not in low and "abgest" not in low


def test_model_with_query_string_still_works_and_ignores_it(known):
    srv, _ = known
    assert srv.get("/api/v1/model?events=1&sid=" + SID1).status == 200
    assert "events" not in srv.get("/api/v1/model?events=1").json()


# =========================================================================== sessions/<sid>
def test_session_events_shape(known):
    srv, _ = known
    r = srv.api(f"/sessions/{SID1}")
    assert r.status == 200 and r.header("content-type", "").startswith("application/json")
    body = r.json()
    assert isinstance(body["events"], list) and len(body["events"]) == 9
    assert "next_after" in body and "truncated" in body
    assert isinstance(body["truncated"], bool)
    for e in body["events"]:
        assert EVENT_KEYS <= set(e), EVENT_KEYS - set(e)
        assert e["group"] in GROUPS
        assert e["anchor"] == f"s-{SID1}-{e['seq']}"
    assert [e["seq"] for e in body["events"]] == list(range(9))
    assert body["events"][0]["kind"] == "session_start" and body["events"][0]["rel_ms"] == 0


def test_session_event_values(known):
    srv, _ = known
    evs = srv.api(f"/sessions/{SID1}").json()["events"]
    by_kind = {}
    for e in evs:
        by_kind.setdefault(e["kind"], []).append(e)
    assert by_kind["session_start"][0]["outcome"] == ""
    assert all(e["outcome"] == "allowed" for e in by_kind["call_allowed"])
    blk = by_kind["call_blocked"][0]
    assert blk["outcome"] == "blocked" and blk["tool"] == "mail.send_email" and blk["control"] == "egress"
    assert blk["reason"] == "recipient not allowed"
    assert blk["labels"] == ["D", "U"] and blk["labels_before"] == ["D", "U"]
    assert by_kind["call_unknown"][0]["outcome"] == "unknown" and by_kind["call_unknown"][0]["tool"] == "nope.tool"
    first = by_kind["call_allowed"][0]
    assert first["labels_before"] == ["D"] and first["labels"] == ["D"]
    for e in evs:
        assert isinstance(e["label"], str) and e["label"]
    rel = [e["rel_ms"] for e in evs]
    assert rel == sorted(rel)
    assert abs(evs[3]["rel_ms"] - 3000) < 1


def test_approval_events_carry_mode_and_outcome(known):
    srv, _ = known
    evs = {e["kind"]: e for e in srv.api(f"/sessions/{SID2}").json()["events"]}
    assert evs["approval_requested"]["outcome"] == "asked" and evs["approval_requested"]["mode"] == "elicitation"
    assert evs["approval_granted"]["outcome"] == "granted"
    assert evs["approval_stamped"]["outcome"] == "stamped"
    assert evs["approval_requested"]["control"] == "rule_of_two"
    assert evs["session_start"]["labels_before"] is None and evs["session_start"]["labels"] is None


def test_events_without_labels_in_the_log_are_null_not_guessed(known):
    srv, _ = known
    evs = srv.api(f"/sessions/{SID2}").json()["events"]
    call = next(e for e in evs if e["kind"] == "call_allowed")
    assert call["labels"] is None and call["labels_before"] is None


@pytest.mark.parametrize("bad", ["0123456789abcde", "0123456789abcdef0", "gggggggggggggggg", "n1", "..", "%2e%2e",
                                 "0123456789abcdef/", "0123456789abcdefx", "%200123456789abcdef", "0123456789abcdef%20",
                                 "0123456789abcde%00", "-123456789abcdef", "0123456789abcde.", "0123-456789abcdef",
                                 "0" * 64, "model", "../model", "..%2fmodel", "%2e%2e%2fmodel"])
def test_invalid_sid_is_404(known, bad):
    srv, _ = known
    r = http_raw(srv.port, "GET", f"/api/v1/sessions/{bad}", token=srv.token)
    assert r.status == 404, (bad, r.status)
    err(r, 404)


def test_valid_but_unknown_sid_is_404(known):
    srv, _ = known
    r = srv.api("/sessions/aaaaaaaaaaaaaaaa")
    err(r, 404)


def test_sid_with_trailing_path_is_404(known):
    srv, _ = known
    for p in (f"/sessions/{SID1}/", f"/sessions/{SID1}/events", f"/sessions/{SID1}//"):
        assert srv.api(p).status == 404, p


def test_session_endpoint_needs_the_token(known):
    srv, _ = known
    assert srv.api(f"/sessions/{SID1}", auth=False).status == 401
    assert srv.api("/sessions/zz", auth=False).status == 401          # not even the 404 is visible without a token


@pytest.fixture(scope="module")
def big_session(tmp_path_factory):
    base = tmp_path_factory.mktemp("big")
    recs = rows(SID3, [allowed(i) for i in range(600)], ts0=time.time() - 1000)
    log = write_log(base / "big.jsonl", recs)
    srv = start_server(log)
    yield srv
    srv.stop()


def test_default_limit_is_200(big_session):
    body = big_session.api(f"/sessions/{SID3}").json()
    assert len(body["events"]) == 200
    assert [e["seq"] for e in body["events"]] == list(range(200))
    assert body["next_after"] == 199


def test_limit_is_honoured_and_paging_with_after_is_complete_and_ordered(big_session):
    seen, after, pages = [], None, 0
    while True:
        q = "?limit=70" + (f"&after={after}" if after is not None else "")
        body = big_session.api(f"/sessions/{SID3}{q}").json()
        evs = body["events"]
        assert len(evs) <= 70
        if not evs:
            break
        seen += [e["seq"] for e in evs]
        assert body["next_after"] == evs[-1]["seq"]
        after = body["next_after"]
        pages += 1
        assert pages < 20
    assert seen == list(range(602))                        # start + 600 calls + end, each exactly once


def test_after_is_exclusive(big_session):
    body = big_session.api(f"/sessions/{SID3}?after=10&limit=3").json()
    assert [e["seq"] for e in body["events"]] == [11, 12, 13]


def test_after_beyond_the_end_is_empty(big_session):
    r = big_session.api(f"/sessions/{SID3}?after=100000")
    assert r.status == 200
    body = r.json()
    assert body["events"] == [] and body["truncated"] is False


def test_limit_above_500_is_clamped_or_rejected(big_session):
    r = big_session.api(f"/sessions/{SID3}?limit=100000")
    if r.status == 200:
        assert len(r.json()["events"]) <= 500
        assert len(r.json()["events"]) == 500
    else:
        err(r, 400)


@pytest.mark.parametrize("q", ["limit=0", "limit=-1", "limit=abc", "limit=", "limit=1.5", "after=abc", "after=-1", "after=",
                               "after=99999999999999999999999", "limit=99999999999999999999999", "limit=1&limit=2",
                               "after=1;limit=2", "limit=%00", "limit=%e2%80%ae"])
def test_odd_paging_parameters_never_crash(big_session, q):
    r = big_session.api(f"/sessions/{SID3}?{q}")
    assert r.status in (200, 400), (q, r.status)
    if r.status == 200:
        assert len(r.json()["events"]) <= 500
    else:
        err(r, 400)
    assert "Traceback" not in big_session.stderr_text


@pytest.mark.xfail(strict=False, reason="spec unclear: 'truncated' may mean 'more events follow' or 'older events were "
                                        "dropped by the 2000 events limit'; the page-more reading is assumed here")
def test_truncated_flag_means_more_events_follow(big_session):
    body = big_session.api(f"/sessions/{SID3}?limit=10").json()
    assert body["truncated"] is True
    last = big_session.api(f"/sessions/{SID3}?after=595&limit=50").json()
    assert last["truncated"] is False


def test_paging_does_not_repeat_or_skip_around_a_page_boundary(big_session):
    a = big_session.api(f"/sessions/{SID3}?limit=100").json()["events"]
    b = big_session.api(f"/sessions/{SID3}?after={a[-1]['seq']}&limit=100").json()["events"]
    assert a[-1]["seq"] + 1 == b[0]["seq"]


# =========================================================================== policy
def test_policy_without_policy_argument_is_known_false(known):
    srv, _ = known
    r = srv.api("/policy")
    assert r.status == 200 and r.json() == {"known": False}


def test_policy_shape_with_policy(policy_server):
    srv, pol, log = policy_server
    r = srv.api("/policy")
    assert r.status == 200 and r.header("content-type", "").startswith("application/json")
    body = r.json()
    assert isinstance(body, dict) and body.get("known", True) is not False
    text = json.dumps(body)
    for needle in ("mail", "weather", "internal", "third_party", "node", "inbox_summary", "assistant", "read_inbox",
                   "send_email", "communication", "yourcompany.example", "docs.example.org", "tim@yourcompany.example",
                   "recipient_args", "cc", "approval", "elicit"):
        assert needle in text, needle


def test_policy_lists_servers_profiles_egress_controls_and_owner(policy_server):
    srv, _, _ = policy_server
    body = srv.api("/policy").json()
    text = json.dumps(body)
    assert "pinning" in text and "least_privilege" in text and "egress" in text and "circuit_breaker" in text
    assert "mail.read_inbox" in text or ('"read_inbox"' in text and "inbox_summary" in text)
    assert "owner" in text


@pytest.mark.parametrize("secret", SECRETS_IN_POLICY)
def test_policy_never_shows_secrets_in_start_commands_or_env(policy_server, secret):
    srv, _, _ = policy_server
    assert secret not in srv.api("/policy").text


def test_policy_shows_env_names_but_never_values(policy_server):
    srv, _, _ = policy_server
    text = srv.api("/policy").text
    assert "MAIL_API_KEY" in text and "DB_URL" in text
    assert "postgres://" not in text and "u:SECRET" not in text


def test_policy_shows_program_name_but_masks_the_secret_flags(policy_server):
    srv, _, _ = policy_server
    text = srv.api("/policy").text
    assert "node" in text
    assert "--api-key" not in text or "SECRETARG1xyz" not in text


def test_policy_masking_is_the_same_as_scans(policy_server):
    from mcpwarden_gate import scan
    srv, _, _ = policy_server
    argv = ["node", "mail-server.js", "--api-key", "SECRETARG1xyz", "--password=SECRETARG2xyz",
            "https://admin:SECRETARG3xyz@mail.example.com/mcp"]
    masked, hits = scan.protect_argv(argv, scan.prog_name(argv[0]))
    assert hits, "scan itself does not mask this vector: the fixture is wrong"
    text = srv.api("/policy").text
    for orig, new in zip(argv, masked):
        if orig != new:                                          # what scan masks must not appear unmasked
            assert orig not in text, orig


def test_policy_contains_no_paths_outside_the_policy_directory(policy_server):
    srv, pol, log = policy_server
    text = srv.api("/policy").text
    assert str(log) not in text and log.as_posix() not in text and str(log.parent) not in text
    assert "audit_log" not in text or str(log.parent) not in text
    base = str(pol.parent)
    for m in text.split('"'):
        if m.startswith("/") and len(m) > 1:
            assert m.startswith(str(pol)), f"path outside the policy directory: {m}"


def test_policy_shows_no_traceback_and_is_small(policy_server):
    srv, _, _ = policy_server
    r = srv.api("/policy")
    assert "Traceback" not in r.text and len(r.body) < 1024 * 1024


def test_policy_compares_destinations_with_the_allowlist(policy_server):
    srv, _, _ = policy_server
    eg = {e["host"]: e for e in srv.model()["egress"]}
    assert eg["yourcompany.example"]["allowed"] is True
    assert eg["attacker.example"]["allowed"] is False


def test_policy_for_a_broken_policy_file_is_an_error_not_a_traceback(tmp_path, known):
    _, log = known
    bad = tmp_path / "bad.toml"
    bad.write_text("this is [not valid toml")
    from uihelpers import run_cli
    r = run_cli(["--log", str(log), "--policy", str(bad), "--port", "0", "--no-open"])
    assert b"Traceback" not in r.stderr


# =========================================================================== no argument values, no secrets
def test_no_endpoint_ever_returns_an_argument_value(gateway_logs, shared_server):
    _, _, sid, _ = gateway_logs
    texts = [shared_server.api(p).text for p in ("/health", "/model", "/policy")]
    texts.append(shared_server.api(f"/sessions/{sid}").text)
    texts.append(shared_server.api(f"/sessions/{sid}?after=2&limit=3").text)
    for t in texts:
        assert SECRET_ARG not in t


def test_gateway_written_log_is_modelled_correctly(gateway_logs, shared_server):
    _, _, sid, _ = gateway_logs
    m = shared_server.model()
    s = m["summary"]
    assert s["sessions"] == 1 and s["allowed"] == 3 and s["blocked"] == 2 and s["calls"] == 6
    assert m["summary"].get("by_kind", {}).get("result_cleaned") == 2
    assert m["chain"]["ok"] is True
    body = shared_server.api(f"/sessions/{sid}").json()
    kinds = [e["kind"] for e in body["events"]]
    assert kinds[0] == "session_start" and kinds[-1] == "session_end"
    calls = [e for e in body["events"] if e["kind"] in ("call_allowed", "call_blocked", "call_unknown")]
    assert calls and all(isinstance(e["labels_before"], list) for e in calls if e["kind"] != "call_unknown" or e["labels_before"])
    assert body["events"][0]["labels_before"] is None
    hosts = {e["host"] for e in m["egress"]}
    assert {"attacker.example", "yourcompany.example"} <= hosts


def test_gateway_written_log_blocks_have_a_reason(gateway_logs, shared_server):
    _, _, sid, _ = gateway_logs
    for e in shared_server.api(f"/sessions/{sid}").json()["events"]:
        if e["kind"] == "call_blocked":
            assert e["control"] and e["reason"], e
    assert shared_server.model()["blocks"], "no blocks section for a log with two blocked calls"


def test_directory_log_written_by_a_gateway(gateway_logs, server_factory):
    _, d, _, sid = gateway_logs
    srv = server_factory(d)
    m = srv.model()
    assert m["origin"]["kind"] == "directory" and m["summary"]["sessions"] == 1
    s = m["sessions"][0]
    assert s["sid"] == sid and s["file"] == f"{sid}.jsonl"
    assert m["summary"]["calls"] == 6 and m["chain"]["ok"] is True
    assert SECRET_ARG not in srv.api("/model").text


def test_origin_sha256_of_a_file_log_is_the_sha256_of_its_bytes(known):
    import hashlib
    srv, log = known
    o = srv.model()["origin"]
    assert o["kind"] == "file" and o["sha256"] == hashlib.sha256(log.read_bytes()).hexdigest()


def test_origin_sha256_changes_when_the_log_grows(tmp_path, server_factory):
    w = SessionWriter(tmp_path / "g.jsonl")
    w.start()
    srv = server_factory(w.path)
    a = srv.model()["origin"]["sha256"]
    w.append("call_allowed", tool="a.b", control="egress", reason="ok", destinations=[], args_sha256="0" * 16)
    m = srv.wait_model(lambda m: m["origin"]["sha256"] != a, timeout=10)
    import hashlib
    assert m["origin"]["sha256"] == hashlib.sha256(w.path.read_bytes()).hexdigest()


# =========================================================================== error format
def test_all_error_responses_are_short_json_without_internals(known):
    srv, _ = known
    p = srv.port
    cases = [srv.get("/api/v1/nope"), srv.get("/api/v1/sessions/zz"), srv.get("/api/v1/health", auth=False),
             srv.req("/api/v1/health", "POST"), http_raw(p, "GET", "/api/v1/health", token=srv.token, host="evil.example"),
             http_raw(p, "GET", "/api/v1/health", token=srv.token, headers={"Origin": "null"}),
             srv.api("/sessions/aaaaaaaaaaaaaaaa")]
    for r in cases:
        assert r.status >= 400
        assert "json" in r.header("content-type", ""), r
        b = r.json()
        assert isinstance(b.get("error"), str) and len(b["error"]) <= 200
        assert "Traceback" not in r.text and "/Users/" not in r.text and str(known[1]) not in r.text


def test_error_bodies_contain_no_log_content(known):
    srv, log = known
    for t in ("/api/v1/sessions/aaaaaaaaaaaaaaaa", "/api/v1/nope", "/api/v1/sessions/zz"):
        r = srv.get(t)
        assert "attacker.example" not in r.text and "mail.send_email" not in r.text and SID1 not in r.text


def test_api_get_with_unexpected_accept_or_encoding_headers(known):
    srv, _ = known
    r = srv.get("/api/v1/health", headers={"Accept": "text/html", "Accept-Encoding": "br, gzip, deflate"})
    assert r.status == 200
    assert r.header("content-encoding") in (None, "identity", "gzip")
    if r.header("content-encoding") in (None, "identity"):
        assert r.json()["ok"] is True


def test_all_text_in_api_answers_is_free_of_raw_dangerous_characters(known):
    srv, _ = known
    for t in ("/model", f"/sessions/{SID1}", f"/sessions/{SID2}", "/policy"):
        for s in walk_strings(srv.api(t).json()):
            assert not dangerous(s), (t, repr(s))
