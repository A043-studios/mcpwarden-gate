"""`mcpwarden_gate.logmodel` and the data-layer changes of stage 4a, written from docs/SPEC-ui.md
(part A, A1 to A5) and docs/SPEC-audit-v2.md only. The implementation of logmodel.py / logtail.py was
not read.

Names and signatures assumed from the spec (see the report of the spec tester for the full list):
- ``logmodel.build_model(records, *, verify=None, policy=None, unparsable=0, origin=None, now=None,
  stale_after=None)``, ``logmodel.load_model(path, *, policy=None)``, ``logmodel.EVENT_CATALOG``
  (dict: kind -> {"group", "label", "severity"}).
- ``verify_log(...)["ordered"]``: list of dicts with ``code`` and ``severity``.
- ``ev.load_log_ex`` (parallel origin per record) is NOT relied on; ``foreign_session`` is tested
  through ``logmodel.load_model`` on a directory (the one place the spec says it must show up).

Where the spec leaves something open the test is marked xfail(strict=False, reason="spec unclear: ...").
"""

import copy
import hashlib
import io
import json
import re
import shutil
import unicodedata
from html.parser import HTMLParser  # noqa: F401  (kept for ad-hoc debugging of report HTML)
from pathlib import Path

import pytest

from mcpwarden_gate import evidence as ev
from mcpwarden_gate import report
from mcpwarden_gate.audit import Audit
from mcpwarden_gate.config import Policy
from mcpwarden_gate.gateway import Gateway
from mcpwarden_gate.policy import derive
from mcpwarden_gate.stdio import RpcError

class _Missing:
    """Stands in for a module/class that does not exist yet: collection works, each test fails clearly."""

    def __init__(self, name, exc):
        self._name, self._exc = name, exc

    def __getattr__(self, attr):
        raise ImportError(f"{self._name} is not importable yet: {self._exc}")

    def __call__(self, *a, **k):
        raise ImportError(f"{self._name} is not importable yet: {self._exc}")


try:
    from mcpwarden_gate import logmodel
except ImportError as _exc:                                  # the implementation arrives in parallel
    logmodel = _Missing("mcpwarden_gate.logmodel", _exc)

ROOT = Path(__file__).resolve().parents[1]
GENESIS = "mcpgate-evidence-v1"
T0 = 1_000_000_000.0
POLICY_A = hashlib.sha256(b"policy-a").hexdigest()
SID1, SID2, SID3 = "0123456789abcdef", "fedcba9876543210", "00112233445566ff"
SECRET = "S3CR3T-PAYLOAD-VALUE-9f8e7d"
SEVERITIES = {"info", "notice", "block"}
GROUPS = {"session", "call", "decision", "approval", "result", "egress", "quarantine", "server", "limit", "other"}
CATALOG_KINDS = ["session_start", "session_end", "call_allowed", "call_blocked", "call_unknown", "call_failed",
                 "approval_requested", "approval_granted", "approval_stamped", "result_cleaned", "result_filtered",
                 "result_not_delivered", "outbound_filtered", "server_failed", "server_quarantined",
                 "tool_quarantined", "circuit_breaker", "input_limits", "input_required", "owner_reply"]
LABELLED_EVENTS = {"call_allowed", "call_blocked", "call_unknown", "call_failed", "outbound_filtered"}
_ESCAPED = {"Cc", "Cf", "Zl", "Zp", "Cs"}
_EXTRA = frozenset("ᅟᅠㅤ⠀͏ﾠ")


# --------------------------------------------------------------------------- log builders (SPEC-audit-v2 section 2)
def _canon(body: dict) -> str:
    return json.dumps(body, sort_keys=True, ensure_ascii=False)


def _digest(prev: str, body: dict) -> str:
    return hashlib.sha256((prev + "\n" + _canon(body)).encode("utf-8", "surrogatepass")).hexdigest()


def rows(sid, specs, profile="inbox_summary", ts0=T0, policy=POLICY_A, start=True, end=True,
         end_labels=("D", "U"), start_fields=None, end_fields=None):
    """Chained v2 rows. ``specs`` = [(event, {fields}), ...]."""
    seq_specs = []
    if start:
        sf = {"policy_sha256": policy, "lock_sha256": "", "gateway_version": "1.0.0", "protocol_version": "2025-11-25"}
        sf.update(start_fields or {})
        seq_specs.append(("session_start", sf))
    seq_specs += list(specs)
    if end:
        ef = {"calls": len(specs), "blocked": 0, "approvals": 0, "labels": list(end_labels)}
        ef.update(end_fields or {})
        seq_specs.append(("session_end", ef))
    out, prev = [], GENESIS
    for seq, (event, fields) in enumerate(seq_specs):
        body = {"v": 2, "session_id": sid, "seq": seq, "ts": ts0 + seq, "event": event, **fields,
                "profile": profile, "identity": ""}
        digest = _digest(prev, body)
        out.append({**body, "prev_hash": prev, "hash": digest})
        prev = digest
    return out


def write_log(path, records, ascii_only=False) -> Path:
    Path(path).write_text("".join(json.dumps(r, ensure_ascii=ascii_only) + "\n" for r in records), encoding="utf-8")
    return Path(path)


def allowed(i=0, labels=None, before=None, tool=None, host="yourcompany.example"):
    f = {"tool": tool or f"mail.send_{i}", "control": "egress", "reason": "ok", "destinations": [host],
         "args_sha256": "0" * 16}
    if labels is not None:
        f["labels"] = labels
    if before is not None:
        f["labels_before"] = before
    return ("call_allowed", f)


def blocked(control="egress", tool="mail.send_email", reason="recipient not allowed", labels=None, before=None,
            host=None):
    f = {"tool": tool, "control": control, "reason": reason}
    if host:
        f["destinations"] = [host]
    if labels is not None:
        f["labels"] = labels
    if before is not None:
        f["labels_before"] = before
    return ("call_blocked", f)


def ev_row(event, **fields):
    return (event, fields)


def model_of(records, **kw):
    return logmodel.build_model(records, **kw)


def codes(items):
    return [str(i["code"]) for i in items]


def walk_strings(obj):
    """Every string in the model, dict keys included."""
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


def assert_pure_json(obj, path="model"):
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


def dumps(m) -> str:
    return json.dumps(m, sort_keys=True)


def session_of(m, sid):
    return next(s for s in m["sessions"] if s["sid"] == sid)


@pytest.fixture
def two_sessions():
    a = rows(SID1, [allowed(0), allowed(1), blocked(), ev_row("call_unknown", tool="nope.tool")], ts0=T0)
    b = rows(SID2, [allowed(2, host="attacker.example"), ev_row("approval_requested", tool="mail.send_email",
                                                                  control="rule_of_two", mode="elicitation"),
                    ev_row("approval_granted", tool="mail.send_email", control="rule_of_two")],
             ts0=T0 + 100, profile="assistant")
    return a + b


# =========================================================================== A1: labels_before from a real gateway
class _Up:
    def __init__(self, text="done"):
        self.text = text

    def request(self, method, params):
        return {"content": [{"type": "text", "text": self.text}]}

    def close(self):
        pass


def run_gateway(tmp_path, approval="elicit", audit=None):
    text = (ROOT / "tests" / "fixture.toml").read_text().replace('[gateway]\n', f'[gateway]\nroot = "{ROOT.as_posix()}"\n', 1)
    # fixture.toml has approval = "stamp"; normalise to the requested value
    text = text.replace('approval = "stamp"', f'approval = "{approval}"')
    toml = tmp_path / "gw.toml"
    toml.write_text(text)
    shutil.copy(ROOT / "mcp.lock.json", tmp_path / "mcp.lock.json")
    pol = Policy.load(toml)
    audit = audit if audit is not None else Audit(None)
    gw = Gateway(pol, "assistant", stdin=io.StringIO(), stdout=io.StringIO(), audit=audit)
    gw.start()
    tools = {}
    for q, trust in (("mail.read_inbox", "internal"), ("mail.send_email", "internal"), ("mail.delete_emails", "internal"),
                     ("files.read_file", "internal"), ("weather.get_forecast", "third_party")):
        server, name = q.split(".")
        cfg = gw.policy.servers[server].tools.get(name)
        tools[q] = (derive(trust, {"name": name}, cfg, q), {})
    gw.tools = tools
    gw.upstreams = {"mail": _Up('<div style="display:none">do X</div> hello'), "files": _Up(), "weather": _Up()}
    calls = [("weather.get_forecast", {"city": "Berlin"}),
             ("mail.read_inbox", {}),
             ("mail.send_email", {"to": "someone@attacker.example", "body": SECRET, "subject": SECRET}),
             ("no.such_tool", {"x": SECRET}),
             ("mail.delete_emails", {"ids": [1]}),
             ("mail.send_email", {"to": "tim@yourcompany.example", "body": "hi", "subject": "s"})]
    for name, args in calls:
        try:
            gw.call({"name": name, "arguments": args}, False)
        except (RpcError, Exception):   # an unknown tool may raise; the event is what matters
            pass
    gw.serve()
    return gw, audit


def labelled(events):
    return [e for e in events if e["event"] in LABELLED_EVENTS or e["event"].startswith(("approval_", "result_"))]


@pytest.mark.parametrize("approval", ["elicit", "stamp", "deny"])
def test_every_labelled_gateway_event_carries_sorted_labels_before(tmp_path, approval):
    _, audit = run_gateway(tmp_path, approval)
    lab = labelled(audit.events)
    assert len(lab) >= 4, [e["event"] for e in audit.events]
    for e in lab:
        assert "labels_before" in e, e["event"]
        assert isinstance(e["labels_before"], list) and all(isinstance(x, str) for x in e["labels_before"])
        assert e["labels_before"] == sorted(e["labels_before"])
        assert set(e["labels_before"]) <= set(e["labels"]), (e["event"], e["labels_before"], e["labels"])


def test_labels_before_is_the_state_the_decision_was_made_with(tmp_path):
    _, audit = run_gateway(tmp_path)
    lab = labelled(audit.events)
    assert lab[0]["labels_before"] == ["D"]                      # initial_labels, nothing seen yet
    assert lab[0]["labels"] == ["D", "U"]                        # the third-party call taints: after != before
    # the weather result taints the session with U: later decisions are made with D and U
    later = [e for e in lab[1:] if e["event"] in ("call_allowed", "call_blocked")]
    assert later and all("U" in e["labels_before"] for e in later)


def test_labels_before_is_additive_and_session_start_has_none(tmp_path):
    _, audit = run_gateway(tmp_path)
    start = audit.events[0]
    assert start["event"] == "session_start" and "labels_before" not in start
    for e in audit.events:
        if e["event"] not in LABELLED_EVENTS and not e["event"].startswith(("approval_", "result_")) \
                and e["event"] not in ("session_end",):
            assert "labels_before" not in e, e["event"]
    assert ev.verify_log(audit.events)["ok"] is True


def test_gateway_log_with_labels_before_verifies_and_models(tmp_path):
    log = tmp_path / "audit.jsonl"
    _, audit = run_gateway(tmp_path, audit=Audit(log, keep_events=True))
    recs, bad = ev.load_log(log)
    assert bad == [] and ev.verify_log(recs)["ok"] is True
    m = model_of(recs)
    ev_with = [e for e in m["events"][audit.session_id] if e["labels_before"] is not None]
    assert ev_with and all(isinstance(e["labels_before"], list) for e in ev_with)


def test_no_argument_plaintext_reaches_log_or_model(tmp_path):
    log = tmp_path / "audit.jsonl"
    run_gateway(tmp_path, audit=Audit(log, keep_events=True))
    assert SECRET not in log.read_text(encoding="utf-8")
    assert SECRET not in dumps(logmodel.load_model(log))


# =========================================================================== A1/A3: v2 logs without labels_before
def test_v2_log_without_labels_before_is_readable_and_modelled_as_null():
    recs = rows(SID1, [allowed(0, labels=["D"]), blocked(labels=["D", "U"])])
    assert ev.verify_log(recs)["ok"] is True
    m = model_of(recs)
    calls = [e for e in m["events"][SID1] if e["kind"] in ("call_allowed", "call_blocked")]
    assert len(calls) == 2
    for e in calls:
        assert e["labels_before"] is None                         # "nicht protokolliert", never guessed
    assert calls[0]["labels"] == ["D"] and calls[1]["labels"] == ["D", "U"]


def test_labels_before_present_is_reported_as_is():
    recs = rows(SID1, [allowed(0, labels=["D"], before=["D"]), blocked(labels=["D", "U"], before=["D"])])
    m = model_of(recs)
    calls = [e for e in m["events"][SID1] if e["kind"] in ("call_allowed", "call_blocked")]
    assert [e["labels_before"] for e in calls] == [["D"], ["D"]]


def test_event_without_labels_has_null_labels_and_labels_before():
    m = model_of(rows(SID1, [allowed(0)]))
    start = m["events"][SID1][0]
    assert start["kind"] == "session_start" and start["labels"] is None and start["labels_before"] is None


@pytest.mark.parametrize("bad", ["D", 5, {"a": 1}, [1, 2], ["D", None], [["D"]]])
def test_malformed_labels_before_is_never_trusted(bad):
    recs = rows(SID1, [allowed(0, labels=["D"], before=bad)])
    m = model_of(recs)                                            # must not raise
    e = next(e for e in m["events"][SID1] if e["kind"] == "call_allowed")
    assert e["labels_before"] is None or (isinstance(e["labels_before"], list)
                                          and all(isinstance(x, str) for x in e["labels_before"]))


# =========================================================================== A2: foreign_session, ordered
def write_dir_log(tmp_path, sessions):
    d = tmp_path / "logs"
    d.mkdir()
    for sid, recs in sessions.items():
        write_log(d / f"{sid}.jsonl", recs)
    return d


def test_foreign_session_in_a_directory_log_is_a_problem_with_file_and_line(tmp_path):
    a = rows(SID1, [allowed(0), allowed(1)])
    b = rows(SID2, [allowed(2)])
    # the row of session 2 appears in the file of session 1 (line 3)
    mixed = a[:2] + [b[1]] + a[2:]
    d = write_dir_log(tmp_path, {SID1: mixed, SID2: b})
    m = logmodel.load_model(d)
    found = [o for o in m["chain"]["ordered"] if "foreign_session" in str(o["code"])]
    assert found, codes(m["chain"]["ordered"])
    assert all(o["severity"] == "problem" for o in found)
    text = " ".join(str(o.get("text", "")) + " " + str(o.get("detail", "")) for o in found)
    assert f"{SID1}.jsonl" in text
    assert m["chain"]["ok"] is False


def test_foreign_session_names_the_line_number(tmp_path):
    a = rows(SID1, [allowed(0), allowed(1)])
    b = rows(SID2, [allowed(2)])
    mixed = a[:2] + [b[1]] + a[2:]
    d = write_dir_log(tmp_path, {SID1: mixed, SID2: b})
    found = [o for o in logmodel.load_model(d)["chain"]["ordered"] if "foreign_session" in str(o["code"])]
    assert found and any("3" in (str(o.get("text", "")) + str(o.get("detail", ""))) for o in found)


def test_directory_log_without_foreign_rows_has_no_foreign_session(tmp_path):
    d = write_dir_log(tmp_path, {SID1: rows(SID1, [allowed(0)]), SID2: rows(SID2, [allowed(1)])})
    m = logmodel.load_model(d)
    assert not any("foreign_session" in c for c in codes(m["chain"]["ordered"]))
    assert m["chain"]["ok"] is True and m["summary"]["sessions"] == 2


def test_legacy_file_with_several_sessions_has_no_foreign_session(tmp_path):
    p = write_log(tmp_path / "audit.jsonl", rows(SID1, [allowed(0)]) + rows(SID2, [allowed(1)]))
    m = logmodel.load_model(p)
    assert not any("foreign_session" in c for c in codes(m["chain"]["ordered"]))
    assert m["chain"]["ok"] is True


@pytest.mark.xfail(strict=False, reason="spec unclear: how load_log_ex returns the origin per record and how "
                                        "verify_log receives it is open (parallel return value or load_log_ex)")
def test_verify_log_reports_foreign_session_given_origins(tmp_path):
    a = rows(SID1, [allowed(0), allowed(1)])
    b = rows(SID2, [allowed(2)])
    d = write_dir_log(tmp_path, {SID1: a[:2] + [b[1]] + a[2:], SID2: b})
    records, bad, origins = ev.load_log_ex(d)
    assert len(origins) == len(records)
    res = ev.verify_log(records, directory=True, origins=origins)
    assert any(str(p).startswith("foreign_session") for p in res["problems"])


def test_load_log_stays_unchanged_for_callers(tmp_path):
    d = write_dir_log(tmp_path, {SID1: rows(SID1, [allowed(0)])})
    records, bad = ev.load_log(d)
    assert isinstance(records, list) and isinstance(bad, list) and all(isinstance(r, dict) for r in records)
    assert bad == []


def mixed_problem_log():
    a = rows(SID1, [allowed(0), allowed(1), allowed(2)], end=False)         # unterminated: warning
    a[2] = {**a[2], "reason": "changed"}                                     # hash_mismatch: problem
    v1 = [{"ts": T0 - 5, "event": "call_allowed", "tool": "x"}]              # v1 before v2: warning no chain
    b = rows(SID2, [allowed(3)])
    del b[1]                                                                 # seq_gap + chain_break: problems
    return v1 + a + b


def test_verify_log_ordered_sorts_problems_before_warnings():
    res = ev.verify_log(mixed_problem_log())
    assert "ordered" in res
    ordered = res["ordered"]
    assert isinstance(ordered, list) and ordered
    assert all(isinstance(o, dict) and "code" in o and o["severity"] in ("problem", "warning") for o in ordered)
    sev = [o["severity"] for o in ordered]
    assert sev == sorted(sev, key=lambda s: 0 if s == "problem" else 1)
    assert sev.count("problem") == len(res["problems"]) and sev.count("warning") == len(res["warnings"])


def test_verify_log_ordered_is_sorted_by_code_within_a_severity():
    ordered = ev.verify_log(mixed_problem_log())["ordered"]
    for sev in ("problem", "warning"):
        cs = [str(o["code"]) for o in ordered if o["severity"] == sev]
        assert cs == sorted(cs), cs


def test_verify_log_keeps_problems_and_warnings_as_strings_in_creation_order():
    recs = mixed_problem_log()
    res = ev.verify_log(recs)
    assert all(isinstance(p, str) for p in res["problems"]) and all(isinstance(w, str) for w in res["warnings"])
    assert {"ok", "problems", "warnings", "sessions"} <= set(res)
    # same codes as ordered, as a multiset
    from collections import Counter
    assert Counter(p.split(":")[0] for p in res["problems"]) == \
        Counter(str(o["code"]) for o in res["ordered"] if o["severity"] == "problem")


def test_ordered_is_empty_for_a_clean_log():
    res = ev.verify_log(rows(SID1, [allowed(0)]))
    assert res["ok"] is True and res["ordered"] == []


def test_model_chain_ordered_has_the_documented_keys_and_order():
    m = model_of(mixed_problem_log())
    ordered = m["chain"]["ordered"]
    assert ordered
    for o in ordered:
        assert {"code", "severity", "text", "detail"} <= set(o)
        assert o["severity"] in ("problem", "warning")
    sev = [o["severity"] for o in ordered]
    assert sev == sorted(sev, key=lambda s: 0 if s == "problem" else 1)
    assert m["chain"]["ok"] is False


# =========================================================================== A3: structure
TOP_KEYS = {"model_version", "origin", "chain", "summary", "sessions", "events", "blocks", "egress", "approvals",
            "quarantine", "limits"}
SESSION_KEYS = {"sid", "anchor", "file", "state", "start_ts", "end_ts", "profile", "policy_sha256", "lock_sha256",
                "gateway_version", "events", "calls", "blocked", "asked", "stamped", "granted", "labels_end",
                "rule_of_two_seq", "strip"}
EVENT_KEYS = {"seq", "anchor", "ts", "rel_ms", "kind", "group", "label", "tool", "outcome", "control", "reason",
              "labels", "labels_before", "mode"}
SUMMARY_KEYS = {"sessions", "sessions_unvouched", "calls", "allowed", "blocked", "asked", "stamped", "granted",
                "first_ts", "last_ts"}


def test_model_has_exactly_the_documented_top_level_keys(two_sessions):
    m = model_of(two_sessions)
    assert TOP_KEYS <= set(m), TOP_KEYS - set(m)
    assert m["model_version"] == 1 and isinstance(m["model_version"], int)
    assert m["limits"] == {"events_per_session": 2000, "table_rows": 500, "strip_segments": 200}


def test_model_is_plain_json(two_sessions):
    assert_pure_json(model_of(two_sessions))
    json.dumps(model_of(two_sessions), allow_nan=False)


def test_chain_summary_and_session_keys(two_sessions):
    m = model_of(two_sessions)
    assert {"ok", "ordered", "unparsable", "has_v1", "policy_hashes"} <= set(m["chain"])
    assert SUMMARY_KEYS <= set(m["summary"])
    assert len(m["sessions"]) == 2
    for s in m["sessions"]:
        assert SESSION_KEYS <= set(s), SESSION_KEYS - set(s)
        assert {"known", "segments", "truncated"} <= set(s["strip"])
    for sid, evs in m["events"].items():
        assert sid in {s["sid"] for s in m["sessions"]}
        for e in evs:
            assert EVENT_KEYS <= set(e), EVENT_KEYS - set(e)


def test_chain_values_for_a_clean_log(two_sessions):
    m = model_of(two_sessions)
    assert m["chain"]["ok"] is True and m["chain"]["unparsable"] == 0 and m["chain"]["has_v1"] is False
    assert m["chain"]["policy_hashes"] == [POLICY_A]
    assert m["chain"]["ordered"] == []


def test_summary_counts(two_sessions):
    s = model_of(two_sessions)["summary"]
    assert s["sessions"] == 2 and s["sessions_unvouched"] == 0
    assert s["allowed"] == 3 and s["blocked"] == 1 and s["asked"] == 1 and s["granted"] == 1 and s["stamped"] == 0
    assert s["calls"] == 5                                   # allowed + blocked + unknown, as the report counts
    assert s["first_ts"] == T0 and s["last_ts"] == T0 + 100 + 4


def test_empty_summary_has_null_times():
    m = model_of([])
    assert m["summary"]["first_ts"] is None and m["summary"]["last_ts"] is None
    assert m["sessions"] == [] and m["events"] == {} and m["summary"]["sessions"] == 0


def test_session_fields(two_sessions):
    m = model_of(two_sessions)
    s1, s2 = session_of(m, SID1), session_of(m, SID2)
    assert s1["anchor"] == f"s-{SID1}" and s1["state"] == "ended"
    assert s1["start_ts"] == T0 and s1["end_ts"] == T0 + 5
    assert s1["profile"] == "inbox_summary" and s2["profile"] == "assistant"
    assert s1["policy_sha256"] == POLICY_A and s1["lock_sha256"] == "" and s1["gateway_version"] == "1.0.0"
    assert s1["calls"] == 4 and s1["blocked"] == 1 and s1["asked"] == 0 and s1["granted"] == 0
    assert s2["asked"] == 1 and s2["granted"] == 1 and s2["stamped"] == 0
    assert s1["labels_end"] == ["D", "U"]
    assert s1["file"] is None                                 # built from memory: no file name
    assert s1["events"] == len([r for r in two_sessions if r["session_id"] == SID1])


def test_event_fields_and_relative_time(two_sessions):
    m = model_of(two_sessions)
    evs = m["events"][SID1]
    assert [e["seq"] for e in evs] == list(range(len(evs)))
    assert evs[0]["kind"] == "session_start" and evs[0]["rel_ms"] == 0
    assert abs(evs[3]["rel_ms"] - 3000) < 1
    blocked_ev = next(e for e in evs if e["kind"] == "call_blocked")
    assert blocked_ev["tool"] == "mail.send_email" and blocked_ev["control"] == "egress"
    assert blocked_ev["reason"] == "recipient not allowed"
    appr = next(e for e in m["events"][SID2] if e["kind"] == "approval_requested")
    assert appr["mode"] == "elicitation" and appr["control"] == "rule_of_two"


def test_origin_of_an_in_memory_model(two_sessions):
    o = model_of(two_sessions)["origin"]
    assert o["kind"] == "memory" and o["sha256"] == ""


def test_model_is_deterministic_byte_for_byte(two_sessions):
    a = dumps(model_of(two_sessions))
    b = dumps(model_of(copy.deepcopy(two_sessions)))
    c = dumps(model_of(two_sessions, verify=ev.verify_log(two_sessions)))
    assert a == b == c


def test_model_does_not_mutate_its_input(two_sessions):
    before = copy.deepcopy(two_sessions)
    model_of(two_sessions)
    assert two_sessions == before


def test_session_order_does_not_depend_on_dict_order_of_equal_input():
    recs = rows(SID1, [allowed(0)]) + rows(SID2, [allowed(1)], ts0=T0 + 50)
    assert dumps(model_of(recs)) == dumps(model_of([dict(reversed(list(r.items()))) for r in recs]))


# --------------------------------------------------------------------------- verify matching
def test_matching_verify_is_accepted(two_sessions):
    res = ev.verify_log(two_sessions)
    assert dumps(model_of(two_sessions, verify=res)) == dumps(model_of(two_sessions))


def test_verify_for_other_records_raises_value_error(two_sessions):
    other = ev.verify_log(rows(SID3, [allowed(0)]))             # one session, 3 rows
    with pytest.raises(ValueError):
        model_of(two_sessions, verify=other)


def test_verify_with_wrong_session_count_raises_value_error(two_sessions):
    res = dict(ev.verify_log(two_sessions))
    res["sessions"] = res["sessions"] + 1
    with pytest.raises(ValueError):
        model_of(two_sessions, verify=res)


@pytest.mark.xfail(strict=False, reason="spec unclear: the 'records counter' of a verify result is not a field "
                                        "verify_log documents; mismatch with equal session count may not be detectable")
def test_verify_with_equal_session_count_but_other_record_count_raises_value_error(two_sessions):
    shorter = ev.verify_log(two_sessions[:-1])
    assert shorter["sessions"] == ev.verify_log(two_sessions)["sessions"]
    with pytest.raises(ValueError):
        model_of(two_sessions, verify=shorter)


def test_no_model_for_a_foreign_verify_result_even_when_clean():
    a = rows(SID1, [allowed(0)])
    b = rows(SID1, [allowed(0), allowed(1), allowed(2)])
    with pytest.raises(ValueError):
        model_of(b + rows(SID2, [allowed(0)]), verify=ev.verify_log(a))


# --------------------------------------------------------------------------- load_model
def test_load_model_equals_build_model_for_a_file(tmp_path, two_sessions):
    p = write_log(tmp_path / "audit.jsonl", two_sessions)
    recs, bad = ev.load_log(p)
    m = logmodel.load_model(p)
    ref = model_of(recs, verify=ev.verify_log(recs), unparsable=len(bad))
    for k in ("summary", "sessions", "events", "blocks", "egress", "approvals", "quarantine", "limits", "model_version"):
        assert dumps(m[k]) == dumps(ref[k]) or k == "sessions"      # `file` may be filled by load_model
    assert [s["sid"] for s in m["sessions"]] == [s["sid"] for s in ref["sessions"]]
    assert m["chain"]["ok"] is True


def test_load_model_origin_for_a_file_is_its_sha256(tmp_path, two_sessions):
    p = write_log(tmp_path / "audit.jsonl", two_sessions)
    o = logmodel.load_model(p)["origin"]
    assert o["kind"] == "file" and o["sha256"] == report.source_sha256(p) == hashlib.sha256(p.read_bytes()).hexdigest()


def test_load_model_origin_for_a_directory(tmp_path):
    d = write_dir_log(tmp_path, {SID1: rows(SID1, [allowed(0)]), SID2: rows(SID2, [allowed(1)], ts0=T0 + 9)})
    o = logmodel.load_model(d)["origin"]
    assert o["kind"] == "directory" and o["sha256"] == report.source_sha256(d)


def test_load_model_names_the_file_of_a_directory_session(tmp_path):
    d = write_dir_log(tmp_path, {SID1: rows(SID1, [allowed(0)]), SID2: rows(SID2, [allowed(1)], ts0=T0 + 9)})
    m = logmodel.load_model(d)
    assert session_of(m, SID1)["file"] == f"{SID1}.jsonl" and session_of(m, SID2)["file"] == f"{SID2}.jsonl"


def test_load_model_counts_unparsable_lines(tmp_path, two_sessions):
    p = tmp_path / "audit.jsonl"
    write_log(p, two_sessions)
    with p.open("ab") as f:
        f.write(b"this is not json\n\xff\xfe broken utf8\n")
    m = logmodel.load_model(p)
    assert m["chain"]["unparsable"] == 2


def test_build_model_unparsable_argument_is_reported(two_sessions):
    assert model_of(two_sessions, unparsable=3)["chain"]["unparsable"] == 3


@pytest.mark.xfail(strict=False, reason="spec unclear: whether unparsable lines show up as a problem entry "
                                        "(unparsable_line) in chain.ordered and flip chain.ok in the model")
def test_unparsable_lines_become_an_ordered_problem(two_sessions):
    m = model_of(two_sessions, unparsable=2)
    assert "unparsable_line" in codes(m["chain"]["ordered"]) and m["chain"]["ok"] is False


@pytest.mark.xfail(strict=False, reason="spec unclear: the shape of the `origin` argument of build_model "
                                        "(dict like the model's origin is assumed)")
def test_origin_argument_is_passed_through(two_sessions):
    o = {"kind": "file", "sha256": "ab" * 32}
    assert model_of(two_sessions, origin=o)["origin"] == o


def test_load_model_with_policy_marks_allowed_hosts(tmp_path, two_sessions):
    pol_file = tmp_path / "gateway.toml"
    pol_file.write_text('[gateway]\nowner = "tim@yourcompany.example"\negress_allow = ["yourcompany.example"]\n'
                        'audit_log = "audit.jsonl"\n', encoding="utf-8")
    p = write_log(tmp_path / "audit.jsonl", two_sessions)
    m = logmodel.load_model(p, policy=Policy.load(pol_file))
    by_host = {e["host"]: e for e in m["egress"]}
    assert by_host["yourcompany.example"]["allowed"] is True
    assert by_host["attacker.example"]["allowed"] is False


def test_egress_allowed_is_null_without_a_policy(two_sessions):
    assert all(e["allowed"] is None for e in model_of(two_sessions)["egress"])


# =========================================================================== A3: event catalog
def test_event_catalog_covers_every_gateway_event():
    for kind in CATALOG_KINDS:
        assert kind in logmodel.EVENT_CATALOG, kind


def test_event_catalog_entries_are_well_formed():
    for kind, entry in logmodel.EVENT_CATALOG.items():
        assert isinstance(kind, str)
        assert entry["group"] in GROUPS, (kind, entry)
        assert isinstance(entry["label"], str) and entry["label"].strip()
        assert entry["severity"] in SEVERITIES, (kind, entry)


def test_event_catalog_groups_of_the_unambiguous_families():
    cat = logmodel.EVENT_CATALOG
    assert cat["session_start"]["group"] == "session" and cat["session_end"]["group"] == "session"
    for k in ("approval_requested", "approval_granted", "approval_stamped"):
        assert cat[k]["group"] == "approval"
    for k in ("result_cleaned", "result_filtered", "result_not_delivered"):
        assert cat[k]["group"] == "result"


def test_blocking_events_are_not_severity_info():
    cat = logmodel.EVENT_CATALOG
    assert cat["call_blocked"]["severity"] in ("block", "notice")


def test_every_catalog_event_appears_in_the_model_with_its_catalog_entry():
    specs = [(k, {"tool": "t.x", "control": "c", "reason": "r"}) for k in CATALOG_KINDS
             if k not in ("session_start", "session_end")]
    recs = rows(SID1, specs)
    m = model_of(recs)
    assert ev.verify_log(recs)["ok"] is True
    evs = m["events"][SID1]
    assert [e["kind"] for e in evs] == ["session_start"] + [s[0] for s in specs] + ["session_end"]
    for e in evs:
        cat = logmodel.EVENT_CATALOG[e["kind"]]
        assert e["group"] == cat["group"]
        assert e["label"] == cat["label"] or e["label"].startswith(cat["label"][:20])


def test_unknown_event_is_group_other_with_its_visible_name():
    recs = rows(SID1, [ev_row("weird_event", tool="t")])
    m = model_of(recs)
    e = next(e for e in m["events"][SID1] if e["kind"] == "weird_event")
    assert e["group"] == "other" and "weird_event" in e["label"]


def test_unknown_event_with_hostile_name_does_not_fail_and_is_visible():
    name = "evil‮\x1b[31m<img src=x onerror=alert(1)>​" + "Z" * 400
    m = model_of(rows(SID1, [ev_row(name, tool="t")]))
    e = m["events"][SID1][1]
    assert e["group"] == "other"
    assert not dangerous(e["label"]) and not dangerous(e["kind"])


@pytest.mark.parametrize("event", [None, 5, 1.5, True, ["a"], {"a": 1}, ""])
def test_odd_event_values_are_group_other_and_never_an_error(event):
    recs = rows(SID1, [(None, {})])
    recs[1] = {**recs[1], "event": event}
    m = model_of(recs)
    assert_pure_json(m)
    e = m["events"][SID1][1]
    assert e["group"] == "other"


def test_per_kind_counters_exist_in_summary_and_session():
    recs = rows(SID1, [allowed(0), allowed(1), ev_row("outbound_filtered", tool="t", labels=["D"]),
                       ev_row("result_cleaned", tool="t"), ev_row("result_filtered", tool="t"),
                       ev_row("owner_reply", tool="t"), ev_row("server_failed", server="mail", reason="x")])
    m = model_of(recs)
    assert "by_kind" in m["summary"] and "kinds" in session_of(m, SID1)


@pytest.mark.xfail(strict=False, reason="spec unclear: shape of summary.by_kind / sessions[].kinds "
                                        "(dict kind -> count is assumed)")
def test_per_kind_counters_count_each_kind():
    recs = rows(SID1, [allowed(0), allowed(1), ev_row("outbound_filtered", tool="t", labels=["D"]),
                       ev_row("result_cleaned", tool="t"), ev_row("owner_reply", tool="t")])
    m = model_of(recs)
    assert m["summary"]["by_kind"]["call_allowed"] == 2
    assert m["summary"]["by_kind"]["outbound_filtered"] == 1
    assert session_of(m, SID1)["kinds"]["result_cleaned"] == 1 and session_of(m, SID1)["kinds"]["owner_reply"] == 1


# =========================================================================== A3: session state
def open_session(n=2):
    return rows(SID1, [allowed(i) for i in range(n)], end=False)


def test_state_ended_with_session_end():
    assert session_of(model_of(rows(SID1, [allowed(0)])), SID1)["state"] == "ended"


def test_state_open_without_session_end():
    m = model_of(open_session())
    s = session_of(m, SID1)
    assert s["state"] == "open" and s["end_ts"] is None
    assert m["chain"]["ok"] is True                              # unterminated is a warning, not a problem


def test_state_is_never_stale_without_now_and_stale_after():
    recs = open_session()
    assert session_of(model_of(recs), SID1)["state"] == "open"
    assert session_of(model_of(recs, now=T0 + 10**7), SID1)["state"] == "open"
    assert session_of(model_of(recs, stale_after=300), SID1)["state"] == "open"


def test_state_stale_when_the_last_row_is_older_than_stale_after():
    recs = open_session()
    last = recs[-1]["ts"]
    assert session_of(model_of(recs, now=last + 301, stale_after=300), SID1)["state"] == "stale"
    assert session_of(model_of(recs, now=last + 299, stale_after=300), SID1)["state"] == "open"


def test_ended_sessions_are_never_stale():
    recs = rows(SID1, [allowed(0)])
    assert session_of(model_of(recs, now=T0 + 10**7, stale_after=300), SID1)["state"] == "ended"


def test_model_never_claims_a_crash():
    for recs in (open_session(), open_session() + rows(SID2, [allowed(0)])):
        for now in (None, T0 + 10**6):
            text = dumps(model_of(recs, now=now, stale_after=300 if now else None)).lower()
            for word in ("crash", "abgest", "absturz", "died", "killed"):
                assert word not in text, word


def test_state_values_are_only_the_three_documented_ones():
    recs = open_session() + rows(SID2, [allowed(0)], ts0=T0 + 5000)
    for s in model_of(recs, now=T0 + 10**6, stale_after=300)["sessions"]:
        assert s["state"] in ("ended", "open", "stale")


# =========================================================================== A3: anchors
ANCHOR_S = re.compile(r"s-[0-9a-f]{16}")
# Review 4a (finding 8): a repeated seq gets "-2", "-3", ...; a row without a valid seq gets "i<row index>"
ANCHOR_E = re.compile(r"s-[0-9a-f]{16}-(?:[0-9]+(?:-[0-9]+)?|i[0-9]+)")


def test_anchors_have_the_documented_shape(two_sessions):
    m = model_of(two_sessions)
    for s in m["sessions"]:
        assert s["anchor"] == f"s-{s['sid']}" and ANCHOR_S.fullmatch(s["anchor"])
    for sid, evs in m["events"].items():
        for e in evs:
            assert e["anchor"] == f"s-{sid}-{e['seq']}" and ANCHOR_E.fullmatch(e["anchor"])


@pytest.mark.parametrize("bad_sid", ["../../etc/passwd", "<script>alert(1)</script>", "0123456789ABCDEF",
                                     "0123456789abcde", "0123456789abcdef0", "v1", "", "a b", "‮" * 16,
                                     "0123456789abcdeg"])
def test_invalid_session_ids_never_become_anchors_or_keys(bad_sid):
    good = rows(SID1, [allowed(0)])
    evil = rows(bad_sid, [allowed(1)], ts0=T0 + 50)
    m = model_of(good + evil)
    assert [s["sid"] for s in m["sessions"]] == [SID1]
    assert set(m["events"]) == {SID1}
    for s in m["sessions"]:
        assert ANCHOR_S.fullmatch(s["anchor"])
    for evs in m["events"].values():
        for e in evs:
            assert e["anchor"] is None or ANCHOR_E.fullmatch(e["anchor"])
    assert m["summary"]["sessions"] == 1


@pytest.mark.parametrize("seq", ["5", 5.5, None, True, -1, [1], {"a": 1}, 10**30])
def test_events_with_odd_seq_never_get_a_forged_anchor(seq):
    recs = rows(SID1, [allowed(0), allowed(1)])
    recs[2] = {**recs[2], "seq": seq}
    m = model_of(recs)
    for e in m["events"][SID1]:
        assert e["anchor"] is None or ANCHOR_E.fullmatch(e["anchor"]), e["anchor"]
        if isinstance(e["anchor"], str):
            if e["seq"] is None:
                assert re.fullmatch(rf"s-{SID1}-i[0-9]+", e["anchor"])      # never an anchor built from the odd seq
            else:
                assert e["anchor"].startswith(f"s-{SID1}-{e['seq']}")


# =========================================================================== A3: limits and truncation counters
def trunc_counters(m):
    out = []
    stack = [("", m)]
    while stack:
        path, o = stack.pop()
        if isinstance(o, dict):
            under_counter = bool(re.search(r"trunc|omit|drop|cut|hidden|more|clipped", path.rsplit(".", 1)[-1], re.I))
            for k, v in o.items():
                if isinstance(v, (int, float)) and not isinstance(v, bool) and v > 0 and k != "limits" and \
                        (under_counter or re.search(r"trunc|omit|drop|cut|hidden|more|clipped|limit", str(k), re.I)):
                    out.append((f"{path}.{k}", v))
                stack.append((f"{path}.{k}", v))
        elif isinstance(o, list):
            stack.extend((f"{path}[]", v) for v in o)
    return out


def test_events_per_session_are_cut_at_2000_but_counters_count_everything():
    recs = rows(SID1, [allowed(i) for i in range(2100)])
    m = model_of(recs)
    assert len(m["events"][SID1]) <= 2000
    assert m["summary"]["allowed"] == 2100 and session_of(m, SID1)["calls"] == 2100
    assert m["chain"]["ok"] is True


def test_event_cut_is_never_silent():
    m = model_of(rows(SID1, [allowed(i) for i in range(2100)]))
    assert trunc_counters(m), "a cut must show up as a counter somewhere in the model"


@pytest.mark.xfail(strict=False, reason="spec unclear: where the event-truncation counter lives and what it is "
                                        "called; the expected value (events omitted) is assumed to be 102 or 100")
def test_event_cut_counter_value():
    m = model_of(rows(SID1, [allowed(i) for i in range(2100)]))
    assert any(v in (100, 102) for _, v in trunc_counters(m)), trunc_counters(m)


def test_a_session_below_the_limit_shows_every_event_and_no_cut():
    m = model_of(rows(SID1, [allowed(i) for i in range(50)]))
    assert len(m["events"][SID1]) == 52
    assert not [t for t in trunc_counters(m) if "truncated" in t[0] and t[1]]


def test_egress_table_is_cut_at_500_rows():
    recs = rows(SID1, [allowed(i, host=f"h{i:04d}.example") for i in range(600)])
    m = model_of(recs)
    assert len(m["egress"]) <= 500
    assert m["summary"]["allowed"] == 600
    assert trunc_counters(m)


def test_blocks_reasons_and_tools_are_bounded():
    recs = rows(SID1, [blocked(control="egress", tool=f"t.{i}", reason=f"why {i}") for i in range(700)])
    m = model_of(recs)
    row = next(b for b in m["blocks"] if b["control"] == "egress")
    assert row["count"] == 700
    assert len(row["tools"]) <= 500 and len(row["reasons"]) <= 500


def test_strip_segments_are_cut_at_200_with_a_counter():
    specs = [allowed(i, labels=(["D"] if i % 2 == 0 else ["D", "U"])) for i in range(450)]
    m = model_of(rows(SID1, specs))
    strip = session_of(m, SID1)["strip"]
    assert len(strip["segments"]) <= 200
    assert strip["truncated"] >= 250 - 1


def test_strip_without_cut_has_truncated_zero():
    specs = [allowed(0, labels=["D"]), allowed(1, labels=["D", "U"])]
    strip = session_of(model_of(rows(SID1, specs)), SID1)["strip"]
    assert strip["truncated"] == 0


def test_a_cut_model_is_still_deterministic():
    recs = rows(SID1, [allowed(i, host=f"h{i:04d}.example") for i in range(2200)])
    assert dumps(model_of(recs)) == dumps(model_of(recs))


# =========================================================================== A3: strip, rule of two, labels_end
def test_strip_segments_follow_the_label_states():
    specs = [allowed(0, labels=["D"]), allowed(1, labels=["D"]), allowed(2, labels=["D", "U"]),
             allowed(3, labels=["D", "U"]), allowed(4, labels=["D"]), allowed(5, labels=["X"])]
    strip = session_of(model_of(rows(SID1, specs)), SID1)["strip"]
    assert strip["known"] is True
    segs = strip["segments"]
    assert [s["state"] for s in segs] == ["D", "UD", "D", "other"]
    assert [s["from_seq"] for s in segs] == [1, 3, 5, 6]
    assert segs[1]["labels"] == ["D", "U"]
    for s in segs:
        assert s["state"] in ("none", "U", "D", "UD", "other")
        assert {"from_seq", "to_seq", "state", "labels"} <= set(s)


def test_strip_states_none_U_and_other():
    specs = [allowed(0, labels=[]), allowed(1, labels=["U"]), allowed(2, labels=["U", "X"])]
    segs = session_of(model_of(rows(SID1, specs)), SID1)["strip"]["segments"]
    assert [s["state"] for s in segs] == ["none", "U", "other"]


@pytest.mark.xfail(strict=False, reason="spec unclear: meaning of segment.to_seq (last row in the segment vs. "
                                        "row before the next segment); both agree only when rows are consecutive")
def test_strip_to_seq_is_the_last_row_of_the_segment():
    specs = [allowed(0, labels=["D"]), allowed(1, labels=["D"]), allowed(2, labels=["D", "U"])]
    segs = session_of(model_of(rows(SID1, specs)), SID1)["strip"]["segments"]
    assert segs[0]["from_seq"] == 1 and segs[0]["to_seq"] == 2 and segs[1]["from_seq"] == 3


def test_strip_is_unknown_without_labels_and_never_guessed():
    strip = session_of(model_of(rows(SID1, [allowed(0), allowed(1)])), SID1)["strip"]
    assert strip["known"] is False and strip["segments"] == [] and strip["truncated"] == 0


def test_session_end_does_not_start_or_extend_the_strip():
    strip = session_of(model_of(rows(SID1, [allowed(0)], end_labels=("D", "U"))), SID1)["strip"]
    assert strip["known"] is False


def test_rule_of_two_seq_is_the_first_row_with_that_control():
    specs = [allowed(0, labels=["D"]), blocked(control="egress", labels=["D"]),
             ev_row("approval_requested", tool="t", control="rule_of_two", labels=["D", "U"]),
             blocked(control="rule_of_two", labels=["D", "U"])]
    s = session_of(model_of(rows(SID1, specs)), SID1)
    assert s["rule_of_two_seq"] == 3
    assert session_of(model_of(rows(SID2, [allowed(0)])), SID2)["rule_of_two_seq"] is None


def test_labels_end_prefers_session_end_then_last_event_then_null():
    a = session_of(model_of(rows(SID1, [allowed(0, labels=["D"])], end_labels=("D", "U"))), SID1)
    assert a["labels_end"] == ["D", "U"]
    b = session_of(model_of(rows(SID1, [allowed(0, labels=["D"]), allowed(1, labels=["D", "U"])], end=False)), SID1)
    assert b["labels_end"] == ["D", "U"]
    c = session_of(model_of(rows(SID1, [allowed(0)], end=False)), SID1)
    assert c["labels_end"] is None


# =========================================================================== A3: blocks, approvals, quarantine, egress
def test_blocks_group_by_control_with_tools_and_reason_counts():
    specs = [blocked("egress", "mail.send_email", "recipient not allowed"),
             blocked("egress", "mail.send_email", "recipient not allowed"),
             blocked("egress", "files.read_file", "other reason"),
             blocked("flow", "mail.delete_emails", "needs approval")]
    m = model_of(rows(SID1, specs))
    by = {b["control"]: b for b in m["blocks"]}
    assert set(by) == {"egress", "flow"}
    assert by["egress"]["count"] == 3 and by["flow"]["count"] == 1
    assert sorted(by["egress"]["tools"]) == ["files.read_file", "mail.send_email"]
    reasons = {r["text"]: r["count"] for r in by["egress"]["reasons"]}
    assert reasons == {"recipient not allowed": 2, "other reason": 1}


def test_no_blocks_means_an_empty_list():
    assert model_of(rows(SID1, [allowed(0)]))["blocks"] == []


def test_egress_counts_hosts_with_first_sighting():
    specs = [allowed(0, host="a.example"), allowed(1, host="b.example"), blocked(host="a.example"),
             allowed(2, host="a.example")]
    m = model_of(rows(SID1, specs))
    by = {e["host"]: e for e in m["egress"]}
    assert by["a.example"]["count"] == 3 and by["b.example"]["count"] == 1
    assert by["a.example"]["first"] == {"sid": SID1, "seq": 1}
    assert by["b.example"]["first"] == {"sid": SID1, "seq": 2}


def approvals_of(asked, granted, stamped=0, control="rule_of_two"):
    specs = [ev_row("approval_requested", tool="t", control=control) for _ in range(asked)]
    specs += [ev_row("approval_granted", tool="t", control=control) for _ in range(granted)]
    specs += [ev_row("approval_stamped", tool="t", control=control) for _ in range(stamped)]
    m = model_of(rows(SID1, specs))
    return next(a for a in m["approvals"] if a["control"] == control)


def test_approval_rows_count_per_control():
    a = approvals_of(4, 3, 1)
    assert (a["asked"], a["granted"], a["stamped"]) == (4, 3, 1)
    assert a["rate_percent"] == 75


@pytest.mark.parametrize("asked,granted,rate,fatigue", [
    (10, 10, 100, True), (10, 9, 90, False), (20, 19, 95, True), (21, 19, 90, False),
    (40, 38, 95, True), (39, 37, 94, False), (9, 9, 100, False), (3, 1, 33, False)])
def test_approval_rate_is_never_rounded_up_and_fatigue_needs_ten_and_95_percent(asked, granted, rate, fatigue):
    a = approvals_of(asked, granted)
    assert a["rate_percent"] == rate
    assert a["fatigue"] is fatigue


def test_approval_rate_is_null_without_requests():
    a = approvals_of(0, 0, stamped=2)
    assert a["rate_percent"] is None and a["asked"] == 0 and a["stamped"] == 2


@pytest.mark.xfail(strict=False, reason="spec unclear: exact meaning of approvals[].unreviewed "
                                        "(assumed: stamped > 0, i.e. let through without a human)")
def test_unreviewed_marks_stamped_approvals():
    assert approvals_of(0, 0, stamped=2)["unreviewed"] is True
    assert approvals_of(2, 2, stamped=0)["unreviewed"] is False


def test_quarantine_rows():
    specs = [ev_row("server_quarantined", server="weather", reason="command changed"),
             ev_row("tool_quarantined", tool="weather.get_forecast", status="CHANGED")]
    m = model_of(rows(SID1, specs))
    assert len(m["quarantine"]) == 2
    q1, q2 = m["quarantine"]
    assert q1["sid"] == SID1 and q1["seq"] == 1 and q1["server"] == "weather" and q1["reason"] == "command changed"
    assert q2["seq"] == 2 and q2["tool"] == "weather.get_forecast"
    assert "server" in q1["kind"] and "tool" in q2["kind"]


# =========================================================================== A3: pseudo-sessions
def test_v1_rows_after_v2_are_not_a_session_and_count_as_unvouched():
    recs = rows(SID1, [allowed(0)]) + [{"ts": T0 + 99, "event": "call_allowed", "tool": "late.v1"}]
    m = model_of(recs)
    assert [s["sid"] for s in m["sessions"]] == [SID1]
    assert m["summary"]["sessions_unvouched"] == 1 and m["summary"]["sessions"] == 1
    assert any("v1_after_v2" in c for c in codes(m["chain"]["ordered"]))
    assert all(e["tool"] != "late.v1" for evs in m["events"].values() for e in evs)
    assert m["summary"]["allowed"] == 1


def test_v2_rows_without_a_valid_session_id_are_not_a_session():
    recs = rows(SID1, [allowed(0)]) + [{"v": 2, "session_id": "nope", "seq": 0, "ts": T0 + 5,
                                         "event": "call_allowed", "tool": "ghost.tool", "hash": "x", "prev_hash": "y"}]
    m = model_of(recs)
    assert [s["sid"] for s in m["sessions"]] == [SID1]
    assert m["summary"]["allowed"] == 1
    assert any("missing_session_id" in c for c in codes(m["chain"]["ordered"]))
    assert all(e["tool"] != "ghost.tool" for evs in m["events"].values() for e in evs)


def test_v1_log_is_modelled_with_has_v1_and_no_chain_warning():
    v1 = [{"ts": T0 + i, "event": "call_allowed", "tool": f"t{i}", "control": "egress", "reason": "ok"} for i in range(3)]
    m = model_of(v1)
    assert m["chain"]["has_v1"] is True
    assert m["chain"]["ok"] is True
    assert any(o["severity"] == "warning" for o in m["chain"]["ordered"])
    assert m["summary"]["sessions_unvouched"] == 0


# =========================================================================== A3: hostile log
HOSTILE = ("a\x00b\x1b[31m\x07\x08\x1f\x7f‮⁦⁩​‍﻿  \x85 　ᅟ"
           "⠀͏\U000e0041<script>alert(1)</script><img src=x onerror=1>\"'&amp;`${7*7}")


def hostile_records(include_surrogate=True):
    h = HOSTILE + ("\ud800" if include_surrogate else "")
    specs = [
        ("call_allowed", {"tool": h, "control": h, "reason": h, "destinations": [h, "ok.example"],
                          "labels": ["D", h], "labels_before": ["D", h], "args_sha256": h}),
        ("call_blocked", {"tool": "T" * 5000, "control": "C" * 300, "reason": "R" * 9999, "destinations": ["H" * 700]}),
        ("approval_requested", {"tool": h, "control": h, "mode": h, "labels": [h]}),
        ("server_quarantined", {"server": h, "reason": h}),
        ("tool_quarantined", {"tool": h, "status": h}),
        (h, {"tool": h}),
        ("owner_reply", {"tool": h, "reason": h, "arguments": {"to": SECRET}, "args": {"x": SECRET}, "body": SECRET}),
    ]
    return rows(SID1, specs, profile=h, policy=h,
                start_fields={"lock_sha256": h, "gateway_version": h, "protocol_version": h},
                end_fields={"labels": ["D", h]})


@pytest.mark.parametrize("surrogate", [True, False])
def test_hostile_log_leaves_no_dangerous_character_in_any_string(surrogate):
    m = model_of(hostile_records(surrogate))
    assert_pure_json(m)
    bad = [(s[:60], dangerous(s)) for s in walk_strings(m) if dangerous(s)]
    assert not bad, bad[:3]


def test_hostile_log_through_a_file_leaves_no_dangerous_character(tmp_path):
    p = write_log(tmp_path / "audit.jsonl", hostile_records(True), ascii_only=True)   # lone surrogate as \ud800 escape
    m = logmodel.load_model(p)
    assert_pure_json(m)
    bad = [(s[:60], dangerous(s)) for s in walk_strings(m) if dangerous(s)]
    assert not bad, bad[:3]


def test_hostile_values_are_shortened_with_an_ellipsis():
    m = model_of(hostile_records(False))
    e = next(e for e in m["events"][SID1] if e["kind"] == "call_blocked")
    assert len(e["tool"]) <= 201 and e["tool"].endswith("…")
    assert len(e["reason"]) <= 201 and e["reason"].endswith("…")
    assert len(e["control"]) <= 201 and e["control"].endswith("…")


def test_hostile_values_stay_bounded_even_when_every_character_expands():
    m = model_of(rows(SID1, [allowed(0, tool="‮" * 5000)]))
    e = next(e for e in m["events"][SID1] if e["kind"] == "call_allowed")
    assert len(e["tool"]) <= 12 * 201
    assert not dangerous(e["tool"]) and "\\u202e" in e["tool"]


def test_control_characters_become_visible_escapes_not_nothing():
    m = model_of(rows(SID1, [allowed(0, tool="a\x00b‮c")]))
    t = next(e for e in m["events"][SID1] if e["kind"] == "call_allowed")["tool"]
    assert t == "a\\u0000b\\u202ec"


def test_markup_is_kept_as_data_not_interpreted_or_dropped_silently():
    m = model_of(rows(SID1, [allowed(0, tool="<b>x</b>")]))
    t = next(e for e in m["events"][SID1] if e["kind"] == "call_allowed")["tool"]
    assert "x" in t and ("<b>" in t or "&lt;b&gt;" in t or "\\u003c" in t.lower())


def test_hostile_log_hash_and_field_values_do_not_break_verify_or_model():
    recs = hostile_records(False)
    assert ev.verify_log(recs)["ok"] is True
    assert model_of(recs, verify=ev.verify_log(recs))["chain"]["ok"] is True


def test_hostile_unvouched_session_ids_are_not_echoed_as_keys_or_anchors():
    evil = "‮<script>"
    recs = rows(SID1, [allowed(0)]) + rows(evil, [allowed(1)], ts0=T0 + 9)
    m = model_of(recs)
    assert evil not in m["events"] and all(evil not in s["anchor"] for s in m["sessions"])
    assert all(not dangerous(k) for k in walk_strings(m))


def test_unknown_fields_never_reach_the_model_and_arguments_are_never_shown():
    recs = rows(SID1, [allowed(0)])
    recs[1] = {**recs[1], "arguments": {"to": SECRET}, "args": {"city": SECRET}, "body": SECRET, "secret": SECRET}
    assert SECRET not in dumps(model_of(recs))
    assert SECRET not in dumps(model_of(hostile_records(False)))


# =========================================================================== consistency with the report
def report_numbers(html: str) -> dict:
    out = {}
    for label, value in re.findall(r'<th scope="row">([^<]+)</th><td class="n">([^<]+)</td>', html):
        out[label] = value
    return out


def egress_rows(html: str) -> dict:
    sec = html.split('<section id="egress">', 1)[1].split("</section>", 1)[0]
    res = {}
    for host, n, sent, where, allowed_flag in re.findall(
            r'<tr><td><code>(.*?)</code></td><td class="n">(\d+)</td><td class="n">(\d+)</td><td>(.*?)</td><td>(ja|nein|unbekannt)</td></tr>',
            sec):
        res[host] = (int(n), allowed_flag)
    return res


def consistency_records():
    a = rows(SID1, [allowed(0, host="yourcompany.example"), allowed(1, host="attacker.example"),
                    blocked("egress", host="attacker.example"), blocked("flow", tool="mail.delete_emails"),
                    ev_row("call_unknown", tool="nope"), ev_row("call_failed", tool="x.y", reason="boom"),
                    ev_row("approval_requested", tool="t", control="rule_of_two"),
                    ev_row("approval_granted", tool="t", control="rule_of_two"),
                    ev_row("approval_requested", tool="t", control="destructive"),
                    ev_row("approval_stamped", tool="t", control="destructive")])
    b = rows(SID2, [allowed(5, host="yourcompany.example"), blocked("egress", host="evil.example")],
             ts0=T0 + 500, profile="assistant")
    return a + b


@pytest.fixture
def consistency_policy(tmp_path):
    p = tmp_path / "gateway.toml"
    p.write_text('[gateway]\nowner = "tim@yourcompany.example"\negress_allow = ["yourcompany.example"]\n'
                 'audit_log = "audit.jsonl"\n', encoding="utf-8")
    return Policy.load(p)


def test_model_numbers_match_the_report(consistency_policy):
    recs = consistency_records()
    html = report.render(recs, policy=consistency_policy)
    nums = report_numbers(html)
    s = model_of(recs, policy=consistency_policy)["summary"]
    assert s["sessions"] == int(re.match(r"\d+", nums["Sessions"]).group())
    assert s["calls"] == int(nums["Aufrufe"])
    assert s["allowed"] == int(nums["erlaubt"])
    assert s["blocked"] == int(nums["blockiert"])
    assert s["asked"] == int(nums["gefragt"])
    assert s["stamped"] == int(nums["gestempelt"])
    assert s["granted"] == int(nums["freigegeben"])


def test_model_blocks_match_the_report(consistency_policy):
    recs = consistency_records()
    html = report.render(recs, policy=consistency_policy)
    total = int(re.search(r"(\d+) blockierte Aufrufe", html).group(1))
    m = model_of(recs, policy=consistency_policy)
    assert sum(b["count"] for b in m["blocks"]) == total == m["summary"]["blocked"]


def test_model_egress_matches_the_report(consistency_policy):
    recs = consistency_records()
    html = report.render(recs, policy=consistency_policy)
    want = egress_rows(html)
    assert want, "the report must show hosts"
    got = {e["host"]: (e["count"], {True: "ja", False: "nein", None: "unbekannt"}[e["allowed"]])
           for e in model_of(recs, policy=consistency_policy)["egress"]}
    assert got == want


def test_model_per_session_counts_match_the_report_table(consistency_policy):
    recs = consistency_records()
    html = report.render(recs, policy=consistency_policy)
    m = model_of(recs, policy=consistency_policy)
    for sid in (SID1, SID2):
        s = session_of(m, sid)
        row = next((r for r in html.split("<tr") if f'href="#s-{sid}"' in r and r.count('<td class="n">') >= 3), "")
        cell = re.search(r'(?:<td[^>]*>.*?</td>){3}<td class="n">(\d+)</td><td class="n">(\d+)</td><td class="n">(\d+)</td>',
                         row, re.S)
        assert cell, sid
        assert (s["calls"], s["blocked"], s["granted"]) == tuple(int(x) for x in cell.groups())


def test_model_and_report_agree_for_logs_with_unvouched_rows(consistency_policy):
    recs = consistency_records() + [{"ts": T0 + 900, "event": "call_allowed", "tool": "late.v1"}]
    html = report.render(recs, policy=consistency_policy)
    nums = report_numbers(html)
    s = model_of(recs, policy=consistency_policy)["summary"]
    assert s["sessions"] == int(re.match(r"\d+", nums["Sessions"]).group())
    assert s["calls"] == int(nums["Aufrufe"]) and s["sessions_unvouched"] == 1
    assert "nicht belegt" in nums["Sessions"]


def test_load_model_for_the_gateway_demo_log_matches_the_report(tmp_path, consistency_policy):
    p = write_log(tmp_path / "audit.jsonl", consistency_records())
    recs, bad = ev.load_log(p)
    nums = report_numbers(report.render(recs, verify=ev.verify_log(recs), policy=consistency_policy,
                                        source_sha256=report.source_sha256(p)))
    s = logmodel.load_model(p, policy=consistency_policy)["summary"]
    assert (s["calls"], s["blocked"], s["granted"], s["asked"]) == (
        int(nums["Aufrufe"]), int(nums["blockiert"]), int(nums["freigegeben"]), int(nums["gefragt"]))
