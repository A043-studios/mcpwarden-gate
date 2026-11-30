"""Part 3 of docs/SPEC-diff-explain.md: the flow marker in the model, the UI API and the dashboard.

Black-box, from the spec only. Uses the public `logmodel.build_model` / `load_model`, `logtail.LogTail`, the
real `python -m mcpwarden_ui` server and the delivered static files.

Assumptions (the spec leaves them open):
- the three new keys sit in each entry of `model["sessions"]` next to `rule_of_two_seq`.
- on `/api/v1/sessions/<sid>` the keys may sit at any depth of the answer (the spec says only
  "`/sessions` und `/model` liefern die Felder"): they are looked up recursively.
- a log row "triggers" when its `control` equals `integrity` or `rule_of_two` exactly, whatever the event
  kind (the existing `rule_of_two_seq` works the same way).
- the pseudo session `n1` (v1 rows) has no flow marker (like it has no `rule_of_two_seq`): marked unclear.
- the report is not touched in this stage: `src/mcpwarden_gate/report.py` has the SHA-256 it has at the base
  of stage 5a (`REPORT_SHA256` below; adapt it only if the report is changed on purpose).

Where the spec leaves something open the test is marked xfail(strict=False, reason="spec unclear: ...").
"""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import re
import signal
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from mcpwarden_gate import logmodel

ROOT = Path(__file__).resolve().parents[1]
SRC, UISRC = ROOT / "src", ROOT / "ui" / "src"
STATIC = UISRC / "mcpwarden_ui" / "static"
# Adapted on purpose (hardening, rest of 5a, H3): report.source_sha256 now IS evidence.source_sha256 (safe read: no
# FIFO, symlink or oversize file). That is the only change to report.py; the report output is bit-identical.
REPORT_SHA256 = "bb9d4abcca500094118f5ba70cc27991e25df5a9ebcb1990fbc79de9100583cd"
GENESIS = "mcpgate-evidence-v1"
T0 = 1_000_000_000.0
POLICY_A = hashlib.sha256(b"policy-a").hexdigest()
SID_I, SID_R, SID_B, SID_N, SID_W, SID_X = ("1111111111111111", "2222222222222222", "3333333333333333",
                                              "4444444444444444", "5555555555555555", "6666666666666666")
FLOW = {"rule_of_two", "integrity"}
KEYS = {"flow_trigger_seq", "flow_trigger_control", "flow_trigger_in_view"}
WINDOW = 2000


def unclear(why: str):
    return pytest.mark.xfail(strict=False, reason="spec unclear: " + why)


# =========================================================================== log builders
def _canon(body: dict) -> str:
    return json.dumps(body, sort_keys=True, ensure_ascii=False)


def _digest(prev: str, body: dict) -> str:
    return hashlib.sha256((prev + "\n" + _canon(body)).encode("utf-8", "surrogatepass")).hexdigest()


def rows(sid, specs, profile="inbox_summary", ts0=T0):
    seq_specs = [("session_start", {"policy_sha256": POLICY_A, "lock_sha256": "", "gateway_version": "1.0.0",
                                    "protocol_version": "2025-11-25"})]
    seq_specs += list(specs)
    seq_specs.append(("session_end", {"calls": len(specs), "blocked": 0, "approvals": 0, "labels": ["D", "U"]}))
    out, prev = [], GENESIS
    for seq, (event, fields) in enumerate(seq_specs):
        body = {"v": 2, "session_id": sid, "seq": seq, "ts": ts0 + seq, "event": event, **fields,
                "profile": profile, "identity": ""}
        d = _digest(prev, body)
        out.append({**body, "prev_hash": prev, "hash": d})
        prev = d
    return out


def write_log(path, records) -> Path:
    Path(path).write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in records), encoding="utf-8")
    return Path(path)


def plain(i=0):
    return ("call_allowed", {"tool": f"mail.read_{i}", "control": "", "reason": "", "labels_before": ["D"],
                             "labels": ["D"], "args_sha256": "0" * 16})


def egress():
    return ("call_blocked", {"tool": "mail.send_email", "control": "egress_allowlist", "reason": "not allowed"})


def trig(control, kind="call_blocked", tool="crm.update"):
    return (kind, {"tool": tool, "control": control, "reason": "flow", "labels_before": ["U"], "labels": ["U"]})


def session(model, sid):
    return next(s for s in model["sessions"] if s["sid"] == sid)


def model_of(records, **kw):
    return logmodel.build_model(records, **kw)


def first_control(specs_rows, wanted):
    """(seq, control) of the first row (after the start row) whose `control` is in ``wanted``."""
    for r in specs_rows:
        if r.get("control") in wanted:
            return r["seq"], r["control"]
    return None, None


# =========================================================================== model: the four cases and the order
@pytest.mark.parametrize("name,specs,flow_seq,flow_control,r2_seq", [
    ("none", [plain(0), egress(), plain(1)], None, None, None),
    ("only_integrity", [plain(0), trig("integrity"), plain(1)], 2, "integrity", None),
    ("only_rule_of_two", [plain(0), trig("rule_of_two"), plain(1)], 2, "rule_of_two", 2),
    ("both_integrity_first", [trig("integrity"), plain(0), trig("rule_of_two")], 1, "integrity", 3),
    ("both_rule_of_two_first", [trig("rule_of_two"), trig("integrity"), plain(0)], 1, "rule_of_two", 1),
    ("integrity_twice", [plain(0), trig("integrity"), trig("integrity"), plain(1)], 2, "integrity", None),
    ("rule_of_two_twice", [plain(0), trig("rule_of_two"), trig("rule_of_two")], 2, "rule_of_two", 2),
    ("first_row", [trig("integrity")], 1, "integrity", None),
    ("last_row", [plain(0), plain(1), plain(2), trig("rule_of_two")], 4, "rule_of_two", 4),
    ("integrity_then_late_rule_of_two", [trig("integrity"), plain(0), plain(1), plain(2), trig("rule_of_two")], 1,
     "integrity", 5),
])
def test_flow_trigger_fields(name, specs, flow_seq, flow_control, r2_seq):
    s = session(model_of(rows(SID_I, specs)), SID_I)
    assert s["flow_trigger_seq"] == flow_seq
    assert s["flow_trigger_control"] == flow_control
    assert s["rule_of_two_seq"] == r2_seq                       # unchanged: only `rule_of_two` counts
    assert s["flow_trigger_in_view"] is (flow_seq is not None)
    assert s["rule_of_two_in_view"] is (r2_seq is not None)


@pytest.mark.parametrize("kind", ["call_blocked", "approval_requested", "approval_stamped", "approval_granted",
                                  "call_allowed", "call_denied", "call_failed"])
@pytest.mark.parametrize("control", ["integrity", "rule_of_two"])
def test_the_trigger_is_the_first_row_with_the_control_whatever_its_event_kind(kind, control):
    s = session(model_of(rows(SID_I, [plain(0), trig(control, kind=kind)])), SID_I)
    assert (s["flow_trigger_seq"], s["flow_trigger_control"]) == (2, control)


def test_an_earlier_row_of_another_control_does_not_trigger():
    specs = [("call_blocked", {"tool": "x.y", "control": c, "reason": "r"}) for c in
             ("egress_allowlist", "least_privilege", "pinning", "circuit_breaker", "destructive", "input_limits", "")]
    s = session(model_of(rows(SID_I, specs + [trig("integrity")])), SID_I)
    assert (s["flow_trigger_seq"], s["flow_trigger_control"]) == (len(specs) + 1, "integrity")


@pytest.mark.parametrize("control", ["Integrity", "INTEGRITY", "integrity ", " integrity", "rule-of-two", "ruleoftwo",
                                     "rule_of_two‮", "integrity\x00", "integrity\n", "integri", "flow", None, 7,
                                     ["integrity"], {"integrity": 1}, True])
def test_only_the_exact_control_names_trigger(control):
    specs = [("call_blocked", {"tool": "x.y", "control": control, "reason": "r"}), plain(0)]
    s = session(model_of(rows(SID_I, specs)), SID_I)
    assert s["flow_trigger_seq"] is None and s["flow_trigger_control"] is None
    assert s["flow_trigger_in_view"] is False and s["rule_of_two_seq"] is None


def test_a_row_without_a_control_field_does_not_trigger():
    specs = [("call_blocked", {"tool": "x.y", "reason": "r"}), ("call_allowed", {"tool": "x.z"})]
    s = session(model_of(rows(SID_I, specs)), SID_I)
    assert s["flow_trigger_seq"] is None and s["flow_trigger_control"] is None


def test_every_session_has_the_three_keys_with_the_documented_types():
    recs = (rows(SID_I, [plain(0), trig("integrity")]) + rows(SID_R, [trig("rule_of_two")], ts0=T0 + 100)
            + rows(SID_N, [plain(0)], ts0=T0 + 200))
    m = model_of(recs)
    assert len(m["sessions"]) == 3
    for s in m["sessions"]:
        assert KEYS <= set(s), set(s)
        assert s["flow_trigger_seq"] is None or (isinstance(s["flow_trigger_seq"], int) and not isinstance(s["flow_trigger_seq"], bool))
        assert s["flow_trigger_control"] in (None, "integrity", "rule_of_two")
        assert isinstance(s["flow_trigger_in_view"], bool)
        assert (s["flow_trigger_seq"] is None) == (s["flow_trigger_control"] is None)
        # the old keys are still there
        assert {"sid", "anchor", "rule_of_two_seq", "rule_of_two_in_view", "labels_end", "strip"} <= set(s)


def test_sessions_are_independent():
    recs = (rows(SID_I, [plain(0), trig("integrity")]) + rows(SID_R, [trig("rule_of_two"), trig("integrity")], ts0=T0 + 100)
            + rows(SID_N, [plain(0), egress()], ts0=T0 + 200))
    m = model_of(recs)
    assert (session(m, SID_I)["flow_trigger_seq"], session(m, SID_I)["flow_trigger_control"]) == (2, "integrity")
    assert (session(m, SID_R)["flow_trigger_seq"], session(m, SID_R)["flow_trigger_control"]) == (1, "rule_of_two")
    assert session(m, SID_N)["flow_trigger_seq"] is None
    assert session(m, SID_I)["rule_of_two_seq"] is None and session(m, SID_R)["rule_of_two_seq"] == 1


def test_a_trigger_in_another_session_does_not_leak():
    recs = rows(SID_I, [trig("integrity")]) + rows(SID_N, [plain(0)], ts0=T0 + 100)
    assert session(model_of(recs), SID_N)["flow_trigger_control"] is None


def test_the_flow_marker_does_not_change_the_other_counts():
    specs = [plain(0), trig("integrity"), trig("rule_of_two"), egress(), plain(1)]
    a = model_of(rows(SID_I, specs))
    b = model_of(rows(SID_I, [plain(0), ("call_blocked", {"tool": "crm.update", "control": "x", "reason": "r"}),
                              ("call_blocked", {"tool": "crm.update", "control": "y", "reason": "r"}), egress(), plain(1)]))
    sa, sb = session(a, SID_I), session(b, SID_I)
    for k in ("events", "calls", "blocked", "asked", "stamped", "granted", "labels_end", "state"):
        assert sa[k] == sb[k], k


# =========================================================================== model: the 2,000-event window
def long_specs(n_before, trigger, n_after, control="integrity"):
    return [plain(i % 5) for i in range(n_before)] + ([trigger] if trigger else []) + [plain(i % 5) for i in range(n_after)]


@pytest.mark.parametrize("control", ["integrity", "rule_of_two"])
def test_a_trigger_outside_the_window_keeps_its_real_seq_but_is_not_in_view(control):
    m = model_of(rows(SID_W, long_specs(0, trig(control), 2500)))
    s = session(m, SID_W)
    assert s["events_truncated"] > 0
    assert s["flow_trigger_seq"] == 1 and s["flow_trigger_control"] == control
    assert s["flow_trigger_in_view"] is False
    assert s["first_kept_seq"] > 1
    assert all(e["seq"] != 1 for e in m["events"][SID_W])
    if control == "rule_of_two":
        assert s["rule_of_two_seq"] == 1 and s["rule_of_two_in_view"] is False       # unchanged behaviour


def test_integrity_outside_the_window_leaves_the_rule_of_two_fields_alone():
    s = session(model_of(rows(SID_W, long_specs(0, trig("integrity"), 2500))), SID_W)
    assert s["rule_of_two_seq"] is None and s["rule_of_two_in_view"] is False


@pytest.mark.parametrize("control", ["integrity", "rule_of_two"])
def test_a_trigger_inside_the_window_is_in_view(control):
    m = model_of(rows(SID_W, long_specs(2500, trig(control), 5)))
    s = session(m, SID_W)
    assert s["events_truncated"] > 0
    assert s["flow_trigger_seq"] == 2501 and s["flow_trigger_control"] == control
    assert s["flow_trigger_in_view"] is True
    assert any(e["seq"] == 2501 for e in m["events"][SID_W])


@pytest.mark.parametrize("position", [1, 500, 598, 599, 600, 601, 602, 603, 604, 1500, 2599, 2600])
def test_in_view_is_exactly_whether_the_row_is_on_the_timeline(position):
    total = 2600
    specs = long_specs(position - 1, trig("integrity"), total - position)
    m = model_of(rows(SID_W, specs))
    s = session(m, SID_W)
    on_timeline = any(e["seq"] == position for e in m["events"][SID_W])
    assert s["flow_trigger_seq"] == position
    assert s["flow_trigger_in_view"] is on_timeline
    # the same definition as the existing mark
    r2 = session(model_of(rows(SID_W, long_specs(position - 1, trig("rule_of_two"), total - position))), SID_W)
    assert r2["rule_of_two_in_view"] is on_timeline
    assert r2["flow_trigger_in_view"] is on_timeline


def test_in_view_matches_the_rule_of_two_flag_when_rule_of_two_is_the_only_trigger():
    for n_before in (0, 10, 700, 2400):
        s = session(model_of(rows(SID_W, long_specs(n_before, trig("rule_of_two"), 2500 - n_before))), SID_W)
        assert s["flow_trigger_in_view"] == s["rule_of_two_in_view"]
        assert s["flow_trigger_seq"] == s["rule_of_two_seq"]


def test_the_first_trigger_wins_even_when_it_is_out_of_view_and_a_later_one_is_in_view():
    specs = [trig("integrity")] + long_specs(0, None, 2500) + [trig("rule_of_two")]
    s = session(model_of(rows(SID_W, specs)), SID_W)
    assert (s["flow_trigger_seq"], s["flow_trigger_control"]) == (1, "integrity")
    assert s["flow_trigger_in_view"] is False
    assert s["rule_of_two_seq"] == 2502 and s["rule_of_two_in_view"] is True


# =========================================================================== model: other sources and shape
def test_the_model_is_json_and_deterministic_with_the_new_keys():
    recs = rows(SID_I, [plain(0), trig("integrity")]) + rows(SID_R, [trig("rule_of_two")], ts0=T0 + 100)
    a, b = model_of(recs), model_of(recs)
    assert json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)
    assert all(KEYS <= set(s) for s in a["sessions"])


def test_load_model_of_a_file_and_of_a_directory_carry_the_fields(tmp_path):
    ra = rows(SID_I, [plain(0), trig("integrity")])
    rb = rows(SID_R, [trig("rule_of_two")], ts0=T0 + 100)
    f = write_log(tmp_path / "audit.jsonl", ra + rb)
    d = tmp_path / "logs"
    d.mkdir()
    write_log(d / f"{SID_I}.jsonl", ra)
    write_log(d / f"{SID_R}.jsonl", rb)
    for src in (f, d):
        m = logmodel.load_model(src)
        assert (session(m, SID_I)["flow_trigger_seq"], session(m, SID_I)["flow_trigger_control"]) == (2, "integrity")
        assert (session(m, SID_R)["flow_trigger_seq"], session(m, SID_R)["flow_trigger_control"]) == (1, "rule_of_two")


def test_the_live_reader_model_has_the_same_fields(tmp_path):
    from mcpwarden_gate.logtail import LogTail
    recs = rows(SID_I, [plain(0), trig("integrity")]) + rows(SID_R, [trig("rule_of_two")], ts0=T0 + 100)
    f = write_log(tmp_path / "audit.jsonl", recs)
    tail = LogTail(f)
    tail.poll()
    live = tail.model()
    static = logmodel.load_model(f)
    for sid in (SID_I, SID_R):
        for k in KEYS | {"rule_of_two_seq", "rule_of_two_in_view"}:
            assert session(live, sid)[k] == session(static, sid)[k], (sid, k)


def test_the_live_reader_sees_the_trigger_when_it_arrives(tmp_path):
    from mcpwarden_gate.logtail import LogTail
    recs = rows(SID_I, [plain(0), trig("integrity")], )
    f = tmp_path / "audit.jsonl"
    write_log(f, recs[:2])
    tail = LogTail(f)
    tail.poll()
    assert session(tail.model(), SID_I)["flow_trigger_seq"] is None
    write_log(f, recs)
    tail.poll()
    s = session(tail.model(), SID_I)
    assert (s["flow_trigger_seq"], s["flow_trigger_control"]) == (2, "integrity")


@unclear("the pseudo session of v1 rows has no rule_of_two_seq either; the flow marker is not named for it")
def test_the_pseudo_session_of_v1_rows_has_no_flow_marker():
    v1 = [{"ts": T0 + i, "event": "call_blocked", "tool": f"t{i}", "control": c, "reason": "r"}
          for i, c in enumerate(["integrity", "rule_of_two"])]
    m = model_of(v1)
    s = session(m, "n1")
    assert s["rule_of_two_seq"] is None
    assert s.get("flow_trigger_seq") is None and s.get("flow_trigger_control") is None


def test_v1_rows_after_v2_rows_do_not_create_a_trigger():
    recs = rows(SID_I, [plain(0)]) + [{"ts": T0 + 99, "event": "call_blocked", "tool": "late", "control": "integrity"}]
    s = session(model_of(recs), SID_I)
    assert s["flow_trigger_seq"] is None and s["flow_trigger_control"] is None


def test_a_row_of_a_foreign_session_in_a_file_does_not_trigger_here():
    a = rows(SID_I, [plain(0), plain(1)])
    b = rows(SID_R, [trig("integrity")], ts0=T0 + 50)
    mixed = a[:2] + [b[1]] + a[2:]
    s = session(model_of(mixed), SID_I)
    assert s["flow_trigger_control"] is None or s["flow_trigger_seq"] != 2


def test_hostile_control_values_never_break_the_model():
    specs = [("call_blocked", {"tool": "x.y", "control": c, "reason": "r"}) for c in
             ["‮integrity", "integrity" * 5000, {"a": ["b"] * 100}, [[[[]]]], 10 ** 30, -1.5, "", "\ud800"]]
    m = model_of(rows(SID_I, specs + [trig("rule_of_two")]))
    s = session(m, SID_I)
    assert (s["flow_trigger_seq"], s["flow_trigger_control"]) == (len(specs) + 1, "rule_of_two")
    json.dumps(m)


# =========================================================================== the report is not touched
def test_the_report_module_is_unchanged_in_this_stage():
    assert hashlib.sha256((SRC / "mcpwarden_gate" / "report.py").read_bytes()).hexdigest() == REPORT_SHA256


def test_the_report_does_not_learn_the_flow_marker():
    text = (SRC / "mcpwarden_gate" / "report.py").read_text(encoding="utf-8")
    assert "flow_trigger" not in text


def test_the_report_limits_name_the_difference():
    text = (ROOT / "docs" / "report-limits.md").read_text(encoding="utf-8").lower()
    assert "integrity" in text and ("flow" in text), "docs/report-limits.md must name that the report does not mark `integrity`"


# =========================================================================== API: the real server
def _read_first_line(proc, timeout=30.0):
    box = []
    t = threading.Thread(target=lambda: box.append(proc.stdout.readline()), daemon=True)
    t.start()
    t.join(timeout)
    return box[0] if box else ""


class Server:
    def __init__(self, log: Path):
        env = {**os.environ, "PYTHONPATH": f"{SRC}{os.pathsep}{UISRC}"}
        self.proc = subprocess.Popen([sys.executable, "-m", "mcpwarden_ui", "--log", str(log), "--port", "0", "--no-open"],
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
        line = _read_first_line(self.proc)
        m = re.search(r"http://127\.0\.0\.1:(\d+)/#t=([A-Za-z0-9_\-]+)", line)
        if not m:
            self.close()
            raise AssertionError(f"no start-up line: {line!r}")
        self.port, self.token = int(m.group(1)), m.group(2)

    def get(self, path, auth=True):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        try:
            conn.request("GET", path, headers={"Authorization": f"Bearer {self.token}"} if auth else {})
            r = conn.getresponse()
            return r.status, r.read()
        finally:
            conn.close()

    def json(self, path):
        status, body = self.get(path)
        assert status == 200, (path, status, body[:200])
        return json.loads(body)

    def close(self):
        if self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        for f in (self.proc.stdout, self.proc.stderr):
            try:
                f.close()
            except Exception:
                pass


def api_records():
    return (rows(SID_I, [plain(0), trig("integrity"), plain(1)], ts0=T0)
            + rows(SID_R, [plain(0), trig("rule_of_two")], ts0=T0 + 100)
            + rows(SID_B, [trig("integrity"), plain(0), trig("rule_of_two")], ts0=T0 + 200)
            + rows(SID_N, [plain(0), egress()], ts0=T0 + 300)
            + rows(SID_W, [trig("integrity")] + [plain(i % 5) for i in range(2500)], ts0=T0 + 400)
            + rows(SID_X, [plain(i % 5) for i in range(2300)] + [trig("rule_of_two")], ts0=T0 + 5000))


API_EXPECT = {
    SID_I: (2, "integrity", True, None),
    SID_R: (2, "rule_of_two", True, 2),
    SID_B: (1, "integrity", True, 3),
    SID_N: (None, None, False, None),
    SID_W: (1, "integrity", False, None),
    SID_X: (2301, "rule_of_two", True, 2301),
}


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    log = write_log(tmp_path_factory.mktemp("flowlog") / "audit.jsonl", api_records())
    srv = Server(log)
    srv.log = log
    yield srv
    srv.close()


def find_key(doc, key):
    out = []
    stack = [doc]
    while stack:
        x = stack.pop()
        if isinstance(x, dict):
            if key in x:
                out.append(x[key])
            stack.extend(x.values())
        elif isinstance(x, list):
            stack.extend(x)
    return out


@pytest.mark.parametrize("sid", list(API_EXPECT))
def test_api_model_has_the_flow_fields(sid, server):
    m = server.json("/api/v1/model")
    s = next(x for x in m["sessions"] if x["sid"] == sid)
    seq, control, in_view, r2 = API_EXPECT[sid]
    assert s["flow_trigger_seq"] == seq
    assert s["flow_trigger_control"] == control
    assert s["flow_trigger_in_view"] is in_view
    assert s["rule_of_two_seq"] == r2


def test_api_model_equals_the_model_of_the_same_log(server):
    api = server.json("/api/v1/model")
    direct = logmodel.load_model(server.log)
    for s in direct["sessions"]:
        a = next(x for x in api["sessions"] if x["sid"] == s["sid"])
        for k in KEYS | {"rule_of_two_seq", "rule_of_two_in_view"}:
            assert a[k] == s[k], (s["sid"], k)


@pytest.mark.parametrize("sid", list(API_EXPECT))
def test_api_session_answer_has_the_flow_fields(sid, server):
    # the fields are part of the session rows of /api/v1/model (sessions[]), not of the event page
    # /api/v1/sessions/<sid> (Review 5a, T): see docs/SPEC-diff-explain.md part 3
    m = server.json("/api/v1/model")
    sess = next(x for x in m["sessions"] if x["sid"] == sid)
    seq, control, in_view, _ = API_EXPECT[sid]
    assert find_key(sess, "flow_trigger_seq") == [seq], sess.keys()
    assert find_key(sess, "flow_trigger_control") == [control]
    assert find_key(sess, "flow_trigger_in_view") == [in_view]


@unclear("the spec says `/sessions` and `/model`; only `/api/v1/sessions/<sid>` exists as a path today")
def test_api_sessions_list_endpoint_has_the_flow_fields(server):
    status, body = server.get("/api/v1/sessions")
    assert status == 200
    doc = json.loads(body)
    assert find_key(doc, "flow_trigger_seq")


def test_api_requires_the_token_for_the_flow_fields(server):
    status, body = server.get("/api/v1/model", auth=False)
    assert status == 401 and b"flow_trigger" not in body


def test_api_answers_do_not_contain_argument_values_or_raw_controls(server):
    body = server.get("/api/v1/model")[1].decode("utf-8")
    assert "\x1b" not in body and "‮" not in body


# =========================================================================== static check of the delivered frontend
FRONTEND_SRC = UISRC.parent / "frontend" / "src"        # the interface is React (docs/SPEC-ui2.md): its own source text


def js_files():
    return sorted(p for p in FRONTEND_SRC.rglob("*") if p.suffix in (".ts", ".tsx") and ".test." not in p.name
                  and "mock" not in p.parts)


def all_frontend_text() -> str:
    return "\n".join(p.read_text(encoding="utf-8") for p in js_files())


def test_the_frontend_names_the_card_flow_schutz():
    assert "Flow-Schutz" in all_frontend_text()


def test_the_flow_schutz_card_lives_in_the_session_view():
    # the card is a component of the session page (pages/session.tsx), its words are in i18n/de.ts
    assert "FlowCard" in (FRONTEND_SRC / "pages" / "session.tsx").read_text(encoding="utf-8")
    assert "Flow-Schutz" in (FRONTEND_SRC / "i18n" / "de.ts").read_text(encoding="utf-8")


def test_the_frontend_reads_the_model_fields_it_shows():
    text = all_frontend_text()
    for key in ("flow_trigger_seq", "flow_trigger_control"):
        assert key in text, key
    assert "flow_trigger_in_view" in text


def test_the_texts_for_triggered_and_not_triggered():
    text = all_frontend_text()
    assert "ausgelöst bei seq" in text, "spec text: ausgelöst bei seq N (Kontrolle ...)"
    assert "nicht ausgelöst" in text


def test_the_control_name_is_not_hard_coded_in_the_card_text():
    text = all_frontend_text()
    # (the old strip title for the Rule of Two may keep its own wording: only the card's form is checked)
    for literal in ("Kontrolle integrity", "(Kontrolle rule_of_two)", "(Kontrolle integrity)"):
        assert literal not in text, literal


@unclear("how the card text is assembled (template string, concatenation, helper) is not specified")
def test_the_control_name_comes_from_the_model_next_to_the_trigger_text():
    text = all_frontend_text()
    assert re.search(r"ausgelöst bei seq.{0,400}flow_trigger_control|flow_trigger_control.{0,400}ausgelöst bei seq", text, re.S)


@unclear("where exactly the strip legend lives is not specified")
def test_the_label_strip_marks_the_first_trigger_and_the_legend_says_so():
    strip = (FRONTEND_SRC / "components" / "session-strip.tsx").read_text(encoding="utf-8")
    views = (FRONTEND_SRC / "pages" / "session.tsx").read_text(encoding="utf-8")
    assert "flow_trigger" in strip or "flow_trigger" in views
    assert re.search(r"(?i)flow", strip), "the strip's mark/legend should speak of the flow protection"


def test_the_frontend_never_uses_storage_or_innerhtml_for_the_new_texts():
    text = all_frontend_text()
    assert "sessionStorage" not in text and "innerHTML" not in text and "dangerouslySetInnerHTML" not in text
    assert "localStorage" not in (FRONTEND_SRC / "pages" / "session.tsx").read_text(encoding="utf-8")   # only the theme uses it


def test_the_delivered_frontend_is_the_checked_one(server):
    """The build really is served (no token) and is the checked-in one; the bundle carries the card's field names."""
    import hashlib
    import json
    status, body = server.get("/", auth=False)
    assert status == 200
    manifest = json.loads((STATIC / "manifest.json").read_text(encoding="utf-8"))
    served = {}
    for f in manifest["files"]:
        st, data = server.get("/" + f["path"], auth=False)
        assert st == 200, f["path"]
        assert hashlib.sha256(data).hexdigest() == f["sha256"], f["path"]
        served[f["path"]] = data
    joined = "\n".join(d.decode("utf-8") for k, d in served.items() if k.endswith(".js"))
    assert "Flow-Schutz" in joined and "flow_trigger_seq" in joined
