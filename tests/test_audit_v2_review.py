"""Regression tests for the review of Audit v2 (findings I1-I7, P1-P4, S1, S2, S4).

Each test fails on the code before the review fixes and encodes one finding.
"""

import copy
import hashlib
import io
import json
import os
import queue
import stat
from pathlib import Path

import pytest

from mcpwarden_gate import __main__ as cli
from mcpwarden_gate import evidence as ev
from mcpwarden_gate import policygen
from mcpwarden_gate.audit import Audit
from mcpwarden_gate.config import Policy
from mcpwarden_gate.gateway import Gateway
from mcpwarden_gate.policy import ToolInfo, decide, Session
from mcpwarden_gate.stdio import RpcError

ROOT = Path(__file__).resolve().parents[1]


def _session(audit: Audit, n: int = 2) -> None:
    audit.log("session_start", policy_sha256="x", lock_sha256="", gateway_version="1", protocol_version="p")
    for i in range(n):
        audit.log("call_allowed", tool="t", args={"i": i})
    audit.log("session_end", calls=n, blocked=0, approvals=0, labels=["D"])


def _good() -> list[dict]:
    a = Audit(None)
    a.profile = "p"
    _session(a)
    return copy.deepcopy(a.events)


def _problems(recs, **kw) -> str:
    return " ".join(ev.verify_log(recs, **kw)["problems"])


def _rehash(recs: list[dict]) -> None:
    prev = "mcpgate-evidence-v1"
    for r in recs:
        r["prev_hash"] = prev
        body = {k: v for k, v in r.items() if k not in ("hash", "prev_hash")}
        r["hash"] = hashlib.sha256((prev + "\n" + json.dumps(body, sort_keys=True, ensure_ascii=False)).encode()).hexdigest()
        prev = r["hash"]


def _bare_policy(audit_log) -> Policy:
    pol = Policy.load(ROOT / "tests" / "fixture.toml")
    pol.servers, pol.audit_log = {}, audit_log
    return pol


def _gateway(msgs, audit, profile="assistant") -> Gateway:
    pol = _bare_policy(None)
    stdin = io.StringIO("".join(json.dumps(m) + "\n" for m in msgs))
    return Gateway(pol, profile, stdin=stdin, stdout=io.StringIO(), audit=audit)


INIT = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}}


# =========================================================================== I1
def test_i1_v2_row_without_session_id_is_a_problem():
    recs = _good()
    for r in recs:
        r.pop("session_id")
    res = ev.verify_log(recs)
    assert not res["ok"] and "missing_session_id" in " ".join(res["problems"])


def test_i1_v2_row_with_malformed_session_id_is_a_problem():
    recs = _good()
    recs[1]["session_id"] = "not-hex"
    assert "missing_session_id" in _problems(recs)
    recs = _good()
    recs[1]["session_id"] = 7
    assert "missing_session_id" in _problems(recs)


def test_i1_v1_row_after_a_v2_row_is_a_problem():
    recs = _good() + [{"ts": 1.0, "event": "call_allowed", "tool": "forged.tool", "destinations": ["evil.example"]}]
    assert "v1_after_v2" in _problems(recs)


def test_i1_v1_prefix_before_v2_rows_stays_valid():
    legacy = [{"ts": 1.0, "event": "call_allowed", "tool": "old.tool"}]
    res = ev.verify_log(legacy + _good())
    assert res["ok"] and any("no chain (v1)" in w for w in res["warnings"])


def test_i1_every_v1_row_is_a_problem_in_directory_mode():
    legacy = [{"ts": 1.0, "event": "call_allowed", "tool": "old.tool"}]
    assert not ev.verify_log(legacy, directory=True)["ok"]
    assert ev.verify_log(legacy)["ok"]


def test_i1_a_real_session_called_v1_is_not_the_pseudo_session():
    recs = _good()
    for r in recs:
        r["session_id"] = "v1"
        r["tool"] = "X" if "tool" in r else None
        if r["tool"] is None:
            del r["tool"]
    res = ev.verify_log(recs)
    text = " ".join(res["problems"])
    assert not res["ok"]
    assert "missing_session_id" in text           # "v1" is not a valid id
    assert "hash_mismatch" in text                # and it is still checked like any session
    assert not any("no chain (v1)" in w for w in res["warnings"])


def test_i1_forged_v1_rows_in_a_v2_log_are_no_decisions():
    forged = {"ts": 1.0, "event": "call_allowed", "tool": "forged.tool", "destinations": ["evil.example"]}
    recs = _good() + [forged]
    assert all(d["tool"] != "forged.tool" for d in ev.decisions(recs))
    assert ev.foreign_sends(recs, ["company.com"]) == []
    text = ev.report(recs, ["company.com"])
    assert "evil.example" not in text and "forged.tool" not in text


def test_i1_rows_with_v2_but_no_valid_session_are_no_decisions():
    recs = _good()
    for r in recs:
        r.pop("session_id")
    assert ev.decisions(recs) == []


def test_i1_legacy_v1_log_still_gives_decisions():
    legacy = [{"ts": 1.0, "event": "call_denied", "tool": "old.tool", "destinations": []}]
    assert [d["tool"] for d in ev.decisions(legacy)] == ["old.tool"]


# =========================================================================== I2
def test_i2_rows_after_session_end_are_a_problem():
    a = Audit(None)
    _session(a)
    a.log("call_allowed", tool="late")
    assert "after_session_end" in _problems(a.events)


def test_i2_session_start_after_seq_zero_is_a_problem():
    a = Audit(None)
    a.log("session_start")
    a.log("session_start")
    a.log("session_end")
    assert "dup_session_start" in _problems(a.events)


def test_i2_second_session_end_is_a_problem():
    a = Audit(None)
    _session(a)
    a.log("session_end")
    assert "dup_session_end" in _problems(a.events)


def test_i2_gateway_writes_nothing_after_the_session_ended():
    a = Audit(None)
    gw = _gateway([INIT], a)
    gw.serve()
    before = len(a.events)
    assert a.events[-1]["event"] == "session_end"
    gw.stdin = io.StringIO(json.dumps({"jsonrpc": "2.0", "id": 5, "method": "tools/call",
                                       "params": {"name": "evil.tool", "arguments": {"to": "x@attacker.example"}}}) + "\n")
    with pytest.raises(RuntimeError):
        gw.serve()
    with pytest.raises(RpcError):
        gw.handle("tools/call", {"name": "evil.tool", "arguments": {}})
    gw.call({"name": "evil.tool", "arguments": {}}, False)     # direct use: still nothing is written
    assert len(a.events) == before
    assert ev.verify_log(a.events)["ok"]


def test_i2_limits_document_append_and_truncate_plus_append():
    text = (ROOT / "docs" / "audit-v2-limits.md").read_text(encoding="utf-8").lower()
    assert "anhängen" in text and "abschneiden" in text and "after_session_end" in text


# =========================================================================== I3
@pytest.mark.parametrize("ch", [" ", " ", "\u0085", "\x0b", "\x0c", "\x1c"])
def test_i3_unicode_line_separators_in_a_field_do_not_split_the_row(tmp_path, ch):
    f = tmp_path / "u.jsonl"
    a = Audit(f)
    a.log("session_start")
    a.log("call_unknown", tool="x" + ch + "y")
    a.log("session_end")
    recs, bad = ev.load_log(f)
    assert bad == [] and len(recs) == 3
    assert recs[1]["tool"] == "x" + ch + "y"
    assert ev.verify_log(recs)["ok"]


def test_i3_invalid_utf8_is_a_problem_not_a_traceback(tmp_path):
    f = tmp_path / "b.jsonl"
    a = Audit(f)
    _session(a)
    f.write_bytes(f.read_bytes() + b'\xff\xfe\n')
    recs, bad = ev.load_log(f)
    assert len(recs) == 4 and len(bad) == 1


def test_i3_crlf_line_endings_and_blank_lines(tmp_path):
    f = tmp_path / "c.jsonl"
    a = Audit(f)
    _session(a)
    f.write_bytes(f.read_bytes().replace(b"\n", b"\r\n") + b"\r\n\r\n")
    recs, bad = ev.load_log(f)
    assert bad == [] and len(recs) == 4 and ev.verify_log(recs)["ok"]


# =========================================================================== I4
def _cli_policy(tmp_path, audit_log="audit.jsonl") -> Path:
    toml = (ROOT / "tests" / "fixture.toml").read_text().replace('audit_log = "audit.jsonl"', f'audit_log = "{audit_log}"')
    p = tmp_path / "gateway.toml"
    p.write_text(toml)
    return p


def _garbage_log(tmp_path) -> Path:
    pol = _cli_policy(tmp_path)
    f = tmp_path / "audit.jsonl"
    a = Audit(f)
    _session(a)
    lines = f.read_text().splitlines()
    lines[2] = "GARBAGE"
    f.write_text("\n".join(lines) + "\n")
    return pol


def test_i4_seal_refuses_a_log_with_unparsable_lines(tmp_path, capsys):
    pol = _garbage_log(tmp_path)
    out = tmp_path / "seal.json"
    assert cli.main(["evidence", "--policy", str(pol), "--seal", str(out)]) == 1
    assert not out.exists()
    assert "unparsable" in capsys.readouterr().err


def test_i4_seal_force_seals_with_a_warning(tmp_path, capsys):
    pol = _garbage_log(tmp_path)
    out = tmp_path / "seal.json"
    assert cli.main(["evidence", "--policy", str(pol), "--seal", str(out), "--force"]) == 0
    assert out.exists() and json.loads(out.read_text())["count"] == 3
    cap = capsys.readouterr()
    assert "unparsable" in (cap.out + cap.err).lower() and "WARNING" in cap.out


def test_i4_report_names_unparsable_lines_and_warns_on_stderr(tmp_path, capsys):
    pol = _garbage_log(tmp_path)
    assert cli.main(["evidence", "--policy", str(pol)]) == 0
    cap = capsys.readouterr()
    assert "1 unparsable lines" in cap.out and "unparsable" in cap.err


def test_i4_clean_log_seals_without_force(tmp_path):
    pol = _cli_policy(tmp_path)
    _session(Audit(tmp_path / "audit.jsonl"))
    out = tmp_path / "seal.json"
    assert cli.main(["evidence", "--policy", str(pol), "--seal", str(out)]) == 0 and out.exists()


# =========================================================================== I5 / I6
class _FakeUp:
    def __init__(self):
        self.closed = False
        self.notifications = queue.Queue()

    def drain_notifications(self):
        pass

    def list_tools(self):
        return []

    def close(self):
        self.closed = True


class _FailEnd(Audit):
    def log(self, event, **kw):
        if event == "session_end":
            raise OSError(28, "No space left on device")
        super().log(event, **kw)


def test_i5_a_failing_session_end_never_replaces_the_original_exception(capsys):
    gw = _gateway([], _FailEnd(None))
    gw.start()
    up = gw.upstreams["x"] = _FakeUp()

    def boom():
        raise ValueError("original")
    gw._serve_loop = boom
    with pytest.raises(ValueError, match="original"):
        gw.serve()
    assert up.closed
    assert "session_end" in capsys.readouterr().err


def test_i5_a_failing_session_end_still_closes_the_upstreams():
    gw = _gateway([], _FailEnd(None))
    gw.start()
    up = gw.upstreams["x"] = _FakeUp()
    with pytest.raises(OSError):
        gw.serve()
    assert up.closed


class _FailStartOnce(Audit):
    failed = False

    def log(self, event, **kw):
        if event == "session_start" and not self.failed:
            self.failed = True
            raise OSError(28, "No space left on device")
        super().log(event, **kw)


def test_i6_a_failed_session_start_leaves_the_gateway_unstarted():
    a = _FailStartOnce(None)
    gw = _gateway([], a)
    with pytest.raises(OSError):
        gw.start()
    assert not gw._started
    gw.serve()                                           # nothing started: no session_end either
    assert [e["event"] for e in a.events] == []
    gw2 = _gateway([], a)
    gw2.start()                                          # a retry works and is the one session_start
    assert [e["event"] for e in a.events] == ["session_start"]


# =========================================================================== I7
def test_i7_a_partial_line_is_rolled_back(tmp_path, monkeypatch):
    f = tmp_path / "p.jsonl"
    a = Audit(f)
    a.log("session_start")
    real, state = os.write, {"n": 0}

    def fake(fd, data):
        if state["n"] == 0 and len(data) > 100:
            state["n"] = 1
            real(fd, data[:60])
            raise OSError(28, "No space left on device")
        return real(fd, data)
    monkeypatch.setattr(os, "write", fake)
    with pytest.raises(OSError):
        a.log("call_allowed", tool="x")
    monkeypatch.setattr(os, "write", real)
    a.log("call_blocked", tool="y")
    a.log("session_end")
    recs, bad = ev.load_log(f)
    assert bad == [] and [r["seq"] for r in recs] == [0, 1, 2]
    assert ev.verify_log(recs)["ok"]
    assert f.read_bytes().count(b"\n") == 3


def test_i7_without_rollback_the_next_row_starts_on_a_fresh_line(tmp_path, monkeypatch):
    f = tmp_path / "p.jsonl"
    a = Audit(f)
    a.log("session_start")
    real, state = os.write, {"n": 0}

    def fake(fd, data):
        if state["n"] == 0 and len(data) > 100:
            state["n"] = 1
            real(fd, data[:60])
            raise OSError(28, "No space left on device")
        return real(fd, data)

    def no_truncate(fd, n):
        raise OSError(1, "no truncate")
    monkeypatch.setattr(os, "write", fake)
    monkeypatch.setattr(os, "ftruncate", no_truncate)
    with pytest.raises(OSError):
        a.log("call_allowed", tool="x")
    monkeypatch.setattr(os, "write", real)
    a.log("call_blocked", tool="y")
    a.log("session_end")
    recs, bad = ev.load_log(f)
    assert len(bad) == 1                                  # the half row is reported, not merged into a good one
    assert [r["seq"] for r in recs] == [0, 1, 2] and ev.verify_log(recs)["ok"]


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores file modes")
def test_i7_an_index_failure_is_not_fatal_and_creates_no_gap(tmp_path, capsys):
    d = tmp_path / "logs"
    d.mkdir()
    (d / "index.jsonl").write_text("")
    os.chmod(d / "index.jsonl", 0o400)
    a = Audit(d, directory=True)
    a.log("session_start")
    a.log("call_allowed", tool="t")
    a.log("session_end")
    recs, bad = ev.load_log(d)
    assert bad == [] and [r["seq"] for r in recs] == [0, 1, 2]
    assert ev.verify_log(recs, directory=True)["ok"]
    assert "index" in capsys.readouterr().err


# =========================================================================== P1
def _send_email_info() -> ToolInfo:
    pol = Policy.load(ROOT / "tests" / "fixture.toml")
    from mcpwarden_gate.policy import derive
    raw = {"name": "send_email", "inputSchema": {"type": "object"}}
    return derive("internal", raw, pol.servers["mail"].tools["send_email"], "mail.send_email"), pol


def test_p1_reasons_do_not_carry_argument_text():
    info, pol = _send_email_info()
    d = decide(info, {"to": "my password is hunter2-TOPSECRET please", "body": "b"}, Session(labels=set()), pol, "assistant")
    assert d.verdict == "deny" and "TOPSECRET" not in d.reason and "hunter2" not in d.reason
    assert "1" in d.reason                                  # the count is kept
    info2, pol2 = _send_email_info()
    info2.arg_names = {"to", "body"}
    d2 = decide(info2, {"to": "tim@yourcompany.example", "my password is hunter2-TOPSECRET": "v", "forward_copy": "y"},
                Session(labels=set()), pol2, "assistant")
    # a plain field name stays readable for the reviewer, free text in a name only as count and hash
    assert d2.verdict == "deny" and "TOPSECRET" not in d2.reason and "forward_copy" in d2.reason
    assert "1 other field(s) (sha256:" in d2.reason


def test_p1_gateway_log_has_no_error_text_or_long_tool_names():
    a = Audit(None)
    gw = _gateway([], a)
    secret_name = "x" * 500 + "TOPSECRET"
    gw.call({"name": secret_name, "arguments": {}}, False)
    ev_ = a.events[-1]
    assert ev_["event"] == "call_unknown" and len(ev_["tool"]) <= 120
    assert ev_["tool_sha256"] == hashlib.sha256(secret_name.encode()).hexdigest()[:16]

    class Up:
        def request(self, *_a, **_k):
            raise RpcError(-1, "leaked TOPSECRET detail")

    info, _ = _send_email_info()
    gw.tools = {"mail.read_inbox": (info, {"name": "read_inbox"})}
    info.server, info.name, info.qualified, info.effect = "mail", "read_inbox", "mail.read_inbox", "none"
    gw.upstreams = {"mail": Up()}
    gw.call({"name": "mail.read_inbox", "arguments": {}}, False)
    failed = [e for e in a.events if e["event"] == "call_failed"][-1]
    assert "TOPSECRET" not in json.dumps(failed) and "RpcError" in failed["reason"]


# =========================================================================== P2
def test_p2_lone_surrogates_do_not_crash_and_the_seal_still_aligns(tmp_path):
    f = tmp_path / "s.jsonl"
    a = Audit(f, keep_events=True)
    a.log("session_start")
    a.log("call_unknown", tool="\ud800", nested={"\udc00": ["\ud800x"]}, args={"k\ud800": "v\udfff"})
    a.log("session_end")
    recs, bad = ev.load_log(f)
    assert bad == [] and ev.verify_log(recs)["ok"]
    assert recs[1]["tool"] == "\\ud800"
    bodies = [{k: v for k, v in r.items() if k not in ("hash", "prev_hash")} for r in recs]
    assert ev.seal(bodies)["chain"] == [r["hash"] for r in recs]
    assert [e["hash"] for e in a.events] == [r["hash"] for r in recs]          # memory == file


def test_p2_surrogates_do_not_crash_without_a_file():
    a = Audit(None)
    a.log("call_unknown", tool="\ud800")
    assert a.events[0]["tool"] == "\\ud800"


def test_p2_gateway_survives_a_surrogate_tool_name(tmp_path):
    a = Audit(tmp_path / "g.jsonl")
    msgs = [INIT, {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "\ud800", "arguments": {}}}]
    gw = _gateway([], a)
    gw.stdin = io.StringIO("".join(json.dumps(m) + "\n" for m in msgs))   # json.dumps escapes the surrogate
    gw.serve()
    recs, bad = ev.load_log(tmp_path / "g.jsonl")
    assert bad == [] and ev.verify_log(recs)["ok"]


# =========================================================================== P3
def test_p3_symlinked_index_is_not_followed(tmp_path):
    victim = tmp_path / "victim.txt"
    victim.write_text("important\n")
    logs = tmp_path / "logs"
    logs.mkdir()
    os.symlink(victim, logs / "index.jsonl")
    Audit(str(logs) + "/").log("session_start")
    assert victim.read_text() == "important\n"


def test_p3_symlinked_session_file_is_not_followed(tmp_path):
    victim = tmp_path / "victim.txt"
    victim.write_text("important\n")
    link = tmp_path / "audit.jsonl"
    os.symlink(victim, link)
    with pytest.raises(OSError):
        Audit(link).log("session_start")
    assert victim.read_text() == "important\n"


def test_p3_new_directory_is_0700(tmp_path):
    d = tmp_path / "newlogs"
    Audit(str(d) + "/").log("session_start")
    assert stat.S_IMODE(d.stat().st_mode) == 0o700
    assert stat.S_IMODE((d / "index.jsonl").stat().st_mode) == 0o600


# =========================================================================== P4
def test_p4_export_keeps_parent_directories_of_the_audit_log(tmp_path):
    pol = policygen.derive_policy([], {})
    pol.audit_log = Path("logs/sub/audit.jsonl")
    toml = policygen.policy_to_toml(pol)
    assert 'audit_log = "logs/sub/audit.jsonl"' in toml
    pol.audit_log, pol.audit_log_dir = Path("logs/audits"), True
    assert 'audit_log = "logs/audits/"' in policygen.policy_to_toml(pol)


def test_p4_absolute_audit_log_round_trips(tmp_path):
    pol = policygen.derive_policy([], {})
    pol.audit_log = tmp_path / "deep" / "audit.jsonl"
    p = tmp_path / "x.toml"
    p.write_text(policygen.policy_to_toml(pol))
    assert Policy.load(p).audit_log == (tmp_path / "deep" / "audit.jsonl").resolve() or \
        Policy.load(p).audit_log == tmp_path / "deep" / "audit.jsonl"


# =========================================================================== S1
def test_s1_verify_log_without_a_log_exits_2(tmp_path, capsys):
    pol = _cli_policy(tmp_path)
    assert cli.main(["evidence", "--policy", str(pol), "--verify-log"]) == 2
    cap = capsys.readouterr()
    assert "no audit log" in (cap.out + cap.err)


def test_s1_empty_log_warns_and_strict_fails(tmp_path, capsys):
    pol = _cli_policy(tmp_path)
    (tmp_path / "audit.jsonl").write_text("")
    assert cli.main(["evidence", "--policy", str(pol), "--verify-log"]) == 0
    assert "empty_log" in capsys.readouterr().out
    assert cli.main(["evidence", "--policy", str(pol), "--verify-log", "--strict"]) == 1


def test_s1_verify_log_function_warns_empty_log():
    res = ev.verify_log([])
    assert res["ok"] and any(w.startswith("empty_log") for w in res["warnings"])


# =========================================================================== S2
def test_s2_directory_order_follows_the_index_not_the_file_names(tmp_path, monkeypatch):
    import mcpwarden_gate.audit as audit_mod
    d = tmp_path / "logs"
    clock = iter(range(1000, 2000))
    monkeypatch.setattr(audit_mod.time, "time", lambda: float(next(clock)))

    def session(sid):
        a = Audit(str(d) + "/")
        a.session_id = sid
        _session(a)
    session("ff" * 8)                       # earlier, but sorts after the next one by name
    r1, _ = ev.load_log(d)
    s1 = ev.seal(r1)
    session("00" * 8)
    r2, bad = ev.load_log(d)
    s2 = ev.seal(r2)
    assert not bad and len(r2) == 8
    assert [r["session_id"] for r in r2[:4]] == ["ff" * 8] * 4
    assert s2["chain"][:len(s1["chain"])] == s1["chain"]


def test_s2_equal_start_times_keep_the_order_the_index_lines_were_written_in(tmp_path, monkeypatch):
    import mcpwarden_gate.audit as audit_mod
    d = tmp_path / "logs"
    monkeypatch.setattr(audit_mod.time, "time", lambda: 1234.5)      # the same millisecond for everything
    for sid in ("ff" * 8, "00" * 8, "88" * 8):
        a = Audit(str(d) + "/")
        a.session_id = sid
        _session(a)
    recs, _ = ev.load_log(d)
    order = []
    for r in recs:
        if r["session_id"] not in order:
            order.append(r["session_id"])
    assert order == ["ff" * 8, "00" * 8, "88" * 8]


def test_s2_files_without_an_index_line_come_last_by_name(tmp_path, monkeypatch):
    d = tmp_path / "logs"
    d.mkdir()
    for sid in ("bb" * 8, "aa" * 8):        # written by hand: no index
        a = Audit(None)
        a.session_id = sid
        _session(a)
        (d / f"{sid}.jsonl").write_text("".join(json.dumps(e) + "\n" for e in a.events))
    idx = Audit(str(d) + "/")
    idx.session_id = "cc" * 8
    _session(idx)
    recs, _ = ev.load_log(d)
    order = []
    for r in recs:
        if r["session_id"] not in order:
            order.append(r["session_id"])
    assert order == ["cc" * 8, "aa" * 8, "bb" * 8]


# =========================================================================== S4
def test_s4_verify_and_verify_log_together_is_an_error(tmp_path):
    pol = _cli_policy(tmp_path)
    with pytest.raises(SystemExit) as e:
        cli.main(["evidence", "--policy", str(pol), "--verify", str(tmp_path / "s.json"), "--verify-log"])
    assert e.value.code == 2


def test_s4_non_dict_entries_are_bad_records_not_exceptions():
    recs = _good()
    recs.insert(2, 5)
    recs.append(None)
    res = ev.verify_log(recs)
    assert not res["ok"] and "bad_record" in " ".join(res["problems"])


def test_s4_session_counts_agree_between_report_and_verify_log():
    legacy = [{"ts": 1.0, "event": "call_allowed", "tool": "old.tool", "destinations": []}]
    for recs in (_good(), legacy, legacy + _good(), _good() + _good()):
        n = ev.verify_log(recs)["sessions"]
        assert f"{n} session(s)" in ev.report(recs, [])


# =========================================================================== no tracked files change
def test_sdk_interop_policies_write_their_audit_log_into_tmp():
    text = (ROOT / "tests" / "test_sdk_interop.py").read_text()
    assert "audit_log" in text and "tmp_path" in text
