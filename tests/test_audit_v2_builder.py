"""Builder's own smoke tests for Audit v2 (the independent spec tests live in test_audit_v2.py)."""

import copy
import hashlib
import io
import json
import stat
from pathlib import Path

from mcpwarden_gate import __main__ as cli
from mcpwarden_gate import evidence as ev
from mcpwarden_gate.audit import Audit
from mcpwarden_gate.config import Policy
from mcpwarden_gate.gateway import Gateway

ROOT = Path(__file__).resolve().parents[1]


def _session(audit: Audit, n: int = 3) -> None:
    audit.log("session_start", policy_sha256="x", lock_sha256="", gateway_version="1", protocol_version="p")
    for i in range(n):
        audit.log("call_allowed", tool="t", args={"secret": "hunter2", "i": i})
    audit.log("session_end", calls=n, blocked=0, approvals=0, labels=["D"])


def test_fields_chain_and_seal_agree():
    a = Audit(None)
    a.profile = "p"
    _session(a)
    ev_ = a.events
    assert [e["seq"] for e in ev_] == list(range(5))
    assert all(e["v"] == 2 and e["session_id"] == a.session_id and e["identity"] == "" and e["profile"] == "p"
               for e in ev_)
    bodies = [{k: v for k, v in e.items() if k not in ("hash", "prev_hash")} for e in ev_]
    assert ev.seal(bodies)["chain"] == [e["hash"] for e in ev_]
    assert ev_[0]["prev_hash"] == "mcpgate-evidence-v1"
    assert "hunter2" not in json.dumps(ev_)
    # ``ordered`` (docs/SPEC-ui.md, A2) is a new, additive key: the original four stay as they were
    assert ev.verify_log(ev_) == {"ok": True, "problems": [], "warnings": [], "sessions": 1, "ordered": []}


def test_tampering_is_detected():
    a = Audit(None)
    _session(a)
    good = a.events

    def codes(recs):
        res = ev.verify_log(recs)
        return not res["ok"], " ".join(res["problems"])

    deleted = good[:2] + good[3:]
    assert codes(deleted)[0] and "seq_gap" in codes(deleted)[1] and "chain_break" in codes(deleted)[1]
    edited = copy.deepcopy(good)
    edited[2]["tool"] = "other"
    assert "hash_mismatch" in codes(edited)[1]
    swapped = good[:1] + [good[2], good[1]] + good[3:]
    assert codes(swapped)[0]
    forged = copy.deepcopy(good)
    forged.insert(2, {**forged[1], "tool": "evil"})
    assert codes(forged)[0]
    headless = good[1:]
    assert "no_session_start" in codes(headless)[1]
    truncated = good[:-1]
    res = ev.verify_log(truncated)
    assert res["ok"] and any("unterminated" in w for w in res["warnings"])


def test_v1_rows_only_warn():
    res = ev.verify_log([{"ts": 1.0, "event": "call_allowed", "tool": "t"}])
    assert res["ok"] and res["sessions"] == 1 and "no chain (v1)" in res["warnings"][0]


def test_file_mode_two_sessions_and_permissions(tmp_path):
    f = tmp_path / "audit.jsonl"
    a, b = Audit(f), Audit(f)
    _session(a)
    _session(b)
    assert a.events == [] and b.events == []                 # keep_events defaults to False with a path
    assert stat.S_IMODE(f.stat().st_mode) == 0o600
    recs, bad = ev.load_log(f)
    assert not bad and len(recs) == 10 and ev.verify_log(recs)["sessions"] == 2 and ev.verify_log(recs)["ok"]


def test_directory_mode_files_and_index(tmp_path):
    d = tmp_path / "logs"
    a = Audit(str(d) + "/")                                   # trailing slash: a directory, not yet created
    _session(a)
    b = Audit(d)                                              # now it exists: also a directory
    _session(b)
    assert {p.name for p in d.iterdir()} == {f"{a.session_id}.jsonl", f"{b.session_id}.jsonl", "index.jsonl"}
    idx = [json.loads(l) for l in (d / "index.jsonl").read_text().splitlines()]
    assert {i["session_id"] for i in idx} == {a.session_id, b.session_id}
    assert all(set(i) == {"session_id", "start_ts", "profile", "policy_sha256"} and i["policy_sha256"] == "x"
               for i in idx)
    for p in d.iterdir():
        assert stat.S_IMODE(p.stat().st_mode) == 0o600
    recs, bad = ev.load_log(d)
    assert not bad and len(recs) == 10 and ev.verify_log(recs)["ok"]


def test_keep_events_override(tmp_path):
    a = Audit(tmp_path / "x.jsonl", keep_events=True)
    a.log("e")
    assert len(a.events) == 1
    assert Audit(None, keep_events=False).events == []


def _bare_policy(tmp_path, audit_log) -> Policy:
    pol = Policy.load(ROOT / "gateway.toml")
    pol.servers, pol.audit_log = {}, audit_log
    return pol


def test_gateway_writes_start_and_end_with_policy_hash(tmp_path):
    pol = _bare_policy(tmp_path, tmp_path / "audit.jsonl")
    gw = Gateway(pol, "assistant", stdin=io.StringIO('{"jsonrpc":"2.0","id":1,"method":"tools/list"}\n'),
                 stdout=io.StringIO(), audit=Audit(pol.audit_log, keep_events=True))
    gw.serve()
    first, last = gw.audit.events[0], gw.audit.events[-1]
    assert first["event"] == "session_start" and first["seq"] == 0 and first["profile"] == "assistant"
    assert first["policy_sha256"] == hashlib.sha256((ROOT / "gateway.toml").read_bytes()).hexdigest()
    assert first["lock_sha256"] == hashlib.sha256((ROOT / "mcp.lock.json").read_bytes()).hexdigest()
    assert last["event"] == "session_end" and last["calls"] == 0 and last["labels"] == ["D"]
    assert ev.verify_log(gw.audit.events)["ok"]


def test_cli_verify_log(tmp_path, capsys):
    toml = (ROOT / "gateway.toml").read_text().replace('audit_log = "audit.jsonl"', 'audit_log = "logs/"')
    (tmp_path / "gateway.toml").write_text(toml)
    pol = Policy.load(tmp_path / "gateway.toml")
    assert pol.audit_log_dir
    a = Audit.for_policy(pol)
    _session(a)
    argv = ["evidence", "--policy", str(tmp_path / "gateway.toml"), "--verify-log"]
    assert cli.main(argv) == 0
    f = tmp_path / "logs" / f"{a.session_id}.jsonl"
    lines = f.read_text().splitlines()
    del lines[2]
    f.write_text("\n".join(lines) + "\n")
    assert cli.main(argv) == 1
    assert "seq_gap" in capsys.readouterr().out
    assert cli.main(["evidence", "--policy", str(tmp_path / "gateway.toml")]) == 0   # plain report still works
