"""Audit schema v2, written from docs/SPEC-audit-v2.md only (not from the implementation).

Covers spec section 7.2: fields, seq, chain == evidence.seal, tamper detection via
evidence.verify_log, v1 compatibility, directory mode, concurrent instances, keep_events,
no plaintext arguments, file mode 0600, session_start/session_end, CLI --verify-log.

Where the spec leaves the API open the test is marked xfail(strict=False, reason="spec-unklar: ...").
"""

import copy
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from mcpwarden_gate import __main__ as cli
from mcpwarden_gate import evidence as ev
from mcpwarden_gate.audit import Audit
from mcpwarden_gate.config import Policy
from mcpwarden_gate.gateway import Gateway

ROOT = Path(__file__).resolve().parents[1]
GENESIS = "mcpgate-evidence-v1"
HEX64 = re.compile(r"^[0-9a-f]{64}$")
HEX16 = re.compile(r"^[0-9a-f]{16}$")
POLICY_HASH = "ab" * 32


# --------------------------------------------------------------------------- helpers
def read_lines(path: Path) -> list[dict]:
    return [json.loads(l) for l in Path(path).read_text(encoding="utf-8").splitlines() if l.strip()]


def write_lines(path: Path, records: list[dict]) -> None:
    Path(path).write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in records), encoding="utf-8")


def body(rec: dict) -> dict:
    return {k: v for k, v in rec.items() if k not in ("hash", "prev_hash")}


def recompute(prev: str, rec: dict) -> str:
    canon = json.dumps(body(rec), sort_keys=True, ensure_ascii=False)
    return hashlib.sha256((prev + "\n" + canon).encode()).hexdigest()


def kinds(result: dict) -> str:
    """Problems may be strings or dicts; the spec names the kinds, so look for the names."""
    return " ".join(str(p) for p in result["problems"])


def warnings_text(result: dict) -> str:
    return " ".join(str(w) for w in result["warnings"])


def write_session(audit: Audit, calls: int = 3, end: bool = True, start: bool = True) -> None:
    if start:
        audit.log("session_start", policy_sha256=POLICY_HASH, lock_sha256="",
                  gateway_version="1.0.0", protocol_version="2025-06-18")
    for i in range(calls):
        audit.log("call_allowed", tool=f"mail.send_{i}", control="egress", reason="ok",
                  destinations=["yourcompany.example"], args_sha256=hashlib.sha256(str(i).encode()).hexdigest())
    if end:
        audit.log("session_end", calls=calls, blocked=0, approvals=0, labels=["D", "U"])


@pytest.fixture
def log_file(tmp_path):
    p = tmp_path / "audit.jsonl"
    write_session(Audit(p))
    return p


@pytest.fixture
def records(log_file):
    return read_lines(log_file)


MINIMAL_TOML = """
[gateway]
owner = "tim@yourcompany.example"
egress_allow = ["yourcompany.example"]
lockfile = "mcp.lock.json"
audit_log = "audit.jsonl"
initial_labels = ["D"]

[profiles.default]
allow = []
"""


def make_policy(tmp_path: Path) -> Path:
    p = tmp_path / "gateway.toml"
    p.write_text(MINIMAL_TOML, encoding="utf-8")
    return p


# --------------------------------------------------------------------------- 1. fields
def test_every_line_has_the_v2_fields_with_the_right_types(records):
    assert len(records) == 5
    for rec in records:
        assert rec["v"] == 2 and isinstance(rec["v"], int) and not isinstance(rec["v"], bool)
        assert isinstance(rec["session_id"], str) and HEX16.match(rec["session_id"])
        assert isinstance(rec["seq"], int) and not isinstance(rec["seq"], bool)
        assert isinstance(rec["ts"], (str, int, float))
        assert isinstance(rec["event"], str) and rec["event"]
        assert isinstance(rec["profile"], str)
        assert rec["identity"] == ""
        # Spec 2: the first line of a session chains from the genesis string, not a hash
        assert isinstance(rec["prev_hash"], str)
        assert rec["prev_hash"] == "mcpgate-evidence-v1" or HEX64.match(rec["prev_hash"])
        assert isinstance(rec["hash"], str) and HEX64.match(rec["hash"])


def test_extra_fields_pass_through_unchanged(records):
    call = records[1]
    assert call["event"] == "call_allowed"
    assert call["tool"] == "mail.send_0" and call["destinations"] == ["yourcompany.example"]


def test_profile_is_empty_when_unknown(records):
    assert all(r["profile"] == "" for r in records)


def test_one_session_id_per_audit_instance_and_it_differs_between_instances(tmp_path):
    a, b = Audit(tmp_path / "a.jsonl"), Audit(tmp_path / "b.jsonl")
    a.log("session_start"), a.log("x"), b.log("session_start")
    ra, rb = read_lines(tmp_path / "a.jsonl"), read_lines(tmp_path / "b.jsonl")
    assert len({r["session_id"] for r in ra}) == 1
    assert ra[0]["session_id"] != rb[0]["session_id"]


def test_audit_none_events_also_carry_v2_fields():
    a = Audit(None)
    a.log("session_start")
    a.log("call_allowed", tool="x")
    assert [e["seq"] for e in a.events] == [0, 1]
    assert all(e["v"] == 2 and HEX16.match(e["session_id"]) and HEX64.match(e["hash"]) for e in a.events)


# --------------------------------------------------------------------------- seq
def test_seq_starts_at_zero_and_has_no_gaps(records):
    assert [r["seq"] for r in records] == list(range(len(records)))


def test_seq_is_gapless_per_session_with_two_instances_in_one_file(tmp_path):
    p = tmp_path / "audit.jsonl"
    a, b = Audit(p), Audit(p)
    for i in range(3):
        a.log("e", n=i)
        b.log("e", n=i)
    rows = read_lines(p)
    by_session: dict[str, list[int]] = {}
    for r in rows:
        by_session.setdefault(r["session_id"], []).append(r["seq"])
    assert len(by_session) == 2
    assert all(seqs == [0, 1, 2] for seqs in by_session.values())


# --------------------------------------------------------------------------- 2. chain
def test_chain_equals_evidence_seal_over_the_body_lines(records):
    """Pflichttest: seal(bodies)["chain"] is the list of hash values."""
    sealed = ev.seal([body(r) for r in records])
    assert sealed["chain"] == [r["hash"] for r in records]


def test_chain_links_and_genesis(records):
    assert records[0]["prev_hash"] == GENESIS
    for prev, cur in zip(records, records[1:]):
        assert cur["prev_hash"] == prev["hash"]
    prev = GENESIS
    for r in records:
        assert r["hash"] == recompute(prev, r)
        prev = r["hash"]


def test_chain_is_computed_without_hash_and_prev_hash_in_the_body(records):
    for r in records:
        assert "hash" not in body(r) and "prev_hash" not in body(r)
    assert ev.seal([body(r) for r in records])["root"] == records[-1]["hash"]


def test_every_session_starts_at_genesis_and_chains_independently(tmp_path):
    p = tmp_path / "audit.jsonl"
    a, b = Audit(p), Audit(p)
    write_session(a, calls=1)
    write_session(b, calls=2)
    rows = read_lines(p)
    for sid in {r["session_id"] for r in rows}:
        mine = [r for r in rows if r["session_id"] == sid]
        assert mine[0]["prev_hash"] == GENESIS
        assert ev.seal([body(r) for r in mine])["chain"] == [r["hash"] for r in mine]


def test_chain_matches_for_non_ascii_content(tmp_path):
    p = tmp_path / "audit.jsonl"
    a = Audit(p)
    a.log("session_start")
    a.log("call_denied", tool="mail.send", reason="Größe ✓ – verboten: ü 中")
    rows = read_lines(p)
    assert ev.seal([body(r) for r in rows])["chain"] == [r["hash"] for r in rows]
    assert ev.verify_log(rows)["problems"] == []


def test_in_memory_events_chain_like_file_lines():
    a = Audit(None)
    write_session(a)
    assert ev.seal([body(e) for e in a.events])["chain"] == [e["hash"] for e in a.events]


# --------------------------------------------------------------------------- 5. verify_log
def test_verify_log_accepts_an_intact_session(records):
    res = ev.verify_log(records)
    assert res["ok"] is True and res["problems"] == [] and res["warnings"] == []
    assert res["sessions"] == 1


def test_verify_log_result_shape(records):
    res = ev.verify_log(records)
    assert set(res) >= {"ok", "problems", "warnings", "sessions"}
    assert isinstance(res["problems"], list) and isinstance(res["warnings"], list)
    assert isinstance(res["sessions"], int)


def test_deleting_a_middle_line_is_detected_as_seq_gap(records):
    cut = records[:2] + records[3:]
    res = ev.verify_log(cut)
    assert res["ok"] is False
    assert "seq_gap" in kinds(res)
    assert "chain_break" in kinds(res)


def test_deleting_the_first_line_is_detected(records):
    res = ev.verify_log(records[1:])
    assert res["ok"] is False
    assert "seq_gap" in kinds(res) or "no_session_start" in kinds(res)


def test_modifying_a_field_is_detected_as_hash_mismatch(records):
    bad = copy.deepcopy(records)
    bad[2]["reason"] = "tampered"
    bad[2]["destinations"] = ["attacker.example"]
    res = ev.verify_log(bad)
    assert res["ok"] is False
    assert "hash_mismatch" in kinds(res)


def test_modifying_a_field_in_the_first_line_is_detected(records):
    bad = copy.deepcopy(records)
    bad[0]["policy_sha256"] = "00" * 32
    res = ev.verify_log(bad)
    assert res["ok"] is False and "hash_mismatch" in kinds(res)


def test_hash_mismatch_names_the_index_of_the_altered_line(records):
    bad = copy.deepcopy(records)
    bad[3]["tool"] = "evil.tool"
    res = ev.verify_log(bad)
    assert any("3" in str(p) for p in res["problems"] if "hash_mismatch" in str(p))


def test_reordering_two_lines_is_detected(records):
    bad = copy.deepcopy(records)
    bad[1], bad[2] = bad[2], bad[1]
    res = ev.verify_log(bad)
    assert res["ok"] is False
    assert "seq_gap" in kinds(res) or "chain_break" in kinds(res)


def test_reordering_the_last_lines_is_detected(records):
    bad = copy.deepcopy(records)
    bad[-1], bad[-2] = bad[-2], bad[-1]
    res = ev.verify_log(bad)
    assert res["ok"] is False
    assert "seq_gap" in kinds(res) or "chain_break" in kinds(res)


def test_inserting_a_duplicate_line_in_the_middle_is_detected(records):
    bad = copy.deepcopy(records)
    bad.insert(3, copy.deepcopy(bad[2]))
    res = ev.verify_log(bad)
    assert res["ok"] is False
    assert {"seq_gap", "chain_break"} & set(re.findall(r"seq_gap|chain_break", kinds(res)))


def test_inserting_a_forged_line_in_the_middle_is_detected(records):
    forged = copy.deepcopy(records[2])
    forged["tool"] = "forged.tool"
    forged["reason"] = "inserted by an attacker"
    bad = copy.deepcopy(records)
    bad.insert(2, forged)
    res = ev.verify_log(bad)
    assert res["ok"] is False
    assert re.search(r"seq_gap|chain_break|hash_mismatch", kinds(res))


def test_inserting_a_line_with_recomputed_own_hash_still_breaks_the_chain(records):
    """The attacker fixes the forged line's hash but cannot fix the successors without rewriting them."""
    forged = copy.deepcopy(records[1])
    forged["tool"] = "forged.tool"
    forged["prev_hash"] = records[1]["prev_hash"]
    forged["hash"] = recompute(forged["prev_hash"], forged)
    bad = copy.deepcopy(records)
    bad.insert(2, forged)
    res = ev.verify_log(bad)
    assert res["ok"] is False


def test_breaking_only_prev_hash_is_a_chain_break(records):
    bad = copy.deepcopy(records)
    bad[2]["prev_hash"] = "0" * 64
    res = ev.verify_log(bad)
    assert res["ok"] is False
    assert "chain_break" in kinds(res)


def test_a_session_without_session_start_at_seq_zero_is_a_problem(tmp_path):
    p = tmp_path / "audit.jsonl"
    write_session(Audit(p), start=False)
    res = ev.verify_log(read_lines(p))
    assert res["ok"] is False
    assert "no_session_start" in kinds(res)


def test_a_session_without_session_end_only_warns_unterminated(tmp_path):
    p = tmp_path / "audit.jsonl"
    write_session(Audit(p), end=False)
    res = ev.verify_log(read_lines(p))
    assert res["ok"] is True and res["problems"] == []
    assert "unterminated" in warnings_text(res)


def test_truncating_the_tail_is_not_a_problem_but_warns(records):
    """Documented limit (spec 5/7.3): cutting the last lines is invisible to the chain, only 'unterminated' warns."""
    res = ev.verify_log(records[:3])
    assert res["ok"] is True and res["problems"] == []
    assert "unterminated" in warnings_text(res)


def test_a_writer_who_recomputes_the_whole_chain_is_not_detected(records):
    """Documented limit (spec 7.3): without an external anchor a full rewrite verifies."""
    forged = copy.deepcopy(records)
    forged[1]["tool"] = "rewritten.tool"
    prev = GENESIS
    for r in forged:
        r["prev_hash"] = prev
        r["hash"] = recompute(prev, r)
        prev = r["hash"]
    res = ev.verify_log(forged)
    assert res["ok"] is True


def test_verify_log_of_an_empty_log():
    res = ev.verify_log([])
    assert res["ok"] is True and res["sessions"] == 0 and res["problems"] == []


def test_verify_log_groups_by_session_id(tmp_path):
    p = tmp_path / "audit.jsonl"
    a, b = Audit(p), Audit(p)
    write_session(a, calls=1)
    write_session(b, calls=2)
    res = ev.verify_log(read_lines(p))
    assert res["ok"] is True and res["sessions"] == 2


def test_interleaved_lines_of_two_sessions_verify(tmp_path):
    p = tmp_path / "audit.jsonl"
    a, b = Audit(p), Audit(p)
    for i in range(4):
        (a if i % 2 else b).log("e", n=i)
    a.log("session_end")
    res = ev.verify_log(read_lines(p))
    # lines are interleaved and sessions lack session_start: only chain/seq integrity matters here
    assert "hash_mismatch" not in kinds(res)
    assert "chain_break" not in kinds(res)
    assert "seq_gap" not in kinds(res)
    assert res["sessions"] == 2


def test_tampering_in_one_session_is_reported_but_the_other_stays_intact(tmp_path):
    p = tmp_path / "audit.jsonl"
    a, b = Audit(p), Audit(p)
    write_session(a)
    write_session(b)
    rows = read_lines(p)
    victim = rows[0]["session_id"]
    idx = next(i for i, r in enumerate(rows) if r["session_id"] == victim and r["seq"] == 2)
    rows[idx]["reason"] = "changed"
    res = ev.verify_log(rows)
    assert res["ok"] is False and res["sessions"] == 2
    assert "hash_mismatch" in kinds(res)


# --------------------------------------------------------------------------- v1 compatibility
V1_LOG = [
    {"ts": "2025-01-01T00:00:00Z", "event": "call_allowed", "tool": "mail.read_inbox", "destinations": []},
    {"ts": "2025-01-01T00:00:01Z", "event": "call_denied", "tool": "mail.send", "reason": "egress",
     "destinations": ["attacker.example"]},
]


def test_a_v1_log_is_read_and_yields_only_a_warning():
    res = ev.verify_log(copy.deepcopy(V1_LOG))
    assert res["ok"] is True and res["problems"] == []
    assert "v1" in warnings_text(res)
    assert res["sessions"] == 1


def test_v1_warning_is_no_chain_v1():
    res = ev.verify_log(copy.deepcopy(V1_LOG))
    assert "no chain (v1)" in warnings_text(res)


def test_v1_records_still_work_with_the_existing_evidence_functions():
    ds = ev.decisions(copy.deepcopy(V1_LOG))
    assert [d["verdict"] for d in ds] == ["allowed", "denied"]
    assert ev.report(copy.deepcopy(V1_LOG), ["yourcompany.example"])
    assert ev.verify(ev.seal(copy.deepcopy(V1_LOG)))[0] is True


def test_a_v1_log_file_can_be_verified_via_the_cli(tmp_path):
    (tmp_path / "gateway.toml").write_text(MINIMAL_TOML, encoding="utf-8")
    write_lines(tmp_path / "audit.jsonl", V1_LOG)
    assert cli.main(["evidence", "--policy", str(tmp_path / "gateway.toml"), "--verify-log"]) == 0


def test_a_v1_prefix_mixed_with_v2_sessions_is_still_checked(tmp_path):
    p = tmp_path / "audit.jsonl"
    write_session(Audit(p))
    rows = copy.deepcopy(V1_LOG) + read_lines(p)
    res = ev.verify_log(rows)
    assert res["ok"] is True
    assert res["sessions"] == 2           # the pseudo-session "v1" and the real one
    assert "v1" in warnings_text(res)
    rows[-2]["tool"] = "tampered"
    assert ev.verify_log(rows)["ok"] is False


# --------------------------------------------------------------------------- 4. storage: directory mode
def test_directory_mode_writes_one_file_per_session_plus_an_index(tmp_path):
    d = tmp_path / "logs"
    d.mkdir()
    a, b = Audit(d), Audit(d)
    write_session(a, calls=1)
    write_session(b, calls=2)
    names = sorted(p.name for p in d.iterdir())
    assert "index.jsonl" in names
    session_files = [n for n in names if n != "index.jsonl"]
    assert len(session_files) == 2 and all(n.endswith(".jsonl") for n in session_files)
    for n in session_files:
        rows = read_lines(d / n)
        assert {r["session_id"] for r in rows} == {n[: -len(".jsonl")]}
        assert HEX16.match(n[: -len(".jsonl")])
        assert ev.verify_log(rows)["ok"] is True


def test_directory_mode_index_has_one_row_per_session(tmp_path):
    d = tmp_path / "logs"
    d.mkdir()
    a, b = Audit(d), Audit(d)
    write_session(a)
    write_session(b)
    idx = read_lines(d / "index.jsonl")
    assert len(idx) == 2
    ids = {p.stem for p in d.glob("*.jsonl") if p.name != "index.jsonl"}
    assert {r["session_id"] for r in idx} == ids
    for r in idx:
        assert {"session_id", "start_ts", "profile", "policy_sha256"} <= set(r)
        assert r["policy_sha256"] == POLICY_HASH
        assert isinstance(r["profile"], str)


def test_a_path_ending_in_slash_selects_directory_mode_and_is_created(tmp_path):
    d = str(tmp_path / "newdir") + "/"
    a = Audit(d)
    write_session(a, calls=1)
    files = sorted(p.name for p in (tmp_path / "newdir").iterdir())
    assert "index.jsonl" in files and len(files) == 2


def test_an_existing_directory_selects_directory_mode_even_without_slash(tmp_path):
    d = tmp_path / "exists"
    d.mkdir()
    write_session(Audit(d), calls=1)
    assert (d / "index.jsonl").exists()
    assert not (tmp_path / "exists.jsonl").exists()


def test_a_file_path_is_legacy_mode_without_an_index(tmp_path):
    p = tmp_path / "audit.jsonl"
    write_session(Audit(p))
    assert p.is_file()
    assert [x.name for x in tmp_path.iterdir()] == ["audit.jsonl"]
    assert read_lines(p)[0]["v"] == 2


def test_two_audit_instances_on_the_same_directory_do_not_destroy_each_other(tmp_path):
    d = tmp_path / "logs"
    d.mkdir()
    a, b = Audit(d), Audit(d)
    for i in range(5):
        a.log("e", who="a", n=i)
        b.log("e", who="b", n=i)
    a.log("e", who="a", n=5)
    files = [p for p in d.glob("*.jsonl") if p.name != "index.jsonl"]
    assert len(files) == 2
    lens = sorted(len(read_lines(f)) for f in files)
    assert lens == [5, 6]
    for f in files:
        rows = read_lines(f)
        assert [r["seq"] for r in rows] == list(range(len(rows)))
        assert len({r["who"] for r in rows}) == 1


def test_two_audit_instances_on_the_same_file_do_not_destroy_each_other(tmp_path):
    p = tmp_path / "audit.jsonl"
    a = Audit(p)
    a.log("session_start")
    a.log("e", n=1)
    b = Audit(p)                       # a second instance must append, not truncate
    b.log("session_start")
    a.log("e", n=2)
    rows = read_lines(p)
    assert len(rows) == 4
    assert {r["session_id"] for r in rows} == {rows[0]["session_id"], rows[2]["session_id"]}
    assert ev.verify_log(rows)["problems"] == []


def test_reopening_an_existing_log_keeps_the_old_lines(tmp_path):
    p = tmp_path / "audit.jsonl"
    write_session(Audit(p))
    before = read_lines(p)
    write_session(Audit(p), calls=1)
    after = read_lines(p)
    assert after[: len(before)] == before


def test_concurrent_threads_in_directory_mode_keep_each_session_valid(tmp_path):
    d = tmp_path / "logs"
    d.mkdir()
    audits = [Audit(d) for _ in range(4)]

    def work(a: Audit) -> None:
        write_session(a, calls=20)

    ts = [threading.Thread(target=work, args=(a,)) for a in audits]
    [t.start() for t in ts]
    [t.join() for t in ts]
    files = [p for p in d.glob("*.jsonl") if p.name != "index.jsonl"]
    assert len(files) == 4
    for f in files:
        res = ev.verify_log(read_lines(f))
        assert res["ok"] is True and res["warnings"] == []
    assert len(read_lines(d / "index.jsonl")) == 4


def test_concurrent_instances_in_one_file_produce_only_whole_json_lines(tmp_path):
    p = tmp_path / "audit.jsonl"
    audits = [Audit(p) for _ in range(4)]
    ts = [threading.Thread(target=write_session, args=(a, 20)) for a in audits]
    [t.start() for t in ts]
    [t.join() for t in ts]
    rows = read_lines(p)                       # raises on any torn line
    assert len(rows) == 4 * (20 + 2)
    res = ev.verify_log(rows)
    assert res["ok"] is True and res["sessions"] == 4


# --------------------------------------------------------------------------- keep_events
def test_audit_none_keeps_events_by_default_and_writes_nothing(tmp_path):
    a = Audit(None)
    a.log("x", n=1)
    assert [e["event"] for e in a.events] == ["x"]
    assert list(tmp_path.iterdir()) == []


def test_audit_with_a_path_does_not_keep_events_by_default(tmp_path):
    a = Audit(tmp_path / "audit.jsonl")
    a.log("x")
    assert not getattr(a, "events", [])


def test_keep_events_true_with_a_path_keeps_events_and_writes(tmp_path):
    p = tmp_path / "audit.jsonl"
    a = Audit(p, keep_events=True)
    a.log("x")
    assert [e["event"] for e in a.events] == ["x"]
    assert len(read_lines(p)) == 1


def test_keep_events_false_with_none_keeps_nothing():
    a = Audit(None, keep_events=False)
    a.log("x")
    assert not getattr(a, "events", [])


def test_keep_events_none_means_default(tmp_path):
    a = Audit(None, keep_events=None)
    a.log("x")
    assert len(a.events) == 1
    b = Audit(tmp_path / "a.jsonl", keep_events=None)
    b.log("x")
    assert not getattr(b, "events", [])


def test_kept_events_equal_the_lines_in_the_file(tmp_path):
    p = tmp_path / "audit.jsonl"
    a = Audit(p, keep_events=True)
    write_session(a)
    assert a.events == read_lines(p)


def test_echo_parameter_is_accepted(tmp_path, capsys):
    a = Audit(tmp_path / "audit.jsonl", echo=True)
    a.log("x")
    assert read_lines(tmp_path / "audit.jsonl")[0]["event"] == "x"


# --------------------------------------------------------------------------- file mode
def test_new_log_file_has_mode_0600(log_file):
    assert (os.stat(log_file).st_mode & 0o777) == 0o600


def test_new_log_file_is_0600_even_under_a_permissive_umask(tmp_path):
    old = os.umask(0o000)
    try:
        p = tmp_path / "audit.jsonl"
        Audit(p).log("x")
    finally:
        os.umask(old)
    assert (os.stat(p).st_mode & 0o777) == 0o600


def test_directory_mode_files_and_index_have_mode_0600(tmp_path):
    d = tmp_path / "logs"
    d.mkdir()
    write_session(Audit(d))
    files = list(d.glob("*.jsonl"))
    assert len(files) == 2
    for f in files:
        assert (os.stat(f).st_mode & 0o777) == 0o600, f.name


# --------------------------------------------------------------------------- arguments never in plaintext
SECRET = "hunter2-SECRET-TOKEN-9f3a"


class _Upstream:
    def request(self, method, params):
        return {"content": [{"type": "text", "text": "done"}]}


def test_arguments_never_appear_in_plaintext_in_the_log(tmp_path):
    from mcpwarden_gate.policy import derive
    log = tmp_path / "audit.jsonl"
    pol = Policy.load(ROOT / "gateway.toml")
    gw = Gateway(pol, "assistant", stdin=io.StringIO(), stdout=io.StringIO(), audit=Audit(log, keep_events=True))
    tool = derive("third_party", {"name": "get_forecast"}, None, "weather.get_forecast")
    gw.tools, gw.upstreams = {"weather.get_forecast": (tool, {})}, {"weather": _Upstream()}
    gw.call({"name": "weather.get_forecast",
             "arguments": {"city": SECRET, "api_key": SECRET, "nested": {"to": f"x@{SECRET}.example"}}}, False)
    gw.call({"name": "mail.send_email",
             "arguments": {"to": "someone@attacker.example", "body": SECRET, "subject": SECRET}}, False)
    raw = log.read_text(encoding="utf-8")
    assert raw.strip(), "the calls must have been logged"
    assert SECRET not in raw
    assert SECRET not in json.dumps(gw.audit.events)
    assert any("args_sha256" in r for r in read_lines(log))


def test_secret_in_arguments_is_absent_from_every_line_in_directory_mode(tmp_path):
    from mcpwarden_gate.policy import derive
    d = tmp_path / "logs"
    d.mkdir()
    pol = Policy.load(ROOT / "gateway.toml")
    gw = Gateway(pol, "assistant", stdin=io.StringIO(), stdout=io.StringIO(), audit=Audit(d))
    tool = derive("third_party", {"name": "get_forecast"}, None, "weather.get_forecast")
    gw.tools, gw.upstreams = {"weather.get_forecast": (tool, {})}, {"weather": _Upstream()}
    gw.call({"name": "weather.get_forecast", "arguments": {"city": SECRET}}, False)
    for f in d.glob("*.jsonl"):
        assert SECRET not in f.read_text(encoding="utf-8"), f.name


# --------------------------------------------------------------------------- 3. session_start / session_end
def test_session_start_is_written_by_start_not_by_the_constructor(tmp_path):
    pol = Policy.load(make_policy(tmp_path))
    audit = Audit(None)
    gw = Gateway(pol, "default", stdin=io.StringIO(), stdout=io.StringIO(), audit=audit)
    assert not any(e["event"] == "session_start" for e in audit.events)
    gw.start()
    starts = [e for e in audit.events if e["event"] == "session_start"]
    assert len(starts) == 1 and starts[0]["seq"] == 0


def test_session_start_content_with_a_running_gateway(tmp_path):
    toml = make_policy(tmp_path)
    pol = Policy.load(toml)
    audit = Audit(None)
    gw = Gateway(pol, "default", stdin=io.StringIO(), stdout=io.StringIO(), audit=audit)
    gw.start()
    first = audit.events[0]
    assert first["event"] == "session_start" and first["seq"] == 0
    assert first["policy_sha256"] == hashlib.sha256(toml.read_bytes()).hexdigest()
    assert first["lock_sha256"] == ""                  # no lock file exists
    assert isinstance(first["gateway_version"], str) and first["gateway_version"]
    assert isinstance(first["protocol_version"], str) and first["protocol_version"]


@pytest.mark.xfail(strict=False, reason="spec-unklar: format/loadability of a minimal lock file for LockFile.load")
def test_session_start_lock_sha256_is_the_hash_of_the_lock_file_bytes(tmp_path):
    toml = make_policy(tmp_path)
    lock = tmp_path / "mcp.lock.json"
    lock.write_text("{}\n", encoding="utf-8")
    gw = Gateway(Policy.load(toml), "default", stdin=io.StringIO(), stdout=io.StringIO(), audit=Audit(None))
    gw.start()
    assert gw.audit.events[0]["lock_sha256"] == hashlib.sha256(lock.read_bytes()).hexdigest()


def test_session_end_is_the_last_line_after_serve(tmp_path):
    pol = Policy.load(make_policy(tmp_path))
    audit = Audit(None)
    gw = Gateway(pol, "default", stdin=io.StringIO(), stdout=io.StringIO(), audit=audit)
    gw.start()
    gw.serve()
    last = audit.events[-1]
    assert last["event"] == "session_end"
    assert sum(1 for e in audit.events if e["event"] == "session_end") == 1
    assert isinstance(last["calls"], int) and isinstance(last["blocked"], int)
    assert isinstance(last["approvals"], int)
    assert last["calls"] == 0 and last["blocked"] == 0 and last["approvals"] == 0
    assert last["labels"] == ["D"]                      # initial_labels, sorted list


def test_a_full_gateway_session_verifies_as_terminated_and_intact(tmp_path):
    toml = make_policy(tmp_path)
    pol = Policy.load(toml)
    audit = Audit(None)
    gw = Gateway(pol, "default", stdin=io.StringIO(), stdout=io.StringIO(), audit=audit)
    gw.start()
    gw.serve()
    res = ev.verify_log(audit.events)
    assert res["ok"] is True and res["problems"] == [] and res["warnings"] == []
    assert [e["seq"] for e in audit.events] == list(range(len(audit.events)))


def test_session_end_is_written_even_when_serve_fails(tmp_path):
    class Boom(io.StringIO):
        def readline(self, *a, **k):
            raise RuntimeError("boom")

        def read(self, *a, **k):
            raise RuntimeError("boom")

        def __iter__(self):
            raise RuntimeError("boom")

    pol = Policy.load(make_policy(tmp_path))
    audit = Audit(None)
    gw = Gateway(pol, "default", stdin=Boom(), stdout=io.StringIO(), audit=audit)
    gw.start()
    try:
        gw.serve()
    except Exception:
        pass
    assert audit.events[-1]["event"] == "session_end"


def test_session_end_labels_are_a_sorted_list_when_labels_changed(tmp_path):
    pol = Policy.load(make_policy(tmp_path))
    audit = Audit(None)
    gw = Gateway(pol, "default", stdin=io.StringIO(), stdout=io.StringIO(), audit=audit)
    gw.start()
    gw.session.labels.update({"U", "D"})
    gw.serve()
    assert audit.events[-1]["labels"] == ["D", "U"]


def test_gateway_session_events_in_a_real_file_form_a_valid_session(tmp_path):
    toml = make_policy(tmp_path)
    pol = Policy.load(toml)
    gw = Gateway(pol, "default", stdin=io.StringIO(), stdout=io.StringIO(), audit=Audit(pol.audit_log))
    gw.start()
    gw.serve()
    rows = read_lines(tmp_path / "audit.jsonl")
    assert rows[0]["event"] == "session_start" and rows[-1]["event"] == "session_end"
    assert ev.verify_log(rows)["ok"] is True
    assert all(r["profile"] in ("", "default") for r in rows)


@pytest.mark.xfail(strict=False, reason="spec-unklar: how the applied profile reaches Audit (constructor param, "
                                        "attribute or log field) is not specified; the test assumes the gateway fills it")
def test_gateway_fills_the_profile_field(tmp_path):
    pol = Policy.load(make_policy(tmp_path))
    audit = Audit(None)
    gw = Gateway(pol, "default", stdin=io.StringIO(), stdout=io.StringIO(), audit=audit)
    gw.start()
    assert audit.events[0]["profile"] == "default"


def test_directory_index_row_gets_policy_hash_from_session_start(tmp_path):
    d = tmp_path / "logs"
    d.mkdir()
    pol = Policy.load(make_policy(tmp_path))
    gw = Gateway(pol, "default", stdin=io.StringIO(), stdout=io.StringIO(), audit=Audit(d))
    gw.start()
    gw.serve()
    idx = read_lines(d / "index.jsonl")
    assert len(idx) == 1
    assert idx[0]["policy_sha256"] == hashlib.sha256((tmp_path / "gateway.toml").read_bytes()).hexdigest()


# --------------------------------------------------------------------------- 6. CLI and report
def cli_args(tmp_path: Path, *extra: str) -> list[str]:
    return ["evidence", "--policy", str(tmp_path / "gateway.toml"), *extra]


def test_cli_verify_log_exit_0_for_an_intact_log(tmp_path, capsys):
    make_policy(tmp_path)
    write_session(Audit(tmp_path / "audit.jsonl"))
    assert cli.main(cli_args(tmp_path, "--verify-log")) == 0


def test_cli_verify_log_exit_1_for_a_tampered_log(tmp_path, capsys):
    make_policy(tmp_path)
    p = tmp_path / "audit.jsonl"
    write_session(Audit(p))
    rows = read_lines(p)
    rows[2]["tool"] = "tampered.tool"
    write_lines(p, rows)
    assert cli.main(cli_args(tmp_path, "--verify-log")) == 1


def test_cli_verify_log_exit_1_when_a_line_is_deleted(tmp_path, capsys):
    make_policy(tmp_path)
    p = tmp_path / "audit.jsonl"
    write_session(Audit(p))
    rows = read_lines(p)
    del rows[2]
    write_lines(p, rows)
    assert cli.main(cli_args(tmp_path, "--verify-log")) == 1


def test_cli_verify_log_exit_0_for_an_unterminated_log(tmp_path, capsys):
    """unterminated is a warning, not a verification failure."""
    make_policy(tmp_path)
    write_session(Audit(tmp_path / "audit.jsonl"), end=False)
    assert cli.main(cli_args(tmp_path, "--verify-log")) == 0


def test_cli_verify_log_via_python_dash_m_returns_the_exit_code(tmp_path):
    make_policy(tmp_path)
    p = tmp_path / "audit.jsonl"
    write_session(Audit(p))
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src") + os.pathsep + os.environ.get("PYTHONPATH", "")}
    cmd = [sys.executable, "-m", "mcpwarden_gate", "evidence", "--policy", str(tmp_path / "gateway.toml"), "--verify-log"]
    ok = subprocess.run(cmd, cwd=tmp_path, env=env, capture_output=True, text=True)
    assert ok.returncode == 0, ok.stderr
    rows = read_lines(p)
    rows[1]["tool"] = "x"
    write_lines(p, rows)
    bad = subprocess.run(cmd, cwd=tmp_path, env=env, capture_output=True, text=True)
    assert bad.returncode == 1


def test_cli_verify_log_names_the_problem_kind(tmp_path, capsys):
    make_policy(tmp_path)
    p = tmp_path / "audit.jsonl"
    write_session(Audit(p))
    rows = read_lines(p)
    rows[2]["reason"] = "tampered"
    write_lines(p, rows)
    cli.main(cli_args(tmp_path, "--verify-log"))
    out = capsys.readouterr()
    assert "hash_mismatch" in out.out + out.err


def test_cli_evidence_without_the_flag_is_unchanged(tmp_path, capsys):
    make_policy(tmp_path)
    write_session(Audit(tmp_path / "audit.jsonl"))
    assert cli.main(cli_args(tmp_path)) == 0
    assert "decisions" in capsys.readouterr().out


def test_cli_seal_still_works_and_verifies(tmp_path, capsys):
    make_policy(tmp_path)
    write_session(Audit(tmp_path / "audit.jsonl"))
    sealed = tmp_path / "seal.json"
    assert cli.main(cli_args(tmp_path, "--seal", str(sealed))) == 0
    assert cli.main(["evidence", "--verify", str(sealed)]) == 0


@pytest.mark.xfail(strict=False, reason="spec-unklar: --verify-log with audit_log pointing to a directory "
                                        "(per-session files) is not specified for the CLI")
def test_cli_verify_log_in_directory_mode(tmp_path):
    (tmp_path / "gateway.toml").write_text(MINIMAL_TOML.replace('"audit.jsonl"', '"logs/"'), encoding="utf-8")
    d = tmp_path / "logs"
    d.mkdir()
    write_session(Audit(d))
    assert cli.main(cli_args(tmp_path, "--verify-log")) == 0


def test_report_shows_the_policy_hash_when_present(records):
    text = ev.report(records, ["yourcompany.example"])
    assert POLICY_HASH in text


def test_report_still_works_without_session_events():
    text = ev.report([{"event": "call_allowed", "tool": "t", "destinations": []}], [])
    assert "1 decisions" in text


def test_decisions_ignore_session_events(records):
    ds = ev.decisions(records)
    assert len(ds) == 3 and all(d["tool"].startswith("mail.send_") for d in ds)
