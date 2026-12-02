"""Stage M2a, change log, undo, backups, secrets: T-17, T-18, T-20, T-31, T-42, T-46 of docs/SPEC-manage.md (v4).

Blind spec tests. Sections: 4.7 (undo, backups), 5 (log: lines, chain, MAC, repair, reconciliation), 11. The kit's
``chain_check`` is an independent verifier written from section 5 (hex digests assumed); the library's own
``verify_log`` is used wherever the exact encoding does not matter. Assumptions: docs/m2a-test-fragen.md.
"""

from __future__ import annotations

import errno
import json
import os
import re
import secrets
import time
from pathlib import Path

import pytest

from mcpwarden_gate import manage
from mcpwarden_gate.audit import audit_name

import managekit as mk
from managekit import hooks_clean  # noqa: F401  (autouse fixture)

DAY = 86400.0
IS_ROOT = hasattr(os, "geteuid") and os.geteuid() == 0


@pytest.fixture
def env(tmp_path, monkeypatch):
    return mk.make_env(tmp_path, monkeypatch)


@pytest.fixture
def mgr(env):
    m = mk.open_mgr(env)
    yield m
    m.close()


def events(env):
    return [ln["event"] for ln in mk.log_lines(env)]


# ------------------------------------------------------------------------------------------ T-17 the log
def test_T17_first_start_writes_policy_observed_first_run(env, mgr):
    first = mk.log_lines(env)[0]
    assert first["event"] == "policy_observed" and first["first_run"] is True and first["expected"] is True
    assert first["sha256"] == env.sha and first["v"] == 1


def test_T17_chain_and_mac_are_valid_and_independently_checkable(env, mgr):
    for d in ("b.example", "c.example"):
        mk.do(mgr, [mk.add_egress(d)])
    u = mgr.undo()
    mgr.apply(u.id, u.display_sha256)
    lines = mk.log_lines(env)
    assert [ln["seq"] for ln in lines] == list(range(lines[0]["seq"], lines[0]["seq"] + len(lines)))
    st = mgr.verify_log()
    assert st.valid is True and st.lines == len(lines) and st.torn_tail is False and st.reason is None
    assert mk.chain_check(env) == (True, "ok"), "section 5: prev = sha256(canonical(previous line with mac)), MAC = HMAC-SHA256"
    assert mk.mode_of(env.log_path()) == 0o600
    first = lines[0]
    assert first["prev"] == mk.genesis()


@pytest.mark.parametrize("how", ["change", "delete", "reorder", "garbage", "foreign_json"])
def test_T17_manipulation_is_detected(env, mgr, how):
    for d in ("b.example", "c.example"):
        mk.do(mgr, [mk.add_egress(d)])
    raw = env.log_path().read_bytes()
    lines = raw.split(b"\n")[:-1]
    assert mgr.verify_log().valid
    if how == "change":
        i = next(k for k, ln in enumerate(lines) if b'"policy_changed"' in ln)
        obj = json.loads(lines[i])
        obj["widening"] = not obj["widening"]                              # a field flipped, the MAC left as it was
        lines[i] = json.dumps(obj).encode()
        want = {"bad_mac", "bad_prev"}
    elif how == "delete":
        del lines[2]
        want = {"bad_prev", "bad_mac"}
    elif how == "reorder":
        lines[2], lines[3] = lines[3], lines[2]
        want = {"bad_prev", "bad_mac"}
    elif how == "garbage":
        lines.append(b"this is not json")
        want = {"parse", "bad_prev", "bad_mac"}
    else:
        lines.append(json.dumps({"v": 1, "event": "policy_changed", "seq": 99}).encode())
        want = {"bad_prev", "bad_mac", "parse"}
    env.log_path().write_bytes(b"\n".join(lines) + b"\n")
    st = mgr.verify_log()
    assert st.valid is False and st.reason in want, (how, st)


def test_T17_truncating_the_end_shows_up_as_policy_observed_expected_false(env):
    m = mk.open_mgr(env)
    mk.do(m, [mk.add_egress("b.example")])
    mk.do(m, [mk.add_egress("c.example")])
    m.close()
    raw = env.log_path().read_bytes().split(b"\n")[:-1]
    idx = max(k for k, ln in enumerate(raw) if b'"policy_change_intent"' in ln)
    env.log_path().write_bytes(b"\n".join(raw[:idx]) + b"\n")            # the whole last change (intent and changed) is cut away
    m = mk.open_mgr(env)
    last = mk.log_lines(env)[-1]
    assert last["event"] == "policy_observed" and last["expected"] is False and last["sha256"] == env.sha
    assert m.verify_log().valid
    m.close()


def test_T17_hand_edit_is_observed(env):
    m = mk.open_mgr(env)
    mk.do(m, [mk.add_egress("b.example")])
    m.close()
    env.policy.write_bytes(env.policy.read_bytes() + b"# by hand\n")
    m = mk.open_mgr(env)
    last = mk.log_lines(env)[-1]
    assert last["event"] == "policy_observed" and last["expected"] is False and last["sha256"] == env.sha
    assert last["last_new_sha256"]
    m.close()


def test_T17_changes_carry_old_and_new_for_domains_and_names_are_cut_by_audit_name(tmp_path, monkeypatch):
    odd = "ev\u202eil.example"
    long_dom = ".".join(["a" * 63, "b" * 63, "c" * 63, "d" * 61])
    text = mk.BASE.replace('egress_allow = ["a.example"]', f'egress_allow = ["a.example", "{odd}"]')
    env = mk.make_env(tmp_path, monkeypatch, text)
    m = mk.open_mgr(env)
    mk.do(m, [mk.add_egress("b.example")])
    mk.do(m, [mk.add_egress(long_dom)])
    mk.do(m, [mk.remove_egress(odd)])
    ch = [ln for ln in mk.log_lines(env) if ln["event"] == "policy_changed"]
    c0, c1, c2 = (ln["changes"][0] for ln in ch)
    assert set(c0) >= {"kind", "severity", "path", "old", "new"} and c0["kind"] == "egress_allow_added"
    assert c0["path"] == "gateway.egress_allow" and "b.example" in (c0["old"], c0["new"])
    assert audit_name(long_dom) in (c1["old"], c1["new"]) and audit_name(long_dom).startswith("sha256:")
    assert audit_name(odd) in (c2["old"], c2["new"]) and audit_name(odd).startswith("sha256:")
    m.close()


SERVER_X = ('[servers.x]\ncommand = ["python3", "x.py", "MARKER_ARG_7f3a"]\ntrust = "internal"\n\n'
            '[servers.x.env]\nSECRET_KEY = "MARKER_ENV_91c2"\nOTHER = "v"\n\n'
            '[servers.x.tools.a]\neffect = "none"\n\n')
HTTP_SERVER = ('[servers.h]\nurl = "https://api.example.org/mcp"\ntrust = "third_party"\n'
               'http_headers = { Authorization = "Bearer MARKER_HDR_5d0e" }\n\n')
SECRET_POLICY = ('[gateway]\nowner = "o@example.org"\nstate_dir = "state"\negress_allow = ["a.example", "api.example.org"]\n\n'
                 + SERVER_X + HTTP_SERVER + '[profiles.p]\nallow = ["x.a"]\n')
MARKERS = [b"MARKER_ARG_7f3a", b"MARKER_ENV_91c2", b"MARKER_HDR_5d0e"]


def test_T17_server_removed_carries_only_the_summary_and_no_secrets(tmp_path, monkeypatch):
    env = mk.make_env(tmp_path, monkeypatch, SECRET_POLICY)
    m = mk.open_mgr(env)
    mk.do(m, [mk.remove_server("x")])
    mk.do(m, [mk.remove_server("h")])
    raw = env.log_path().read_bytes()
    for mark in MARKERS:
        assert mark not in raw
    removed = [c for ln in mk.log_lines(env) if ln["event"] == "policy_changed" for c in ln["changes"] if c["kind"] == "server_removed"]
    assert len(removed) == 2
    x = next(c for c in removed if c["path"] == "servers.x")
    assert set(x["old"]) == {"trust", "tools", "env_names", "command_sha256"}
    assert x["old"]["trust"] == "internal" and x["old"]["tools"] == 1 and x["old"]["env_names"] == 2
    assert re.fullmatch(r"[0-9a-f]{12,64}", x["old"]["command_sha256"])
    m.close()


def test_T17_a_line_with_very_many_profile_entries_stays_below_64_kb(tmp_path, monkeypatch):
    n = 3000
    entries = ", ".join(f'"s.t{i:04d}"' for i in range(n))
    text = f'[gateway]\nowner = "o@example.org"\nstate_dir = "state"\n\n[servers.s]\ncommand = ["true"]\n\n[profiles.P]\nallow = [{entries}]\n'
    env = mk.make_env(tmp_path, monkeypatch, text)
    m = mk.open_mgr(env)
    p, _ = mk.do(m, [mk.remove_server("s")])
    assert len(p.changes) == n + 1, "the display is never truncated"
    for raw in env.log_path().read_bytes().split(b"\n")[:-1]:
        assert len(raw) + 1 <= 64 * 1024
    chg = [ln for ln in mk.log_lines(env) if ln["event"] == "policy_changed"][-1]
    assert len(chg["changes"]) == 100 and chg["changes_truncated"] and chg["changes_truncated"] > 0
    assert m.verify_log().valid
    m.close()


def test_T17_undo_writes_intent_and_changed_with_kind_undo(env, mgr):
    mk.do(mgr, [mk.add_egress("b.example")])
    u = mgr.undo()
    mgr.apply(u.id, u.display_sha256)
    last2 = mk.log_lines(env)[-2:]
    assert [ln["event"] for ln in last2] == ["policy_change_intent", "policy_changed"]
    assert all(ln["kind"] == "undo" for ln in last2)
    first = [ln for ln in mk.log_lines(env) if ln["event"] == "policy_changed"][0]
    assert first["kind"] == "change" and first["via"] == "ui"


def test_T17_line_fields_of_a_change(env, mgr):
    _, res = mk.do(mgr, [mk.add_egress("b.example")])
    intent, changed = mk.log_lines(env)[-2:]
    for ln in (intent, changed):
        assert ln["base_sha256"] and ln["new_sha256"] == res.new_sha256 and ln["confirm"] == "click"
        assert ln["confirm_reason"] == "policy" and ln["widening"] is True and ln["unrated"] is False
        assert ln["ops"] == [mk.add_egress("b.example")] and ln["backup"] in {f.name for f in mk.backups(env)}
        assert "mac" in ln and "prev" in ln and isinstance(ln["ts"], (int, float))
    assert changed["dir_fsync"] in (True, False) and changed.get("late") in (None, False)


# ------------------------------------------------------------------------------------------ T-18 undo and backups
def test_T18_undo_is_a_new_proposal_from_the_backup_with_the_same_checks(env, mgr):
    old = env.policy.read_bytes()
    mk.do(mgr, [mk.add_egress("b.example"), mk.allow_tool("p2", "x.b")])
    u = mgr.undo()
    doc = mk.read_proposal_file(env, u.id)
    assert mk.new_text_of(env, u.id) == old
    op = doc["ops"][0]
    assert len(doc["ops"]) == 1 and op["op"] == "restore" and op["sha256"] == mk.sha(old)
    assert (env.manage_dir / "backups" / op["backup"]).read_bytes() == old
    assert u.widening is False and all(c["severity"] == "narrowing" for c in u.changes)
    assert u.confirm == "click" and u.confirm_reason == "policy"
    mgr.apply(u.id, u.display_sha256)
    assert env.policy.read_bytes() == old


def test_T18_undo_twice_is_a_redo(env, mgr):
    old = env.policy.read_bytes()
    mk.do(mgr, [mk.add_egress("b.example")])
    changed = env.policy.read_bytes()
    for expected in (old, changed, old):
        u = mgr.undo()
        mgr.apply(u.id, u.display_sha256)
        assert env.policy.read_bytes() == expected


def test_T18_nothing_to_undo_changed_policy_missing_or_altered_backup(env, mgr):
    mk.expect_error(lambda: mgr.undo(), "not_found")                             # nothing was changed yet
    mk.do(mgr, [mk.add_egress("b.example")])
    backup = mk.backups(env)[0]
    saved = backup.read_bytes()
    backup.write_bytes(saved + b"# altered\n")
    e = mk.expect_error(lambda: mgr.undo(), "not_found")
    assert e.reason in ("backup_missing", "nothing_to_undo")
    backup.unlink()
    e = mk.expect_error(lambda: mgr.undo(), "not_found")
    assert e.reason in ("backup_missing", "nothing_to_undo")
    backup.write_bytes(saved)
    os.chmod(backup, 0o600)
    env.policy.write_bytes(env.policy.read_bytes() + b"# by hand\n")             # the policy is not what the last line says
    e = mk.expect_error(lambda: mgr.undo(), "not_found")
    assert e.reason == "nothing_to_undo"


def test_T18_undo_survives_a_failed_apply_and_a_repaired_log(env):
    mgr = mk.open_mgr(env)
    old = env.policy.read_bytes()
    mk.do(mgr, [mk.add_egress("b.example")])
    q = mk.propose(mgr, [mk.add_egress("c.example")])
    manage.HOOKS["H9"] = lambda: (_ for _ in ()).throw(OSError(errno.EBUSY, "busy"))
    mk.expect_error(lambda: mgr.apply(q.id, q.display_sha256), "write_failed")
    manage.HOOKS.clear()
    assert events(env)[-2:] == ["policy_change_intent", "policy_change_aborted"]
    u = mgr.undo()                                                              # the last *policy_changed* line decides
    mgr.apply(u.id, u.display_sha256)
    assert env.policy.read_bytes() == old
    # and after a torn last line was repaired (log_repaired in between)
    mk.do(mgr, [mk.add_egress("d.example")])
    mgr.close()
    with open(env.log_path(), "ab") as f:
        f.write(b'{"v":1,"event":"polic')
    m2 = mk.open_mgr(env)
    assert events(env)[-1] == "log_repaired"
    before = env.policy.read_bytes()
    u = m2.undo()
    m2.apply(u.id, u.display_sha256)
    assert b"d.example" in before and b"d.example" not in env.policy.read_bytes()
    m2.close()


def _backup_names(env) -> set[str]:
    return {f.name for f in mk.backups(env)}


def test_T18_rotation_keeps_the_last_50_and_every_widening_one_for_30_days(tmp_path, monkeypatch):
    many = ", ".join(f'"e{i:03d}.example"' for i in range(80))
    env = mk.make_env(tmp_path, monkeypatch, mk.BASE.replace('egress_allow = ["a.example"]', f"egress_allow = [{many}]"))
    m = mk.open_mgr(env)
    w_before = env.sha
    mk.do(m, [mk.add_egress("w1.example")])                                  # a widening change: its backup is kept
    shas = [env.sha]
    for i in range(60):                                                      # 60 harmless (narrowing) changes
        env.clock.advance(60)
        mk.do(m, [mk.remove_egress(f"e{i:03d}.example")])
        shas.append(env.sha)
    names = _backup_names(env)
    has = lambda s: any(n.endswith(s[:12] + ".toml") for n in names)       # noqa: E731
    assert has(w_before), "the backup of the widening change is still there after 60 harmless ones"
    assert not has(shas[0]), "the harmless ones before the last 50 are rotated out"
    assert has(shas[-2]) and has(shas[11])
    assert len(names) <= 52
    env.clock.advance(31 * DAY)                                              # beyond 30 days the widening one goes as well
    mk.do(m, [mk.remove_egress("e070.example")])
    assert not any(n.endswith(w_before[:12] + ".toml") for n in _backup_names(env))
    m.close()


def _fill_to_cap(env, m, n=300):
    return mk.fill_widening(env, m, n)


def test_T18_cap_refuses_widening_but_never_narrowing_or_undo(env):
    m = mk.open_mgr(env)
    _fill_to_cap(env, m, 300)
    assert len(mk.backups(env)) == 300
    last_backup_before = max(_backup_names(env))
    e = mk.expect_error(lambda: mk.propose(m, [mk.add_egress("over.example")]), "too_many")
    assert e.reason == "backups_full" and e.http == 429
    oldest = min(_backup_names(env))
    p, _ = mk.do(m, [mk.remove_egress("w000.example")])                      # narrowing: goes through
    assert not p.widening
    done = [ln for ln in mk.log_lines(env) if ln["event"] == "policy_changed"][-1]
    assert done["evicted"] == 1 and len(mk.backups(env)) == 300
    assert oldest not in _backup_names(env), "no harmless backup exists: the oldest widening one is evicted"
    assert last_backup_before in _backup_names(env)
    u = m.undo()                                                             # and so is an undo, although it widens again
    assert u.widening is True
    src = mk.read_proposal_file(env, u.id)["ops"][0]["backup"]
    m.apply(u.id, u.display_sha256)
    assert (env.manage_dir / "backups" / src).exists(), "the source of the undo stays"
    assert b"w000.example" in env.policy.read_bytes()
    m.close()


def test_T18_cap_in_step_A7_refuses_a_widening_proposal_made_before(env):
    m = mk.open_mgr(env)
    mk.fill_widening(env, m, 299)
    p = mk.propose(m, [mk.add_egress("late.example")])                       # still allowed: 299 files
    orphan = env.manage_dir / "backups" / "1000000000000-1-abcdefabcdef.toml"
    orphan.write_bytes(b"[gateway]\n")
    os.chmod(orphan, 0o600)
    t = env.clock.t
    os.utime(orphan, (t, t))                                                 # young: it counts against the limit
    assert len(mk.backups(env)) == 300
    before = env.policy.read_bytes()
    e = mk.expect_error(lambda: m.apply(p.id, p.display_sha256), "too_many")
    assert e.reason == "backups_full" and env.policy.read_bytes() == before
    m.close()


def test_T18_used_full_blocks_neither_narrowing_nor_undo(env):
    m = mk.open_mgr(env)
    mk.do(m, [mk.add_egress("b.example")])
    for _ in range(160):
        m.discard(mk.propose(m, [mk.remove_egress("b.example")]).id)
    pending = [mk.propose(m, [mk.remove_egress("b.example")]) for _ in range(50)]
    for q in pending:
        m.discard(q.id)
    assert len(mk.used_files(env)) > 200
    mk.expect_error(lambda: mk.propose(m, [mk.add_egress("c.example")]), "too_many")
    u = m.undo()                                                             # the undo of a widening is narrowing
    m.apply(u.id, u.display_sha256)
    assert b"b.example" not in env.policy.read_bytes()
    m.close()


# ------------------------------------------------------------------------------------------ T-46 pressure
def test_T46_250_widening_changes_all_keep_their_backup_and_the_undo_source_stays(env):
    m = mk.open_mgr(env)
    ds = mk.fill_widening(env, m, 250)
    assert len(mk.backups(env)) == 250, "no backup of a widening change is rotated out"
    shas = {f.name.rsplit("-", 1)[1][:-5] for f in mk.backups(env)}
    assert len(shas) == 250
    last_change = [ln for ln in mk.log_lines(env) if ln["event"] == "policy_changed"][-1]
    u = m.undo()
    src = mk.read_proposal_file(env, u.id)["ops"][0]["backup"]
    assert src == last_change["backup"]
    m.apply(u.id, u.display_sha256)
    assert (env.manage_dir / "backups" / src).exists(), "the backup of the undone change stays until the end of the undo"
    assert ds[-1].encode() not in env.policy.read_bytes() and ds[-2].encode() in env.policy.read_bytes()
    u2 = m.undo()                                                            # a redo goes back
    m.apply(u2.id, u2.display_sha256)
    assert ds[-1].encode() in env.policy.read_bytes()
    assert m.verify_log().valid
    m.close()


# ------------------------------------------------------------------------------------------ T-20 secrets
def test_T20_markers_never_appear_in_answers_log_output_or_errors(tmp_path, monkeypatch, capsys):
    env = mk.make_env(tmp_path, monkeypatch, SECRET_POLICY)
    m = mk.open_mgr(env)
    seen: list[str] = []
    p = mk.propose(m, [mk.remove_server("h")])
    seen.append(json.dumps([p.changes, p.notes, p.command, p.confirm]))
    res = m.apply(p.id, p.display_sha256)
    seen.append(repr(res))
    q = mk.propose(m, [mk.add_egress("b.example")])
    seen.append(repr(q))
    m.apply(q.id, q.display_sha256)
    u = m.undo()
    seen.append(repr(u))
    m.apply(u.id, u.display_sha256)
    seen.append(env.err.getvalue())
    for blob in seen:
        for mark in (b"MARKER_ENV_91c2", b"MARKER_HDR_5d0e"):
            assert mark.decode() not in blob
    log = env.log_path().read_bytes()
    for mark in MARKERS:
        assert mark not in log
    m.close()
    out = capsys.readouterr()
    assert not any(mk_.decode() in out.out + out.err for mk_ in MARKERS)


def test_T20_markers_stay_out_of_every_file_outside_backups_and_proposals(tmp_path, monkeypatch):
    env = mk.make_env(tmp_path, monkeypatch, SECRET_POLICY)
    m = mk.open_mgr(env)
    mk.do(m, [mk.remove_server("x")])
    u = m.undo()
    m.apply(u.id, u.display_sha256)
    m.close()
    allowed = ("backups", "proposals")
    inside = False
    for f in env.manage_dir.rglob("*"):
        if not f.is_file():
            continue
        rel = f.relative_to(env.manage_dir)
        data = f.read_bytes()
        if rel.parts[0] in allowed:
            assert mk.mode_of(f) == 0o600, rel
            inside = inside or any(mark in data for mark in MARKERS)
        else:
            assert not any(mark in data for mark in MARKERS), f"secret value in {rel}"
    assert inside, "the full policy is in backups/ and proposals/ (4.7): that is where they may be"


def test_T20_error_messages_name_only_a_line_never_its_content(tmp_path, monkeypatch):
    text = ('[gateway]\nowner = "o@example.org"\nstate_dir = "state"\n\n[servers]\n'
            'x = { command = ["true"], env = { SECRET = "MARKER_ENV_inline_44" } }\n[profiles.p]\nallow = ["x.a"]\n')
    env = mk.make_env(tmp_path, monkeypatch, text)
    m = mk.open_mgr(env)
    with pytest.raises(manage.ManageError) as ei:
        m.propose(m.policy_sha256, [mk.remove_server("x")])
    e = ei.value
    assert e.code == "cannot_edit_safely" and e.line == 6
    assert "MARKER_ENV_inline_44" not in (str(e) + repr(e) + str(e.reason) + repr(vars(e)))
    m.close()


# ------------------------------------------------------------------------------------------ T-31 repair of the log
def test_T31_torn_last_line_is_copied_aside_truncated_and_noted(env):
    m = mk.open_mgr(env)
    mk.do(m, [mk.add_egress("b.example")])
    m.close()
    good = env.log_path().read_bytes()
    junk = b'{"v":1,"event":"policy_changed","se'
    env.log_path().write_bytes(good + junk)
    m = mk.open_mgr(env)
    torn = [f for f in env.manage_dir.iterdir() if f.name.startswith("manage-log.torn-")]
    assert len(torn) == 1 and torn[0].read_bytes() == junk and mk.mode_of(torn[0]) == 0o600
    lines = mk.log_lines(env)
    assert lines[-1]["event"] == "log_repaired" and lines[-1]["torn_bytes"] == len(junk)
    assert lines[-1]["torn_file"] == torn[0].name
    assert env.log_path().read_bytes().startswith(good) and m.verify_log().valid
    m.close()


def test_T31_torn_tail_is_reported_by_verify_and_repaired_at_the_next_apply(env, mgr):
    mk.do(mgr, [mk.add_egress("b.example")])
    with open(env.log_path(), "ab") as f:
        f.write(b'{"v":1,"eve')
    st = mgr.verify_log()
    assert st.valid is True and st.torn_tail is True
    mk.do(mgr, [mk.add_egress("c.example")])
    assert any(f.name.startswith("manage-log.torn-") for f in env.manage_dir.iterdir())
    assert mgr.verify_log().torn_tail is False and mgr.verify_log().valid


def _break_chain(env):
    with open(env.log_path(), "ab") as f:
        f.write(b'{"v":1,"event":"policy_observed","seq":9999,"mac":"00"}\n')


def test_T31_foreign_complete_line_breaks_the_chain_every_write_is_refused_open_proposals_stay_readable(env, mgr):
    mk.do(mgr, [mk.add_egress("c.example")])
    p2 = mk.propose(mgr, [mk.remove_egress("a.example")])                     # narrowing
    q = mk.propose(mgr, [mk.add_egress("d.example")])
    u = mgr.undo()                                                            # made while the chain was still whole
    _break_chain(env)
    before = env.policy.read_bytes()
    st = mgr.verify_log()
    assert st.valid is False
    for fn in (lambda: mgr.apply(p2.id, p2.display_sha256),                 # even a narrowing apply
               lambda: mgr.apply(u.id, u.display_sha256),                   # and the undo
               lambda: mgr.propose(mgr.policy_sha256, [mk.add_egress("e.example")])):
        e = mk.expect_error(fn, "write_failed", "log_broken")
        assert e.http == 500
    assert env.policy.read_bytes() == before
    assert mgr.get_proposal(q.id).id == q.id and {x.id for x in mgr.list_proposals()} >= {q.id, p2.id, u.id}


def test_T31_repair_declined_archives_nothing(env, mgr):
    mk.do(mgr, [mk.add_egress("b.example")])
    _break_chain(env)
    e = mk.expect_error(lambda: mgr.repair_log(confirm=lambda: False), "not_allowed", "declined")
    assert not any(f.name.startswith("manage-log.broken-") for f in env.manage_dir.iterdir())
    assert mgr.verify_log().valid is False


def test_T31_repair_archives_writes_log_reset_and_unlocks_applies(tmp_path, monkeypatch):
    env = mk.make_env(tmp_path, monkeypatch, mk.base_text(gateway_extra="manage_escalate_after = 2\n"))
    m = mk.open_mgr(env)
    mk.do(m, [mk.add_egress("b.example")])
    last_good = mk.log_lines(env)[-1]
    old_log = env.log_path().read_bytes()
    key = mk.read_key(env)
    _break_chain(env)
    broken = env.log_path().read_bytes()
    m.repair_log(confirm=lambda: True)
    arch = [f for f in env.manage_dir.iterdir() if f.name.startswith("manage-log.broken-")]
    assert len(arch) == 1 and arch[0].read_bytes() == broken
    lines = mk.log_lines(env)
    assert lines[0]["event"] == "log_reset" and lines[1]["event"] == "policy_observed" and lines[1]["expected"] is False
    reset = lines[0]
    assert reset["archive"] == arch[0].name and reset["archive_sha256"] == mk.sha(broken)
    assert reset["last_valid_seq"] == last_good["seq"] and reset["last_valid_line_sha256"] == mk.sha(mk.canonical(last_good))
    assert mk.read_key(env) == key, "without --new-key the key stays"
    assert m.verify_log().valid
    assert m.escalation_state().z is None, "Z = infinity after log_reset, with N > 0"
    mk.do(m, [mk.remove_egress("b.example")])                                  # applying works again (narrowing under escalation)
    m.close()


def test_T31_without_a_single_valid_mac_the_repair_needs_a_new_key(env):
    m = mk.open_mgr(env)
    mk.do(m, [mk.add_egress("b.example")])
    m.close()
    (env.manage_dir / "manage.key").write_bytes(secrets.token_bytes(32))      # a replaced key: every MAC is wrong
    os.chmod(env.manage_dir / "manage.key", 0o600)
    m = mk.open_mgr(env)
    assert m.verify_log().valid is False and m.verify_log().reason == "bad_mac"
    with pytest.raises(manage.ManageError):
        m.repair_log(confirm=lambda: True)
    assert not any(f.name.startswith("manage-log.broken-") for f in env.manage_dir.iterdir())
    old_key = mk.read_key(env)
    m.repair_log(new_key=True, confirm=lambda: True)
    assert mk.read_key(env) != old_key and len(mk.read_key(env)) == 32 and mk.mode_of(env.manage_dir / "manage.key") == 0o600
    assert m.verify_log().valid
    assert mk.log_lines(env)[0]["event"] == "log_reset"
    mk.do(m, [mk.add_egress("c.example")])
    m.close()


def test_T31_first_start_and_deleted_log(env):
    m = mk.open_mgr(env)
    first = mk.log_lines(env)[0]
    assert first["event"] == "policy_observed" and first["first_run"] is True and first["expected"] is True
    m.close()
    env.log_path().unlink()                                                   # key present, log gone
    m = mk.open_mgr(env)
    first = mk.log_lines(env)[0]
    assert first["event"] == "policy_observed" and first["expected"] is False and first["log_missing"] is True
    assert "first_run" not in first or first["first_run"] is not True
    m.close()


# the CLI, with a pseudo terminal as controlling terminal
def test_T31_cli_repair_asks_over_dev_tty_and_repairs(env):
    m = mk.open_mgr(env)
    mk.do(m, [mk.add_egress("b.example")])
    m.close()
    _break_chain(env)
    rc, tty, err, _ = mk.run_cli_pty(mk.cli_args(env, "manage-log", "--repair"), answer=b"y\n")
    assert rc == 0, (rc, tty[-300:], err[-300:])
    assert tty.strip(), "the question is asked on the terminal"
    assert any(f.name.startswith("manage-log.broken-") for f in env.manage_dir.iterdir())
    m = mk.open_mgr(env)
    assert m.verify_log().valid and mk.log_lines(env)[0]["event"] == "log_reset"
    m.close()


def test_T31_cli_repair_declined_is_exit_1_and_nothing_changes(env):
    m = mk.open_mgr(env)
    mk.do(m, [mk.add_egress("b.example")])
    m.close()
    _break_chain(env)
    before = env.log_path().read_bytes()
    rc, tty, err, _ = mk.run_cli_pty(mk.cli_args(env, "manage-log", "--repair"), answer=b"n\n")
    assert rc == 1 and env.log_path().read_bytes() == before


def test_T31_cli_repair_without_a_terminal_is_exit_3(env):
    m = mk.open_mgr(env)
    mk.do(m, [mk.add_egress("b.example")])
    m.close()
    _break_chain(env)
    before = env.log_path().read_bytes()
    r = mk.run_cli_plain(mk.cli_args(env, "manage-log", "--repair"))
    assert r.returncode == 3, (r.returncode, r.stderr[-300:])
    assert env.log_path().read_bytes() == before


def test_T31_cli_repair_restores_a_missing_key_with_new_key_and_invalidates_open_proposals(env):
    m = mk.open_mgr(env)
    mk.do(m, [mk.add_egress("b.example")])
    open_p = mk.propose(m, [mk.add_egress("c.example")])
    m.close()
    (env.manage_dir / "manage.key").unlink()
    with pytest.raises(manage.ManageStartError) as ei:
        mk.open_mgr(env)
    assert ei.value.reason == "key_missing"
    rc, tty, err, _ = mk.run_cli_pty(mk.cli_args(env, "manage-log", "--repair", "--new-key"), answer=b"y\n")
    assert rc == 0, (rc, tty[-300:], err[-300:])
    assert (env.manage_dir / "manage.key").stat().st_size == 32
    m = mk.open_mgr(env)
    mk.expect_error(lambda: m.get_proposal(open_p.id), "not_found")
    assert any(f.name == f"{open_p.id}.prop.json" for f in mk.used_files(env))
    assert m.verify_log().valid
    m.close()


# ------------------------------------------------------------------------------------------ T-42 log semantics
def test_T42_five_starts_and_a_second_dashboard_write_one_observed_line(env):
    m = mk.open_mgr(env)
    mk.do(m, [mk.add_egress("b.example")])
    m.close()
    env.policy.write_bytes(env.policy.read_bytes() + b"# by hand\n")
    others = []
    for _ in range(5):
        mm = mk.open_mgr(env)
        others.append(mm)
    second = mk.open_mgr(env)
    obs = [ln for ln in mk.log_lines(env) if ln["event"] == "policy_observed" and ln["expected"] is False]
    assert len(obs) == 1 and obs[0]["sha256"] == env.sha
    for mm in (*others, second):
        mm.close()


def test_T42_after_a_crash_at_H10_Z_and_undo_behave_as_after_a_normal_apply(tmp_path, monkeypatch):
    def run(crash: bool):
        d = tmp_path / ("crash" if crash else "normal")
        d.mkdir()
        env = mk.make_env(d, monkeypatch, mk.base_text(gateway_extra="manage_escalate_after = 5\n"))
        m = mk.open_mgr(env)
        old = env.policy.read_bytes()
        p = mk.propose(m, [mk.add_egress("b.example"), mk.allow_tool("p2", "x.b")])
        if crash:
            m.close()
            r = mk.child_apply(env, p, hook="H10")
            assert r.returncode == mk.CRASH_EXIT
            m = mk.open_mgr(env)
        else:
            m.apply(p.id, p.display_sha256)
        z = m.escalation_state()
        u = m.undo()
        src_doc = mk.read_proposal_file(env, u.id)
        m.apply(u.id, u.display_sha256)
        restored = env.policy.read_bytes() == old
        m.close()
        return z, restored, src_doc["ops"][0]["op"]
    z_n, ok_n, op_n = run(False)
    z_c, ok_c, op_c = run(True)
    assert z_n.z == z_c.z == 2 and z_n.n == z_c.n == 5
    assert ok_n and ok_c and op_n == op_c == "restore"


def test_T42_deleted_log_makes_Z_infinite_until_a_terminal_line(tmp_path, monkeypatch):
    env = mk.make_env(tmp_path, monkeypatch, mk.base_text(gateway_extra="manage_escalate_after = 2\n"))
    m = mk.open_mgr(env)
    mk.do(m, [mk.add_egress("b.example")])
    m.close()
    env.log_path().unlink()
    m = mk.open_mgr(env)
    st = m.escalation_state()
    assert st.n == 2 and st.z is None
    p = mk.propose(m, [mk.add_egress("c.example")])                           # one widening entry, yet: terminal
    assert p.confirm == "terminal" and p.confirm_reason == "escalation" and p.command
    q = mk.propose(m, [mk.remove_egress("b.example")])                        # a narrowing one stays possible by click
    assert q.confirm == "click"
    m.close()
    t = mk.open_mgr(env, via="terminal")
    t.apply(p.id, p.display_sha256)                                           # confirmed in the terminal
    last = mk.log_lines(env)[-1]
    assert last["event"] == "policy_changed" and last["confirm"] == "terminal" and last["via"] == "terminal"
    assert t.escalation_state().z == 0
    t.close()
