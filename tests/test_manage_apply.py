"""Stage M2a, applying: T-15, T-16, T-32, T-35 of docs/SPEC-manage.md (version 4).

Blind spec tests. Sections: 1.3, 4.4 (steps A0 to A13, hooks H1..H10, the two tables of states), 4.1 (``used/``),
5, 10.3 (``HOOKS``). Crash cases run in a fresh interpreter (``python -I``) whose hook ends the process with
``os._exit`` (exit code 87, so that a traceback, exit 1, is never mistaken for the hook); afterwards a new
``open_manage`` does the start and the reconciliation. No test depends on the time of day: ``clock=`` is a test clock.
"""

from __future__ import annotations

import errno
import json
import os
import re
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from mcpwarden_gate import manage

import managekit as mk
from managekit import hooks_clean  # noqa: F401  (autouse fixture)

IS_ROOT = hasattr(os, "geteuid") and os.geteuid() == 0


@pytest.fixture
def env(tmp_path, monkeypatch):
    return mk.make_env(tmp_path, monkeypatch)


def raiser(code=errno.EIO):
    def hook():
        raise OSError(code, os.strerror(code))
    return hook


def pol_files(env) -> set[str]:
    return {p.name for p in env.pol_dir.iterdir()}


def tmp_leftovers(env):
    return [p for p in env.pol_dir.iterdir() if p.name.startswith(".gateway.toml.mwg-")]


# ------------------------------------------------------------------------------------------ T-15 concurrency, races
@pytest.mark.parametrize("shared", [True, False], ids=["one-manager-two-threads", "two-managers-one-manage-dir"])
def test_T15_two_concurrent_applies_exactly_one_wins(env, shared):
    m1 = mk.open_mgr(env)
    m2 = m1 if shared else mk.open_mgr(env)
    base = env.policy.read_bytes()
    p1 = mk.propose(m1, [mk.add_egress("b.example")])
    p2 = mk.propose(m1, [mk.add_egress("c.example")])
    barrier = threading.Barrier(2)
    out: dict[str, object] = {}

    def run(name, mgr, p):
        barrier.wait()
        try:
            out[name] = mgr.apply(p.id, p.display_sha256)
        except manage.ManageError as e:
            out[name] = e
    ts = [threading.Thread(target=run, args=("a", m1, p1)), threading.Thread(target=run, args=("b", m2, p2))]
    [t.start() for t in ts]
    [t.join(60) for t in ts]
    results = list(out.values())
    assert len(results) == 2
    oks = [r for r in results if isinstance(r, manage.ApplyResult)]
    errs = [r for r in results if isinstance(r, manage.ManageError)]
    assert len(oks) == 1 and len(errs) == 1 and errs[0].code == "stale"
    new = env.policy.read_bytes()
    assert (b"b.example" in new) != (b"c.example" in new)
    assert len(mk.backups(env)) == 1, "the loser fails in A3 and writes no backup"
    assert mk.backups(env)[0].read_bytes() == base, "the winner's backup holds the bytes before its change"
    m1.close()
    if not shared:
        m2.close()


def test_T15_library_and_cli_in_two_processes_exactly_one_wins(env):
    m = mk.open_mgr(env)
    p1 = mk.propose(m, [mk.add_egress("b.example")])
    p2 = mk.propose(m, [mk.add_egress("c.example")])
    entered, release = threading.Event(), threading.Event()

    def block():
        entered.set()
        release.wait(30)
    manage.HOOKS["H2"] = block                                   # inside L1 and L2, before A4
    res = {}

    def lib():
        try:
            res["lib"] = m.apply(p1.id, p1.display_sha256)
        except Exception as e:                                   # noqa: BLE001
            res["lib"] = e
    t = threading.Thread(target=lib)
    t.start()
    assert entered.wait(30)
    out = {}

    def cli():
        out["cli"] = mk.run_cli_pty(mk.cli_args(env, "apply-change", p2.id), answer=b"y\n", timeout=60)
    tc = threading.Thread(target=cli)
    tc.start()
    time.sleep(2.0)                                              # the CLI is waiting for the lock of the library
    release.set()
    t.join(60)
    tc.join(90)
    assert isinstance(res["lib"], manage.ApplyResult)
    rc, tty, err, _ = out["cli"]
    assert rc == 4, (rc, tty[-300:], err[-300:])                 # stale
    new = env.policy.read_bytes()
    assert b"b.example" in new and b"c.example" not in new
    assert len(mk.backups(env)) == 1
    m.close()


def test_T15_foreign_write_before_the_replace_is_stale_and_the_temp_file_is_removed(env):
    m = mk.open_mgr(env)
    p = mk.propose(m, [mk.add_egress("b.example")])
    foreign = env.policy.read_bytes() + b"# written by an editor\n"

    def h8():                                                    # H8 runs before A10: between the read A3 and the check A10
        env.policy.write_bytes(foreign)
    manage.HOOKS["H8"] = h8
    e = mk.expect_error(lambda: m.apply(p.id, p.display_sha256), "stale")
    assert e.http == 409
    assert env.policy.read_bytes() == foreign, "the policy stays the foreign state"
    assert tmp_leftovers(env) == []
    ev = [ln["event"] for ln in mk.log_lines(env)]
    assert ev[-2:] == ["policy_change_intent", "policy_change_aborted"]
    assert mk.log_lines(env)[-1]["reason"] == "stale"
    assert m.verify_log().valid is True
    m.close()


def test_T15_policy_file_replaced_by_a_symlink_after_the_start(env):
    m = mk.open_mgr(env)
    p = mk.propose(m, [mk.add_egress("b.example")])
    target = env.tmp / "victim.toml"
    target.write_bytes(env.policy.read_bytes())
    env.policy.unlink()
    env.policy.symlink_to(target)
    before = target.read_bytes()
    with pytest.raises(manage.ManageError):
        m.apply(p.id, p.display_sha256)
    assert target.read_bytes() == before and env.policy.is_symlink()
    m.close()


def test_T15_policy_directory_swapped_after_the_start_is_path_changed(env, tmp_path):
    m = mk.open_mgr(env)
    p = mk.propose(m, [mk.add_egress("b.example")])
    decoy = env.tmp / "decoy"
    decoy.mkdir()
    (decoy / "gateway.toml").write_bytes(env.policy.read_bytes())
    (decoy / "mcp.lock.json").write_bytes(mk.lock_bytes())
    moved = env.tmp / "pol.moved"
    os.rename(env.pol_dir, moved)
    env.pol_dir.symlink_to(decoy)
    e = mk.expect_error(lambda: m.apply(p.id, p.display_sha256), "write_failed", "path_changed")
    assert e.http == 500
    assert (decoy / "gateway.toml").read_bytes() == (moved / "gateway.toml").read_bytes()
    assert b"b.example" not in (decoy / "gateway.toml").read_bytes() and b"b.example" not in (moved / "gateway.toml").read_bytes()
    m.close()


def test_T15_hardlinked_policy_refuses_the_start(env):
    os.link(env.policy, env.pol_dir / "alias.toml")
    with pytest.raises(manage.ManageStartError) as ei:
        mk.open_mgr(env)
    assert ei.value.reason == "policy_nlink"


def test_T15_policy_that_is_not_a_regular_file_or_too_big_refuses_the_start(env):
    big = env.policy.read_bytes() + b"# " + b"x" * (256 * 1024) + b"\n"
    env.policy.write_bytes(big)
    with pytest.raises(manage.ManageStartError) as ei:
        mk.open_mgr(env)
    assert ei.value.reason == "policy_size"
    env.policy.unlink()
    env.policy.mkdir()
    with pytest.raises(manage.ManageStartError) as ei:
        mk.open_mgr(env)
    assert ei.value.reason == "policy_not_regular"


@pytest.mark.skipif(not IS_ROOT, reason="a foreign owner needs chown, i.e. root")
def test_T15_foreign_owner_refuses_the_start(env):
    os.chown(env.policy, 12345, 12345)
    with pytest.raises(manage.ManageStartError) as ei:
        mk.open_mgr(env)
    assert ei.value.reason == "policy_owner"


def test_T15_backup_holds_the_read_bytes_mode_0600_unique_names_and_the_mode_of_the_new_file(env):
    os.chmod(env.policy, 0o640)
    m = mk.open_mgr(env)
    states = [env.policy.read_bytes()]
    for d in ("b.example", "c.example"):                         # two changes at the same ``clock`` value
        mk.do(m, [mk.add_egress(d)])
        states.append(env.policy.read_bytes())
    files = mk.backups(env)
    assert len(files) == 2 and len({f.name for f in files}) == 2
    assert sorted(f.read_bytes() for f in files) == sorted(states[:2])
    for f in files:
        assert mk.mode_of(f) == 0o600 and f.name.endswith(".toml")
        assert f.name.endswith(mk.sha(f.read_bytes())[:12] + ".toml")
    assert mk.mode_of(env.policy) == 0o640 and env.policy.stat().st_uid == os.geteuid()
    m.close()


# ------------------------------------------------------------------------------------------ T-16 errors by hook
HOOK_ERRORS = [f"H{i}" for i in range(1, 11)]


@pytest.mark.parametrize("hook", [h for h in HOOK_ERRORS if h != "H10"])
def test_T16_error_in_each_step_policy_log_and_proposal_state(env, hook):
    """The table 'Zustand nach einem Fehler' (4.4): the policy is entirely old after any failure up to A11."""
    m = mk.open_mgr(env)
    p = mk.propose(m, [mk.add_egress("b.example")])
    old = env.policy.read_bytes()
    files0 = pol_files(env)
    lines0 = len(mk.log_lines(env))
    manage.HOOKS[hook] = raiser()
    with pytest.raises(manage.ManageError):
        m.apply(p.id, p.display_sha256)
    manage.HOOKS.clear()
    assert env.policy.read_bytes() == old, "never half written"
    assert pol_files(env) == files0, "the temp file is removed"
    new_lines = mk.log_lines(env)[lines0:]
    ev = [ln["event"] for ln in new_lines]
    step = int(hook[1:])
    if step <= 5:                                                # A3..A6: nothing in the log, no backup
        assert ev == [] and mk.backups(env) == []
    if step <= 3:                                                # A0-A5: the proposal stays open
        assert m.get_proposal(p.id).id == p.id
        assert m.apply(p.id, p.display_sha256).log == "written"
    if step == 4:                                                # A6: open or no longer found
        try:
            m.get_proposal(p.id)
        except manage.ManageError as e:
            assert e.code == "not_found"
    if step in (5, 6, 7, 8, 9):                                  # from A7 on the proposal is consumed
        mk.expect_error(lambda: m.get_proposal(p.id), "not_found")
        assert p.id not in {x.id for x in m.list_proposals()}
    if step == 5:
        assert mk.backups(env) == []
    if step == 6:
        assert len(mk.backups(env)) == 1 and ev == [], "a backup without an intent line: the orphan"
    if step == 7:                                                # A9: intent, then at once aborted (temp_failed)
        assert ev == ["policy_change_intent", "policy_change_aborted"] and new_lines[-1]["reason"] == "temp_failed"
    if step in (8, 9):
        assert ev == ["policy_change_intent", "policy_change_aborted"]
    assert m.verify_log().valid is True
    m.close()


def test_T16_error_before_the_replace_is_write_failed_for_ebusy(env):
    m = mk.open_mgr(env)
    p = mk.propose(m, [mk.add_egress("b.example")])
    old = env.policy.read_bytes()
    manage.HOOKS["H9"] = raiser(errno.EBUSY)
    e = mk.expect_error(lambda: m.apply(p.id, p.display_sha256), "write_failed")
    assert e.http == 500 and env.policy.read_bytes() == old and tmp_leftovers(env) == []
    assert mk.log_lines(env)[-1]["event"] == "policy_change_aborted"
    assert m.verify_log().valid is True
    m.close()


def test_T16_error_after_the_replace_before_the_changed_line_is_ok_with_log_pending(env):
    m = mk.open_mgr(env)
    p = mk.propose(m, [mk.add_egress("b.example")])
    manage.HOOKS["H10"] = raiser()
    res = m.apply(p.id, p.display_sha256)
    manage.HOOKS.clear()
    assert res.log == "pending" and b"b.example" in env.policy.read_bytes()
    assert [ln["event"] for ln in mk.log_lines(env)][-1] == "policy_change_intent"
    m.close()
    m2 = mk.open_mgr(env)                                        # the next start writes the late line
    late = mk.log_lines(env)[-1]
    assert late["event"] == "policy_changed" and late["late"] is True and late["via"] == "startup"
    assert late["new_sha256"] == res.new_sha256 and late["dir_fsync"] is None
    assert m2.verify_log().valid is True
    m2.close()


def test_T16_intent_line_failure_means_no_replace(env):
    m = mk.open_mgr(env)
    p = mk.propose(m, [mk.add_egress("b.example")])
    old = env.policy.read_bytes()
    raw_before = env.log_path().read_bytes()

    def failing(fd, data):
        if json.loads(data)["event"] == "policy_change_intent":
            raise OSError(errno.ENOSPC, "no space")
        return os.write(fd, data)
    manage.HOOKS["write"] = failing
    e = mk.expect_error(lambda: m.apply(p.id, p.display_sha256), "write_failed")
    manage.HOOKS.clear()
    assert env.policy.read_bytes() == old and tmp_leftovers(env) == []
    assert env.log_path().read_bytes() == raw_before, "no partial line stays behind"
    mk.expect_error(lambda: m.get_proposal(p.id), "not_found")           # consumed already (table: A8)
    m.close()


def test_T16_short_write_of_the_intent_line_is_truncated_back(env):
    m = mk.open_mgr(env)
    p = mk.propose(m, [mk.add_egress("b.example")])
    old = env.policy.read_bytes()
    raw_before = env.log_path().read_bytes()

    def short(fd, data):
        if json.loads(data)["event"] == "policy_change_intent":
            return os.write(fd, data[: len(data) // 2])
        return os.write(fd, data)
    manage.HOOKS["write"] = short
    with pytest.raises(manage.ManageError) as ei:
        m.apply(p.id, p.display_sha256)
    manage.HOOKS.clear()
    assert ei.value.code == "write_failed" and env.policy.read_bytes() == old
    assert env.log_path().read_bytes() == raw_before, "ftruncate to the previous length (5)"
    assert m.verify_log().valid is True
    m.close()


def test_T16_failing_changed_line_is_ok_pending_and_made_up_at_the_next_apply(env):
    m = mk.open_mgr(env)
    p = mk.propose(m, [mk.add_egress("b.example")])

    def failing(fd, data):
        if json.loads(data)["event"] == "policy_changed":
            raise OSError(errno.EIO, "io")
        return os.write(fd, data)
    manage.HOOKS["write"] = failing
    res = m.apply(p.id, p.display_sha256)
    manage.HOOKS.clear()
    assert res.log == "pending"
    q = mk.propose(m, [mk.add_egress("c.example")])
    m.apply(q.id, q.display_sha256)                              # reconciles under L2 before anything else
    lines = mk.log_lines(env)
    evs = [ln["event"] for ln in lines]
    assert evs.count("policy_changed") == 2
    late = [ln for ln in lines if ln["event"] == "policy_changed" and ln.get("late")]
    assert len(late) == 1 and late[0]["new_sha256"] == res.new_sha256
    assert m.verify_log().valid is True
    m.close()


def test_T16_fsync_of_the_directory_after_the_replace_fails_is_not_an_abort(env, monkeypatch):
    real = os.fsync
    pol_id = (env.pol_dir.stat().st_dev, env.pol_dir.stat().st_ino)

    def fake(fd):
        st = os.fstat(fd)
        if stat.S_ISDIR(st.st_mode) and (st.st_dev, st.st_ino) == pol_id:
            raise OSError(errno.EINVAL, "directory fsync not supported")
        return real(fd)
    m = mk.open_mgr(env)
    p = mk.propose(m, [mk.add_egress("b.example")])
    monkeypatch.setattr(os, "fsync", fake)
    res = m.apply(p.id, p.display_sha256)
    monkeypatch.setattr(os, "fsync", real)
    assert res.dir_fsync is False and res.log == "written"
    last = mk.log_lines(env)[-1]
    assert last["event"] == "policy_changed" and last["dir_fsync"] is False
    assert "policy_change_aborted" not in [ln["event"] for ln in mk.log_lines(env)]
    assert b"b.example" in env.policy.read_bytes()
    m.close()


# ------------------------------------------------------------------------------------------ T-16 real process ends
def _setup_crash(env):
    m = mk.open_mgr(env)
    old = env.policy.read_bytes()
    p = mk.propose(m, [mk.add_egress("b.example"), mk.allow_tool("p2", "x.b")])
    m.close()
    new = mk.new_text_of(env, p.id)
    return p, old, new


def _crash(env, p, **kw):
    r = mk.child_apply(env, p, **kw)
    assert r.returncode == mk.CRASH_EXIT, (r.returncode, r.stderr.decode()[-800:], r.stdout.decode()[-300:])


def _state_ok(env, old, new):
    cur = env.policy.read_bytes()
    assert cur in (old, new), "the policy is entirely old or entirely new, never half"
    return cur == new


def _restart(env, dt=0.0):
    env.clock.advance(dt)
    return mk.open_mgr(env)


@pytest.mark.parametrize("hook", ["H5", "H6"])
def test_T16_crash_after_A6_and_after_A7(env, hook):
    p, old, new = _setup_crash(env)
    lines0 = len(mk.log_lines(env))
    _crash(env, p, hook=hook)
    assert not _state_ok(env, old, new) and len(mk.log_lines(env)) == lines0
    assert not (env.manage_dir / "proposals" / f"{p.id}.prop.json").exists()
    assert len(mk.used_files(env)) == 1
    assert len(mk.backups(env)) == (0 if hook == "H5" else 1)
    m = _restart(env)
    mk.expect_error(lambda: m.get_proposal(p.id), "not_found")
    assert mk.log_lines(env)[lines0:] == [], "nothing to reconcile"
    m.close()


def test_T16_orphan_backup_is_deleted_after_one_hour_under_the_lock(env):
    p, old, new = _setup_crash(env)
    _crash(env, p, hook="H6")
    orphan = mk.backups(env)[0]
    m = _restart(env, 1800)
    mk.do(m, [mk.add_egress("c.example")])
    assert orphan.exists(), "younger than an hour: stays (and counts against the limit)"
    m.close()
    m = _restart(env, 3601)
    mk.do(m, [mk.add_egress("d.example")])
    assert not orphan.exists(), "an orphan older than an hour is deleted"
    assert len(mk.backups(env)) == 2
    m.close()


def test_T16_crash_in_the_middle_of_the_intent_line(env):
    p, old, new = _setup_crash(env)
    n0 = len(mk.log_lines(env))
    _crash(env, p, hook="write", event="policy_change_intent")
    assert env.policy.read_bytes() == old
    raw = env.log_path().read_bytes()
    assert not raw.endswith(b"\n"), "a torn last line"
    assert len(mk.log_lines(env)) == n0
    m = _restart(env)
    assert any(f.name.startswith("manage-log.torn-") for f in env.manage_dir.iterdir())
    evs = [ln["event"] for ln in mk.log_lines(env)]
    assert evs[-1] == "log_repaired" and "policy_change_intent" not in evs[n0:]
    assert env.log_path().read_bytes().endswith(b"\n") and m.verify_log().valid
    assert env.policy.read_bytes() == old
    m.close()


def test_T16_crash_after_the_intent_line_is_reconciled_as_not_replaced(env):
    p, old, new = _setup_crash(env)
    _crash(env, p, hook="H7")
    assert env.policy.read_bytes() == old
    last = mk.log_lines(env)[-1]
    assert last["event"] == "policy_change_intent"
    m = _restart(env)
    ab = mk.log_lines(env)[-1]
    assert ab["event"] == "policy_change_aborted" and ab["reason"] == "not_replaced" and ab["intent_seq"] == last["seq"]
    assert env.policy.read_bytes() == old and len(mk.backups(env)) == 1
    m.close()


@pytest.mark.parametrize("hook", ["H8", "H9"])
def test_T16_crash_with_the_temp_file_on_disk_is_cleaned_after_ten_minutes(env, hook):
    p, old, new = _setup_crash(env)
    _crash(env, p, hook=hook)
    assert env.policy.read_bytes() == old
    temps = tmp_leftovers(env)
    assert len(temps) == 1 and re.fullmatch(r"\.gateway\.toml\.mwg-[0-9a-f]{16}\.tmp", temps[0].name)
    assert temps[0].read_bytes() == new and mk.mode_of(temps[0]) == 0o600
    m = _restart(env, 300)                                       # younger than 10 minutes: stays
    assert temps[0].exists()
    m.close()
    m = _restart(env, 400)                                       # now 700 s old by the clock
    assert not temps[0].exists()
    assert any(ln["event"] == "policy_change_aborted" and ln["reason"] == "not_replaced" for ln in mk.log_lines(env))
    m.close()


def test_T16_crash_between_replace_and_changed_line_gives_a_late_line_with_the_intent_values(env):
    p, old, new = _setup_crash(env)
    _crash(env, p, hook="H10")
    assert env.policy.read_bytes() == new, "rename is atomic: the new state is there"
    intent = mk.log_lines(env)[-1]
    assert intent["event"] == "policy_change_intent"
    m = _restart(env)
    late = mk.log_lines(env)[-1]
    assert late["event"] == "policy_changed" and late["late"] is True and late["via"] == "startup" and late["dir_fsync"] is None
    for k in ("kind", "confirm", "confirm_reason", "widening", "unrated", "changes", "changes_truncated", "ops", "backup",
              "evicted", "base_sha256", "new_sha256"):
        assert late[k] == intent[k], k
    assert late["widening"] is True and late["kind"] == "change"
    assert m.verify_log().valid is True
    m.close()


def test_T16_crash_in_the_middle_of_the_changed_line_repairs_then_late_line(env):
    p, old, new = _setup_crash(env)
    n0 = len(mk.log_lines(env))
    _crash(env, p, hook="write", event="policy_changed")
    assert env.policy.read_bytes() == new
    assert not env.log_path().read_bytes().endswith(b"\n")
    assert mk.log_lines(env)[-1]["event"] == "policy_change_intent"
    m = _restart(env)
    evs = [ln["event"] for ln in mk.log_lines(env)[n0:]]
    assert evs == ["policy_change_intent", "log_repaired", "policy_changed"]
    late = mk.log_lines(env)[-1]
    assert late["late"] is True and late["new_sha256"] == mk.sha(new)
    assert any(f.name.startswith("manage-log.torn-") for f in env.manage_dir.iterdir())
    assert m.verify_log().valid
    m.close()


def test_T16_policy_changed_by_hand_after_a_crash_is_observed_once(env):
    p, old, new = _setup_crash(env)
    _crash(env, p, hook="H7")
    env.policy.write_bytes(old + b"# by hand\n")
    m = _restart(env)
    last2 = mk.log_lines(env)[-2:]
    assert [ln["event"] for ln in last2] == ["policy_change_aborted", "policy_observed"]
    assert last2[1]["expected"] is False and last2[1]["sha256"] == mk.sha(env.policy.read_bytes())
    m.close()


# ------------------------------------------------------------------------------------------ T-32 signals
CHILD_SIGNAL = r"""
import json, os, signal, site, sys, threading
cfg = json.loads(sys.argv[1])
sys.path.insert(0, cfg["src"])
_usp = site.getusersitepackages() if hasattr(site, "getusersitepackages") else []
for _p in ([_usp] if isinstance(_usp, str) else _usp):
    if _p not in sys.path: sys.path.append(_p)
from mcpwarden_gate import manage
mgr = manage.open_manage(cfg["policy"], manage_dir=cfg["manage_dir"], clock=lambda: cfg["t"], stderr=sys.stderr)
res = {}
def hook():
    os.kill(os.getpid(), getattr(signal, cfg["sig"]))
    def second():
        try:
            mgr.apply(cfg["id2"], cfg["display2"])
            res["second"] = "ok"
        except manage.ManageError as e:
            res["second"] = e.code
        except BaseException as e:
            res["second"] = "exc:" + type(e).__name__
    th = threading.Thread(target=second)
    th.start()
    th.join(30)
    print("SECOND", res.get("second"), flush=True)
manage.HOOKS["H8"] = hook
try:
    mgr.apply(cfg["id1"], cfg["display1"])
    print("FIRST ok", flush=True)
except BaseException as e:
    print("FIRST exc", type(e).__name__, flush=True)
"""


@pytest.mark.parametrize("sig", ["SIGTERM", "SIGINT"])
def test_T32_signal_during_apply_the_apply_finishes_then_the_process_ends(env, sig):
    m = mk.open_mgr(env)
    p1 = mk.propose(m, [mk.add_egress("b.example")])
    p2 = mk.propose(m, [mk.add_egress("c.example")])
    m.close()
    cfg = {"src": str(mk.SRC), "policy": str(env.policy), "manage_dir": str(env.manage_dir), "t": env.clock.t, "sig": sig,
           "id1": p1.id, "display1": p1.display_sha256, "id2": p2.id, "display2": p2.display_sha256}
    r = subprocess.run([sys.executable, "-I", "-c", CHILD_SIGNAL, json.dumps(cfg)], capture_output=True, timeout=120)
    out = r.stdout.decode()
    new = env.policy.read_bytes()
    assert b"b.example" in new and b"c.example" not in new, (r.returncode, out, r.stderr.decode()[-500:])
    assert "SECOND busy" in out, out
    last = mk.log_lines(env)[-1]
    assert last["event"] == "policy_changed" and last["new_sha256"] == mk.sha(new) and not last.get("late")
    m2 = mk.open_mgr(env)
    assert m2.verify_log().valid is True
    m2.close()


CLI_CODE_SIGNAL = ("import os, signal, site, sys; sys.path.insert(0, %r); "
                   "_usp=site.getusersitepackages() if hasattr(site,'getusersitepackages') else []; "
                   "[sys.path.append(p) for p in ([_usp] if isinstance(_usp,str) else _usp) if p not in sys.path]; "
                   "from mcpwarden_gate import manage; "
                   "manage.HOOKS['H8'] = lambda: os.kill(os.getpid(), signal.SIGTERM); "
                   "from mcpwarden_gate.manage_cli import main; sys.exit(main(sys.argv[1:]))" % str(mk.SRC))


def test_T32_the_cli_behaves_the_same_on_sigterm(env, monkeypatch):
    m = mk.open_mgr(env)
    p = mk.propose(m, [mk.add_egress("b.example")])
    m.close()
    monkeypatch.setattr(mk, "CLI_CODE", CLI_CODE_SIGNAL)
    rc, tty, err, _ = mk.run_cli_pty(mk.cli_args(env, "apply-change", p.id), answer=b"y\n", timeout=90)
    new = env.policy.read_bytes()
    assert b"b.example" in new, (rc, tty[-300:], err[-300:])
    last = mk.log_lines(env)[-1]
    assert last["event"] == "policy_changed" and last["via"] == "terminal" and last["new_sha256"] == mk.sha(new)


# ------------------------------------------------------------------------------------------ T-35 clean up and limits
def test_T35_used_over_200_files_refuses_widening_until_entries_expire(env):
    m = mk.open_mgr(env)
    for _ in range(160):                                         # narrowing proposals are never refused
        q = mk.propose(m, [mk.remove_egress("a.example")])
        m.discard(q.id)
    open_ones = [mk.propose(m, [mk.remove_egress("a.example")]) for _ in range(50)]
    for q in open_ones:                                          # discarding never prunes: used/ now holds 210 files
        m.discard(q.id)
    assert len(mk.used_files(env)) > 200
    e = mk.expect_error(lambda: mk.propose(m, [mk.add_egress("b.example")]), "too_many")
    assert e.reason == "used_full" and e.http == 429
    assert mk.propose(m, [mk.remove_egress("a.example")]).id     # a narrowing one still goes through (4.1, R3-14)
    env.clock.advance(901)                                       # now every entry is expired: the oldest are deleted
    assert mk.propose(m, [mk.add_egress("b.example")]).id
    assert len(mk.used_files(env)) <= 200
    m.close()


def test_T35_temp_orphans_in_the_policy_directory(env):
    old_t = env.clock.t - 700
    young_t = env.clock.t - 60
    good = env.pol_dir / ".gateway.toml.mwg-0123456789abcdef.tmp"
    young = env.pol_dir / ".gateway.toml.mwg-fedcba9876543210.tmp"
    wrong = [env.pol_dir / n for n in (".gateway.toml.mwg-xyz.tmp", ".gateway.toml.mwg-0123456789abcdeg.tmp",
                                       "gateway.toml.mwg-0123456789abcdef.tmp", ".other.toml.mwg-0123456789abcdef.tmp",
                                       ".gateway.toml.mwg-0123456789abcdef.tmp.bak", ".gateway.toml.mwg-0123456789abcde.tmp")]
    for f in (good, young, *wrong):
        f.write_bytes(b"x")
        t = young_t if f == young else old_t
        os.utime(f, (t, t))
    victim = env.tmp / "victim.txt"
    victim.write_bytes(b"precious")
    link = env.pol_dir / ".gateway.toml.mwg-aaaaaaaaaaaaaaaa.tmp"
    link.symlink_to(victim)
    os.utime(link, (old_t, old_t), follow_symlinks=False)         # old, so that only its being a link protects it
    m = mk.open_mgr(env)                                         # the start cleans
    assert not good.exists(), "regular, own, older than 10 minutes: deleted"
    assert young.exists() and all(w.exists() for w in wrong) and link.is_symlink() and victim.read_bytes() == b"precious"
    again = env.pol_dir / ".gateway.toml.mwg-1111111111111111.tmp"
    again.write_bytes(b"x")
    os.utime(again, (old_t, old_t))
    mk.do(m, [mk.add_egress("b.example")])                       # and every apply, under L2
    assert not again.exists() and young.exists() and link.is_symlink()
    m.close()


def test_T35_backup_orphans_older_than_an_hour_are_deleted_younger_ones_stay(env):
    m = mk.open_mgr(env)
    mk.do(m, [mk.add_egress("b.example")])
    bdir = env.manage_dir / "backups"
    old_orphan = bdir / "1000000000000-1-aaaaaaaaaaaa.toml"
    young_orphan = bdir / "1000000000001-1-bbbbbbbbbbbb.toml"
    for f, age in ((old_orphan, 3700), (young_orphan, 600)):
        f.write_bytes(b"[gateway]\n")
        os.chmod(f, 0o600)
        t = env.clock.t - age
        os.utime(f, (t, t))
    mk.do(m, [mk.add_egress("c.example")])
    assert not old_orphan.exists() and young_orphan.exists()
    m.close()


@pytest.mark.parametrize("second_manager", [False, True], ids=["L1-same-manager", "L2-other-manager"])
def test_T35_the_locks_have_a_10_second_limit_then_busy(env, second_manager):
    m1 = mk.open_mgr(env)
    m2 = mk.open_mgr(env) if second_manager else m1
    p1 = mk.propose(m1, [mk.add_egress("b.example")])
    p2 = mk.propose(m1, [mk.add_egress("c.example")])
    entered, release = threading.Event(), threading.Event()
    manage.HOOKS["H4"] = lambda: (entered.set(), release.wait(60))
    t = threading.Thread(target=lambda: m1.apply(p1.id, p1.display_sha256))
    t.start()
    assert entered.wait(30)
    manage.HOOKS.pop("H4")
    t0 = time.monotonic()
    e = mk.expect_error(lambda: m2.apply(p2.id, p2.display_sha256), "busy")
    waited = time.monotonic() - t0
    assert e.http == 503 and 8.0 <= waited <= 25.0, waited
    release.set()
    t.join(60)
    assert b"b.example" in env.policy.read_bytes() and b"c.example" not in env.policy.read_bytes()
    m1.close()
    if second_manager:
        m2.close()


def test_T35_five_wrong_display_hashes_lock_only_that_proposal_for_60_seconds(env):
    m = mk.open_mgr(env)
    a = mk.propose(m, [mk.add_egress("b.example")])
    b = mk.propose(m, [mk.add_egress("c.example")])
    for _ in range(5):
        mk.expect_error(lambda: m.apply(a.id, "0" * 64), "display_mismatch")
    e = mk.expect_error(lambda: m.apply(a.id, a.display_sha256), "too_many")      # now locked, even with the right hash
    assert e.http == 429
    m.apply(b.id, b.display_sha256)                                              # other proposals are not affected
    u = m.undo()                                                                 # and neither is undo
    m.apply(u.id, u.display_sha256)
    env.clock.advance(61)
    assert m.apply(a.id, a.display_sha256).log == "written"                      # the lock is over (undo restored a's base)
    assert b"b.example" in env.policy.read_bytes()
    m.close()
