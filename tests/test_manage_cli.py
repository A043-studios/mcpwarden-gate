"""Stage M2a, the CLI ``mcpwarden-gate apply-change`` and the terminal mode: T-21 and T-24 of docs/SPEC-manage.md (v4).

Blind spec tests. Sections: 4.5 (terminal mode, exit codes, requirements on the terminal), 4.4 (A5 is skipped by the
CLI), 4.6 (message), 5, 9 (docker, library part). The CLI runs in a fresh interpreter with a pseudo terminal as
*controlling* terminal (a new session, ``TIOCSCTTY``): the tests only show that a pty is needed, not that a human is
there (4.5). Open questions are in docs/m2a-test-fragen.md (among them: 4.5 wants stdin and stdout to be the terminal,
T-21 speaks of stdout as a pipe: the tests follow 4.5 and watch stderr as the pipe).
"""

from __future__ import annotations

import fcntl
import json
import os
import re
import sys
import time
from pathlib import Path

import pytest

from mcpwarden_gate import manage, policydiff

import managekit as mk
from managekit import hooks_clean  # noqa: F401  (autouse fixture)

IS_ROOT = hasattr(os, "geteuid") and os.geteuid() == 0
SECRET_TEXT = mk.BASE.replace('trust = "internal"\n', 'trust = "internal"\n\n[servers.x.env]\nSECRET_KEY = "MARKER_ENV_cli_81"\n', 1)


@pytest.fixture
def env(tmp_path, monkeypatch):
    return mk.make_env(tmp_path, monkeypatch)


def make_proposal(env, ops, text=None, *, t=None, **kw):
    m = mk.open_mgr(env, **kw)
    p = mk.propose(m, ops)
    m.close()
    return p


def cli(env, *args, answer=b"y\n", mode="pty", timeout=90):
    return mk.run_cli_pty(mk.cli_args(env, "apply-change", *args), answer=answer, stdin_stdout=mode, timeout=timeout)


def norm(tty: bytes) -> str:
    return tty.decode("utf-8", "replace").replace("\r\n", "\n")


# ------------------------------------------------------------------------------------------ T-21 y / n / output
def test_T21_no_answers_exit_1_and_nothing_is_written(env):
    p = make_proposal(env, [mk.add_egress("b.example")])
    before = env.policy.read_bytes()
    rc, tty, err, _ = cli(env, p.id, answer=b"n\n")
    assert rc == 1, (rc, tty[-400:], err[-400:])
    assert env.policy.read_bytes() == before and mk.backups(env) == []
    assert b"b.example" in tty, "the diff is on the terminal"


def test_T21_yes_applies_via_terminal_with_the_recomputed_diff_printed_on_the_terminal_only(env):
    old_bytes = env.policy.read_bytes()
    p = make_proposal(env, [mk.add_egress("b.example")])
    rc, tty, err, _ = cli(env, p.id)
    assert rc == 0, (rc, tty[-400:], err[-400:])
    new_bytes = env.policy.read_bytes()
    assert b"b.example" in new_bytes
    last = mk.log_lines(env)[-1]
    assert last["event"] == "policy_changed" and last["via"] == "terminal" and last["confirm"] == "terminal"
    # the terminal shows the diff of the recomputation, in the representation of ``mcpwarden-gate diff``
    old_side = policydiff.side_from_bytes(env.policy, old_bytes)
    new_side = policydiff.side_from_bytes(env.policy, new_bytes)
    shown = policydiff.render_text(old_side, new_side, policydiff.compare(old_side, new_side, manage=True))
    on_tty = norm(tty)
    for line in shown.splitlines():
        if line.strip() and not line.startswith(("mcpwarden-gate diff", "  old:", "  new:")):
            assert line.rstrip() in on_tty, f"missing on the terminal: {line!r}"
    assert re.search(r"\[y/N\]", on_tty), "the question is asked on the terminal"
    # and nothing of it on stderr, the only pipe (apart from the one message line of a widening change, 4.5)
    assert b"[y/N]" not in err and b"egress_allow_added" not in err and b"widening (" not in err


def test_T21_notes_are_printed_verbatim_removed_comments_included(tmp_path, monkeypatch):
    text = mk.BASE.replace("[servers.y]", "# the y server, a comment that goes away\n[servers.y]")
    env = mk.make_env(tmp_path, monkeypatch, text)
    p = make_proposal(env, [mk.remove_server("y")])
    rc, tty, err, _ = cli(env, p.id, answer=b"n\n")
    assert rc == 1
    assert "the y server, a comment that goes away" in norm(tty)


def test_T21_a_widening_apply_prints_a_line_on_stderr_and_the_dashboard_reports_it_later(env):
    dash_err = type(env.err)()
    dash = manage.open_manage(env.policy, manage_dir=env.manage_dir, clock=env.clock, stderr=dash_err)
    p = mk.propose(dash, [mk.add_egress("b.example")])
    rc, tty, err, _ = cli(env, p.id)
    assert rc == 0, (rc, err[-300:])
    line = next(ln for ln in err.decode().splitlines() if "POLICY WIDENED" in ln)
    assert line.startswith("mcpwarden-gate: POLICY WIDENED via terminal") and "egress_allow +b.example" in line
    assert "mcpwarden-ui" not in line
    q = mk.propose(dash, [mk.remove_egress("a.example")])
    dash.apply(q.id, q.display_sha256)
    seen = [ln for ln in dash_err.getvalue().splitlines() if "seen in log" in ln]
    assert len(seen) == 1 and "egress_allow +b.example" in seen[0]
    dash.close()


def test_T21_a_click_proposal_is_accepted_and_the_escalation_is_skipped(tmp_path, monkeypatch):
    env = mk.make_env(tmp_path, monkeypatch, mk.base_text(gateway_extra="manage_escalate_after = 1\n"))
    other_dir = tmp_path / "pol2"
    other_dir.mkdir()
    (other_dir / "gateway.toml").write_bytes(env.policy.read_bytes())
    (other_dir / "mcp.lock.json").write_bytes(mk.lock_bytes())
    a = mk.open_mgr(env)
    p = mk.propose(a, [mk.add_egress("b.example")])
    assert p.confirm == "click"
    a.close()
    b = manage.open_manage(other_dir / "gateway.toml", manage_dir=env.manage_dir, clock=env.clock, stderr=env.err)
    q = mk.propose(b, [mk.add_egress("c.example")])
    b.apply(q.id, q.display_sha256)                                           # now Z + W > N for p: a click would be refused
    b.close()
    rc, tty, err, _ = cli(env, p.id)
    assert rc == 0, (rc, tty[-300:], err[-300:])
    assert b"b.example" in env.policy.read_bytes()


def test_T21_list_shows_open_proposals_without_file_contents(tmp_path, monkeypatch):
    env = mk.make_env(tmp_path, monkeypatch, SECRET_TEXT)
    p1 = make_proposal(env, [mk.add_egress("b.example")])
    p2 = make_proposal(env, [mk.remove_egress("a.example")])
    rc, tty, err, _ = mk.run_cli_pty(mk.cli_args(env, "apply-change", "--list"), timeout=60)
    assert rc == 0, (rc, tty[-300:], err[-300:])
    out = norm(tty) + err.decode()
    assert p1.id in out and p2.id in out
    assert "click" in out and "MARKER_ENV_cli_81" not in out
    assert "new_text_b64" not in out and "[servers.x" not in out


# ------------------------------------------------------------------------------------------ T-21 exit codes
def test_T21_no_terminal_is_exit_3_and_nothing_is_written(env):
    p = make_proposal(env, [mk.add_egress("b.example")])
    before = env.policy.read_bytes()
    r = mk.run_cli_plain(mk.cli_args(env, "apply-change", p.id))
    assert r.returncode == 3, (r.returncode, r.stderr[-300:])
    assert env.policy.read_bytes() == before and b"b.example" not in r.stdout + r.stderr


def test_T21_captured_stdout_is_exit_3(env):
    p = make_proposal(env, [mk.add_egress("b.example")])
    before = env.policy.read_bytes()
    rc, tty, err, out = cli(env, p.id, mode="pipe-stdout")
    assert rc == 3, (rc, tty[-300:], err[-300:])
    assert env.policy.read_bytes() == before and b"b.example" not in out


def test_T21_a_foreign_pty_as_stdin_and_stdout_is_exit_3_even_when_y_is_typed_into_the_controlling_terminal(env):
    p = make_proposal(env, [mk.add_egress("b.example")])
    before = env.policy.read_bytes()
    rc, tty, err, _ = mk.run_cli_pty(mk.cli_args(env, "apply-change", p.id), stdin_stdout="foreign-pty", early_input=b"y\ny\n",
                                     answer=b"y\n", timeout=60)
    assert rc == 3, (rc, tty[-300:], err[-300:])
    assert env.policy.read_bytes() == before and mk.backups(env) == []


def test_T21_invalid_unknown_expired_proposals_are_exit_2(env):
    rc, *_ = cli(env, "0" * 32)
    assert rc == 2
    old_clock = mk.Clock(time.time() - 3000)                                  # created and expired long ago, by the real clock
    m = mk.open_mgr(env, clock=old_clock)
    p = mk.propose(m, [mk.add_egress("b.example")])
    m.close()
    before = env.policy.read_bytes()
    rc, tty, err, _ = cli(env, p.id)
    assert rc == 2 and env.policy.read_bytes() == before
    rc, *_ = cli(env, "not-an-id")
    assert rc == 2


def test_T21_stale_is_exit_4(env):
    p = make_proposal(env, [mk.add_egress("b.example")])
    edited = env.policy.read_bytes() + b"# by hand\n"
    env.policy.write_bytes(edited)
    rc, tty, err, _ = cli(env, p.id)
    assert rc == 4 and env.policy.read_bytes() == edited


def test_T21_write_failures_are_exit_5(env):
    p = make_proposal(env, [mk.add_egress("b.example")])
    os.chmod(env.policy, 0o444)                                               # policy_read_only
    rc, *_ = cli(env, p.id)
    assert rc == 5 and b"b.example" not in env.policy.read_bytes()
    os.chmod(env.policy, 0o644)
    with open(env.log_path(), "ab") as f:                                     # log_broken
        f.write(b'{"junk": true}\n')
    rc, *_ = cli(env, p.id)
    assert rc == 5 and b"b.example" not in env.policy.read_bytes()


def test_T21_busy_is_exit_6(env):
    p = make_proposal(env, [mk.add_egress("b.example")])
    fd = os.open(env.manage_dir / "apply.lock", os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    try:
        t0 = time.monotonic()
        rc, tty, err, _ = cli(env, p.id)
        assert rc == 6, (rc, tty[-300:], err[-300:])
        assert time.monotonic() - t0 >= 8
    finally:
        os.close(fd)
    assert b"b.example" not in env.policy.read_bytes()


def test_T21_binding_rejected_is_exit_7(env):
    p = make_proposal(env, [mk.add_egress("b.example")])
    doc = mk.read_proposal_file(env, p.id)
    mk.write_proposal_file(env, dict(doc, notes_sha256="0" * 64))             # re-signed: only the notes binding is wrong
    rc, tty, err, _ = cli(env, p.id)
    assert rc == 7, (rc, tty[-300:], err[-300:])
    assert b"b.example" not in env.policy.read_bytes()


def test_T21_backups_full_is_exit_8(env):
    env.clock.t = time.time() - 299 * 1000.0 - 100.0                          # so that the clock ends near the real time
    m = mk.open_mgr(env)
    mk.fill_widening(env, m, 299)
    p = mk.propose(m, [mk.add_egress("late.example")])
    m.close()
    orphan = env.manage_dir / "backups" / "1000000000000-1-abcdefabcdef.toml"
    orphan.write_bytes(b"[gateway]\n")
    os.chmod(orphan, 0o600)
    now = time.time()
    os.utime(orphan, (now, now))
    rc, tty, err, _ = mk.run_cli_pty(mk.cli_args(env, "apply-change", p.id), answer=b"y\n", timeout=120)
    assert rc == 8, (rc, tty[-300:], err[-300:])
    assert b"late.example" not in env.policy.read_bytes()


# ------------------------------------------------------------------------------------------ T-21 / 1.1: no code anywhere
def test_T21_no_code_and_no_other_path_or_key_in_any_answer(tmp_path, monkeypatch):
    env = mk.make_env(tmp_path, monkeypatch, mk.base_text(gateway_extra='manage_confirm = "terminal"\n'))
    m = mk.open_mgr(env)
    before = env.err.getvalue()
    p = mk.propose(m, [mk.add_egress("b.example")])
    assert p.confirm == "terminal" and not hasattr(p, "code")
    assert env.err.getvalue() == before, "the dashboard prints nothing when a proposal is created (4.5)"
    assert not re.search(r"\b\d{6}\b", repr(p))
    assert mk.read_key(env).hex() not in repr(p) + env.err.getvalue()
    assert p.command.startswith(f"mcpwarden-gate apply-change {p.id}")
    m.close()


def test_T21_command_carries_policy_and_manage_dir_only_when_not_default(env):
    m = mk.open_mgr(env)
    p = mk.propose(m, [mk.add_egress("b.example")])
    assert p.command is None, "a click proposal needs no command"
    m.close()
    env.write_policy(mk.base_text(gateway_extra='manage_confirm = "terminal"\n'))
    m = mk.open_mgr(env)
    q = mk.propose(m, [mk.add_egress("b.example")])
    assert q.command.startswith(f"mcpwarden-gate apply-change {q.id}")
    assert str(env.policy) in q.command and str(env.manage_dir) in q.command, "started with non-default values: they are shown"
    m.close()


# ------------------------------------------------------------------------------------------ T-24 (library part)
def test_T24_manage_dir_below_the_policy_mount_is_refused(tmp_path, monkeypatch):
    """The container case, library side: a manage_dir inside the directory that holds the policy is refused at the start."""
    env = mk.make_env(tmp_path, monkeypatch)
    inside = env.pol_dir / "manage"
    inside.mkdir(mode=0o700)
    os.chmod(inside, 0o700)
    with pytest.raises(manage.ManageStartError) as ei:
        manage.open_manage(env.policy, manage_dir=inside, clock=env.clock, stderr=env.err)
    assert ei.value.reason == "location"
    assert "--manage-dir" in ei.value.message or "manage-dir" in ei.value.message


def test_T24_working_directory_root_is_refused_with_the_message_of_1_2(env, tmp_path):
    """The image without ``working_dir`` starts in ``/``, which contains every path (1.2 Punkt 2, 9)."""
    with pytest.raises(manage.ManageStartError) as ei:
        manage.resolve_manage_dir(env.policy, env.manage_dir, cwd=Path("/"), environ={"XDG_STATE_HOME": str(tmp_path / "x")})
    assert ei.value.reason == "location" and "--manage-dir" in ei.value.message
