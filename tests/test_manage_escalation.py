"""Stage M2a, message, escalation and two dashboards: T-22, T-33, T-34 of docs/SPEC-manage.md (version 4).

Blind spec tests. Sections: 4.4 (A5), 4.5 (messages of the CLI and the 'seen in log' report), 4.6 (message line,
counter Z), 5 (log lines), 1.2 (key creation, hook K1). The message goes to ``stderr=`` (10.3): the tests pass a
``StringIO``. Assumptions: docs/m2a-test-fragen.md.
"""

from __future__ import annotations

import os
import re
import threading
from pathlib import Path

import pytest

from mcpwarden_gate import manage

import managekit as mk
from managekit import hooks_clean  # noqa: F401  (autouse fixture)

MSG = re.compile(r"^mcpwarden-ui: POLICY WIDENED via ui \(click\): (?P<body>.+); new sha256 (?P<sha>[0-9a-f]{12})$")


def esc_text(n: int, **kw) -> str:
    return mk.base_text(gateway_extra=f"manage_escalate_after = {n}\n", **kw)


def widened_lines(env) -> list[str]:
    return [ln for ln in env.err.getvalue().splitlines() if "POLICY WIDENED" in ln]


@pytest.fixture
def env(tmp_path, monkeypatch):
    return mk.make_env(tmp_path, monkeypatch)


# ------------------------------------------------------------------------------------------ T-22 message
def test_T22_a_widening_apply_writes_exactly_one_line_in_the_documented_format(env):
    m = mk.open_mgr(env)
    _, res = mk.do(m, [mk.add_egress("b.example"), mk.allow_tool("p2", "x.b")])
    lines = widened_lines(env)
    assert len(lines) == 1
    hit = MSG.match(lines[0])
    assert hit, lines[0]
    assert "egress_allow +b.example" in hit["body"] and "profile_tool +x.b@p2" in hit["body"]
    assert hit["sha"] == res.new_sha256[:12]
    assert len(hit["body"]) <= 200
    log = env.err.getvalue()
    assert mk.read_key(env).hex() not in log and "\x1b" not in log and "token" not in log.lower()
    m.close()


def test_T22_narrowing_writes_no_line_and_neither_does_a_failed_apply(env):
    m = mk.open_mgr(env)
    mk.do(m, [mk.remove_egress("a.example")])
    assert widened_lines(env) == []
    p = mk.propose(m, [mk.add_egress("b.example")])
    manage.HOOKS["H9"] = lambda: (_ for _ in ()).throw(OSError(5, "io"))
    with pytest.raises(manage.ManageError):
        m.apply(p.id, p.display_sha256)
    assert widened_lines(env) == []
    m.close()


def test_T22_undoing_a_narrowing_is_widening_and_is_reported_undoing_a_widening_is_not(env):
    m = mk.open_mgr(env)
    mk.do(m, [mk.remove_egress("a.example")])
    u = m.undo()
    m.apply(u.id, u.display_sha256)
    assert len(widened_lines(env)) == 1 and "egress_allow +a.example" in widened_lines(env)[0]
    mk.do(m, [mk.add_egress("b.example")])
    n = len(widened_lines(env))
    u = m.undo()
    m.apply(u.id, u.display_sha256)
    assert len(widened_lines(env)) == n, "undoing a widening narrows: no line"
    m.close()


def test_T22_long_package_and_long_domain_are_cut_as_documented(env):
    m = mk.open_mgr(env)
    mk.do(m, [mk.add_egress(d) for d in mk.domains(20)])
    line = widened_lines(env)[-1]
    body = MSG.match(line)["body"]
    assert len(body) <= 200 and re.search(r"\+\d+ more", body)
    dom = ".".join(["a" * 30, "b" * 30, "c" * 30, "example"])
    assert len(dom) > 64
    mk.do(m, [mk.add_egress(dom)])
    last = widened_lines(env)[-1]
    assert "\u2026" + dom[-64:] in last and dom not in last
    m.close()


def test_T22_default_values_change_nothing_click_and_no_escalation(env):
    m = mk.open_mgr(env)
    assert m.escalation_state().n == 0
    for d in mk.domains(6):
        p = mk.propose(m, [mk.add_egress(d)])
        assert p.confirm == "click" and p.confirm_reason == "policy" and p.command is None
        m.apply(p.id, p.display_sha256)
    m.close()


def test_T22_manage_confirm_terminal_makes_every_proposal_terminal_narrowing_too(tmp_path, monkeypatch):
    env = mk.make_env(tmp_path, monkeypatch, mk.base_text(gateway_extra='manage_confirm = "terminal"\n'))
    m = mk.open_mgr(env)
    for ops in ([mk.add_egress("b.example")], [mk.remove_egress("a.example")]):
        p = mk.propose(m, ops)
        assert p.confirm == "terminal" and p.confirm_reason == "policy"
        assert p.command and p.command.startswith("mcpwarden-gate apply-change " + p.id)
        e = mk.expect_error(lambda: m.apply(p.id, p.display_sha256), "not_allowed", "terminal_only")
        assert e.http == 422
    m.close()


def test_T22_third_widening_click_in_a_row_becomes_terminal_with_N_2(tmp_path, monkeypatch):
    env = mk.make_env(tmp_path, monkeypatch, esc_text(2))
    m = mk.open_mgr(env)
    assert m.escalation_state().n == 2 and m.escalation_state().z == 0
    mk.do(m, [mk.add_egress("b.example")])
    mk.do(m, [mk.remove_egress("a.example")])                                # narrowing: neither counts nor resets
    assert m.escalation_state().z == 1
    mk.do(m, [mk.add_egress("c.example")])
    assert m.escalation_state().z == 2
    p = mk.propose(m, [mk.add_egress("d.example")])
    assert (p.confirm, p.confirm_reason) == ("terminal", "escalation") and p.command
    q = mk.propose(m, [mk.remove_egress("b.example")])                        # a narrowing proposal stays a click
    assert (q.confirm, q.confirm_reason) == ("click", "policy")
    mk.expect_error(lambda: m.apply(p.id, p.display_sha256), "not_allowed", "terminal_only")
    m.close()
    t = mk.open_mgr(env, via="terminal")                                      # a terminal confirmation resets the counter
    t.apply(p.id, p.display_sha256)
    assert t.escalation_state().z == 0
    r = mk.propose(t, [mk.add_egress("e.example")])
    assert r.confirm == "click"
    t.close()


def test_T22_escalated_click_proposal_is_refused_in_A5_when_Z_grew_in_between(tmp_path, monkeypatch):
    """Two policies share one manage_dir (and thus one log): a widening change of the other policy raises Z."""
    env = mk.make_env(tmp_path, monkeypatch, esc_text(1))
    other_dir = tmp_path / "pol2"
    other_dir.mkdir()
    other = other_dir / "gateway.toml"
    other.write_bytes(env.policy.read_bytes())
    (other_dir / "mcp.lock.json").write_bytes(mk.lock_bytes())
    a = mk.open_mgr(env)
    p = mk.propose(a, [mk.add_egress("b.example")])                           # Z = 0, W = 1, N = 1: a click proposal
    assert p.confirm == "click"
    b = manage.open_manage(other, manage_dir=env.manage_dir, clock=env.clock, stderr=env.err)
    q = mk.propose(b, [mk.add_egress("c.example")])
    b.apply(q.id, q.display_sha256)                                           # Z = 1 now
    before = env.policy.read_bytes()
    e = mk.expect_error(lambda: a.apply(p.id, p.display_sha256), "not_allowed", "escalated_terminal_only")
    assert e.http == 422 and env.policy.read_bytes() == before
    a.close()
    b.close()


def test_T22_with_N_0_there_is_never_escalation(env):
    m = mk.open_mgr(env)
    for d in mk.domains(8):
        p = mk.propose(m, [mk.add_egress(d)])
        assert p.confirm == "click"
        m.apply(p.id, p.display_sha256)
    assert m.escalation_state().n == 0
    m.close()


# ------------------------------------------------------------------------------------------ T-34 packages, line kinds
def test_T34_package_of_20_widening_operations_is_terminal_at_once_a_package_of_2_is_not(tmp_path, monkeypatch):
    env = mk.make_env(tmp_path, monkeypatch, esc_text(2))
    m = mk.open_mgr(env)
    big = mk.propose(m, [mk.add_egress(d) for d in mk.domains(20)])
    assert (big.confirm, big.confirm_reason) == ("terminal", "escalation")
    two = mk.propose(m, [mk.add_egress("b.example"), mk.add_egress("c.example")])
    assert two.confirm == "click"
    m.apply(two.id, two.display_sha256)
    nxt = mk.propose(m, [mk.add_egress("d.example")])
    assert nxt.confirm == "terminal", "Z = 2, W = 1 > N = 2"
    m.close()


def test_T34_other_line_kinds_never_change_Z(tmp_path, monkeypatch):
    env = mk.make_env(tmp_path, monkeypatch, esc_text(5))
    m = mk.open_mgr(env)
    mk.do(m, [mk.add_egress("b.example")])
    assert m.escalation_state().z == 1
    q = mk.propose(m, [mk.add_egress("c.example")])                           # a failed apply: intent + aborted
    manage.HOOKS["H9"] = lambda: (_ for _ in ()).throw(OSError(16, "busy"))
    with pytest.raises(manage.ManageError):
        m.apply(q.id, q.display_sha256)
    manage.HOOKS.clear()
    assert [ln["event"] for ln in mk.log_lines(env)][-2:] == ["policy_change_intent", "policy_change_aborted"]
    assert m.escalation_state().z == 1
    m.close()
    env.policy.write_bytes(env.policy.read_bytes() + b"# by hand\n")           # policy_observed {expected: false}
    m = mk.open_mgr(env)
    assert mk.log_lines(env)[-1]["event"] == "policy_observed" and m.escalation_state().z == 1
    m.close()
    with open(env.log_path(), "ab") as f:                                      # log_repaired
        f.write(b'{"v":1,"ev')
    m = mk.open_mgr(env)
    assert mk.log_lines(env)[-1]["event"] == "log_repaired" and m.escalation_state().z == 1
    mk.do(m, [mk.add_egress("d.example")])
    assert m.escalation_state().z == 2
    m.close()


def test_T34_undo_counts_through_its_entries(tmp_path, monkeypatch):
    env = mk.make_env(tmp_path, monkeypatch, esc_text(5))
    m = mk.open_mgr(env)
    mk.do(m, [mk.add_egress("b.example")])
    assert m.escalation_state().z == 1
    u = m.undo()                                                              # undoing a widening is narrowing
    m.apply(u.id, u.display_sha256)
    assert m.escalation_state().z == 1
    u = m.undo()                                                              # undoing that is a widening again: it counts
    m.apply(u.id, u.display_sha256)
    assert m.escalation_state().z == 2
    m.close()


def test_T34_narrowing_proposals_stay_clicks_unrated_ones_do_not(tmp_path, monkeypatch):
    text = esc_text(5).replace("[servers.y]", "# the y server\n[servers.y]")
    env = mk.make_env(tmp_path, monkeypatch, text)
    m = mk.open_mgr(env)
    for d in ("b.example", "c.example", "d.example"):
        mk.do(m, [mk.add_egress(d)])
    assert m.escalation_state().z == 3
    m.close()
    env.write_policy(env.policy.read_bytes().replace(b"manage_escalate_after = 5", b"manage_escalate_after = 2"))
    m = mk.open_mgr(env)
    assert m.escalation_state().n == 2 and m.escalation_state().z == 3, "Z = 3 > N = 2"
    plain = mk.propose(m, [mk.remove_egress("b.example")])
    assert plain.confirm == "click" and not plain.unrated and not plain.widening
    unrated = mk.propose(m, [mk.remove_server("y")])                          # no widening entry, but a comment goes with it
    assert unrated.unrated is True and not unrated.widening
    assert (unrated.confirm, unrated.confirm_reason) == ("terminal", "escalation")
    widen = mk.propose(m, [mk.add_egress("e.example")])
    assert widen.confirm == "terminal"
    m.close()


def test_T34_the_sum_runs_backwards_to_the_first_terminal_line(tmp_path, monkeypatch):
    env = mk.make_env(tmp_path, monkeypatch, esc_text(2))
    m = mk.open_mgr(env)
    mk.do(m, [mk.add_egress("b.example")])
    mk.do(m, [mk.add_egress("c.example")])
    assert m.escalation_state().z == 2
    p = mk.propose(m, [mk.add_egress("d.example")])
    assert p.confirm == "terminal"
    m.close()
    t = mk.open_mgr(env, via="terminal")
    t.apply(p.id, p.display_sha256)
    assert t.escalation_state().z == 0
    t.close()
    m = mk.open_mgr(env)
    mk.do(m, [mk.add_egress("e.example")])
    assert m.escalation_state().z == 1, "only the click line after the terminal line counts"
    m.close()


def test_T34_more_than_100_widening_entries_in_one_line_still_give_Z_of_100_or_more(tmp_path, monkeypatch):
    """The log keeps 100 entries per line, widening ones first (4.6): Z >= 100 >= N even from the truncated list."""
    entries = ", ".join(f'"s.t{i:03d}"' for i in range(150))
    text = f'[gateway]\nowner = "o@example.org"\nstate_dir = "state"\n\n[servers.s]\ncommand = ["true"]\n\n[profiles.P]\nallow = [{entries}]\n'
    env = mk.make_env(tmp_path, monkeypatch, text)
    m = mk.open_mgr(env)
    mk.do(m, [mk.remove_server("s")])                                         # narrowing
    u = m.undo()                                                              # undoing it widens by 151 entries (N = 0: a click)
    assert u.widening is True and len(u.changes) == 151
    m.apply(u.id, u.display_sha256)
    line = [ln for ln in mk.log_lines(env) if ln["event"] == "policy_changed"][-1]
    assert len(line["changes"]) == 100 and line["changes_truncated"]
    assert all(c["severity"] == "widening" for c in line["changes"]), "widening entries sort first"
    m.close()
    env.write_policy(env.policy.read_bytes().replace(b"[gateway]\n", b"[gateway]\nmanage_escalate_after = 100\n", 1))
    m = mk.open_mgr(env)
    st = m.escalation_state()
    assert st.n == 100 and st.z is not None and st.z >= 100
    p = mk.propose(m, [mk.add_egress("b.example")])
    assert p.confirm == "terminal"
    m.close()


# ------------------------------------------------------------------------------------------ T-33 two dashboards
def test_T33_the_key_is_created_once_and_a_losing_start_never_reads_a_short_file(env):
    first_at, go = threading.Event(), threading.Event()
    calls: list[str] = []
    guard = threading.Lock()

    def k1():
        with guard:
            n = len(calls)
            calls.append(threading.current_thread().name)
        if n == 0:
            first_at.set()
            go.wait(30)                                                       # the winner stalls after writing its temp file
    manage.HOOKS["K1"] = k1
    out: dict[str, object] = {}

    def start(name):
        try:
            out[name] = mk.open_mgr(env)
        except Exception as e:                                                # noqa: BLE001
            out[name] = e
    ta = threading.Thread(target=start, args=("A",), name="A")
    ta.start()
    assert first_at.wait(30)
    tb = threading.Thread(target=start, args=("B",), name="B")
    tb.start()
    tb.join(5)                                                                # B may finish, or wait for A: both are fine
    go.set()
    ta.join(60)
    tb.join(60)
    assert all(isinstance(v, manage.Manager) for v in out.values()), out
    key = env.manage_dir / "manage.key"
    assert key.stat().st_size == 32 and key.stat().st_nlink == 1 and mk.mode_of(key) == 0o600
    a, b = out["A"], out["B"]
    mk.do(a, [mk.add_egress("b.example")])
    assert b.verify_log().valid and a.verify_log().valid, "both use the same key"
    a.close()
    b.close()


def test_T33_Z_is_read_from_the_log_a_line_of_the_other_dashboard_counts_at_once(tmp_path, monkeypatch):
    env = mk.make_env(tmp_path, monkeypatch, esc_text(1))
    a = mk.open_mgr(env)
    b = mk.open_mgr(env)
    assert a.escalation_state().z == 0
    mk.do(b, [mk.add_egress("b.example")])
    assert a.escalation_state().z == 1
    p = mk.propose(a, [mk.add_egress("c.example")])
    assert p.confirm == "terminal" and p.confirm_reason == "escalation"
    a.close()
    b.close()


def test_T33_two_dashboards_apply_serialised_one_ok_one_stale(env):
    a, b = mk.open_mgr(env), mk.open_mgr(env)
    pa = mk.propose(a, [mk.add_egress("b.example")])
    pb = mk.propose(b, [mk.add_egress("c.example")])
    a.apply(pa.id, pa.display_sha256)
    mk.expect_error(lambda: b.apply(pb.id, pb.display_sha256), "stale")
    assert a.verify_log().valid and b.verify_log().valid
    a.close()
    b.close()


def test_T33_foreign_widening_lines_are_reported_as_seen_in_log_own_and_old_ones_are_not(tmp_path, monkeypatch):
    env = mk.make_env(tmp_path, monkeypatch)
    err_b = type(env.err)()
    b = manage.open_manage(env.policy, manage_dir=env.manage_dir, clock=env.clock, stderr=err_b)
    mk.do(b, [mk.add_egress("old.example")])                                   # written before A starts: 'already seen'
    a = mk.open_mgr(env)
    assert "seen in log" not in env.err.getvalue()
    mk.do(b, [mk.add_egress("b.example")])                                     # a foreign widening line for A
    mk.do(a, [mk.remove_egress("a.example")])                                  # A's next apply reads the new lines
    seen = [ln for ln in env.err.getvalue().splitlines() if "seen in log" in ln]
    assert len(seen) == 1 and "POLICY WIDENED" in seen[0] and "egress_allow +b.example" in seen[0]
    assert "old.example" not in env.err.getvalue()
    mk.do(a, [mk.add_egress("c.example")])                                     # A's own widening: the normal line, not 'seen'
    own = [ln for ln in env.err.getvalue().splitlines() if "egress_allow +c.example" in ln]
    assert len(own) == 1 and "seen in log" not in own[0] and "via ui (click)" in own[0]
    mk.do(a, [mk.remove_egress("c.example")])
    assert len([ln for ln in env.err.getvalue().splitlines() if "seen in log" in ln]) == 1, "each line is reported once"
    a.close()
    b.close()
