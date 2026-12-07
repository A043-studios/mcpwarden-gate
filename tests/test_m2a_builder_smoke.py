"""Smoke tests of the builder for stage M2a (docs/SPEC-manage.md). The real acceptance tests are written by the
spec tester (tests/test_manage_*.py); this file only shows that the pieces hang together."""
from __future__ import annotations

import ast
import json
import os
import shutil
import subprocess
import sys
import textwrap
try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib  # type: ignore[no-redef]
from pathlib import Path

import pytest

from mcpwarden_gate import manage, policydiff
from mcpwarden_gate.manage import ManageError, ManageStartError, open_manage
from mcpwarden_gate.manage_edit import edit

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"


@pytest.fixture
def env(tmp_path, monkeypatch):
    proj = tmp_path / "proj"
    proj.mkdir()
    shutil.copy(ROOT / "tests" / "fixture.toml", proj / "gateway.toml")
    shutil.copy(ROOT / "mcp.lock.json", proj / "mcp.lock.json")
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    monkeypatch.chdir(cwd)
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg"))
    return proj / "gateway.toml"


def ae(domain):
    return {"op": "add_egress", "domain": domain}


def _gw(line):
    return ("[gateway]\n" + line + "\n").encode()


@pytest.mark.parametrize("line, op, want", [
    ('egress_allow = ["a.example"]     # where', ae("b.example"), 'egress_allow = ["a.example", "b.example"]     # where'),
    ('egress_allow = [ "a.example","b.example" ]', ae("c.example"), 'egress_allow = [ "a.example","b.example", "c.example" ]'),
    ('egress_allow = []', ae("a.example"), 'egress_allow = ["a.example"]'),
    ('egress_allow = ["a.example", "B.example"]', {"op": "remove_egress", "domain": "b.EXAMPLE"}, 'egress_allow = ["a.example"]'),
    ('egress_allow = [\n  "a.example",\n  "b.example"\n]', ae("c.example"),
     'egress_allow = [\n  "a.example",\n  "b.example",\n  "c.example"\n]'),
    ('egress_allow = [\n  "a.example",\n  "b.example",\n]', {"op": "remove_egress", "domain": "b.example"},
     'egress_allow = [\n  "a.example",\n]'),
])
def test_golden_array_edits(line, op, want):
    assert edit(_gw(line), [op], Path("g.toml")).text == _gw(want)


@pytest.mark.parametrize("line", ['egress_allow = ["a.example", # c\n "b.example"]', 'egress_allow = [\n  "a.example", "b.example",\n]',
                                  'egress_allow = [1, 2]', 'egress_allow = [\n]'])
def test_refusals_carry_a_line(line):
    with pytest.raises(ManageError) as exc:
        edit(_gw(line), [ae("z.example")], Path("g.toml"))
    assert exc.value.code == "cannot_edit_safely" and exc.value.line


def test_propose_apply_undo_roundtrip(env):
    original = env.read_bytes()
    m = open_manage(env)
    p = m.propose(m.policy_sha256, [ae("example.org"), {"op": "allow_tool", "profile": "inbox_summary",
                                                          "tool": "files.read_file"}])
    assert p.widening and p.confirm == "click" and {n["kind"] for n in p.notes} >= {"scheme_also"}
    res = m.apply(p.id, p.display_sha256)
    assert res.log == "written" and "example.org" in env.read_text()
    assert m.verify_log().valid
    u = m.undo()
    assert not u.widening
    m.apply(u.id, u.display_sha256)
    assert env.read_bytes() == original
    with pytest.raises(ManageError) as exc:                 # the spent proposal is gone
        m.apply(p.id, p.display_sha256)
    assert exc.value.code == "not_found"


def test_remove_server_keeps_separator_and_reports_comments(env):
    m = open_manage(env)
    p = m.propose(m.policy_sha256, [{"op": "remove_server", "server": "weather"}])
    assert p.unrated and not p.widening
    assert any(n["kind"] == "comments_removed" for n in p.notes)
    m.apply(p.id, p.display_sha256)
    text = env.read_text()
    assert "[servers.weather]" not in text and "weather.get_forecast" not in text
    assert "# ---------- profiles: one per task ----------" in text


def test_stale_and_display_mismatch(env):
    m = open_manage(env)
    p = m.propose(m.policy_sha256, [ae("example.org")])
    with pytest.raises(ManageError) as exc:
        m.apply(p.id, "0" * 64)
    assert exc.value.code == "display_mismatch"
    env.write_text(env.read_text() + "\n# touched\n")
    with pytest.raises(ManageError) as exc:
        m.apply(p.id, p.display_sha256)
    assert exc.value.code == "stale"


def test_grammar_and_ops(env):
    m = open_manage(env)
    sha = m.policy_sha256
    for bad in ["file", "com", "*.example.com", "127.0.0.1", "Example.com", "xn--e1afmkfd.example", "co.uk", "a.example\n"]:
        with pytest.raises(ManageError) as exc:
            m.propose(sha, [ae(bad)])
        assert exc.value.code == "bad_request", bad
    with pytest.raises(ManageError) as exc:
        m.propose(sha, [{"op": "set_limits", "max_calls": 5}])
    assert (exc.value.code, exc.value.reason) == ("not_allowed", "not_enabled")
    with pytest.raises(ManageError) as exc:
        m.propose(sha, [{"op": "allow_tool", "profile": "nope", "tool": "mail.send_email"}])
    assert exc.value.code == "not_found"
    with pytest.raises(ManageError) as exc:
        m.propose(sha, [ae("a.example"), {"op": "remove_egress", "domain": "A.example"}])
    assert exc.value.reason == "conflict"


def test_escalation_after_n_widening_entries(env):
    env.write_text(env.read_text().replace("[gateway]\n", "[gateway]\nmanage_escalate_after = 2\n", 1))
    m = open_manage(env)
    confirms = []
    for d in ("a.example", "b.example", "c.example"):
        p = m.propose(m.policy_sha256, [ae(d)])
        confirms.append(p.confirm)
        if p.confirm == "click":
            m.apply(p.id, p.display_sha256)
    assert confirms == ["click", "click", "terminal"]
    with pytest.raises(ManageError) as exc:
        m.apply(p.id, p.display_sha256)
    assert exc.value.reason == "terminal_only"
    assert m.escalation_state().z == 2


def test_log_tamper_and_torn_tail(env):
    m = open_manage(env)
    p = m.propose(m.policy_sha256, [ae("a.example")])
    m.apply(p.id, p.display_sha256)
    log = m.manage_dir / "manage-log.jsonl"
    good = log.read_bytes()
    log.write_bytes(good + b'{"v":1,"seq')
    assert m.verify_log().torn_tail
    m.close()
    m = open_manage(env)                                      # the start repairs the torn tail
    assert m.verify_log().valid and not m.verify_log().torn_tail
    lines = log.read_bytes().split(b"\n")
    log.write_bytes(b"\n".join([lines[0]] + lines[2:]))
    assert m.verify_log().reason == "bad_prev"
    with pytest.raises(ManageError) as exc:
        m.propose(m.policy_sha256, [ae("b.example")])
    assert exc.value.reason == "log_broken"


@pytest.mark.parametrize("hook, policy_new", [("H6", False), ("H8", False), ("H10", True)])
def test_crash_at_a_hook_leaves_old_or_new(env, hook, policy_new):
    m = open_manage(env)
    p = m.propose(m.policy_sha256, [ae("crash.example")])
    before = env.read_bytes()
    mdir = m.manage_dir
    m.close()
    code = textwrap.dedent(f"""
        import os, site, sys
        sys.path.insert(0, {str(SRC)!r})
        _usp = site.getusersitepackages() if hasattr(site, "getusersitepackages") else []
        for _p in ([_usp] if isinstance(_usp, str) else _usp):
            if _p not in sys.path: sys.path.append(_p)
        from mcpwarden_gate.manage import open_manage, HOOKS
        HOOKS[{hook!r}] = lambda: os._exit(1)
        open_manage({str(env)!r}).apply({p.id!r}, {p.display_sha256!r})
    """)
    r = subprocess.run([sys.executable, "-I", "-c", code])
    assert r.returncode == 1
    assert (env.read_bytes() != before) == policy_new
    m2 = open_manage(env)
    events = [json.loads(x) for x in (mdir / "manage-log.jsonl").read_text().splitlines()]
    if hook == "H10":
        assert events[-1]["event"] == "policy_changed" and events[-1]["late"] is True
        assert m2.undo().changes                              # the late line carries the backup
    assert m2.verify_log().valid


def test_model_and_oracle_do_not_import_the_editor():
    for name in ("manage_model", "manage_oracle"):
        tree = ast.parse((SRC / "mcpwarden_gate" / f"{name}.py").read_text())
        mods = {n.module or "" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
        mods |= {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
        assert not any("edit" in m or "lexer" in m or "policydiff" in m for m in mods), (name, mods)


def test_manage_keys_in_policy_and_diff(tmp_path):
    base = '[gateway]\nowner = "o"\n'
    a, b = tmp_path / "a.toml", tmp_path / "b.toml"
    a.write_text(base + 'manage_confirm = "terminal"\nmanage_escalate_after = 2\n')
    b.write_text(base)                                         # both keys gone: the weakest values
    changes = policydiff.compare(policydiff.load_side(str(a)), policydiff.load_side(str(b)))
    assert {(c.kind, c.severity) for c in changes} == {("manage_confirm_changed", "widening"),
                                                       ("manage_escalate_after_changed", "widening")}
    c = tmp_path / "c.toml"
    c.write_text(base + 'manage_confirm = "maybe"\n')
    with pytest.raises(ValueError):
        manage.Policy.load(c)


def test_start_refusals(env, tmp_path):
    os.chmod(env, 0o444)
    with pytest.raises(ManageStartError) as exc:
        open_manage(env)
    assert exc.value.reason == "policy_read_only"
    os.chmod(env, 0o644)
    with pytest.raises(ManageStartError) as exc:
        open_manage(env, manage_dir=str(env.parent / "m"))      # inside the policy directory
    assert exc.value.reason == "location"


def test_path_dotted_without_masking(tmp_path):
    long_name = "sk-" + "A1b2C3d4" * 6
    p = tmp_path / "g.toml"
    text = f'[servers.s]\ncommand = ["x"]\n[profiles.{long_name}]\nallow = ["s.a"]\n'
    p.write_text(text)
    new = f'[servers.s]\ncommand = ["x"]\n[profiles.{long_name}]\nallow = []\n'
    alt = policydiff.side_from_bytes(p, text.encode())
    neu = policydiff.side_from_bytes(p, new.encode())
    assert {c.path for c in policydiff.compare(alt, neu, manage=True)} == {f"profiles.{long_name}.allow"}
    assert "***" in {c.path for c in policydiff.compare(alt, neu)}.pop()


def test_remove_server_cleans_resource_and_prompt_patterns(env):
    text = env.read_text().replace(
        '[profiles.assistant]', '[profiles.assistant]  # all\nallow_resources = ["weather.*", "*.docs", "files.x"]\nallow_prompts = ["weather.hi"]', 1)
    env.write_text(text)
    m = open_manage(env)
    p = m.propose(m.policy_sha256, [{"op": "remove_server", "server": "weather"}])
    kinds = {(c["kind"], c["path"]) for c in p.changes}
    assert ("profile_resource_removed", "profiles.assistant.allow_resources") in kinds
    assert ("profile_prompt_removed", "profiles.assistant.allow_prompts") in kinds
    assert {n["kind"] for n in p.notes} >= {"pattern_removed", "pattern_remains", "lock_entry_remains"}
    m.apply(p.id, p.display_sha256)
    after = tomllib.loads(env.read_text())["profiles"]["assistant"]
    assert after["allow_resources"] == ["*.docs", "files.x"] and after["allow_prompts"] == []


def test_removing_the_last_server_is_allowed(tmp_path, monkeypatch):
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "gateway.toml").write_text('[gateway]\nowner = "o"\n\n[servers.only]\ncommand = ["x"]\ntrust = "internal"\n\n'
                                       '[profiles.p]\nallow = ["only.t"]\n')
    (tmp_path / "cwd").mkdir()
    monkeypatch.chdir(tmp_path / "cwd")
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg"))
    m = open_manage(proj / "gateway.toml")
    p = m.propose(m.policy_sha256, [{"op": "remove_server", "server": "only"}])
    m.apply(p.id, p.display_sha256)
    assert "servers" not in tomllib.loads((proj / "gateway.toml").read_text())


def test_two_dashboards_report_each_others_widening(env):
    import io
    ea, eb = io.StringIO(), io.StringIO()
    a = open_manage(env, stderr=ea)
    b = open_manage(env, stderr=eb)
    p = b.propose(b.policy_sha256, [ae("b.example")])
    b.apply(p.id, p.display_sha256)
    assert "seen in log" not in eb.getvalue() and eb.getvalue().count("POLICY WIDENED") == 1
    a.escalation_state()
    assert ea.getvalue().count("seen in log") == 1 and "b.example" in ea.getvalue()
    a.escalation_state()
    assert ea.getvalue().count("seen in log") == 1          # reported once
    q = a.propose(a.policy_sha256, [ae("a.example")])
    a.apply(q.id, q.display_sha256)
    assert ea.getvalue().count("seen in log") == 1          # its own line is never reported as foreign


def test_hostile_file_stays_within_the_budget():
    from mcpwarden_gate.manage_lexer import lex
    heavy = "".join(f"[t{i}]\nx = 1\n" for i in range(20000))
    lex(heavy.encode()[:256 * 1024])
    deep = b"x = " + b"[" * 5000 + b"]" * 5000 + b"\n"
    with pytest.raises(ManageError) as exc:
        lex(deep)
    assert exc.value.code == "cannot_edit_safely"
