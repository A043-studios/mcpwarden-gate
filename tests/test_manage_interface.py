"""Stage M2a, public interface and classification: T-44, T-47, T-12 and T-11 of docs/SPEC-manage.md (version 4).

Blind spec tests (AGENTS.md: spec tester). Written against sections 10.1, 10.3, 11 and the sections the tests cite;
the builder's code was not read. The modules do not exist yet, so the collection fails with ImportError (red).
Assumptions the spec leaves open are in docs/m2a-test-fragen.md.
"""

from __future__ import annotations

import dataclasses
import inspect
import json
import subprocess
import sys
import time
import typing
from pathlib import Path

import pytest

from mcpwarden_gate import manage, manage_cli, manage_edit, manage_model, manage_oracle, policydiff
from mcpwarden_gate.__main__ import main as gate_main
from mcpwarden_gate.config import Policy

import managekit as mk
from managekit import hooks_clean  # noqa: F401  (autouse fixture)

P, KW, VAR = inspect.Parameter.POSITIONAL_OR_KEYWORD, inspect.Parameter.KEYWORD_ONLY, None


def _sig(fn):
    return [(p.name, p.kind, p.default) for p in inspect.signature(fn).parameters.values()]


def _assert_sig(fn, expected):
    """``expected``: list of (name, kind, default) with ``inspect.Parameter.empty`` for "no default"."""
    got = _sig(fn)
    assert [(n, k) for n, k, _ in got] == [(n, k) for n, k, _ in expected], f"{fn}: {got}"
    for (n, _, dflt), (_, _, want) in zip(got, expected):
        if want is not inspect.Parameter.empty:
            assert dflt == want, f"{fn}: default of {n} is {dflt!r}, spec says {want!r}"
        else:
            assert dflt is inspect.Parameter.empty, f"{fn}: {n} must have no default"


E = inspect.Parameter.empty


# -------------------------------------------------------------------------------- T-44 [M2a] public interface
def test_T44_module_functions_signatures():
    """T-44 / 10.3: parameter names, kinds, defaults of the module-level functions."""
    _assert_sig(manage.resolve_manage_dir, [("policy_path", P, E), ("manage_dir", P, None), ("state_dir", KW, None),
                                            ("scan_root", KW, None), ("cwd", KW, None), ("environ", KW, None)])
    _assert_sig(manage.open_manage, [("policy_path", P, E), ("manage_dir", KW, None), ("state_dir", KW, None),
                                     ("inbox", KW, False), ("via", KW, "ui"), ("clock", KW, time.time),
                                     ("editor", KW, None), ("model", KW, None), ("stderr", KW, None)])
    _assert_sig(manage.display_sha256, [("base_sha256", P, E), ("new_sha256", P, E), ("changes", P, E), ("notes", P, E)])
    _assert_sig(manage.canonical, [("obj", P, E)])


def test_T44_return_types():
    hints = typing.get_type_hints
    assert hints(manage.resolve_manage_dir)["return"] is Path
    assert hints(manage.open_manage)["return"] is manage.Manager
    assert hints(manage.display_sha256)["return"] is str
    assert hints(manage.canonical)["return"] is bytes
    assert hints(manage.open_manage)["inbox"] is bool
    assert hints(manage.open_manage)["via"] is str


def test_T44_manager_methods():
    M = manage.Manager
    _assert_sig(M.propose, [("self", P, E), ("base_sha256", P, E), ("ops", P, E)])
    _assert_sig(M.get_proposal, [("self", P, E), ("proposal_id", P, E)])
    _assert_sig(M.list_proposals, [("self", P, E)])
    _assert_sig(M.apply, [("self", P, E), ("proposal_id", P, E), ("display_sha256", P, E)])
    _assert_sig(M.discard, [("self", P, E), ("proposal_id", P, E)])
    _assert_sig(M.undo, [("self", P, E)])
    _assert_sig(M.escalation_state, [("self", P, E)])
    _assert_sig(M.verify_log, [("self", P, E)])
    _assert_sig(M.repair_log, [("self", P, E), ("new_key", KW, False), ("confirm", KW, E)])
    _assert_sig(M.close, [("self", P, E)])
    h = typing.get_type_hints
    assert h(M.propose)["return"] is manage.Proposal
    assert h(M.get_proposal)["return"] is manage.Proposal
    assert h(M.list_proposals)["return"] == list[manage.Proposal]
    assert h(M.apply)["return"] is manage.ApplyResult
    assert h(M.discard)["return"] is type(None)
    assert h(M.undo)["return"] is manage.Proposal
    assert h(M.escalation_state)["return"] is manage.Escalation
    assert h(M.verify_log)["return"] is manage.LogStatus
    assert h(M.repair_log)["return"] is type(None)
    assert h(M.close)["return"] is type(None)
    ann = typing.get_type_hints(M)
    assert ann["manage_dir"] is Path and ann["policy_sha256"] is str


@pytest.mark.parametrize("cls, fields, frozen", [
    ("Proposal", {"id": str, "base_sha256": str, "new_sha256": str, "changes": list[dict], "notes": list[dict],
                  "widening": bool, "unrated": bool, "display_sha256": str, "confirm": str, "confirm_reason": str,
                  "expires_in_s": int, "command": typing.Optional[str]}, True),
    ("ApplyResult", {"new_sha256": str, "log": str, "dir_fsync": bool}, True),
    ("Escalation", {"n": int, "z": typing.Optional[int]}, True),
    ("LogStatus", {"valid": bool, "lines": int, "torn_tail": bool, "reason": typing.Optional[str]}, True),
    ("EditResult", {"text": bytes, "edits": list[tuple[int, int, bytes]]}, True),
])
def test_T44_dataclasses(cls, fields, frozen):
    c = getattr(manage, cls)
    assert dataclasses.is_dataclass(c)
    assert c.__dataclass_params__.frozen is frozen
    assert {f.name for f in dataclasses.fields(c)} == set(fields)
    hints = typing.get_type_hints(c)
    for name, typ in fields.items():
        assert hints[name] == typ, f"{cls}.{name}: {hints[name]!r} != {typ!r}"


def test_T44_exceptions():
    assert issubclass(manage.ManageStartError, Exception) and issubclass(manage.ManageError, Exception)
    he = typing.get_type_hints(manage.ManageError)
    assert he["code"] is str and he["reason"] == typing.Optional[str] and he["line"] == typing.Optional[int] and he["http"] is int
    hs = typing.get_type_hints(manage.ManageStartError)
    assert hs["reason"] is str and hs["message"] is str


def test_T44_hooks_is_dict_and_empty_in_production():
    assert isinstance(manage.HOOKS, dict)
    # a fresh interpreter, nothing set by a test: empty
    _site_code = ("import site, sys; sys.path.insert(0, %r); "
                  "_usp=site.getusersitepackages() if hasattr(site,'getusersitepackages') else []; "
                  "[sys.path.append(p) for p in ([_usp] if isinstance(_usp,str) else _usp) if p not in sys.path]; "
                  "from mcpwarden_gate import manage; "
                  "print(type(manage.HOOKS).__name__, len(manage.HOOKS))" % str(mk.SRC))
    out = subprocess.run([sys.executable, "-I", "-c", _site_code],
                         capture_output=True, text=True, timeout=60)
    assert out.stdout.split() == ["dict", "0"], out.stderr


def test_T44_further_public_names():
    sig = inspect.signature(manage_edit.edit)
    assert len(sig.parameters) == 3, "Editor = Callable[[bytes, list[dict], Path], EditResult]"
    assert typing.get_type_hints(manage_edit.edit)["return"] is manage.EditResult
    sig = inspect.signature(manage_model.apply_ops_model)
    assert len(sig.parameters) == 2, "Model = Callable[[dict, list[dict]], dict]"
    assert typing.get_type_hints(manage_model.apply_ops_model)["return"] is dict
    sig = inspect.signature(manage_oracle.expected)
    assert list(sig.parameters) == ["old_raw", "ops"]
    assert typing.get_type_hints(manage_oracle.expected)["return"] == set[tuple[str, str, str]]
    sig = inspect.signature(policydiff.side_from_bytes)
    assert list(sig.parameters) == ["path", "data"]
    assert typing.get_type_hints(policydiff.side_from_bytes)["return"] is policydiff.Side
    cmp_sig = inspect.signature(policydiff.compare)
    assert cmp_sig.parameters["manage"].kind is KW and cmp_sig.parameters["manage"].default is False
    assert list(inspect.signature(manage_cli.main).parameters) == ["argv"]
    assert typing.get_type_hints(manage_cli.main)["return"] is int


def test_T44_cli_exit_codes_verify(tmp_path, monkeypatch, capsys):
    """T-44 / 4.5: ``manage-log --verify``: 0 valid (also a torn last line, hint on stderr), 1 broken, 2 error."""
    env = mk.make_env(tmp_path, monkeypatch)
    mgr = mk.open_mgr(env)
    mk.do(mgr, [mk.add_egress("b.example")])
    mgr.close()
    args = ["manage-log", "--verify", "--policy", str(env.policy), "--manage-dir", str(env.manage_dir)]
    assert manage_cli.main(args) == 0
    capsys.readouterr()
    log = env.log_path()
    good = log.read_bytes()
    log.write_bytes(good + b'{"v": 1, "event": "polic')           # torn last line, no newline
    assert manage_cli.main(args) == 0
    assert capsys.readouterr().err.strip(), "a torn last line is exit 0 with a hint on stderr"
    log.write_bytes(good + b'{"junk": true}\n')                  # a complete foreign line: broken chain
    assert manage_cli.main(args) == 1
    log.write_bytes(good)
    bad = ["manage-log", "--verify", "--policy", str(env.tmp / "nowhere" / "gateway.toml"), "--manage-dir", str(env.manage_dir)]
    assert manage_cli.main(bad) == 2


# -------------------------------------------------------------------------------- T-47 [M2a] paths of E
SK = "sk-A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0U1v2W3x4Y5z6"
GH = "ghp_" + "x1" * 30


def _sides(old: str, new: str):
    p = Path("/nonexistent/dir/gateway.toml")
    return policydiff.side_from_bytes(p, old.encode()), policydiff.side_from_bytes(p, new.encode())


OLD47 = (f'[servers.s]\ncommand = ["true"]\n\n[profiles.PROF]\nallow = ["s.a"]\n\n[profiles.{SK}]\nallow = ["s.b", "s.c"]\n\n'
         f'[profiles.{GH}]\nallow = ["s.d"]\n')
NEW47 = f'[profiles.PROF]\nallow = []\n\n[profiles.{SK}]\nallow = []\n\n[profiles.{GH}]\nallow = []\n'


def test_T47_compare_manage_paths_unmasked_and_default_masked():
    assert len(SK) > 40 and len(GH) == 64
    old, new = _sides(OLD47, NEW47)
    changes = policydiff.compare(old, new, manage=True)
    paths = {c.path for c in changes}
    assert paths == {"servers.s", "profiles.PROF.allow", f"profiles.{SK}.allow", f"profiles.{GH}.allow"}
    default = policydiff.compare(old, new)
    dpaths = {c.path for c in default}
    assert not any(SK in p or GH in p for p in dpaths), "without manage=True the path stays masked (diff/explain)"
    assert any("***" in p for p in dpaths)
    assert policydiff.compare(old, new, manage=False) == default


def test_T47_oracle_same_paths_and_exact_set():
    old, new = _sides(OLD47, NEW47)
    got = {(c.kind, c.path, c.severity) for c in policydiff.compare(old, new, manage=True)}
    try:
        import tomllib
    except ImportError:
        import tomli as tomllib  # type: ignore[no-redef]
    exp = manage_oracle.expected(tomllib.loads(OLD47), [mk.remove_server("s")])
    assert exp == got
    assert ("profile_tool_removed", f"profiles.{SK}.allow", "narrowing") in exp
    assert ("profile_tool_removed", f"profiles.{GH}.allow", "narrowing") in exp


def test_T47_oracle_remove_server_single_profile_exact():
    old = '[servers.s]\ncommand = ["true"]\n\n[profiles.PROF]\nallow = ["s.a"]\n'
    try:
        import tomllib
    except ImportError:
        import tomli as tomllib  # type: ignore[no-redef]
    exp = manage_oracle.expected(tomllib.loads(old), [mk.remove_server("s")])
    assert exp == {("server_removed", "servers.s", "narrowing"), ("profile_tool_removed", "profiles.PROF.allow", "narrowing")}


# -------------------------------------------------------------------------------- T-12 [M2a] manage_confirm etc.
def _load(text: str) -> Policy:
    return Policy.from_bytes(Path("/nonexistent/dir/gateway.toml"), text.encode())


def test_T12_keys_load_and_default():
    assert _load('[gateway]\nmanage_confirm = "terminal"\nmanage_escalate_after = 5\n').manage_confirm == "terminal"
    assert _load('[gateway]\nmanage_confirm = "terminal"\nmanage_escalate_after = 5\n').manage_escalate_after == 5
    assert _load('[gateway]\nmanage_confirm = "click"\n').manage_confirm == "click"
    p = _load('[gateway]\nowner = "o@example.org"\n')
    assert p.manage_confirm == "click" and p.manage_escalate_after == 0, "a missing key means the weakest value"
    assert _load('[gateway]\nmanage_escalate_after = 100\n').manage_escalate_after == 100
    assert _load('[gateway]\nmanage_escalate_after = 0\n').manage_escalate_after == 0


@pytest.mark.parametrize("line", ['manage_confirm = "maybe"', "manage_confirm = 1", "manage_confirm = true",
                                  'manage_confirm = "Terminal"', "manage_escalate_after = -1",
                                  "manage_escalate_after = 101", 'manage_escalate_after = "2"',
                                  "manage_escalate_after = true", "manage_escalate_after = 2.5"])
def test_T12_invalid_values_are_load_errors(line):
    with pytest.raises(ValueError):
        _load(f"[gateway]\n{line}\n")


def _diff_for(old_line: str, new_line: str, key: str):
    base = '[gateway]\nowner = "o@example.org"\n'
    old, new = _sides(base + old_line + "\n", base + new_line + "\n")
    return [c for c in policydiff.compare(old, new) if key in c.path]


CONF = [('manage_confirm = "terminal"', 'manage_confirm = "click"', "widening"),
        ('manage_confirm = "terminal"', "", "widening"),
        ('manage_confirm = "click"', 'manage_confirm = "terminal"', "narrowing"),
        ("", 'manage_confirm = "terminal"', "narrowing")]
ESC = [("manage_escalate_after = 3", "manage_escalate_after = 0", "widening"),
       ("manage_escalate_after = 3", "", "widening"),
       ("manage_escalate_after = 3", "manage_escalate_after = 5", "widening"),
       ("manage_escalate_after = 0", "manage_escalate_after = 3", "narrowing"),
       ("", "manage_escalate_after = 3", "narrowing"),
       ("manage_escalate_after = 5", "manage_escalate_after = 3", "narrowing")]


@pytest.mark.parametrize("old,new,sev", CONF)
def test_T12_diff_classifies_manage_confirm(old, new, sev):
    ch = _diff_for(old, new, "manage_confirm")
    assert ch and all(c.severity == sev for c in ch), [(c.kind, c.severity) for c in ch]


@pytest.mark.parametrize("old,new,sev", ESC)
def test_T12_diff_classifies_manage_escalate_after(old, new, sev):
    ch = _diff_for(old, new, "manage_escalate_after")
    assert ch and all(c.severity == sev for c in ch), [(c.kind, c.severity) for c in ch]


def test_T12_missing_equals_click_is_no_change():
    assert _diff_for('manage_confirm = "click"', "", "manage_confirm") == []
    assert _diff_for("manage_escalate_after = 0", "", "manage_escalate_after") == []


def test_T12_cli_diff_fails_on_weakening(tmp_path, capsys):
    a, b = tmp_path / "a.toml", tmp_path / "b.toml"
    a.write_text('[gateway]\nowner = "o@example.org"\nmanage_confirm = "terminal"\n')
    b.write_text('[gateway]\nowner = "o@example.org"\n')
    assert gate_main(["diff", str(a), str(b)]) == 1, "terminal -> (click) is widening: `diff --fail-on widening` fails"
    assert gate_main(["diff", str(b), str(a)]) == 0, "click -> terminal narrows"
    capsys.readouterr()


def test_T12_no_operation_can_change_the_keys(tmp_path, monkeypatch):
    env = mk.make_env(tmp_path, monkeypatch)
    mgr = mk.open_mgr(env)
    for extra in ({"manage_confirm": "click"}, {"manage_escalate_after": 0}):
        mk.expect_error(lambda: mgr.propose(mgr.policy_sha256, [{"op": "add_egress", "domain": "b.example", **extra}]),
                        "bad_request")
    for op in ("set_manage_confirm", "set_escalation", "set_policy_key"):
        mk.expect_error(lambda: mgr.propose(mgr.policy_sha256, [{"op": op, "value": "click"}]), "not_allowed")
    mgr.close()


# -------------------------------------------------------------------------------- T-11 [M2a] classification = policydiff
def _expected_changes(env, pid: str):
    new_text = mk.new_text_of(env, pid)
    old, new = policydiff.side_from_bytes(env.policy, env.policy.read_bytes()), policydiff.side_from_bytes(env.policy, new_text)
    return policydiff.compare(old, new, manage=True)


OPS11 = [
    ([mk.add_egress("b.example")], True, {("egress_allow_added", "gateway.egress_allow", "widening")}),
    ([mk.remove_egress("a.example")], False, {("egress_allow_removed", "gateway.egress_allow", "narrowing")}),
    ([mk.allow_tool("p2", "x.b")], True, {("profile_tool_added", "profiles.p2.allow", "widening")}),
    ([mk.disallow_tool("p1", "x.a")], False, {("profile_tool_removed", "profiles.p1.allow", "narrowing")}),
    ([mk.remove_server("y")], False, {("server_removed", "servers.y", "narrowing"),
                                      ("profile_tool_removed", "profiles.p1.allow", "narrowing")}),
]


@pytest.mark.parametrize("ops, widening, kinds", OPS11)
def test_T11_changes_equal_policydiff_compare(tmp_path, monkeypatch, ops, widening, kinds):
    env = mk.make_env(tmp_path, monkeypatch)
    mgr = mk.open_mgr(env)
    prop = mk.propose(mgr, ops)
    want = _expected_changes(env, prop.id)
    assert [{k: c[k] for k in ("kind", "severity", "path", "old", "new")} for c in prop.changes] == \
        [{"kind": c.kind, "severity": c.severity, "path": c.path, "old": c.old, "new": c.new} for c in want]
    assert all(set(c) == {"kind", "severity", "path", "old", "new", "note"} for c in prop.changes)
    assert prop.widening == policydiff.fails(want, "widening") == widening
    assert {(c["kind"], c["path"], c["severity"]) for c in prop.changes} == kinds
    mgr.close()


def test_T11_widening_flag_matches_diff_fail_on(tmp_path, monkeypatch):
    """``widening`` equals the verdict of ``mcpwarden-gate diff`` on the old and the new file."""
    env = mk.make_env(tmp_path, monkeypatch)
    old_copy = tmp_path / "old.toml"
    old_copy.write_bytes(env.policy.read_bytes())
    mgr = mk.open_mgr(env)
    _, res = mk.do(mgr, [mk.add_egress("b.example")])
    assert gate_main(["diff", str(old_copy), str(env.policy)]) == 1
    p2, _ = mk.do(mgr, [mk.remove_egress("b.example")])
    assert p2.widening is False
    assert gate_main(["diff", str(env.policy), str(old_copy)]) == 0
    mgr.close()
