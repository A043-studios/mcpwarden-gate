"""Stage M2a, text surgery and self checks: T-6, T-7, T-8, T-9 of docs/SPEC-manage.md (version 4).

Blind spec tests. Sections cited: 3.1 to 3.5, 10.3. The golden examples G1..G16 and the rejections X1..X5 are
copied literally from 3.2 (``managegolden.py``) and their data semantics were recomputed with ``tomllib``.
The editor is called directly (``mcpwarden_gate.manage_edit.edit(old_bytes, ops, policy_path)``, 10.3) and through the
library (``Manager.propose``/``apply``). Open assumptions: docs/m2a-test-fragen.md.
"""

from __future__ import annotations

import ast
import copy
import importlib.util
import random
import subprocess
import sys
import time
try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib  # type: ignore[no-redef]
from pathlib import Path

import pytest

from mcpwarden_gate import manage, manage_edit, manage_model
from mcpwarden_gate.config import Policy

import managegolden as g
import managekit as mk
from managekit import hooks_clean  # noqa: F401  (autouse fixture)

POLICY_PATH = Path("/nonexistent/dir/gateway.toml")


def call_edit(data: bytes, ops):
    return manage_edit.edit(data, ops, POLICY_PATH)


def edit_must_reject(data: bytes, ops):
    with pytest.raises(manage.ManageError) as ei:
        call_edit(data, ops)
    assert ei.value.code == "cannot_edit_safely", (ei.value.code, ei.value.reason)
    assert isinstance(ei.value.line, int) and ei.value.line >= 1
    return ei.value


def policy_loads(data: bytes) -> bool:
    try:
        Policy.from_bytes(POLICY_PATH, data)
        return True
    except Exception:
        return False


# ------------------------------------------------------------------------------------------ T-6 (a) golden files
@pytest.mark.parametrize("eol", ["\n", "\r\n"], ids=["lf", "crlf"])
@pytest.mark.parametrize("gid,key,old,op,new", g.GOLDEN, ids=[x[0] for x in g.GOLDEN])
def test_T06_golden_editor_and_library(tmp_path, monkeypatch, gid, key, old, op, new, eol):
    old_t = g.render(key, old).replace("\n", eol).encode()
    new_t = g.render(key, new).replace("\n", eol).encode()
    # the example data semantics (recomputed with tomllib while writing the test)
    assert mk.ref_model(tomllib.loads(old_t.decode()), [op]) == tomllib.loads(new_t.decode())
    res = call_edit(old_t, [op])
    assert res.text == new_t, f"{gid}: {res.text!r}"
    mk.edits_wellformed(old_t, res)
    env = mk.make_env(tmp_path, monkeypatch, old_t)
    mgr = mk.open_mgr(env)
    prop = mk.propose(mgr, [op])
    assert mk.new_text_of(env, prop.id) == new_t
    mgr.apply(prop.id, prop.display_sha256)
    assert env.policy.read_bytes() == new_t
    mgr.close()


@pytest.mark.parametrize("eol", ["\n", "\r\n"], ids=["lf", "crlf"])
@pytest.mark.parametrize("xid,old,op", g.REJECT, ids=[x[0] for x in g.REJECT])
def test_T06_rejections_X(tmp_path, monkeypatch, xid, old, op, eol):
    text = g.render("allow", old).replace("\n", eol).encode()
    first, last = g.snippet_span("allow", old)
    err = edit_must_reject(text, [op])
    assert first <= err.line <= last, f"{xid}: line {err.line} not in the array lines {first}..{last}"
    if policy_loads(text):
        env = mk.make_env(tmp_path, monkeypatch, text)
        mgr = mk.open_mgr(env)
        e = mk.expect_error(lambda: mgr.propose(mgr.policy_sha256, [op]), "cannot_edit_safely")
        assert first <= e.line <= last and e.http == 422
        assert env.policy.read_bytes() == text and mk.proposal_files(env) == []
        mgr.close()


# ------------------------------------------------------------------------------------------ T-6 (b) fixtures
REPO = (mk.ROOT / "tests" / "fixture.toml").read_bytes().decode()


def _repo_expected(op: dict, eol: str) -> str:
    t = REPO.replace("\n", eol)
    k = op["op"]
    if k == "add_egress":
        return t.replace('egress_allow = ["yourcompany.example"]', 'egress_allow = ["yourcompany.example", "b.example"]')
    if k == "remove_egress":
        return t.replace('egress_allow = ["yourcompany.example"]', "egress_allow = []")
    if k == "allow_tool":
        return t.replace('allow = ["mail.read_inbox", "mail.send_email"]',
                         'allow = ["mail.read_inbox", "mail.send_email", "files.read_file"]')
    if k == "disallow_tool":
        return t.replace('allow = ["mail.read_inbox", "mail.send_email"]', 'allow = ["mail.read_inbox"]')
    lines = t.splitlines(keepends=True)
    out = lines[:45] + lines[52:]
    return "".join(out).replace(', "weather.get_forecast"]', "]")


REPO_OPS = [mk.add_egress("b.example"), mk.remove_egress("yourcompany.example"),
            mk.allow_tool("inbox_summary", "files.read_file"), mk.disallow_tool("inbox_summary", "mail.send_email"),
            mk.remove_server("weather")]


@pytest.mark.parametrize("eol", ["\n", "\r\n"], ids=["lf", "crlf"])
@pytest.mark.parametrize("op", REPO_OPS, ids=[o["op"] for o in REPO_OPS])
def test_T06_repo_gateway_toml_byte_exact(tmp_path, monkeypatch, op, eol):
    old = REPO.replace("\n", eol).encode()
    env = mk.make_env(tmp_path, monkeypatch, old, lock=(mk.ROOT / "mcp.lock.json").read_bytes())
    mgr = mk.open_mgr(env)
    prop = mk.propose(mgr, [op])
    assert mk.new_text_of(env, prop.id).decode() == _repo_expected(op, eol)
    res = call_edit(old, [op])
    assert res.text.decode() == _repo_expected(op, eol)
    mk.edits_wellformed(old, res)
    mgr.close()


_P1 = 'allow = ["x.a", "y.b"]'
FIXTURES = {
    "no_final_newline": (mk.BASE.rstrip("\n"), mk.allow_tool("p2", "x.b"),
                         mk.BASE.rstrip("\n")[:-len('["x.a"]')] + '["x.a", "x.b"]'),
    "tab_indented_multiline_add": (mk.BASE.replace(_P1, 'allow = [\n\t"x.a",\n\t"y.b",\n]'), mk.allow_tool("p1", "x.c"),
                                   mk.BASE.replace(_P1, 'allow = [\n\t"x.a",\n\t"y.b",\n\t"x.c",\n]')),
    "tab_indented_multiline_remove": (mk.BASE.replace(_P1, 'allow = [\n\t"x.a",\n\t"y.b",\n]'), mk.disallow_tool("p1", "x.a"),
                                      mk.BASE.replace(_P1, 'allow = [\n\t"y.b",\n]')),
    "blank_line_between_elements": (mk.BASE.replace(_P1, 'allow = [\n  "x.a",\n\n  "y.b",\n]'), mk.allow_tool("p1", "x.c"),
                                    mk.BASE.replace(_P1, 'allow = [\n  "x.a",\n\n  "y.b",\n  "x.c",\n]')),
    "comment_behind_the_bracket_stays": (mk.BASE.replace(_P1, _P1 + "   # keep me"), mk.disallow_tool("p1", "y.b"),
                                         mk.BASE.replace(_P1, 'allow = ["x.a"]   # keep me')),
    "comment_between_tables_stays": (mk.BASE.replace("[profiles.p2]", "# about p2\n[profiles.p2]"), mk.allow_tool("p2", "x.b"),
                                     mk.BASE.replace("[profiles.p2]", "# about p2\n[profiles.p2]").replace(
                                         'allow = ["x.a"]\n', 'allow = ["x.a", "x.b"]\n')),
    "no_gateway_table_appended": ('[servers.x]\ncommand = ["true"]\n\n[profiles.p]\nallow = ["x.a"]\n', mk.add_egress("b.example"),
                                 '[servers.x]\ncommand = ["true"]\n\n[profiles.p]\nallow = ["x.a"]\n\n'
                                 '[gateway]\negress_allow = ["b.example"]\n'),
    "no_gateway_table_no_final_newline": ('[servers.x]\ncommand = ["true"]\n\n[profiles.p]\nallow = ["x.a"]',
                                          mk.add_egress("b.example"),
                                          '[servers.x]\ncommand = ["true"]\n\n[profiles.p]\nallow = ["x.a"]\n\n'
                                          '[gateway]\negress_allow = ["b.example"]\n'),
    "key_missing_inserted_after_last_key": (mk.BASE.replace('egress_allow = ["a.example"]\n', ""), mk.add_egress("b.example"),
                                            mk.BASE.replace('egress_allow = ["a.example"]\n', "").replace(
                                                'state_dir = "state"\n', 'state_dir = "state"\negress_allow = ["b.example"]\n')),
    "weird_header_far_away": (mk.BASE.replace("[servers.x]", '[ servers . "x" ]'), mk.add_egress("b.example"),
                              mk.BASE.replace("[servers.x]", '[ servers . "x" ]').replace(
                                  'egress_allow = ["a.example"]', 'egress_allow = ["a.example", "b.example"]')),
    "header_like_text_in_comments": (mk.BASE.replace("[profiles.p1]", "# [profiles.p1]\n# x \x85 [profiles.p1]\n# y \u2028 [servers.evil]\n[profiles.p1]"),
                                     mk.disallow_tool("p1", "x.a"),
                                     mk.BASE.replace("[profiles.p1]", "# [profiles.p1]\n# x \x85 [profiles.p1]\n# y \u2028 [servers.evil]\n[profiles.p1]").replace(
                                         _P1, 'allow = ["y.b"]')),
    "header_like_text_in_array_string": (mk.BASE.replace(_P1, 'allow = ["x.a", "[servers.evil]", "y.b"]'), mk.disallow_tool("p1", "x.a"),
                                         mk.BASE.replace(_P1, 'allow = ["[servers.evil]", "y.b"]')),
    "untouched_array_of_tables": (mk.BASE + '\n[[hook_policy]]\ntool = "Bash"\naction = "block"\n', mk.add_egress("b.example"),
                                  (mk.BASE + '\n[[hook_policy]]\ntool = "Bash"\naction = "block"\n').replace(
                                      'egress_allow = ["a.example"]', 'egress_allow = ["a.example", "b.example"]')),
}


@pytest.mark.parametrize("name", sorted(FIXTURES))
def test_T06_fixture_byte_exact(tmp_path, monkeypatch, name):
    text, op, expected = FIXTURES[name]
    old = text.encode("utf-8")
    exp = expected.encode("utf-8")
    assert policy_loads(old), "fixture must be a loadable policy"
    assert mk.ref_model(tomllib.loads(text), [op]) == tomllib.loads(expected)
    res = call_edit(old, [op])
    assert res.text == exp
    mk.edits_wellformed(old, res)
    env = mk.make_env(tmp_path, monkeypatch, old)
    mgr = mk.open_mgr(env)
    prop, _ = mk.do(mgr, [op])
    assert env.policy.read_bytes() == exp
    mgr.close()


def _crlf(s: str) -> str:
    return s.replace("\n", "\r\n")


def test_T06_final_newline_added_before_appending_in_crlf_files():
    old = _crlf('[servers.x]\ncommand = ["true"]\n\n[profiles.p]\nallow = ["x.a"]').encode()
    res = call_edit(old, [mk.add_egress("b.example")])
    assert res.text == _crlf('[servers.x]\ncommand = ["true"]\n\n[profiles.p]\nallow = ["x.a"]\n\n[gateway]\negress_allow = ["b.example"]\n').encode()


# the x-block fixtures: remove_server with several kinds of strings and sub tables
HEAD = ('[gateway]\nowner = "o@example.org"\nstate_dir = "state"\n\n')
XBLOCK_STRING = ('[servers.x]\ncommand = ["true"]\ntrust = "internal"\n\n[servers.x.env]\nNOTE = \'\'\'\n[profiles.p1]\nallow = ["x.a", "y.b"]\n\'\'\'\n\n')
XBLOCK_BASIC = XBLOCK_STRING.replace("'''", '"""')
XBLOCK_SCATTERED = ('[servers.x]\ncommand = ["true"]\ntrust = "internal"\n\n')
YBLOCK = '[servers.y]\ncommand = ["true"]\ntrust = "third_party"\n\n'
XTOOLS = '[servers.x.tools.a]\neffect = "none"\n\n[servers.x.tools."a.b"]\neffect = "none"\n\n'
REST = '[profiles.p1]\nallow = ["x.a", "y.b"]\n\n[profiles.p2]\nallow = ["x.a"]\n'
REST_AFTER = '[profiles.p1]\nallow = ["y.b"]\n\n[profiles.p2]\nallow = []\n'


@pytest.mark.parametrize("name, old, new", [
    ("literal_multiline_string", HEAD + XBLOCK_STRING + YBLOCK + REST, HEAD + YBLOCK + REST_AFTER),
    ("basic_multiline_string", HEAD + XBLOCK_BASIC + YBLOCK + REST, HEAD + YBLOCK + REST_AFTER),
    ("scattered_sub_tables", HEAD + XBLOCK_SCATTERED + YBLOCK + XTOOLS + REST, HEAD + YBLOCK + REST_AFTER),
])
def test_T06_remove_server_table_with_strings_and_scattered_sub_tables(tmp_path, monkeypatch, name, old, new):
    old_b, new_b = old.encode(), new.encode()
    assert policy_loads(old_b) and mk.ref_model(tomllib.loads(old), [mk.remove_server("x")]) == tomllib.loads(new)
    res = call_edit(old_b, [mk.remove_server("x")])
    assert res.text == new_b, name
    mk.edits_wellformed(old_b, res)


def test_T06_string_with_header_like_lines_is_not_edited(tmp_path, monkeypatch):
    """The fake ``[profiles.p1]`` inside the ``'''`` string precedes the real one: the real one changes."""
    text = HEAD + XBLOCK_STRING + YBLOCK + REST
    exp = text.replace('allow = ["x.a", "y.b"]\n\n[profiles.p2]', 'allow = ["y.b"]\n\n[profiles.p2]')
    assert exp.count('allow = ["x.a", "y.b"]') == 1 and exp != text
    res = call_edit(text.encode(), [mk.disallow_tool("p1", "x.a")])
    assert res.text == exp.encode()


NOT_SIMPLE = [
    # (name, text, op, line of the offending token/header)
    ("dotted_key_at_root", 'gateway.egress_allow = ["a.example"]\n[servers.x]\ncommand = ["true"]\n', mk.add_egress("b.example"), 1),
    ("inline_table_gateway", 'gateway = { egress_allow = ["a.example"] }\n[servers.x]\ncommand = ["true"]\n', mk.add_egress("b.example"), 1),
    ("spaces_and_quotes_in_header", mk.BASE.replace("[servers.x]", '[ servers . "x" ]'), mk.remove_server("x"),
     mk.BASE.split("[servers.x]")[0].count("\n") + 1),
    ("escape_in_header", mk.BASE.replace("[servers.x]", '[servers."\\u0078"]'), mk.remove_server("x"),
     mk.BASE.split("[servers.x]")[0].count("\n") + 1),
    ("inline_server_table", '[servers]\nx = { command = ["true"], trust = "internal" }\n', mk.remove_server("x"), 2),
    ("dotted_key_below_server_header", '[servers.x]\ncommand = ["true"]\ntools.a.effect = "none"\n', mk.remove_server("x"), 3),
    ("profile_with_dotted_allow", '[servers.x]\ncommand = ["true"]\n[profiles]\np1.allow = ["x.a"]\n', mk.allow_tool("p1", "x.b"), 4),
    ("profile_inline", '[servers.x]\ncommand = ["true"]\n[profiles]\np1 = { allow = ["x.a"] }\n', mk.allow_tool("p1", "x.b"), 4),
    ("profile_weird_header", mk.BASE.replace("[profiles.p1]", "[ profiles . p1 ]"), mk.allow_tool("p1", "x.c"),
     mk.BASE.split("[profiles.p1]")[0].count("\n") + 1),
]


@pytest.mark.parametrize("name,text,op,line", NOT_SIMPLE, ids=[x[0] for x in NOT_SIMPLE])
def test_T06_unusual_notation_is_cannot_edit_safely_with_the_line(tmp_path, monkeypatch, name, text, op, line):
    data = text.encode()
    err = edit_must_reject(data, [op])
    assert err.line == line, f"{name}: line {err.line}, expected {line}"
    if policy_loads(data):
        env = mk.make_env(tmp_path, monkeypatch, data)
        mgr = mk.open_mgr(env)
        e = mk.expect_error(lambda: mgr.propose(mgr.policy_sha256, [op]), "cannot_edit_safely")
        assert e.line == line
        assert env.policy.read_bytes() == data, "nothing written"
        mgr.close()


def test_T06_bom_lone_cr_and_mixed_line_endings(tmp_path, monkeypatch):
    ok = mk.BASE.encode()
    op = mk.add_egress("b.example")
    edit_must_reject(b"\xef\xbb\xbf" + ok, [op])
    edit_must_reject(ok.replace(b"[gateway]\n", b"[gateway]\r", 1), [op])           # a single CR
    mixed = ok.replace(b"\n", b"\r\n")
    mixed = mixed.replace(b'owner = "o@example.org"\r\n', b'owner = "o@example.org"\n', 1)
    assert tomllib.loads(mixed.decode()), "mixed endings are valid TOML, so the refusal is the editor's"
    edit_must_reject(mixed, [op])
    # through the library: the file is swapped after the start, propose refuses and writes nothing
    env = mk.make_env(tmp_path, monkeypatch)
    mgr = mk.open_mgr(env)
    for bad in (b"\xef\xbb\xbf" + ok, mixed):
        env.policy.write_bytes(bad)
        with pytest.raises(manage.ManageError) as ei:
            mgr.propose(mgr.policy_sha256, [op])
        assert ei.value.code == "cannot_edit_safely"
        assert env.policy.read_bytes() == bad
    mgr.close()


def test_T06_invalid_utf8_is_refused():
    edit_must_reject(mk.BASE.encode() + b"# \xff\xfe\n", [mk.add_egress("b.example")])


# ------------------------------------------------------------------------------------------ T-7 lexer (black box)
def test_T07_header_like_text_in_comments_strings_and_arrays_makes_no_table():
    for name in ("header_like_text_in_comments", "header_like_text_in_array_string"):
        text, op, exp = FIXTURES[name]
        assert call_edit(text.encode(), [op]).text == exp.encode(), name
    res = call_edit(_with_env_note('NOTE = \'\'\'\n[servers.evil]\n[profiles.p1]\n\'\'\'\n').encode(), [mk.add_egress("b.example")])
    assert b"[servers.evil]\n[profiles.p1]\n'''" in res.text


def _with_env_note(note: str) -> str:
    return mk.BASE.replace('trust = "internal"\n', 'trust = "internal"\n\n[servers.x.env]\n' + note, 1)


def test_T07_edge_case_triple_quote_followed_by_two_quotes():
    """``a = \"\"\"x\"\"\"\"\"`` is read by tomllib as ``x\"\"``: the lexer either agrees or refuses, never mis-parses."""
    text = _with_env_note('NOTE = """x"""""\n') + "\n[profiles.p3]\nallow = []\n"
    assert tomllib.loads(text)["servers"]["x"]["env"]["NOTE"] == 'x""'
    op = mk.disallow_tool("p1", "x.a")
    try:
        res = call_edit(text.encode(), [op])
    except manage.ManageError as e:
        assert e.code == "cannot_edit_safely"
        return
    assert res.text.decode() == text.replace('allow = ["x.a", "y.b"]', 'allow = ["y.b"]')


def test_T07_unicode_separators_do_not_split_lines():
    base = mk.BASE.replace('owner = "o@example.org"', 'owner = "o\u2028@example.org"')
    text = base.replace("[controls]", "# x \x85 [servers.evil]\n# y \u2028 [profiles.p1]\n[controls]")
    assert tomllib.loads(text)["gateway"]["owner"] == "o\u2028@example.org"
    res = call_edit(text.encode(), [mk.add_egress("b.example")])
    assert res.text.decode() == text.replace('egress_allow = ["a.example"]', 'egress_allow = ["a.example", "b.example"]')


def _corpus_dir() -> Path | None:
    try:
        import test.test_tomllib as tt
    except Exception:
        return None
    d = Path(tt.__file__).parent / "data"
    return d if d.is_dir() else None


def _check_consistent(data: bytes, op: dict) -> None:
    """Valid TOML: the editor refuses or returns a text whose data are exactly the old data plus the operation."""
    old = tomllib.loads(data.decode("utf-8"))
    try:
        res = call_edit(data, [op])
    except manage.ManageError as e:
        assert e.code == "cannot_edit_safely"
        return
    gw = old.get("gateway", {})
    shape_ok = isinstance(gw, dict) and isinstance(gw.get("egress_allow", []), list)
    assert shape_ok, "a document whose gateway.egress_allow has another shape cannot be edited"
    mk.edits_wellformed(data, res)
    assert tomllib.loads(res.text.decode("utf-8")) == mk.ref_model(old, [op])


def test_T07_cpython_toml_corpus_valid_and_invalid():
    """The public toml-test corpus as shipped with CPython (``test.test_tomllib.data``): nothing is copied into the
    repo (no licence question). Valid files: consistent or refused. Invalid files: ``cannot_edit_safely``."""
    d = _corpus_dir()
    if d is None:
        pytest.skip("CPython's test_tomllib data is not installed; the inline hostile cases in T-9 still run")
    op = mk.add_egress("corpus.example")
    valid = sorted((d / "valid").rglob("*.toml"))
    invalid = sorted((d / "invalid").rglob("*.toml"))
    assert valid and invalid
    for f in valid:
        _check_consistent(f.read_bytes(), op)
    for f in invalid:
        with pytest.raises(manage.ManageError) as ei:
            call_edit(f.read_bytes(), [op])
        assert ei.value.code == "cannot_edit_safely", f.name


HOSTILE_VALID = [
    b'a = """x"""""\n',
    b"a = '''\n[gateway]\negress_allow = []\n'''\n",
    b'a = """\n[gateway]\n"""\n[b]\nc = 1\n',
    b'# [gateway]\n# x \xc2\x85 [gateway]\n[x]\n',
    b'a = [ # c\n 1, # d\n 2 ]\n',
    b'[a]\nb.c = 1\n[a.d]\ne = 2\n',
    b'x = { a = 1, b = { c = [1, 2] } }\n',
    b'[[t]]\na = 1\n[t.sub]\nb = 2\n[[t]]\na = 3\n',
    b'"a.b" = 1\n[ "c d" ]\ne = 1\n',
    b'[gateway]\negress_allow = ["x.example"]\n[gateway.sub]\nk = 1\n',
    b'gateway.egress_allow = ["x.example"]\n',
    b'[gateway]\negress_allow = \'\'\'\nx\n\'\'\'\n',
]


@pytest.mark.parametrize("data", HOSTILE_VALID, ids=[f"snippet{i}" for i in range(len(HOSTILE_VALID))])
def test_T07_hostile_valid_snippets(data):
    _check_consistent(data, mk.add_egress("corpus.example"))


def test_T07_recursion_bomb_is_a_refusal_not_a_crash():
    data = b"a = " + b"[" * 900 + b"]" * 900 + b"\n"
    with pytest.raises(manage.ManageError) as ei:
        call_edit(data, [mk.add_egress("b.example")])
    assert ei.value.code == "cannot_edit_safely"


def _hostile_documents() -> dict[str, bytes]:
    heads = "".join(f"[t{i}]\n" for i in range(25000)).encode()
    nested = b"a = " + b"[" * 200 + b"]" * 200 + b"\n"
    long_string = b'a = "' + b"x" * 250000 + b'"\n'
    many_arrays = b"".join(b"k%d = [1, [2, [3]]]\n" % i for i in range(12000))
    comments = b"# " + b"[" * 250000 + b"\n"
    return {"25000 headers": heads, "nested arrays": nested, "long string": long_string, "many arrays": many_arrays,
            "long comment": comments}


@pytest.mark.parametrize("name", sorted(_hostile_documents()))
def test_T07_hostile_256kb_files_stay_within_the_budget(name):
    data = _hostile_documents()[name]
    assert len(data) <= 260 * 1024
    t0 = time.monotonic()
    try:
        res = call_edit(data, [mk.add_egress("b.example")])
        mk.edits_wellformed(data, res)
    except manage.ManageError as e:
        assert e.code == "cannot_edit_safely"
    assert time.monotonic() - t0 < 8.0, "linear lexer with a 2 s budget (3.1)"


# ------------------------------------------------------------------------------------------ T-8 checks one by one
def _evil_env(tmp_path, monkeypatch, *, text=mk.BASE, editor=None, model=None):
    env = mk.make_env(tmp_path, monkeypatch, text)
    kw = {}
    if editor is not None:
        kw["editor"] = editor
    if model is not None:
        kw["model"] = model
    return env, mk.open_mgr(env, **kw)


def _reject_with(env, mgr, ops, reason):
    before = env.policy.read_bytes()
    e = mk.expect_error(lambda: mgr.propose(mgr.policy_sha256, ops), "bad_request", reason)
    assert env.policy.read_bytes() == before and mk.proposal_files(env) == []
    return e


def test_T08_control_the_real_editor_and_model_pass(tmp_path, monkeypatch):
    env, mgr = _evil_env(tmp_path, monkeypatch)
    mk.propose(mgr, [mk.add_egress("b.example")])
    mgr.close()


def test_T08_E0_wrong_value_right_form_trips_only_c1(tmp_path, monkeypatch):
    def e0(old, ops, path):
        return manage_edit.edit(old, [dict(o, domain="q.example") for o in ops], path)
    env, mgr = _evil_env(tmp_path, monkeypatch, editor=e0)
    _reject_with(env, mgr, [mk.add_egress("z.example")], "selfcheck_c1")
    mgr.close()


def test_T08_E1_comment_changed_trips_c3(tmp_path, monkeypatch):
    def e1(old, ops, path):
        res = manage_edit.edit(old, ops, path)
        i = old.index(b"# manage test policy")
        edits = sorted([*res.edits, (i, i + 20, b"# manage test policy CHANGED")])
        return manage.EditResult(text=mk.compose(old, edits), edits=edits)
    env, mgr = _evil_env(tmp_path, monkeypatch, editor=e1)
    _reject_with(env, mgr, [mk.add_egress("b.example")], "selfcheck_c3")
    mgr.close()


def test_T08_E2a_bytes_outside_the_reported_edits_trip_c3(tmp_path, monkeypatch):
    def e2a(old, ops, path):
        res = manage_edit.edit(old, ops, path)
        return manage.EditResult(text=res.text.replace(b"# manage test policy", b"# manage test policy!", 1), edits=res.edits)
    env, mgr = _evil_env(tmp_path, monkeypatch, editor=e2a)
    _reject_with(env, mgr, [mk.add_egress("b.example")], "selfcheck_c3")
    mgr.close()


def test_T08_E2b_extra_blank_line_inside_an_edit_trips_c3(tmp_path, monkeypatch):
    def e2b(old, ops, path):
        res = manage_edit.edit(old, ops, path)
        s, e, r = res.edits[0]
        edits = [(s, e, r + b"\n"), *res.edits[1:]]
        return manage.EditResult(text=mk.compose(old, edits), edits=edits)
    text = mk.BASE.replace('egress_allow = ["a.example"]\n', "")        # the key is missing: a ``key = value`` line is inserted
    env, mgr = _evil_env(tmp_path, monkeypatch, text=text, editor=e2b)
    _reject_with(env, mgr, [mk.add_egress("b.example")], "selfcheck_c3")
    mgr.close()


E3_TEXT = ('[gateway]\nowner = "o@example.org"\nstate_dir = "state"\n\n[servers.s]\ncommand = ["true"]\n\n'
           '[servers.sx]\ncommand = ["true"]\n\n[profiles.p1]\nallow = ["s.a", "sx.b"]\n\n[profiles.p2]\nallow = ["sx.b"]\n')


def test_T08_E3_same_wrong_prefix_rule_in_editor_and_model_trips_only_c2(tmp_path, monkeypatch):
    """The wrong rule 'prefix s' (no dot) removes ``sx.b`` from both profiles, in the editor and in a rebuilt model."""
    def e3(old, ops, path):
        return manage_edit.edit(old, [*ops, mk.disallow_tool("p1", "sx.b"), mk.disallow_tool("p2", "sx.b")], path)

    def m3(old_raw, ops):
        new = manage_model.apply_ops_model(copy.deepcopy(old_raw), ops)
        for prof in new.get("profiles", {}).values():
            prof["allow"] = [t for t in prof.get("allow", []) if not t.startswith("sx.")]
        return new
    env, mgr = _evil_env(tmp_path, monkeypatch, text=E3_TEXT, editor=e3, model=m3)
    _reject_with(env, mgr, [mk.remove_server("s")], "selfcheck_c2")
    mgr.close()
    (tmp_path / "again").mkdir()
    env2 = mk.make_env(tmp_path / "again", monkeypatch, E3_TEXT)
    mgr2 = mk.open_mgr(env2)
    p = mk.propose(mgr2, [mk.remove_server("s")])               # control: the real pair accepts the same operation
    assert {c["path"] for c in p.changes} == {"servers.s", "profiles.p1.allow"}
    mgr2.close()


def _imports(module: str) -> set[str]:
    spec = importlib.util.find_spec(module)
    assert spec and spec.origin, module
    tree = ast.parse(Path(spec.origin).read_text(encoding="utf-8"))
    out: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            out |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            out.add(base)
            out |= {f"{base}.{a.name}" if base else a.name for a in node.names}
    return out


@pytest.mark.parametrize("module, forbidden", [
    ("mcpwarden_gate.manage_model", ("manage_edit", "manage_lexer")),
    ("mcpwarden_gate.manage_oracle", ("manage_edit", "manage_lexer", "manage_model", "policydiff")),
])
def test_T08_independence_of_model_and_oracle_by_ast(module, forbidden):
    imps = _imports(module)
    bad = sorted(i for i in imps if any(f in i.replace("-", "_").split(".") or i.endswith(f) for f in forbidden))
    assert not bad, f"{module} imports {bad}"


def test_T08_independence_of_model_and_oracle_at_runtime():
    code = ("import site, sys; sys.path.insert(0, %r); "
            "_usp=site.getusersitepackages() if hasattr(site,'getusersitepackages') else []; "
            "[sys.path.append(p) for p in ([_usp] if isinstance(_usp,str) else _usp) if p not in sys.path]; "
            "import mcpwarden_gate.manage_oracle, mcpwarden_gate.manage_model; "
            "bad=[m for m in ('manage_edit','manage_lexer') if 'mcpwarden_gate.'+m in sys.modules]; print(bad)" % str(mk.SRC))
    out = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True, timeout=60)
    assert out.stdout.strip() == "[]", out.stderr or out.stdout


# ------------------------------------------------------------------------------------------ T-9 fuzz
COMMENTS = ["# plain", "# [servers.evil]", "# x \x85 [servers.evil]", "# y \u2028 [profiles.p1]", "#\t[profiles.p2]",
            "# ''' [gateway]", '# """ [gateway]', "# allow = [\"x.zz\"]", "# egress_allow = [\"evil.example\"]"]


def _arr(rng, items: list[str], style: str, eol: str, plain: list) -> str:
    q = lambda s: rng.choice(['"%s"', '"%s"', "'%s'"]) % s            # noqa: E731
    qs = [q(s) for s in items]
    if style == "single":
        return "[" + rng.choice(["", " "]) + rng.choice([", ", ",", " , "]).join(qs) + rng.choice(["", " "]) + rng.choice(["", ","]) + "]" \
            if qs else rng.choice(["[]", "[ ]"])
    if not qs:
        return "[]"
    ind = rng.choice(["  ", "    ", "\t"])
    trail = rng.choice([",", ""])
    body = [ind + s + "," for s in qs[:-1]] + [ind + qs[-1] + trail] if qs else []
    if style == "multi_comment" and qs:
        plain.append(False)
        body[0] = body[0] + "  # about " + rng.choice(["a", "[b]"])
    if style == "multi_blank" and len(body) > 1:
        body.insert(1, "")
    return "[" + eol + (eol.join(body) + eol if body else "") + "]"


def gen_policy(rng: random.Random):
    """A hostile but valid policy plus the list of table names whose notation is plain (editable)."""
    eol = rng.choice(["\n", "\n", "\r\n"])
    flags = {"gateway": True, "p1": True, "p2": True, "x": True}
    lines: list[str] = []
    cm = lambda: rng.choice(COMMENTS)                                  # noqa: E731
    def maybe_comment():
        if rng.random() < 0.5:
            lines.append(cm())
    maybe_comment()
    style = rng.choice(["normal", "normal", "normal", "weird", "inline"])
    plain: list = []
    ee = _arr(rng, ["a.example", "b.example"][: rng.choice([0, 1, 2])], rng.choice(["single", "single", "multi", "multi_blank", "multi_comment"]), eol, plain)
    if style == "inline":
        flags["gateway"] = False
        lines.append(f'gateway = {{ owner = "o@example.org", egress_allow = {ee.replace(eol, " ")} }}'.replace(" ]", "]")
                     if "#" not in ee else 'gateway = { owner = "o@example.org" }')
    else:
        if style == "weird":
            flags["gateway"] = False
        lines.append("[gateway]" if style == "normal" else '[ "gateway" ]')
        lines.append('owner = "o\u2028@example.org"' if rng.random() < 0.3 else 'owner = "o@example.org"')
        lines.append("egress_allow = " + ee + rng.choice(["", "  # t", ""]))
        if plain and plain[-1] is False:
            flags["gateway"] = False
    maybe_comment()
    lines.append("")
    xs = "[servers.x]"
    lines += [xs, 'command = ["true"]', 'trust = "internal"']
    if rng.random() < 0.5:
        q3 = rng.choice(["'''", '"""'])
        lines += ["", "[servers.x.env]", f"NOTE = {q3}", "[profiles.p1]", 'allow = ["x.a"]', q3]
    lines += ["", '[servers.y]', 'command = ["true"]', ""]
    for prof, flag in (("p1", "p1"), ("p2", "p2")):
        maybe_comment()
        pst = rng.choice(["normal", "normal", "normal", "weird"])
        pl: list = []
        items = rng.sample(["x.a", "x.b", "y.b", "y.e"], rng.choice([1, 2, 3]))
        arr = _arr(rng, items, rng.choice(["single", "single", "multi", "multi_blank", "multi_comment"]), eol, pl)
        if pl and pl[-1] is False:
            flags[flag] = False
        if pst == "weird":
            flags[flag] = False
            lines.append(f"[ profiles . {prof} ]")
        else:
            lines.append(f"[profiles.{prof}]")
        lines.append("allow = " + arr)
        lines.append("")
    return eol.join(lines).rstrip(eol) + rng.choice([eol, ""]), flags


def gen_ops(rng: random.Random) -> list[dict]:
    pool = [lambda: mk.add_egress(rng.choice(["a.example", "b.example", "c.example", "n%d.example" % rng.randrange(9)])),
            lambda: mk.remove_egress(rng.choice(["a.example", "b.example", "c.example"])),
            lambda: mk.allow_tool(rng.choice(["p1", "p2"]), rng.choice(["x.a", "x.b", "x.c", "y.b", "y.e"])),
            lambda: mk.disallow_tool(rng.choice(["p1", "p2"]), rng.choice(["x.a", "x.b", "y.b", "y.e"])),
            lambda: mk.remove_server(rng.choice(["x", "y"]))]
    ops, keys = [], set()
    for _ in range(rng.choice([1, 1, 2])):
        op = rng.choice(pool)()
        k = (op.get("op", "")[:3] == "add" or op["op"] == "remove_egress", op.get("domain", "").lower()) if "domain" in op else \
            ("allow", op.get("profile"), op.get("tool")) if "tool" in op else ("server", op["server"])
        if k in keys:
            continue
        keys.add(k)
        ops.append(op)
    return ops


def _conflicting(ops) -> bool:
    for i, a in enumerate(ops):
        for b in ops[i + 1:]:
            if "domain" in a and "domain" in b and a["domain"].lower() == b["domain"].lower():
                return True
            if "tool" in a and "tool" in b and a["profile"] == b["profile"] and a["tool"] == b["tool"]:
                return True
            if a["op"] == "remove_server" and "tool" in b and b["tool"].startswith(a["server"] + "."):
                return True
            if b["op"] == "remove_server" and "tool" in a and a["tool"].startswith(b["server"] + "."):
                return True
            if a["op"] == b["op"] == "remove_server":
                return True
    return False


def _effective(old: dict, ops) -> bool:
    """Every operation changes the data (the Manager answers ``no_effect`` otherwise, 2.3 Nr. 2); the editor level
    leaves that case open, so the fuzz keeps away from it."""
    cur = old
    for op in ops:
        if op["op"] == "add_egress" and op["domain"].lower() in [e.lower() for e in cur.get("gateway", {}).get("egress_allow", [])]:
            return False
        if op["op"] == "allow_tool" and op["tool"] in cur.get("profiles", {}).get(op["profile"], {}).get("allow", []):
            return False
        nxt = mk.ref_model(cur, [op])
        if nxt == cur:
            return False
        cur = nxt
    return True


def _touch_plain(ops, flags) -> bool:
    for op in ops:
        k = op["op"]
        if k in ("add_egress", "remove_egress") and not flags["gateway"]:
            return False
        if k in ("allow_tool", "disallow_tool") and not flags[op["profile"]]:
            return False
        if k == "remove_server" and (not flags["p1"] or not flags["p2"]):
            return False
    return True


def comment_lines(data: bytes) -> list[str]:
    return [ln.strip() for ln in data.decode("utf-8").split("\n") if ln.strip().startswith("#")]


def test_T09_fuzz_hostile_files_and_operation_sequences():
    ran = accepted = plain_cases = 0
    for seed in range(5000):
        rng = random.Random(seed)
        text, flags = gen_policy(rng)
        data = text.encode("utf-8")
        if not policy_loads(data):
            continue
        ops = gen_ops(rng)
        old = tomllib.loads(text)
        if not ops or _conflicting(ops) or not _effective(old, ops):
            continue
        ran += 1
        try:
            res = call_edit(data, ops)
        except manage.ManageError as e:
            assert e.code == "cannot_edit_safely", (seed, e.code, e.reason)
            assert not (_touch_plain(ops, flags) and plain_ok(ops, old)), f"seed {seed}: a plain case was refused: {e.line}"
            continue
        accepted += 1
        mk.edits_wellformed(data, res)
        new = tomllib.loads(res.text.decode("utf-8"))
        assert new == mk.ref_model(old, ops), f"seed {seed}"
        assert policy_loads(res.text), f"seed {seed}"
        if not any(o["op"] == "remove_server" for o in ops):
            assert comment_lines(res.text) == comment_lines(data), f"seed {seed}: a comment changed"
        if _touch_plain(ops, flags):
            plain_cases += 1
    assert ran >= 2000, f"the generator produced only {ran} usable cases (the spec asks for at least 2000)"
    assert accepted >= ran // 3 and plain_cases >= 500


def plain_ok(ops, old) -> bool:
    """A case the editor has no excuse to refuse: the touched arrays carry no comment (``flags`` already says so) and
    the operations are well formed on the data."""
    for op in ops:
        if op["op"] in ("allow_tool", "disallow_tool") and op["profile"] not in old.get("profiles", {}):
            return False
    return True


def test_T09_fuzz_negative_names_never_reach_the_file(tmp_path, monkeypatch):
    env = mk.make_env(tmp_path, monkeypatch)
    mgr = mk.open_mgr(env)
    before = env.policy.read_bytes()
    rng = random.Random(9)
    invalid_chars = set("\"\\][#=\n\r \t\x85\u2028\x00\u202e\u0430'\ud800")
    atoms = ['"', "\\", "]", "[", "#", "=", "\n", "\r", " ", "\t", "\x85", "\u2028", "\x00", "\u202e", "\u0430", "'", "\ud800",
             "x]\n[servers.evil", "a\"\n[servers.evil]\ncommand = [\"sh\"]\n#"]
    for _ in range(400):
        bad = "".join(rng.choice(atoms + ["a", "b", "."]) for _ in range(rng.randrange(1, 6)))
        if not any(c in invalid_chars for c in bad):
            continue
        for op in ({"op": "add_egress", "domain": bad + ".example"}, {"op": "add_egress", "domain": bad},
                   {"op": "remove_server", "server": bad}, {"op": "allow_tool", "profile": bad, "tool": "x.b"},
                   {"op": "disallow_tool", "profile": "p1", "tool": "x." + bad}):
            with pytest.raises(manage.ManageError) as ei:
                mgr.propose(mgr.policy_sha256, [op])
            assert ei.value.code == "bad_request" and ei.value.reason == "name_grammar", (op, ei.value.code, ei.value.reason)
    assert env.policy.read_bytes() == before and mk.proposal_files(env) == []
    mgr.close()
