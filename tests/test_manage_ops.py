"""Stage M2a, operations and names: T-4, T-5, T-10, T-37, T-39 of docs/SPEC-manage.md (version 4).

Blind spec tests, library level (no HTTP). Sections cited: 2.1 to 2.4, 3.2, 3.3, 3.5, 4.2, 4.3. The builder's code was
not read; open assumptions are in docs/m2a-test-fragen.md.
"""

from __future__ import annotations

import json
import re
try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib  # type: ignore[no-redef]
from pathlib import Path

import pytest

from mcpwarden_gate import manage, manage_edit, manage_oracle

import managekit as mk
from managekit import hooks_clean  # noqa: F401  (autouse fixture)

ROOT = mk.ROOT


@pytest.fixture
def env(tmp_path, monkeypatch):
    return mk.make_env(tmp_path, monkeypatch)


@pytest.fixture
def mgr(env):
    m = mk.open_mgr(env)
    yield m
    m.close()


def _prop_err(mgr, ops, code="bad_request", reason=None):
    return mk.expect_error(lambda: mgr.propose(mgr.policy_sha256, ops), code, reason)


# ------------------------------------------------------------------------------------------ T-4 closed list
def test_T04_unknown_operation_not_allowed(mgr):
    _prop_err(mgr, [{"op": "frobnicate"}], "not_allowed")
    _prop_err(mgr, [{"op": "stamp", "mode": "stamp"}], "not_allowed")
    _prop_err(mgr, [{"op": "set_manage_confirm", "value": "click"}], "not_allowed")
    _prop_err(mgr, [{"op": "run_command", "command": ["sh"]}], "not_allowed")


def test_T04_unknown_and_missing_parameters_are_bad_request(mgr):
    _prop_err(mgr, [{"op": "add_egress", "domain": "b.example", "extra": 1}])
    _prop_err(mgr, [{"op": "add_egress"}])
    _prop_err(mgr, [{"op": "allow_tool", "profile": "p2"}])
    _prop_err(mgr, [{"op": "allow_tool", "profile": "p2", "tool": "x.b", "command": ["sh"]}])
    _prop_err(mgr, [{"op": "remove_server"}])
    _prop_err(mgr, [{"op": "add_egress", "domain": 7}])
    _prop_err(mgr, [{"op": "add_egress", "domain": None}])


def test_T04_restore_from_outside_and_operations_before_their_stage(mgr):
    """2.1: restore and every operation of a later stage: ``not_allowed`` with reason ``not_enabled``."""
    for op in ({"op": "restore", "backup": "x.toml", "sha256": "0" * 64},
               {"op": "set_limits", "max_calls": 10},
               {"op": "set_approval", "mode": "deny"},
               {"op": "set_tool_policy", "tool": "x.a", "effect": "none"},
               {"op": "lock_server", "server": "x", "probe_id": "0" * 32}):
        e = _prop_err(mgr, [op], "not_allowed")
        assert e.reason == "not_enabled", op


def test_T04_add_server_with_command_in_body_is_bad_request(mgr):
    """T-4 literally: ``add_server`` with ``command`` in the body -> bad_request (the unknown parameter wins over
    the stage check, see docs/m2a-test-fragen.md)."""
    _prop_err(mgr, [{"op": "add_server", "scan_ref": "x", "command": ["rm", "-rf", "/"]}], "bad_request")


def test_T04_too_many_operations(mgr):
    ops = [mk.add_egress(d) for d in mk.domains(21)]
    with pytest.raises(manage.ManageError) as ei:
        mgr.propose(mgr.policy_sha256, ops)
    assert ei.value.code in ("bad_request", "too_large")
    # 20 are fine
    p = mgr.propose(mgr.policy_sha256, [mk.add_egress(d) for d in mk.domains(20)])
    assert len(p.changes) == 20


WRITABLE_CASES = [
    [mk.add_egress("b.example")], [mk.remove_egress("a.example")], [mk.allow_tool("p2", "x.b")],
    [mk.disallow_tool("p1", "y.b")], [mk.remove_server("x")], [mk.remove_server("y")],
    [mk.add_egress("b.example"), mk.allow_tool("p2", "x.c"), mk.disallow_tool("p1", "x.a"), mk.remove_server("y")],
]


def _allowed_path(path: tuple, ops) -> bool:
    for op in ops:
        k = op["op"]
        if k in ("add_egress", "remove_egress") and path == ("gateway", "egress_allow"):
            return True
        if k in ("allow_tool", "disallow_tool") and path == ("profiles", op["profile"], "allow"):
            return True
        if k == "remove_server":
            if path[:2] == ("servers", op["server"]):
                return True
            if len(path) == 3 and path[0] == "profiles" and path[2] in ("allow", "allow_resources", "allow_prompts"):
                return True
    return False


@pytest.mark.parametrize("ops", WRITABLE_CASES)
def test_T04_only_writable_paths_change(env, mgr, ops):
    """Structural (2.3 Nr. 11, 3.4 C1): the raw data change only at paths of the operations' WRITABLE entries."""
    old = tomllib.loads(env.text)
    p = mgr.propose(mgr.policy_sha256, ops)
    new = tomllib.loads(mk.new_text_of(env, p.id).decode())
    paths = mk.changed_paths(old, new)
    assert paths, "the proposal changes something"
    assert all(_allowed_path(x, ops) for x in paths), paths
    assert new == mk.ref_model(old, ops)


def test_T04_editor_that_touches_manage_confirm_is_rejected(tmp_path, monkeypatch):
    """A test double that also writes ``manage_confirm`` (outside WRITABLE) is rejected by a self check."""
    env = mk.make_env(tmp_path, monkeypatch)

    def evil(old: bytes, ops, path):
        res = manage_edit.edit(old, ops, path)
        pos = old.index(b"[gateway]\n") + len(b"[gateway]\n")
        edits = sorted([*res.edits, (pos, pos, b'manage_confirm = "terminal"\n')])
        out, last = b"", 0
        for s, e, r in edits:
            out += old[last:s] + r
            last = e
        out += old[last:]
        return manage.EditResult(text=out, edits=edits)

    mgr = mk.open_mgr(env, editor=evil)
    e = _prop_err(mgr, [mk.add_egress("b.example")])
    assert e.reason in ("selfcheck_c1", "selfcheck_c2", "selfcheck_c3"), e.reason
    assert mk.proposal_files(env) == []
    mgr.close()


# ------------------------------------------------------------------------------------------ T-5 grammar
BAD_CHARS = ['a"b', "a\\b", "a]b", "a[b", "a#b", "a=b", "ab\n", "ab\r", "a\nb", "a b", "a\tb", "a\x85b", "a\u2028b",
             "a\x00b", "a\u202eb", "a\u2066b", "a\ud800b", "re\u0430d", "", "a" * 65, "a" * 10000, "a/b", "\u00e4"]


@pytest.mark.parametrize("bad", BAD_CHARS)
def test_T05_names_with_bad_characters_or_length(mgr, bad):
    """2.2: servers/profiles/tools/domains are whitelisted with ``fullmatch``; a trailing newline does not slip through."""
    for op in ({"op": "remove_server", "server": bad},
               {"op": "allow_tool", "profile": bad, "tool": "x.b"},
               {"op": "disallow_tool", "profile": "p1", "tool": bad},
               {"op": "disallow_tool", "profile": "p1", "tool": "x." + bad},
               {"op": "allow_tool", "profile": "p2", "tool": bad + ".b"}):
        e = _prop_err(mgr, [op])
        assert e.reason == "name_grammar", (op, e.reason)
    if bad:
        e = _prop_err(mgr, [mk.add_egress(bad + ".example")])
        assert e.reason == "name_grammar", (bad, e.reason)
    e = _prop_err(mgr, [mk.add_egress(bad)])
    assert e.reason == "name_grammar", (bad, e.reason)


def test_T05_no_dot_in_server_and_profile_names(mgr):
    _prop_err(mgr, [{"op": "remove_server", "server": "a.b"}], "bad_request", "name_grammar")
    _prop_err(mgr, [mk.allow_tool("p.1", "x.b")], "bad_request", "name_grammar")
    _prop_err(mgr, [mk.disallow_tool("p.2", "x.a")], "bad_request", "name_grammar")


def test_T05_tool_without_dot_or_with_empty_parts(mgr):
    for t in ("x", ".a", "x.", "a" * 130, "x." + "a" * 65, "y" * 65 + ".a"):
        e = _prop_err(mgr, [mk.allow_tool("p2", t)])
        assert e.reason == "name_grammar", t


BAD_DOMAINS = ["file", "data", "com", "*", "*.example.com", "127.0.0.1", "0x7f.1", "[::1]", "xn--e1afmkfd.example",
               "a" * 254, "a." * 126 + "co", ("a" * 64) + ".example", "example.com.", ".example.com", "a..example.com",
               "Example.com", "EXAMPLE.COM", "a-.example", "-a.example", "example.c", "1.2.3.4", "a.123", "example.com/x",
               "a_b.example", "exa mple.com", "example.com:443", "http://example.com", "1.1", "0x7f.0.0.1", "2130706433.1"]


@pytest.mark.parametrize("dom", BAD_DOMAINS)
def test_T05_bad_domains(mgr, dom):
    e = _prop_err(mgr, [mk.add_egress(dom)])
    assert e.reason == "name_grammar", (dom, e.reason)


def _suffix_file() -> Path:
    cands = [p for p in (mk.SRC / "mcpwarden_gate").rglob("*") if p.is_file() and "suffix" in p.name.lower()
             and p.suffix not in (".py", ".pyc")]
    assert cands, "the public suffix list is a data file in the repo (2.2 Punkt 6); no file with 'suffix' in its name found"
    return cands[0]


def _suffix_entries() -> list[str]:
    out = []
    for line in _suffix_file().read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("//") or line.startswith("#"):
            continue
        line = line.split()[0]
        if line.startswith(("*", "!")):
            continue
        if line.count(".") >= 1:
            out.append(line)
    return out


SAMPLE_SUFFIXES = ["github.io", "co.uk", "co.jp", "com.br", "org.uk", "ngrok.io", "trycloudflare.com", "r2.dev",
                   "com.au", "vercel.app", "appspot.com", "herokuapp.com", "netlify.app", "pages.dev", "workers.dev",
                   "web.app", "firebaseapp.com", "azurewebsites.net", "cloudfront.net", "s3.amazonaws.com", "blogspot.com"]


def test_T05_public_suffix_file_contains_the_samples():
    entries = set(_suffix_entries())
    missing = [s for s in SAMPLE_SUFFIXES if s not in entries]
    assert not missing, f"2.2 Punkt 6 names these entries; missing in the file: {missing}"


@pytest.mark.parametrize("suffix", SAMPLE_SUFFIXES)
def test_T05_public_suffix_samples_rejected(mgr, suffix):
    e = _prop_err(mgr, [mk.add_egress(suffix)])
    assert e.reason == "public_suffix"


def test_T05_every_entry_of_the_suffix_file_is_rejected(mgr):
    """The file is the truth: every entry (at least two labels) is refused with a policy-grammar reason."""
    entries = _suffix_entries()
    assert len(entries) >= 100
    for ent in entries:
        if not re.fullmatch(r"[a-z0-9.-]+", ent):
            continue                                            # IDN etc. is refused earlier (grammar), not a suffix case
        with pytest.raises(manage.ManageError) as ei:
            mgr.propose(mgr.policy_sha256, [mk.add_egress(ent)])
        assert ei.value.code == "bad_request" and ei.value.reason in ("public_suffix", "name_grammar"), (ent, ei.value.reason)


LABELS_253 = ".".join(["a" * 63, "b" * 63, "c" * 63, "d" * 61])


def test_T05_valid_names_and_domains(tmp_path, monkeypatch):
    long64 = "n" * 64
    text = mk.base_text(servers_extra=f'\n[servers.{long64}]\ncommand = ["true"]\n',
                        profiles_extra=f'\n[profiles.{long64}]\nallow = ["x.a"]\n')
    env = mk.make_env(tmp_path, monkeypatch, text, lock=mk.lock_bytes({"x": ["a", "b", "a.b"], "y": ["b"], long64: ["t"]}))
    mgr = mk.open_mgr(env)
    assert len(LABELS_253) == 253
    p = mk.propose(mgr, [mk.add_egress(LABELS_253)])
    assert [c["new"] for c in p.changes] == [LABELS_253]
    p = mk.propose(mgr, [mk.allow_tool(long64, f"{long64}.t")])
    assert any(long64 in c["path"] for c in p.changes)
    p = mk.propose(mgr, [mk.allow_tool("p2", "x.a.b")])                 # a dot in the tool part: split at the first dot
    assert b'"x.a.b"' in mk.new_text_of(env, p.id)
    p = mk.propose(mgr, [mk.add_egress("meins.github.io")])
    assert any(n["kind"] != "scheme_also" for n in p.notes), "tenant domain warning in notes"
    p = mk.propose(mgr, [mk.add_egress("example.com")])
    assert any(n["kind"] == "scheme_also" for n in p.notes)
    mgr.close()


def test_T05_policy_text_is_never_escaped_or_normalised(env, mgr):
    p, _ = mk.do(mgr, [mk.add_egress("ok-name.example")])
    assert b'"ok-name.example"' in env.policy.read_bytes()


# ------------------------------------------------------------------------------------------ T-10 order, idempotence
def test_T10_sequential_on_the_intermediate_state(env, mgr):
    p = mk.propose(mgr, [mk.allow_tool("p2", "x.b"), mk.allow_tool("p2", "x.c"), mk.add_egress("b.example")])
    new = tomllib.loads(mk.new_text_of(env, p.id).decode())
    assert new["profiles"]["p2"]["allow"] == ["x.a", "x.b", "x.c"]
    assert new["gateway"]["egress_allow"] == ["a.example", "b.example"]


@pytest.mark.parametrize("ops", [
    [mk.add_egress("b.example"), mk.add_egress("b.example")],
    [mk.add_egress("b.example"), mk.remove_egress("b.example")],
    [mk.add_egress("b.example"), mk.remove_egress("B.EXAMPLE")],
    [mk.allow_tool("p2", "x.b"), mk.disallow_tool("p2", "x.b")],
    [mk.allow_tool("p2", "x.b"), mk.allow_tool("p2", "x.b")],
    [mk.disallow_tool("p1", "x.a"), mk.disallow_tool("p1", "x.a")],
    [mk.allow_tool("p1", "y.e"), mk.remove_server("y")],
    [mk.remove_server("y"), mk.remove_server("y")],
])
def test_T10_conflicts(mgr, ops):
    _prop_err(mgr, ops, "bad_request", "conflict")


def test_T10_no_effect_and_empty_diff(tmp_path, monkeypatch):
    text = mk.BASE.replace('egress_allow = ["a.example"]', 'egress_allow = ["Example.com"]')
    assert text != mk.BASE
    env = mk.make_env(tmp_path, monkeypatch, text)
    mgr = mk.open_mgr(env)
    _prop_err(mgr, [mk.add_egress("example.com")], "bad_request", "no_effect")     # same entry, other spelling
    _prop_err(mgr, [mk.allow_tool("p1", "x.a")], "bad_request", "no_effect")       # already allowed
    _prop_err(mgr, [mk.remove_egress("nothere.example")], "bad_request", "no_effect")
    _prop_err(mgr, [mk.disallow_tool("p2", "y.b")], "bad_request", "no_effect")    # entry is not there
    _prop_err(mgr, [mk.add_egress("example.com"), mk.allow_tool("p1", "x.a")], "bad_request")   # nothing at all
    with pytest.raises(manage.ManageError) as ei:
        mgr.propose(mgr.policy_sha256, [])
    assert ei.value.code == "bad_request"
    mgr.close()


def test_T10_unknown_profile_server_tool_not_in_lock(env, mgr):
    before = env.policy.read_bytes()
    _prop_err(mgr, [mk.allow_tool("nope", "x.b")], "not_found")
    _prop_err(mgr, [mk.allow_tool("p2", "zz.b")], "not_found")
    _prop_err(mgr, [mk.remove_server("zz")], "not_found")
    for ops in ([mk.allow_tool("p2", "x.nolock")], [mk.allow_tool("p2", "y.d")]):
        with pytest.raises(manage.ManageError) as ei:
            mgr.propose(mgr.policy_sha256, ops)
        assert ei.value.reason == "not_in_lock" and ei.value.code in ("not_found", "bad_request")
    assert env.policy.read_bytes() == before, "a profile is never created"
    assert mk.proposal_files(env) == []


RS_POLICY = """[gateway]
owner = "o@example.org"
state_dir = "state"

# comment above s (owned by s)
[servers.s]   # header comment of s
command = ["true"]   # trailing comment of s

# comment above t (belongs to t)
[servers.t]
command = ["true"]

[profiles.p]
allow = ["s.a", "t.a", "s.b"]
allow_resources = ["s.file:///a", "*.file:///z", "t.file:///q"]
allow_prompts = ["s.*", "t.p"]

[profiles.q]
allow = ["t.a"]
"""


def test_T10_remove_server_cleans_patterns_comments_and_keeps_neighbours(tmp_path, monkeypatch):
    env = mk.make_env(tmp_path, monkeypatch, RS_POLICY, lock=mk.lock_bytes({"s": ["a", "b"], "t": ["a"]}))
    lock_before = (env.pol_dir / "mcp.lock.json").read_bytes()
    mgr = mk.open_mgr(env)
    prop, res = mk.do(mgr, [mk.remove_server("s")])
    new_text = env.policy.read_bytes().decode()
    new = tomllib.loads(new_text)
    assert "s" not in new["servers"] and "t" in new["servers"]
    assert new["profiles"]["p"]["allow"] == ["t.a"]
    assert new["profiles"]["p"]["allow_resources"] == ["*.file:///z", "t.file:///q"]
    assert new["profiles"]["p"]["allow_prompts"] == ["t.p"]
    assert new["profiles"]["q"]["allow"] == ["t.a"]
    for prof in new["profiles"].values():                        # nothing with the prefix s. is left
        for key in ("allow", "allow_resources", "allow_prompts"):
            assert not any(e.startswith("s.") for e in prof.get(key, []))
    assert "# comment above t (belongs to t)\n[servers.t]" in new_text, "the neighbour's comment stays"
    assert "comment above s" not in new_text and "header comment" not in new_text
    kinds = {n["kind"] for n in prop.notes}
    assert {"comments_removed", "pattern_remains", "pattern_removed"} <= kinds
    dumped = json.dumps([n for n in prop.notes if n["kind"] == "comments_removed"])
    for frag in ("comment above s", "header comment of s", "trailing comment of s"):
        assert frag in dumped, f"removed comments are listed verbatim: {frag}"
    assert "comment above t" not in dumped
    assert "*.file:///z" in json.dumps([n for n in prop.notes if n["kind"] == "pattern_remains"])
    assert prop.unrated is True
    assert (env.pol_dir / "mcp.lock.json").read_bytes() == lock_before, "the lock entry stays"
    got = {(c["kind"], c["path"], c["severity"]) for c in prop.changes}
    assert got == {("server_removed", "servers.s", "narrowing"), ("profile_tool_removed", "profiles.p.allow", "narrowing"),
                   ("profile_resource_removed", "profiles.p.allow_resources", "narrowing"),
                   ("profile_prompt_removed", "profiles.p.allow_prompts", "narrowing")}
    mgr.close()


def test_T10_repo_gateway_toml_remove_server_weather(tmp_path, monkeypatch):
    """3.3 and T-10 with the repo's gateway.toml: lines 53 to 57 go, the separator in line 58 stays."""
    raw = (ROOT / "gateway.toml").read_bytes()
    lines = raw.decode().splitlines(keepends=True)
    assert lines[52].startswith("[servers.weather]") and lines[57].startswith("# ---------- profiles")
    env = mk.make_env(tmp_path, monkeypatch, raw, lock=(ROOT / "mcp.lock.json").read_bytes())
    mgr = mk.open_mgr(env)
    prop, _ = mk.do(mgr, [mk.remove_server("weather")])
    expect = lines[:52] + lines[57:]
    idx = next(i for i, ln in enumerate(expect) if ln.startswith("allow = [") and "weather.get_forecast" in ln)
    assert expect[idx].rstrip("\n").endswith('"files.read_file", "weather.get_forecast"]')
    expect[idx] = expect[idx].replace(', "weather.get_forecast"]', "]")
    assert env.policy.read_bytes().decode() == "".join(expect)
    assert prop.unrated is True
    assert "installed from a marketplace" in json.dumps([n for n in prop.notes if n["kind"] == "comments_removed"])
    assert "# ---------- profiles: one per task ----------" in env.text
    mgr.close()


def test_T10_oracle_checks_the_spelling_for_add_egress():
    old = {"gateway": {"egress_allow": ["Example.com"]}}
    assert manage_oracle.expected(old, [mk.add_egress("b.example")]) == {
        ("egress_allow_added", "gateway.egress_allow", "widening")}


# ------------------------------------------------------------------------------------------ T-39 package rule and E
def test_T39_package_rule(env, mgr):
    _prop_err(mgr, [mk.allow_tool("p1", "y.e"), mk.remove_server("y")], "bad_request", "conflict")
    p = mk.propose(mgr, [mk.add_egress("b.example"), mk.allow_tool("p2", "x.b"), mk.disallow_tool("p1", "x.a"),
                         mk.remove_server("y")])
    assert {c["kind"] for c in p.changes} >= {"egress_allow_added", "profile_tool_added", "profile_tool_removed",
                                              "server_removed"}


def test_T39_E_for_each_operation():
    raw = {"gateway": {"egress_allow": ["a.example"]}, "servers": {"s": {"command": ["true"]}},
           "profiles": {"p": {"allow": ["s.a"]}}}
    E = manage_oracle.expected
    assert E(raw, [mk.add_egress("b.example")]) == {("egress_allow_added", "gateway.egress_allow", "widening")}
    assert E(raw, [mk.remove_egress("a.example")]) == {("egress_allow_removed", "gateway.egress_allow", "narrowing")}
    assert E(raw, [mk.allow_tool("p", "s.b")]) == {("profile_tool_added", "profiles.p.allow", "widening")}
    assert E(raw, [mk.disallow_tool("p", "s.a")]) == {("profile_tool_removed", "profiles.p.allow", "narrowing")}
    union = E(raw, [mk.add_egress("b.example"), mk.disallow_tool("p", "s.a")])
    assert union == {("egress_allow_added", "gateway.egress_allow", "widening"),
                     ("profile_tool_removed", "profiles.p.allow", "narrowing")}


def test_T39_E_remove_server_depends_on_the_old_raw_state():
    raw = {"servers": {"s": {"command": ["true"]}, "u": {"command": ["true"]}},
           "profiles": {"A": {"allow": ["s.a", "u.a"]}, "B": {"allow": ["u.a"]},
                        "C": {"allow": ["u.b"], "allow_resources": ["s.file:///x"], "allow_prompts": ["s.p"]}}}
    exp = manage_oracle.expected(raw, [mk.remove_server("s")])
    assert exp == {("server_removed", "servers.s", "narrowing"), ("profile_tool_removed", "profiles.A.allow", "narrowing"),
                   ("profile_resource_removed", "profiles.C.allow_resources", "narrowing"),
                   ("profile_prompt_removed", "profiles.C.allow_prompts", "narrowing")}
    assert not any("profiles.B" in p for _, p, _ in exp), "profile B has no s.* entry"


def test_T39_E_ten_entries_in_one_profile_are_one_element():
    raw = {"servers": {"s": {"command": ["true"]}}, "profiles": {"A": {"allow": [f"s.t{i}" for i in range(10)]}}}
    exp = manage_oracle.expected(raw, [mk.remove_server("s")])
    assert exp == {("server_removed", "servers.s", "narrowing"), ("profile_tool_removed", "profiles.A.allow", "narrowing")}


def test_T39_E_matches_the_real_diff_of_a_proposal(tmp_path, monkeypatch):
    env = mk.make_env(tmp_path, monkeypatch, RS_POLICY, lock=mk.lock_bytes({"s": ["a", "b"], "t": ["a"]}))
    mgr = mk.open_mgr(env)
    ops = [mk.remove_server("s")]
    p = mk.propose(mgr, ops)
    assert {(c["kind"], c["path"], c["severity"]) for c in p.changes} == manage_oracle.expected(tomllib.loads(env.text), ops)
    mgr.close()


# ------------------------------------------------------------------------------------------ T-37 remove_egress etc.
def _policy_with(gw_line: str, allow_line: str) -> str:
    return mk.BASE.replace('egress_allow = ["a.example"]', gw_line).replace('allow = ["x.a", "y.b"]', allow_line)


def test_T37_remove_egress_ignores_case_and_removes_all_duplicates(tmp_path, monkeypatch):
    env = mk.make_env(tmp_path, monkeypatch, _policy_with('egress_allow = ["a.example", "b.example", "B.example", "b.example"]',
                                                          'allow = ["x.a", "y.b"]'))
    mgr = mk.open_mgr(env)
    mk.do(mgr, [mk.remove_egress("B.EXAMPLE")])
    assert 'egress_allow = ["a.example"]' in env.text
    assert tomllib.loads(env.text)["gateway"]["egress_allow"] == ["a.example"]
    mgr.close()


def test_T37_remove_egress_mixed_case_in_file(tmp_path, monkeypatch):
    env = mk.make_env(tmp_path, monkeypatch, _policy_with('egress_allow = ["a.example", "Example.COM"]', 'allow = ["x.a"]'))
    mgr = mk.open_mgr(env)
    mk.do(mgr, [mk.remove_egress("example.com")])
    assert tomllib.loads(env.text)["gateway"]["egress_allow"] == ["a.example"]
    mgr.close()


def test_T37_disallow_tool_compares_exactly_and_via_the_read_value(tmp_path, monkeypatch):
    env = mk.make_env(tmp_path, monkeypatch, _policy_with('egress_allow = ["a.example"]', 'allow = ["x.\\u0061", "x.b", "x.b"]'))
    mgr = mk.open_mgr(env)
    _prop_err(mgr, [mk.disallow_tool("p1", "x.A")], "bad_request", "no_effect")      # tool names: exact
    mk.do(mgr, [mk.disallow_tool("p1", "x.a")])                                      # found through the read value
    assert tomllib.loads(env.text)["profiles"]["p1"]["allow"] == ["x.b", "x.b"]
    mk.do(mgr, [mk.disallow_tool("p1", "x.b")])                                      # all duplicates
    assert tomllib.loads(env.text)["profiles"]["p1"]["allow"] == []
    mgr.close()


def test_T37_remove_egress_entry_with_an_escape_sequence(tmp_path, monkeypatch):
    env = mk.make_env(tmp_path, monkeypatch, _policy_with('egress_allow = ["a.example", "b.\\u0065xample"]', 'allow = ["x.a"]'))
    mgr = mk.open_mgr(env)
    mk.do(mgr, [mk.remove_egress("b.example")])
    assert tomllib.loads(env.text)["gateway"]["egress_allow"] == ["a.example"]
    mgr.close()
