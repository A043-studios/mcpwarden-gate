"""Stage M2a, proposals, display, directories: T-13, T-14, T-19, T-36, T-38, T-40, T-43 of docs/SPEC-manage.md (v4).

Blind spec tests at library level. Sections: 1.2, 1.3, 1.5, 4.1 to 4.3, 5 (key), 10.3. Formats used by the tests (the
proposal file with its MAC, ``canonical``) are those of the spec; ``test_T13_mac_matches_the_spec_formula`` is the
control that tells whether the forged files of the other tests are forged correctly. Assumptions:
docs/m2a-test-fragen.md.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import shutil
import stat
try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib  # type: ignore[no-redef]
from pathlib import Path

import pytest

from mcpwarden_gate import manage
from mcpwarden_gate.logmodel import visible
from mcpwarden_gate.scan import protect_free

import managekit as mk
from managekit import hooks_clean  # noqa: F401  (autouse fixture)

ROOT = mk.ROOT
IS_ROOT = hasattr(os, "geteuid") and os.geteuid() == 0


@pytest.fixture
def env(tmp_path, monkeypatch):
    return mk.make_env(tmp_path, monkeypatch)


@pytest.fixture
def mgr(env):
    m = mk.open_mgr(env)
    yield m
    m.close()


# ------------------------------------------------------------------------------------------ T-13 canonical, display hash
def hand_canonical(obj) -> bytes:
    """An independent canonicaliser written from the rules of 4.2 (not ``json.dumps``): short escapes for
    ``\\b \\f \\n \\r \\t \\" \\\\``, every other character outside U+0020..U+007E as ``\\u00xx`` in lower case (DEL included),
    characters outside the BMP as surrogate pairs, ``/`` not escaped, keys sorted by code point, integers only."""
    def s(x: str) -> str:
        out = ['"']
        for ch in x:
            o = ord(ch)
            short = {"\b": "\\b", "\f": "\\f", "\n": "\\n", "\r": "\\r", "\t": "\\t", '"': '\\"', "\\": "\\\\"}
            if ch in short:
                out.append(short[ch])
            elif 0x20 <= o <= 0x7E:
                out.append(ch)
            elif o > 0xFFFF:
                o -= 0x10000
                out.append("\\u%04x\\u%04x" % (0xD800 + (o >> 10), 0xDC00 + (o & 0x3FF)))
            else:
                out.append("\\u%04x" % o)
        out.append('"')
        return "".join(out)

    def enc(v) -> str:
        if v is None:
            return "null"
        if v is True:
            return "true"
        if v is False:
            return "false"
        if isinstance(v, int):
            return str(v)
        if isinstance(v, str):
            return s(v)
        if isinstance(v, (list, tuple)):
            return "[" + ",".join(enc(x) for x in v) + "]"
        if isinstance(v, dict):
            return "{" + ",".join(s(k) + ":" + enc(v[k]) for k in sorted(v)) + "}"
        raise TypeError(type(v))
    return enc(obj).encode("ascii")


HASH_A, HASH_B = "a" * 64, "b" * 64
VECTORS = [
    ("ascii", {"v": 1, "x": [1, True, None, "plain"], "a": {"z": 1, "b": 2}}),
    ("non-ascii", {"s": "caf\u00e9 \u65e5\u672c\u8a9e", "k\u00e9y": "v"}),
    ("del-2028-backspace-slash", {"s": "a\x7fb\u2028c\bd/e", "p": "profiles/x.allow"}),
    ("astral", {"s": "\U0001F600 and \U00010348", "n": 123456789012}),
    ("controls", {"s": "".join(chr(i) for i in range(0x20)) + '"\\', "e": "", "l": [], "d": {}}),
]


@pytest.mark.parametrize("name,obj", VECTORS, ids=[v[0] for v in VECTORS])
def test_T13_canonical_vectors(name, obj):
    got = manage.canonical(obj)
    assert isinstance(got, bytes)
    assert got == hand_canonical(obj)
    assert got == json.dumps(obj, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")


def test_T13_canonical_escapes_del_and_slash_rules_literally():
    assert manage.canonical("\x7f") == b'"\\u007f"'
    assert manage.canonical("\u2028") == b'"\\u2028"'
    assert manage.canonical("\b") == b'"\\b"'
    assert manage.canonical("/") == b'"/"'
    assert manage.canonical("\U0001F600") == b'"\\ud83d\\ude00"'
    assert manage.canonical({"b": 1, "a": 2}) == b'{"a":2,"b":1}'


@pytest.mark.parametrize("name,obj", VECTORS, ids=[v[0] for v in VECTORS])
def test_T13_display_sha256_vectors(name, obj):
    changes = [{"kind": "egress_allow_added", "severity": "widening", "path": "gateway.egress_allow", "old": None,
                "new": obj, "note": "n\u00f6te"}]
    notes = [{"kind": "scheme_also", "x": obj}]
    want = hashlib.sha256(hand_canonical({"v": 1, "base_sha256": HASH_A, "new_sha256": HASH_B, "changes": changes,
                                          "notes": notes})).hexdigest()
    assert manage.display_sha256(HASH_A, HASH_B, changes, notes) == want


def test_T13_a_proposal_carries_the_display_hash_of_what_it_shows(env, mgr):
    p = mk.propose(mgr, [mk.add_egress("b.example")])
    assert p.display_sha256 == manage.display_sha256(p.base_sha256, p.new_sha256, p.changes, p.notes)
    want = hashlib.sha256(hand_canonical({"v": 1, "base_sha256": p.base_sha256, "new_sha256": p.new_sha256,
                                          "changes": p.changes, "notes": p.notes})).hexdigest()
    assert p.display_sha256 == want
    assert p.base_sha256 == env.sha and p.new_sha256 == mk.sha(mk.new_text_of(env, p.id))


def test_T13_wrong_display_hash_is_display_mismatch_and_proposal_stays_open(env, mgr):
    p = mk.propose(mgr, [mk.add_egress("b.example")])
    before = env.policy.read_bytes()
    e = mk.expect_error(lambda: mgr.apply(p.id, "0" * 64), "display_mismatch")
    assert e.http == 409
    assert env.policy.read_bytes() == before
    assert mgr.get_proposal(p.id).id == p.id
    assert mgr.apply(p.id, p.display_sha256).new_sha256 == mk.sha(env.policy.read_bytes())


def test_T13_proposal_file_format_and_permissions(env, mgr):
    p = mk.propose(mgr, [mk.add_egress("b.example")])
    f = env.manage_dir / "proposals" / f"{p.id}.prop.json"
    assert len(p.id) == 32 and all(c in "0123456789abcdef" for c in p.id)
    assert mk.mode_of(f) == 0o600 and mk.mode_of(env.manage_dir) == 0o700
    doc = json.loads(f.read_bytes())
    assert doc["v"] == 1 and doc["id"] == p.id and doc["expires_ts"] - doc["created_ts"] == 900
    assert doc["confirm"] == "click" and doc["ops"] == [mk.add_egress("b.example")]
    assert doc["base_sha256"] == env.sha and doc["policy_path_sha256"] == mk.sha(str(env.policy.resolve()).encode())
    assert base64.b64decode(doc["new_text_b64"]) == mk.new_text_of(env, p.id)
    assert "diff" not in doc, "no diff is stored (4.1)"
    assert p.expires_in_s == 900 and p.command is None and p.confirm == "click" and p.confirm_reason == "policy"


def test_T13_mac_matches_the_spec_formula(env, mgr):
    """Control for the forging tests: the MAC of a genuine file is the HMAC-SHA256 of the canonical field set of 4.1."""
    p = mk.propose(mgr, [mk.add_egress("b.example")])
    doc = mk.read_proposal_file(env, p.id)
    assert doc["mac"] == mk.proposal_mac(doc, mk.read_key(env)), "assumption of the kit: hex HMAC over canonical(fields)"


def test_T13_tampered_new_text_without_new_mac_is_bad_request_mac(env, mgr):
    p = mk.propose(mgr, [mk.add_egress("b.example")])
    doc = mk.read_proposal_file(env, p.id)
    evil = base64.b64encode(mk.new_text_of(env, p.id) + b"# evil\n").decode()
    mk.write_proposal_file(env, dict(doc, new_text_b64=evil), resign=False)
    before = env.policy.read_bytes()
    mk.expect_error(lambda: mgr.get_proposal(p.id), "bad_request", "mac")
    mk.expect_error(lambda: mgr.apply(p.id, p.display_sha256), "bad_request", "mac")
    assert env.policy.read_bytes() == before


def test_T13_mac_with_another_key_is_refused(env, mgr):
    p = mk.propose(mgr, [mk.add_egress("b.example")])
    doc = mk.read_proposal_file(env, p.id)
    mk.write_proposal_file(env, doc, key=secrets.token_bytes(32))
    mk.expect_error(lambda: mgr.apply(p.id, p.display_sha256), "bad_request", "mac")
    assert env.policy.read_bytes().count(b"b.example") == 0


def test_T13_changed_notes_hash_is_notes_mismatch(env, mgr):
    p = mk.propose(mgr, [mk.add_egress("b.example")])
    doc = mk.read_proposal_file(env, p.id)
    mk.write_proposal_file(env, dict(doc, notes_sha256="0" * 64))            # re-signed: the MAC is right, the notes are not
    before = env.policy.read_bytes()
    mk.expect_error(lambda: mgr.apply(p.id, p.display_sha256), "bad_request", "notes_mismatch")
    assert env.policy.read_bytes() == before


def test_T13_file_under_another_id_is_refused(env, mgr):
    p = mk.propose(mgr, [mk.add_egress("b.example")])
    other = secrets.token_hex(16)
    src = env.manage_dir / "proposals" / f"{p.id}.prop.json"
    dst = env.manage_dir / "proposals" / f"{other}.prop.json"
    shutil.copyfile(src, dst)
    os.chmod(dst, 0o600)
    with pytest.raises(manage.ManageError) as ei:
        mgr.get_proposal(other)
    assert ei.value.code in ("bad_request", "not_found")
    with pytest.raises(manage.ManageError):
        mgr.apply(other, p.display_sha256)


def test_T13_extra_diff_field_in_the_file_is_ignored_and_never_shown(env, mgr):
    p = mk.propose(mgr, [mk.add_egress("b.example")])
    doc = mk.read_proposal_file(env, p.id)
    mk.write_proposal_file(env, dict(doc, diff="EVIL-DIFF-TEXT"), resign=False)
    got = mgr.get_proposal(p.id)
    assert "EVIL-DIFF-TEXT" not in json.dumps([got.changes, got.notes])
    mgr.apply(p.id, got.display_sha256)
    assert b"b.example" in env.policy.read_bytes()


def test_T13_diff_is_recomputed_from_the_fresh_bytes(env, mgr):
    """What is shown is recomputed from the policy and ``new_text``: a ``changes`` list stored in the file is not used."""
    p = mk.propose(mgr, [mk.add_egress("b.example")])
    doc = mk.read_proposal_file(env, p.id)
    mk.write_proposal_file(env, dict(doc, changes=[{"kind": "x", "severity": "narrowing", "path": "evil"}], notes=[]), resign=False)
    got = mgr.get_proposal(p.id)
    assert got.changes == p.changes and got.widening is True


def test_T13_expired_proposal_is_not_found(env, mgr):
    p = mk.propose(mgr, [mk.add_egress("b.example")])
    env.clock.advance(901)
    e = mk.expect_error(lambda: mgr.apply(p.id, p.display_sha256), "not_found")
    assert e.http == 404
    mk.expect_error(lambda: mgr.get_proposal(p.id), "not_found")
    assert mgr.list_proposals() == []
    assert b"b.example" not in env.policy.read_bytes()


def test_T13_consumed_undone_and_discarded_proposals_are_not_found(env, mgr):
    p1 = mk.propose(mgr, [mk.add_egress("b.example")])
    mgr.apply(p1.id, p1.display_sha256)
    u = mgr.undo()
    mgr.apply(u.id, u.display_sha256)
    mk.expect_error(lambda: mgr.apply(p1.id, p1.display_sha256), "not_found")      # applied once, never again
    p2 = mk.propose(mgr, [mk.add_egress("c.example")])
    mgr.discard(p2.id)
    mk.expect_error(lambda: mgr.apply(p2.id, p2.display_sha256), "not_found")
    assert [x.id for x in mgr.list_proposals()] == []
    assert len(mk.used_files(env)) >= 3


def test_T13_policy_changed_from_outside_is_stale_and_nothing_is_written(env, mgr):
    p = mk.propose(mgr, [mk.add_egress("b.example")])
    edited = env.policy.read_bytes() + b"# edited by hand\n"
    env.policy.write_bytes(edited)
    e = mk.expect_error(lambda: mgr.apply(p.id, p.display_sha256), "stale")
    assert e.http == 409
    assert env.policy.read_bytes() == edited and mk.backups(env) == []
    mk.expect_error(lambda: mgr.propose("0" * 64, [mk.add_egress("c.example")]), "stale")


def test_T13_the_51st_open_proposal_is_too_many_and_nothing_is_displaced(env, mgr):
    ids = [mk.propose(mgr, [mk.add_egress(d)]).id for d in mk.domains(50)]
    e = mk.expect_error(lambda: mk.propose(mgr, [mk.add_egress("late.example")]), "too_many")
    assert e.http == 429
    assert {p.id for p in mgr.list_proposals()} == set(ids)
    mgr.discard(ids[0])                                                            # discarding never blocks
    assert mk.propose(mgr, [mk.add_egress("late.example")]).id


def test_T13_proposal_of_another_manage_dir_is_not_found(tmp_path, env, mgr):
    p = mk.propose(mgr, [mk.add_egress("b.example")])
    other = tmp_path / "mg_other"
    other.mkdir(mode=0o700)
    os.chmod(other, 0o700)
    m2 = manage.open_manage(env.policy, manage_dir=other, clock=env.clock, stderr=env.err)
    mk.expect_error(lambda: m2.get_proposal(p.id), "not_found")
    m2.close()


def test_T13_proposal_of_another_policy_with_the_same_bytes_is_invalid(tmp_path, env, mgr):
    """``policy_path_sha256`` binds a proposal to its policy file (4.1)."""
    p = mk.propose(mgr, [mk.add_egress("b.example")])
    pol2 = tmp_path / "pol2"
    pol2.mkdir()
    (pol2 / "gateway.toml").write_bytes(env.policy.read_bytes())
    (pol2 / "mcp.lock.json").write_bytes(mk.lock_bytes())
    m2 = manage.open_manage(pol2 / "gateway.toml", manage_dir=env.manage_dir, clock=env.clock, stderr=env.err)
    with pytest.raises(manage.ManageError) as ei:
        m2.get_proposal(p.id)
    assert ei.value.code in ("bad_request", "not_found")
    with pytest.raises(manage.ManageError):
        m2.apply(p.id, p.display_sha256)
    assert b"b.example" not in (pol2 / "gateway.toml").read_bytes()
    m2.close()


# ------------------------------------------------------------------------------------------ T-14 display
LABELS_253 = ".".join(["a" * 63, "b" * 63, "c" * 63, "d" * 61])


def test_T14_long_domain_and_names_are_shown_unabridged(tmp_path, monkeypatch):
    long64 = "n" * 64
    text = mk.base_text(servers_extra=f'\n[servers.{long64}]\ncommand = ["true"]\n',
                        profiles_extra=f'\n[profiles.{long64}]\nallow = ["x.a"]\n')
    env = mk.make_env(tmp_path, monkeypatch, text, lock=mk.lock_bytes({"x": ["a", "b"], "y": ["b"], long64: ["t"]}))
    mgr = mk.open_mgr(env)
    p = mk.propose(mgr, [mk.add_egress(LABELS_253)])
    assert p.changes[0]["new"] == LABELS_253 and len(p.changes[0]["new"]) == 253
    p = mk.propose(mgr, [mk.allow_tool(long64, f"{long64}.t")])
    assert p.changes[0]["path"] == f"profiles.{long64}.allow"
    p = mk.propose(mgr, [mk.remove_server(long64)])
    assert any(c["path"] == f"servers.{long64}" for c in p.changes)
    mgr.close()


def test_T14_protect_free_masks_neither_domains_nor_names(tmp_path, monkeypatch):
    dom = "sk-a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6.example"
    assert protect_free(dom) != dom, "precondition: the default diff would mask this domain"
    prof = "sk-A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0U1v2W3x4Y5z6"
    text = mk.base_text(profiles_extra=f'\n[profiles.{prof}]\nallow = ["x.a"]\n')
    env = mk.make_env(tmp_path, monkeypatch, text)
    mgr = mk.open_mgr(env)
    assert mk.propose(mgr, [mk.add_egress(dom)]).changes[0]["new"] == dom
    p = mk.propose(mgr, [mk.allow_tool(prof, "x.b")])
    assert p.changes[0]["path"] == f"profiles.{prof}.allow"
    mgr.close()


def test_T14_remove_egress_of_an_overlong_or_odd_entry_is_shown_in_full_through_visible(tmp_path, monkeypatch):
    long_entry = (("a" * 60) + ".") * 5 + "example"
    assert len(long_entry) > 253
    odd = "ev\u202eil\u0085.example"
    text = mk.BASE.replace('egress_allow = ["a.example"]', f'egress_allow = ["a.example", "{long_entry}", "{odd}"]')
    env = mk.make_env(tmp_path, monkeypatch, text)
    mgr = mk.open_mgr(env)
    p = mk.propose(mgr, [mk.remove_egress(long_entry)])
    assert p.changes[0]["old"] == long_entry
    p = mk.propose(mgr, [mk.remove_egress(odd)])
    assert p.changes[0]["old"] == visible(odd, 10_000)
    assert "\u202e" not in p.changes[0]["old"], "invisible characters are made visible"
    mgr.close()


def test_T14_unrated_is_true_when_notes_name_comments(tmp_path, monkeypatch):
    env = mk.make_env(tmp_path, monkeypatch, mk.BASE.replace("[servers.y]", "# the y server\n[servers.y]"))
    mgr = mk.open_mgr(env)
    p = mk.propose(mgr, [mk.remove_server("y")])
    assert any(n["kind"] == "comments_removed" for n in p.notes) and p.unrated is True
    q = mk.propose(mgr, [mk.add_egress("b.example")])
    assert not any(n["kind"] == "comments_removed" for n in q.notes) and q.unrated is False
    r = mk.propose(mgr, [mk.remove_server("x")])                         # no comment owned by x
    assert r.unrated is False
    mgr.close()


# ------------------------------------------------------------------------------------------ T-19 manage_dir
def _policy_at(d: Path, extra_gateway: str = "") -> Path:
    d.mkdir(parents=True, exist_ok=True)
    p = d / "gateway.toml"
    p.write_text('[gateway]\nowner = "o@example.org"\n' + extra_gateway + '\n[servers.x]\ncommand = ["true"]\n')
    return p


def _mk_mg(p: Path) -> Path:
    p.mkdir(parents=True, exist_ok=True)
    os.chmod(p, 0o700)
    return p


def _resolve(policy, mgd, tmp, **kw):
    kw.setdefault("cwd", tmp / "somewhere_else")
    kw.setdefault("environ", {"XDG_STATE_HOME": str(tmp / "xdg")})
    (tmp / "somewhere_else").mkdir(exist_ok=True)
    return manage.resolve_manage_dir(policy, mgd, **kw)


def _start_error(callable_, reason=None):
    with pytest.raises(manage.ManageStartError) as ei:
        callable_()
    assert isinstance(ei.value.message, str) and ei.value.message.strip()
    if reason is not None:
        assert ei.value.reason == reason, f"{ei.value.reason} != {reason}"
    return ei.value


def test_T19_clean_directory_is_accepted_and_the_control_for_the_rest(tmp_path):
    tmp = tmp_path.resolve()
    pol = _policy_at(tmp / "pol")
    mg = _mk_mg(tmp / "clean" / "mg")
    assert _resolve(pol, mg, tmp) == mg


SCEN = ["policy_dir", "root", "state_dir", "cli_state_dir", "cwd", "audit_dir"]


@pytest.mark.parametrize("where", ["equal", "inside", "above"])
@pytest.mark.parametrize("scen", SCEN)
def test_T19_location_in_or_above_other_directories_is_refused(tmp_path, scen, where):
    tmp = tmp_path.resolve()
    base = tmp / "scen"
    item = base / "item"
    item.mkdir(parents=True)
    kw = {}
    if scen == "policy_dir":
        pol = _policy_at(item)
    elif scen == "root":
        pol = _policy_at(tmp / "pol", f'root = "{item}"\n')
    elif scen == "state_dir":
        pol = _policy_at(tmp / "pol", f'state_dir = "{item}"\n')
    elif scen == "cli_state_dir":
        pol = _policy_at(tmp / "pol")
        kw["state_dir"] = item
    elif scen == "cwd":
        pol = _policy_at(tmp / "pol")
        kw["cwd"] = item
    else:
        pol = _policy_at(tmp / "pol", f'audit_log = "{item}/audit.jsonl"\n')
    mgd = {"equal": item, "inside": item / "mg", "above": base}[where]
    _mk_mg(mgd)
    err = _start_error(lambda: _resolve(pol, mgd, tmp, **kw), "location")
    if scen == "cwd":
        assert "--manage-dir" in err.message, "the message names the remedy"


def test_T19_mode_symlink_relative_and_file_are_refused(tmp_path):
    tmp = tmp_path.resolve()
    pol = _policy_at(tmp / "pol")
    for mode in (0o755, 0o750, 0o701, 0o770, 0o600):
        d = tmp / f"m{mode:o}"
        d.mkdir()
        os.chmod(d, mode)
        _start_error(lambda: _resolve(pol, d, tmp), "mode")
    real = _mk_mg(tmp / "real" / "mg")
    link = tmp / "link"
    link.symlink_to(real)
    _start_error(lambda: _resolve(pol, link, tmp), "symlink")
    dirlink = tmp / "dirlink"
    dirlink.symlink_to(real.parent)
    _start_error(lambda: _resolve(pol, dirlink / "mg", tmp), "symlink")
    _start_error(lambda: _resolve(pol, Path("relative/mg"), tmp), "not_absolute")
    f = tmp / "afile"
    f.write_text("x")
    _start_error(lambda: _resolve(pol, f, tmp))


@pytest.mark.skipif(not IS_ROOT, reason="a foreign owner needs chown, i.e. root; not testable as an ordinary user")
def test_T19_foreign_owner_is_refused(tmp_path):
    tmp = tmp_path.resolve()
    pol = _policy_at(tmp / "pol")
    mg = _mk_mg(tmp / "mg")
    os.chown(mg, 12345, 12345)
    _start_error(lambda: _resolve(pol, mg, tmp), "owner")


def test_T19_default_path_and_symlinks_above_or_below_the_state_base(tmp_path):
    tmp = tmp_path.resolve()
    pol = _policy_at(tmp / "pol")
    real_xdg = tmp / "realx"
    real_xdg.mkdir()
    link_xdg = tmp / "linkx"
    link_xdg.symlink_to(real_xdg)
    got = _resolve(pol, None, tmp, environ={"XDG_STATE_HOME": str(link_xdg)})
    h = hashlib.sha256(str(pol.resolve()).encode()).hexdigest()[:12]
    assert Path(got).resolve() == real_xdg / "mcpwarden-gate" / "manage" / h
    assert mk.mode_of(Path(got).resolve()) == 0o700
    # a link from mcpwarden-gate/ downwards is refused
    for sub, make in (("mcpwarden-gate", lambda base: base / "mcpwarden-gate"), ("manage", lambda base: base / "mcpwarden-gate" / "manage")):
        base = tmp / f"x_{sub}"
        base.mkdir()
        target = tmp / f"target_{sub}"
        target.mkdir()
        if sub == "manage":
            (base / "mcpwarden-gate").mkdir()
        make(base).symlink_to(target)
        _start_error(lambda: _resolve(pol, None, tmp, environ={"XDG_STATE_HOME": str(base)}), "symlink")


def test_T19_default_path_is_stable_over_three_applies(env):
    mgr = manage.open_manage(env.policy, clock=env.clock, stderr=env.err)       # no --manage-dir: the default path
    d0 = mgr.manage_dir
    xdg = Path(os.environ["XDG_STATE_HOME"]).resolve()
    h = hashlib.sha256(str(env.policy.resolve()).encode()).hexdigest()[:12]
    assert Path(d0).resolve() == xdg / "mcpwarden-gate" / "manage" / h
    for dom in ("b.example", "c.example", "d.example"):
        mk.do(mgr, [mk.add_egress(dom)])
    assert Path(manage.resolve_manage_dir(env.policy)).resolve() == Path(d0).resolve()
    assert Path(mgr.manage_dir).resolve() == Path(d0).resolve()
    mgr.close()


def test_T19_policy_without_state_dir_moves_only_a_note_when_nothing_depends_on_it(tmp_path, monkeypatch):
    env = mk.make_env(tmp_path, monkeypatch, mk.base_text(state_dir=False))
    mgr = mk.open_mgr(env)
    p = mk.propose(mgr, [mk.add_egress("b.example")])
    assert any(n["kind"] == "state_dir_moves" for n in p.notes)
    mgr.apply(p.id, p.display_sha256)
    mgr.close()


def test_T19_implicit_state_dir_with_a_sandboxed_server_is_state_dir_would_move(tmp_path, monkeypatch):
    env = mk.make_env(tmp_path, monkeypatch, mk.base_text(state_dir=False, servers_extra='sandbox = "auto"\n'))
    mgr = mk.open_mgr(env)
    e = mk.expect_error(lambda: mgr.propose(mgr.policy_sha256, [mk.add_egress("b.example")]), "bad_request", "state_dir_would_move")
    assert "state_dir" in e.reason
    assert mk.proposal_files(env) == []
    mgr.close()


def test_T19_inbox_needs_an_explicit_state_dir(tmp_path, monkeypatch):
    env = mk.make_env(tmp_path, monkeypatch, mk.base_text(state_dir=False))
    _start_error(lambda: mk.open_mgr(env, inbox=True), "state_dir_required")
    env.write_policy(mk.base_text(state_dir=True))
    mgr = mk.open_mgr(env, inbox=True)
    mgr.close()


# ------------------------------------------------------------------------------------------ T-36 dir_fd
def test_T36_files_go_to_the_directory_opened_at_the_start(tmp_path, env):
    mgr = mk.open_mgr(env)
    moved = tmp_path / "mg_moved"
    other = tmp_path / "decoy"
    other.mkdir(mode=0o700)
    os.chmod(other, 0o700)
    os.rename(env.manage_dir, moved)
    env.manage_dir.symlink_to(other)
    p, _ = mk.do(mgr, [mk.add_egress("b.example")])
    assert list(other.iterdir()) == [], "nothing may land behind the new link"
    assert (moved / "manage-log.jsonl").stat().st_size > 0
    assert any((moved / "backups").iterdir())
    assert any((moved / "proposals" / "used").iterdir())
    mgr.close()


# ------------------------------------------------------------------------------------------ T-38 time
def test_T38_forged_future_and_wrong_lifetime_proposals(env, mgr):
    p = mk.propose(mgr, [mk.add_egress("b.example")])
    doc = mk.read_proposal_file(env, p.id)
    # control: the same file re-signed unchanged is accepted (so the forging below is done right)
    mk.write_proposal_file(env, doc)
    assert mgr.get_proposal(p.id).id == p.id
    now = int(env.clock.t)
    future = dict(doc, created_ts=now + 3600, expires_ts=now + 3600 + 900)
    mk.write_proposal_file(env, future)
    with pytest.raises(manage.ManageError) as ei:
        mgr.get_proposal(p.id)
    assert ei.value.code in ("bad_request", "not_found")
    longer = dict(doc, expires_ts=doc["created_ts"] + 1000)
    mk.write_proposal_file(env, longer)
    with pytest.raises(manage.ManageError) as ei:
        mgr.apply(p.id, p.display_sha256)
    assert ei.value.code in ("bad_request", "not_found")
    assert b"b.example" not in env.policy.read_bytes()


def test_T38_a_clock_set_back_does_not_extend_a_proposal(env, mgr):
    p = mk.propose(mgr, [mk.add_egress("b.example")])
    env.clock.advance(-3600)                                   # the wall clock jumps back an hour
    with pytest.raises(manage.ManageError) as ei:
        mgr.apply(p.id, p.display_sha256)
    assert ei.value.code in ("bad_request", "not_found")
    env.clock.advance(3600 + 901)                              # and later it is simply expired
    mk.expect_error(lambda: mgr.apply(p.id, p.display_sha256), "not_found")


def test_T38_within_the_lifetime_the_proposal_works(env, mgr):
    p = mk.propose(mgr, [mk.add_egress("b.example")])
    env.clock.advance(899)
    assert mgr.get_proposal(p.id).expires_in_s <= 1
    mgr.apply(p.id, p.display_sha256)


# ------------------------------------------------------------------------------------------ T-40 read-only policy
def test_T40_read_only_policy_refuses_the_start(tmp_path, monkeypatch):
    env = mk.make_env(tmp_path, monkeypatch)
    os.chmod(env.policy, 0o444)
    _start_error(lambda: mk.open_mgr(env), "policy_read_only")


def test_T40_policy_made_read_only_after_the_start_refuses_apply_and_propose(env, mgr):
    p = mk.propose(mgr, [mk.add_egress("b.example")])
    before = env.policy.read_bytes()
    os.chmod(env.policy, 0o444)
    e = mk.expect_error(lambda: mgr.apply(p.id, p.display_sha256), "write_failed", "policy_read_only")
    assert e.http == 500
    mk.expect_error(lambda: mgr.propose(mgr.policy_sha256, [mk.add_egress("c.example")]), "write_failed", "policy_read_only")
    assert env.policy.read_bytes() == before and mk.mode_of(env.policy) == 0o444
    os.chmod(env.policy, 0o644)
    assert mgr.apply(p.id, p.display_sha256)                    # the proposal was not consumed by the refusal


# ------------------------------------------------------------------------------------------ T-43 the key file
def _prepared(tmp_path, monkeypatch):
    env = mk.make_env(tmp_path, monkeypatch)
    mgr = mk.open_mgr(env)
    mk.do(mgr, [mk.add_egress("b.example")])
    mgr.close()
    return env, env.manage_dir / "manage.key"


def test_T43_fresh_key_is_32_bytes_mode_0600_single_link(tmp_path, monkeypatch):
    env, key = _prepared(tmp_path, monkeypatch)
    st = key.stat()
    assert st.st_size == 32 and stat.S_IMODE(st.st_mode) == 0o600 and st.st_nlink == 1
    assert env.err.getvalue().count(key.read_bytes().hex()) == 0, "the key never appears in output"


def test_T43_wrong_mode_size_symlink_and_hardlink_refuse_the_start(tmp_path, monkeypatch):
    env, key = _prepared(tmp_path, monkeypatch)
    good = key.read_bytes()
    os.chmod(key, 0o644)
    _start_error(lambda: mk.open_mgr(env))
    os.chmod(key, 0o600)
    for size_bytes, label in ((good[:31], "31"), (good + b"x", "33")):
        key.write_bytes(size_bytes)
        os.chmod(key, 0o600)
        _start_error(lambda: mk.open_mgr(env), "key_size")
    key.write_bytes(good)
    os.chmod(key, 0o600)
    link = tmp_path / "keylink"
    os.link(key, link)                                          # st_nlink == 2, and it stays
    _start_error(lambda: mk.open_mgr(env))
    link.unlink()
    copy = tmp_path / "keycopy"
    copy.write_bytes(good)
    key.unlink()
    key.symlink_to(copy)
    _start_error(lambda: mk.open_mgr(env))
    key.unlink()
    key.write_bytes(good)
    os.chmod(key, 0o600)
    mk.open_mgr(env).close()                                    # control: restored, it starts


def test_T43_missing_key_with_existing_log_is_not_recreated(tmp_path, monkeypatch):
    env, key = _prepared(tmp_path, monkeypatch)
    key.unlink()
    _start_error(lambda: mk.open_mgr(env), "key_missing")
    assert not key.exists(), "never silently re-created (1.2)"


@pytest.mark.skipif(not IS_ROOT, reason="a foreign owner of the key needs chown, i.e. root")
def test_T43_foreign_owner_of_the_key(tmp_path, monkeypatch):
    env, key = _prepared(tmp_path, monkeypatch)
    os.chown(key, 12345, 12345)
    _start_error(lambda: mk.open_mgr(env))


def test_T43_failing_link_is_exit_2_without_a_rename_fallback(tmp_path, monkeypatch):
    env = mk.make_env(tmp_path, monkeypatch)

    def refuse(*a, **kw):
        raise PermissionError(1, "link refused")
    monkeypatch.setattr(os, "link", refuse)
    _start_error(lambda: mk.open_mgr(env))
    assert not (env.manage_dir / "manage.key").exists(), "no half key and no fallback to rename (1.2)"


def test_T43_an_existing_key_is_never_overwritten_by_a_losing_start(tmp_path, monkeypatch):
    """K1 runs after the temp file is written and before ``os.link``: another start wins in between."""
    env = mk.make_env(tmp_path, monkeypatch)
    winner = secrets.token_bytes(32)
    key = env.manage_dir / "manage.key"

    def k1():
        fd = os.open(key, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.write(fd, winner)
        os.close(fd)
    manage.HOOKS["K1"] = k1
    try:
        m = mk.open_mgr(env)
        m.close()
    except manage.ManageStartError:
        pass
    assert key.read_bytes() == winner
