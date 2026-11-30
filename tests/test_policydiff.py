"""`mcpwarden-gate diff ALT NEU`, written from docs/SPEC-diff-explain.md (part 1) only.

Black-box. The implementation (src/mcpwarden_gate/policydiff.py) was not read. Most tests call
`mcpwarden_gate.__main__.main(["diff", OLD, NEW, ...])` with capsys; hostile files that could hang (FIFO,
device), the determinism across hash seeds and a few traceback checks run in a subprocess
(`[sys.executable, "-m", "mcpwarden_gate", "diff", ...]` with PYTHONPATH=<repo>/src).

Assumptions (the spec leaves them open):
- the command takes the two policies as positional arguments `ALT NEU` (mandatory). The `--old/--new`
  form is tested too, but marked xfail(strict=False).
- change kinds are not named by the spec, so a change is found by its severity plus words that must occur
  somewhere in the change (path, kind, old, new, note): e.g. ("widening", "write_file", "effect").
  Only the spec's own example path `servers.fs.tools.write_file.effect` is checked literally (xfail).
- the order of the severities in `changes` is "widening, changed, narrowing" or alphabetical; both are
  accepted, within one severity the order is (path, kind).

Where the spec leaves something open the test is marked xfail(strict=False, reason="spec unclear: ...").
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import random
import re
import stat
import subprocess
import sys
import unicodedata
from pathlib import Path

import pytest

from mcpwarden_gate.__main__ import main
from mcpwarden_gate.config import Policy

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
SEVERITIES = ("widening", "changed", "narrowing")


def unclear(why: str):
    return pytest.mark.xfail(strict=False, reason="spec unclear: " + why)


# =========================================================================== harness
class Res:
    def __init__(self, rc, out, err):
        self.rc, self.out, self.err = rc, out, err

    @property
    def both(self):
        return self.out + "\n" + self.err


def run(capsys, argv) -> Res:
    capsys.readouterr()
    try:
        rc = main([str(a) for a in argv])
    except SystemExit as exc:          # argparse errors
        code = exc.code
        rc = code if isinstance(code, int) else (0 if code is None else 2)
    cap = capsys.readouterr()
    return Res(rc, cap.out, cap.err)


def sp(args, timeout=120, env_extra=None, cwd=None, stdin=None):
    env = {**os.environ, "PYTHONPATH": str(SRC)}
    env.update(env_extra or {})
    return subprocess.run([sys.executable, "-m", "mcpwarden_gate", *[str(a) for a in args]], capture_output=True,
                          timeout=timeout, env=env, cwd=cwd, input=stdin)


def sha(path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


# =========================================================================== policy writer (TOML)
def _q(s: str) -> str:
    return json.dumps(s)                      # JSON string escapes are valid TOML (only BMP characters are used)


def _val(v) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, str):
        return _q(v)
    if isinstance(v, (list, tuple)):
        return "[" + ", ".join(_val(x) for x in v) + "]"
    raise TypeError(v)


def toml(d: dict, seed=None, comments=False) -> str:
    """Policy text from a description. With ``seed`` the order of sections, of keys and of set-like lists
    is shuffled (and the case of hosts changed, a host repeated); with ``comments`` comment and blank lines
    are mixed in: the same policy, written differently."""
    rng = random.Random(seed) if seed is not None else None

    def shuffled(items):
        items = list(items)
        if rng:
            rng.shuffle(items)
        return items

    def setlike(v):
        return shuffled(v)

    blocks = []

    def block(header, kv, extra_comment=""):
        lines = []
        if comments:
            lines += ["", f"# {extra_comment or header} " + "x" * 3]
        lines.append(f"[{header}]")
        for k, v in shuffled(kv.items()):
            if comments and rng and rng.random() < 0.5:
                lines.append("   # a comment between keys")
            lines.append(f"{k} = {_val(v)}" + ("   # trailing comment" if comments and rng and rng.random() < 0.3 else ""))
        blocks.append("\n".join(lines))

    gw = dict(d.get("gateway", {}))
    if rng and "egress_allow" in gw:
        eg = [h.upper() if rng.random() < 0.5 else h for h in gw["egress_allow"]]
        gw["egress_allow"] = setlike(eg + eg[:1])                       # a repeated entry is no change either
    if rng and "initial_labels" in gw:
        gw["initial_labels"] = setlike(gw["initial_labels"])
    if gw:
        block("gateway", gw)
    if d.get("controls"):
        block("controls", d["controls"])
    for name, s in shuffled(d.get("servers", {}).items()):
        head = f"servers.{_q(name)}"
        kv = {k: v for k, v in s.items() if k not in ("tools", "env")}
        block(head, kv)
        if s.get("env"):
            block(head + ".env", s["env"])
        for tname, t in shuffled(s.get("tools", {}).items()):
            t = dict(t)
            if rng and "labels" in t:
                t["labels"] = setlike(t["labels"])
            block(f"{head}.tools.{_q(tname)}", t)
    for pname, allow in shuffled(d.get("profiles", {}).items()):
        block(f"profiles.{_q(pname)}", {"allow": setlike(allow) + (list(allow[:1]) if rng else [])})
    blocks = shuffled(blocks)
    return "\n\n".join(blocks) + "\n"


def base() -> dict:
    return {
        "gateway": {
            "owner": "tim@yourcompany.example", "egress_allow": ["yourcompany.example", "docs.example"],
            "lockfile": "mcp.lock.json", "audit_log": "audit.jsonl",
            "max_calls": 50, "max_calls_per_tool": 20, "max_rejected": 200, "approval_timeout": 300,
            "initial_labels": ["D"],
        },
        "controls": {"pinning": True, "least_privilege": True, "egress": True, "sanitise": True, "flow": True,
                     "approval": "elicit", "outbound_filter": True, "circuit_breaker": True},
        "servers": {
            "fs": {"command": ["python", "fs.py", "--root", "/data"], "trust": "internal",
                   "env_passthrough": ["WORKSPACE"],
                   "tools": {"read_file": {"labels": ["U", "D"], "effect": "none"},
                             "write_file": {"effect": "destructive", "labels": ["U", "D"]}}},
            "mail": {"command": ["python", "mail.py"], "trust": "internal",
                     "tools": {"send_email": {"effect": "communication", "recipient_args": ["to", "cc"]}}},
            "web": {"command": ["python", "web.py"], "trust": "third_party",
                    "tools": {"fetch": {"effect": "communication", "labels": ["U"]}}},
        },
        "profiles": {"reader": ["fs.read_file"],
                     "writer": ["fs.read_file", "fs.write_file", "mail.send_email"]},
    }


def mut(*fns) -> dict:
    d = copy.deepcopy(base())
    for fn in fns:
        fn(d)
    return d


def write(tmp_path, old, new):
    a, b = tmp_path / "old.toml", tmp_path / "new.toml"
    a.write_text(old if isinstance(old, str) else toml(old), encoding="utf-8")
    b.write_text(new if isinstance(new, str) else toml(new), encoding="utf-8")
    return a, b


def diff_json(capsys, tmp_path, old, new, *extra):
    a, b = write(tmp_path, old, new)
    r = run(capsys, ["diff", a, b, "--format", "json", "--fail-on", "never", *extra])
    assert r.rc == 0, r.both
    doc = json.loads(r.out)
    changes = doc["changes"]
    assert doc["summary"] == {s: sum(1 for c in changes if c["severity"] == s) for s in SEVERITIES}
    return doc, changes


def blob(c) -> str:
    return json.dumps(c, ensure_ascii=True).lower()


def has(changes, sev, *needles) -> bool:
    return any(c["severity"] == sev and all(n.lower() in blob(c) for n in needles) for c in changes)


def count(changes, sev) -> int:
    return sum(1 for c in changes if c["severity"] == sev)


# =========================================================================== the kinds of change (part 1)
# Each case: (id, mutator applied to the base to get the changed policy, words that must occur in the change).
# Written as the "widening" direction: old = base, new = changed. The reverse direction (old = changed,
# new = base) is the narrowing one (the spec: "narrowing: das Gegenteil").
def _srv(name, **kw):
    def f(d):
        d["servers"][name].update(kw)
    return f


def _tool(server, tool, **kw):
    def f(d):
        d["servers"][server]["tools"][tool].update(kw)
    return f


def _drop_tool_key(server, tool, key):
    def f(d):
        del d["servers"][server]["tools"][tool][key]
    return f


def _gw(**kw):
    def f(d):
        d["gateway"].update(kw)
    return f


def _ctl(**kw):
    def f(d):
        d["controls"].update(kw)
    return f


WIDENING = [
    ("new_server", lambda d: d["servers"].__setitem__("extra", {"command": ["python", "extra.py"],
                                                               "trust": "third_party"}), ["extra"]),
    ("trust_to_internal", _srv("web", trust="internal"), ["trust", "web"]),
    ("env_passthrough_added", _srv("fs", env_passthrough=["WORKSPACE", "ANTHROPIC_API_KEY"]), ["env_passthrough"]),
    ("effect_destructive_to_state", _tool("fs", "write_file", effect="state"), ["write_file", "effect"]),
    ("effect_destructive_to_communication", _tool("fs", "write_file", effect="communication"), ["write_file", "effect"]),
    ("effect_destructive_to_none", _tool("fs", "write_file", effect="none"), ["write_file", "effect"]),
    ("effect_communication_to_none", _tool("mail", "send_email", effect="none"), ["send_email", "effect"]),
    ("effect_third_party_to_none", _tool("web", "fetch", effect="none"), ["fetch", "effect"]),
    ("labels_UD_to_D", _tool("fs", "read_file", labels=["D"]), ["read_file", "labels"]),
    ("labels_UD_to_U", _tool("fs", "write_file", labels=["U"]), ["write_file", "labels"]),
    ("labels_UD_to_empty", _tool("fs", "read_file", labels=[]), ["read_file", "labels"]),
    ("labels_U_to_empty", _tool("web", "fetch", labels=[]), ["fetch", "labels"]),
    ("recipient_args_reduced", _tool("mail", "send_email", recipient_args=["to"]), ["send_email", "recipient_args"]),
    ("recipient_args_removed", _drop_tool_key("mail", "send_email", "recipient_args"), ["send_email", "recipient_args"]),
    ("path_args_added", _tool("fs", "write_file", path_args=["path"]), ["write_file", "path_args"]),
    ("owner_reply_ok_on", _tool("mail", "send_email", owner_reply_ok=True), ["send_email", "owner_reply_ok"]),
    ("new_tool_weaker_effect", lambda d: d["servers"]["web"]["tools"].__setitem__("search", {"effect": "none"}),
     ["search"]),
    ("new_tool_weaker_labels", lambda d: d["servers"]["web"]["tools"].__setitem__("search", {"labels": []}),
     ["search"]),
    ("new_profile", lambda d: d["profiles"].__setitem__("extra", ["fs.read_file"]), ["extra"]),
    ("profile_tool_added", lambda d: d["profiles"]["reader"].append("mail.send_email"), ["reader", "mail.send_email"]),
    ("egress_host_added", _gw(egress_allow=["yourcompany.example", "docs.example", "partner.example"]),
     ["partner.example"]),
    ("initial_label_removed", _gw(initial_labels=[]), ["initial_labels"]),
    ("approval_elicit_to_stamp", _ctl(approval="stamp"), ["approval"]),
    ("max_calls_up", _gw(max_calls=100), ["max_calls"]),
    ("max_calls_per_tool_up", _gw(max_calls_per_tool=40), ["max_calls_per_tool"]),
    ("max_rejected_up", _gw(max_rejected=400), ["max_rejected"]),
    ("approval_timeout_up", _gw(approval_timeout=600), ["approval_timeout"]),
] + [(f"control_{c}_off", _ctl(**{c: False}), [c]) for c in
     ("pinning", "least_privilege", "egress", "sanitise", "flow", "outbound_filter", "circuit_breaker")]


def case_ids(cases):
    return [c[0] for c in cases]


# Review 5a (R1, R2): these two widen in both directions (trust: any change; recipient_args: empty -> non-empty
# stops scanning the other fields), so their reverse is no narrowing. They are tested in tests/test_review5a.py.
TWO_WAY = ("trust_to_internal", "recipient_args_removed")
ONE_WAY = [c for c in WIDENING if c[0] not in TWO_WAY]


@pytest.mark.parametrize("name,fn,words", WIDENING, ids=case_ids(WIDENING))
def test_each_widening_change_has_the_widening_level(name, fn, words, capsys, tmp_path):
    doc, ch = diff_json(capsys, tmp_path, base(), mut(fn))
    assert has(ch, "widening", *words), ch
    assert count(ch, "narrowing") == 0, ch             # nothing else (a widening is never a narrowing too)
    assert doc["summary"]["widening"] >= 1


@pytest.mark.parametrize("name,fn,words", ONE_WAY, ids=case_ids(ONE_WAY))
def test_the_reverse_of_each_widening_change_is_a_narrowing(name, fn, words, capsys, tmp_path):
    doc, ch = diff_json(capsys, tmp_path, mut(fn), base())
    assert has(ch, "narrowing", *words), ch
    assert count(ch, "widening") == 0, ch


@pytest.mark.parametrize("name,fn,words", WIDENING, ids=case_ids(WIDENING))
def test_a_widening_change_fails_the_default_fail_on_level(name, fn, words, capsys, tmp_path):
    a, b = write(tmp_path, base(), mut(fn))
    assert run(capsys, ["diff", a, b]).rc == 1                 # default --fail-on widening
    a2, b2 = write(tmp_path, mut(fn), base())
    assert run(capsys, ["diff", a2, b2]).rc == (1 if name in TWO_WAY else 0)   # the reverse only narrows (not: TWO_WAY)


@unclear("the path scheme is only given as an example in the spec")
def test_effect_change_has_the_documented_example_path(capsys, tmp_path):
    _, ch = diff_json(capsys, tmp_path, base(), mut(_tool("fs", "write_file", effect="state")))
    assert [c["path"] for c in ch if c["severity"] == "widening"] == ["servers.fs.tools.write_file.effect"]


@pytest.mark.parametrize("old,new,sev", [
    ("destructive", "state", "widening"), ("state", "communication", "widening"), ("communication", "none", "widening"),
    ("none", "communication", "narrowing"), ("communication", "state", "narrowing"), ("state", "destructive", "narrowing"),
    ("destructive", "none", "widening"), ("none", "destructive", "narrowing"),
])
def test_effect_ladder(old, new, sev, capsys, tmp_path):
    _, ch = diff_json(capsys, tmp_path, mut(_tool("fs", "write_file", effect=old)),
                      mut(_tool("fs", "write_file", effect=new)))
    assert has(ch, sev, "effect"), ch
    assert count(ch, "widening" if sev == "narrowing" else "narrowing") == 0


@pytest.mark.parametrize("old,new,sev", [
    ("elicit", "stamp", "widening"), ("deny", "stamp", "widening"), ("deny", "elicit", "widening"),
    ("stamp", "elicit", "narrowing"), ("stamp", "deny", "narrowing"), ("elicit", "deny", "narrowing"),
])
def test_approval_ladder(old, new, sev, capsys, tmp_path):
    _, ch = diff_json(capsys, tmp_path, mut(_ctl(approval=old)), mut(_ctl(approval=new)))
    assert has(ch, sev, "approval"), ch
    assert count(ch, "widening" if sev == "narrowing" else "narrowing") == 0


@pytest.mark.parametrize("old,new,sev", [
    (["U", "D"], ["D"], "widening"), (["D"], [], "widening"), (["U"], [], "widening"),
    (["D"], ["U", "D"], "narrowing"), ([], ["U"], "narrowing"), (["U", "D"], ["D", "U"], None),
])
def test_label_sets(old, new, sev, capsys, tmp_path):
    _, ch = diff_json(capsys, tmp_path, mut(_tool("fs", "read_file", labels=old)),
                      mut(_tool("fs", "read_file", labels=new)))
    if sev is None:
        assert ch == []
    else:
        assert has(ch, sev, "labels"), ch


@pytest.mark.parametrize("old,new,sev", [
    (["D"], [], "widening"), ([], ["D"], "narrowing"), (["D", "U"], ["D"], "widening"), (["D"], ["U", "D"], "narrowing"),
    (["D", "U"], ["U", "D"], None),
])
def test_initial_labels(old, new, sev, capsys, tmp_path):
    _, ch = diff_json(capsys, tmp_path, mut(_gw(initial_labels=old)), mut(_gw(initial_labels=new)))
    if sev is None:
        assert ch == []
    else:
        assert has(ch, sev, "initial_labels"), ch


def test_every_new_egress_host_is_its_own_finding(capsys, tmp_path):
    new = mut(_gw(egress_allow=["yourcompany.example", "docs.example", "one.example", "two.example", "three.example"]))
    _, ch = diff_json(capsys, tmp_path, base(), new)
    for host in ("one.example", "two.example", "three.example"):
        assert sum(1 for c in ch if c["severity"] == "widening" and host in blob(c)) == 1, (host, ch)
    assert count(ch, "widening") >= 3


def test_removed_egress_host_is_a_narrowing(capsys, tmp_path):
    _, ch = diff_json(capsys, tmp_path, base(), mut(_gw(egress_allow=["yourcompany.example"])))
    assert has(ch, "narrowing", "docs.example"), ch
    assert count(ch, "widening") == 0


def test_a_host_swapped_for_another_is_one_widening_and_one_narrowing(capsys, tmp_path):
    _, ch = diff_json(capsys, tmp_path, base(), mut(_gw(egress_allow=["yourcompany.example", "other.example"])))
    assert has(ch, "widening", "other.example") and has(ch, "narrowing", "docs.example"), ch


def test_owner_change_is_always_widening_in_both_directions(capsys, tmp_path):
    a = mut(_gw(owner="tim@yourcompany.example"))
    b = mut(_gw(owner="x@attacker.example"))
    for o, n in ((a, b), (b, a)):
        _, ch = diff_json(capsys, tmp_path, o, n)
        assert has(ch, "widening", "owner"), ch
        assert not has(ch, "narrowing", "owner"), ch


@pytest.mark.parametrize("owner_old,owner_new", [("", "tim@yourcompany.example"), ("tim@yourcompany.example", "")])
def test_owner_set_or_cleared_is_widening(owner_old, owner_new, capsys, tmp_path):
    _, ch = diff_json(capsys, tmp_path, mut(_gw(owner=owner_old)), mut(_gw(owner=owner_new)))
    assert has(ch, "widening", "owner"), ch


COMMAND_CHANGES = [
    ("arg_changed", ["python", "fs.py", "--root", "/other"]),
    ("arg_added", ["python", "fs.py", "--root", "/data", "--write"]),
    ("arg_removed", ["python", "fs.py"]),
    ("program_changed", ["python3", "fs.py", "--root", "/data"]),
    ("script_changed", ["python", "fs2.py", "--root", "/data"]),
    ("arg_order", ["python", "fs.py", "/data", "--root"]),
]


@pytest.mark.parametrize("name,argv", COMMAND_CHANGES, ids=[c[0] for c in COMMAND_CHANGES])
def test_a_changed_start_command_is_widening_in_both_directions(name, argv, capsys, tmp_path):
    a, b = base(), mut(_srv("fs", command=argv))
    for o, n in ((a, b), (b, a)):
        _, ch = diff_json(capsys, tmp_path, o, n)
        assert has(ch, "widening", "command"), ch


def test_each_changed_argument_is_named_individually(capsys, tmp_path):
    new = mut(_srv("fs", command=["python", "fs.py", "--root", "/newroot-a", "--mode", "mode-b"]))
    old = mut(_srv("fs", command=["python", "fs.py", "--root", "/oldroot-a", "--mode", "mode-a"]))
    a, b = write(tmp_path, old, new)
    for fmt in ("text", "json", "sarif"):
        r = run(capsys, ["diff", a, b, "--format", fmt, "--fail-on", "never"])
        assert r.rc == 0
        assert "/newroot-a" in r.out and "mode-b" in r.out, (fmt, r.out)


def test_a_command_change_inside_a_secret_argument_is_still_reported(capsys, tmp_path):
    old = mut(_srv("fs", command=["python", "fs.py", "--api-key", "Zq7Xv9Kd2WmPj8Rt"]))
    new = mut(_srv("fs", command=["python", "fs.py", "--api-key", "Hn4Bv6Lc1SgYe5Uo"]))
    _, ch = diff_json(capsys, tmp_path, old, new)
    assert has(ch, "widening", "command"), "a changed secret is a changed command (compare the real values, show masked)"


def test_the_command_is_shown_masked(capsys, tmp_path):
    old = mut(_srv("fs", command=["python", "fs.py", "--token=Zq7Xv9Kd2WmPj8Rt"]))
    new = mut(_srv("fs", command=["python", "fs.py", "--token=Hn4Bv6Lc1SgYe5Uo", "--verbose"]))
    doc, ch = diff_json(capsys, tmp_path, old, new)
    assert has(ch, "widening", "command", "--verbose")
    assert "Zq7Xv9Kd2WmPj8Rt" not in json.dumps(doc) and "Hn4Bv6Lc1SgYe5Uo" not in json.dumps(doc)


@pytest.mark.parametrize("key,old,new", [("audit_log", "audit.jsonl", "elsewhere/audit.jsonl")])
@pytest.mark.parametrize("reverse", [False, True])
def test_audit_log_and_lockfile_are_changed_not_widening(key, old, new, reverse, capsys, tmp_path):
    a, b = mut(_gw(**{key: old})), mut(_gw(**{key: new}))
    if reverse:
        a, b = b, a
    doc, ch = diff_json(capsys, tmp_path, a, b)
    assert has(ch, "changed", key), ch
    assert doc["summary"]["widening"] == 0 and doc["summary"]["narrowing"] == 0, ch


def test_changed_only_fails_the_changed_level_but_not_the_default(capsys, tmp_path):
    a, b = write(tmp_path, base(), mut(_gw(audit_log="other.jsonl")))
    assert run(capsys, ["diff", a, b]).rc == 0
    assert run(capsys, ["diff", a, b, "--fail-on", "changed"]).rc == 1
    assert run(capsys, ["diff", a, b, "--fail-on", "never"]).rc == 0


def test_lockfile_change_carries_the_hint_to_check_the_lock_file(capsys, tmp_path):
    a, b = write(tmp_path, base(), mut(_gw(lockfile="other.lock.json")))
    r = run(capsys, ["diff", a, b, "--format", "text", "--fail-on", "never"])
    assert re.search(r"(?i)lock-datei\s+pr(ü|ue)fen|check\s+the\s+lock\s+file", r.out), r.out    # English since 5a


@pytest.mark.parametrize("fmt", ["text", "json", "sarif"])
def test_no_lock_hint_without_a_lockfile_change(fmt, capsys, tmp_path):
    a, b = write(tmp_path, base(), mut(_gw(max_calls=10)))
    r = run(capsys, ["diff", a, b, "--format", fmt, "--fail-on", "never"])
    assert not re.search(r"(?i)lock-datei\s+pr(ü|ue)fen|check\s+the\s+lock\s+file", r.out), r.out


def test_a_server_under_a_new_name_is_reported_as_removed_plus_new_with_renamed_hint(capsys, tmp_path):
    new = mut(lambda d: d["servers"].__setitem__("files2", d["servers"].pop("fs")),
              lambda d: d["profiles"].update({"reader": ["files2.read_file"],
                                              "writer": ["files2.read_file", "files2.write_file", "mail.send_email"]}))
    _, ch = diff_json(capsys, tmp_path, base(), new)
    assert any("files2" in c["path"] for c in ch)
    assert any(re.search(r"(^|[./\"])fs($|[./\"])", c["path"]) for c in ch), [c["path"] for c in ch]
    assert any("renamed?" in blob(c) for c in ch), ch


@unclear("whether a rename counts as `changed` or keeps the widening/narrowing of the two halves is not fixed")
def test_rename_is_reported_at_the_changed_level(capsys, tmp_path):
    new = mut(lambda d: d["servers"].__setitem__("files2", d["servers"].pop("fs")))
    _, ch = diff_json(capsys, tmp_path, base(), new)
    assert any(c["severity"] == "changed" and "renamed?" in blob(c) for c in ch), ch


@unclear("only the combination 'owner_reply_ok off while another value changes at the same time' is named")
def test_owner_reply_ok_off_with_a_simultaneous_change_is_changed(capsys, tmp_path):
    old = mut(_tool("mail", "send_email", owner_reply_ok=True))
    new = mut(_tool("mail", "send_email", owner_reply_ok=False, recipient_args=["to"]))
    _, ch = diff_json(capsys, tmp_path, old, new)
    assert has(ch, "changed", "owner_reply_ok"), ch


def test_owner_reply_ok_off_alone_is_a_narrowing(capsys, tmp_path):
    _, ch = diff_json(capsys, tmp_path, mut(_tool("mail", "send_email", owner_reply_ok=True)), base())
    assert has(ch, "narrowing", "owner_reply_ok"), ch


# ---- new tool entries compared with the default for third-party tools (no entry = worst case)
THIRD_PARTY_DEFAULT = {"effect": "communication", "labels": ["U"]}


@pytest.mark.parametrize("entry", [{"effect": "none"}, {"labels": []}, {"effect": "state", "labels": []},
                                   {"effect": "none", "labels": ["D"]}])
def test_new_third_party_tool_policy_weaker_than_default_is_widening(entry, capsys, tmp_path):
    _, ch = diff_json(capsys, tmp_path, base(),
                      mut(lambda d: d["servers"]["web"]["tools"].__setitem__("search", entry)))
    assert has(ch, "widening", "search"), ch


@pytest.mark.parametrize("entry", [dict(THIRD_PARTY_DEFAULT), {"effect": "destructive", "labels": ["U", "D"]},
                                   {"effect": "communication", "labels": ["U", "D"]}])
def test_new_third_party_tool_policy_not_weaker_than_default_is_no_widening(entry, capsys, tmp_path):
    doc, ch = diff_json(capsys, tmp_path, base(),
                        mut(lambda d: d["servers"]["web"]["tools"].__setitem__("search", entry)))
    assert doc["summary"]["widening"] == 0, ch


def test_new_server_with_a_weak_tool_is_reported(capsys, tmp_path):
    new = mut(lambda d: d["servers"].__setitem__("x", {"command": ["python", "x.py"], "trust": "third_party",
                                                       "tools": {"t": {"effect": "none", "labels": []}}}))
    _, ch = diff_json(capsys, tmp_path, base(), new)
    assert has(ch, "widening", "x"), ch


# =========================================================================== order, comments, sets
@pytest.mark.parametrize("seed", range(8))
def test_order_comments_and_set_spelling_are_no_change(seed, capsys, tmp_path):
    old = toml(base())
    new = toml(base(), seed=seed, comments=True)
    assert old != new
    a, b = write(tmp_path, old, new)
    r = run(capsys, ["diff", a, b, "--format", "json"])
    doc = json.loads(r.out)
    assert doc["changes"] == [] and doc["summary"] == {"widening": 0, "changed": 0, "narrowing": 0}
    assert r.rc == 0
    # also with the strictest level
    assert run(capsys, ["diff", a, b, "--fail-on", "changed"]).rc == 0
    assert doc["old"]["sha256"] != doc["new"]["sha256"]


@pytest.mark.parametrize("seed", range(4))
def test_the_shuffled_policy_loads_to_the_same_policy(seed):
    """Guard for the writer itself: the two spellings really are the same policy."""
    import tempfile
    with tempfile.TemporaryDirectory() as t:
        p1, p2 = Path(t, "a.toml"), Path(t, "b.toml")
        p1.write_text(toml(base()))
        p2.write_text(toml(base(), seed=seed, comments=True))
        a, b = Policy.load(p1), Policy.load(p2)
    assert a.servers.keys() == b.servers.keys() and a.profiles == b.profiles and a.owner == b.owner
    assert set(a.egress_allow) == set(b.egress_allow)


def test_identical_files_have_no_findings_and_exit_0(capsys, tmp_path):
    a, b = write(tmp_path, base(), base())
    for fmt in ("text", "json", "sarif"):
        r = run(capsys, ["diff", a, b, "--format", fmt, "--fail-on", "changed"])
        assert r.rc == 0, (fmt, r.both)
    assert json.loads(run(capsys, ["diff", a, b, "--format", "sarif"]).out)["runs"][0]["results"] == []


def test_the_same_file_twice_is_no_change(capsys, tmp_path):
    a, _ = write(tmp_path, base(), base())
    r = run(capsys, ["diff", a, a, "--format", "json"])
    assert r.rc == 0 and json.loads(r.out)["changes"] == []


def test_egress_allow_is_compared_as_a_set(capsys, tmp_path):
    new = mut(_gw(egress_allow=["DOCS.example", "docs.example", "yourcompany.example"]))
    _, ch = diff_json(capsys, tmp_path, base(), new)
    assert ch == []


def test_profile_members_are_compared_as_a_set(capsys, tmp_path):
    new = mut(lambda d: d["profiles"].__setitem__("writer", ["mail.send_email", "fs.write_file", "fs.read_file",
                                                             "fs.read_file"]))
    _, ch = diff_json(capsys, tmp_path, base(), new)
    assert ch == []


def test_profile_order_and_server_order_are_no_change(capsys, tmp_path):
    new = mut(lambda d: d.__setitem__("profiles", dict(reversed(list(d["profiles"].items())))),
              lambda d: d.__setitem__("servers", dict(reversed(list(d["servers"].items())))))
    _, ch = diff_json(capsys, tmp_path, base(), new)
    assert ch == []


# =========================================================================== symmetry
SYMMETRIC = ONE_WAY          # owner and command changes are widening in both directions: tested apart


@pytest.mark.parametrize("name,fn,words", SYMMETRIC, ids=case_ids(SYMMETRIC))
def test_symmetry_widening_of_ab_is_narrowing_of_ba(name, fn, words, capsys, tmp_path):
    a, b = base(), mut(fn)
    _, ab = diff_json(capsys, tmp_path, a, b)
    _, ba = diff_json(capsys, tmp_path, b, a)
    assert {c["path"] for c in ab if c["severity"] == "widening"} == {c["path"] for c in ba if c["severity"] == "narrowing"}
    assert {c["path"] for c in ba if c["severity"] == "widening"} == {c["path"] for c in ab if c["severity"] == "narrowing"}
    assert {c["path"] for c in ab if c["severity"] == "changed"} == {c["path"] for c in ba if c["severity"] == "changed"}


def mixed_new() -> dict:
    return mut(_gw(egress_allow=["yourcompany.example", "docs.example", "zz-wide.example"]),
               _ctl(egress=False),
               _gw(max_calls=10),
               _gw(max_calls_per_tool=5),
               _gw(audit_log="other.jsonl"),
               lambda d: d["profiles"].__setitem__("extra", ["fs.read_file"]),
               lambda d: d["servers"].pop("web"),
               _ctl(approval="deny"))


def test_symmetry_on_a_mixed_change(capsys, tmp_path):
    _, ab = diff_json(capsys, tmp_path, base(), mixed_new())
    _, ba = diff_json(capsys, tmp_path, mixed_new(), base())
    assert count(ab, "widening") >= 3 and count(ab, "narrowing") >= 3 and count(ab, "changed") >= 1
    assert {c["path"] for c in ab if c["severity"] == "widening"} == {c["path"] for c in ba if c["severity"] == "narrowing"}
    assert {c["path"] for c in ab if c["severity"] == "narrowing"} == {c["path"] for c in ba if c["severity"] == "widening"}
    assert count(ab, "changed") == count(ba, "changed")


# =========================================================================== --fail-on matrix
LEVEL_CASES = {
    "none": (base(), base()),
    "narrowing": (base(), mut(_gw(max_calls=10))),
    "changed": (base(), mut(_gw(audit_log="other.jsonl"))),
    "changed+narrowing": (base(), mut(_gw(audit_log="other.jsonl"), _gw(max_calls=10))),
    "widening": (base(), mut(_gw(max_calls=100))),
    "widening+narrowing": (base(), mut(_gw(max_calls=100), _gw(max_calls_per_tool=5))),
    "widening+changed": (base(), mut(_gw(max_calls=100), _gw(audit_log="other.jsonl"))),
}
EXPECT = {  # (fail-on) -> exit code per case
    "widening": {"none": 0, "narrowing": 0, "changed": 0, "changed+narrowing": 0, "widening": 1,
                 "widening+narrowing": 1, "widening+changed": 1},
    "changed": {"none": 0, "narrowing": 0, "changed": 1, "changed+narrowing": 1, "widening": 1,
                "widening+narrowing": 1, "widening+changed": 1},
    "never": {k: 0 for k in LEVEL_CASES},
}


@pytest.mark.parametrize("fail_on", ["widening", "changed", "never"])
@pytest.mark.parametrize("case", list(LEVEL_CASES))
@pytest.mark.parametrize("fmt", ["text", "json", "sarif"])
def test_fail_on_matrix(fail_on, case, fmt, capsys, tmp_path):
    a, b = write(tmp_path, *LEVEL_CASES[case])
    r = run(capsys, ["diff", a, b, "--format", fmt, "--fail-on", fail_on])
    assert r.rc == EXPECT[fail_on][case], (fail_on, case, fmt, r.both)


@pytest.mark.parametrize("case", list(LEVEL_CASES))
def test_default_fail_on_is_widening(case, capsys, tmp_path):
    a, b = write(tmp_path, *LEVEL_CASES[case])
    assert run(capsys, ["diff", a, b]).rc == EXPECT["widening"][case]


@pytest.mark.parametrize("bad", ["narrowing", "all", "WIDENING", "", "error", "1"])
def test_unknown_fail_on_value_is_a_usage_error(bad, capsys, tmp_path):
    a, b = write(tmp_path, base(), base())
    assert run(capsys, ["diff", a, b, "--fail-on", bad]).rc == 2


@pytest.mark.parametrize("bad", ["xml", "html", "yaml", "TEXT", ""])
def test_unknown_format_is_a_usage_error(bad, capsys, tmp_path):
    a, b = write(tmp_path, base(), base())
    assert run(capsys, ["diff", a, b, "--format", bad]).rc == 2


def test_missing_positional_arguments_are_a_usage_error(capsys, tmp_path):
    a, _ = write(tmp_path, base(), base())
    assert run(capsys, ["diff"]).rc == 2
    assert run(capsys, ["diff", a]).rc == 2


def test_too_many_positional_arguments_are_a_usage_error(capsys, tmp_path):
    a, b = write(tmp_path, base(), base())
    assert run(capsys, ["diff", a, b, a]).rc == 2


def test_help_names_the_options(capsys):
    r = run(capsys, ["diff", "--help"])
    assert r.rc == 0
    for word in ("--format", "--out", "--fail-on", "--force"):
        assert word in r.out


@unclear("the exact spelling of the --old/--new form is left open")
def test_old_new_option_form_is_equivalent(capsys, tmp_path):
    a, b = write(tmp_path, base(), mixed_new())
    pos = run(capsys, ["diff", a, b, "--format", "json", "--fail-on", "never"])
    opt = run(capsys, ["diff", "--old", a, "--new", b, "--format", "json", "--fail-on", "never"])
    assert opt.rc == 0 and opt.out == pos.out


# =========================================================================== errors: exit 2 with plain text naming the file
def _big(path: Path, size: int):
    with open(path, "wb") as f:
        f.write(b"# padding\n")
        f.truncate(size)             # sparse where the file system allows it


BAD = {
    "missing": lambda p: None,
    "directory": lambda p: p.mkdir(),
    "invalid_toml": lambda p: p.write_text("[gateway\nowner = \n"),
    "not_utf8": lambda p: p.write_bytes(b"[gateway]\nowner = \"\xff\xfe\"\n"),
    "unknown_key": lambda p: p.write_text(toml(base()) + '\n[servers.fs.tools.read_file2]\nrecipient_arg = ["to"]\n'),
    "unknown_gateway_key": lambda p: p.write_text(toml(base()).replace("max_calls =", "max_call =", 1)),
    "bad_effect": lambda p: p.write_text(toml(mut(_tool("fs", "write_file", effect="destory")))),
    "lowercase_label": lambda p: p.write_text(toml(mut(_tool("fs", "read_file", labels=["u"])))),
    "bool_as_string": lambda p: p.write_text(toml(mut(_ctl(egress="false")))),
    "recipient_and_path": lambda p: p.write_text(toml(mut(_tool("mail", "send_email", path_args=["to"])))),
    "negative_limit": lambda p: p.write_text(toml(mut(_gw(max_calls=-1)))),
    "bad_trust": lambda p: p.write_text(toml(mut(_srv("fs", trust="trusted")))),
    "server_without_command": lambda p: p.write_text('[servers.x]\ntrust = "internal"\n'),
    "dotted_server_name": lambda p: p.write_text('[servers."a.b"]\ncommand = ["x"]\n'),
    "too_large": lambda p: p.write_bytes(b"#" * (4 * 1024 * 1024 + 10)),
    "huge_sparse": lambda p: _big(p, 6 * 1024 ** 3),
}
# words the message should carry besides the file name (plain text, not just "error")
CAUSE = {"unknown_key": "recipient_arg", "unknown_gateway_key": "max_call", "bad_effect": "effect",
         "lowercase_label": "labels", "bool_as_string": "egress", "bad_trust": "trust"}


@pytest.mark.parametrize("which", ["old", "new"])
@pytest.mark.parametrize("kind", list(BAD))
def test_unusable_policy_file_is_exit_2_naming_the_file(kind, which, capsys, tmp_path):
    good = tmp_path / "good.toml"
    good.write_text(toml(base()))
    bad = tmp_path / f"{which}-policy.toml"
    BAD[kind](bad)
    argv = ["diff", bad, good] if which == "old" else ["diff", good, bad]
    for fmt in ("text", "json", "sarif"):
        r = run(capsys, argv + ["--format", fmt])
        assert r.rc == 2, (kind, fmt, r.both)
        assert "Traceback" not in r.both
        assert f"{which}-policy.toml" in r.both, r.both        # names which file
        if kind in CAUSE:
            assert CAUSE[kind] in r.both, r.both               # plain text: says what is wrong


def test_both_files_broken_is_exit_2(capsys, tmp_path):
    r = run(capsys, ["diff", tmp_path / "nope-1.toml", tmp_path / "nope-2.toml"])
    assert r.rc == 2 and "Traceback" not in r.both and "nope-1.toml" in r.both


def test_no_output_file_is_written_when_a_policy_is_broken(capsys, tmp_path):
    good = tmp_path / "good.toml"
    good.write_text(toml(base()))
    out = tmp_path / "result.json"
    r = run(capsys, ["diff", good, tmp_path / "missing.toml", "--format", "json", "--out", out])
    assert r.rc == 2 and not out.exists()
    assert [p.name for p in tmp_path.iterdir()] == ["good.toml"]


@pytest.mark.parametrize("which", ["old", "new"])
def test_a_fifo_is_refused_without_hanging(which, tmp_path):
    good = tmp_path / "good.toml"
    good.write_text(toml(base()))
    fifo = tmp_path / "fifo-policy.toml"
    os.mkfifo(fifo)
    argv = ["diff", fifo, good] if which == "old" else ["diff", good, fifo]
    r = sp(argv, timeout=30)
    assert r.returncode == 2, r.stderr
    assert b"Traceback" not in r.stderr + r.stdout
    assert b"fifo-policy.toml" in r.stderr + r.stdout


def test_a_device_is_refused_without_hanging(tmp_path):
    good = tmp_path / "good.toml"
    good.write_text(toml(base()))
    r = sp(["diff", "/dev/zero", good], timeout=30)
    assert r.returncode == 2 and b"Traceback" not in r.stderr + r.stdout


def test_a_symlink_to_a_policy_is_readable_or_refused_but_never_a_traceback(capsys, tmp_path):
    good = tmp_path / "good.toml"
    good.write_text(toml(base()))
    link = tmp_path / "link.toml"
    link.symlink_to(good)
    r = run(capsys, ["diff", link, good, "--format", "json"])
    assert r.rc in (0, 2) and "Traceback" not in r.both


def test_a_dangling_symlink_is_exit_2(capsys, tmp_path):
    good = tmp_path / "good.toml"
    good.write_text(toml(base()))
    link = tmp_path / "dangling.toml"
    link.symlink_to(tmp_path / "nowhere.toml")
    r = run(capsys, ["diff", link, good])
    assert r.rc == 2 and "dangling.toml" in r.both


def test_inputs_are_never_modified_and_nothing_else_is_written(capsys, tmp_path):
    a, b = write(tmp_path, base(), mixed_new())
    for p in (a, b):
        os.chmod(p, 0o400)
    before = {p.name: (sha(p), p.stat().st_mtime_ns, stat.S_IMODE(p.stat().st_mode)) for p in (a, b)}
    for fmt in ("text", "json", "sarif"):
        run(capsys, ["diff", a, b, "--format", fmt])
    after = {p.name: (sha(p), p.stat().st_mtime_ns, stat.S_IMODE(p.stat().st_mode)) for p in (a, b)}
    assert before == after
    assert sorted(p.name for p in tmp_path.iterdir()) == ["new.toml", "old.toml"]
    for p in (a, b):
        os.chmod(p, 0o600)


def test_diff_starts_no_server_and_needs_no_lock_file(capsys, tmp_path):
    marker = tmp_path / "STARTED"
    cmd = [sys.executable, "-c", f"open({str(marker)!r}, 'w').close()"]
    old = mut(_srv("fs", command=cmd))
    new = mut(_srv("fs", command=cmd + ["--x"]))
    a, b = write(tmp_path, old, new)
    r = run(capsys, ["diff", a, b, "--fail-on", "never"])
    assert r.rc == 0 and not marker.exists()
    assert not (tmp_path / "mcp.lock.json").exists() and not (tmp_path / "audit.jsonl").exists()


def test_diff_does_not_touch_the_network(capsys, tmp_path, monkeypatch):
    import socket

    def boom(*a, **k):
        raise AssertionError("diff opened a network connection")
    monkeypatch.setattr(socket.socket, "connect", boom)
    monkeypatch.setattr(socket, "getaddrinfo", boom)
    a, b = write(tmp_path, base(), mixed_new())
    assert run(capsys, ["diff", a, b, "--fail-on", "never"]).rc == 0


# =========================================================================== secrets never in clear text
SECRETS = ["Zq7Xv9Kd2WmPj8Rt", "Hn4Bv6Lc1SgYe5Uo", "Ja3Fd8Mw0QxTi2Nz", "Ek5Gp9Vr7CaLb4Hy",
           "Pw6Ts1Dn8BhVm3Cq", "Rl2Ky7Xg5NaUe9Ob", "Fu4Mi0Jz6SdWv8Hc", "Gt3Ox9Lb1RqEn5Ap"]
ENV_VALUES = ["Xr8Kd-Qw3Lm-Zt9Pv", "Jb5Hn-Ys2Cf-Ug7Ae"]


def secret_pair():
    s = SECRETS
    old = mut(_srv("fs", command=["python", "fs.py", "--api-key", s[0], f"--token={s[1]}",
                                  f"postgres://app:{s[2]}@db.internal/app"],
                   env={"DB_PASSWORD": s[3], "REGION": ENV_VALUES[0]}),
              lambda d: d["servers"].__setitem__("gone", {"command": ["python", "gone.py", "--password", s[6]],
                                                          "env": {"API_KEY": s[7]}}))
    new = mut(_srv("fs", command=["python", "fs.py", "--api-key", s[4], f"--token={s[5]}",
                                  f"postgres://app:{s[2][::-1]}@db.internal/app"],
                   env={"DB_PASSWORD": s[3][::-1], "REGION": ENV_VALUES[1], "NEW_SECRET": s[7][::-1]}),
              lambda d: d["servers"].__setitem__("fresh", {"command": ["python", "fresh.py", f"--secret={s[6][::-1]}"],
                                                           "env": {"TOKEN": s[0][::-1]}}))
    return old, new


def windows(secret: str, n: int = 4):
    return {secret[i:i + n] for i in range(len(secret) - n + 1)}


def all_secret_texts():
    return set(SECRETS) | {s[::-1] for s in SECRETS}


@pytest.mark.parametrize("fmt", ["text", "json", "sarif"])
def test_no_secret_substring_of_four_or_more_characters_in_any_output(fmt, capsys, tmp_path):
    old, new = secret_pair()
    a, b = write(tmp_path, old, new)
    out_file = tmp_path / "result.out"
    r1 = run(capsys, ["diff", a, b, "--format", fmt, "--fail-on", "never"])
    r2 = run(capsys, ["diff", a, b, "--format", fmt, "--fail-on", "never", "--out", out_file])
    text = r1.both + r2.both + out_file.read_text(encoding="utf-8")
    assert r1.rc == 0 and r2.rc == 0
    for secret in all_secret_texts():
        for w in windows(secret):
            assert w not in text, f"{w!r} (part of a secret) appears in the {fmt} output"


def test_the_secret_command_changes_are_still_found(capsys, tmp_path):
    old, new = secret_pair()
    _, ch = diff_json(capsys, tmp_path, old, new)
    assert has(ch, "widening", "command", "fs")
    assert has(ch, "widening", "fresh") and has(ch, "narrowing", "gone")


@pytest.mark.parametrize("fmt", ["text", "json", "sarif"])
def test_env_values_are_never_shown_only_names_may_be(fmt, capsys, tmp_path):
    old = mut(_srv("fs", env={"REGION": ENV_VALUES[0]}))
    new = mut(_srv("fs", env={"REGION": ENV_VALUES[1], "ANOTHER": "Wq2Xy7Vz1Bm"}))
    a, b = write(tmp_path, old, new)
    r = run(capsys, ["diff", a, b, "--format", fmt, "--fail-on", "never"])
    for w in ENV_VALUES + ["Wq2Xy7Vz1Bm"]:
        for win in windows(w, 4):
            assert win not in r.both


def test_secrets_in_a_failing_run_are_not_echoed_either(capsys, tmp_path):
    old, new = secret_pair()
    a, b = write(tmp_path, old, new)
    bad = tmp_path / "bad.toml"
    bad.write_text(b.read_text() + '\n[controls]\n')               # duplicate table: invalid TOML
    r = run(capsys, ["diff", a, bad])
    assert r.rc == 2
    for secret in SECRETS:
        for w in windows(secret):
            assert w not in r.both


# =========================================================================== control and bidi characters
EVIL_SERVER = "ev\u202eil\x1b[31m"
EVIL_TOOL = "wr\u0007ite\u200b"
EVIL_HOST = "evil\u202e.example"


def evil_pair():
    old = base()
    new = mut(lambda d: d["servers"].__setitem__(EVIL_SERVER, {
                  "command": ["python", "evil.py", "\x1b]0;pwn\x07", "arg\u202ereversed"], "trust": "internal",
                  "tools": {EVIL_TOOL: {"effect": "none", "labels": []}}}),
              lambda d: d["profiles"].__setitem__("evil\u2028profile", [f"{EVIL_SERVER}.{EVIL_TOOL}"]),
              _gw(egress_allow=["yourcompany.example", "docs.example", EVIL_HOST]))
    return old, new


def dangerous(s: str):
    return [c for c in s if (unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp", "Cs") and c not in "\n\t")
            or c in "\u115f\u1160\u3164\u2800\u034f\uffa0"]


@pytest.mark.parametrize("fmt", ["text", "json", "sarif"])
def test_control_and_bidi_characters_are_made_visible(fmt, capsys, tmp_path):
    a, b = write(tmp_path, *evil_pair())
    out_file = tmp_path / "evil.out"
    r1 = run(capsys, ["diff", a, b, "--format", fmt, "--fail-on", "never"])
    r2 = run(capsys, ["diff", a, b, "--format", fmt, "--fail-on", "never", "--out", out_file])
    for blobtext in (r1.out, r1.err, r2.out, r2.err, out_file.read_text(encoding="utf-8")):
        assert dangerous(blobtext) == [], (fmt, dangerous(blobtext))
        assert "\x1b" not in blobtext and "\u202e" not in blobtext
    assert r1.rc == 0
    low = r1.out.lower()
    assert "u202e" in low and "u200b" in low, "the characters must be made visible, not just dropped"


def test_json_strings_hold_no_raw_control_characters(capsys, tmp_path):
    a, b = write(tmp_path, *evil_pair())
    r = run(capsys, ["diff", a, b, "--format", "json", "--fail-on", "never"])
    doc = json.loads(r.out)

    def walk(o):
        if isinstance(o, str):
            yield o
        elif isinstance(o, dict):
            for k, v in o.items():
                yield k
                yield from walk(v)
        elif isinstance(o, list):
            for v in o:
                yield from walk(v)
    for s in walk(doc):
        assert dangerous(s) == [], s
    assert has(doc["changes"], "widening", "evil")


def test_sarif_messages_hold_no_raw_control_characters(capsys, tmp_path):
    a, b = write(tmp_path, *evil_pair())
    r = run(capsys, ["diff", a, b, "--format", "sarif", "--fail-on", "never"])
    doc = json.loads(r.out)
    for res in doc["runs"][0]["results"]:
        assert dangerous(res["message"]["text"]) == []
    assert dangerous(r.out) == []


def test_error_messages_with_hostile_names_are_safe_too(capsys, tmp_path):
    hostile = tmp_path / "bad\u202ename\x1b[2J.toml"
    hostile.write_text("[gateway\n")
    good = tmp_path / "good.toml"
    good.write_text(toml(base()))
    r = run(capsys, ["diff", hostile, good])
    assert r.rc == 2 and dangerous(r.both) == [] and "\x1b" not in r.both and "Traceback" not in r.both


# =========================================================================== text output
def test_text_groups_widening_first_with_a_line_per_change_and_a_summary(capsys, tmp_path):
    a, b = write(tmp_path, base(), mixed_new())
    out = run(capsys, ["diff", a, b, "--format", "text", "--fail-on", "never"]).out
    # widening (the added host) is listed before the narrowing (max_calls lowered) and the changed (audit_log)
    host, narrowing, changed = out.find("zz-wide.example"), out.find("max_calls"), out.find("audit_log")
    assert 0 <= host and 0 <= narrowing and 0 <= changed, out
    assert host < narrowing and host < changed, out
    for word in ("widening", "changed", "narrowing"):
        assert re.search(rf"(?i)\b{word}\b", out), word


def test_text_line_shows_path_and_old_to_new_values(capsys, tmp_path):
    a, b = write(tmp_path, base(), mut(_gw(max_calls=99)))
    r = run(capsys, ["diff", a, b, "--format", "text", "--fail-on", "never"])
    lines = [ln for ln in r.out.splitlines() if "max_calls" in ln and "max_calls_per_tool" not in ln]
    assert lines, r.out
    ln = lines[0]
    assert "50" in ln and "99" in ln and ("→" in ln or "->" in ln), ln


def test_text_summary_has_the_counts_per_level(capsys, tmp_path):
    new = mut(_gw(max_calls=99), _gw(max_calls_per_tool=40), _gw(max_rejected=10))
    a, b = write(tmp_path, base(), new)
    r = run(capsys, ["diff", a, b, "--format", "text", "--fail-on", "never"])
    assert re.search(r"(?i)widening\W{0,6}2\b|\b2\W{1,3}widening", r.out), r.out
    assert re.search(r"(?i)narrowing\W{0,6}1\b|\b1\W{1,3}narrowing", r.out), r.out


def test_long_values_are_shortened_in_text(capsys, tmp_path):
    huge = "h" * 200_000 + ".example"
    new = mut(_gw(egress_allow=["yourcompany.example", "docs.example", huge]),
              _srv("fs", command=["python", "fs.py", "x" * 300_000]))
    a, b = write(tmp_path, base(), new)
    r = run(capsys, ["diff", a, b, "--format", "text", "--fail-on", "never"])
    assert r.rc == 0 and len(r.out) < 60_000, len(r.out)
    assert max(len(ln) for ln in r.out.splitlines()) < 5_000


def test_no_change_text_output_says_so_without_findings(capsys, tmp_path):
    a, b = write(tmp_path, base(), base())
    r = run(capsys, ["diff", a, b, "--format", "text"])
    assert r.rc == 0 and "Traceback" not in r.both
    assert not re.search(r"(?i)widening\W{0,6}[1-9]", r.out)


# =========================================================================== JSON form
def _assert_sorted(raw: str):
    def hook(pairs):
        keys = [k for k, _ in pairs]
        assert keys == sorted(keys), keys
        return dict(pairs)
    return json.loads(raw, object_pairs_hook=hook)


def test_json_form(capsys, tmp_path):
    a, b = write(tmp_path, base(), mixed_new())
    r = run(capsys, ["diff", a, b, "--format", "json", "--fail-on", "never"])
    doc = _assert_sorted(r.out)
    assert set(doc) == {"diff_version", "old", "new", "changes", "summary"}
    assert doc["diff_version"] == 1
    for side, f in (("old", a), ("new", b)):
        assert set(doc[side]) == {"path", "sha256"}
        assert doc[side]["sha256"] == sha(f) == Policy.load(f).source_sha256
        assert doc[side]["path"].endswith(f.name)
    assert set(doc["summary"]) == {"widening", "changed", "narrowing"}
    assert all(isinstance(v, int) and not isinstance(v, bool) for v in doc["summary"].values())
    assert doc["changes"], "expected findings"
    for c in doc["changes"]:
        assert set(c) == {"kind", "severity", "path", "old", "new", "note"}, c
        assert c["severity"] in SEVERITIES
        assert isinstance(c["kind"], str) and c["kind"] and isinstance(c["path"], str) and c["path"]
        assert c["note"] is None or isinstance(c["note"], str)
    assert doc["summary"] == {s: count(doc["changes"], s) for s in SEVERITIES}


def test_json_changes_are_sorted_by_level_path_and_kind(capsys, tmp_path):
    a, b = write(tmp_path, base(), mixed_new())
    doc = json.loads(run(capsys, ["diff", a, b, "--format", "json", "--fail-on", "never"]).out)
    ch = doc["changes"]
    assert len(ch) >= 8
    semantic = {"widening": 0, "changed": 1, "narrowing": 2}
    alpha = {"changed": 0, "narrowing": 1, "widening": 2}
    keys = [(c["severity"], c["path"], c["kind"]) for c in ch]
    ok = False
    for rank in (semantic, alpha):
        if keys == sorted(keys, key=lambda k: (rank[k[0]], k[1], k[2])):
            ok = True
    assert ok, keys


def test_json_old_and_new_are_json_values(capsys, tmp_path):
    a, b = write(tmp_path, base(), mut(_gw(max_calls=99), _ctl(egress=False), _gw(egress_allow=["a.example"])))
    ch = json.loads(run(capsys, ["diff", a, b, "--format", "json", "--fail-on", "never"]).out)["changes"]
    mc = [c for c in ch if "max_calls" in c["path"] and "per_tool" not in c["path"]]
    assert mc and mc[0]["old"] == 50 and mc[0]["new"] == 99, mc
    eg = [c for c in ch if "egress" in c["path"] and "allow" not in c["path"]]
    assert eg and eg[0]["old"] is True and eg[0]["new"] is False, eg


def test_json_is_valid_with_an_empty_change_list(capsys, tmp_path):
    a, b = write(tmp_path, base(), base())
    doc = _assert_sorted(run(capsys, ["diff", a, b, "--format", "json"]).out)
    assert doc["changes"] == [] and doc["summary"] == {"changed": 0, "narrowing": 0, "widening": 0}


def test_json_paths_name_the_server_and_tool(capsys, tmp_path):
    a, b = write(tmp_path, base(), mut(_tool("mail", "send_email", effect="none"), _srv("web", trust="internal")))
    ch = json.loads(run(capsys, ["diff", a, b, "--format", "json", "--fail-on", "never"]).out)["changes"]
    paths = [c["path"] for c in ch]
    assert any("mail" in p and "send_email" in p and "effect" in p for p in paths), paths
    assert any("web" in p and "trust" in p for p in paths), paths


# =========================================================================== SARIF
def test_sarif_minimum_schema(capsys, tmp_path):
    a, b = write(tmp_path, base(), mixed_new())
    r = run(capsys, ["diff", a, b, "--format", "sarif", "--fail-on", "never"])
    doc = json.loads(r.out)
    assert doc["version"] == "2.1.0"
    assert isinstance(doc["runs"], list) and len(doc["runs"]) == 1
    run0 = doc["runs"][0]
    assert run0["tool"]["driver"]["name"] == "mcpwarden-gate"
    rule_ids = {x["id"] for x in run0["tool"]["driver"].get("rules", [])}
    results = run0["results"]
    assert results
    levels = {"D001": "error", "D002": "warning", "D003": "note"}
    for res in results:
        assert res["ruleId"] in levels, res
        assert res["level"] == levels[res["ruleId"]], res
        assert isinstance(res["message"]["text"], str) and res["message"]["text"]
        loc = res["locations"][0]["physicalLocation"]
        uri = loc["artifactLocation"]["uri"]
        assert uri.endswith("new.toml") and not uri.endswith("old.toml"), uri
        line = loc["region"]["startLine"]
        assert isinstance(line, int) and not isinstance(line, bool) and line >= 1
    if rule_ids:
        assert {x["ruleId"] for x in results} <= rule_ids


def test_sarif_results_match_the_levels_of_the_findings(capsys, tmp_path):
    a, b = write(tmp_path, base(), mixed_new())
    doc_j = json.loads(run(capsys, ["diff", a, b, "--format", "json", "--fail-on", "never"]).out)
    results = json.loads(run(capsys, ["diff", a, b, "--format", "sarif", "--fail-on", "never"]).out)["runs"][0]["results"]
    by = {"D001": 0, "D002": 0, "D003": 0}
    for res in results:
        by[res["ruleId"]] += 1
    assert by["D001"] == doc_j["summary"]["widening"]
    assert by["D002"] == doc_j["summary"]["changed"]
    assert by["D003"] in (0, doc_j["summary"]["narrowing"])          # narrowing: optional as a note


def test_sarif_for_a_narrowing_only_diff_has_only_notes_or_nothing(capsys, tmp_path):
    a, b = write(tmp_path, base(), mut(_gw(max_calls=10), _ctl(approval="deny")))
    r = run(capsys, ["diff", a, b, "--format", "sarif"])
    assert r.rc == 0
    for res in json.loads(r.out)["runs"][0]["results"]:
        assert res["ruleId"] == "D003" and res["level"] == "note"


def test_sarif_location_points_to_the_new_file_not_the_old(capsys, tmp_path):
    old_dir, new_dir = tmp_path / "olddir", tmp_path / "newdir"
    old_dir.mkdir(), new_dir.mkdir()
    (old_dir / "policy.toml").write_text(toml(base()))
    (new_dir / "policy.toml").write_text(toml(mut(_gw(max_calls=99))))
    r = run(capsys, ["diff", old_dir / "policy.toml", new_dir / "policy.toml", "--format", "sarif", "--fail-on", "never"])
    uris = [res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            for res in json.loads(r.out)["runs"][0]["results"]]
    assert uris and all("newdir" in u and "olddir" not in u for u in uris), uris


@unclear("'startLine = line of the changed key, if it can be determined' leaves open when it can be")
def test_sarif_start_line_is_the_line_of_the_changed_key(capsys, tmp_path):
    new_text = toml(mut(_gw(max_calls=99)))
    line_no = next(i for i, ln in enumerate(new_text.splitlines(), 1) if ln.startswith("max_calls ="))
    a, b = write(tmp_path, toml(base()), new_text)
    res = json.loads(run(capsys, ["diff", a, b, "--format", "sarif"]).out)["runs"][0]["results"]
    mine = [x for x in res if "max_calls" in json.dumps(x) and "per_tool" not in json.dumps(x)]
    assert mine and mine[0]["locations"][0]["physicalLocation"]["region"]["startLine"] == line_no


def test_sarif_has_no_timestamps_or_invocation_times(capsys, tmp_path):
    a, b = write(tmp_path, base(), mixed_new())
    raw = run(capsys, ["diff", a, b, "--format", "sarif", "--fail-on", "never"]).out
    assert not re.search(r"\d{4}-\d\d-\d\dT\d\d:\d\d", raw)
    assert "startTimeUtc" not in raw and "endTimeUtc" not in raw


# =========================================================================== determinism
@pytest.mark.parametrize("fmt", ["text", "json", "sarif"])
def test_same_inputs_same_bytes(fmt, capsys, tmp_path):
    a, b = write(tmp_path, base(), mixed_new())
    outs = {run(capsys, ["diff", a, b, "--format", fmt, "--fail-on", "never"]).out for _ in range(3)}
    assert len(outs) == 1


@pytest.mark.parametrize("fmt", ["text", "json", "sarif"])
def test_same_bytes_across_hash_seeds(fmt, tmp_path):
    a, b = write(tmp_path, base(), mixed_new())
    outs = {sp(["diff", a, b, "--format", fmt, "--fail-on", "never"], env_extra={"PYTHONHASHSEED": seed}).stdout
            for seed in ("0", "1", "2", "12345")}
    assert len(outs) == 1 and next(iter(outs))


@pytest.mark.parametrize("fmt", ["text", "json", "sarif"])
def test_file_output_equals_stdout_output(fmt, capsys, tmp_path):
    a, b = write(tmp_path, base(), mixed_new())
    on_stdout = run(capsys, ["diff", a, b, "--format", fmt, "--fail-on", "never", "--out", "-"]).out
    out = tmp_path / "result"
    r = run(capsys, ["diff", a, b, "--format", fmt, "--fail-on", "never", "--out", out])
    assert r.rc == 0
    assert out.read_bytes() == on_stdout.encode("utf-8")


# =========================================================================== --out
def test_out_dash_writes_to_stdout(capsys, tmp_path):
    a, b = write(tmp_path, base(), mixed_new())
    r = run(capsys, ["diff", a, b, "--format", "json", "--out", "-", "--fail-on", "never"])
    assert json.loads(r.out)["summary"]["widening"] >= 1
    assert sorted(p.name for p in tmp_path.iterdir()) == ["new.toml", "old.toml"]


def test_out_writes_a_file_with_mode_0600_and_no_leftovers(capsys, tmp_path):
    a, b = write(tmp_path, base(), mixed_new())
    out = tmp_path / "result.json"
    old_umask = os.umask(0)                       # a permissive umask must not widen the mode
    try:
        r = run(capsys, ["diff", a, b, "--format", "json", "--out", out, "--fail-on", "never"])
    finally:
        os.umask(old_umask)
    assert r.rc == 0
    assert stat.S_IMODE(out.stat().st_mode) == 0o600
    assert json.loads(out.read_text())["diff_version"] == 1
    assert sorted(p.name for p in tmp_path.iterdir()) == ["new.toml", "old.toml", "result.json"]


def test_out_keeps_the_exit_code_of_the_comparison(capsys, tmp_path):
    a, b = write(tmp_path, base(), mixed_new())
    out = tmp_path / "result.json"
    assert run(capsys, ["diff", a, b, "--format", "json", "--out", out]).rc == 1
    assert out.exists()


def test_existing_out_file_is_refused_without_force(capsys, tmp_path):
    a, b = write(tmp_path, base(), mixed_new())
    out = tmp_path / "result.json"
    out.write_text("precious")
    r = run(capsys, ["diff", a, b, "--format", "json", "--out", out])
    assert r.rc == 2 and out.read_text() == "precious" and "Traceback" not in r.both
    assert "result.json" in r.both and "force" in r.both.lower()


def test_force_replaces_an_existing_out_file_with_mode_0600(capsys, tmp_path):
    a, b = write(tmp_path, base(), mixed_new())
    out = tmp_path / "result.json"
    out.write_text("old content")
    os.chmod(out, 0o644)
    r = run(capsys, ["diff", a, b, "--format", "json", "--out", out, "--force", "--fail-on", "never"])
    assert r.rc == 0
    assert json.loads(out.read_text())["diff_version"] == 1
    assert stat.S_IMODE(out.stat().st_mode) == 0o600
    assert sorted(p.name for p in tmp_path.iterdir()) == ["new.toml", "old.toml", "result.json"]


def _alias(kind, target: Path, tmp_path: Path, monkeypatch):
    if kind == "direct":
        return target
    if kind == "dotdot":
        (tmp_path / "sub").mkdir(exist_ok=True)
        return tmp_path / "sub" / ".." / target.name
    if kind == "relative":
        monkeypatch.chdir(tmp_path)
        return Path(target.name)
    if kind == "hardlink":
        link = tmp_path / "hardlink.out"
        os.link(target, link)
        return link
    if kind == "symlink":
        link = tmp_path / "symlink.out"
        link.symlink_to(target)
        return link
    raise AssertionError(kind)


@pytest.mark.parametrize("force", [False, True])
@pytest.mark.parametrize("alias", ["direct", "dotdot", "relative",
                                   pytest.param("hardlink", marks=unclear("a hard link is another name of the input; `scan` refuses it, the spec for diff says only 'like scan'")),
                                   "symlink"])
@pytest.mark.parametrize("which", ["old", "new"])
def test_out_never_overwrites_an_input(which, alias, force, capsys, tmp_path, monkeypatch):
    a, b = write(tmp_path, base(), mixed_new())
    target = a if which == "old" else b
    before = (sha(a), sha(b))
    out = _alias(alias, target, tmp_path, monkeypatch)
    argv = ["diff", a, b, "--format", "json", "--out", out] + (["--force"] if force else [])
    r = run(capsys, argv)
    assert r.rc == 2, r.both
    assert (sha(a), sha(b)) == before
    assert "Traceback" not in r.both


def test_out_symlink_is_refused_and_its_target_untouched(capsys, tmp_path):
    a, b = write(tmp_path, base(), mixed_new())
    victim = tmp_path / "victim.txt"
    victim.write_text("keep me")
    link = tmp_path / "link.json"
    link.symlink_to(victim)
    for force in (False, True):
        argv = ["diff", a, b, "--format", "json", "--out", link] + (["--force"] if force else [])
        assert run(capsys, argv).rc == 2
        assert victim.read_text() == "keep me" and link.is_symlink()


def test_out_dangling_symlink_is_refused_and_nothing_is_created(capsys, tmp_path):
    a, b = write(tmp_path, base(), mixed_new())
    target = tmp_path / "not-yet"
    link = tmp_path / "dangling.json"
    link.symlink_to(target)
    r = run(capsys, ["diff", a, b, "--format", "json", "--out", link, "--force"])
    assert r.rc == 2 and not target.exists()


def test_out_in_a_missing_directory_is_exit_2(capsys, tmp_path):
    a, b = write(tmp_path, base(), mixed_new())
    r = run(capsys, ["diff", a, b, "--format", "json", "--out", tmp_path / "no" / "such" / "result.json"])
    assert r.rc == 2 and "Traceback" not in r.both


def test_out_a_directory_is_exit_2(capsys, tmp_path):
    a, b = write(tmp_path, base(), mixed_new())
    d = tmp_path / "adir"
    d.mkdir()
    for force in (False, True):
        r = run(capsys, ["diff", a, b, "--format", "json", "--out", d] + (["--force"] if force else []))
        assert r.rc == 2 and d.is_dir() and "Traceback" not in r.both


def test_out_failure_is_not_a_partial_file(capsys, tmp_path):
    a, b = write(tmp_path, base(), mixed_new())
    d = tmp_path / "ro"
    d.mkdir()
    os.chmod(d, 0o500)
    try:
        if os.access(d, os.W_OK):
            pytest.skip("directory permissions are not enforced here (root?)")
        r = run(capsys, ["diff", a, b, "--format", "json", "--out", d / "result.json"])
        assert r.rc == 2 and "Traceback" not in r.both
        assert list(d.iterdir()) == []
    finally:
        os.chmod(d, 0o700)


# =========================================================================== subprocess: the real command
def test_subprocess_exit_codes_and_streams(tmp_path):
    a, b = write(tmp_path, base(), mixed_new())
    r = sp(["diff", a, b, "--format", "json"])
    assert r.returncode == 1 and json.loads(r.stdout)["summary"]["widening"] >= 1
    r = sp(["diff", a, b, "--format", "json", "--fail-on", "never"])
    assert r.returncode == 0
    r = sp(["diff", a, tmp_path / "missing.toml"])
    assert r.returncode == 2 and b"Traceback" not in r.stderr and b"missing.toml" in r.stderr + r.stdout


def test_subprocess_same_file_is_clean(tmp_path):
    a, _ = write(tmp_path, base(), base())
    r = sp(["diff", a, a, "--fail-on", "changed"])
    assert r.returncode == 0 and b"Traceback" not in r.stderr


def test_subprocess_works_from_another_working_directory(tmp_path):
    a, b = write(tmp_path, base(), mixed_new())
    other = tmp_path / "elsewhere"
    other.mkdir()
    r = sp(["diff", a, b, "--format", "json", "--fail-on", "never"], cwd=other)
    assert r.returncode == 0 and json.loads(r.stdout)["old"]["path"].endswith("old.toml")
