"""Review 5a: findings R1-R12 of the reviewer (diff, explain, log reading, policy errors, UI version skew).

Written before the fix (red first). Anything that could hang (FIFO, device, huge file) runs in a subprocess
with a hard timeout; the rest calls the code directly. Decisions: docs/SPEC-diff-explain.md, "Entscheidungen
(Review 5a)"; limits: docs/diff-explain-limits.md.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import textwrap
import time
from pathlib import Path

import pytest

from mcpwarden_gate import evidence as ev
from mcpwarden_gate import policydiff as pd
from mcpwarden_gate.__main__ import main
from mcpwarden_gate.config import Policy
from mcpwarden_gate.pinning import LockFile, command_fingerprint
from mcpwarden_gate.policy import Session, decide, derive

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
STATIC = ROOT / "ui" / "src" / "mcpwarden_ui" / "static"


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
    except SystemExit as exc:
        code = exc.code
        rc = code if isinstance(code, int) else (0 if code is None else 2)
    cap = capsys.readouterr()
    return Res(rc, cap.out, cap.err)


def sp(args, timeout=30, cwd=None):
    """The CLI in a subprocess with a hard timeout: a hang is a failure, not a stuck test run."""
    env = {**os.environ, "PYTHONPATH": str(SRC)}
    try:
        r = subprocess.run([sys.executable, "-m", "mcpwarden_gate", *[str(a) for a in args]], capture_output=True,
                           timeout=timeout, env=env, cwd=cwd, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        pytest.fail(f"hang: {args[:3]} still running after {timeout}s")
    return Res(r.returncode, r.stdout.decode("utf-8", "replace"), r.stderr.decode("utf-8", "replace"))


def py(code: str, timeout=30):
    env = {**os.environ, "PYTHONPATH": str(SRC)}
    try:
        r = subprocess.run([sys.executable, "-c", textwrap.dedent(code)], capture_output=True, timeout=timeout, env=env,
                           stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        pytest.fail(f"hang: python snippet still running after {timeout}s")
    return Res(r.returncode, r.stdout.decode("utf-8", "replace"), r.stderr.decode("utf-8", "replace"))


# =========================================================================== policy text
def P(trust="third_party", gw="", ctl="", env="", tools="", extra="", send=True) -> str:
    return f"""
[gateway]
owner = "o@x.example"
egress_allow = ["a.example"]
{gw}
[controls]
pinning = false
{ctl}
[servers.s]
command = ["python", "s.py"]
trust = "{trust}"
{env}
{tools}
[servers.t]
command = ["python", "t.py"]
[profiles.p]
allow = ["s.send"]
{extra}
"""


def tool(body: str, name="send") -> str:
    return f"[servers.s.tools.{name}]\n{body}\n"


def changes(tmp_path, old_text, new_text):
    a, b = tmp_path / "old.toml", tmp_path / "new.toml"
    a.write_text(old_text, encoding="utf-8")
    b.write_text(new_text, encoding="utf-8")
    return pd.compare(pd.load_side(str(a)), pd.load_side(str(b)))


def sev_at(chs, suffix):
    return sorted(c.severity for c in chs if c.path.endswith(suffix))


# =========================================================================== R1: recipient_args
def ra(items):
    return "" if items is None else f"recipient_args = {json.dumps(items)}\n"


@pytest.mark.parametrize("old,new,expected", [
    ([], ["to"], ["widening"]),                              # nothing was classified: from now on the rest is not scanned
    (None, ["to"], ["widening"]),
    (["to"], ["to", "cc"], ["narrowing"]),                   # only more elements in a list that was not empty
    (["to", "cc"], ["to"], ["widening"]),                    # an element removed
    (["to"], [], ["widening"]),                              # not empty -> empty
    (["to"], None, ["widening"]),
    (["to"], ["cc"], ["narrowing", "widening"]),             # one removed, one added to a non-empty list
])
def test_r1_recipient_args_direction(tmp_path, old, new, expected):
    base = 'effect = "communication"\nlabels = ["U"]\n'
    chs = changes(tmp_path, P(tools=tool(base + ra(old))), P(tools=tool(base + ra(new))))
    assert sev_at(chs, "recipient_args") == expected, [(c.kind, c.severity, c.path) for c in chs]


def test_r1_empty_to_non_empty_says_what_stops_being_checked(tmp_path):
    chs = changes(tmp_path, P(tools=tool('effect = "communication"\n' + ra([]))),
                  P(tools=tool('effect = "communication"\n' + ra(["to"]))))
    note = " ".join(c.note for c in chs if c.path.endswith("recipient_args"))
    assert re.search(r"no longer scanned", note), note
    assert "owner_reply_ok" not in note        # not set: nothing to say about it


def test_r1_note_names_owner_reply_ok_when_it_is_set(tmp_path):
    b = 'effect = "communication"\nowner_reply_ok = true\n'
    chs = changes(tmp_path, P(tools=tool(b)), P(tools=tool(b + ra(["to"]))))
    note = " ".join(c.note for c in chs if c.path.endswith("recipient_args"))
    assert "owner_reply_ok" in note and "effective" in note, note


def test_r1_the_widening_is_real_a_dead_owner_reply_ok_becomes_live(tmp_path):
    """The change the reviewer found: the gateway really lets the owner mail through after it."""
    base = 'effect = "communication"\nlabels = ["U"]\nowner_reply_ok = true\n'
    a, b = tmp_path / "old.toml", tmp_path / "new.toml"
    a.write_text(P(tools=tool(base)).replace("o@x.example", "o@a.example"), encoding="utf-8")
    b.write_text(P(tools=tool(base + ra(["to"]))).replace("o@x.example", "o@a.example"), encoding="utf-8")
    out = []
    for path in (a, b):
        pol = Policy.load(path)
        info = derive("third_party", {"name": "send"}, pol.servers["s"].tools["send"], "s.send")
        info.status = "pinned"
        out.append(decide(info, {"to": "o@a.example"}, Session(labels={"U", "D"}), pol, "p").verdict)
    assert out == ["approve", "allow"], out
    chs = pd.compare(pd.load_side(str(a)), pd.load_side(str(b)))
    assert "widening" in sev_at(chs, "recipient_args")
    assert main(["diff", str(a), str(b), "--format", "json", "--out", str(tmp_path / "x.json")]) == 1


# =========================================================================== R2: trust
@pytest.mark.parametrize("old,new", [("internal", "third_party"), ("third_party", "internal")])
def test_r2_any_change_of_trust_is_widening(tmp_path, old, new):
    chs = changes(tmp_path, P(trust=old), P(trust=new))
    assert sev_at(chs, "trust") == ["widening"], [(c.kind, c.severity) for c in chs]
    note = " ".join(c.note for c in chs if c.path.endswith("trust"))
    assert "default" in note, note


# =========================================================================== R3: internal servers
FULL = 'effect = "communication"\nlabels = ["U"]\nrecipient_args = ["to"]\n'


def test_r3_internal_removed_entry_is_widening(tmp_path):
    chs = changes(tmp_path, P("internal", tools=tool(FULL)), P("internal"))
    assert sev_at(chs, "tools.send") == ["widening"], [(c.kind, c.severity, c.path) for c in chs]


def test_r3_internal_removed_effect_field_is_widening(tmp_path):
    chs = changes(tmp_path, P("internal", tools=tool(FULL)),
                  P("internal", tools=tool('labels = ["U"]\nrecipient_args = ["to"]\n')))
    assert sev_at(chs, "send.effect") == ["widening"]


def test_r3_internal_removed_labels_field_is_widening(tmp_path):
    chs = changes(tmp_path, P("internal", tools=tool(FULL)),
                  P("internal", tools=tool('effect = "communication"\nrecipient_args = ["to"]\n')))
    assert sev_at(chs, "send.labels") == ["widening"]


def test_r3_internal_added_entry_at_or_above_default_stays_changed(tmp_path):
    chs = changes(tmp_path, P("internal"), P("internal", tools=tool('effect = "state"\nlabels = ["U"]\n')))
    assert {c.severity for c in chs if "send" in c.path} == {"changed"}, [(c.kind, c.severity, c.path) for c in chs]


def test_r3_internal_added_entry_below_default_is_widening(tmp_path):
    chs = changes(tmp_path, P("internal"), P("internal", tools=tool('effect = "none"\nlabels = []\n')))
    assert "widening" in {c.severity for c in chs if "send" in c.path}


def test_r3_third_party_removed_default_entry_stays_changed(tmp_path):
    chs = changes(tmp_path, P(tools=tool('effect = "communication"\nlabels = ["U"]\n')), P())
    assert {c.severity for c in chs if "send" in c.path} == {"changed"}


def test_r3_internal_field_added_at_default_is_not_widening(tmp_path):
    chs = changes(tmp_path, P("internal", tools=tool('labels = ["U"]\n')),
                  P("internal", tools=tool('effect = "destructive"\nlabels = ["U"]\n')))
    assert "widening" not in {c.severity for c in chs}


# =========================================================================== R4: paths and environment
@pytest.mark.parametrize("old_gw,new_gw,expected", [
    ("", 'root = "evil"', ["widening"]),
    ('root = "a"', 'root = "b"', ["widening"]),
    ('lockfile = "a.json"', 'lockfile = "b.json"', ["widening"]),
    ('audit_log = "a.jsonl"', "", ["widening"]),
    ('audit_log = "a.jsonl"', 'audit_log = "/dev/null"', ["widening"]),
    ('audit_log = "a.jsonl"', 'audit_log = "other.jsonl"', ["changed"]),
    ("", 'lockfile = "mcp.lock.json"', []),                      # missing = the default value
    ('lockfile = "mcp.lock.json"', "", []),
    ("", 'lockfile = "./mcp.lock.json"', []),
    ("", 'root = "."', []),
    ("", 'root = "./"', []),
])
def test_r4_paths(tmp_path, old_gw, new_gw, expected):
    chs = changes(tmp_path, P(gw=old_gw), P(gw=new_gw))
    assert sorted(c.severity for c in chs if c.path.startswith("gateway.")) == expected, \
        [(c.kind, c.severity, c.path) for c in chs]


@pytest.mark.parametrize("name", ["LD_PRELOAD", "PYTHONPATH", "NODE_OPTIONS", "PATH"])
def test_r4_env_name_added_and_value_changed_are_widening(tmp_path, name):
    added = changes(tmp_path, P(), P(env=f'env = {{ {name} = "/x" }}'))
    assert sev_at(added, f"env.{name}") == ["widening"]
    value = changes(tmp_path, P(env=f'env = {{ {name} = "/x" }}'), P(env=f'env = {{ {name} = "/y" }}'))
    assert sev_at(value, f"env.{name}") == ["widening"]


def test_r4_env_name_removed_stays_changed(tmp_path):
    chs = changes(tmp_path, P(env='env = { A = "1" }'), P())
    assert sev_at(chs, "env.A") == ["changed"]


@pytest.mark.parametrize("old_gw,new_gw", [("", 'root = "evil"'), ('lockfile = "a"', 'lockfile = "b"')])
def test_r4_the_ci_default_now_fails(tmp_path, old_gw, new_gw):
    a, b = tmp_path / "old.toml", tmp_path / "new.toml"
    a.write_text(P(gw=old_gw), encoding="utf-8")
    b.write_text(P(gw=new_gw), encoding="utf-8")
    assert main(["diff", str(a), str(b), "--out", str(tmp_path / "o.txt")]) == 1


# =========================================================================== R5: run time of the rename detection
def _many(n, tools, prefix):
    out = ['[gateway]\nowner = "o@x"\n[controls]\n']
    for i in range(n):
        out.append(f'[servers.{prefix}{i}]\ncommand = ["python", "same.py"]\n')
        for t in range(tools):
            out.append(f'[servers.{prefix}{i}.tools.t{t}]\neffect = "state"\nrecipient_args = ["{prefix}x{i}_{t}"]\n')
    return "".join(out)


def _timed_diff(tmp_path, n, tools):
    a, b = tmp_path / "po.toml", tmp_path / "pn.toml"
    a.write_text(_many(n, tools, "a"))
    b.write_text(_many(n, tools, "b"))
    t = time.time()
    r = sp(["diff", a, b, "--format", "json", "--fail-on", "never"], timeout=120)
    return r, time.time() - t, a.stat().st_size


def test_r5_two_thousand_servers_with_the_same_command_take_under_three_seconds(tmp_path):
    r, took, _ = _timed_diff(tmp_path, 2000, 2)
    assert r.rc == 0, r.err
    assert took < 3, took


def test_r5_a_four_megabyte_policy_takes_under_ten_seconds(tmp_path):
    tools = 1
    while len(_many(2000, tools + 1, "a")) < 3_900_000 and tools < 60:
        tools += 1
    r, took, size = _timed_diff(tmp_path, 2000, tools)
    assert 3_000_000 < size <= 4 * 1024 * 1024, size
    assert r.rc == 0, r.err
    assert took < 10, took


def test_r5_identical_signatures_are_paired_in_sorted_order(tmp_path):
    def text(prefix):
        return '[gateway]\nowner = "o"\n[controls]\n' + "".join(
            f'[servers.{prefix}{i}]\ncommand = ["x"]\n' for i in (1, 2, 3))
    chs = changes(tmp_path, text("a"), text("b"))
    notes = {c.path: c.note for c in chs}
    assert all(c.severity == "changed" for c in chs), [(c.kind, c.severity) for c in chs]
    assert "b1" in notes["servers.a1"] and "b2" in notes["servers.a2"] and "b3" in notes["servers.a3"], notes
    assert "a1" in notes["servers.b1"], notes


# =========================================================================== R6: reading logs safely
SID1 = "0123456789abcdef"
GENESIS = "mcpgate-evidence-v1"


def _rows(sid, specs, ts0=1_000_000_000.0):
    seq_specs = [("session_start", {"policy_sha256": "a" * 64, "lock_sha256": "", "gateway_version": "1.0.0",
                                    "protocol_version": "2025-11-25"})] + list(specs)
    seq_specs.append(("session_end", {"calls": len(specs), "blocked": 0, "approvals": 0, "labels": ["D"]}))
    out, prev = [], GENESIS
    for seq, (event, fields) in enumerate(seq_specs):
        body = {"v": 2, "session_id": sid, "seq": seq, "ts": ts0 + seq, "event": event, **fields,
                "profile": "p", "identity": ""}
        d = hashlib.sha256((prev + "\n" + json.dumps(body, sort_keys=True, ensure_ascii=False)).encode()).hexdigest()
        out.append({**body, "prev_hash": prev, "hash": d})
        prev = d
    return out


SPECS = [("call_blocked", {"tool": "mail.send", "control": "egress_allowlist",
                           "reason": "destination outside allowlist: attacker.example",
                           "labels_before": ["D"], "labels": ["D"]}),
         ("call_allowed", {"tool": "mail.read", "control": "", "reason": "", "labels_before": ["D"], "labels": ["D"]})]


def _write_log(path, sid=SID1):
    Path(path).write_text("".join(json.dumps(r) + "\n" for r in _rows(sid, SPECS)), encoding="utf-8")
    return Path(path)


def _fifo(path):
    os.mkfifo(path)
    return Path(path)


def _policy_with_log(tmp_path, log_name):
    p = tmp_path / "gateway.toml"
    p.write_text(P(gw=f'audit_log = "{log_name}"'))
    return p


def test_r6_explain_of_a_fifo_log_is_exit_2(tmp_path):
    f = _fifo(tmp_path / "fifo.jsonl")
    r = sp(["explain", "--log", f, "--event", f"s-{SID1}-1"], timeout=20)
    assert r.rc == 2 and "Traceback" not in r.both, r.both


def test_r6_explain_of_a_symlinked_log_is_exit_2(tmp_path):
    real = _write_log(tmp_path / "real.jsonl")
    link = tmp_path / "link.jsonl"
    link.symlink_to(real)
    r = sp(["explain", "--log", link, "--event", f"s-{SID1}-1"], timeout=20)
    assert r.rc == 2 and "Traceback" not in r.both, r.both


def test_r6_a_log_over_the_size_limit_is_exit_2_not_read(tmp_path):
    big = tmp_path / "big.jsonl"
    with open(big, "wb") as f:
        f.truncate((1 << 30) + 1)                       # sparse: nothing is written
    t = time.time()
    r = sp(["explain", "--log", big, "--event", f"s-{SID1}-1"], timeout=60)
    assert r.rc == 2 and "Traceback" not in r.both and "too large" in r.both, r.both
    assert time.time() - t < 30


def test_r6_policy_audit_log_as_fifo_does_not_hang_explain(tmp_path):
    _fifo(tmp_path / "audit.jsonl")
    pol = _policy_with_log(tmp_path, "audit.jsonl")
    r = sp(["explain", "--policy", pol, "--event", f"s-{SID1}-1"], timeout=20)
    assert r.rc == 2 and "Traceback" not in r.both, r.both


def test_r6_policy_audit_log_as_fifo_does_not_hang_evidence(tmp_path):
    _fifo(tmp_path / "audit.jsonl")
    pol = _policy_with_log(tmp_path, "audit.jsonl")
    for extra in (["--verify-log"], []):
        r = sp(["evidence", "--policy", pol, *extra], timeout=20)
        assert r.rc == 2 and "Traceback" not in r.both, (extra, r.both)


def test_r6_report_of_a_fifo_log_is_exit_2(tmp_path):
    f = _fifo(tmp_path / "fifo.jsonl")
    r = sp(["report", "--log", f, "--out", tmp_path / "r.html"], timeout=20)
    assert r.rc == 2 and "Traceback" not in r.both, r.both


def _dir_with_fifo(tmp_path):
    d = tmp_path / "logs"
    d.mkdir()
    _write_log(d / f"{SID1}.jsonl")
    _fifo(d / "fedcba9876543210.jsonl")
    return d


def test_r6_a_fifo_in_a_log_directory_is_skipped_and_reported(tmp_path):
    d = _dir_with_fifo(tmp_path)
    r = py(f"""
        import json
        from mcpwarden_gate import evidence as ev, logmodel
        recs, bad = ev.load_log({str(d)!r})
        m = logmodel.load_model({str(d)!r})
        print(json.dumps({{"n": len(recs), "bad": bad, "codes": [f["code"] for f in m["chain"]["ordered"]],
                          "texts": [f["text"] for f in m["chain"]["ordered"] if f["code"] == "file_skipped"]}}))
    """, timeout=20)
    assert r.rc == 0, r.err
    out = json.loads(r.out.strip().splitlines()[-1])
    assert out["n"] == len(_rows(SID1, SPECS)), out
    assert "file_skipped" in out["codes"], out
    assert any("fedcba9876543210.jsonl" in t for t in out["texts"]), out
    assert any("fedcba9876543210" in b for b in out["bad"]), out        # the plain loader does not drop it silently


def test_r6_explain_in_a_directory_with_a_fifo_still_explains(tmp_path):
    d = _dir_with_fifo(tmp_path)
    r = sp(["explain", "--log", d, "--event", f"s-{SID1}-1"], timeout=20)
    assert r.rc == 0 and "egress_allowlist" in r.out, r.both


def test_r6_evidence_verify_log_of_a_directory_with_a_fifo_reports_it(tmp_path):
    d = _dir_with_fifo(tmp_path)
    pol = _policy_with_log(tmp_path, "logs")
    r = sp(["evidence", "--policy", pol, "--verify-log"], timeout=20)
    assert r.rc == 1 and "fedcba9876543210.jsonl" in r.out + r.err and "BROKEN" in r.out, r.both


def test_r6_the_size_limit_per_file_skips_in_a_directory_and_raises_for_a_file(tmp_path, monkeypatch):
    monkeypatch.setattr(ev, "MAX_LOG_FILE_BYTES", 300)
    d = tmp_path / "logs"
    d.mkdir()
    _write_log(d / f"{SID1}.jsonl")
    (d / "fedcba9876543210.jsonl").write_bytes(b"x" * 301)
    recs, bad = ev.load_log(d)
    assert recs == [] or len(recs) <= len(_rows(SID1, SPECS))
    assert any("fedcba9876543210" in b for b in bad), bad
    with pytest.raises(OSError):
        ev.load_log(d / "fedcba9876543210.jsonl")


def test_r6_normal_files_are_unchanged_bit_for_bit(tmp_path):
    log = _write_log(tmp_path / "audit.jsonl")
    recs, bad = ev.load_log(log)
    assert bad == [] and recs == [json.loads(line) for line in log.read_text().splitlines()]
    out = tmp_path / "seal.json"
    pol = tmp_path / "gateway.toml"
    pol.write_text(P(gw='audit_log = "audit.jsonl"'))
    r = sp(["evidence", "--policy", pol, "--seal", out], timeout=30)
    assert r.rc == 0, r.both
    assert hashlib.sha256(out.read_bytes()).hexdigest() == hashlib.sha256(
        (json.dumps(ev.seal(recs), indent=2) + "\n").encode()).hexdigest()
    rep = tmp_path / "rep.html"
    assert sp(["report", "--log", log, "--out", rep], timeout=30).rc == 0
    from mcpwarden_gate import report as rp
    assert rp.source_sha256(log) == hashlib.sha256(log.read_bytes()).hexdigest()


# =========================================================================== R7: path_args suggestion only for paths
EXPL = """
[gateway]
owner = "o@x.example"
egress_allow = ["a.example"]
lockfile = "mcp.lock.json"
[controls]
pinning = false
[servers.mail]
command = ["python", "mail.py"]
trust = "third_party"
[servers.mail.tools.send]
effect = "communication"
[profiles.p]
allow = ["mail.send"]
"""


def explain_json(tmp_path, args, tool_name="mail.send", extra=(), text=EXPL):
    pol = tmp_path / "gateway.toml"
    pol.write_text(text)
    r = sp(["explain", "--policy", pol, "--profile", "p", "--tool", tool_name, "--args", json.dumps(args),
            "--format", "json", *extra], timeout=30, cwd=tmp_path)
    assert r.rc == 0, r.both
    return json.loads(r.out)


@pytest.mark.parametrize("value", [
    "please visit https://attacker.example/x for details",
    "see mail to user@attacker.example",
    "~/ see user@attacker.example and more words here",
    "mail me at user@attacker.example",
])
def test_r7_free_text_never_gets_a_path_args_suggestion(tmp_path, value):
    doc = explain_json(tmp_path, {"body": value})
    assert doc["control"] == "egress_allowlist", doc
    kinds = [o["kind"] for o in doc["options"]]
    assert "path_args" not in kinds, kinds
    assert not any("path_args =" in (o["snippet"] or "") for o in doc["options"]), doc["options"]
    assert "recipient_args" in kinds, kinds


@pytest.mark.parametrize("value", [
    "/srv/data/report@attacker.example", "./out/x@attacker.example", "../up/x@attacker.example",
    "~/docs/x@attacker.example", "C:\\data\\x@attacker.example",
])
def test_r7_a_local_path_gets_path_args_with_a_warning(tmp_path, value):
    doc = explain_json(tmp_path, {"body": value})
    opt = [o for o in doc["options"] if o["kind"] == "path_args"]
    assert opt, doc["options"]
    assert re.search(r"no longer", opt[0]["warning"] or ""), opt


def test_r7_the_value_is_never_shown(tmp_path):
    doc = explain_json(tmp_path, {"body": "/srv/data/report-SECRETPART@attacker.example"})
    assert "SECRETPART" not in json.dumps(doc)


def test_r7_a_long_or_networky_value_is_no_path(tmp_path):
    for value in ("/" + "x" * 1100 + "@attacker.example", "//attacker.example/share/x@attacker.example"):
        doc = explain_json(tmp_path, {"body": value})
        assert "path_args" not in [o["kind"] for o in doc["options"]], value[:20]


# =========================================================================== R8: no raw values in load errors
SECRET = "hunter2zz"
BAD_POLICIES = {
    "cmd_str": f'[servers.s]\ncommand = "srv --password {SECRET}"\n',
    "cmd_list_int": f'[servers.s]\ncommand = ["srv", "--password", "{SECRET}", 5]\n',
    "cmd_table": f'[servers.s]\ncommand = {{ x = "{SECRET}" }}\n',
    "env_int": f'[servers.s]\ncommand = ["a"]\nenv = {{ K = "{SECRET}", N = 5 }}\n',
    "trust": f'[servers.s]\ncommand = ["a"]\ntrust = "{SECRET}"\n',
    "owner": f'[gateway]\nowner = ["{SECRET}"]\n',
    "env_pt": f'[servers.s]\ncommand = ["a"]\nenv_passthrough = "{SECRET}"\n',
    "effect": f'[servers.s]\ncommand = ["a"]\n[servers.s.tools.t]\neffect = "{SECRET}"\n',
    "labels": f'[servers.s]\ncommand = ["a"]\n[servers.s.tools.t]\nlabels = ["{SECRET}"]\n',
    "recipient_args": f'[servers.s]\ncommand = ["a"]\n[servers.s.tools.t]\nrecipient_args = "{SECRET}"\n',
    "owner_reply_ok": f'[servers.s]\ncommand = ["a"]\n[servers.s.tools.t]\nowner_reply_ok = "{SECRET}"\n',
    "both": f'[servers.s]\ncommand = ["a"]\n[servers.s.tools.t]\nrecipient_args = ["{SECRET}"]\npath_args = ["{SECRET}"]\n',
    "approval": f'[controls]\napproval = "{SECRET}"\n',
    "control_bool": f'[controls]\npinning = "{SECRET}"\n',
    "max_calls": f'[gateway]\nmax_calls = "{SECRET}"\n',
    "lockfile": f'[gateway]\nlockfile = ["{SECRET}"]\n',
    "root": f'[gateway]\nroot = ["{SECRET}"]\n',
    "egress": f'[gateway]\negress_allow = "{SECRET}"\n',
    "initial_labels": f'[gateway]\ninitial_labels = ["{SECRET}"]\n',
    "profile_allow": f'[profiles.p]\nallow = "{SECRET}"\n',
    "servers_table": f'[servers]\ns = "{SECRET}"\n',
    "gateway_not_table": f'gateway = "{SECRET}"\n',
    "toml_syntax": f'[servers.s]\ncommand = ["a", "{SECRET}\n',
}
GOOD = P()


@pytest.mark.parametrize("name", sorted(BAD_POLICIES))
def test_r8_diff_and_explain_never_print_a_value(tmp_path, capsys, name):
    bad = tmp_path / "bad.toml"
    bad.write_text(BAD_POLICIES[name])
    good = tmp_path / "good.toml"
    good.write_text(GOOD)
    for argv in (["diff", good, bad], ["diff", bad, good],
                 ["explain", "--policy", bad, "--profile", "p", "--tool", "s.t"]):
        r = run(capsys, argv)
        assert r.rc == 2, (argv[0], r.both)
        assert SECRET not in r.both and SECRET[:4] not in r.both.replace("hunter", "hunt"), (argv[0], r.both)


@pytest.mark.parametrize("name", ["cmd_str", "cmd_list_int", "env_int", "trust", "owner", "effect", "approval",
                                  "toml_syntax", "labels"])
def test_r8_run_and_review_never_print_a_value_and_exit_2(tmp_path, name):
    bad = tmp_path / "bad.toml"
    bad.write_text(BAD_POLICIES[name])
    for cmd in ("run", "review"):
        r = sp([cmd, "--policy", bad, "--profile", "p"], timeout=30, cwd=tmp_path)
        assert SECRET not in r.both and "hunter" not in r.both, (cmd, r.both)
        assert r.rc == 2 and "Traceback" not in r.both, (cmd, r.both)


def test_r8_an_unknown_key_name_may_be_named_but_is_made_visible_and_short(tmp_path, capsys):
    long_key = "k" * 300 + "‮z"
    bad = tmp_path / "bad.toml"
    bad.write_text(f'[servers.s]\ncommand = ["a"]\n"{long_key}" = 1\n', encoding="utf-8")
    good = tmp_path / "good.toml"
    good.write_text(GOOD)
    r = run(capsys, ["diff", good, bad])
    assert r.rc == 2
    assert "‮" not in r.both and len(r.err) < 700, r.err
    r = run(capsys, ["diff", good, tmp_path / "x.toml"])
    assert r.rc == 2


def test_r8_a_typo_still_gets_did_you_mean(tmp_path, capsys):
    bad = tmp_path / "bad.toml"
    bad.write_text('[servers.s]\ncommand = ["a"]\n[servers.s.tools.t]\nrecipient_arg = ["to"]\n')
    good = tmp_path / "good.toml"
    good.write_text(GOOD)
    r = run(capsys, ["diff", good, bad])
    assert r.rc == 2 and "recipient_args" in r.err and "did you mean" in r.err, r.err


def test_r8_the_message_names_the_field_and_the_type(tmp_path, capsys):
    bad = tmp_path / "bad.toml"
    bad.write_text(BAD_POLICIES["cmd_list_int"])
    good = tmp_path / "good.toml"
    good.write_text(GOOD)
    r = run(capsys, ["diff", good, bad])
    assert "command" in r.err and "int" in r.err, r.err


# =========================================================================== R9: diff --out protects more
def _prot(tmp_path):
    (tmp_path / "logs").mkdir()
    a = tmp_path / "old.toml"
    b = tmp_path / "new.toml"
    a.write_text(P(gw='lockfile = "a.lock"\naudit_log = "a.jsonl"'))
    b.write_text(P(gw='lockfile = "b.lock"\naudit_log = "logs/"'))
    for name in ("a.lock", "b.lock", "a.jsonl", "logs/s.jsonl"):
        (tmp_path / name).write_text("KEEP")
    return a, b


@pytest.mark.parametrize("target", ["a.lock", "b.lock", "a.jsonl", "logs/s.jsonl", "logs/new-file.jsonl", "old.toml",
                                    "new.toml"])
def test_r9_out_never_overwrites_these_even_with_force(tmp_path, capsys, target):
    a, b = _prot(tmp_path)
    r = run(capsys, ["diff", a, b, "--out", tmp_path / target, "--force"])
    assert r.rc == 2, (target, r.both)
    assert not (tmp_path / "logs" / "new-file.jsonl").exists()
    for name in ("a.lock", "b.lock", "a.jsonl", "logs/s.jsonl"):
        assert (tmp_path / name).read_text() == "KEEP"


def test_r9_the_log_directory_itself_is_refused(tmp_path, capsys):
    a, b = _prot(tmp_path)
    assert run(capsys, ["diff", a, b, "--out", tmp_path / "logs", "--force"]).rc == 2


def test_r9_an_ordinary_target_still_works(tmp_path, capsys):
    a, b = _prot(tmp_path)
    assert run(capsys, ["diff", a, b, "--out", tmp_path / "result.txt", "--fail-on", "never"]).rc == 0
    assert (tmp_path / "result.txt").exists()


# =========================================================================== R10: explain, server not started
PIN = EXPL.replace("pinning = false", "pinning = true")


def _lock(tmp_path, command, tools=("send",), server="mail"):
    LockFile({server: {"command": command_fingerprint(command, {}, ()), "tools": {t: "sha256:" + "1" * 64 for t in tools}}}
             ).save(tmp_path / "mcp.lock.json")


def _explain_pin(tmp_path, fmt="json"):
    pol = tmp_path / "gateway.toml"
    pol.write_text(PIN)
    r = sp(["explain", "--policy", pol, "--profile", "p", "--tool", "mail.send", "--args", "{}", "--format", fmt],
           timeout=30, cwd=tmp_path)
    return r


def test_r10_a_different_start_command_says_the_server_is_not_started(tmp_path):
    _lock(tmp_path, ["python", "other.py"])
    r = _explain_pin(tmp_path, "text")
    assert r.rc == 1, r.both
    assert re.search(r"server not started: start command differs from the lock file \(the gateway would answer: "
                     r"unknown tool\)", r.out), r.out
    doc = json.loads(_explain_pin(tmp_path).out)
    assert doc["control"] == "pinning" and doc["decision"] == "deny"
    # the reason is still decide()'s own text
    pol = Policy.load(tmp_path / "gateway.toml")
    info = derive("third_party", {"name": "send"}, pol.servers["mail"].tools["send"], "mail.send")
    info.status = "changed"
    assert doc["reason"] == decide(info, {}, Session(labels=set(pol.initial_labels)), pol, "p").reason
    assert any("server not started" in h for h in doc["hints"]), doc


def test_r10_a_server_missing_from_the_lock_says_so(tmp_path):
    _lock(tmp_path, ["python", "mail.py"], server="other")
    doc = json.loads(_explain_pin(tmp_path).out)
    assert any("server not started" in h and "not in the lock file" in h for h in doc["hints"]), doc


def test_r10_no_hint_when_the_server_would_start(tmp_path):
    _lock(tmp_path, ["python", "mail.py"], tools=())              # command fits, the tool is new
    doc = json.loads(_explain_pin(tmp_path).out)
    assert doc["control"] == "pinning"
    assert not any("server not started" in h for h in doc["hints"]), doc
    _lock(tmp_path, ["python", "mail.py"])                         # pinned: allowed
    doc = json.loads(_explain_pin(tmp_path).out)
    assert doc["decision"] == "allow" and doc["hints"] == [], doc


# =========================================================================== R11: UI version skew
HAVE_NODE = shutil.which("node") is not None


def _node(script):
    prog = "import * as L from " + json.dumps((STATIC / "logic.js").as_uri()) + ";\n" + textwrap.dedent(script) + "\n"
    f = Path(os.environ.get("TMPDIR", "/tmp")) / f"r11-{os.getpid()}.mjs"
    f.write_text(prog)
    try:
        r = subprocess.run(["node", "--experimental-default-type=module", str(f)], capture_output=True, text=True,
                           timeout=30)
    finally:
        f.unlink()
    assert r.returncode == 0, r.stderr[-1500:]
    return json.loads(r.stdout.strip().splitlines()[-1])


@pytest.mark.skipif(not HAVE_NODE, reason="node not available")
def test_r11_an_older_model_without_the_flow_fields_validates():
    out = _node("""
        const session = (extra) => ({ sid: "s", state: "open", events: 0, calls: 0, blocked: 0, asked: 0, stamped: 0,
          granted: 0, start_ts: null, end_ts: null, rule_of_two_seq: null, ...extra });
        const model = (s) => ({ model_version: 1, chain: { ok: true, ordered: [] },
          summary: { sessions: 1, calls: 0, allowed: 0, blocked: 0, asked: 0, stamped: 0, granted: 0, truncated: {} },
          sessions: [s], blocks: [], egress: [], approvals: [], quarantine: [] });
        console.log(JSON.stringify({
          old: L.validateModel(model(session({}))),
          new_null: L.validateModel(model(session({ flow_trigger_seq: null, flow_trigger_control: null, flow_trigger_in_view: false }))),
          new_set: L.validateModel(model(session({ flow_trigger_seq: 3, flow_trigger_control: "integrity", flow_trigger_in_view: true }))),
          bad_seq: L.validateModel(model(session({ flow_trigger_seq: "3" }))) !== null,
          bad_control: L.validateModel(model(session({ flow_trigger_control: 5 }))) !== null,
          bad_view: L.validateModel(model(session({ flow_trigger_in_view: "yes" }))) !== null,
        }));
    """)
    assert out["old"] is None and out["new_null"] is None and out["new_set"] is None, out
    assert out["bad_seq"] and out["bad_control"] and out["bad_view"], out


def test_r11_the_card_says_no_information_for_a_missing_field():
    text = (STATIC / "views.js").read_text(encoding="utf-8")
    assert "keine Angabe" in text and "nicht ausgelöst" in text


# =========================================================================== R12: language, symlinks, snippets
GERMAN = re.compile(r"(?i)\b(aufruf|blockiert|freigabe|erlaubt|abgelehnt|gefragt|gestempelt|ausgelöst|nicht|prüfen|"
                    r"und|oder|wird|kein|keine)\b")


def test_r12_log_look_back_is_all_english(tmp_path):
    log = _write_log(tmp_path / "audit.jsonl")
    for fmt in ("text", "json"):
        r = sp(["explain", "--log", log, "--event", f"s-{SID1}-1", "--format", fmt], timeout=20)
        assert r.rc == 0, r.both
        assert not GERMAN.search(r.out), (fmt, GERMAN.search(r.out).group(0), r.out)


def test_r12_diff_outputs_are_all_english(tmp_path):
    a, b = tmp_path / "old.toml", tmp_path / "new.toml"
    a.write_text(P(gw='audit_log = "a.jsonl"', tools=tool(FULL)))
    b.write_text(P(trust="internal", gw='lockfile = "b.lock"', env='env = { A = "1" }'))
    for fmt in ("text", "json", "sarif"):
        r = sp(["diff", a, b, "--format", fmt, "--fail-on", "never"])
        assert r.rc == 0, r.both
        assert not GERMAN.search(r.out), (fmt, GERMAN.search(r.out).group(0))


@pytest.mark.parametrize("flag", ["--args-file", "--schema"])
def test_r12_a_symlinked_input_file_is_refused_with_a_clear_message(tmp_path, flag):
    real = tmp_path / "real.json"
    real.write_text("{}")
    link = tmp_path / "link.json"
    link.symlink_to(real)
    pol = tmp_path / "gateway.toml"
    pol.write_text(EXPL)
    argv = ["explain", "--policy", pol, "--profile", "p", "--tool", "mail.send"]
    if flag == "--schema":
        argv += ["--args", "{}"]
    r = sp([*argv, flag, link], timeout=20, cwd=tmp_path)
    assert r.rc == 2 and "symlink not followed" in r.err and "Traceback" not in r.err, r.err
    ok = sp([*argv, flag, real], timeout=20, cwd=tmp_path)
    assert ok.rc in (0, 1), ok.err


def test_r12_snippet_for_an_existing_table_has_no_duplicate_header(tmp_path):
    doc = explain_json(tmp_path, {"body": "/srv/x@attacker.example"})
    snippets = [o["snippet"] for o in doc["options"] if o["kind"] in ("path_args", "recipient_args")]
    assert snippets, doc["options"]
    for s in snippets:
        assert "[servers.mail.tools.send]" in s.splitlines()[0] and s.splitlines()[0].startswith("#"), s
        assert "addition in [servers.mail.tools.send]" in s, s
        assert not any(line.strip() == "[servers.mail.tools.send]" for line in s.splitlines()), s


def test_r12_snippet_for_a_new_table_keeps_the_header(tmp_path):
    text = EXPL.replace('[servers.mail.tools.send]\neffect = "communication"\n', "")
    doc = explain_json(tmp_path, {"body": "/srv/x@attacker.example"}, text=text)
    snippets = [o["snippet"] for o in doc["options"] if o["kind"] == "path_args"]
    assert snippets and any(line.strip() == "[servers.mail.tools.send]" for line in snippets[0].splitlines()), snippets
