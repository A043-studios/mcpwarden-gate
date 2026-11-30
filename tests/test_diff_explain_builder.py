"""Smoke tests of the builder for ``diff``, ``explain`` and the flow marker (the full suite is written from the spec)."""

from __future__ import annotations

import hashlib
import json
import os

import pytest

from mcpwarden_gate import logmodel
from mcpwarden_gate.__main__ import main
from mcpwarden_gate.config import Policy
from mcpwarden_gate.policy import Session, ToolInfo, decide
from test_logmodel import SID1, allowed, blocked, ev_row, rows, write_log

BASE = """
[gateway]
owner = "me@example.com"
egress_allow = ["api.example.com", "b.example.com"]
lockfile = "a.lock.json"

[servers.fs]
command = ["npx", "-y", "fs-server", "--token", "sk-abcdefghijklmnopqrstuvwxyz123456"]
env = { API_KEY = "supersecretenvvalue" }

[servers.fs.tools.write_file]
effect = "destructive"
labels = ["U", "D"]
recipient_args = ["to"]

[profiles.default]
allow = ["fs.read_file"]
"""

SECRETS = ["sk-abcdefghijklmnopqrstuvwxyz123456", "supersecretenvvalue", "sk-OTHERSECRETabcdefghijklmnopqrstuvwxyz"]


def _write(tmp_path, name, text):
    p = tmp_path / name
    p.write_text(text)
    return str(p)


def _diff(capsys, old, new, *extra):
    rc = main(["diff", old, new, "--format", "json", *extra])
    cap = capsys.readouterr()
    return rc, (json.loads(cap.out) if cap.out.strip() else None), cap.err


def _kinds(doc, sev=None):
    return {c["kind"] for c in doc["changes"] if sev is None or c["severity"] == sev}


def test_diff_order_and_comments_are_no_change(tmp_path, capsys):
    a = _write(tmp_path, "a.toml", BASE)
    b = _write(tmp_path, "b.toml", "# a comment\n" + BASE.replace('["api.example.com", "b.example.com"]',
                                                                  '["b.example.com", "api.example.com"]'))
    rc, doc, _ = _diff(capsys, a, b)
    assert rc == 0 and doc["changes"] == [] and doc["summary"] == {"widening": 0, "changed": 0, "narrowing": 0}


def test_diff_widening_kinds_and_symmetry(tmp_path, capsys):
    new = BASE.replace('effect = "destructive"', 'effect = "state"').replace('["U", "D"]', '["D"]') \
        .replace('recipient_args = ["to"]', "").replace('["api.example.com", "b.example.com"]',
                                                         '["api.example.com", "b.example.com", "evil.example"]') \
        .replace('owner = "me@example.com"', 'owner = "x@example.com"').replace("[profiles.default]", "[controls]\nflow = false\n\n[profiles.default]") \
        .replace('"fs.read_file"]', '"fs.read_file", "fs.write_file"]')
    a, b = _write(tmp_path, "a.toml", BASE), _write(tmp_path, "b.toml", new)
    rc, fwd, _ = _diff(capsys, a, b)
    assert rc == 1
    assert {"tool_effect_lowered", "tool_labels_reduced", "tool_recipient_arg_removed", "egress_allow_added",
            "owner_changed", "control_off", "profile_tool_added"} <= _kinds(fwd, "widening")
    _, rev, _ = _diff(capsys, b, a, "--fail-on", "never")
    # a changed owner is widening in both directions; so is a recipient_args list that goes from empty to non-empty (5a, R1)
    assert _kinds(rev, "widening") == {"owner_changed", "tool_recipient_arg_added"}
    assert {c["path"] for c in fwd["changes"] if c["severity"] == "widening"} - {"gateway.owner"} - \
        {c["path"] for c in fwd["changes"] if "recipient_args" in c["path"]} <= \
        {c["path"] for c in rev["changes"] if c["severity"] == "narrowing"}


def test_diff_fail_on_matrix_and_lockfile_note(tmp_path, capsys):
    a = _write(tmp_path, "a.toml", BASE)
    b = _write(tmp_path, "b.toml", BASE.replace("a.lock.json", "b.lock.json"))
    assert _diff(capsys, a, b)[0] == 1                          # a lock file path is widening since 5a (R4)
    assert _diff(capsys, a, b, "--fail-on", "changed")[0] == 1
    assert _diff(capsys, a, b, "--fail-on", "never")[0] == 0
    rc = main(["diff", a, b])
    assert "lock file" in capsys.readouterr().out and rc == 1
    with pytest.raises(SystemExit) as exc:                       # a scan level is not a diff level (argparse exit 2)
        main(["diff", a, b, "--fail-on", "high"])
    assert exc.value.code == 2
    capsys.readouterr()


def test_diff_command_masked_env_names_only_everywhere(tmp_path, capsys):
    new = BASE.replace("sk-abcdefghijklmnopqrstuvwxyz123456", "sk-OTHERSECRETabcdefghijklmnopqrstuvwxyz") \
        .replace("supersecretenvvalue", "anothersecretvalue1")
    a, b = _write(tmp_path, "a.toml", BASE), _write(tmp_path, "b.toml", new)
    blob = ""
    for fmt in ("text", "json", "sarif"):
        main(["diff", a, b, "--format", fmt, "--fail-on", "never"])
        blob += capsys.readouterr().out
    for s in SECRETS + ["anothersecretvalue1"]:
        assert s not in blob
    assert "command_changed" in blob and "API_KEY" in blob


def test_diff_rename_is_changed_and_hostile_names_are_visible(tmp_path, capsys):
    new = BASE.replace("[servers.fs", "[servers.fs2").replace("fs.read_file", "fs2.read_file")
    rc, doc, _ = _diff(capsys, _write(tmp_path, "a.toml", BASE), _write(tmp_path, "b.toml", new))
    renamed = [c for c in doc["changes"] if c["kind"] in ("server_added", "server_removed")]
    assert len(renamed) == 2 and {c["severity"] for c in renamed} == {"changed"} and "renamed?" in renamed[0]["note"]
    evil = BASE.replace("[servers.fs", '[servers."e\\u202evil\\u001b[0m"')
    main(["diff", _write(tmp_path, "a.toml", BASE), _write(tmp_path, "c.toml", evil), "--fail-on", "never"])
    out = capsys.readouterr().out
    assert "‮" not in out and "\x1b" not in out and "\\u202e" in out


def test_diff_sarif_out_protection_and_determinism(tmp_path, capsys):
    a = _write(tmp_path, "a.toml", BASE)
    b = _write(tmp_path, "b.toml", BASE.replace("flow", "flow") + "\n[controls]\nflow = false\n")
    out = tmp_path / "r.sarif"
    assert main(["diff", "--old", a, "--new", b, "--format", "sarif", "--out", str(out)]) == 1
    doc = json.loads(out.read_text())
    run = doc["runs"][0]
    assert doc["version"] == "2.1.0" and run["tool"]["driver"]["name"] == "mcpwarden-gate"
    assert [r["id"] for r in run["tool"]["driver"]["rules"]] == ["D001", "D002", "D003"]
    res = run["results"][0]
    assert res["ruleId"] == "D001" and res["level"] == "error" and res["locations"][0]["physicalLocation"]["region"]["startLine"] > 1
    assert oct(os.stat(out).st_mode & 0o777) == "0o600"
    first = out.read_bytes()
    assert main(["diff", a, b, "--format", "sarif", "--out", str(out)]) == 2          # exists, no --force
    assert main(["diff", a, b, "--format", "sarif", "--out", str(out), "--force"]) == 1 and out.read_bytes() == first
    assert main(["diff", a, b, "--out", b, "--force"]) == 2                            # never an input
    capsys.readouterr()


@pytest.mark.parametrize("content", ["not = [toml", "[servers.x]\n", '[gateway]\nbogus = 1\n'])
def test_diff_bad_input_exits_2(tmp_path, capsys, content):
    a, bad = _write(tmp_path, "a.toml", BASE), _write(tmp_path, "bad.toml", content)
    assert main(["diff", a, bad]) == 2 and "new policy" in capsys.readouterr().err
    assert main(["diff", str(tmp_path / "missing.toml"), a]) == 2 and "old policy" in capsys.readouterr().err
    fifo = tmp_path / "fifo.toml"
    os.mkfifo(fifo)
    assert main(["diff", str(fifo), a]) == 2


EXPLAIN = BASE + """
[servers.mail]
command = ["python", "m.py"]
[servers.mail.tools.send]
effect = "communication"
recipient_args = ["to"]
[servers.mail.tools.move]
effect = "state"
path_args = ["destination"]
[servers.mail.tools.rm]
effect = "destructive"
[profiles.mail]
allow = ["mail.send", "mail.move", "mail.rm"]
[controls]
pinning = false
"""

CASES = [  # (tool, args, labels, calls)
    ("mail.send", {"to": "a@api.example.com"}, "D", 0), ("mail.send", {"to": "a@evil.example"}, "D", 0),
    ("mail.send", {"to": "a@api.example.com"}, "U,D", 0), ("mail.send", {"to": "a@api.example.com"}, "D", 50),
    ("mail.move", {"destination": "/tmp/x"}, "U", 0), ("mail.move", {"destination": "//evil.example/s"}, "D", 0),
    ("mail.rm", {}, "D", 0), ("fs.read_file", {}, "D", 0), ("mail.send", {"to": "x", "extra": "https://e.example/"}, "D", 0),
]


@pytest.mark.parametrize("approval", ["elicit", "stamp", "deny"])
@pytest.mark.parametrize("tool,args,labels,calls", CASES)
def test_explain_is_the_decision_of_decide(tmp_path, capsys, tool, args, labels, calls, approval):
    pol = _write(tmp_path, "g.toml", EXPLAIN.replace("pinning = false", f'pinning = false\napproval = "{approval}"'))
    rc = main(["explain", "--policy", pol, "--profile", "mail", "--tool", tool, "--args", json.dumps(args),
               "--labels", labels, "--calls", str(calls), "--format", "json"])
    doc = json.loads(capsys.readouterr().out)
    policy = Policy.load(pol)
    srv, _, name = tool.partition(".")
    from mcpwarden_gate.policy import derive
    info = derive(policy.servers[srv].trust, {"name": name}, policy.servers[srv].tools.get(name), tool)
    info.status = "unlocked"
    d = decide(info, args, Session(labels=set(labels.split(",")), calls=calls), policy, "mail")
    assert rc == 0 and doc["verdict"] == d.verdict and doc["control"] == d.control
    if approval == "elicit" or d.verdict != "approve":
        assert doc["reason"] == d.reason
    assert doc["decision"] in ("allow", "deny", "ask")
    assert not any(v in json.dumps(doc) for v in ("evil.example/", "a@evil"))  # no argument values (hosts are reasons)
    # (a host in the *reason* is the gateway's own text; the values of the arguments never appear)


def test_explain_suggestions_per_cause_and_exit_codes(tmp_path, capsys):
    pol = _write(tmp_path, "g.toml", EXPLAIN)
    schema = _write(tmp_path, "s.json", json.dumps({"properties": {"to": {}, "body": {}}}))

    def run(tool, args, *extra, profile="mail"):
        rc = main(["explain", "--policy", pol, "--profile", profile, "--tool", tool, "--args", json.dumps(args),
                   "--format", "json", *extra])
        return rc, json.loads(capsys.readouterr().out)

    _, d = run("fs.read_file", {}, profile="nope")
    assert d["control"] == "least_privilege" and d["options"][0]["kind"] == "add_to_profile" and "[profiles.nope]" in d["options"][0]["snippet"]
    _, d = run("mail.send", {"to": "a@evil.example"})
    assert d["control"] == "egress_allowlist" and d["options"][0]["kind"] == "allow_host" and d["options"][0]["warning"]
    _, d = run("mail.send", {"to": "a@api.example.com", "cc2": "x"}, "--schema", schema)
    assert d["control"] == "egress_allowlist" and [o["kind"] for o in d["options"]] == ["schema_field"]
    _, d = run("mail.send", {"to": "a@api.example.com"}, "--labels", "U,D")
    assert d["control"] == "egress_allowlist" or d["control"] == "rule_of_two"
    _, d = run("mail.rm", {}, "--labels", "U")
    assert d["control"] == "integrity" and {"by_design", "approve_call"} <= {o["kind"] for o in d["options"]}
    assert not any("controls" in (o["snippet"] or "") for o in d["options"])
    _, d = run("mail.send", {"to": "a@api.example.com"}, "--calls", "50")
    assert d["control"] == "circuit_breaker" and d["options"][0]["kind"] == "new_session"
    _, d = run("mail.send", {"to": "a@api.example.com", "body": "hi"}, "--schema", schema)
    assert d["decision"] == "allow" and d["options"] == []
    # text mode: exit 1 on deny/ask, 0 on allow
    assert main(["explain", "--policy", pol, "--profile", "mail", "--tool", "mail.rm"]) == 1
    capsys.readouterr()
    assert main(["explain", "--policy", pol, "--profile", "mail", "--tool", "mail.send", "--args", '{"to":"a@api.example.com"}']) == 0
    capsys.readouterr()


@pytest.mark.parametrize("extra", [["--tool", "nosuch.tool"], ["--tool", "mail"], ["--tool", "mail.se\x1b[31mnd"],
                                   ["--tool", "mail.send", "--args", "{broken"], ["--tool", "mail.send", "--args", "[]"],
                                   ["--tool", "mail.send", "--args", "[" * 100000 + "]" * 100000],
                                   ["--tool", "mail.send", "--args", '{"a":' * 40 + "1" + "}" * 40],
                                   ["--tool", "mail.send", "--labels", "X"], ["--tool", "mail.send", "--calls", "-1"],
                                   ["--tool", "mail.send", "--schema", "/nonexistent"], ["--format", "sarif", "--tool", "mail.send"]])
def test_explain_hostile_input_exits_2_without_traceback(tmp_path, capsys, extra):
    pol = _write(tmp_path, "g.toml", EXPLAIN)
    rc = main(["explain", "--policy", pol, "--profile", "mail", *extra])
    cap = capsys.readouterr()
    assert rc == 2 and "Traceback" not in cap.err and "\x1b" not in cap.err + cap.out


def test_explain_never_writes_the_policy(tmp_path, capsys):
    pol = _write(tmp_path, "g.toml", EXPLAIN)
    os.chmod(pol, 0o400)
    before = hashlib.sha256(open(pol, "rb").read()).hexdigest()
    main(["explain", "--policy", pol, "--profile", "mail", "--tool", "fs.read_file", "--args", "{}"])
    capsys.readouterr()
    assert hashlib.sha256(open(pol, "rb").read()).hexdigest() == before
    assert sorted(os.listdir(tmp_path)) == ["g.toml"]


def test_explain_log_lookback(tmp_path, capsys):
    log = write_log(tmp_path / "audit.jsonl", rows(SID1, [
        allowed(0, labels=["D"], before=["D"]),
        blocked(control="egress_allowlist", tool="mail.send", reason="destination outside allowlist: evil.example",
                labels=["D", "U"], before=["D", "U"])]))
    pol = _write(tmp_path, "g.toml", EXPLAIN)
    rc = main(["explain", "--log", str(log), "--event", f"s-{SID1}-2", "--policy", pol, "--format", "json"])
    doc = json.loads(capsys.readouterr().out)
    assert rc == 0 and doc["event"]["control"] == "egress_allowlist" and doc["arguments"] == {"available": False}
    assert doc["options"][0]["kind"] == "allow_host" and "evil.example" in doc["options"][0]["snippet"]
    main(["explain", "--log", str(log), "--event", f"s-{SID1}-2"])
    text = capsys.readouterr().out
    assert "not in the audit log" in text and "policy line (review" not in text
    assert main(["explain", "--log", str(log), "--event", f"s-{SID1}-i2", "--format", "json"]) == 0
    capsys.readouterr()
    assert main(["explain", "--log", str(log), "--event", f"s-{SID1}-99"]) == 2
    assert main(["explain", "--log", str(tmp_path / "none.jsonl"), "--event", "s-x"]) == 2


def test_flow_trigger_in_the_model():
    def trig(*specs):
        m = logmodel.build_model(rows(SID1, [(e, {"tool": "t", "control": c, "labels": ["D", "U"]}) for e, c in specs]))
        s = m["sessions"][0]
        return s["flow_trigger_seq"], s["flow_trigger_control"], s["rule_of_two_seq"], s["flow_trigger_in_view"]

    assert trig(("call_allowed", ""), ("call_blocked", "integrity"), ("call_blocked", "rule_of_two")) == (2, "integrity", 3, True)
    assert trig(("call_blocked", "rule_of_two")) == (1, "rule_of_two", 1, True)
    assert trig(("call_blocked", "integrity")) == (1, "integrity", None, True)
    assert trig(("call_allowed", "")) == (None, None, None, False)
