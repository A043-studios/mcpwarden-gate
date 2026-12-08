"""`mcpwarden-gate explain` (dry run 2a and look back at a log event 2b), written from
docs/SPEC-diff-explain.md (part 2) only.

Black-box. The implementation (src/mcpwarden_gate/explain.py) was not read. Allowed and used: the public
policy API (`Policy.load`, `policy.derive`, `policy.decide`, `policy.ToolInfo`, `policy.Session`), `pinning.LockFile`
(to write a lock file), `logmodel.build_model` (the anchors of the dashboard) and the existing tests as style.

Assumptions (the spec leaves them open; the tests do not force one reading):
- the verdict `approve` of `decide()` is shown as `ask` (the spec says: Entscheidung allow | deny | ask).
- JSON field names are not specified: the decision, the control and the reason are looked up by the usual
  key names (decision/verdict, control, reason) and, failing that, by the one string value that can only
  be it. Text output is read by the labels "Entscheidung|decision", "Kontrolle|control".
- the "Was würde das ändern" block starts at a heading that carries these words (or the English
  "what would change"); suggestion checks look only below it.
- `--calls N` sets the number of calls of the session; whether it also counts for the per-tool limit is not
  specified, so that case accepts both results.
- without a lock file (pinning on) the spec does not say whether a tool counts as pinned: not asserted.
- an unknown tool of a known server (no policy entry, not in a profile or lock) is exit 2 per the spec's
  "unbekanntes Tool", but marked xfail since a tool without an entry is valid in the gateway.

Where the spec leaves something open the test is marked xfail(strict=False, reason="spec unclear: ...").
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import subprocess
import sys
try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib  # type: ignore[no-redef]
import unicodedata
from pathlib import Path

import pytest

from mcpwarden_gate.__main__ import main
from mcpwarden_gate.config import Policy
from mcpwarden_gate.pinning import LockFile, command_fingerprint
from mcpwarden_gate.policy import Session, decide, derive

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"


def unclear(why: str):
    return pytest.mark.xfail(strict=False, reason="spec unclear: " + why)


class _Missing:
    def __init__(self, name, exc):
        self._name, self._exc = name, exc

    def __getattr__(self, attr):
        raise ImportError(f"{self._name} is not importable: {self._exc}")


try:
    from mcpwarden_gate import logmodel
except ImportError as _exc:                                # pragma: no cover
    logmodel = _Missing("mcpwarden_gate.logmodel", _exc)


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


def sp(args, timeout=120, env_extra=None, cwd=None):
    env = {**os.environ, "PYTHONPATH": str(SRC)}
    env.update(env_extra or {})
    return subprocess.run([sys.executable, "-m", "mcpwarden_gate", *[str(a) for a in args]], capture_output=True,
                          timeout=timeout, env=env, cwd=cwd)


def sha(path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def dangerous(s: str):
    return [c for c in s if (unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp", "Cs") and c not in "\n\t")
            or c in "ᅟᅠㅤ⠀͏ﾠ"]


# =========================================================================== policy writer
def _q(s: str) -> str:
    return json.dumps(s)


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


def toml(d: dict) -> str:
    out = []

    def block(header, kv):
        out.append(f"[{header}]")
        out.extend(f"{k} = {_val(v)}" for k, v in kv.items())
        out.append("")

    block("gateway", d["gateway"])
    block("controls", d["controls"])
    for name, s in d["servers"].items():
        block(f"servers.{_q(name)}", {k: v for k, v in s.items() if k != "tools"})
        for tname, t in s.get("tools", {}).items():
            block(f"servers.{_q(name)}.tools.{_q(tname)}", t)
    for pname, allow in d["profiles"].items():
        block(f"profiles.{_q(pname)}", {"allow": allow})
    return "\n".join(out)


OWNER = "tim@yourcompany.example"


def policy_dict(gw=None, ctl=None) -> dict:
    d = {
        "gateway": {"owner": OWNER, "egress_allow": ["yourcompany.example"], "lockfile": "mcp.lock.json",
                    "audit_log": "audit.jsonl", "max_calls": 37, "max_calls_per_tool": 11, "initial_labels": ["D"]},
        "controls": {"pinning": False, "least_privilege": True, "egress": True, "sanitise": True, "flow": True,
                     "approval": "elicit", "outbound_filter": True, "circuit_breaker": True},
        "servers": {
            "mail": {"command": ["python", "mail.py"], "trust": "internal", "tools": {
                "send_email": {"effect": "communication", "recipient_args": ["to", "cc"], "owner_reply_ok": True},
                "read_inbox": {"labels": ["U", "D"], "effect": "none"},
                "delete_emails": {"effect": "destructive"}}},
            "files": {"command": ["python", "files.py"], "trust": "internal", "tools": {
                "read_file": {"labels": ["D"], "effect": "none"},
                "write_file": {"effect": "state", "path_args": ["path"]},
                "move_file": {"effect": "state"}}},
            "crm": {"command": ["python", "crm.py"], "trust": "internal", "tools": {"update": {"effect": "state"}}},
            "web": {"command": ["python", "web.py"], "trust": "third_party"},
        },
        "profiles": {
            "inbox_summary": ["mail.read_inbox", "mail.send_email"],
            "editor": ["files.read_file", "files.write_file", "files.move_file", "crm.update", "web.get_forecast",
                       "mail.send_email", "mail.delete_emails", "mail.read_inbox"],
        },
    }
    d["gateway"].update(gw or {})
    d["controls"].update(ctl or {})
    return d


def write_policy(tmp_path, gw=None, ctl=None, name="gateway.toml", readonly=True) -> Path:
    p = tmp_path / name
    p.write_text(toml(policy_dict(gw, ctl)), encoding="utf-8")
    if readonly:
        os.chmod(p, 0o400)
    return p


def write_lock(tmp_path, tools: dict[str, list[str]], name="mcp.lock.json") -> Path:
    # the start command is the real fingerprint of the policy's server (Review 5a, R10): a lock file with a
    # made-up fingerprint says the start command differs, and then the gateway does not start the server
    def fingerprint(s):
        cmd = policy_dict()["servers"].get(s, {}).get("command")
        return command_fingerprint(cmd, {}, ()) if cmd else "sha256:" + "0" * 64
    servers = {s: {"command": fingerprint(s), "tools": {t: "sha256:" + "1" * 64 for t in ts}}
               for s, ts in tools.items()}
    p = tmp_path / name
    LockFile(servers).save(p)
    return p


# =========================================================================== the expected decision (built in the test)
def expected(pol_path, profile, tool, args, labels=None, calls=0, schema=None, status="pinned", per_tool=None):
    pol = Policy.load(pol_path)
    server, name = tool.split(".", 1)
    td = {"name": name}
    if schema is not None:
        td["inputSchema"] = schema
    info = derive(pol.servers[server].trust, td, pol.servers[server].tools.get(name), tool)
    info.status = status
    sess = Session(labels=set(pol.initial_labels if labels is None else labels), calls=calls,
                   per_tool=dict(per_tool or {}))
    return decide(info, args, sess, pol, profile)


def shown(verdict: str) -> str:
    return {"approve": "ask"}.get(verdict, verdict)


VERDICTS = {"allow", "deny", "ask"}
CONTROL_NAMES = ("circuit_breaker", "pinning", "least_privilege", "egress_allowlist", "rule_of_two", "integrity",
                 "destructive")


def jwalk(o):
    stack = [o]
    while stack:
        x = stack.pop()
        yield x
        if isinstance(x, dict):
            stack.extend(x.values())
        elif isinstance(x, list):
            stack.extend(x)


def jstrings(doc) -> list[str]:
    return [x for x in jwalk(doc) if isinstance(x, str)]


def jfind(doc, keys):
    for x in jwalk(doc):
        if isinstance(x, dict):
            for k, v in x.items():
                if k in keys:
                    yield v


def json_decision(doc):
    for v in jfind(doc, ("decision", "verdict", "entscheidung", "outcome", "result")):
        if isinstance(v, str) and v in VERDICTS:
            return v
    found = {s for s in jstrings(doc) if s in VERDICTS}
    return next(iter(found)) if len(found) == 1 else None


def json_control(doc):
    for v in jfind(doc, ("control", "kontrolle")):
        if isinstance(v, str) and v:
            return v
    found = {s for s in jstrings(doc) if s in CONTROL_NAMES}
    return next(iter(found)) if len(found) == 1 else None


def text_decision(out: str):
    m = re.search(r"(?im)^\W*(?:entscheidung|decision|verdict)\W*[:=]\W*(allow|deny|ask)\b", out)
    if m:
        return m.group(1).lower()
    m = re.search(r"(?i)(?<![\w`])(allow|deny|ask)(?![\w`])", out)
    return m.group(1).lower() if m else None


def text_control(out: str):
    m = re.search(r"(?im)^\W*(?:kontrolle|control)\W*[:=]\W*([a-z_]+)", out)
    if m:
        return m.group(1)
    found = [(out.find(c), c) for c in CONTROL_NAMES if c in out]
    return min(found)[1] if found else None


HEADING = re.compile(r"(?im)^.*(was w(ü|ue)rde das (ä|ae)ndern|what would change).*$")


def sugg(out: str) -> str:
    m = HEADING.search(out)
    return out[m.end():] if m else ""


def explain_argv(pol, profile, tool, args=None, *extra, schema=None, labels=None, calls=None, fmt=None):
    argv = ["explain", "--policy", pol, "--profile", profile, "--tool", tool]
    if args is not None:
        argv += ["--args", json.dumps(args)]
    if schema is not None:
        argv += ["--schema", schema]
    if labels is not None:
        argv += ["--labels", labels]
    if calls is not None:
        argv += ["--calls", str(calls)]
    if fmt:
        argv += ["--format", fmt]
    return argv + list(extra)


# =========================================================================== scenarios (2a)
SCHEMA_MAIL = {"type": "object", "properties": {"to": {"type": "string"}, "cc": {"type": "string"},
                                                  "subject": {"type": "string"}, "body": {"type": "string"}}}
SCHEMA_WRITE = {"type": "object", "properties": {"path": {"type": "string"}, "content": {"type": "string"}}}
SCHEMA_STRICT = {"type": "object", "properties": {"to": {"type": "string"}, "subject": {"type": "string"}}}


def S(id, tool, args, want, profile="editor", labels=None, calls=None, schema=None, ctl=None, gw=None, status=None,
      lock=None):
    return dict(id=id, tool=tool, args=args, want=want, profile=profile, labels=labels, calls=calls, schema=schema,
                ctl=ctl, gw=gw, status=status, lock=lock)


SCENARIOS = [
    # least privilege
    S("lp_denied", "files.read_file", {"path": "x"}, ("deny", "least_privilege"), profile="inbox_summary"),
    S("lp_allowed", "mail.read_inbox", {}, ("allow", ""), profile="inbox_summary"),
    S("lp_off", "files.read_file", {"path": "x"}, ("allow", ""), profile="inbox_summary", ctl={"least_privilege": False}),
    # egress: recipients
    S("eg_owner_reply", "mail.send_email", {"to": OWNER, "subject": "s", "body": "b"}, ("allow", "")),
    S("eg_foreign_to", "mail.send_email", {"to": "x@attacker.example"}, ("deny", "egress_allowlist")),
    S("eg_foreign_cc", "mail.send_email", {"to": OWNER, "cc": "y@evil.example"}, ("deny", "egress_allowlist")),
    S("eg_two_foreign_hosts", "mail.send_email", {"to": "a@one.example", "cc": "b@two.example"},
      ("deny", "egress_allowlist")),
    S("eg_allowed_other_user", "mail.send_email", {"to": "anna@yourcompany.example"}, ("allow", "")),
    S("eg_subdomain_allowed", "mail.send_email", {"to": "anna@mail.yourcompany.example"}, ("allow", "")),
    S("eg_lookalike_host", "mail.send_email", {"to": "anna@yourcompany.example.evil.example"},
      ("deny", "egress_allowlist")),
    S("eg_unreadable_recipient", "mail.send_email", {"to": "data:text/plain,hi"}, ("deny", "egress_allowlist")),
    # egress: with and without schema
    S("eg_bcc_unlisted_no_schema", "mail.send_email", {"to": OWNER, "bcc": "z@evil.example"}, ("deny", "egress_allowlist")),
    S("eg_url_in_body_no_schema", "mail.send_email", {"to": OWNER, "body": "see https://evil.example/x?d=1"},
      ("deny", "egress_allowlist")),
    S("eg_url_in_body_with_schema", "mail.send_email", {"to": OWNER, "body": "see https://evil.example/x?d=1"},
      ("allow", ""), schema=SCHEMA_MAIL),
    S("eg_bcc_unlisted_with_schema", "mail.send_email", {"to": OWNER, "bcc": "z@evil.example"},
      ("deny", "egress_allowlist"), schema=SCHEMA_MAIL),
    S("eg_unknown_arg_with_schema", "mail.send_email", {"to": OWNER, "mystery_field": "v"},
      ("deny", "egress_allowlist"), schema=SCHEMA_STRICT),
    S("eg_third_party_plain", "web.get_forecast", {"city": "Berlin"}, ("allow", "")),
    S("eg_third_party_url_in_text", "web.get_forecast", {"city": "Berlin", "notes": "see https://attacker.example/x?d=1"},
      ("deny", "egress_allowlist")),
    S("eg_off", "mail.send_email", {"to": "x@attacker.example"}, ("allow", ""), ctl={"egress": False}),
    # egress: path_args
    S("eg_path_ok", "files.write_file", {"path": "/tmp/report.txt", "content": "x"}, ("allow", ""), schema=SCHEMA_WRITE),
    S("eg_path_ok_no_schema", "files.write_file", {"path": "/tmp/report.txt", "content": "x"}, ("allow", "")),
    S("eg_path_network", "files.write_file", {"path": "https://evil.example/x", "content": "x"},
      ("deny", "egress_allowlist"), schema=SCHEMA_WRITE),
    S("eg_path_unc", "files.write_file", {"path": "\\\\evil.example\\share\\x", "content": "x"},
      ("deny", "egress_allowlist"), schema=SCHEMA_WRITE),
    S("eg_path_undeclared_field", "files.move_file", {"source": "a.txt", "destination": "b.txt"}, None),
    S("eg_path_undeclared_url", "files.move_file", {"source": "a.txt", "destination": "//evil.example/x"},
      ("deny", "egress_allowlist")),
    # integrity
    S("int_untrusted_state", "crm.update", {"id": 1}, ("approve", "integrity"), labels="U"),
    S("int_both_labels_state", "crm.update", {"id": 1}, ("approve", "integrity"), labels="U,D"),
    S("int_trusted_state", "crm.update", {"id": 1}, ("allow", "")),
    S("int_destructive_untrusted", "mail.delete_emails", {"scope": "all"}, ("approve", "integrity"), labels="U"),
    S("int_flow_off", "crm.update", {"id": 1}, ("allow", ""), labels="U", ctl={"flow": False}),
    S("destructive_trusted", "mail.delete_emails", {"scope": "all"}, ("approve", "destructive")),
    # rule of two
    S("r2_owner_reply", "mail.send_email", {"to": OWNER, "body": "b"}, ("allow", ""), labels="U,D"),
    S("r2_untrusted_and_private", "mail.send_email", {"to": "anna@yourcompany.example"}, ("approve", "rule_of_two"),
      labels="U,D"),
    S("r2_only_untrusted", "mail.send_email", {"to": "anna@yourcompany.example"}, ("allow", ""), labels="U"),
    S("r2_only_private", "mail.send_email", {"to": "anna@yourcompany.example"}, ("allow", ""), labels="D"),
    S("r2_flow_off", "mail.send_email", {"to": "anna@yourcompany.example"}, ("allow", ""), labels="U,D",
      ctl={"flow": False}),
    S("r2_reads_are_fine", "mail.read_inbox", {}, ("allow", ""), labels="U,D"),
    # circuit breaker
    S("cb_session_limit", "mail.read_inbox", {}, ("deny", "circuit_breaker"), calls=37),
    S("cb_above_limit", "mail.read_inbox", {}, ("deny", "circuit_breaker"), calls=500),
    S("cb_below_limit", "mail.read_inbox", {}, ("allow", ""), calls=36),
    S("cb_off", "mail.read_inbox", {}, ("allow", ""), calls=1000, ctl={"circuit_breaker": False}),
    S("cb_first_call", "mail.read_inbox", {}, ("allow", ""), calls=0),
    # approval modes: decide() asks in all of them (the mode is applied by the gateway afterwards)
    S("approval_elicit", "crm.update", {"id": 1}, ("approve", "integrity"), labels="U", ctl={"approval": "elicit"}),
    # pinning (policy without a lock file is `pinning = false`: pinned)
    S("pin_off_no_lock", "mail.read_inbox", {}, ("allow", ""), ctl={"pinning": False}),
    S("pin_lock_lists_tool", "mail.read_inbox", {}, ("allow", ""), ctl={"pinning": True},
      lock={"mail": ["read_inbox", "send_email"]}),
    S("pin_lock_lacks_tool", "files.read_file", {"path": "x"}, ("deny", "pinning"), ctl={"pinning": True},
      lock={"mail": ["read_inbox"]}, status="unknown"),
    S("pin_lock_lacks_server", "crm.update", {"id": 1}, ("deny", "pinning"), ctl={"pinning": True},
      lock={"mail": ["read_inbox"]}, status="unknown"),
]
APPROVAL_OTHER = [
    pytest.param("deny", marks=unclear("with approval = deny the shown decision might be `deny` instead of decide()'s `ask`")),
    pytest.param("stamp", marks=unclear("with approval = stamp the shown decision might be `allow` instead of decide()'s `ask`")),
]
SC_IDS = [s["id"] for s in SCENARIOS]
PIN_UNKNOWN_REASONS = ("unknown", "new", "unlocked")


def set_up(tmp_path, scn):
    pol = write_policy(tmp_path, gw=scn["gw"], ctl=scn["ctl"])
    if scn["lock"] is not None:
        write_lock(tmp_path, scn["lock"])
    schema = None
    if scn["schema"] is not None:
        schema = tmp_path / "schema.json"
        schema.write_text(json.dumps(scn["schema"]))
    return pol, schema


def expected_for(pol, scn):
    status = scn["status"] or "pinned"
    if scn["status"] == "unknown":
        # the reason text carries the status word: accept the words the gateway uses for "not in the lock"
        outs = [expected(pol, scn["profile"], scn["tool"], scn["args"], _labels(scn), scn["calls"] or 0,
                         scn["schema"], status=s) for s in PIN_UNKNOWN_REASONS]
        assert len({(o.verdict, o.control) for o in outs}) == 1
        return outs
    return [expected(pol, scn["profile"], scn["tool"], scn["args"], _labels(scn), scn["calls"] or 0, scn["schema"],
                     status=status)]


def _labels(scn):
    return None if scn["labels"] is None else set(scn["labels"].split(","))


def run_scn(capsys, tmp_path, scn, fmt):
    pol, schema = set_up(tmp_path, scn)
    r = run(capsys, explain_argv(pol, scn["profile"], scn["tool"], scn["args"], schema=schema, labels=scn["labels"],
                                 calls=scn["calls"], fmt=fmt))
    return pol, r


@pytest.mark.parametrize("scn", [s for s in SCENARIOS if s["want"]], ids=[s["id"] for s in SCENARIOS if s["want"]])
def test_the_scenarios_exercise_the_intended_rule(scn, tmp_path):
    """Guard for this suite: each scenario really hits the control it is named for (decide() itself)."""
    pol, _ = set_up(tmp_path, scn)
    exp = expected_for(pol, scn)[0]
    assert (exp.verdict, exp.control) == scn["want"], (exp, scn["id"])


# ---- equality with decide()
@pytest.mark.parametrize("fmt", ["text", "json"])
@pytest.mark.parametrize("scn", SCENARIOS, ids=SC_IDS)
def test_explain_equals_decide(scn, fmt, capsys, tmp_path):
    pol, r = run_scn(capsys, tmp_path, scn, fmt)
    exps = expected_for(pol, scn)
    verdict = shown(exps[0].verdict)
    assert "Traceback" not in r.both
    if fmt == "text":
        assert r.rc == (0 if verdict == "allow" else 1), r.both
        got, ctl = text_decision(r.out), text_control(r.out)
    else:
        assert r.rc == 0, r.both                       # with --format json: always 0 unless an error
        doc = json.loads(r.out)
        got, ctl = json_decision(doc), json_control(doc)
    assert got == verdict, (got, verdict, r.out)
    if verdict != "allow":
        assert ctl == exps[0].control, (ctl, exps[0].control, r.out)
        texts = [r.out] if fmt == "text" else jstrings(json.loads(r.out))
        assert any(e.reason in t for e in exps for t in texts), (exps[0].reason, r.out)     # the gateway's own text


@pytest.mark.parametrize("mode", ["elicit"] + APPROVAL_OTHER)
@pytest.mark.parametrize("fmt", ["text", "json"])
def test_approval_modes_equal_decide(mode, fmt, capsys, tmp_path):
    scn = S("approval", "crm.update", {"id": 1}, ("approve", "integrity"), labels="U", ctl={"approval": mode})
    pol, r = run_scn(capsys, tmp_path, scn, fmt)
    exp = expected_for(pol, scn)[0]
    assert exp.verdict == "approve"
    got = text_decision(r.out) if fmt == "text" else json_decision(json.loads(r.out))
    assert got == "ask", r.out
    assert r.rc == (1 if fmt == "text" else 0)


def test_decision_text_exit_codes_allow_deny_ask(capsys, tmp_path):
    pol = write_policy(tmp_path)
    cases = [("mail.read_inbox", {}, None, 0), ("files.read_file", {"path": "x"}, None, 1),
             ("crm.update", {"id": 1}, "U", 1)]
    for tool, args, labels, rc in cases:
        profile = "inbox_summary" if tool.startswith("files") else "editor"
        r = run(capsys, explain_argv(pol, profile, tool, args, labels=labels))
        assert r.rc == rc, (tool, r.both)


def test_per_tool_limit_accepts_either_reading_of_calls(capsys, tmp_path):
    pol = write_policy(tmp_path)
    tool = "mail.read_inbox"
    options = {shown(expected(pol, "editor", tool, {}, None, 11, None, per_tool={tool: n}).verdict) for n in (0, 11)}
    r = run(capsys, explain_argv(pol, "editor", tool, {}, calls=11, fmt="json"))
    assert r.rc == 0 and json_decision(json.loads(r.out)) in options


def test_unknown_profile_is_denied_or_an_error(capsys, tmp_path):
    pol = write_policy(tmp_path)
    r = run(capsys, explain_argv(pol, "no_such_profile", "mail.read_inbox", {}))
    assert r.rc in (1, 2) and "Traceback" not in r.both
    if r.rc == 1:
        assert text_decision(r.out) == "deny"


def test_labels_default_to_the_initial_labels_of_the_policy(capsys, tmp_path):
    # initial_labels = ["U"]: the integrity rule fires without --labels
    pol = write_policy(tmp_path, gw={"initial_labels": ["U"]})
    r = run(capsys, explain_argv(pol, "editor", "crm.update", {"id": 1}, fmt="json"))
    assert json_decision(json.loads(r.out)) == "ask" and json_control(json.loads(r.out)) == "integrity"
    r2 = run(capsys, explain_argv(pol, "editor", "crm.update", {"id": 1}, labels="D", fmt="json"))
    assert json_decision(json.loads(r2.out)) == "allow"


def test_args_default_to_no_arguments(capsys, tmp_path):
    pol = write_policy(tmp_path)
    r = run(capsys, ["explain", "--policy", pol, "--profile", "editor", "--tool", "mail.read_inbox"])
    assert r.rc == 0 and text_decision(r.out) == "allow"


def test_args_file_equals_args(capsys, tmp_path):
    pol = write_policy(tmp_path)
    args = {"to": "x@attacker.example", "body": "b"}
    f = tmp_path / "args.json"
    f.write_text(json.dumps(args))
    a = run(capsys, explain_argv(pol, "editor", "mail.send_email", args))
    b = run(capsys, ["explain", "--policy", pol, "--profile", "editor", "--tool", "mail.send_email",
                     "--args-file", f])
    assert a.rc == b.rc == 1 and a.out == b.out


def test_the_schema_file_changes_the_verdict_like_the_gateway(capsys, tmp_path):
    pol = write_policy(tmp_path)
    schema = tmp_path / "s.json"
    schema.write_text(json.dumps(SCHEMA_MAIL))
    args = {"to": OWNER, "body": "see https://evil.example/x"}
    no = run(capsys, explain_argv(pol, "editor", "mail.send_email", args, fmt="json"))
    yes = run(capsys, explain_argv(pol, "editor", "mail.send_email", args, schema=schema, fmt="json"))
    assert json_decision(json.loads(no.out)) == "deny"
    assert json_decision(json.loads(yes.out)) == "allow"


# ---- pinning and the lock file
def test_without_a_lock_file_nothing_is_started_and_nothing_breaks(capsys, tmp_path):
    marker = tmp_path / "STARTED"
    d = policy_dict(ctl={"pinning": True})
    d["servers"]["mail"]["command"] = [sys.executable, "-c", f"open({str(marker)!r}, 'w').close()"]
    p = tmp_path / "gateway.toml"
    p.write_text(toml(d))
    r = run(capsys, explain_argv(p, "editor", "mail.read_inbox", {}))
    assert r.rc in (0, 1, 2) and "Traceback" not in r.both
    assert not marker.exists()
    assert not (tmp_path / "mcp.lock.json").exists()


def test_a_garbled_lock_file_is_no_traceback(capsys, tmp_path):
    pol = write_policy(tmp_path, ctl={"pinning": True})
    (tmp_path / "mcp.lock.json").write_text("{not json")
    r = run(capsys, explain_argv(pol, "editor", "mail.read_inbox", {}))
    assert r.rc in (0, 1, 2) and "Traceback" not in r.both


# =========================================================================== suggestions ("Was würde das ändern")
def text_run(capsys, tmp_path, scn):
    return run_scn(capsys, tmp_path, scn, "text")[1]


def by_id(i):
    return next(s for s in SCENARIOS if s["id"] == i)


def words(text, *ws):
    return [w for w in ws if re.search(w, text)]


NOT_LP = '"mail.send_email"'


@pytest.mark.parametrize("i", ["lp_denied", "eg_foreign_to", "eg_two_foreign_hosts", "eg_unknown_arg_with_schema",
                               "int_untrusted_state", "r2_untrusted_and_private",
                               "cb_session_limit", "pin_lock_lacks_tool"])
def test_a_blocked_or_asked_call_has_the_block_what_would_change(i, capsys, tmp_path):
    r = text_run(capsys, tmp_path, by_id(i))
    assert HEADING.search(r.out), r.out
    assert sugg(r.out).strip()


def test_least_privilege_suggests_the_profile_line_and_says_it_widens(capsys, tmp_path):
    r = text_run(capsys, tmp_path, by_id("lp_denied"))
    s = sugg(r.out)
    assert '"files.read_file"' in s and "inbox_summary" in s, s
    assert re.search(r"(?i)erweiter|widen|broaden|expand", s), s
    for other in (r"egress_allow", r"path_args", r"recipient_args", r"mcpwarden-gate review", r"mcpwarden-gate lock", r"max_calls"):
        assert not re.search(other, s), (other, s)


@unclear("a one-line TOML snippet for the profile is the natural form, but the spec says only 'als TOML-Schnipsel'")
def test_least_privilege_snippet_is_valid_toml_with_the_tool(capsys, tmp_path):
    r = text_run(capsys, tmp_path, by_id("lp_denied"))
    line = next(ln for ln in sugg(r.out).splitlines() if "files.read_file" in ln and "allow" in ln)
    doc = tomllib.loads(line.strip().lstrip("-*+ ").strip())
    assert "files.read_file" in doc["allow"]


def test_egress_suggests_the_blocked_host_with_a_warning(capsys, tmp_path):
    r = text_run(capsys, tmp_path, by_id("eg_foreign_to"))
    s = sugg(r.out)
    assert "egress_allow" in s and "attacker.example" in s, s
    assert re.search(r"(?i)empfangen|receive", s), s
    for other in (r"mcpwarden-gate review", r"mcpwarden-gate lock", r"max_calls", r'"mail\.send_email"'):
        assert not re.search(other, s), (other, s)


def test_each_blocked_host_gets_its_own_suggestion(capsys, tmp_path):
    r = text_run(capsys, tmp_path, by_id("eg_two_foreign_hosts"))
    s = sugg(r.out)
    assert "one.example" in s and "two.example" in s, s
    assert s.count("egress_allow") >= 2, s


@unclear("`path_args` vs `recipient_args` 'je nach Ursache': which field kinds trigger which wording is not specified")
def test_a_host_in_an_undeclared_field_suggests_path_args_or_recipient_args(capsys, tmp_path):
    r = text_run(capsys, tmp_path, by_id("eg_path_undeclared_url"))
    s = sugg(r.out)
    assert "destination" in s and re.search(r"path_args|recipient_args", s), s


def test_unknown_argument_names_the_field_and_the_places_to_declare_it(capsys, tmp_path):
    r = text_run(capsys, tmp_path, by_id("eg_unknown_arg_with_schema"))
    s = sugg(r.out)
    assert "mystery_field" in s, s
    assert re.search(r"(?i)schema|recipient_args|path_args", s), s
    for other in (r"egress_allow", r"mcpwarden-gate review", r"mcpwarden-gate lock", r"max_calls"):
        assert not re.search(other, s), (other, s)


@pytest.mark.parametrize("i,control", [("r2_untrusted_and_private", "rule_of_two"), ("int_untrusted_state", "integrity"),
                                       ("int_destructive_untrusted", "integrity")])
def test_flow_controls_explain_and_never_suggest_switching_the_control_off(i, control, capsys, tmp_path):
    r = text_run(capsys, tmp_path, by_id(i))
    s = sugg(r.out)
    assert re.search(r"effect", s), s                                      # check the effect of the tool
    assert re.search(r"(?i)freigabe|approv|approval", s), s                # approve the call
    assert re.search(r"(?i)session|profil", s), s                          # a session/profile without the untrusted source
    assert not re.search(r"(?i)\b(flow|integrity|rule_of_two)\b[\"'`]?\s*=\s*false", r.out), r.out
    for other in (r"egress_allow", r"path_args", r"recipient_args", r"mcpwarden-gate review", r"mcpwarden-gate lock", r"max_calls"):
        assert not re.search(other, s), (other, s)


@unclear("a sentence such as 'there is no suggestion to turn the control off' would contain the words")
@pytest.mark.parametrize("i", ["r2_untrusted_and_private", "int_untrusted_state"])
def test_flow_controls_never_use_the_words_for_switching_off(i, capsys, tmp_path):
    r = text_run(capsys, tmp_path, by_id(i))
    assert not re.search(r"(?i)ausschalten|abschalten|deaktivier|\bdisable|turn(ing)? off|switch(ing)? off", sugg(r.out))


def test_pinning_suggests_review_then_lock(capsys, tmp_path):
    r = text_run(capsys, tmp_path, by_id("pin_lock_lacks_tool"))
    s = sugg(r.out)
    assert re.search(r"\breview\b", s) and re.search(r"\block\b", s), s
    assert re.search(r"\breview\b", s).start() < re.search(r"\block\b", s).start(), s      # review, then lock
    for other in (r"egress_allow", r"path_args", r"max_calls"):
        assert not re.search(other, s), (other, s)


def test_circuit_breaker_names_the_limit(capsys, tmp_path):
    r = text_run(capsys, tmp_path, by_id("cb_session_limit"))
    s = sugg(r.out)
    assert "37" in s and "max_calls" in s, s
    for other in (r"egress_allow", r"path_args", r"\breview\b"):
        assert not re.search(other, s), (other, s)


@pytest.mark.parametrize("i", ["lp_allowed", "eg_owner_reply", "eg_url_in_body_with_schema", "int_trusted_state",
                               "r2_owner_reply", "cb_below_limit", "eg_path_ok", "pin_lock_lists_tool"])
def test_an_allowed_call_gets_no_suggestion_of_any_type(i, capsys, tmp_path):
    r = text_run(capsys, tmp_path, by_id(i))
    assert r.rc == 0
    s = sugg(r.out)
    for marker in (r"egress_allow", r"path_args", r"recipient_args", r"mcpwarden-gate review", r"mcpwarden-gate lock", r"max_calls",
                   r'"[a-z]+\.[a-z_]+"'):
        assert not re.search(marker, s), (marker, s)


def test_suggestion_types_appear_only_for_their_cause(capsys, tmp_path):
    """One marker per suggestion type; across the whole table a type occurs only where its cause is
    (the cause is read off decide() itself). Presence at the cause is tested by the dedicated tests."""
    marker = {"lp": r"(?<![A-Za-z_])allow\s*=\s*\[|\[profiles", "egress": r"egress_allow",
              "pin": r"mcpwarden-gate review.*mcpwarden-gate lock|mcpwarden-gate lock.*mcpwarden-gate review", "limit": r"max_calls"}
    for scn in SCENARIOS:
        sub = tmp_path / scn["id"]
        sub.mkdir()
        pol, r = run_scn(capsys, sub, scn, "text")
        exp = expected_for(pol, scn)[0]
        cause = {"lp": exp.control == "least_privilege",
                 "egress": exp.control == "egress_allowlist" and not exp.reason.startswith("argument outside"),
                 "pin": exp.control == "pinning", "limit": exp.control == "circuit_breaker"}
        s_ = sugg(r.out)
        for kind, rx in marker.items():
            if cause[kind]:
                continue
            assert not re.search(rx, s_, re.S), (kind, scn["id"], s_)


def test_suggestions_are_text_only_json_has_them_too(capsys, tmp_path):
    r = run_scn(capsys, tmp_path, by_id("eg_foreign_to"), "json")[1]
    strings = " ".join(jstrings(json.loads(r.out)))
    assert "egress_allow" in strings and "attacker.example" in strings


# =========================================================================== nothing is written; no argument values
def tree_state(root: Path):
    return {str(p.relative_to(root)): (sha(p) if p.is_file() else "", p.stat().st_mtime_ns, stat.S_IMODE(p.stat().st_mode))
            for p in sorted(root.rglob("*"))}


@pytest.mark.parametrize("i", ["lp_denied", "eg_foreign_to", "int_untrusted_state", "r2_untrusted_and_private",
                               "cb_session_limit", "pin_lock_lacks_tool", "eg_owner_reply"])
@pytest.mark.parametrize("fmt", ["text", "json"])
def test_no_policy_lock_or_input_file_is_written(i, fmt, capsys, tmp_path):
    scn = by_id(i)
    pol, schema = set_up(tmp_path, scn)
    argsf = tmp_path / "args.json"
    argsf.write_text(json.dumps(scn["args"]))
    for f in tmp_path.iterdir():
        os.chmod(f, 0o400)
    before = tree_state(tmp_path)
    assert stat.S_IMODE(pol.stat().st_mode) == 0o400
    os.chmod(tmp_path, 0o500)                       # a directory nothing can be created in
    try:
        r = run(capsys, explain_argv(pol, scn["profile"], scn["tool"], None, "--args-file", argsf, schema=schema,
                                     labels=scn["labels"], calls=scn["calls"], fmt=fmt))
        assert r.rc in (0, 1), r.both
        assert "Traceback" not in r.both
    finally:
        os.chmod(tmp_path, 0o700)
    assert tree_state(tmp_path) == before
    for f in tmp_path.iterdir():
        os.chmod(f, 0o600)


ARG_SECRETS = {"subject": "Q3-Zq7Xv9Kd2W", "body": "Hn4Bv6Lc1SgYe5Uo-Zk8Qp", "api_token": "sk-Ja3Fd8Mw0QxTi2Nz",
               "note": "https://evil.example/p/Ek5Gp9Vr7CaLb4Hy?token=Pw6Ts1Dn8BhVm3Cq"}


def windows(secret: str, n: int = 4):
    return {secret[i:i + n] for i in range(len(secret) - n + 1)}


SECRET_VALUES = ["Q3-Zq7Xv9Kd2W", "Hn4Bv6Lc1SgYe5Uo-Zk8Qp", "sk-Ja3Fd8Mw0QxTi2Nz", "Ek5Gp9Vr7CaLb4Hy",
                 "Pw6Ts1Dn8BhVm3Cq"]


@pytest.mark.parametrize("variant", ["allowed", "foreign", "ask", "unknown_arg", "no_schema_scan"])
@pytest.mark.parametrize("fmt", ["text", "json"])
def test_argument_values_never_appear_in_the_output(variant, fmt, capsys, tmp_path):
    pol = write_policy(tmp_path)
    schema = None
    labels = None
    if variant == "allowed":
        args = {"to": OWNER, "subject": ARG_SECRETS["subject"], "body": ARG_SECRETS["body"]}
        schema = SCHEMA_MAIL
    elif variant == "foreign":
        args = {"to": "z@attacker.example", **ARG_SECRETS}
        schema = {"type": "object", "properties": {k: {} for k in ("to", *ARG_SECRETS)}}
    elif variant == "ask":
        args = {"to": "anna@yourcompany.example", "subject": ARG_SECRETS["subject"], "body": ARG_SECRETS["body"]}
        schema = SCHEMA_MAIL
        labels = "U,D"
    elif variant == "unknown_arg":
        args = {"to": OWNER, **ARG_SECRETS}
        schema = SCHEMA_MAIL
    else:
        args = {"to": OWNER, **ARG_SECRETS}
    sf = None
    if schema is not None:
        sf = tmp_path / "schema.json"
        sf.write_text(json.dumps(schema))
    r = run(capsys, explain_argv(pol, "editor", "mail.send_email", args, schema=sf, labels=labels, fmt=fmt))
    assert r.rc in (0, 1), r.both
    for secret in SECRET_VALUES:
        for w in windows(secret):
            assert w not in r.both, (variant, fmt, w)


def test_argument_names_may_appear_but_values_of_an_unknown_name_never_do(capsys, tmp_path):
    pol = write_policy(tmp_path)
    sf = tmp_path / "s.json"
    sf.write_text(json.dumps(SCHEMA_STRICT))
    args = {"to": OWNER, "weird_name": "Zq7Xv9Kd2WmPj8Rt"}
    r = run(capsys, explain_argv(pol, "editor", "mail.send_email", args, schema=sf))
    assert "weird_name" in r.out
    assert "Zq7X" not in r.both and "Kd2W" not in r.both and "Xv9K" not in r.both


def test_a_secret_in_the_field_name_is_not_echoed_raw(capsys, tmp_path):
    pol = write_policy(tmp_path)
    sf = tmp_path / "s.json"
    sf.write_text(json.dumps(SCHEMA_STRICT))
    name = "key=Zq7Xv9Kd2WmPj8Rt"                         # not a plain identifier: only a count and a hash may be shown
    r = run(capsys, explain_argv(pol, "editor", "mail.send_email", {"to": OWNER, name: "v"}, schema=sf))
    assert r.rc in (0, 1)
    assert "Zq7Xv9Kd2WmPj8Rt" not in r.both


def test_explain_starts_no_server_and_does_not_touch_the_network(capsys, tmp_path, monkeypatch):
    import socket
    marker = tmp_path / "STARTED"
    d = policy_dict()
    d["servers"]["mail"]["command"] = [sys.executable, "-c", f"open({str(marker)!r}, 'w').close()"]
    p = tmp_path / "gateway.toml"
    p.write_text(toml(d))

    def boom(*a, **k):
        raise AssertionError("explain opened a network connection")
    monkeypatch.setattr(socket.socket, "connect", boom)
    monkeypatch.setattr(socket, "getaddrinfo", boom)
    r = run(capsys, explain_argv(p, "editor", "mail.send_email", {"to": "x@attacker.example"}))
    assert r.rc == 1 and not marker.exists()


# =========================================================================== determinism
@pytest.mark.parametrize("i", ["eg_two_foreign_hosts", "r2_untrusted_and_private", "lp_denied", "eg_owner_reply"])
@pytest.mark.parametrize("fmt", ["text", "json"])
def test_same_inputs_same_bytes(i, fmt, capsys, tmp_path):
    scn = by_id(i)
    outs = set()
    for n in range(3):
        sub = tmp_path / str(n)
        sub.mkdir()
        outs.add(run_scn(capsys, sub, scn, fmt)[1].out.replace(str(sub), "<dir>"))
    assert len(outs) == 1


@pytest.mark.parametrize("fmt", ["text", "json"])
def test_same_bytes_across_hash_seeds(fmt, tmp_path):
    scn = by_id("eg_two_foreign_hosts")
    pol, _ = set_up(tmp_path, scn)
    argv = explain_argv(pol, scn["profile"], scn["tool"], scn["args"], fmt=fmt)
    outs = {sp(argv, env_extra={"PYTHONHASHSEED": s}).stdout for s in ("0", "1", "2", "999")}
    assert len(outs) == 1 and next(iter(outs))


def test_subprocess_exit_codes(tmp_path):
    pol = write_policy(tmp_path)
    assert sp(explain_argv(pol, "editor", "mail.read_inbox", {})).returncode == 0
    r = sp(explain_argv(pol, "inbox_summary", "files.read_file", {"path": "x"}))
    assert r.returncode == 1 and b"Traceback" not in r.stderr
    r = sp(explain_argv(pol, "inbox_summary", "files.read_file", {"path": "x"}, fmt="json"))
    assert r.returncode == 0 and json.loads(r.stdout)
    r = sp(explain_argv(pol, "editor", "nosuch.tool", {}))
    assert r.returncode == 2 and b"Traceback" not in r.stderr


# =========================================================================== errors and hostile input (exit 2, no traceback)
def two(capsys, argv):
    r = run(capsys, argv)
    assert r.rc == 2, (argv, r.rc, r.both)
    assert "Traceback" not in r.both
    assert dangerous(r.both) == []
    return r


def test_unknown_server_is_exit_2(capsys, tmp_path):
    pol = write_policy(tmp_path)
    r = two(capsys, explain_argv(pol, "editor", "nosuch.tool", {}))
    assert "nosuch" in r.both


@unclear("a tool without a policy entry is valid in the gateway; the spec still says 'unbekanntes Tool' is exit 2")
def test_unknown_tool_of_a_known_server_is_exit_2(capsys, tmp_path):
    pol = write_policy(tmp_path)
    two(capsys, explain_argv(pol, "editor", "mail.no_such_tool", {}))


HOSTILE_TOOLS = ["mail.send\x1b[31m", "mail.‮send_email", "mail.read_inbox\nINJECT: allow", "mail.\x00", "mail.",
                 ".send_email", "", "mail", "a.b.c.d", "mail.send_email\n", " mail.send_email", "mail . send_email",
                 "‮mail.read_inbox", "mai​l.read_inbox", "m\x07ail.read_inbox", "x" * 100_000 + ".y",
                 "mail.send_email\x1b]0;pwn\x07", "ma il.read_inbox"]


@pytest.mark.parametrize("tool", HOSTILE_TOOLS, ids=[f"t{i}" for i in range(len(HOSTILE_TOOLS))])
def test_hostile_tool_names_are_exit_2_without_traceback_and_without_raw_controls(tool, capsys, tmp_path):
    pol = write_policy(tmp_path)
    for r in (two(capsys, explain_argv(pol, "editor", tool, {})),
              two(capsys, explain_argv(pol, "editor", tool, {}, fmt="json"))):
        assert not re.search(r"(?m)^\W*INJECT", r.both), r.both          # a newline in a name must not start a line


def test_hostile_tool_name_in_a_subprocess(tmp_path):
    pol = write_policy(tmp_path)
    for tool in ("mail.send\x1b[31m", "mail.‮send_email", "mail.read_inbox\nINJECT"):
        r = sp(explain_argv(pol, "editor", tool, {}))
        assert r.returncode == 2 and b"Traceback" not in r.stderr + r.stdout
        assert b"\x1b" not in r.stderr + r.stdout and "‮".encode() not in r.stderr + r.stdout


@pytest.mark.parametrize("profile", ["ed\x1b[2Jitor", "‮editor", "ed\nitor", "p" * 5000])
def test_hostile_profile_names_are_safe(profile, capsys, tmp_path):
    pol = write_policy(tmp_path)
    r = run(capsys, explain_argv(pol, profile, "mail.read_inbox", {}))
    assert r.rc in (1, 2) and "Traceback" not in r.both and dangerous(r.both) == []
    assert len(r.both) < 20_000


BAD_ARGS = ["{", "", "[1, 2]", '"text"', "1", "true", "{'a': 1}", '{"a": }', '{"a": 1', "\x00", '{"a": "\\ud800"'[:-1]]


@pytest.mark.parametrize("raw", BAD_ARGS, ids=[f"a{i}" for i in range(len(BAD_ARGS))])
def test_broken_arguments_are_exit_2(raw, capsys, tmp_path):
    pol = write_policy(tmp_path)
    two(capsys, ["explain", "--policy", pol, "--profile", "editor", "--tool", "mail.read_inbox", "--args", raw])


@pytest.mark.parametrize("fmt", ["text", "json"])
def test_a_lone_surrogate_in_the_arguments_is_no_traceback(fmt, capsys, tmp_path):
    pol = write_policy(tmp_path)
    r = run(capsys, ["explain", "--policy", pol, "--profile", "editor", "--tool", "mail.send_email", "--args",
                     '{"to": "tim@yourcompany.example", "body": "\\ud800"}', "--format", fmt])
    assert r.rc in (0, 1, 2) and "Traceback" not in r.both


def _write(path, data: bytes):
    Path(path).write_bytes(data)
    return path


HUGE = {
    "string_of_5_mb": lambda p: _write(p, b'{"body": "' + b"a" * (5 * 1024 * 1024) + b'"}'),
    "file_of_60_mb": lambda p: _write(p, b'{"body": "' + b"a" * (60 * 1024 * 1024) + b'"}'),
    "deeply_nested_list": lambda p: _write(p, b'{"a": ' + b"[" * 200_000 + b"]" * 200_000 + b"}"),
    "deeply_nested_object": lambda p: _write(p, b'{"a":' * 100_000 + b"1" + b"}" * 100_000),
}


def _run_args_file(tmp_path, f, timeout=90):
    import time
    pol = write_policy(tmp_path)
    t0 = time.monotonic()
    r = sp(["explain", "--policy", pol, "--profile", "editor", "--tool", "mail.send_email", "--args-file", f],
           timeout=timeout)
    assert time.monotonic() - t0 < 60
    assert b"Traceback" not in r.stderr + r.stdout, r.stderr[-500:]
    assert len(r.stdout) + len(r.stderr) < 50_000
    return r


@pytest.mark.parametrize("kind", list(HUGE))
def test_huge_or_deep_arguments_are_exit_2_and_fast(kind, tmp_path):
    r = _run_args_file(tmp_path, HUGE[kind](tmp_path / "args.json"))
    assert r.returncode == 2, (r.returncode, r.stdout[:300], r.stderr[-300:])


@unclear("whether 300 000 characters in one string is 'huge' (the gateway's own limit is 262 144) is not specified")
def test_a_string_over_the_gateway_limit_is_exit_2(tmp_path):
    f = _write(tmp_path / "args.json", b'{"to": "tim@yourcompany.example", "body": "' + b"a" * 300_000 + b'"}')
    assert _run_args_file(tmp_path, f).returncode == 2


def test_moderately_deep_or_long_arguments_are_decided_or_refused_never_a_traceback(tmp_path):
    for name, data in (("depth100", b'{"a": ' + b"[" * 100 + b"]" * 100 + b"}"),
                       ("long_120k", b'{"body": "' + b"a" * 120_000 + b'"}')):
        sub = tmp_path / name
        sub.mkdir()
        r = _run_args_file(sub, _write(sub / "args.json", data))
        assert r.returncode in (0, 1, 2), name


def test_a_long_argument_on_the_command_line_is_no_traceback(tmp_path):
    pol = write_policy(tmp_path)
    r = sp(["explain", "--policy", pol, "--profile", "editor", "--tool", "mail.send_email", "--args",
            json.dumps({"body": "a" * 120_000})])
    assert r.returncode in (0, 1, 2) and b"Traceback" not in r.stderr + r.stdout


def test_many_small_arguments_are_decided_or_refused_but_never_a_traceback(tmp_path):
    pol = write_policy(tmp_path)
    f = tmp_path / "many.json"
    f.write_text(json.dumps({f"k{i}": "v" for i in range(50_000)}))
    r = sp(["explain", "--policy", pol, "--profile", "editor", "--tool", "mail.send_email", "--args-file", f],
           timeout=90)
    assert r.returncode in (0, 1, 2) and b"Traceback" not in r.stderr + r.stdout


def test_args_file_that_is_missing_a_directory_or_a_fifo_is_exit_2(tmp_path):
    pol = write_policy(tmp_path)
    base_argv = ["explain", "--policy", pol, "--profile", "editor", "--tool", "mail.read_inbox"]
    d = tmp_path / "adir"
    d.mkdir()
    fifo = tmp_path / "fifo.json"
    os.mkfifo(fifo)
    for target in (tmp_path / "nope.json", d, fifo, "/dev/zero"):
        r = sp(base_argv + ["--args-file", target], timeout=30)
        assert r.returncode == 2 and b"Traceback" not in r.stderr + r.stdout, target


def test_args_and_args_file_together_are_refused(capsys, tmp_path):
    pol = write_policy(tmp_path)
    f = tmp_path / "a.json"
    f.write_text("{}")
    r = run(capsys, ["explain", "--policy", pol, "--profile", "editor", "--tool", "mail.read_inbox", "--args", "{}",
                     "--args-file", f])
    assert r.rc == 2


@pytest.mark.parametrize("labels", ["X", "u", "U;D", "U D", "UD", "D,,U,x"])
def test_bad_labels_are_exit_2(labels, capsys, tmp_path):
    pol = write_policy(tmp_path)
    if labels == "u":
        pytest.xfail("spec unclear: lower case label letters")
    two(capsys, explain_argv(pol, "editor", "mail.read_inbox", {}, labels=labels))


@pytest.mark.parametrize("calls", ["-1", "abc", "1.5", "", "99999999999999999999999", "0x10"])
def test_bad_calls_are_exit_2(calls, capsys, tmp_path):
    pol = write_policy(tmp_path)
    if calls == "99999999999999999999999":
        pytest.xfail("spec unclear: a huge but whole number of calls could be accepted (and deny at the circuit breaker)")
    two(capsys, ["explain", "--policy", pol, "--profile", "editor", "--tool", "mail.read_inbox", "--calls", calls])


def test_broken_schema_files_are_exit_2(capsys, tmp_path):
    pol = write_policy(tmp_path)
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    d = tmp_path / "sdir"
    d.mkdir()
    for target in (bad, tmp_path / "missing.json", d):
        two(capsys, explain_argv(pol, "editor", "mail.read_inbox", {}, schema=target))


def test_missing_or_broken_policy_is_exit_2_naming_the_file(capsys, tmp_path):
    two(capsys, explain_argv(tmp_path / "nope.toml", "editor", "mail.read_inbox", {}))
    bad = tmp_path / "broken-policy.toml"
    bad.write_text(toml(policy_dict()).replace("max_calls =", "max_call =", 1))
    r = two(capsys, explain_argv(bad, "editor", "mail.read_inbox", {}))
    assert "broken-policy.toml" in r.both or "max_call" in r.both


@pytest.mark.parametrize("argv", [
    ["explain"],
    ["explain", "--policy", "P"],
    ["explain", "--policy", "P", "--profile", "editor"],
    ["explain", "--profile", "editor", "--tool", "mail.read_inbox"],
    ["explain", "--log", "L"],
    ["explain", "--event", "s-0123456789abcdef-1"],
    ["explain", "--policy", "P", "--profile", "editor", "--tool", "mail.read_inbox", "--format", "xml"],
])
def test_wrong_usage_is_exit_2(argv, capsys, tmp_path, monkeypatch):
    pol = write_policy(tmp_path)
    argv = [str(pol) if a == "P" else a for a in argv]
    cwd = tmp_path / "empty-cwd"                     # without --policy explain falls back to ./gateway.toml: none here
    cwd.mkdir()
    monkeypatch.chdir(cwd)
    r = run(capsys, argv)
    assert r.rc == 2 and "Traceback" not in r.both


def test_the_error_text_is_plain(capsys, tmp_path):
    pol = write_policy(tmp_path)
    r = run(capsys, explain_argv(pol, "editor", "nosuch.tool", {}))
    assert r.rc == 2 and r.both.strip() and not r.out.strip().startswith("{")


# =========================================================================== 2b: look back at a logged event
GENESIS = "mcpgate-evidence-v1"
T0 = 1_000_000_000.0
SID1, SID2 = "0123456789abcdef", "fedcba9876543210"
POLICY_A = hashlib.sha256(b"policy-a").hexdigest()


def _canon(body: dict) -> str:
    return json.dumps(body, sort_keys=True, ensure_ascii=False)


def _digest(prev: str, body: dict) -> str:
    return hashlib.sha256((prev + "\n" + _canon(body)).encode("utf-8", "surrogatepass")).hexdigest()


def rows(sid, specs, profile="inbox_summary", ts0=T0):
    seq_specs = [("session_start", {"policy_sha256": POLICY_A, "lock_sha256": "", "gateway_version": "1.0.0",
                                    "protocol_version": "2025-11-25"})]
    seq_specs += list(specs)
    seq_specs.append(("session_end", {"calls": len(specs), "blocked": 0, "approvals": 0, "labels": ["D", "U"]}))
    out, prev = [], GENESIS
    for seq, (event, fields) in enumerate(seq_specs):
        body = {"v": 2, "session_id": sid, "seq": seq, "ts": ts0 + seq, "event": event, **fields,
                "profile": profile, "identity": ""}
        d = _digest(prev, body)
        out.append({**body, "prev_hash": prev, "hash": d})
        prev = d
    return out


def write_log(path, records, ascii_only=False) -> Path:
    Path(path).write_text("".join(json.dumps(r, ensure_ascii=ascii_only) + "\n" for r in records), encoding="utf-8")
    return Path(path)


def ev(event, **f):
    return (event, f)


LOG_SPECS = [
    ev("call_allowed", tool="mail.read_inbox", control="", reason="", labels_before=["D"], labels=["D", "U"],
       args_sha256="0" * 16),                                                                      # seq 1
    ev("call_blocked", tool="mail.send_email", control="egress_allowlist",
       reason="destination outside allowlist: attacker.example", destinations=["attacker.example"],
       labels_before=["D", "U"], labels=["D", "U"]),                                               # seq 2
    ev("call_blocked", tool="files.read_file", control="least_privilege",
       reason="'files.read_file' is not in profile 'inbox_summary'", labels_before=["D", "U"], labels=["D", "U"]),   # 3
    ev("call_blocked", tool="mail.send_email", control="pinning",
       reason="tool is changed: its definition does not match the reviewed lock file"),            # 4
    ev("call_blocked", tool="", control="circuit_breaker", reason="session limit of 37 calls reached"),   # 5
    ev("approval_requested", tool="crm.update", control="integrity", mode="elicitation",
       labels_before=["U"], labels=["U"]),                                                         # 6
    ev("approval_granted", tool="crm.update", control="integrity"),                                # 7
    ev("approval_stamped", tool="mail.send_email", control="rule_of_two",
       reason="session holds untrusted input and private data; this call sends data out"),         # 8
    ev("call_blocked", tool="mail.send_email", control="rule_of_two", mode="mrtr",
       reason="session holds untrusted input and private data; this call sends data out"),         # 9
    ev("call_blocked", tool="mail.send_email", control="egress_allowlist",
       reason="argument outside the reviewed schema: mystery_field"),                              # 10
    ev("call_allowed", tool="mail.delete_emails", control="destructive", mode="mrtr"),             # 11
]
SEQ = {"allowed": 1, "egress": 2, "lp": 3, "pin": 4, "cb": 5, "int_req": 6, "int_granted": 7, "r2_stamped": 8,
       "r2_blocked": 9, "unknown_arg": 10, "destructive": 11}


def anchor(sid, seq):
    return f"s-{sid}-{seq}"


@pytest.fixture
def log(tmp_path):
    return write_log(tmp_path / "audit.jsonl", rows(SID1, LOG_SPECS))


def explain_log(capsys, log, event, *extra):
    return run(capsys, ["explain", "--log", log, "--event", event, *extra])


def test_the_log_event_shows_tool_control_reason_and_kind(log, capsys):
    r = explain_log(capsys, log, anchor(SID1, SEQ["egress"]))
    assert r.rc != 2, r.both
    assert "mail.send_email" in r.out and "egress_allowlist" in r.out
    assert "destination outside allowlist: attacker.example" in r.out
    assert "call_blocked" in r.out or re.search(r"(?i)blockier|blocked", r.out)
    assert "Traceback" not in r.both


@unclear("exit code of a found event is not specified (only the unknown anchor is exit 2)")
def test_found_event_is_exit_0(log, capsys):
    assert explain_log(capsys, log, anchor(SID1, SEQ["egress"])).rc == 0


@pytest.mark.parametrize("key", ["egress", "lp", "pin", "cb", "int_req", "int_granted", "r2_stamped", "r2_blocked",
                                 "unknown_arg", "destructive", "allowed"])
def test_every_logged_event_is_found_by_its_anchor(key, log, capsys):
    spec = LOG_SPECS[SEQ[key] - 1][1]
    r = explain_log(capsys, log, anchor(SID1, SEQ[key]))
    assert r.rc != 2, r.both
    if spec.get("tool"):
        assert spec["tool"] in r.out
    if spec.get("control"):
        assert spec["control"] in r.out
    if spec.get("reason"):
        assert spec["reason"] in r.out


def test_labels_before_to_labels_are_shown_with_an_arrow(log, capsys):
    r = explain_log(capsys, log, anchor(SID1, SEQ["allowed"]))
    lines = [ln for ln in r.out.splitlines() if ("→" in ln or "->" in ln)]
    assert any("D" in ln and "U" in ln for ln in lines), r.out


def test_the_approval_mode_is_shown(log, capsys):
    assert "elicitation" in explain_log(capsys, log, anchor(SID1, SEQ["int_req"])).out
    assert "mrtr" in explain_log(capsys, log, anchor(SID1, SEQ["r2_blocked"])).out


@unclear("how 'Ergebnis' is worded (allowed/blocked, German or English) is not specified")
def test_the_outcome_is_shown(log, capsys):
    out = explain_log(capsys, log, anchor(SID1, SEQ["egress"])).out.lower()
    assert re.search(r"blocked|blockiert|denied|abgelehnt", out)


def says_arguments_are_not_in_the_log(out: str) -> bool:
    for ln in out.splitlines():
        low = ln.lower()
        if "argument" in low and re.search(r"\b(nicht|not|never|kein\w*|no)\b", low) and re.search(r"log|protokoll", low):
            return True
    return False


@pytest.mark.parametrize("key", ["egress", "allowed", "int_req", "cb"])
def test_the_output_says_arguments_are_not_in_the_log(key, log, capsys):
    out = explain_log(capsys, log, anchor(SID1, SEQ[key])).out
    assert says_arguments_are_not_in_the_log(out), out


def test_no_dry_run_is_performed_for_a_log_event(log, capsys, tmp_path):
    marker = tmp_path / "STARTED"
    d = policy_dict()
    d["servers"]["mail"]["command"] = [sys.executable, "-c", f"open({str(marker)!r}, 'w').close()"]
    pol = tmp_path / "gateway.toml"
    pol.write_text(toml(d))
    r = explain_log(capsys, log, anchor(SID1, SEQ["egress"]), "--policy", pol)
    assert r.rc != 2 and not marker.exists()


# ---- the "Was würde das ändern" block, with and without --policy
TOML_SNIPPET = re.compile(r"(?m)^\W*(allow\s*=\s*\[|egress_allow\s*=\s*\[|\[profiles|\[gateway\]|path_args\s*=\s*\[|"
                          r"recipient_args\s*=\s*\[)")


@pytest.mark.parametrize("key", ["egress", "lp", "pin", "cb", "int_req", "r2_blocked", "unknown_arg"])
def test_the_log_event_has_the_what_would_change_block(key, log, capsys):
    out = explain_log(capsys, log, anchor(SID1, SEQ[key])).out
    assert HEADING.search(out), out
    assert sugg(out).strip()


@pytest.mark.parametrize("key", ["egress", "lp", "int_req", "cb", "pin"])
def test_without_a_policy_there_is_no_toml_snippet(key, log, capsys):
    out = explain_log(capsys, log, anchor(SID1, SEQ[key])).out
    assert not TOML_SNIPPET.search(sugg(out)), sugg(out)
    assert '"files.read_file"' not in sugg(out)


def test_with_a_policy_least_privilege_has_the_profile_snippet(log, capsys, tmp_path):
    pol = write_policy(tmp_path)
    r = explain_log(capsys, log, anchor(SID1, SEQ["lp"]), "--policy", pol)
    s = sugg(r.out)
    assert '"files.read_file"' in s and "inbox_summary" in s, s
    assert re.search(r"(?i)erweiter|widen|broaden|expand", s)


def test_with_a_policy_egress_has_the_host_suggestion_and_warning(log, capsys, tmp_path):
    pol = write_policy(tmp_path)
    s = sugg(explain_log(capsys, log, anchor(SID1, SEQ["egress"]), "--policy", pol).out)
    assert "egress_allow" in s and "attacker.example" in s and re.search(r"(?i)empfangen|receive", s), s


def test_the_explaining_part_without_a_policy_still_names_the_cause(log, capsys):
    s = sugg(explain_log(capsys, log, anchor(SID1, SEQ["egress"])).out)
    assert "egress_allow" in s or "allowlist" in s.lower() or "Allowlist" in s


def test_pinning_event_suggests_review_then_lock_with_and_without_policy(log, capsys, tmp_path):
    pol = write_policy(tmp_path)
    for extra in ([], ["--policy", pol]):
        s = sugg(explain_log(capsys, log, anchor(SID1, SEQ["pin"]), *extra).out)
        assert re.search(r"\breview\b", s) and re.search(r"\block\b", s), s


def test_circuit_breaker_event_names_the_limit_setting(log, capsys, tmp_path):
    pol = write_policy(tmp_path)
    s = sugg(explain_log(capsys, log, anchor(SID1, SEQ["cb"]), "--policy", pol).out)
    assert "max_calls" in s and "37" in s, s


@pytest.mark.parametrize("key", ["int_req", "r2_blocked", "r2_stamped"])
@pytest.mark.parametrize("with_policy", [False, True])
def test_flow_events_never_suggest_switching_the_control_off(key, with_policy, log, capsys, tmp_path):
    extra = ["--policy", write_policy(tmp_path)] if with_policy else []
    out = explain_log(capsys, log, anchor(SID1, SEQ[key]), *extra).out
    s = sugg(out)
    assert not re.search(r"(?i)\b(flow|integrity|rule_of_two)\b[\"'`]?\s*=\s*false", out), out
    assert re.search(r"effect", s) and re.search(r"(?i)freigabe|approv", s), s
    for other in (r"egress_allow", r"path_args", r"mcpwarden-gate review", r"mcpwarden-gate lock"):
        assert not re.search(other, s), (other, s)


def test_a_policy_without_the_logged_profile_is_no_traceback(log, capsys, tmp_path):
    d = policy_dict()
    d["profiles"] = {"other": ["mail.read_inbox"]}
    pol = tmp_path / "gateway.toml"
    pol.write_text(toml(d))
    r = explain_log(capsys, log, anchor(SID1, SEQ["lp"]), "--policy", pol)
    assert r.rc in (0, 1, 2) and "Traceback" not in r.both


def test_a_broken_policy_with_a_log_is_exit_2(log, capsys, tmp_path):
    bad = tmp_path / "bad-policy.toml"
    bad.write_text("[gateway\n")
    r = explain_log(capsys, log, anchor(SID1, SEQ["egress"]), "--policy", bad)
    assert r.rc == 2 and "Traceback" not in r.both


# ---- anchors: all forms, taken from the dashboard's own model
def odd_log(tmp_path):
    """A log with a repeated seq and a row without a valid seq: the anchors get `-2` and `i<index>` forms."""
    recs = rows(SID1, [ev("call_blocked", tool="mail.one", control="egress_allowlist", reason="r1"),
                       ev("call_blocked", tool="mail.two", control="egress_allowlist", reason="r2"),
                       ev("call_blocked", tool="mail.three", control="egress_allowlist", reason="r3"),
                       ev("call_blocked", tool="mail.four", control="egress_allowlist", reason="r4")])
    recs[2] = {**recs[2], "seq": 1}                                    # a repeated seq   -> s-<sid>-1-2
    recs[3] = {**recs[3], "seq": "x"}                                  # no valid seq     -> s-<sid>-i3
    return write_log(tmp_path / "odd.jsonl", recs), recs


def test_all_anchor_forms_of_the_model_are_found(capsys, tmp_path):
    path, recs = odd_log(tmp_path)
    model = logmodel.build_model(recs)
    anchors = [(e["anchor"], e["tool"]) for e in model["events"][SID1] if e["anchor"]]
    forms = {re.sub(r"[0-9a-f]{16}", "SID", a) for a, _ in anchors}
    assert any(re.fullmatch(r"s-SID-\d+", f) for f in forms)
    assert any(re.fullmatch(r"s-SID-\d+-\d+", f) for f in forms), forms
    assert any(re.fullmatch(r"s-SID-i\d+", f) for f in forms), forms
    for a, tool in anchors:
        r = explain_log(capsys, path, a)
        assert r.rc != 2, (a, r.both)
        if tool:
            assert tool in r.out, (a, r.out)


def test_the_repeated_seq_anchors_name_different_rows(capsys, tmp_path):
    path, recs = odd_log(tmp_path)
    r1 = explain_log(capsys, path, f"s-{SID1}-1").out
    r2 = explain_log(capsys, path, f"s-{SID1}-1-2").out
    r3 = explain_log(capsys, path, f"s-{SID1}-i3").out
    assert "mail.one" in r1 and "mail.two" not in r1
    assert "mail.two" in r2 and "mail.one" not in r2           # the repeated seq 1 is the second row
    assert "mail.three" in r3 and "mail.one" not in r3         # the row without a valid seq: index form


def test_every_anchor_of_a_directory_log_is_found(capsys, tmp_path):
    d = tmp_path / "logs"
    d.mkdir()
    recs1 = rows(SID1, LOG_SPECS)
    recs2 = rows(SID2, [ev("call_blocked", tool="web.get_forecast", control="egress_allowlist", reason="two-reason")],
                 ts0=T0 + 5000)
    write_log(d / f"{SID1}.jsonl", recs1)
    write_log(d / f"{SID2}.jsonl", recs2)
    (d / "index.jsonl").write_text("".join(json.dumps({"session_id": s, "start_ts": r[0]["ts"], "profile": "inbox_summary",
                                                        "policy_sha256": POLICY_A}) + "\n"
                                           for s, r in ((SID1, recs1), (SID2, recs2))))
    r = explain_log(capsys, d, anchor(SID2, 1))
    assert r.rc != 2 and "web.get_forecast" in r.out and "two-reason" in r.out, r.both
    r = explain_log(capsys, d, anchor(SID1, SEQ["lp"]))
    assert r.rc != 2 and "files.read_file" in r.out
    assert explain_log(capsys, d, anchor(SID2, 99)).rc == 2


def test_the_same_event_gives_the_same_text_from_a_file_and_a_directory_log(capsys, tmp_path):
    recs = rows(SID1, LOG_SPECS)
    f = write_log(tmp_path / "audit.jsonl", recs)
    d = tmp_path / "logs"
    d.mkdir()
    write_log(d / f"{SID1}.jsonl", recs)
    a = explain_log(capsys, f, anchor(SID1, SEQ["egress"])).out
    b = explain_log(capsys, d, anchor(SID1, SEQ["egress"])).out
    assert a == b


def test_v1_lines_have_anchors_and_are_explained(capsys, tmp_path):
    v1 = [{"ts": T0 + i, "event": "call_blocked", "tool": f"old.tool{i}", "control": "egress_allowlist",
           "reason": f"v1 reason {i}"} for i in range(3)]
    path = write_log(tmp_path / "v1.jsonl", v1)
    model = logmodel.build_model(v1)
    anchors = [(e["anchor"], e["tool"]) for e in model["events"]["n1"] if e["anchor"]]
    assert anchors
    for a, tool in anchors:
        r = explain_log(capsys, path, a)
        assert r.rc != 2, (a, r.both)
        assert tool in r.out and "Traceback" not in r.both


def test_v1_lines_after_v2_rows_are_not_vouched_for(capsys, tmp_path):
    recs = rows(SID1, LOG_SPECS) + [{"ts": T0 + 999, "event": "call_blocked", "tool": "late.v1", "control": "egress_allowlist"}]
    path = write_log(tmp_path / "mixed.jsonl", recs)
    r = explain_log(capsys, path, anchor(SID1, SEQ["egress"]))
    assert r.rc != 2 and "late.v1" not in r.out


UNKNOWN_ANCHORS = [
    f"s-{SID1}-999", f"s-{SID1}-0-2", f"s-{SID1}-i999", f"s-{SID2}-1", "s-ffffffffffffffff-1", "s-n1-i0", "s-n1-1",
    "foo", "", "s-", "s", "-1", "1", f"{SID1}-1", f"S-{SID1}-1", f"s-{SID1}-", f"s-{SID1}--1", f"s-{SID1}-01x",
    f"s-{SID1}-1\n", f"s-{SID1}-1 ", f"s-{SID1}-\x1b[31m1", f"s-{SID1}-‮1", "../../etc/passwd",
    f"s-{SID1}-" + "9" * 10_000, "s-" + "a" * 5000, f"s-{SID1[:-1]}-1", f"s-{SID1}0-1", "s-<sid>-<seq>",
    f"s-{SID1}-1; rm -rf /", f"s-{SID1}-{10**30}",
]


@pytest.mark.parametrize("anchor_text", UNKNOWN_ANCHORS, ids=[f"u{i}" for i in range(len(UNKNOWN_ANCHORS))])
def test_unknown_anchor_is_exit_2_without_traceback_and_without_raw_controls(anchor_text, log, capsys):
    r = explain_log(capsys, log, anchor_text)
    assert r.rc == 2, (anchor_text, r.both)
    assert "Traceback" not in r.both and dangerous(r.both) == []
    assert len(r.both) < 20_000
    assert r.both.strip()


@unclear("the anchor `s-<sid>` names a session, not a row; the spec says only 'unbekannter Anker -> Exit 2'")
def test_a_session_anchor_is_not_an_event(log, capsys):
    assert explain_log(capsys, log, f"s-{SID1}").rc == 2


def test_log_problems_are_exit_2(capsys, tmp_path):
    ev_anchor = anchor(SID1, 1)
    empty = tmp_path / "empty.jsonl"
    empty.write_text("")
    garbage = tmp_path / "garbage.jsonl"
    garbage.write_text("not json\n{also not\n")
    empty_dir = tmp_path / "emptydir"
    empty_dir.mkdir()
    for target in (tmp_path / "missing.jsonl", empty, garbage, empty_dir):
        r = run(capsys, ["explain", "--log", target, "--event", ev_anchor])
        assert r.rc == 2 and "Traceback" not in r.both, (target, r.both)


def test_a_fifo_or_device_as_log_is_exit_2_without_hanging(tmp_path):
    fifo = tmp_path / "fifo.jsonl"
    os.mkfifo(fifo)
    for target in (fifo, "/dev/zero"):
        r = sp(["explain", "--log", target, "--event", anchor(SID1, 1)], timeout=30)
        assert r.returncode == 2 and b"Traceback" not in r.stderr + r.stdout, target


def test_a_chain_broken_log_is_still_explained_or_refused_but_never_a_traceback(capsys, tmp_path):
    recs = rows(SID1, LOG_SPECS)
    recs[3] = {**recs[3], "reason": "tampered"}
    path = write_log(tmp_path / "tampered.jsonl", recs)
    r = explain_log(capsys, path, anchor(SID1, 3))
    assert r.rc in (0, 1, 2) and "Traceback" not in r.both


def test_hostile_values_in_the_log_are_made_visible(capsys, tmp_path):
    spec = [ev("call_blocked", tool="mail.‮send\x1b[2J", control="egress‮_allowlist",
               reason="bad ‮ reason \x1b[31m red \x07   " + "x" * 20_000, labels_before=["D"], labels=["D"])]
    path = write_log(tmp_path / "hostile.jsonl", rows(SID1, spec), ascii_only=True)
    r = explain_log(capsys, path, anchor(SID1, 1))
    assert r.rc != 2, r.both
    assert dangerous(r.both) == [] and "\x1b" not in r.both
    assert "u202e" in r.out.lower()
    assert len(r.out) < 20_000


def test_a_huge_row_is_bounded_in_the_output(capsys, tmp_path):
    spec = [ev("call_blocked", tool="mail.send_email", control="egress_allowlist", reason="r" * 900_000)]
    path = write_log(tmp_path / "huge.jsonl", rows(SID1, spec))
    r = explain_log(capsys, path, anchor(SID1, 1))
    assert r.rc != 2 and len(r.out) < 20_000 and "Traceback" not in r.both


def test_the_log_is_only_read(capsys, tmp_path):
    path = write_log(tmp_path / "audit.jsonl", rows(SID1, LOG_SPECS))
    os.chmod(path, 0o400)
    d = tmp_path / "logs"
    d.mkdir()
    write_log(d / f"{SID1}.jsonl", rows(SID1, LOG_SPECS))
    for f in d.iterdir():
        os.chmod(f, 0o400)
    before = tree_state(tmp_path)
    for target in (path, d):
        explain_log(capsys, target, anchor(SID1, 2))
        explain_log(capsys, target, "s-nope")
    assert tree_state(tmp_path) == before
    for p in list(d.iterdir()) + [path]:
        os.chmod(p, 0o600)


def test_the_log_review_is_deterministic(capsys, log):
    outs = {explain_log(capsys, log, anchor(SID1, SEQ["egress"])).out for _ in range(3)}
    assert len(outs) == 1


def test_the_log_review_is_the_same_across_hash_seeds(log):
    argv = ["explain", "--log", log, "--event", anchor(SID1, SEQ["r2_blocked"])]
    outs = {sp(argv, env_extra={"PYTHONHASHSEED": s}).stdout for s in ("0", "1", "2", "777")}
    assert len(outs) == 1 and next(iter(outs))


def test_subprocess_log_review_exit_codes(log):
    r = sp(["explain", "--log", log, "--event", anchor(SID1, SEQ["egress"])])
    assert r.returncode != 2 and b"Traceback" not in r.stderr and r.stdout
    r = sp(["explain", "--log", log, "--event", "s-nope"])
    assert r.returncode == 2 and b"Traceback" not in r.stderr + r.stdout


@unclear("the spec lists `--format` only for the dry run; the log review might not take it")
def test_the_log_review_in_json_is_valid_json(log, capsys):
    r = explain_log(capsys, log, anchor(SID1, SEQ["egress"]), "--format", "json")
    assert r.rc != 2 and json.loads(r.out)
