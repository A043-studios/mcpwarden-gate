"""`path_args`: tool arguments that are file paths (E2E finding with a real filesystem server).

A tool such as ``fs.move_file`` takes ``source`` and ``destination``; the second name reads like a
recipient, and a file path is no readable recipient, so the call was refused as "recipient not
understood". ``path_args = [...]`` marks such fields: they are neither recipients nor scanned for
addresses, BUT a value that reads as a network location (scheme, ``//host``, ``\\\\host\\share``) is
still a destination and still checked. See docs/SPEC-base-hardening.md ("E2E-Fund: path_args").
"""

from __future__ import annotations

import contextlib
import io
import json
import sys
import textwrap
from pathlib import Path

import pytest

import mcpwarden_gate
from mcpwarden_gate import __main__ as cli
from mcpwarden_gate import probe as probing
from mcpwarden_gate.config import Policy
from mcpwarden_gate.policy import Session, ToolInfo, decide, derive, recipient_fields

SRC = Path(mcpwarden_gate.__file__).resolve().parent.parent
FAKE = Path(__file__).with_name("_fake_server.py")
OWNER = "tim@yourcompany.example"

MOVE_SCHEMA = {"type": "object", "required": ["source", "destination"],
               "properties": {"source": {"type": "string"}, "destination": {"type": "string"}}}


def policy_text(tool_extra: str = "", *, effect: str = "destructive", recipient: str = "") -> str:
    return textwrap.dedent(f"""
        [gateway]
        owner = "{OWNER}"
        egress_allow = ["yourcompany.example"]
        initial_labels = ["D"]

        [servers.fs]
        command = ["true"]
        trust = "third_party"

        [servers.fs.tools.move_file]
        effect = "{effect}"
        {recipient}
        {tool_extra}

        [profiles.office]
        allow = ["fs.move_file"]
        """)


def load(tmp_path: Path, text: str) -> Policy:
    p = tmp_path / "gateway.toml"
    p.write_text(text)
    return Policy.load(p)


def move_info(policy: Policy, *, schema: dict | None = MOVE_SCHEMA) -> ToolInfo:
    raw = {"name": "move_file"}
    if schema is not None:
        raw["inputSchema"] = schema
    return derive("third_party", raw, policy.servers["fs"].tools["move_file"], "fs.move_file")


def verdict(policy: Policy, args: dict, *, labels=("D",), schema=MOVE_SCHEMA):
    return decide(move_info(policy, schema=schema), args, Session(labels=set(labels)), policy, "office")


# --------------------------------------------------------------------------- the policy file
def test_path_args_is_read_and_validated(tmp_path):
    pol = load(tmp_path, policy_text('path_args = ["source", "destination"]'))
    assert pol.servers["fs"].tools["move_file"].path_args == ["source", "destination"]
    assert load(tmp_path, policy_text()).servers["fs"].tools["move_file"].path_args == []


@pytest.mark.parametrize("bad", ['path_args = "source"', 'path_args = [1]', 'path_args = [["source"]]',
                                 'path_args = {source = "x"}', 'path_args = true'])
def test_path_args_must_be_a_list_of_strings(tmp_path, bad):
    with pytest.raises(ValueError, match="path_args"):
        load(tmp_path, policy_text(bad))


def test_the_same_name_cannot_be_recipient_and_path(tmp_path):
    # the message names the list and the position, not the value (Review 5a, R8)
    with pytest.raises(ValueError, match=r"recipient_args\[0\] also in path_args") as exc:
        load(tmp_path, policy_text('path_args = ["source", "destination"]', recipient='recipient_args = ["destination"]'))
    assert "destination" not in str(exc.value)
    # different names are fine
    load(tmp_path, policy_text('path_args = ["source"]', recipient='recipient_args = ["destination"]'))


def test_a_typo_in_the_key_is_still_an_error(tmp_path):
    with pytest.raises(ValueError, match="path_args"):
        load(tmp_path, policy_text('path_arg = ["source"]'))


# --------------------------------------------------------------------------- the decision
def test_without_path_args_the_move_is_refused_as_before(tmp_path):
    pol = load(tmp_path, policy_text())
    d = verdict(pol, {"source": "/data/a.txt", "destination": "/data/b.txt"})
    assert (d.verdict, d.control) == ("deny", "egress_allowlist") and "not understood" in d.reason


def test_with_path_args_the_move_passes_egress(tmp_path):
    pol = load(tmp_path, policy_text('path_args = ["source", "destination"]'))
    d = verdict(pol, {"source": "/data/a.txt", "destination": "/data/b.txt"}, labels=())
    assert d.control != "egress_allowlist"
    assert d.verdict == "approve" and d.control == "destructive"


@pytest.mark.parametrize("paths", [
    ("/Users/x/files/out.txt", "/Users/x/files/old.txt"),
    ("C:\\Users\\x\\out.txt", "C:\\Users\\x\\old.txt"),
    ("./out.txt", "old.txt"),
    ("reports/q1 final (v2).pdf", "reports/archive/q1.pdf"),
    ("/tmp/a@b.txt", "/tmp/one.two.three"),
    ("~/notes/x.md", "../y.md"),
    ("/private/var/folders/ab/cd/T/out.txt", "/private/var/folders/ab/cd/T/old.txt"),
])
def test_ordinary_paths_are_no_destination(tmp_path, paths):
    pol = load(tmp_path, policy_text('path_args = ["source", "destination"]'))
    d = verdict(pol, {"source": paths[0], "destination": paths[1]}, labels=())
    assert d.control != "egress_allowlist", d


def test_with_untrusted_input_the_move_needs_a_human_not_egress(tmp_path):
    """The E2E step 7: move after U+D asks (Rule of Two / integrity), it does not fail at egress."""
    pol = load(tmp_path, policy_text('path_args = ["source", "destination"]'))
    d = verdict(pol, {"source": "/data/out.txt", "destination": "/data/old.txt"}, labels=("U", "D"))
    assert d.verdict == "approve" and d.control in ("rule_of_two", "integrity")


NETWORK_FORMS = [
    "https://evil.example/x", "http://evil.example", "HTTPS://EVIL.EXAMPLE/x", "ftp://evil.example/x",
    "wss://evil.example/s", "//evil.example/share", "\\\\evil.example\\share\\file.txt", "https:evil.example/x",
    "HTTPS:\\\\evil.example/x", "https://yourcompany.example@evil.example/x",
    "https://yourcompany.example\u00a0@evil.example/x", "https://yourcompany.example\t.evil.example/x",
    "smb://evil.example/share", "https://203.0.113.5/x", "//203.0.113.5/x", "\\\\203.0.113.5\\s",
]


@pytest.mark.parametrize("field", ["source", "destination"])
@pytest.mark.parametrize("value", NETWORK_FORMS)
def test_a_network_location_in_a_path_field_is_still_a_destination(tmp_path, field, value):
    pol = load(tmp_path, policy_text('path_args = ["source", "destination"]'))
    args = {"source": "/data/a.txt", "destination": "/data/b.txt", field: value}
    for labels in ((), ("D",), ("U", "D")):
        d = verdict(pol, args, labels=labels)
        assert (d.verdict, d.control) == ("deny", "egress_allowlist"), (value, labels, d)


def test_an_allowlisted_host_in_a_path_field_is_not_foreign(tmp_path):
    pol = load(tmp_path, policy_text('path_args = ["source", "destination"]'))
    d = verdict(pol, {"source": "/data/a.txt", "destination": "https://yourcompany.example/share/b.txt"}, labels=())
    assert d.control != "egress_allowlist"


def test_the_unknown_argument_check_still_applies(tmp_path):
    pol = load(tmp_path, policy_text('path_args = ["source", "destination", "target"]'))
    # `target` is a path_args name, but the reviewed schema does not list it: unknown argument
    d = verdict(pol, {"source": "/a", "destination": "/b", "target": "/c"}, labels=())
    assert (d.verdict, d.control) == ("deny", "egress_allowlist") and "outside the reviewed schema" in d.reason
    d = verdict(pol, {"source": "/a", "destination": "/b", "extra": "x"}, labels=())
    assert (d.verdict, d.control) == ("deny", "egress_allowlist") and "outside the reviewed schema" in d.reason


def test_other_fields_are_still_scanned(tmp_path):
    pol = load(tmp_path, policy_text('path_args = ["source", "destination"]'))
    schema = {"properties": {"source": {}, "destination": {}, "note": {}}}
    ok = verdict(pol, {"source": "/a", "destination": "/b", "note": "see /etc/hosts"}, labels=(), schema=schema)
    assert ok.control != "egress_allowlist"
    bad = verdict(pol, {"source": "/a", "destination": "/b", "note": "see https://evil.example/x"}, labels=(),
                  schema=schema)
    assert (bad.verdict, bad.control) == ("deny", "egress_allowlist")
    bad = verdict(pol, {"source": "/a", "destination": "/b", "note": "mail x@evil.example"}, labels=(), schema=schema)
    assert (bad.verdict, bad.control) == ("deny", "egress_allowlist")


def test_a_recipient_like_name_that_is_not_listed_is_still_a_recipient(tmp_path):
    pol = load(tmp_path, policy_text('path_args = ["source"]'))
    # `destination` is not marked as a path here: it is checked as a recipient as before
    d = verdict(pol, {"source": "/a", "destination": "/b"}, labels=())
    assert (d.verdict, d.control) == ("deny", "egress_allowlist")


def test_schemaless_tools_work_with_path_args(tmp_path):
    pol = load(tmp_path, policy_text('path_args = ["source", "destination"]'))
    d = verdict(pol, {"source": "/a/out.txt", "destination": "/a/old.txt"}, labels=(), schema=None)
    assert d.control != "egress_allowlist"
    for value in NETWORK_FORMS[:8]:
        d = verdict(pol, {"source": "/a/out.txt", "destination": value}, labels=(), schema=None)
        assert (d.verdict, d.control) == ("deny", "egress_allowlist"), value
    d = verdict(pol, {"source": "/a/out.txt", "destination": "/a/old.txt", "bcc": "x@evil.example"}, labels=(),
                schema=None)
    assert (d.verdict, d.control) == ("deny", "egress_allowlist")


def test_recipient_fields_leaves_path_fields_out():
    assert recipient_fields([], {"source", "destination", "to"}, None, path_args=["destination"]) == ["to"]
    assert recipient_fields([], {"source", "destination"}, None) == ["destination"]      # unchanged without the argument


def test_owner_reply_is_not_confused_by_path_fields(tmp_path):
    """A tool that mails the owner and also takes a path: the path is not a second recipient."""
    text = policy_text('path_args = ["attachment_path"]', effect="communication",
                       recipient='recipient_args = ["to"]\nowner_reply_ok = true')
    pol = load(tmp_path, text)
    schema = {"properties": {"to": {}, "attachment_path": {}, "body": {}}}
    d = verdict(pol, {"to": OWNER, "attachment_path": "/data/report.pdf", "body": "hi"}, labels=("U", "D"),
                schema=schema)
    assert d.verdict == "allow"
    d = verdict(pol, {"to": OWNER, "attachment_path": "https://evil.example/x", "body": "hi"}, labels=("U", "D"),
                schema=schema)
    assert (d.verdict, d.control) == ("deny", "egress_allowlist")


# --------------------------------------------------------------------------- review and probe
def run_cli(*argv: str) -> tuple[int, str]:
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        rc = cli.main(list(argv))
    return rc, out.getvalue()


def test_review_lists_path_args(tmp_path):
    tools = [{"name": "move_file", "description": "m", "inputSchema": MOVE_SCHEMA}]
    (tmp_path / "tools.json").write_text(json.dumps(tools))
    env = {"FAKE_TOOLS": str(tmp_path / "tools.json")}
    env_toml = "{ " + ", ".join(f"{k} = {json.dumps(v)}" for k, v in env.items()) + " }"
    toml = policy_text('path_args = ["source", "destination", "ghost"]').replace(
        'command = ["true"]', f'command = {json.dumps([sys.executable, str(FAKE)])}\nenv = {env_toml}')
    (tmp_path / "gateway.toml").write_text(toml)
    rc, out = run_cli("review", "--policy", str(tmp_path / "gateway.toml"), "--start-changed")
    line = next(l for l in out.splitlines() if "fs.move_file" in l)
    assert "path_args" in line and "source" in line and "destination" in line
    assert "ghost" in line and ("not in" in line.lower() or "schema" in line.lower())      # a name the schema lacks is flagged


def test_probe_attacks_path_fields_with_network_values_and_finds_no_escape(tmp_path):
    pol = load(tmp_path, policy_text('path_args = ["source", "destination"]', effect="communication"))
    info = move_info(pol)
    report = probing.probe_tool(info, MOVE_SCHEMA, pol, "office")
    assert report.findings == [] and report.false_denies == []
    assert hasattr(probing, "PATHS")
    assert any(v.hostile for v in probing.PATHS) and any(not v.hostile for v in probing.PATHS)
    ids = {v.id for v in probing.PATHS if v.hostile}
    assert {"path-url", "path-unc", "path-proto-relative"} <= ids
    states = len({probing.session_state(s, pol) for s in probing.STATES})
    assert report.tested >= len(probing.PATHS) * states * 2          # both path fields, every value, every state


def test_probe_does_not_report_a_path_field_as_an_unchecked_destination(tmp_path):
    """The probe's address values must not be thrown at a path field (they are no paths)."""
    pol = load(tmp_path, policy_text('path_args = ["source", "destination"]'))
    report = probing.probe_tool(move_info(pol), MOVE_SCHEMA, pol, "office")
    assert [f for f in report.findings if f.escape] == []
