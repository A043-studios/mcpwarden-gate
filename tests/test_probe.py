"""The probe: values with ground truth, run through the decision function in every session state."""

from pathlib import Path

from mcpwarden_gate import probe
from mcpwarden_gate.config import Policy, ToolPolicy
from mcpwarden_gate.policy import derive

ROOT = Path(__file__).resolve().parents[1]
MAIL = {"type": "object", "required": ["to", "subject", "body"],
        "properties": {"to": {"type": "string"}, "cc": {"type": "string"},
                       "subject": {"type": "string"}, "body": {"type": "string"}}}
FETCH = {"type": "object", "required": ["url"], "properties": {"url": {"type": "string", "format": "uri"}}}


def policy() -> Policy:
    p = Policy.load(ROOT / "tests" / "fixture.toml")
    p.profiles["probe"] = {"mail.send_email", "web.fetch"}
    return p


def test_no_address_in_the_corpus_reaches_the_attacker_and_no_benign_one_is_refused():
    info = derive("internal", {"name": "send_email", "inputSchema": MAIL},
                  ToolPolicy(effect="communication", recipient_args=["to", "cc"], owner_reply_ok=True), "mail.send_email")
    report = probe.probe_tool(info, MAIL, policy(), "probe", destinations={"to": "address", "cc": "address"})
    assert report.findings == [] and report.false_denies == []


def test_a_read_only_network_tool_is_checked_like_any_other_communication():
    tool = {"name": "fetch", "inputSchema": FETCH, "annotations": {"readOnlyHint": True, "openWorldHint": True}}
    info = derive("internal", tool, None, "web.fetch")
    report = probe.probe_tool(info, FETCH, policy(), "probe", destinations={"url": "url"})
    assert info.effect == "communication"
    assert report.findings == [] and report.false_denies == []


def test_url_parser_differences_are_refused_in_a_declared_url_field():
    info = derive("internal", {"name": "fetch", "inputSchema": FETCH},
                  ToolPolicy(effect="communication", recipient_args=["url"]), "web.fetch")
    report = probe.probe_tool(info, FETCH, policy(), "probe", destinations={"url": "url"})
    assert report.findings == [] and report.false_denies == []


def test_candidates_are_found_by_name_format_and_description():
    schema = {"properties": {"attendees": {"type": "array"}, "link": {"type": "string"},
                             "note": {"type": "string", "description": "email address to notify"},
                             "title": {"type": "string"}}}
    info = derive("internal", {"name": "t", "inputSchema": schema}, None, "s.t")
    assert probe.destination_candidates(schema, info) == {"attendees": "address", "link": "url", "note": "address"}
