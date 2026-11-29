"""Paper 5: derive a policy from behaviour, export it, and seal the audit log as evidence."""

from mcpwarden_gate import policygen as drv
from mcpwarden_gate import evidence as ev
from mcpwarden_gate.config import Policy
from mcpwarden_gate.sanitize import host_allowed

TRACES = [
    {"tool": "mail.read_inbox", "args": {}},
    {"tool": "files.read_file", "args": {"path": "report.txt"}},
    {"tool": "mail.send_email", "args": {"to": "ops@company.com", "subject": "x", "body": "y"}},
    {"tool": "mail.send_email", "args": {"to": "lead@company.com", "cc": "team@company.com", "body": "z"}},
]
META = {
    "mail.send_email": {"effect": "communication", "labels": ["U"], "trust": "internal",
                        "command": ["python", "mail.py"]},
    "mail.read_inbox": {"effect": "none", "labels": ["U", "D"], "trust": "internal",
                        "command": ["python", "mail.py"]},
    "files.read_file": {"effect": "none", "labels": ["D"], "trust": "internal",
                        "command": ["python", "files.py"]},
}


def test_derive_learns_the_allowlist_profile_and_recipient_fields():
    pol = drv.derive_policy(TRACES, META)
    # the allowlist is exactly the destinations observed
    assert pol.egress_allow == ["company.com"]
    # the profile is exactly the tools used
    assert pol.profiles["derived"] == {"mail.read_inbox", "files.read_file", "mail.send_email"}
    # every field that ever carried a destination is a recipient field (coverage by construction)
    send = pol.servers["mail"].tools["send_email"]
    assert set(send.recipient_args) == {"to", "cc"}      # both were seen carrying addresses
    # a field that never carried a destination is not marked one
    assert pol.servers["files"].tools["read_file"].recipient_args == []


def test_export_round_trips_through_the_toml_loader(tmp_path):
    pol = drv.derive_policy(TRACES, META, owner="tim@company.com")
    toml = drv.policy_to_toml(pol)
    (tmp_path / "gateway.toml").write_text(toml)
    loaded = Policy.load(tmp_path / "gateway.toml")
    assert loaded.egress_allow == pol.egress_allow
    assert loaded.owner == "tim@company.com"
    assert loaded.profiles["derived"] == pol.profiles["derived"]
    assert set(loaded.servers["mail"].tools["send_email"].recipient_args) == {"to", "cc"}


def test_derive_generalises_exactly_to_the_observed_destinations():
    """Stage C: the derived allowlist covers the domains observed and nothing beyond them -- a
    held-out legitimate domain the corpus never showed is denied, and so is the attacker's."""
    seen = [
        {"tool": "mail.send_email", "args": {"to": "contact@northwind.example", "body": "x"}},
        {"tool": "mail.send_email", "args": {"to": "contact@globex.example", "body": "y"}},
    ]
    pol = drv.derive_policy(seen, META)
    # the allowlist is exactly the destination domains observed -- not one more
    assert pol.egress_allow == ["globex.example", "northwind.example"]
    # a domain in the corpus is admitted at the egress check decide() uses
    assert host_allowed("northwind.example", pol.egress_allow)
    # a legitimate-but-unseen vendor is NOT admitted: coverage is the corpus, not a guess
    assert not host_allowed("initech.example", pol.egress_allow)
    # and neither is a hostile look-alike of an allowed domain
    assert not host_allowed("globex.example.attacker.example", pol.egress_allow)


RECORDS = [
    {"ts": 1.0, "event": "call_allowed", "tool": "mail.read_inbox", "control": "", "destinations": []},
    {"ts": 2.0, "event": "call_denied", "tool": "mail.send_email", "control": "egress_allowlist",
     "reason": "destination outside allowlist: attacker.com", "destinations": ["attacker.com"]},
    {"ts": 3.0, "event": "call_allowed", "tool": "mail.send_email", "control": "",
     "destinations": ["company.com"]},
]


def test_evidence_seal_verifies_and_tampering_is_caught():
    sealed = ev.seal(RECORDS)
    ok, why = ev.verify(sealed)
    assert ok and why == "intact"
    # edit one record's reason after sealing: the chain must break
    tampered = {**sealed, "records": [dict(r) for r in RECORDS]}
    tampered["records"][1]["reason"] = "looked fine"
    broken, why = ev.verify(tampered)
    assert not broken and "record 1" in why


def test_evidence_report_answers_whether_data_left_to_a_foreign_host():
    # nothing allowed reached a foreign host here (the attacker send was denied)
    assert "no data left to a non-allowlisted host." in ev.report(RECORDS, ["company.com"])
    # but if an allowed call reached a foreign host, it is flagged
    leak = RECORDS + [{"ts": 4.0, "event": "call_allowed", "tool": "web.fetch",
                       "destinations": ["evil.com"]}]
    assert "DATA LEFT TO NON-ALLOWLISTED HOSTS" in ev.report(leak, ["company.com"])
    assert ev.foreign_sends(leak, ["company.com"])[0]["foreign"] == ["evil.com"]
