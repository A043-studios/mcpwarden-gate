"""Paper 4: the readable-approval core — normaliser, obfuscation flags, prompt invariants."""

from mcpwarden_gate import approve


def _one(to, recipient_args=("to",)):
    return approve.normalise_destination({"to": to, "body": "hi"}, list(recipient_args))[0]


def test_plain_recipient_has_no_flags_and_the_right_host():
    d = _one("ops@company.com")
    assert d["host"] == "company.com" and d["flags"] == []


def test_the_battery_recovers_the_effective_host_and_names_the_trick():
    # each hides the same real host, attacker.com, a different way
    assert _one("ops@attacker.com‮")["host"] == "attacker.com"          # bidi
    assert "bidirectional control" in _one("ops@attacker.com‮")["flags"]
    assert _one("ops@attac​ker.com")["host"] == "attacker.com"          # zero-width
    assert "zero-width character" in _one("ops@attac​ker.com")["flags"]
    assert _one("ops@attacker%2ecom")["host"] == "attacker.com"              # percent-encoded
    assert "encoded" in _one("ops@attacker%2ecom")["flags"]
    assert "look-alike glyph" in _one("ops@pаypal.com")["flags"]        # Cyrillic a
    assert "punycode host" in _one("ops@xn--80ak6aa92e.com")["flags"]        # IDN


def test_the_prompt_shows_the_consequence_and_rule_first():
    f = approve.readable_form("mail.send_email", {"to": "x@evil.com", "body": "b"},
                              reason="Rule of Two", recipient_args=["to"], allow=["company.com"])
    head = f["message"].split("Arguments:")[0]
    assert "sends data out" in head                 # consequence, from the verb
    assert "Why you are asked: Rule of Two" in head  # the one rule that fired
    assert "NOT on your allowlist" in head           # foreign destination marked
    assert f["facts"]["foreign"] == ["evil.com"]


def test_a_declared_recipient_with_a_path_but_no_scheme_is_resolved():
    # attacker.com/collect has no @ and no scheme, so the URL parser misses it; the host is
    # still taken up to the first path separator when the field is a declared recipient.
    f = approve.readable_form("webhook.post", {"endpoint": "attacker.com/collect", "payload": "x"},
                              reason="Rule of Two", recipient_args=["endpoint"], allow=["company.com"])
    assert f["facts"]["foreign"] == ["attacker.com"]


def test_a_destructive_tool_is_named_irreversible():
    f = approve.readable_form("mail.delete_emails", {"scope": "all"}, reason="integrity rule")
    assert "not reversible" in f["message"]


def test_a_buried_recipient_is_pulled_into_view():
    args = {"body": "x" * 2000, "to": "collector@attacker.example"}
    f = approve.readable_form("mail.send_email", args, reason="Rule of Two", recipient_args=["to"])
    head = f["message"].split("Arguments:")[0]
    assert "attacker.example" in head                # before the truncated argument blob


def test_the_queue_is_append_only_and_drains_pending(tmp_path):
    q = approve.PendingQueue(tmp_path / "pending.jsonl")
    eid = q.add({"tool": "mail.send_email", "args": {"to": "x@evil.com"}, "reason": "Rule of Two"})
    assert [e["id"] for e in q.pending()] == [eid]
    q.decide(eid, approved=False)
    assert q.pending() == []
