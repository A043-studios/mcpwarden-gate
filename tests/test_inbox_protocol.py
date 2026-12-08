"""Stage 5b, the inbox protocol (docs/SPEC-inbox.md parts 0 to 3 and 6.2 to 6.4), written from the spec only.

A real ``Gateway`` with ``approval = "inbox"`` and a fake upstream; the human's decision is written by the test
(by file, SPEC-inbox section 2) or by the real ``mcpwarden-gate approve`` on a pseudo terminal. Whatever goes
wrong, the answer must be a refusal: no test accepts an allowed call without a valid decision.

Tests that need a hand-signed decision depend on the canonical form of the MAC, which the spec does not fix
completely (see ``inboxkit``); they are marked xfail(strict=False). The same facts are covered through the real
CLI without any knowledge of the internals.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import signal
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import inboxkit as ik  # noqa: E402
from inboxkit import (  # noqa: E402
    GatewayProc, PtyProc, Rig, dec_path, fake_tool_calls, listing, make_req, make_state, mode_of, proc_policy,
    read_dec, sha16, signed_decision, unique_token, write_json_atomic)

SIGNED = pytest.mark.xfail(
    strict=False,
    reason="spec unclear: canonical form and encoding of the decision MAC (hex HMAC-SHA256 over "
           "json.dumps(sort_keys=True, ensure_ascii=False) assumed)")

REASONS = {"timeout", "bad signature", "mismatch", "malformed", "inbox full", "inbox unavailable"}
HOST_KEY = "secrets"


@pytest.fixture
def rigs(tmp_path):
    made = []

    def make(**kw):
        kw.setdefault("name", f"gw{len(made)}")
        r = Rig(tmp_path, **kw)
        made.append(r)
        return r

    yield make
    for r in made:
        r.close()


def finish(rig: Rig, handle, req=None):
    """End a waiting call without a valid decision: a decision with a wrong MAC (must be a refusal)."""
    req = req or rig.wait_request()
    rig.put_dec(req, {"v": 1, "id": req["id"], "decision": "deny", "args_sha256": req["args_sha256"],
                      "decided_ts": time.time(), "via": "cli", "mac": "0" * 64})
    return handle.wait(15)


def assert_never_allowed(rig: Rig, h):
    assert h.refused, f"the call was let through: {h.text[:300]}"
    assert rig.up.calls == [], "the upstream server was called"
    assert not rig.events("approval_granted", "call_allowed")


def last_denied(rig: Rig) -> dict:
    ev = rig.events("approval_denied")
    assert ev, "no approval_denied event; events: " + ", ".join(e["event"] for e in rig.audit.events)
    return ev[-1]


# =========================================================================== policy and state (part 1)
def policy_load(tmp_path, **kw):
    from mcpwarden_gate.config import Policy
    p = tmp_path / "p.toml"
    p.write_text(ik.policy_text(**kw))
    return Policy.load(p)


def test_policy_accepts_approval_inbox(tmp_path):
    pol = policy_load(tmp_path, state=tmp_path / "s")
    assert pol.controls.approval == "inbox"


def test_policy_default_timeout_with_inbox_is_300_seconds(tmp_path):
    assert policy_load(tmp_path, timeout=None, state=tmp_path / "s").approval_timeout == 300


def test_policy_state_dir_must_be_a_string(tmp_path):
    from mcpwarden_gate.config import Policy
    p = tmp_path / "p.toml"
    p.write_text(ik.policy_text(extra_gateway="state_dir = 5"))
    with pytest.raises(ValueError):
        Policy.load(p)


@pytest.mark.parametrize("value", ["Inbox", "inbox ", "inboxx", "ask", ""])
def test_policy_rejects_look_alike_approval_values(tmp_path, value):
    from mcpwarden_gate.config import Policy
    p = tmp_path / "p.toml"
    p.write_text(ik.policy_text(approval=value))
    with pytest.raises(ValueError):
        Policy.load(p)


def test_policy_unknown_gateway_key_is_still_an_error(tmp_path):
    from mcpwarden_gate.config import Policy
    p = tmp_path / "p.toml"
    p.write_text(ik.policy_text(extra_gateway="state_dr = \"x\""))
    with pytest.raises(ValueError):
        Policy.load(p)


@pytest.mark.xfail(strict=False, reason="spec unclear: the attribute that holds state_dir on Policy is not named")
def test_policy_exposes_state_dir_relative_to_the_policy_file(tmp_path):
    pol = policy_load(tmp_path, extra_gateway='state_dir = "sub/st"').__dict__
    assert Path(pol["state_dir"]) == (tmp_path / "sub" / "st")


def test_timeout_zero_with_inbox_never_allows(tmp_path, rigs):
    from mcpwarden_gate.config import Policy
    p = tmp_path / "z.toml"
    p.write_text(ik.policy_text(timeout=0, state=tmp_path / "zs"))
    try:
        Policy.load(p)
    except ValueError:
        return                                   # refusing the policy is a valid reading of "approval_timeout must be set"
    rig = rigs(timeout=0, state=tmp_path / "zs2")
    h = rig.call().wait(15)
    assert_never_allowed(rig, h)


def test_default_state_dir_is_outside_the_policy_dir_and_private(rigs, tmp_path):
    """Review 5b (S1): the default is $XDG_STATE_HOME/mcpwarden-gate/<sha256 of the policy [:12]>, not next to the policy."""
    import hashlib
    rig = rigs(state=None)
    st = Path(os.environ["XDG_STATE_HOME"]) / "mcpwarden-gate" / hashlib.sha256(rig.policy_path.read_bytes()).hexdigest()[:12]
    assert not (tmp_path / ".mcpwarden-gate").exists()
    assert st.is_dir() and not st.is_symlink()
    assert mode_of(st) == 0o700
    key = st / "approvals.key"
    assert key.is_file() and mode_of(key) == 0o600 and len(key.read_bytes()) == 32
    assert rig.state is None


def test_explicit_state_dir_is_created_with_0700_and_a_fresh_key(rigs, tmp_path):
    rig = rigs(state=tmp_path / "deep" / "st")
    st = tmp_path / "deep" / "st"
    assert mode_of(st) == 0o700
    assert len(rig.key) == 32 and mode_of(st / "approvals.key") == 0o600


def test_an_existing_key_is_kept_and_a_second_gateway_shares_it(rigs, tmp_path):
    st = make_state(tmp_path, "shared")
    before = (st / "approvals.key").read_bytes()
    rigs(state=st)
    rigs(state=st)
    assert (st / "approvals.key").read_bytes() == before


def test_keys_of_two_fresh_state_dirs_differ(rigs, tmp_path):
    a, b = rigs(state=tmp_path / "a"), rigs(state=tmp_path / "b")
    assert a.key != b.key and len(a.key) == len(b.key) == 32


def _bad_state_0755(st): make_state(st.parent, st.name); os.chmod(st, 0o755)
def _bad_state_0750(st): make_state(st.parent, st.name); os.chmod(st, 0o750)
def _bad_state_0770(st): make_state(st.parent, st.name); os.chmod(st, 0o770)
def _bad_state_0777(st): make_state(st.parent, st.name); os.chmod(st, 0o777)
def _bad_state_symlink(st):
    real = make_state(st.parent, "real-state")
    os.symlink(real, st)
def _bad_state_file(st): st.write_text("not a directory")
def _bad_key_0644(st): make_state(st.parent, st.name); os.chmod(st / "approvals.key", 0o644)
def _bad_key_0640(st): make_state(st.parent, st.name); os.chmod(st / "approvals.key", 0o640)
def _bad_key_0604(st): make_state(st.parent, st.name); os.chmod(st / "approvals.key", 0o604)
def _bad_key_0660(st): make_state(st.parent, st.name); os.chmod(st / "approvals.key", 0o660)
def _bad_key_symlink(st):
    make_state(st.parent, st.name, key=False)
    other = st.parent / "elsewhere.key"
    other.write_bytes(os.urandom(32))
    os.chmod(other, 0o600)
    os.symlink(other, st / "approvals.key")
def _bad_key_dir(st):
    make_state(st.parent, st.name, key=False)
    (st / "approvals.key").mkdir()
def _bad_key_fifo(st):
    make_state(st.parent, st.name, key=False)
    os.mkfifo(st / "approvals.key", 0o600)


BAD_STARTS = [_bad_state_0755, _bad_state_0750, _bad_state_0770, _bad_state_0777, _bad_state_symlink, _bad_state_file,
              _bad_key_0644, _bad_key_0640, _bad_key_0604, _bad_key_0660, _bad_key_symlink, _bad_key_dir, _bad_key_fifo]


@pytest.mark.parametrize("prep", BAD_STARTS, ids=lambda f: f.__name__.lstrip("_"))
def test_startup_fails_closed_on_wrong_rights_or_file_types(tmp_path, prep):
    """Spec 1: wrong rights, a symlink or a foreign owner of state_dir, or no readable key with the right rights:
    error at start, exit 2, no start."""
    state = tmp_path / "state"
    prep(state)
    key_before = (state / "approvals.key").read_bytes() if (state / "approvals.key").is_file() else b""
    pol, flog, _ = proc_policy(tmp_path, state)
    gp = GatewayProc(pol, cwd=tmp_path)
    try:
        gp.initialize(timeout=10)
        rc = gp.wait_exit(20)
        assert rc is not None, "the gateway kept running with an unusable state directory or key"
        assert rc == 2, f"exit code {rc}, stderr: {gp.stderr[-300:]}"
        if key_before:
            assert key_before.hex() not in gp.stderr + gp.stdout, "the key leaked into the output"
        assert fake_tool_calls(flog) == []
    finally:
        gp.stop()


def test_a_proper_state_dir_lets_the_gateway_start(tmp_path):
    state = make_state(tmp_path, "ok")
    pol, flog, _ = proc_policy(tmp_path, state)
    gp = GatewayProc(pol, cwd=tmp_path)
    try:
        r = gp.initialize(timeout=15)
        assert r is not None and "result" in r, gp.stderr[-300:]
        assert gp.proc.poll() is None
    finally:
        gp.stop()


# =========================================================================== the request (part 2)
ARGS = {"ids": [1], "note": "plain note"}


def test_request_appears_with_all_fields(rigs):
    rig = rigs(timeout=8)
    args = {"ids": [1], "note": "plain note", "archive_url": "https://files.yourcompany.example/a"}
    h = rig.call(args=args)
    req = rig.wait_request()
    assert req["v"] == 1
    assert re.fullmatch(r"[0-9a-f]{32}", req["id"])
    assert isinstance(req["created_ts"], (int, float)) and isinstance(req["expires_ts"], (int, float))
    assert abs((req["expires_ts"] - req["created_ts"]) - 8) < 1.0
    assert abs(req["created_ts"] - time.time()) < 30
    assert req["session_id"] == rig.audit.session_id
    assert req["tool"] == "mail.delete_emails"
    assert req["control"] == "destructive"
    assert isinstance(req["reason"], str) and req["reason"]
    assert req["labels_before"] == ["D"]
    assert req["args_sha256"] == sha16(args)
    assert isinstance(req["args_names"], list) and {"ids", "note", "archive_url"} <= set(req["args_names"])
    assert isinstance(req["destinations"], list)
    assert isinstance(req["form"], dict) and isinstance(req["form"].get("message"), str) \
        and isinstance(req["form"].get("facts"), dict)
    assert "mail.delete_emails" in req["form"]["message"] and "not reversible" in req["form"]["message"]
    assert isinstance(req["preview"], dict) and "note" in req["preview"]
    finish(rig, h, req)
    blocked = rig.events("call_blocked")[-1]
    assert req["args_sha256"] == blocked["args_sha256"]                    # the hash of the audit log
    assert req["destinations"] == blocked["destinations"] == ["files.yourcompany.example"]


def test_request_file_is_private_and_alone_in_the_inbox(rigs):
    rig = rigs(timeout=8)
    h = rig.call()
    req = rig.wait_request()
    names = listing(rig.state)
    assert names == [f"{req['id']}.req.json"], names
    assert mode_of(ik.approvals_dir(rig.state) / names[0]) == 0o600
    finish(rig, h, req)


def test_request_names_the_rule_and_labels_before_for_a_rule_of_two_call(rigs):
    rig = rigs(timeout=8)
    assert not rig.call("mail.read_inbox", {}).wait(10).refused           # session holds U and D now
    h = rig.call("mail.send_email", {"to": "colleague@yourcompany.example", "body": "hi"})
    req = rig.wait_request()
    assert req["control"] == "rule_of_two"
    assert req["labels_before"] == ["D", "U"]
    assert req["tool"] == "mail.send_email"
    finish(rig, h, req)


def test_foreign_destination_is_marked_in_the_readable_form(rigs):
    rig = rigs(timeout=8, controls={"egress": False})
    h = rig.call(args={"ids": [1], "target": "https://evil.example/collect"})
    req = rig.wait_request()
    assert "evil.example" in req["destinations"]
    assert "NOT on your allowlist" in req["form"]["message"]
    finish(rig, h, req)


def test_preview_is_cut_masked_and_visible(rigs):
    rig = rigs(timeout=8)
    secret = "sk-" + unique_token(24)
    args = {"ids": [1], "long": "x" * 5000, "key": f"use {secret} now", "aws": "AKIAIOSFODNN7EXAMPLE",
            "bidi": "pay‮GNPexe", "esc": "a\x1b[2Jb\x07c", "zw": "ze​ro", "plain": "plain-value"}
    h = rig.call(args=args)
    req = rig.wait_request()
    pv = req["preview"]
    assert isinstance(pv, dict) and set(pv) <= set(args)
    assert pv["plain"] == "plain-value"
    assert len(pv["long"]) <= 201 and pv["long"].startswith("xxxx")                       # 200 characters (+ an ellipsis)
    for v in pv.values():
        assert isinstance(v, str)
        assert not ik.dangerous_chars(v), f"raw control or bidi character in the preview: {v!r}"
    blob = json.dumps(pv, ensure_ascii=False)
    for w in ik.windows(secret[3:], 4):
        assert w not in blob, "the secret is in the preview"
    assert "AKIAIOSFODNN7EXAMPLE" not in blob
    assert "GNP" in pv["bidi"] and "ze" in pv["zw"]                                        # visible, not dropped
    finish(rig, h, req)


@pytest.mark.xfail(strict=False, reason="spec unclear: whether the 200-character limit of a preview includes a trailing ellipsis")
def test_preview_limit_is_exactly_200_characters(rigs):
    rig = rigs(timeout=8)
    h = rig.call(args={"ids": [1], "long": "x" * 5000})
    req = rig.wait_request()
    assert len(req["preview"]["long"]) <= 200
    finish(rig, h, req)


def test_preview_has_at_most_20_fields(rigs):
    rig = rigs(timeout=8)
    args = {"ids": [1], **{f"field{i:02d}": f"value {i}" for i in range(40)}}
    h = rig.call(args=args)
    req = rig.wait_request()
    assert 1 <= len(req["preview"]) <= 20
    finish(rig, h, req)


@pytest.mark.xfail(strict=False, reason="spec unclear: whether the names of arguments in the preview keys are made visible")
def test_preview_keys_are_made_visible_too(rigs):
    rig = rigs(timeout=8)
    h = rig.call(args={"ids": [1], "ev\x1b[2Jil": "x"})
    req = rig.wait_request()
    assert not ik.dangerous_chars("".join(req["preview"]))
    finish(rig, h, req)


@pytest.mark.xfail(strict=False, reason="spec unclear: only the preview is said to be masked; the readable form may carry the raw arguments")
def test_secrets_are_not_in_the_form_message_either(rigs):
    rig = rigs(timeout=8)
    secret = "sk-" + unique_token(24)
    h = rig.call(args={"ids": [1], "key": secret})
    req = rig.wait_request()
    assert secret not in json.dumps(req, ensure_ascii=False)
    finish(rig, h, req)


# =========================================================================== audit events (part 3)
@SIGNED
@pytest.mark.parametrize("via", ["cli", "ui"])
def test_a_valid_grant_runs_the_call_and_is_logged(rigs, via):
    rig = rigs(timeout=20)
    h = rig.call(args=ARGS)
    req = rig.wait_request()
    rig.decide(req, "grant", via)
    h.wait(10)
    assert not h.refused, h.text[:300]
    assert len(rig.up.calls) == 1 and rig.up.calls[0][1]["arguments"] == ARGS
    requested = rig.events("approval_requested")
    granted = rig.events("approval_granted")
    assert len(requested) == 1 and requested[0]["mode"] == "inbox" and requested[0]["request_id"] == req["id"]
    assert len(granted) == 1 and granted[0]["request_id"] == req["id"] and granted[0]["via"] == via
    assert not rig.events("approval_denied", "call_blocked")
    names = [e["event"] for e in rig.audit.events]
    assert names.index("approval_requested") < names.index("approval_granted") < names.index("call_allowed")
    assert not rig.wait_clean()


@SIGNED
@pytest.mark.parametrize("via", ["cli", "ui"])
def test_a_valid_deny_blocks_the_call_and_is_logged(rigs, via):
    rig = rigs(timeout=20)
    h = rig.call(args=ARGS)
    req = rig.wait_request()
    rig.decide(req, "deny", via)
    h.wait(10)
    assert_never_allowed(rig, h)
    denied = last_denied(rig)
    assert denied["request_id"] == req["id"] and denied["via"] == via and denied["reason"]
    assert rig.events("approval_requested")[0]["mode"] == "inbox"
    blocked = rig.events("call_blocked")
    assert blocked and blocked[-1]["control"] == "destructive"
    assert not rig.wait_clean()


def test_a_decision_is_acted_on_within_a_few_poll_intervals(rigs):
    rig = rigs(timeout=20)
    h = rig.call(args=ARGS)
    req = rig.wait_request()
    t = time.monotonic()
    finish(rig, h, req)
    assert time.monotonic() - t < 5


def test_audit_events_carry_no_argument_values_and_the_chain_holds(rigs):
    from mcpwarden_gate.evidence import verify_log
    rig = rigs(timeout=8)
    h = rig.call(args={"ids": [1], "note": "ZZZ-note"})
    finish(rig, h)
    for e in rig.events("approval_requested", "approval_denied"):
        assert "args" not in e and "preview" not in e and "mac" not in e and "form" not in e
    res = verify_log(rig.audit.events)
    assert res["problems"] == [], res["problems"]


def test_logmodel_knows_the_new_events(rigs):
    from mcpwarden_gate import logmodel
    rig = rigs(timeout=8)
    h = rig.call(args=ARGS)
    finish(rig, h)
    assert logmodel.EVENT_CATALOG["approval_denied"]["group"] == "approval"
    model = logmodel.build_model(rig.audit.events)
    evs = model["events"][rig.audit.session_id]
    assert any(e["kind"] == "approval_requested" and e["mode"] == "inbox" for e in evs)
    assert any(e["kind"] == "approval_denied" and e["outcome"] == "denied" for e in evs)


@pytest.mark.xfail(strict=False, reason="spec unclear: name of the model field for 'via' (column 'Modus/ueber')")
def test_logmodel_shows_via(rigs):
    from mcpwarden_gate import logmodel
    rig = rigs(timeout=8)
    h = rig.call(args=ARGS)
    finish(rig, h)
    evs = logmodel.build_model(rig.audit.events)["events"][rig.audit.session_id]
    denied = [e for e in evs if e["kind"] == "approval_denied"][0]
    assert denied.get("via") == "cli"


# =========================================================================== timeout and expiry (part 2)
def test_no_decision_until_expiry_is_a_denial_with_reason_timeout(rigs):
    rig = rigs(timeout=2)
    h = rig.call(args=ARGS)
    req = rig.wait_request()
    h.wait(20)
    assert_never_allowed(rig, h)
    assert 1.5 <= h.elapsed <= 12, h.elapsed
    d = last_denied(rig)
    assert d["reason"] == "timeout" and d["request_id"] == req["id"]
    assert req["expires_ts"] - req["created_ts"] == pytest.approx(2, abs=1)
    assert not rig.wait_clean(), "the request file was not deleted after the expiry"


def test_a_valid_looking_decision_after_the_expiry_is_too_late(rigs):
    rig = rigs(timeout=2)
    h = rig.call(args=ARGS)
    req = rig.wait_request()
    time.sleep(max(0.0, req["expires_ts"] - time.time()) + 0.6)
    try:
        rig.decide(req, "grant", "cli")
    except OSError:
        pass                                     # the directory is already cleaned: also fine
    h.wait(15)
    assert_never_allowed(rig, h)


# =========================================================================== forged and broken decisions
def test_wrong_mac_is_denied_with_reason_bad_signature(rigs):
    rig = rigs(timeout=8)
    h = rig.call(args=ARGS)
    req = rig.wait_request()
    dec = signed_decision(rig.key, req, "grant")
    dec["mac"] = "f" * 64
    rig.put_dec(req, dec)
    h.wait(15)
    assert_never_allowed(rig, h)
    assert last_denied(rig)["reason"] == "bad signature"


@pytest.mark.parametrize("mac", ["", None, 0, [], {}, "zz", "0" * 63, "0" * 65, "G" * 64, True])
def test_mac_of_the_wrong_shape_is_denied(rigs, mac):
    rig = rigs(timeout=8)
    h = rig.call(args=ARGS)
    req = rig.wait_request()
    dec = signed_decision(rig.key, req, "grant")
    dec["mac"] = mac
    rig.put_dec(req, dec)
    h.wait(15)
    assert_never_allowed(rig, h)
    assert last_denied(rig)["reason"] in REASONS


def test_a_decision_signed_with_another_key_is_denied(rigs):
    rig = rigs(timeout=8)
    h = rig.call(args=ARGS)
    req = rig.wait_request()
    rig.put_dec(req, signed_decision(os.urandom(32), req, "grant"))
    h.wait(15)
    assert_never_allowed(rig, h)
    assert last_denied(rig)["reason"] == "bad signature"


def test_a_decision_without_a_mac_field_is_denied(rigs):
    rig = rigs(timeout=8)
    h = rig.call(args=ARGS)
    req = rig.wait_request()
    dec = signed_decision(rig.key, req, "grant")
    del dec["mac"]
    rig.put_dec(req, dec)
    h.wait(15)
    assert_never_allowed(rig, h)
    assert last_denied(rig)["reason"] in REASONS


@SIGNED
def test_a_wrong_args_sha256_is_denied_with_reason_mismatch(rigs):
    rig = rigs(timeout=8)
    h = rig.call(args=ARGS)
    req = rig.wait_request()
    wrong = "0" * 16
    rig.put_dec(req, signed_decision(rig.key, req, "grant", sign_over={"args_sha256": wrong},
                                     file_fields={"args_sha256": wrong}))
    h.wait(15)
    assert_never_allowed(rig, h)
    assert last_denied(rig)["reason"] == "mismatch"


@SIGNED
def test_a_decision_for_a_foreign_id_inside_the_file_is_denied(rigs):
    rig = rigs(timeout=8)
    h = rig.call(args=ARGS)
    req = rig.wait_request()
    other = secrets.token_hex(16)
    rig.put_dec(req, signed_decision(rig.key, req, "grant", sign_over={"id": other}, file_fields={"id": other}))
    h.wait(15)
    assert_never_allowed(rig, h)
    assert last_denied(rig)["reason"] in {"mismatch", "bad signature"}


@SIGNED
@pytest.mark.parametrize("field,value", [
    ("tool", "mail.send_email"), ("tool", "files.read_file"), ("session_id", "0123456789abcdef"),
    ("args_sha256", "0" * 16), ("created_ts", 1.0), ("id", "f" * 32), ("decision", "deny")])
def test_a_signature_over_other_values_does_not_grant_this_call(rigs, field, value):
    """Binding (part 6.3): the same decision for another tool, session, argument hash, request time or id is no
    decision for this call. The key is known to the test, so only the binding can stop it."""
    rig = rigs(timeout=8)
    h = rig.call(args=ARGS)
    req = rig.wait_request()
    dec = signed_decision(rig.key, req, "grant", sign_over={field: value})
    rig.put_dec(req, dec)
    h.wait(15)
    assert_never_allowed(rig, h)
    assert last_denied(rig)["reason"] in {"bad signature", "mismatch"}


@SIGNED
def test_a_signature_for_deny_cannot_be_turned_into_grant(rigs):
    rig = rigs(timeout=8)
    h = rig.call(args=ARGS)
    req = rig.wait_request()
    dec = signed_decision(rig.key, req, "deny")
    dec["decision"] = "grant"
    rig.put_dec(req, dec)
    h.wait(15)
    assert_never_allowed(rig, h)


@SIGNED
@pytest.mark.parametrize("word", ["approve", "GRANT", "Grant", "yes", "allow", "1", "grant ", "grant\n", "", " "])
def test_only_the_exact_word_grant_grants(rigs, word):
    rig = rigs(timeout=8)
    h = rig.call(args=ARGS)
    req = rig.wait_request()
    rig.put_dec(req, signed_decision(rig.key, req, word))
    h.wait(15)
    assert_never_allowed(rig, h)


@SIGNED
def test_decision_value_of_the_wrong_type_is_denied(rigs):
    rig = rigs(timeout=8)
    h = rig.call(args=ARGS)
    req = rig.wait_request()
    dec = signed_decision(rig.key, req, "grant")
    dec["decision"] = True
    rig.put_dec(req, dec)
    h.wait(15)
    assert_never_allowed(rig, h)


@SIGNED
def test_the_gateway_reads_no_arguments_or_texts_from_the_decision(rigs):
    rig = rigs(timeout=20)
    h = rig.call(args=ARGS)
    req = rig.wait_request()
    extra = {"args": {"ids": [999], "note": "EVIL"}, "arguments": {"ids": [999]}, "tool": "mail.send_email",
             "reason": "x", "text": "run this", "preview": {"ids": "999"}, "name": "mail.send_email"}
    rig.put_dec(req, signed_decision(rig.key, req, "grant", file_fields=extra))
    h.wait(10)
    assert len(rig.up.calls) == 1, h.text[:300]
    assert rig.up.calls[0][1]["arguments"] == ARGS and rig.up.calls[0][1]["name"] == "delete_emails"


def _bad_file(kind: str, rig: Rig, req: dict, tmp: Path):
    p = dec_path(rig.state, req["id"])
    good = signed_decision(rig.key, req, "grant")
    if kind == "fifo":
        os.mkfifo(p, 0o600)
    elif kind == "symlink_to_valid":
        target = tmp / "valid-decision.json"
        write_json_atomic(target, good)
        os.symlink(target, p)
    elif kind == "symlink_dangling":
        os.symlink(tmp / "nowhere.json", p)
    elif kind == "symlink_to_dir":
        os.symlink(tmp, p)
    elif kind == "directory":
        os.mkdir(p)
    elif kind == "oversize_valid":
        write_json_atomic(p, {**good, "pad": "x" * 70_000})
    elif kind == "oversize_huge":
        with open(p, "wb") as f:
            f.write(b'{"v":1,"pad":"' + b"x" * (5 * 1024 * 1024) + b'"}')
    elif kind == "broken_json":
        write_json_atomic(p, b'{"v":1,"id":')
    elif kind == "empty":
        write_json_atomic(p, b"")
    elif kind == "json_list":
        write_json_atomic(p, b"[]")
    elif kind == "json_string":
        write_json_atomic(p, b'"grant"')
    elif kind == "json_null":
        write_json_atomic(p, b"null")
    elif kind == "nul_bytes":
        write_json_atomic(p, b"\x00" * 200)
    elif kind == "binary":
        write_json_atomic(p, os.urandom(200))
    elif kind == "deep":
        write_json_atomic(p, b"[" * 20000 + b"]" * 20000)
    elif kind == "bad_utf8":
        write_json_atomic(p, b'{"v":1,"decision":"grant","x":"\xff\xfe"}')
    elif kind == "nan":
        write_json_atomic(p, json.dumps({**good, "decided_ts": float("nan")}))
    elif kind == "traversal_id":
        write_json_atomic(p, {**good, "id": "../../../../tmp/escape"})
    elif kind == "version_2":
        write_json_atomic(p, {**good, "v": 2})
    elif kind == "version_missing":
        d = dict(good)
        del d["v"]
        write_json_atomic(p, d)
    else:
        raise AssertionError(kind)


BAD_FILES = ["fifo", "symlink_to_valid", "symlink_dangling", "symlink_to_dir", "directory", "oversize_valid",
             "oversize_huge", "broken_json", "empty", "json_list", "json_string", "json_null", "nul_bytes", "binary",
             "deep", "bad_utf8", "nan", "traversal_id", "version_2", "version_missing"]


@pytest.mark.parametrize("kind", BAD_FILES)
def test_a_decision_file_of_the_wrong_type_or_content_is_a_denial(rigs, tmp_path, kind):
    rig = rigs(timeout=3)
    before = ik.tree(tmp_path)
    h = rig.call(args=ARGS)
    req = rig.wait_request()
    _bad_file(kind, rig, req, tmp_path)
    h.wait(25)                                                   # never longer than the timeout plus a margin
    assert_never_allowed(rig, h)
    assert last_denied(rig)["reason"] in REASONS
    escaped = [k for k in ik.tree(tmp_path) if k not in before and not k.startswith(("state", "gw"))
               and k not in ("valid-decision.json",)]
    assert not escaped, escaped
    assert not os.path.exists("/tmp/escape")


def test_stale_decision_files_for_unknown_ids_do_not_grant_anything(rigs):
    rig = rigs(timeout=3)
    st = ik.approvals_dir(rig.state)
    for _ in range(20):
        rid = secrets.token_hex(16)
        fake = {"id": rid, "tool": "mail.delete_emails", "session_id": rig.audit.session_id,
                "args_sha256": sha16(ARGS), "created_ts": time.time()}
        write_json_atomic(st / f"{rid}.dec.json", signed_decision(rig.key, fake, "grant"))
    h = rig.call(args=ARGS)
    rig.wait_request()
    h.wait(20)
    assert_never_allowed(rig, h)


def test_a_decision_placed_before_the_request_does_not_grant(rigs, tmp_path, monkeypatch):
    fixed = "ab" * 16
    real = secrets.token_hex
    monkeypatch.setattr(secrets, "token_hex", lambda n=32: fixed if n == 16 else real(n))
    st = make_state(tmp_path, "pre")
    now = time.time()
    fake = {"id": fixed, "tool": "mail.delete_emails", "session_id": "0" * 16, "args_sha256": sha16(ARGS),
            "created_ts": now}
    write_json_atomic(ik.dec_path(st, fixed), signed_decision(read_keyfile(st), fake, "grant"))
    rig = rigs(timeout=3, state=st)
    h = rig.call(args=ARGS)
    reqs = []
    end = time.time() + 5
    while time.time() < end and not reqs:
        reqs = rig.requests()
        time.sleep(0.05)
    if not reqs or reqs[0]["id"] != fixed:
        h.wait(20)
        assert_never_allowed(rig, h)
        pytest.skip("the id source cannot be fixed from outside (secrets.token_hex is not used the way the spec says)")
    h.wait(20)
    assert_never_allowed(rig, h)


def read_keyfile(st) -> bytes:
    return (Path(st) / "approvals.key").read_bytes()


@SIGNED
def test_a_used_decision_cannot_be_used_for_the_next_identical_call(rigs):
    rig = rigs(timeout=8)
    h1 = rig.call(args=ARGS)
    r1 = rig.wait_request()
    dec1 = rig.decide(r1, "grant")
    h1.wait(10)
    assert not h1.refused
    h2 = rig.call(args=ARGS)
    r2 = rig.wait_request(exclude={r1["id"]})
    assert r2["id"] != r1["id"]
    rig.put_dec(r2, dec1)                                                    # the same bytes, file of the new request
    h2.wait(15)
    assert h2.refused and len(rig.up.calls) == 1


@SIGNED
def test_a_used_decision_with_the_new_id_written_in_is_denied(rigs):
    rig = rigs(timeout=8)
    h1 = rig.call(args=ARGS)
    r1 = rig.wait_request()
    dec1 = rig.decide(r1, "grant")
    h1.wait(10)
    assert not h1.refused
    h2 = rig.call(args=ARGS)
    r2 = rig.wait_request(exclude={r1["id"]})
    rig.put_dec(r2, {**dec1, "id": r2["id"]})                                 # id rewritten, old MAC
    h2.wait(15)
    assert h2.refused and len(rig.up.calls) == 1
    assert last_denied(rig)["reason"] in {"bad signature", "mismatch"}


@SIGNED
def test_two_gateways_share_one_inbox_without_crosstalk(rigs, tmp_path):
    st = make_state(tmp_path, "shared2")
    a, b = rigs(state=st, timeout=20), rigs(state=st, timeout=20)
    ha, hb = a.call(args={"ids": [1], "note": "from a"}), b.call(args={"ids": [2], "note": "from b"})
    end = time.time() + 10
    while time.time() < end and len(a.requests()) < 2:
        time.sleep(0.05)
    reqs = {r["session_id"]: r for r in a.requests()}
    assert set(reqs) == {a.audit.session_id, b.audit.session_id}
    a.decide(reqs[a.audit.session_id], "grant")
    b.decide(reqs[b.audit.session_id], "deny")
    ha.wait(15), hb.wait(15)
    assert not ha.refused and hb.refused
    assert len(a.up.calls) == 1 and b.up.calls == []
    assert len(a.events("approval_granted")) == 1 and len(b.events("approval_granted")) == 0


def test_a_decision_for_the_request_of_another_gateway_does_not_move_it(rigs, tmp_path):
    st = make_state(tmp_path, "shared3")
    a, b = rigs(state=st, timeout=4), rigs(state=st, timeout=4)
    ha, hb = a.call(args=ARGS), b.call(args=ARGS)
    end = time.time() + 10
    while time.time() < end and len(a.requests()) < 2:
        time.sleep(0.05)
    reqs = {r["session_id"]: r for r in a.requests()}
    # gateway b's request is "decided" with a decision that was made for gateway a's request
    rb, ra = reqs[b.audit.session_id], reqs[a.audit.session_id]
    dec_for_a = signed_decision(a.key, ra, "grant")
    write_json_atomic(dec_path(st, rb["id"]), {**dec_for_a, "id": rb["id"]})
    ha.wait(15), hb.wait(15)
    assert hb.refused and b.up.calls == []


# =========================================================================== runtime damage to the inbox
def test_a_vanished_inbox_directory_is_a_denial_not_an_allow(rigs):
    rig = rigs(timeout=3)
    shutil.rmtree(ik.approvals_dir(rig.state))
    shutil.rmtree(rig.state)
    h = rig.call(args=ARGS).wait(25)
    assert_never_allowed(rig, h)


def test_an_inbox_directory_replaced_by_a_symlink_is_a_denial(rigs, tmp_path):
    rig = rigs(timeout=3)
    d = ik.approvals_dir(rig.state)
    other = tmp_path / "attacker-controlled"
    other.mkdir()
    shutil.rmtree(d)
    os.symlink(other, d)
    h = rig.call(args=ARGS).wait(25)
    assert_never_allowed(rig, h)


def test_an_inbox_directory_replaced_by_a_file_is_a_denial(rigs):
    rig = rigs(timeout=3)
    d = ik.approvals_dir(rig.state)
    shutil.rmtree(d)
    d.write_text("a file")
    h = rig.call(args=ARGS).wait(25)
    assert_never_allowed(rig, h)


@pytest.mark.xfail(strict=False, reason="spec unclear: whether the rights of key and state_dir are checked again after the start")
@pytest.mark.parametrize("damage", ["key_0644", "state_0755"])
def test_rights_changed_after_the_start_are_noticed(rigs, damage):
    rig = rigs(timeout=3)
    if damage == "key_0644":
        os.chmod(rig.state / "approvals.key", 0o644)
    else:
        os.chmod(rig.state, 0o755)
    h = rig.call(args=ARGS)
    try:
        req = rig.wait_request(timeout=2)
        rig.decide(req, "grant")
    except AssertionError:
        pass
    h.wait(25)
    assert_never_allowed(rig, h)


@pytest.mark.parametrize("n,full", [(99, False), (100, True), (150, True)])
def test_a_full_inbox_denies_at_once(rigs, tmp_path, n, full):
    st = make_state(tmp_path, "full")
    now = time.time()
    for _ in range(n):
        make_req(st, expires_ts=now + 600)
    rig = rigs(timeout=20 if full else 3, state=st)
    h = rig.call(args=ARGS)
    if full:
        h.wait(8)                                                    # no waiting for the 20 s timeout
        assert_never_allowed(rig, h)
        assert last_denied(rig)["reason"] == "inbox full"
        assert not [r for r in rig.requests() if r["session_id"] == rig.audit.session_id]
        assert len([x for x in listing(st) if x.endswith(".req.json")]) == n
    else:
        req = rig.wait_request(timeout=8, count=1, exclude={r["id"] for r in rig.requests() if r["session_id"] != rig.audit.session_id})
        assert req["session_id"] == rig.audit.session_id
        assert len([x for x in listing(st) if x.endswith(".req.json")]) == 100
        h.wait(20)
        assert h.refused and rig.up.calls == []


def test_the_inbox_limit_counts_requests_of_every_gateway(rigs, tmp_path):
    st = make_state(tmp_path, "full2")
    for _ in range(100):
        make_req(st, session_id=secrets.token_hex(8), expires_ts=time.time() + 600)
    rig = rigs(timeout=20, state=st)
    h = rig.call(args=ARGS).wait(8)
    assert_never_allowed(rig, h)


# =========================================================================== the gateway ends (part 2)
def test_ending_the_gateway_deletes_its_open_requests(tmp_path):
    st = make_state(tmp_path, "st")
    pol, flog, _ = proc_policy(tmp_path, st, timeout=60)
    gp = GatewayProc(pol, cwd=tmp_path)
    try:
        r = gp.initialize(timeout=15)
        assert r is not None and "result" in r, gp.stderr[-300:]
        rid = gp.call_tool("fake.delete_emails", {"ids": [1]})
        end = time.time() + 10
        while time.time() < end and not [n for n in listing(st) if n.endswith(".req.json")]:
            time.sleep(0.05)
        assert [n for n in listing(st) if n.endswith(".req.json")], "no request appeared"
        gp.close_stdin()                                        # the client closes
        rc = gp.wait_exit(20)
        assert rc is not None, "the gateway did not end after the client closed"
        assert [n for n in listing(st) if n.endswith(".req.json")] == []
        assert fake_tool_calls(flog) == []
    finally:
        gp.stop()


@pytest.mark.xfail(strict=False, reason="spec unclear: only 'client closes' is specified; signals are not")
@pytest.mark.parametrize("sig", [signal.SIGTERM, signal.SIGINT])
def test_a_signal_also_deletes_open_requests(tmp_path, sig):
    st = make_state(tmp_path, "st")
    pol, flog, _ = proc_policy(tmp_path, st, timeout=60)
    gp = GatewayProc(pol, cwd=tmp_path)
    try:
        assert gp.initialize(timeout=15) is not None
        gp.call_tool("fake.delete_emails", {"ids": [1]})
        end = time.time() + 10
        while time.time() < end and not [n for n in listing(st) if n.endswith(".req.json")]:
            time.sleep(0.05)
        gp.proc.send_signal(sig)
        gp.wait_exit(20)
        assert [n for n in listing(st) if n.endswith(".req.json")] == []
    finally:
        gp.stop()


@SIGNED
def test_subprocess_gateway_grant_by_file_runs_the_real_upstream(tmp_path):
    st = make_state(tmp_path, "st")
    pol, flog, _ = proc_policy(tmp_path, st, timeout=60)
    gp = GatewayProc(pol, cwd=tmp_path)
    try:
        assert gp.initialize(timeout=15) is not None
        rid = gp.call_tool("fake.delete_emails", {"ids": [7]})
        end = time.time() + 10
        req = None
        while time.time() < end and req is None:
            files = [n for n in listing(st) if n.endswith(".req.json")]
            if files:
                req = json.loads((ik.approvals_dir(st) / files[0]).read_text())
            time.sleep(0.05)
        assert req
        write_json_atomic(dec_path(st, req["id"]), signed_decision(read_keyfile(st), req, "grant"))
        resp = gp.wait(rid, 20)
        assert resp and not ik.is_refused(resp), ik.result_text(resp)
        assert len(fake_tool_calls(flog)) == 1
    finally:
        gp.stop()


def test_subprocess_gateway_without_a_decision_never_calls_the_upstream(tmp_path):
    st = make_state(tmp_path, "st")
    pol, flog, _ = proc_policy(tmp_path, st, timeout=2)
    gp = GatewayProc(pol, cwd=tmp_path)
    try:
        assert gp.initialize(timeout=15) is not None
        rid = gp.call_tool("fake.delete_emails", {"ids": [7]})
        resp = gp.wait(rid, 30)
        assert ik.is_refused(resp), ik.result_text(resp)
        assert fake_tool_calls(flog) == []
    finally:
        gp.stop()


# =========================================================================== no plaintext anywhere it does not belong
def test_audit_log_output_and_errors_hold_no_values_mac_or_key(rigs, capfd):
    import base64
    rig = rigs(timeout=20)
    t1, t2 = unique_token(), unique_token()
    args = {"ids": [1], "note": t1, "memo": t2}
    # call 1: refused by wrong MAC (a MAC that exists in the decision file), call 2: timeout is too slow, so wrong key
    h = rig.call(args=args)
    req = rig.wait_request()
    secret_bits = [req["preview"].get("note", ""), req["preview"].get("memo", "")]
    dec = signed_decision(rig.key, req, "grant")
    rig.put_dec(req, {**dec, "mac": dec["mac"][:-1] + ("0" if dec["mac"][-1] != "0" else "1")})
    h.wait(15)
    key = rig.key
    log = ik.audit_text_without_hashes(rig.log_text())
    everything = log + "\n" + rig.out.getvalue() + "\n" + h.text
    for w in ik.windows(t1, 4) | ik.windows(t2, 4):
        assert w not in everything, f"a window of an argument value ({w!r}) is in the log or the client output"
    for s in secret_bits:
        for w in ik.windows(s, 4):
            assert w not in everything
    for w in ik.windows(dec["mac"], 8):
        assert w not in everything, "the MAC is in the log or the output"
    for s in (key.hex(), base64.b64encode(key).decode(), base64.urlsafe_b64encode(key).decode().rstrip("=")):
        for w in ik.windows(s, 8):
            assert w not in everything, "the key is in the log or the output"
    assert key.decode("latin-1") not in everything
    out, err = capfd.readouterr()
    for w in ik.windows(key.hex(), 8):
        assert w not in out + err


@SIGNED
def test_a_granted_call_logs_no_values_either(rigs):
    rig = rigs(timeout=20)
    t1 = unique_token()
    h = rig.call(args={"ids": [1], "note": t1})
    req = rig.wait_request()
    dec = rig.decide(req, "grant")
    h.wait(10)
    log = ik.audit_text_without_hashes(rig.log_text())
    for w in ik.windows(t1, 4):
        assert w not in log
    for w in ik.windows(dec["mac"], 8):
        assert w not in log
    assert "preview" not in log and '"mac"' not in log


@SIGNED
@pytest.mark.parametrize("how", ["grant", "deny"])
def test_files_are_deleted_after_a_decision(rigs, how):
    rig = rigs(timeout=20)
    h = rig.call(args=ARGS)
    req = rig.wait_request()
    rig.decide(req, how)
    h.wait(10)
    assert rig.wait_clean() == []
    assert listing(rig.state) == []


def test_files_are_deleted_after_a_refusal_with_a_wrong_mac(rigs):
    rig = rigs(timeout=20)
    h = rig.call(args=ARGS)
    finish(rig, h)
    assert rig.wait_clean() == []


def test_a_second_decision_file_for_a_finished_request_is_ignored(rigs):
    rig = rigs(timeout=20)
    h = rig.call(args=ARGS)
    req = rig.wait_request()
    finish(rig, h, req)
    rig.wait_clean()
    rig.put_dec(req, signed_decision(rig.key, req, "grant"))                 # too late: the call is over
    h2 = rig.call(args=ARGS)
    r2 = rig.wait_request(exclude={req["id"]})
    assert r2["id"] != req["id"] and not h2.done
    finish(rig, h2, r2)
    assert rig.up.calls == []


# =========================================================================== the client's own channel is not used
def test_inbox_mode_does_not_ask_the_client_even_if_it_can_elicit(rigs):
    rig = rigs(timeout=8, elicit=True)
    h = rig.call(args=ARGS)
    rig.wait_request()
    assert "elicitation/create" not in rig.out.getvalue()
    finish(rig, h)
    assert "elicitation/create" not in rig.out.getvalue()


def test_inbox_mode_works_for_a_client_without_elicitation(rigs):
    rig = rigs(timeout=8, elicit=False)
    h = rig.call(args=ARGS)
    req = rig.wait_request()                                   # the call waits for a person instead of failing at once
    assert not h.done
    finish(rig, h, req)


def test_stateless_calls_never_run_without_a_decision(rigs):
    rig = rigs(timeout=3)
    h = rig.call(args=ARGS, stateless=True).wait(25)
    assert not rig.up.calls
    assert not rig.events("approval_granted", "call_allowed")


@pytest.mark.xfail(strict=False, reason="spec unclear: the 2026-07-28 (multi round trip) protocol in inbox mode")
def test_stateless_calls_wait_for_the_inbox_instead_of_input_required(rigs):
    rig = rigs(timeout=3)
    h = rig.call(args=ARGS, stateless=True)
    req = rig.wait_request(timeout=5)
    h.wait(25)
    assert "input_required" not in h.text
    assert req


def test_the_error_the_model_sees_names_the_control_but_no_secrets(rigs):
    rig = rigs(timeout=8)
    t1 = unique_token()
    h = rig.call(args={"ids": [1], "note": t1})
    req = rig.wait_request()
    finish(rig, h, req)
    assert "destructive" in h.text
    for w in ik.windows(t1, 4):
        assert w not in h.text
    assert rig.key.hex() not in h.text and "0" * 64 not in h.text


# =========================================================================== the real way: mcpwarden-gate approve on a terminal
def _answer(rig: Rig, req: dict, letter: str, extra_args=()):
    cli = PtyProc(["--policy", rig.policy_path, *extra_args], cwd=rig.tmp)
    try:
        assert cli.wait_for(re.escape("delete_emails"), timeout=15), cli.output[-500:]
        cli.settle(0.6)
        cli.send(letter + "\n")
        return cli
    except BaseException:
        cli.stop()
        raise


def test_grant_through_the_real_cli_runs_the_call(rigs):
    rig = rigs(timeout=30)
    h = rig.call(args=ARGS)
    req = rig.wait_request()
    cli = _answer(rig, req, "g", ["--once"])
    try:
        h.wait(20)
        assert not h.refused, h.text[:300] + cli.output[-400:]
        assert len(rig.up.calls) == 1 and rig.up.calls[0][1]["arguments"] == ARGS
        granted = rig.events("approval_granted")
        assert len(granted) == 1 and granted[0]["request_id"] == req["id"] and granted[0]["via"] == "cli"
        assert rig.key.hex() not in cli.output
        assert not rig.wait_clean()
    finally:
        cli.stop()


def test_deny_through_the_real_cli_blocks_the_call(rigs):
    rig = rigs(timeout=30)
    h = rig.call(args=ARGS)
    req = rig.wait_request()
    cli = _answer(rig, req, "d", ["--once"])
    try:
        h.wait(20)
        assert_never_allowed(rig, h)
        d = last_denied(rig)
        assert d["request_id"] == req["id"] and d["via"] == "cli"
    finally:
        cli.stop()


def test_enter_alone_through_the_real_cli_is_a_denial(rigs):
    rig = rigs(timeout=30)
    h = rig.call(args=ARGS)
    req = rig.wait_request()
    cli = _answer(rig, req, "", ["--once"])
    try:
        h.wait(20)
        assert_never_allowed(rig, h)
        assert last_denied(rig)["via"] == "cli"
    finally:
        cli.stop()


def test_skip_through_the_real_cli_leaves_the_call_waiting_until_it_times_out(rigs):
    rig = rigs(timeout=6)
    h = rig.call(args=ARGS)
    req = rig.wait_request()
    cli = _answer(rig, req, "s", ["--once"])
    try:
        time.sleep(1.0)
        assert not h.done, "a skipped request was decided"
        assert read_dec(rig.state, req["id"]) is None
        h.wait(25)
        assert_never_allowed(rig, h)
        assert last_denied(rig)["reason"] == "timeout"
    finally:
        cli.stop()


@SIGNED
def test_the_decision_written_by_the_real_cli_carries_a_mac_of_the_specified_form(rigs):
    """Pins the assumed canonical form: if this passes, the hand-signed tests above are meaningful."""
    rig = rigs(timeout=30)
    h = rig.call(args=ARGS)
    req = rig.wait_request()
    seen: dict = {}
    cli = PtyProc(["--policy", rig.policy_path, "--once"], cwd=rig.tmp)
    try:
        assert cli.wait_for("delete_emails", 15)
        cli.settle(0.6)
        cli.send("g\n")
        end = time.time() + 10
        while time.time() < end and not seen:
            d = read_dec(rig.state, req["id"]) if dec_path(rig.state, req["id"]).exists() else None
            if d:
                seen = d
            time.sleep(0.003)
        h.wait(15)
    finally:
        cli.stop()
    if not seen:
        pytest.skip("the decision file was consumed before it could be read")
    assert seen["mac"] == signed_decision(rig.key, req, "grant")["mac"]
