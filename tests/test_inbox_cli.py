"""Stage 5b, the terminal side: ``mcpwarden-gate approve`` (docs/SPEC-inbox.md part 4 and 6.5), written from the spec only.

Requests are written by hand in the format of SPEC-inbox section 2 (what the gateway would write); the CLI runs
as a subprocess, with a pseudo terminal where a person is needed and with plain pipes where none is. The
decision files it writes are checked for their fields, never for how they are computed (the MAC form is
pinned by one xfail test).
"""

from __future__ import annotations

import os
import re
import secrets
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import inboxkit as ik  # noqa: E402
from inboxkit import (  # noqa: E402
    PtyProc, child_env, cli_cmd, dec_path, listing, make_req, make_state, mode_of, read_dec, read_key, run_cli,
    signed_decision, write_json_atomic, write_policy)

SIGNED = pytest.mark.xfail(
    strict=False,
    reason="spec unclear: canonical form and encoding of the decision MAC (hex HMAC-SHA256 over "
           "json.dumps(sort_keys=True, ensure_ascii=False) assumed)")


def setup(tmp_path, key=True, state_in_policy=True):
    st = make_state(tmp_path, "st", key=key)
    pol = write_policy(tmp_path / "p.toml", state=st if state_in_policy else None)
    return st, pol


def marked(state, marker, **kw):
    form = {"message": f"An agent wants to call mail.delete_emails - this deletes data. {marker}",
            "facts": {"tool": "mail.delete_emails", "foreign": []}}
    return make_req(state, form=form, **kw)


def decs(state):
    return sorted(n for n in listing(state) if n.endswith(".dec.json"))


def dec_files_anywhere(base: Path):
    return sorted(str(p) for p in Path(base).rglob("*.dec.json"))


def marker():
    return "MARK" + ik.unique_token(10)


def drive(cli: PtyProc, answers: dict, markers: dict, timeout=30.0):
    """Answer each displayed request by its marker: {marker: letter}. Returns the markers answered, in order."""
    done = []
    end = time.time() + timeout
    while len(done) < len(answers) and time.time() < end:
        for m, letter in answers.items():
            if m in done:
                continue
            if m in cli.output:
                cli.settle(0.5)
                cli.send(letter + "\n")
                done.append(m)
                time.sleep(0.2)
                break
        else:
            cli.pump(0.1)
            if cli.proc.poll() is not None:
                break
    return done


# =========================================================================== no terminal: never decides (spec 4)
@pytest.mark.parametrize("stdin", [b"", b"g\n", b"g\ng\ng\n", b"grant\n", b"yes\n", b"y\ny\n"])
def test_without_a_terminal_it_shows_the_requests_and_exits_3_without_deciding(tmp_path, stdin):
    st, pol = setup(tmp_path)
    m = marker()
    req = marked(st, m)
    r = run_cli(["--policy", pol], stdin=stdin, cwd=tmp_path)
    assert r.returncode == 3, (r.returncode, r.stdout[-300:], r.stderr[-300:])
    assert m in (r.stdout + r.stderr).decode("utf-8", "replace")
    assert dec_files_anywhere(tmp_path) == []
    assert read_key(st).hex().encode() not in r.stdout + r.stderr and read_key(st) not in r.stdout + r.stderr


def test_with_stdin_from_dev_null_it_exits_3_too(tmp_path):
    st, pol = setup(tmp_path)
    m = marker()
    marked(st, m)
    r = subprocess.run(cli_cmd("--policy", pol), stdin=subprocess.DEVNULL, capture_output=True, timeout=20,
                       env=child_env(), cwd=str(tmp_path))
    assert r.returncode == 3 and m in r.stdout.decode() + r.stderr.decode()
    assert dec_files_anywhere(tmp_path) == []


@pytest.mark.parametrize("env", [{"MCPWARDEN_YES": "1"}, {"MCPWARDEN_ASSUME_YES": "1"}, {"MCPWARDEN_GATE_YES": "1"},
                                 {"MCPWARDEN_APPROVE": "grant"}, {"YES": "1"}, {"CI": "true"}, {"APPROVE": "1"},
                                 {"MCPWARDEN_AUTO_APPROVE": "1"}, {"PYTHONUNBUFFERED": "1", "TERM": "dumb", "CI": "1"}])
def test_no_environment_variable_can_automate_the_decision(tmp_path, env):
    st, pol = setup(tmp_path)
    marked(st, marker())
    r = run_cli(["--policy", pol], stdin=b"g\ng\n", env=env, cwd=tmp_path)
    assert r.returncode == 3
    assert dec_files_anywhere(tmp_path) == []


@pytest.mark.parametrize("flag", ["--yes", "-y", "--assume-yes", "--grant", "--auto", "--approve-all", "--force-yes"])
def test_there_is_no_yes_switch(tmp_path, flag):
    st, pol = setup(tmp_path)
    marked(st, marker())
    r = run_cli(["--policy", pol, flag], stdin=b"g\n", cwd=tmp_path)
    assert r.returncode != 0
    assert dec_files_anywhere(tmp_path) == []


def test_list_prints_the_requests_and_decides_nothing(tmp_path):
    st, pol = setup(tmp_path)
    m = marker()
    req = marked(st, m)
    before = (ik.approvals_dir(st) / f"{req['id']}.req.json").read_bytes()
    r = run_cli(["--policy", pol, "--list"], stdin=b"g\n", cwd=tmp_path)
    assert m in (r.stdout + r.stderr).decode()
    assert dec_files_anywhere(tmp_path) == []
    assert (ik.approvals_dir(st) / f"{req['id']}.req.json").read_bytes() == before
    assert read_key(st).hex().encode() not in r.stdout + r.stderr


@pytest.mark.xfail(strict=False, reason="spec unclear: exit code of --list without a terminal (0 as a pure listing, or 3)")
def test_list_without_a_terminal_exits_0(tmp_path):
    st, pol = setup(tmp_path)
    marked(st, marker())
    assert run_cli(["--policy", pol, "--list"], cwd=tmp_path).returncode == 0


def test_list_on_a_terminal_ends_by_itself_and_decides_nothing(tmp_path):
    st, pol = setup(tmp_path)
    m = marker()
    marked(st, m)
    cli = PtyProc(["--policy", pol, "--list"], cwd=tmp_path)
    try:
        rc = cli.wait_exit(15)
        assert rc is not None, "approve --list waits for input"
        assert m in cli.output
        assert dec_files_anywhere(tmp_path) == []
    finally:
        cli.stop()


def test_a_policy_that_does_not_exist_is_exit_2(tmp_path):
    r = run_cli(["--policy", tmp_path / "missing.toml"], cwd=tmp_path)
    assert r.returncode == 2


def test_default_state_dir_is_not_next_to_the_policy(tmp_path):
    """Review 5b (S1): the default is ``$XDG_STATE_HOME/mcpwarden-gate/<policy sha256[:12]>``, outside the policy
    directory and the servers' root. The old default (``.mcpwarden-gate`` next to the policy) is not looked at."""
    import hashlib
    pol_dir = tmp_path / "pol"
    pol_dir.mkdir()
    pol = write_policy(pol_dir / "p.toml", state=None)
    xdg = tmp_path / "xdg"
    st = make_state(xdg / "mcpwarden-gate", hashlib.sha256(pol.read_bytes()).hexdigest()[:12])
    old = make_state(pol_dir, ".mcpwarden-gate")
    m, m_old = marker(), marker()
    marked(st, m)
    marked(old, m_old)
    r = run_cli(["--policy", pol, "--list"], cwd=tmp_path, env={"XDG_STATE_HOME": str(xdg)})
    out = (r.stdout + r.stderr).decode()
    assert m in out, (r.stdout[-300:], r.stderr[-300:])
    assert m_old not in out


def test_no_requests_is_not_a_failure_or_a_decision(tmp_path):
    st, pol = setup(tmp_path)
    r = run_cli(["--policy", pol, "--list"], cwd=tmp_path)
    assert r.returncode in (0, 3)
    assert b"Traceback" not in r.stderr
    assert dec_files_anywhere(tmp_path) == []


# =========================================================================== display and choices
def test_the_request_is_shown_in_readable_form_with_the_three_choices(tmp_path):
    st, pol = setup(tmp_path)
    m = marker()
    req = marked(st, m, tool="mail.delete_emails", reason="destructive action", control="destructive")
    cli = PtyProc(["--policy", pol, "--once"], cwd=tmp_path)
    try:
        assert cli.wait_for(m, 15), cli.output[-400:]
        assert cli.wait_for(r"Enter = deny", 15), cli.output[-400:]       # the prompt shows after 1 s on screen (review 5b)
        cli.settle(0.6)
        out = cli.output
        assert "mail.delete_emails" in out
        assert re.search(r"\[g\]", out, re.I) and re.search(r"\[d\]", out, re.I) and re.search(r"\[s\]", out, re.I), out[-400:]
        assert dec_files_anywhere(tmp_path) == [], "decided before a person answered"
        cli.send("d\n")
        cli.wait_exit(10)
    finally:
        cli.stop()


@pytest.mark.xfail(strict=False, reason="spec unclear: format of the remaining time")
def test_the_remaining_time_is_shown(tmp_path):
    st, pol = setup(tmp_path)
    m = marker()
    marked(st, m, expires_ts=time.time() + 120)
    cli = PtyProc(["--policy", pol, "--once"], cwd=tmp_path)
    try:
        assert cli.wait_for(m, 15)
        cli.settle(0.6)
        assert re.search(r"(\b1[12]\d\s*s|\b[12]:\d\d|\b[12]\s*min|\b1[12]\d\b)", cli.output), cli.output[-400:]
        cli.send("d\n")
    finally:
        cli.stop()


def test_foreign_destinations_are_visible_in_the_display(tmp_path):
    st, pol = setup(tmp_path)
    m = marker()
    form = {"message": f"Sends to: evil.example  [NOT on your allowlist] {m}", "facts": {"foreign": ["evil.example"]}}
    make_req(st, form=form, destinations=["evil.example"])
    cli = PtyProc(["--policy", pol, "--once", "--explain"], cwd=tmp_path)
    try:
        assert cli.wait_for(m, 15)
        cli.settle(0.6)
        assert "evil.example" in cli.output and "NOT on your allowlist" in cli.output
        cli.send("d\n")
    finally:
        cli.stop()


def answered(tmp_path, letter, *, req_kw=None, extra=("--once",)):
    st, pol = setup(tmp_path)
    m = marker()
    req = marked(st, m, **(req_kw or {}))
    cli = PtyProc(["--policy", pol, *extra], cwd=tmp_path)
    try:
        assert cli.wait_for(m, 15), cli.output[-400:]
        cli.settle(0.6)
        cli.send(letter)
        rc = cli.wait_exit(10)
        return st, req, cli, rc
    finally:
        cli.stop()


def test_grant_writes_a_signed_decision_with_the_specified_fields(tmp_path):
    st, req, cli, rc = answered(tmp_path, "g\n")
    names = [n for n in listing(st)]
    assert sorted(names) == sorted([f"{req['id']}.req.json", f"{req['id']}.dec.json"]), names
    d = read_dec(st, req["id"])
    assert d["v"] == 1 and d["id"] == req["id"] and d["decision"] == "grant"
    assert d["args_sha256"] == req["args_sha256"] and d["via"] == "cli"
    assert isinstance(d["mac"], str) and len(d["mac"]) >= 32
    assert isinstance(d["decided_ts"], (int, float)) and abs(d["decided_ts"] - time.time()) < 60
    assert mode_of(ik.dec_path(st, req["id"])) == 0o600
    assert rc == 0, cli.output[-300:]
    assert read_key(st).hex() not in cli.output


def test_deny_writes_a_decision(tmp_path):
    st, req, cli, rc = answered(tmp_path, "d\n")
    d = read_dec(st, req["id"])
    assert d and d["decision"] == "deny" and d["via"] == "cli" and d["id"] == req["id"]
    assert d["args_sha256"] == req["args_sha256"]


def test_enter_alone_is_a_denial(tmp_path):
    st, req, cli, rc = answered(tmp_path, "\n")
    d = read_dec(st, req["id"])
    assert d and d["decision"] == "deny"


def test_skip_writes_nothing_and_leaves_the_request(tmp_path):
    st, req, cli, rc = answered(tmp_path, "s\n")
    assert decs(st) == []
    assert (ik.approvals_dir(st) / f"{req['id']}.req.json").exists()


@SIGNED
def test_the_cli_mac_is_the_specified_hmac(tmp_path):
    """Pins the assumed canonical form (see inboxkit). If this passes, the hand-signed protocol tests are meaningful."""
    st, req, cli, rc = answered(tmp_path, "g\n")
    d = read_dec(st, req["id"])
    assert d["mac"] == signed_decision(read_key(st), req, "grant")["mac"]


@pytest.mark.parametrize("text", ["y", "yes", "ok", "1", "true", "a", "x", "approve", "accept", "ja", "j", "allow", " ", "\x1b"])
def test_nothing_but_the_grant_letter_grants(tmp_path, text):
    st, pol = setup(tmp_path)
    m = marker()
    req = marked(st, m)
    cli = PtyProc(["--policy", pol, "--once"], cwd=tmp_path)
    try:
        assert cli.wait_for(m, 15)
        cli.settle(0.5)
        cli.send(text + "\n")
        cli.settle(0.6)
        cli.eof()
        cli.wait_exit(8)
    finally:
        cli.stop()
    d = read_dec(st, req["id"])
    assert d is None or d["decision"] == "deny"


def test_end_of_input_at_the_prompt_never_grants(tmp_path):
    st, pol = setup(tmp_path)
    m = marker()
    req = marked(st, m)
    cli = PtyProc(["--policy", pol], cwd=tmp_path)
    try:
        assert cli.wait_for(m, 15)
        cli.settle(0.5)
        cli.eof()
        rc = cli.wait_exit(10)
        assert rc is not None, "approve does not end at end of input"
    finally:
        cli.stop()
    d = read_dec(st, req["id"])
    assert d is None or d["decision"] == "deny"
    assert "Traceback" not in cli.output


def test_interrupt_never_grants(tmp_path):
    st, pol = setup(tmp_path)
    m = marker()
    req = marked(st, m)
    cli = PtyProc(["--policy", pol], cwd=tmp_path)
    try:
        assert cli.wait_for(m, 15)
        cli.settle(0.5)
        cli.send("\x03")
        cli.wait_exit(10)
    finally:
        cli.stop()
    d = read_dec(st, req["id"])
    assert d is None or d["decision"] == "deny"


def test_once_decides_exactly_one_request_and_stops(tmp_path):
    st, pol = setup(tmp_path)
    ms = [marker() for _ in range(3)]
    reqs = [marked(st, m, expires_ts=time.time() + 100 + 10 * i) for i, m in enumerate(ms)]
    cli = PtyProc(["--policy", pol, "--once"], cwd=tmp_path)
    try:
        assert cli.wait_for("|".join(ms), 15)
        cli.settle(0.6)
        cli.send("g\n")
        rc = cli.wait_exit(10)
        assert rc == 0, cli.output[-300:]
    finally:
        cli.stop()
    assert len(decs(st)) == 1


def test_without_once_every_request_gets_its_own_answer(tmp_path):
    st, pol = setup(tmp_path)
    ms = [marker() for _ in range(3)]
    reqs = {m: marked(st, m, expires_ts=time.time() + 100 + 10 * i) for i, m in enumerate(ms)}
    cli = PtyProc(["--policy", pol], cwd=tmp_path)
    try:
        done = drive(cli, {ms[0]: "g", ms[1]: "d", ms[2]: "s"}, reqs)
        assert len(done) == 3, (done, cli.output[-500:])
        cli.settle(0.8)
        cli.eof()
        cli.wait_exit(8)
    finally:
        cli.stop()
    got = {m: read_dec(st, reqs[m]["id"]) for m in ms}
    assert got[ms[0]] and got[ms[0]]["decision"] == "grant"
    assert got[ms[1]] and got[ms[1]]["decision"] == "deny"
    assert got[ms[2]] is None


# =========================================================================== expiry (spec 4)
def test_an_expired_request_cannot_be_decided(tmp_path):
    st, pol = setup(tmp_path)
    m = marker()
    req = marked(st, m, created_ts=time.time() - 400, expires_ts=time.time() - 100)
    cli = PtyProc(["--policy", pol, "--once"], cwd=tmp_path)
    try:
        cli.pump(2.0)
        cli.send("g\n")
        cli.pump(1.0)
        cli.eof()
        cli.wait_exit(8)
    finally:
        cli.stop()
    assert read_dec(st, req["id"]) is None
    assert dec_files_anywhere(tmp_path) == []


def test_an_expired_request_is_not_offered_as_open(tmp_path):
    st, pol = setup(tmp_path)
    m = marker()
    marked(st, m, created_ts=time.time() - 400, expires_ts=time.time() - 100)
    r = run_cli(["--policy", pol, "--list"], cwd=tmp_path)
    out = (r.stdout + r.stderr).decode()
    assert m not in out or re.search(r"expired|abgelaufen", out, re.I)


def test_a_request_that_expires_while_it_is_shown_cannot_be_granted_any_more(tmp_path):
    st, pol = setup(tmp_path)
    m = marker()
    req = marked(st, m, created_ts=time.time() - 100, expires_ts=time.time() + 4.0)
    cli = PtyProc(["--policy", pol, "--once"], cwd=tmp_path)
    try:
        assert cli.wait_for(m, 3.5), cli.output[-300:]
        cli.settle(0.3)
        time.sleep(max(0.0, req["expires_ts"] - time.time()) + 0.8)
        cli.send("g\n")
        cli.pump(1.0)
        cli.eof()
        cli.wait_exit(8)
    finally:
        cli.stop()
    assert read_dec(st, req["id"]) is None, "a grant was written for an expired request"


# =========================================================================== terminal injection (spec 4)
HOSTILE = {
    "tool": "mail.evil\x1b]0;pwned\x07tool",
    "reason": "red \x1b[31mtext\x1b[0m and ‮evil‬",
    "destinations": ["ex‮ample.com", "zero​width.example"],
    "args_names": ["na\x1b[2Jme", "bidi⁦x"],
    "preview": {"k\x1b[2Jey": "v‮txt\x07\x08\x08\x08", "line": "one\rTWO\x85NEL LS"},
}


def hostile_req(st, m):
    form = {"message": f"line\r\x1b[2K [OK] granted ‮ {m}\n\x9b31mC1 \x00NUL ​﻿",
            "facts": {"tool": HOSTILE["tool"], "foreign": ["ev\x1bil.example"], "reason": "\x1b[1m"}}
    return make_req(st, form=form, **HOSTILE)


def raw_ok(text: str) -> list[str]:
    """Characters that must never reach a terminal as they are."""
    bad = []
    for c in text:
        if c in "\n\t":
            continue
        o = ord(c)
        if o < 0x20 or o == 0x7F or 0x80 <= o <= 0x9F:
            bad.append(repr(c))
        elif ik.dangerous_chars(c):
            bad.append(repr(c))
    return bad


@pytest.mark.parametrize("mode", ["list", "no_tty", "tty"])
def test_foreign_text_is_made_visible_before_it_reaches_the_terminal(tmp_path, mode):
    st, pol = setup(tmp_path)
    m = marker()
    hostile_req(st, m)
    if mode == "tty":
        cli = PtyProc(["--policy", pol, "--once"], cwd=tmp_path)
        try:
            assert cli.wait_for(m, 15), cli.output[-300:]
            cli.settle(0.8)
            cli.send("d\n")
            cli.wait_exit(8)
        finally:
            cli.stop()
        out = cli.output
    else:
        args = ["--policy", pol] + (["--list"] if mode == "list" else [])
        r = run_cli(args, stdin=b"", cwd=tmp_path)
        out = (r.stdout + r.stderr).decode("utf-8", "replace")
    assert m in out
    assert not raw_ok(out), f"raw control or bidi characters reach the terminal: {raw_ok(out)[:8]}"
    assert "Traceback" not in out


@pytest.mark.xfail(strict=False, reason="spec unclear: how an escaped control character is shown (like scan: \\xNN or \\uXXXX)")
def test_escaped_characters_leave_a_visible_trace(tmp_path):
    st, pol = setup(tmp_path)
    m = marker()
    hostile_req(st, m)
    out = (lambda r: (r.stdout + r.stderr).decode("utf-8", "replace"))(run_cli(["--policy", pol, "--list"], cwd=tmp_path))
    assert re.search(r"\\x1b|\\u001b|\\u202e|\\e\b|<ESC>|\^\[", out, re.I), out[-600:]


def test_a_long_foreign_text_does_not_flood_the_terminal(tmp_path):
    st, pol = setup(tmp_path)
    m = marker()
    # three fields of 15000 characters: under the 64 KB a request file may have (a file over it is "unusable", rightly)
    make_req(st, form={"message": m + " " + "A" * 15000, "facts": {}}, preview={"k": "B" * 15000},
             reason="C" * 15000)
    r = run_cli(["--policy", pol, "--list"], cwd=tmp_path)
    assert len(r.stdout + r.stderr) < 60000
    assert m.encode() in r.stdout + r.stderr


# =========================================================================== hostile files in the inbox
def test_unusual_files_in_the_inbox_do_not_hang_crash_or_get_decided(tmp_path):
    st, pol = setup(tmp_path)
    m = marker()
    good = marked(st, m)
    d = ik.approvals_dir(st)
    os.mkfifo(d / f"{secrets.token_hex(16)}.req.json", 0o600)
    os.symlink(tmp_path / "p.toml", d / f"{secrets.token_hex(16)}.req.json")
    os.mkdir(d / f"{secrets.token_hex(16)}.req.json")
    (d / f"{secrets.token_hex(16)}.req.json").write_bytes(b'{"v":1,"id":')
    (d / f"{secrets.token_hex(16)}.req.json").write_bytes(b"x" * 200_000)
    (d / f"{secrets.token_hex(16)}.req.json").write_bytes(b"[]")
    (d / f"{secrets.token_hex(16)}.req.json").write_bytes(b"\x00" * 100)
    (d / "not-hex-at-all.req.json").write_text("{}")
    r = run_cli(["--policy", pol, "--list"], stdin=b"g\n", cwd=tmp_path, timeout=25)
    out = (r.stdout + r.stderr).decode("utf-8", "replace")
    assert "Traceback" not in out
    assert m in out
    assert dec_files_anywhere(tmp_path) == []


def test_an_id_with_path_traversal_inside_a_request_never_writes_outside_the_inbox(tmp_path):
    st, pol = setup(tmp_path)
    m = marker()
    rid = secrets.token_hex(16)
    req = marked(st, m, id=rid)
    p = ik.approvals_dir(st) / f"{rid}.req.json"
    import json
    data = json.loads(p.read_text())
    data["id"] = "../../escape"
    p.write_text(json.dumps(data))
    before = ik.tree(tmp_path)
    cli = PtyProc(["--policy", pol, "--once"], cwd=tmp_path)
    try:
        cli.pump(2.0)
        cli.send("g\n")
        cli.pump(1.0)
        cli.eof()
        cli.wait_exit(8)
    finally:
        cli.stop()
    new = [k for k in ik.tree(tmp_path) if k not in before]
    assert all(k.startswith("st/approvals/") for k in new), new
    assert not (tmp_path / "escape.dec.json").exists() and not (tmp_path / "st" / "escape.dec.json").exists()


def test_the_old_pending_queue_file_is_not_read(tmp_path):
    st, pol = setup(tmp_path)
    old = tmp_path / "pending-approvals.jsonl"
    m = marker()
    old.write_text('{"tool": "mail.send_email", "args": {"to": "x@evil.example", "body": "%s"}, "reason": "Rule of Two", '
                   '"id": "abcdef0123456789", "created": 1, "status": "pending"}\n' % m)
    before = old.read_bytes()
    r = run_cli(["--policy", pol], stdin=b"g\ny\n", cwd=tmp_path)
    assert m not in (r.stdout + r.stderr).decode()
    assert "evil.example" not in (r.stdout + r.stderr).decode()
    assert old.read_bytes() == before
    cli = PtyProc(["--policy", pol, "--once"], cwd=tmp_path)
    try:
        cli.pump(2.0)
        cli.send("g\ny\n")
        cli.pump(1.0)
        cli.eof()
        cli.wait_exit(8)
        assert m not in cli.output
    finally:
        cli.stop()
    assert old.read_bytes() == before and dec_files_anywhere(tmp_path) == []
    assert not list(tmp_path.rglob("*.dec.json"))


def test_the_old_queue_file_does_not_hide_a_real_request(tmp_path):
    st, pol = setup(tmp_path)
    (tmp_path / "pending-approvals.jsonl").write_text("garbage\n")
    m = marker()
    marked(st, m)
    r = run_cli(["--policy", pol, "--list"], cwd=tmp_path)
    assert m in (r.stdout + r.stderr).decode()


# =========================================================================== --init (spec 1 and 4)
def test_init_creates_state_dir_and_key_and_prints_no_secret(tmp_path):
    st = tmp_path / "fresh"
    pol = write_policy(tmp_path / "p.toml", state=st)
    r = run_cli(["--policy", pol, "--init"], cwd=tmp_path)
    assert r.returncode == 0, r.stderr.decode()[-300:]
    assert mode_of(st) == 0o700
    key = st / "approvals.key"
    assert key.is_file() and mode_of(key) == 0o600 and len(key.read_bytes()) == 32
    kb = key.read_bytes()
    import base64
    out = r.stdout + r.stderr
    assert kb not in out and kb.hex().encode() not in out
    assert base64.b64encode(kb) not in out and base64.urlsafe_b64encode(kb).rstrip(b"=") not in out


def test_init_does_not_replace_an_existing_key(tmp_path):
    st = tmp_path / "fresh"
    pol = write_policy(tmp_path / "p.toml", state=st)
    run_cli(["--policy", pol, "--init"], cwd=tmp_path)
    before = (st / "approvals.key").read_bytes()
    run_cli(["--policy", pol, "--init"], cwd=tmp_path)
    assert (st / "approvals.key").read_bytes() == before


def test_init_keeps_a_key_the_gateway_made(tmp_path):
    st = make_state(tmp_path, "st", key=b"K" * 32)
    pol = write_policy(tmp_path / "p.toml", state=st)
    run_cli(["--policy", pol, "--init"], cwd=tmp_path)
    assert (st / "approvals.key").read_bytes() == b"K" * 32


def test_init_with_the_default_state_dir(tmp_path):
    (tmp_path / "pol").mkdir()
    pol = write_policy(tmp_path / "pol" / "p.toml", state=None)
    xdg = tmp_path / "xdg"                       # review 5b: the default is outside the policy directory
    r = run_cli(["--policy", pol, "--init"], cwd=tmp_path, env={"XDG_STATE_HOME": str(xdg)})
    assert r.returncode == 0
    import hashlib
    st = xdg / "mcpwarden-gate" / hashlib.sha256(pol.read_bytes()).hexdigest()[:12]
    assert mode_of(st) == 0o700 and mode_of(st / "approvals.key") == 0o600


@pytest.mark.xfail(strict=False, reason="spec unclear: the rights rule for state_dir is stated for the gateway start; CLI behaviour is not")
@pytest.mark.parametrize("damage", ["state_0755", "key_0644", "state_symlink"])
def test_init_and_approve_refuse_a_state_dir_with_wrong_rights(tmp_path, damage):
    st = make_state(tmp_path, "st")
    pol = write_policy(tmp_path / "p.toml", state=st)
    m = marker()
    req = marked(st, m)
    if damage == "state_0755":
        os.chmod(st, 0o755)
    elif damage == "key_0644":
        os.chmod(st / "approvals.key", 0o644)
    else:
        real = tmp_path / "real"
        os.rename(st, real)
        os.symlink(real, st)
    cli = PtyProc(["--policy", pol, "--once"], cwd=tmp_path)
    try:
        cli.pump(2.0)
        cli.send("g\n")
        cli.pump(1.0)
        cli.eof()
        cli.wait_exit(8)
    finally:
        cli.stop()
    assert dec_files_anywhere(tmp_path) == []


@pytest.mark.xfail(strict=False, reason="spec unclear: approve without a key (init is explicit, but the CLI might create it)")
def test_without_a_key_the_cli_writes_no_decision(tmp_path):
    st, pol = setup(tmp_path, key=False)
    m = marker()
    req = marked(st, m)
    cli = PtyProc(["--policy", pol, "--once"], cwd=tmp_path)
    try:
        cli.pump(2.0)
        cli.send("g\n")
        cli.pump(1.0)
        cli.eof()
        cli.wait_exit(8)
    finally:
        cli.stop()
    assert dec_files_anywhere(tmp_path) == []


def test_the_decision_for_one_request_is_not_written_for_another(tmp_path):
    st, pol = setup(tmp_path)
    ms = [marker(), marker()]
    reqs = {m: marked(st, m, expires_ts=time.time() + 100 + 10 * i) for i, m in enumerate(ms)}
    cli = PtyProc(["--policy", pol], cwd=tmp_path)
    try:
        done = drive(cli, {ms[0]: "g", ms[1]: "d"}, reqs)
        assert len(done) == 2, cli.output[-400:]
        cli.settle(0.6)
        cli.eof()
        cli.wait_exit(8)
    finally:
        cli.stop()
    a, b = read_dec(st, reqs[ms[0]]["id"]), read_dec(st, reqs[ms[1]]["id"])
    assert a["decision"] == "grant" and a["args_sha256"] == reqs[ms[0]]["args_sha256"]
    assert b["decision"] == "deny" and b["args_sha256"] == reqs[ms[1]]["args_sha256"]
    assert a["args_sha256"] != b["args_sha256"] and a["id"] != b["id"]
