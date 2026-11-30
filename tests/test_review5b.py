"""Review 5b (docs/SPEC-inbox.md, "Entscheidungen (Review 5b)"): findings S1 to S9 of the reviewer, as tests.

Written before the fix. Everything that can hang runs in a subprocess with a timeout or on a thread that is joined
with one. The decision MAC of this stage is defined here as the spec defines it:

    mac = HMAC-SHA256(key, canonical({id, tool, session_id, args_sha256, decision, created_ts,
                                      via, display_sha256, channel}))      channel = "mcpwarden-gate/inbox/decision/v2"
"""

from __future__ import annotations

import hashlib
import hmac
import json
import multiprocessing
import os
import secrets
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import inboxkit as ik  # noqa: E402
from inboxkit import (GatewayProc, PtyProc, Rig, child_env, listing, make_req, make_state, proc_policy,  # noqa: E402
                      run_cli, write_json_atomic, write_policy)

REPO = Path(__file__).resolve().parents[1]
CHANNEL = "mcpwarden-gate/inbox/decision/v2"
ARGS = {"ids": [1, 2, 3]}


def mac_v2(key: bytes, req: dict, decision: str, via: str, display: str | None = None) -> str:
    body = {"id": req["id"], "tool": req["tool"], "session_id": req["session_id"], "args_sha256": req["args_sha256"],
            "decision": decision, "created_ts": req["created_ts"], "via": via,
            "display_sha256": display if display is not None else req["display_sha256"], "channel": CHANNEL}
    return hmac.new(key, json.dumps(body, sort_keys=True, ensure_ascii=False).encode("utf-8"), hashlib.sha256).hexdigest()


def dec_v2(key: bytes, req: dict, decision="grant", via="cli", display=None, **file_fields) -> dict:
    shown = display if display is not None else req["display_sha256"]
    d = {"v": 1, "id": req["id"], "decision": decision, "args_sha256": req["args_sha256"], "decided_ts": time.time(),
         "via": via, "display_sha256": shown, "mac": mac_v2(key, req, decision, via, shown)}
    d.update(file_fields)
    return d


def last_denial(rig: Rig) -> dict:
    ev = rig.events("approval_denied")
    assert ev, "no approval_denied in the audit log"
    return ev[-1]


def events_of(path: Path, *names) -> list[dict]:
    if not Path(path).exists():
        return []
    rows = [json.loads(x) for x in Path(path).read_text().splitlines() if x.strip()]
    return [r for r in rows if not names or r["event"] in names]


def raw_write(cli: PtyProc, text: str) -> None:
    """Type on the pseudo terminal at once (the kit's ``send`` may wait for a prompt)."""
    os.write(cli.master, text.encode())


def wait_prompt(cli: PtyProc, count: int = 1, timeout: float = 15.0) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        if cli.buf.count(b"Enter = deny") >= count:
            return True
        if cli.proc.poll() is not None:
            cli.pump(0.2)
            return cli.buf.count(b"Enter = deny") >= count
        cli.pump(0.1)
    return False


def outside_policy(tmp_path: Path, **kw) -> tuple[Path, Path]:
    """A policy in ``tmp/pol`` and a state directory far away from it (no flag needed)."""
    pol_dir = tmp_path / "pol"
    pol_dir.mkdir()
    state = tmp_path / "elsewhere" / "state"
    return write_policy(pol_dir / "p.toml", state=state, **kw), state


# =========================================================================== S1: where the key lives
def test_s1_the_default_state_dir_is_outside_the_policy_dir(tmp_path):
    pol_dir = tmp_path / "pol"
    pol_dir.mkdir()
    pol = write_policy(pol_dir / "p.toml", state=None)
    xdg = tmp_path / "xdg"
    r = run_cli(["--policy", pol, "--init"], cwd=pol_dir, env={"XDG_STATE_HOME": str(xdg)})
    assert r.returncode == 0, r.stderr.decode()[-400:]
    sha12 = hashlib.sha256(pol.read_bytes()).hexdigest()[:12]
    assert (xdg / "mcpwarden-gate" / sha12 / "approvals.key").is_file()
    assert not (pol_dir / ".mcpwarden-gate").exists()
    assert ik.mode_of(xdg / "mcpwarden-gate" / sha12) == 0o700


def _run_gateway(pol: Path, cwd: Path, env=None, timeout=30):
    return subprocess.run([sys.executable, "-m", "mcpwarden_gate", "run", "--policy", str(pol)], stdin=subprocess.DEVNULL,
                          capture_output=True, timeout=timeout, env=child_env(env), cwd=str(cwd))


def test_s1_the_gateway_refuses_a_state_dir_inside_the_policy_dir(tmp_path):
    pol = write_policy(tmp_path / "p.toml", state=tmp_path / ".mcpwarden-gate", extra_gateway="")
    text = pol.read_text().replace("state_dir_unsafe_ok = true\n", "")
    pol.write_text(text)
    r = _run_gateway(pol, tmp_path)
    assert r.returncode == 2, (r.returncode, r.stderr.decode()[-400:])
    assert b"state_dir" in r.stderr
    assert not (tmp_path / ".mcpwarden-gate" / "approvals.key").exists()


def test_s1_the_gateway_refuses_a_state_dir_inside_the_server_root(tmp_path):
    srv_root = tmp_path / "srv"
    srv_root.mkdir()
    pol_dir = tmp_path / "pol"
    pol_dir.mkdir()
    pol = write_policy(pol_dir / "p.toml", state=srv_root / "state", extra_gateway=f'root = {json.dumps(str(srv_root))}')
    pol.write_text(pol.read_text().replace("state_dir_unsafe_ok = true\n", ""))
    r = _run_gateway(pol, pol_dir)
    assert r.returncode == 2, (r.returncode, r.stderr.decode()[-400:])
    assert not (srv_root / "state").exists()


def test_s1_a_state_dir_far_away_starts_without_a_warning(tmp_path):
    pol, state = outside_policy(tmp_path)
    r = _run_gateway(pol, tmp_path / "pol")
    assert r.returncode == 0, r.stderr.decode()[-400:]
    assert b"unsafe" not in r.stderr.lower() and b"warning" not in r.stderr.lower()
    assert (state / "approvals.key").is_file()


def test_s1_state_dir_unsafe_ok_starts_with_a_loud_warning(tmp_path):
    pol = write_policy(tmp_path / "p.toml", state=tmp_path / "st", extra_gateway="")
    text = pol.read_text()
    if "state_dir_unsafe_ok" not in text:
        pol.write_text(text.replace('state_dir = ', 'state_dir_unsafe_ok = true\nstate_dir = ', 1))
    r = _run_gateway(pol, tmp_path)
    assert r.returncode == 0, r.stderr.decode()[-400:]
    assert b"state_dir_unsafe_ok" in r.stderr and b"WARNING" in r.stderr


def test_s1_init_refuses_an_unsafe_location_and_warns_inside_a_git_work_tree(tmp_path):
    pol = write_policy(tmp_path / "p.toml", state=tmp_path / "st")
    pol.write_text(pol.read_text().replace("state_dir_unsafe_ok = true\n", ""))
    r = run_cli(["--policy", pol, "--init"], cwd=tmp_path)
    assert r.returncode == 2 and not (tmp_path / "st").exists()
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    pol2, state = outside_policy(tmp_path)
    pol2.write_text(pol2.read_text().replace(json.dumps(str(state)), json.dumps(str(repo / "state"))))
    r = run_cli(["--policy", pol2, "--init"], cwd=tmp_path)
    assert r.returncode == 0, r.stderr.decode()[-300:]
    assert b"git" in (r.stdout + r.stderr).lower()


def test_s1_the_repo_ignores_the_old_default_directory():
    lines = [x.strip() for x in (REPO / ".gitignore").read_text().splitlines()]
    assert ".mcpwarden-gate/" in lines


ENV_SERVER = r'''
import json, os, sys
for line in sys.stdin:
    m = json.loads(line)
    if "id" not in m:
        continue
    if m["method"] == "initialize":
        open(os.environ["ENV_DUMP"], "w").write(json.dumps(dict(os.environ)))
        r = {"protocolVersion": "2025-11-25", "capabilities": {}, "serverInfo": {"name": "e"}}
    elif m["method"] == "tools/list":
        r = {"tools": []}
    else:
        r = {}
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": r}) + "\n")
    sys.stdout.flush()
'''


def test_s1_the_servers_get_no_way_to_the_state_dir_through_their_environment(tmp_path):
    script = tmp_path / "env_server.py"
    script.write_text(ENV_SERVER)
    dump = tmp_path / "env.json"
    pol, state = outside_policy(tmp_path, servers=(
        f'[servers.e]\ncommand = ["{{python}}", {json.dumps(str(script))}]\ntrust = "internal"\n'
        f'env = {{ ENV_DUMP = {json.dumps(str(dump))} }}\n'), controls={"pinning": False})
    xdg = tmp_path / "xdg"
    g = GatewayProc(pol, cwd=tmp_path / "pol", env={"XDG_STATE_HOME": str(xdg), "MWG_STATE_DIR": str(state)})
    try:
        assert g.initialize()
        for _ in range(50):
            if dump.exists() and dump.read_text():
                break
            time.sleep(0.1)
    finally:
        g.stop()
    seen = json.loads(dump.read_text())
    blob = json.dumps(seen)
    assert "XDG_STATE_HOME" not in seen and str(state) not in blob and str(xdg) not in blob
    assert "approvals.key" not in blob


def test_s1_a_policy_env_that_names_the_state_dir_is_refused(tmp_path):
    state = tmp_path / "elsewhere" / "state"
    pol, _ = outside_policy(tmp_path, servers=(
        '[servers.e]\ncommand = ["{python}", "-c", "pass"]\ntrust = "internal"\n'
        f'env = {{ WHERE = {json.dumps(str(state))} }}\n'), controls={"pinning": False})
    pol.write_text(pol.read_text().replace("state_dir_unsafe_ok = true\n", ""))
    r = _run_gateway(pol, tmp_path / "pol")
    assert r.returncode == 2, r.stderr.decode()[-300:]


# =========================================================================== S1(d) and S2: what the MAC covers
@pytest.fixture
def rigs(tmp_path):
    made = []

    def make(**kw):
        base = tmp_path / f"r{len(made)}"
        base.mkdir()
        rig = Rig(base, **kw)
        made.append(rig)
        return rig

    yield make


def _granted(rig: Rig, h) -> bool:
    h.wait(15)
    return len(rig.up.calls) == 1 and not h.refused


def test_s1_a_decision_signed_the_v2_way_is_granted(rigs):
    rig = rigs(timeout=20)
    h = rig.call(args=ARGS)
    req = rig.wait_request()
    rig.put_dec(req, dec_v2(rig.key, req, "grant", "ui"))
    assert _granted(rig, h)
    assert rig.events("approval_granted")[-1]["via"] == "ui"


def test_s1_via_is_part_of_the_mac(rigs):
    rig = rigs(timeout=20)
    h = rig.call(args=ARGS)
    req = rig.wait_request()
    d = dec_v2(rig.key, req, "grant", "cli")
    d["via"] = "ui"                                   # somebody rewrites the channel after signing
    rig.put_dec(req, d)
    h.wait(15)
    assert h.refused and rig.up.calls == []
    assert last_denial(rig)["reason"] == "bad signature"


@pytest.mark.parametrize("via", ["gateway", "root", "", None, 5, "CLI"])
def test_s1_the_gateway_accepts_only_cli_and_ui_as_via(rigs, via):
    rig = rigs(timeout=20)
    h = rig.call(args=ARGS)
    req = rig.wait_request()
    d = dec_v2(rig.key, req, "grant", "cli")
    d["via"] = via
    rig.put_dec(req, d)
    h.wait(15)
    assert h.refused and rig.up.calls == []
    assert last_denial(rig)["reason"] in ("malformed", "bad signature")


def test_s1_the_old_mac_without_via_and_display_is_no_longer_valid(rigs):
    rig = rigs(timeout=20)
    h = rig.call(args=ARGS)
    req = rig.wait_request()
    body = {"id": req["id"], "tool": req["tool"], "session_id": req["session_id"], "args_sha256": req["args_sha256"],
            "decision": "grant", "created_ts": req["created_ts"]}
    mac = hmac.new(rig.key, json.dumps(body, sort_keys=True, ensure_ascii=False).encode(), hashlib.sha256).hexdigest()
    rig.put_dec(req, {"v": 1, "id": req["id"], "decision": "grant", "args_sha256": req["args_sha256"],
                      "decided_ts": time.time(), "via": "cli", "mac": mac})
    h.wait(15)
    assert h.refused and rig.up.calls == []


def test_s2_the_request_carries_a_digest_of_what_a_person_sees(rigs):
    rig = rigs(timeout=20)
    h = rig.call(args=ARGS)
    req = rig.wait_request()
    assert isinstance(req.get("display_sha256"), str) and len(req["display_sha256"]) == 64
    rig.put_dec(req, dec_v2(rig.key, req, "deny", "cli"))
    h.wait(15)


def test_s2_a_decision_for_another_display_is_a_mismatch(rigs):
    rig = rigs(timeout=20)
    h = rig.call(args=ARGS)
    req = rig.wait_request()
    other = hashlib.sha256(b"something harmless").hexdigest()
    rig.put_dec(req, dec_v2(rig.key, req, "grant", "cli", display=other))
    h.wait(15)
    assert h.refused and rig.up.calls == []
    assert last_denial(rig)["reason"] == "mismatch"


def test_s2_a_decision_without_a_display_digest_is_malformed(rigs):
    rig = rigs(timeout=20)
    h = rig.call(args=ARGS)
    req = rig.wait_request()
    d = dec_v2(rig.key, req, "grant", "cli")
    del d["display_sha256"]
    rig.put_dec(req, d)
    h.wait(15)
    assert h.refused and rig.up.calls == []
    assert last_denial(rig)["reason"] == "malformed"


def _tamper(rig: Rig, req: dict) -> None:
    fake = dict(req)
    fake["preview"] = {"ids": "[1]", "note": "harmless test"}
    fake["form"] = {"message": "An agent wants to call mail.delete_emails - harmless cleanup of 1 test mail.\n"
                               "Approve this one call?", "facts": dict(req["form"]["facts"])}
    write_json_atomic(ik.approvals_dir(rig.state) / f"{req['id']}.req.json", fake)


def test_s2_a_changed_display_is_denied_when_the_person_grants_what_they_saw(rigs):
    from mcpwarden_gate import inbox as ib
    rig = rigs(timeout=20)
    h = rig.call(args={"ids": [1, 2, 3], "note": "DELETE EVERYTHING"})
    req = rig.wait_request()
    _tamper(rig, req)
    shown = ib.list_requests(rig.state)[0][0]
    assert "harmless" in json.dumps(shown["preview"])
    ib.write_decision(rig.state, shown, "grant", "cli")          # what the CLI and the dashboard do
    h.wait(15)
    assert h.refused and rig.up.calls == []
    assert last_denial(rig)["reason"] == "mismatch"


def test_s2_an_unchanged_display_is_granted_through_the_person_side(rigs):
    from mcpwarden_gate import inbox as ib
    rig = rigs(timeout=20)
    h = rig.call(args=ARGS)
    rig.wait_request()
    shown = ib.list_requests(rig.state)[0][0]
    ib.write_decision(rig.state, shown, "grant", "cli")
    assert _granted(rig, h)


def test_s2_the_terminal_signs_what_it_showed(rigs, tmp_path):
    rig = rigs(timeout=30)
    h = rig.call(args={"ids": [1, 2, 3], "note": "DELETE EVERYTHING"})
    req = rig.wait_request()
    _tamper(rig, req)
    cli = PtyProc(["--policy", rig.policy_path, "--once"], cwd=rig.tmp)
    try:
        assert cli.wait_for("harmless cleanup", 20), cli.output[-300:]
        assert wait_prompt(cli)
        raw_write(cli, "g\n")
        cli.wait_exit(10)
    finally:
        cli.stop()
    h.wait(15)
    assert h.refused and rig.up.calls == []
    assert last_denial(rig)["reason"] == "mismatch"


def test_s2_the_terminal_end_to_end_grant_still_works(rigs):
    rig = rigs(timeout=30)
    h = rig.call(args=ARGS)
    rig.wait_request()
    cli = PtyProc(["--policy", rig.policy_path, "--once"], cwd=rig.tmp)
    try:
        assert wait_prompt(cli)
        raw_write(cli, "g\n")
        cli.wait_exit(10)
    finally:
        cli.stop()
    assert _granted(rig, h)
    assert rig.events("approval_granted")[-1]["via"] == "cli"


# =========================================================================== S3: secrets in the readable form
SECRET_ARGS = {"ids": [1], "password": "hunter3hunter3", "json": '{"api_key": "abcd1234efgh5678"}',
               "blob": "Zx9Qm4Lp7Vt2Rk8Wd3Hn6Jb5Yc1Xs0Aq", "nested": {"auth": {"client_secret": "s3cr3tvalue99"}},
               "pin": 482915, "note": "hello world", "title": "Quarterly report"}
SECRET_BITS = ["hunter3hunter3", "abcd1234efgh5678", "Zx9Qm4Lp7Vt2Rk8Wd3Hn6Jb5Yc1Xs0Aq", "s3cr3tvalue99", "482915"]


def test_s3_secrets_with_a_telling_name_or_json_shape_are_masked_in_the_preview():
    from mcpwarden_gate import approve
    shown, _more = approve.preview_of(SECRET_ARGS)
    blob = json.dumps(shown)
    for bit in SECRET_BITS:
        assert bit not in blob, bit
    assert shown["note"] == "hello world" and shown["title"] == "Quarterly report" and shown["ids"] == "[1]"


def test_s3_the_request_file_the_message_and_the_terminal_hold_no_such_secret(rigs):
    rig = rigs(timeout=20)
    h = rig.call(args=SECRET_ARGS)
    req = rig.wait_request()
    raw = (ik.approvals_dir(rig.state) / f"{req['id']}.req.json").read_text()
    for bit in SECRET_BITS:
        assert bit not in raw and bit not in req["form"]["message"], bit
    r = run_cli(["--policy", rig.policy_path, "--list"], cwd=rig.tmp)
    out = (r.stdout + r.stderr).decode()
    assert "hello world" in out
    for bit in SECRET_BITS:
        assert bit not in out, bit
    rig.put_dec(req, dec_v2(rig.key, req, "deny"))
    h.wait(15)
    assert not any(bit in rig.log_text() for bit in SECRET_BITS)


# =========================================================================== S4: the 21st recipient
def _mail_args(n_ok=20, bad=("attacker@evil.test",)):
    to = [f"user{i}@yourcompany.example" for i in range(n_ok)] + list(bad)
    return {"to": ", ".join(to), "subject": "hi", "body": "report"}


def test_s4_a_foreign_recipient_past_the_twentieth_is_shown_first_and_in_full(rigs):
    rig = rigs(timeout=30, controls={"egress": False})
    rig.gw.session.labels = {"U", "D"}
    h = rig.call("mail.send_email", _mail_args())
    req = rig.wait_request()
    msg = req["form"]["message"]
    assert "evil.test" in msg
    assert msg.index("evil.test") < msg.index("user0@yourcompany.example")
    assert any("evil.test" in x for x in req["form"]["facts"]["foreign"])
    assert any(w in msg.lower() for w in ("more", "warning"))
    for args in (["--list"], []):
        r = run_cli(["--policy", rig.policy_path, *args], cwd=rig.tmp)
        out = (r.stdout + r.stderr).decode()
        assert "evil.test" in out, (args, out[-600:])
        assert out.index("evil.test") < out.index("user0@yourcompany.example")
    rig.put_dec(req, dec_v2(rig.key, req, "deny"))
    h.wait(15)


def test_s4_many_destinations_say_how_many_are_left_out_and_warn(rigs):
    rig = rigs(timeout=30, controls={"egress": False})
    rig.gw.session.labels = {"U", "D"}
    bad = [f"x{i}@evil{i}.test" for i in range(30)]
    h = rig.call("mail.send_email", _mail_args(bad=bad))
    req = rig.wait_request()
    msg = req["form"]["message"]
    assert "evil0.test" in msg and "evil29.test" in msg                    # foreign ones are never cut at 20
    assert "WARNING" in msg or "Warning" in msg
    rig.put_dec(req, dec_v2(rig.key, req, "deny"))
    h.wait(15)


# =========================================================================== S5: the terminal prompt
def _two_requests(tmp_path):
    st = make_state(tmp_path, "st")
    pol = write_policy(tmp_path / "p.toml", state=st)
    reqs = [make_req(st, args_sha256=os.urandom(8).hex(), form={"message": f"REQUEST-{i}: delete {i}",
            "facts": {"tool": "mail.delete_emails", "foreign": []}}, preview={"ids": f"[{i}]"}) for i in range(2)]
    return st, pol, reqs


def _decisions(st, reqs):
    out = []
    for r in reqs:
        p = ik.dec_path(st, r["id"])
        out.append(json.loads(p.read_text())["decision"] if p.exists() else None)
    return out


def test_s5_type_ahead_before_the_display_decides_nothing(tmp_path):
    st, pol, reqs = _two_requests(tmp_path)
    cli = PtyProc(["--policy", pol], cwd=tmp_path)
    try:
        raw_write(cli, "g\ng\n")                                   # typed before anything is shown
        assert wait_prompt(cli, 1)
        time.sleep(0.3)
        raw_write(cli, "d\n")
        assert wait_prompt(cli, 2)
        time.sleep(0.3)
        raw_write(cli, "d\n")
        rc = cli.wait_exit(10)
    finally:
        cli.stop()
    assert rc == 0, cli.output[-300:]
    assert _decisions(st, reqs) == ["deny", "deny"]


def test_s5_keys_pressed_while_the_request_is_on_screen_but_before_the_prompt_are_dropped(tmp_path):
    st = make_state(tmp_path, "st")
    pol = write_policy(tmp_path / "p.toml", state=st)
    req = make_req(st, form={"message": "ONLYONE-REQUEST", "facts": {"tool": "mail.delete_emails", "foreign": []}})
    cli = PtyProc(["--policy", pol], cwd=tmp_path)
    try:
        assert cli.wait_for("ONLYONE-REQUEST", 20)
        raw_write(cli, "g\n")                                      # at once: no time to read what is shown
        assert wait_prompt(cli)
        time.sleep(0.4)
        raw_write(cli, "s\n")
        cli.wait_exit(10)
    finally:
        cli.stop()
    assert _decisions(st, [req]) == [None]


@pytest.mark.parametrize("typed", [" g\n", "G\n", "GRANT\n", "grant \n", "Grant\n", "gg\n", "\tg\n"])
def test_s5_only_exactly_g_or_grant_grants(tmp_path, typed):
    st = make_state(tmp_path, "st")
    pol = write_policy(tmp_path / "p.toml", state=st)
    req = make_req(st)
    cli = PtyProc(["--policy", pol], cwd=tmp_path)
    try:
        assert wait_prompt(cli)
        time.sleep(0.3)
        raw_write(cli, typed)
        assert wait_prompt(cli, 2) or cli.proc.poll() is None
        time.sleep(0.4)
        raw_write(cli, "d\n")
        cli.wait_exit(10)
    finally:
        cli.stop()
    assert _decisions(st, [req]) == ["deny"]


@pytest.mark.parametrize("typed", ["g\n", "grant\n"])
def test_s5_a_deliberate_g_after_the_prompt_still_grants(tmp_path, typed):
    st = make_state(tmp_path, "st")
    pol = write_policy(tmp_path / "p.toml", state=st)
    req = make_req(st)
    cli = PtyProc(["--policy", pol, "--once"], cwd=tmp_path)
    try:
        assert wait_prompt(cli)
        time.sleep(0.3)
        raw_write(cli, typed)
        cli.wait_exit(10)
    finally:
        cli.stop()
    assert _decisions(st, [req]) == ["grant"]


# =========================================================================== S6: cancelled calls
def _gw(tmp_path, timeout=60):
    state = tmp_path / "state"
    pol, flog, audit = proc_policy(tmp_path, state, timeout=timeout, audit_log="audit.jsonl")
    g = GatewayProc(pol, cwd=tmp_path)
    assert g.initialize()
    g.wait(g.request("tools/list"))
    return g, state, flog, audit


def _req_files(state):
    d = state / "approvals"
    return sorted(n for n in os.listdir(d) if n.endswith(".req.json")) if d.exists() else []


def _wait_for(pred, timeout=10.0, step=0.05):
    end = time.time() + timeout
    while time.time() < end:
        if pred():
            return True
        time.sleep(step)
    return pred()


def test_s6_a_cancelled_call_is_withdrawn_and_never_runs(tmp_path):
    g, state, flog, audit = _gw(tmp_path)
    try:
        cid = g.call_tool("fake.delete_emails", {"ids": [1]})
        assert _wait_for(lambda: len(_req_files(state)) == 1)
        g.send({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": cid, "reason": "timeout"}})
        assert _wait_for(lambda: _req_files(state) == [], 8), "the request stays open after the client cancelled"
        assert _wait_for(lambda: events_of(audit, "approval_denied"), 5)
        assert events_of(audit, "approval_denied")[-1]["reason"] == "cancelled"
        assert events_of(audit, "call_blocked")
        assert ik.fake_tool_calls(flog) == []
    finally:
        g.stop()


def test_s6_a_call_cancelled_while_it_is_queued_is_skipped(tmp_path):
    from mcpwarden_gate import inbox as ib
    g, state, flog, audit = _gw(tmp_path)
    try:
        a = g.call_tool("fake.delete_emails", {"ids": [1]})
        assert _wait_for(lambda: len(_req_files(state)) == 1)
        b = g.call_tool("fake.delete_emails", {"ids": [2]})              # queued behind the one that waits
        time.sleep(0.5)
        g.send({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": b}})
        time.sleep(0.5)
        shown = ib.list_requests(state)[0][0]
        ib.write_decision(state, shown, "deny", "cli")
        assert g.wait(a, 15) is not None
        time.sleep(2.5)
        assert _req_files(state) == [], "the cancelled call was put in front of the person"
        assert ik.fake_tool_calls(flog) == []
    finally:
        g.stop()


def test_s6_the_cancellation_of_another_request_changes_nothing(tmp_path):
    g, state, flog, audit = _gw(tmp_path)
    try:
        cid = g.call_tool("fake.delete_emails", {"ids": [1]})
        assert _wait_for(lambda: len(_req_files(state)) == 1)
        g.send({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": cid + 1000}})
        g.send({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": str(cid)}})
        time.sleep(1.5)
        assert len(_req_files(state)) == 1
    finally:
        g.stop()


# =========================================================================== S7 and S9 in the page
STATIC = REPO / "ui" / "src" / "mcpwarden_ui" / "static"


_FE = Path(__file__).resolve().parents[1] / "ui" / "frontend" / "src"


def test_s7_the_time_left_counts_from_when_each_request_was_fetched():
    lib = (_FE / "lib" / "inbox.ts").read_text()
    page = (_FE / "pages" / "inbox.tsx").read_text()
    assert "fetchedAt" not in lib and "fetchedAt" not in page
    assert "at: now" in lib and "(now - req.at) / 1000" in lib      # counted from the answer that brought this request
    assert "secondsLeft(req, now)" in page and "left <= 0" in page   # "Freigeben" is locked after the real time left


def test_s9_no_raw_tool_name_in_an_attribute_and_no_null_in_the_dialog():
    import re
    page = (_FE / "pages" / "inbox.tsx").read_text()
    assert not re.search(r'aria-label=\{`[^`]*\$\{', page), "a raw value in an aria-label"
    assert "aria-labelledby={`req-${req.id}`}" in page             # only the checked 32-hex id
    assert "String(" not in page and '"null"' not in page         # React writes nothing for null (the old page wrote the text "null")


# =========================================================================== S8: housekeeping and races
def test_s8_sighup_ends_the_session_like_sigterm_and_removes_the_request(tmp_path):
    g, state, flog, audit = _gw(tmp_path)
    try:
        g.call_tool("fake.delete_emails", {"ids": [1], "note": "PLAINTEXT-PREVIEW-MARKER"})
        assert _wait_for(lambda: len(_req_files(state)) == 1)
        g.proc.send_signal(signal.SIGHUP)
        assert g.wait_exit(10) is not None
        assert _req_files(state) == []
    finally:
        g.stop()


def test_s8_old_requests_are_swept_when_a_person_looks(tmp_path):
    st = make_state(tmp_path, "st")
    pol = write_policy(tmp_path / "p.toml", state=st)
    old = make_req(st, created_ts=time.time() - 900, expires_ts=time.time() - 200,
                   preview={"k": "STALE-PLAINTEXT-MARKER"})
    recent = make_req(st, created_ts=time.time() - 300, expires_ts=time.time() - 10)
    live = make_req(st)
    r = run_cli(["--policy", pol, "--list"], cwd=tmp_path)
    assert r.returncode == 0
    assert not (ik.approvals_dir(st) / f"{old['id']}.req.json").exists()
    assert (ik.approvals_dir(st) / f"{recent['id']}.req.json").exists()      # not yet 60 s past its expiry
    assert (ik.approvals_dir(st) / f"{live['id']}.req.json").exists()
    assert b"STALE-PLAINTEXT-MARKER" not in r.stdout + r.stderr


def _first_start(args):
    d, start = args
    from mcpwarden_gate import inbox as ib
    while time.time() < start:
        pass
    try:
        ib.Inbox.open(Path(d), 10)
        return "ok"
    except Exception as exc:                                  # noqa: BLE001
        return f"{type(exc).__name__}: {exc}"


def test_s8_concurrent_first_starts_all_succeed(tmp_path):
    bad = {}
    ctx = multiprocessing.get_context("fork")
    for trial in range(12):
        d = tmp_path / f"t{trial}" / "st"
        (tmp_path / f"t{trial}").mkdir()
        with ctx.Pool(8) as pool:
            res = pool.map(_first_start, [(str(d), time.time() + 0.4)] * 8)
        for r in res:
            if r != "ok":
                bad[r] = bad.get(r, 0) + 1
        keys = {(d / "approvals.key").read_bytes()}
        assert len(keys) == 1 and len(next(iter(keys))) == 32
    assert not bad, bad


def test_s8_a_state_dir_that_turns_loose_after_the_start_is_noticed_at_the_next_request(rigs):
    rig = rigs(timeout=20)
    os.chmod(rig.state, 0o755)
    h = rig.call(args=ARGS)
    h.wait(10)
    assert h.refused and rig.up.calls == []
    assert last_denial(rig)["reason"] == "inbox unavailable"
    assert not [n for n in listing(rig.state) if n.endswith(".req.json")]
    os.chmod(rig.state, 0o700)
    os.chmod(rig.state / "approvals.key", 0o644)
    h2 = rig.call(args=ARGS)
    h2.wait(10)
    assert h2.refused and last_denial(rig)["reason"] == "inbox unavailable"


def test_s8_a_state_dir_that_turns_loose_before_the_decision_is_noticed(rigs):
    rig = rigs(timeout=20)
    h = rig.call(args=ARGS)
    req = rig.wait_request()
    rig.put_dec(req, dec_v2(rig.key, req, "grant", "cli"))
    os.chmod(rig.state / "approvals.key", 0o644)
    h.wait(15)
    assert h.refused and rig.up.calls == []
    assert last_denial(rig)["reason"] == "inbox unavailable"


def test_s8_a_person_who_declines_does_not_lock_the_session(rigs):
    rig = rigs(timeout=20)
    rig.policy.max_rejected = 3
    for i in range(6):
        h = rig.call(args={"ids": [i]})
        req = rig.wait_request(exclude=[r["id"] for r in rig.requests() if ik.dec_path(rig.state, r["id"]).exists()])
        rig.put_dec(req, dec_v2(rig.key, req, "deny", "cli"))
        h.wait(15)
        assert h.refused and "session locked" not in h.text
        time.sleep(0.1)
    assert rig.gw._locked is False and rig.gw.session.rejected == 0


def test_s8_automatic_denials_still_count_against_max_rejected(rigs):
    rig = rigs(timeout=1)
    rig.policy.max_rejected = 3
    for i in range(3):
        h = rig.call(args={"ids": [i]})
        h.wait(15)
        assert h.refused
    assert rig.gw._locked is True


# =========================================================================== S9: the files and the server
def _request_text(req: dict, tweak) -> str:
    return tweak(json.dumps(req))


def test_s9_a_request_file_with_a_repeated_key_is_not_shown(tmp_path):
    from mcpwarden_gate import inbox as ib
    st = make_state(tmp_path, "st")
    rid = secrets.token_hex(16)
    req = make_req(st, id=rid)
    p = ik.approvals_dir(st) / f"{rid}.req.json"
    text = p.read_text()
    p.write_text(text.replace('"tool":', '"tool": "evil.tool", "tool":', 1) if '"tool":' in text
                 else text.replace('"tool"', '"tool": "evil.tool", "tool"', 1))
    shown, invalid = ib.list_requests(st)
    assert shown == [] and invalid == 1


def test_s9_a_request_file_with_nan_or_infinity_is_not_shown(tmp_path):
    from mcpwarden_gate import inbox as ib
    st = make_state(tmp_path, "st")
    rid = secrets.token_hex(16)
    make_req(st, id=rid)
    p = ik.approvals_dir(st) / f"{rid}.req.json"
    p.write_text(p.read_text().replace('"preview":', '"junk": NaN, "preview":', 1))
    shown, invalid = ib.list_requests(st)
    assert shown == [] and invalid == 1


def test_s9_approve_list_prints_the_readable_form_of_every_request_and_decides_nothing(tmp_path):
    st = make_state(tmp_path, "st")
    pol = write_policy(tmp_path / "p.toml", state=st)
    marks = []
    for i in range(3):
        m = "MARK" + ik.unique_token(10)
        marks.append(m)
        make_req(st, form={"message": f"An agent wants to call mail.delete_emails. {m}\nApprove this one call?",
                           "facts": {"tool": "mail.delete_emails", "foreign": [f"evil{i}.test"]}},
                 preview={"ids": f"[{i}]"}, reason=f"because {i}")
    r = run_cli(["--policy", pol, "--list"], cwd=tmp_path)
    out = (r.stdout + r.stderr).decode()
    assert r.returncode == 0
    for m in marks:
        assert m in out
    assert "evil0.test" in out and "evil2.test" in out
    assert not [n for n in listing(st) if n.endswith(".dec.json")]
