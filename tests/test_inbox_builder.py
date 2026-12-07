"""Smoke tests of the Builder for stage 5b, the local approvals inbox (docs/SPEC-inbox.md).

Not the acceptance suite (that is the spec tester's): one or two checks per part, so that a break shows at once.
The gateway runs with a fake upstream; the dashboard runs as a subprocess.
"""

from __future__ import annotations

import hmac
import io
import json
import os
import re
import secrets
import shutil
import socket
import stat
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from mcpwarden_gate import __main__ as cli
from mcpwarden_gate import inbox as ib
from mcpwarden_gate.audit import Audit, args_digest
from mcpwarden_gate.config import Policy
from mcpwarden_gate.gateway import Gateway
from mcpwarden_gate.policy import derive

ROOT = Path(__file__).resolve().parents[1]
ARGS = {"ids": [1], "note": "ghp_abcdefghijklmnopqrstuvwxyz0123456789 and SECRETWORD-42"}
CALL = {"name": "mail.delete_emails", "arguments": ARGS}


class Upstream:
    def __init__(self):
        self.calls = []

    def request(self, method, params):
        self.calls.append(params)
        return {"content": [{"type": "text", "text": "done"}]}

    def close(self):
        pass


def make_policy(tmp_path: Path, timeout: int = 5, state: Path | None = None, approval: str = "inbox") -> Path:
    state = state or tmp_path / "state"
    text = (ROOT / "tests" / "fixture.toml").read_text()
    text = text.replace("[gateway]\n", f'[gateway]\nroot = "{ROOT.as_posix()}"\nstate_dir = "{state.as_posix()}"\nstate_dir_unsafe_ok = true\n'
                                       f'approval_timeout = {timeout}\n', 1)
    text = text.replace('approval = "stamp"', f'approval = "{approval}"').replace('audit_log = "audit.jsonl"\n', "")
    path = tmp_path / "gw.toml"
    path.write_text(text)
    shutil.copy(ROOT / "mcp.lock.json", tmp_path / "mcp.lock.json")
    return path


def make_gateway(tmp_path: Path, **kw):
    policy = Policy.load(make_policy(tmp_path, **kw))
    gw = Gateway(policy, "assistant", stdin=io.StringIO(), stdout=io.StringIO(), audit=Audit(None))
    up = Upstream()
    gw.tools = {"mail.delete_emails": (derive("internal", {"name": "delete_emails"},
                                              policy.servers["mail"].tools["delete_emails"], "mail.delete_emails"), {})}
    gw.upstreams = {"mail": up}
    return gw, up, policy


def call_in_thread(gw, params=CALL):
    out = {}
    t = threading.Thread(target=lambda: out.update(r=gw.call(params, False)), daemon=True)
    t.start()
    return t, out


def open_requests(state: Path, wait: float = 5.0):
    end = time.time() + wait
    while time.time() < end:
        reqs, _ = ib.list_requests(state)
        if reqs:
            return reqs
        time.sleep(0.05)
    raise AssertionError("no request appeared")


def events(gw, name):
    return [e for e in gw.audit.events if e["event"] == name]


@pytest.fixture
def state_of():
    return lambda policy: policy.state_dir


# ---------------------------------------------------------------------------------- protocol
def test_grant_runs_the_call_and_everything_is_cleaned_up(tmp_path):
    gw, up, policy = make_gateway(tmp_path)
    t, out = call_in_thread(gw)
    (req,) = open_requests(policy.state_dir)
    assert req["tool"] == "mail.delete_emails" and req["control"] == "destructive"
    assert req["args_sha256"] == args_digest(ARGS) and req["labels_before"] == ["D"]
    assert req["args_names"] == ["ids", "note"] and "message" in req["form"] and req["expires_ts"] > req["created_ts"]
    assert "SECRETWORD-42" in json.dumps(req["preview"]) and "ghp_abc" not in json.dumps(req)
    ib.write_decision(policy.state_dir, req["id"], "grant", "cli")
    t.join(5)
    assert out["r"].get("isError") is None and up.calls
    asked, granted = events(gw, "approval_requested")[0], events(gw, "approval_granted")[0]
    assert asked["mode"] == "inbox" and asked["request_id"] == req["id"]
    assert granted["request_id"] == req["id"] and granted["via"] == "cli"
    assert list((policy.state_dir / "approvals").iterdir()) == []
    log = json.dumps(gw.audit.events)
    assert "SECRETWORD-42" not in log and "ghp_" not in log


def test_deny_blocks_and_is_logged(tmp_path):
    gw, up, policy = make_gateway(tmp_path)
    t, out = call_in_thread(gw)
    (req,) = open_requests(policy.state_dir)
    ib.write_decision(policy.state_dir, req["id"], "deny", "ui")
    t.join(5)
    assert out["r"]["isError"] and not up.calls
    d = events(gw, "approval_denied")[0]
    assert (d["request_id"], d["via"], d["reason"]) == (req["id"], "ui", "declined")
    assert events(gw, "call_blocked") and not events(gw, "approval_granted")


def test_no_decision_is_a_timeout_denial(tmp_path):
    gw, up, policy = make_gateway(tmp_path, timeout=1)
    t0 = time.time()
    out = gw.call(CALL, False)
    assert out["isError"] and not up.calls and time.time() - t0 < 4
    assert events(gw, "approval_denied")[0]["reason"] == "timeout"
    assert list((policy.state_dir / "approvals").iterdir()) == []


def forge(policy, req, **change):
    key = ib.read_key(policy.state_dir)
    doc = {"v": 1, "id": req["id"], "decision": "grant", "args_sha256": req["args_sha256"], "decided_ts": time.time(),
           "via": "cli", "display_sha256": req["display_sha256"]}
    doc["mac"] = ib.decision_mac(key, id=req["id"], tool=req["tool"], session_id=req["session_id"],
                                 args_sha256=req["args_sha256"], decision=doc["decision"], created_ts=req["created_ts"],
                                 via="cli", display_sha256=req["display_sha256"])
    doc.update(change)
    (policy.state_dir / "approvals" / f"{req['id']}.dec.json").write_text(json.dumps(doc))


@pytest.mark.parametrize("change,reason", [({"mac": "0" * 64}, "bad signature"),
                                           ({"args_sha256": "f" * 16}, "mismatch"),
                                           ({"id": "a" * 32}, "mismatch"),
                                           ({"decision": "maybe"}, "malformed")])
def test_a_wrong_decision_is_denied_never_allowed(tmp_path, change, reason):
    gw, up, policy = make_gateway(tmp_path)
    t, out = call_in_thread(gw)
    (req,) = open_requests(policy.state_dir)
    forge(policy, req, **change)
    t.join(5)
    assert out["r"]["isError"] and not up.calls
    assert events(gw, "approval_denied")[0]["reason"] == reason


def test_a_decision_is_bound_to_the_call_and_used_once(tmp_path):
    gw, up, policy = make_gateway(tmp_path)
    t, out = call_in_thread(gw)
    (req,) = open_requests(policy.state_dir)
    ib.write_decision(policy.state_dir, req["id"], "grant", "cli")
    t.join(5)
    saved = (policy.state_dir / "approvals")
    # the same signed decision, put in front of a second request (other id, other arguments): never honoured
    t2, out2 = call_in_thread(gw, {"name": "mail.delete_emails", "arguments": {"ids": [2]}})
    (req2,) = open_requests(policy.state_dir)
    assert req2["id"] != req["id"]
    forge(policy, req2, id=req["id"], mac=ib.decision_mac(ib.read_key(policy.state_dir), id=req["id"], tool=req["tool"],
                                                         session_id=req["session_id"], args_sha256=req["args_sha256"],
                                                         decision="grant", created_ts=req["created_ts"],
                                                         via="cli", display_sha256=req["display_sha256"]))
    t2.join(5)
    assert out2["r"]["isError"] and len(up.calls) == 1 and saved.is_dir()


@pytest.mark.parametrize("kind", ["fifo", "symlink", "directory", "big", "json"])
def test_a_decision_file_of_the_wrong_kind_is_a_denial(tmp_path, kind):
    gw, up, policy = make_gateway(tmp_path)
    t, out = call_in_thread(gw)
    (req,) = open_requests(policy.state_dir)
    path = policy.state_dir / "approvals" / f"{req['id']}.dec.json"
    if kind == "fifo":
        os.mkfifo(path)
    elif kind == "symlink":
        target = tmp_path / "elsewhere.json"
        target.write_text("{}")
        os.symlink(target, path)
    elif kind == "directory":
        path.mkdir()
    elif kind == "big":
        path.write_bytes(b" " * (ib.MAX_FILE + 10))
    else:
        path.write_text("{not json")
    t.join(5)
    assert out["r"]["isError"] and not up.calls
    assert events(gw, "approval_denied")[0]["reason"] == "malformed"


def test_a_decision_that_was_there_before_the_request_is_not_honoured(tmp_path, monkeypatch):
    gw, up, policy = make_gateway(tmp_path)
    rid = "c" * 32
    monkeypatch.setattr(secrets, "token_hex", lambda n=32: rid if n == 16 else "d" * (2 * n))
    (policy.state_dir / "approvals" / f"{rid}.dec.json").write_text('{"v":1}')
    out = gw.call(CALL, False)
    assert out["isError"] and not up.calls


def test_the_inbox_holds_at_most_100_requests(tmp_path):
    gw, up, policy = make_gateway(tmp_path)
    for i in range(ib.MAX_OPEN):
        (policy.state_dir / "approvals" / f"{i:032x}.req.json").write_text("{}")
    out = gw.call(CALL, False)
    assert out["isError"] and not up.calls
    assert events(gw, "approval_denied")[0]["reason"] == "inbox full"


def test_state_dir_and_key_rights_are_checked_at_the_start(tmp_path):
    gw, _, policy = make_gateway(tmp_path)           # creates the directory and the key
    state = policy.state_dir
    assert stat.S_IMODE(state.stat().st_mode) == 0o700 and stat.S_IMODE((state / "approvals.key").stat().st_mode) == 0o600
    (state / "approvals.key").chmod(0o644)
    with pytest.raises(ib.InboxError):
        Gateway(policy, "assistant", stdin=io.StringIO(), stdout=io.StringIO(), audit=Audit(None))
    (state / "approvals.key").chmod(0o600)
    state.chmod(0o755)
    with pytest.raises(ib.InboxError):
        Gateway(policy, "assistant", stdin=io.StringIO(), stdout=io.StringIO(), audit=Audit(None))
    state.chmod(0o700)
    Gateway(policy, "assistant", stdin=io.StringIO(), stdout=io.StringIO(), audit=Audit(None))


def test_inbox_needs_a_timeout_and_a_known_value(tmp_path):
    bad = make_policy(tmp_path, timeout=0)
    with pytest.raises(ValueError, match="approval_timeout"):
        Policy.load(bad)


# ---------------------------------------------------------------------------------- CLI
def run_cli(argv, monkeypatch, capsys, tty=None, stdin_text=""):
    monkeypatch.setattr(sys, "stdin", io.StringIO(stdin_text))
    if tty is not None:
        monkeypatch.setattr(sys.stdin, "isatty", lambda: tty)
    rc = cli.main(argv)
    cap = capsys.readouterr()
    return rc, cap.out, cap.err


def test_cli_init_list_deny_by_default_and_grant(tmp_path, monkeypatch, capsys):
    policy_file = make_policy(tmp_path)
    rc, out, _ = run_cli(["approve", "--policy", str(policy_file), "--init"], monkeypatch, capsys)
    assert rc == 0 and "key: created" in out
    gw, up, policy = make_gateway(tmp_path)
    t, res = call_in_thread(gw)
    open_requests(policy.state_dir)
    # without a terminal: shows the request, decides nothing, exit 3
    rc, out, err = run_cli(["approve", "--policy", str(policy_file)], monkeypatch, capsys, tty=False)
    assert rc == 3 and "mail.delete_emails" in out and "needs a person" in err
    assert len(ib.list_requests(policy.state_dir)[0]) == 1
    rc, out, _ = run_cli(["approve", "--policy", str(policy_file), "--list"], monkeypatch, capsys, tty=False)
    assert rc == 0 and "mail.delete_emails" in out
    # Enter is deny
    rc, out, _ = run_cli(["approve", "--policy", str(policy_file)], monkeypatch, capsys, tty=True, stdin_text="\n")
    assert rc == 0 and "recorded: denied" in out
    t.join(5)
    assert res["r"]["isError"] and events(gw, "approval_denied")[0]["via"] == "cli"
    t, res = call_in_thread(gw)
    open_requests(policy.state_dir)
    rc, out, _ = run_cli(["approve", "--policy", str(policy_file), "--once"], monkeypatch, capsys, tty=True, stdin_text="g\n")
    assert "recorded: granted" in out
    t.join(5)
    assert res["r"].get("isError") is None and len(up.calls) == 1


def test_cli_makes_foreign_text_visible_and_ignores_the_old_queue_file(tmp_path, monkeypatch, capsys):
    policy_file = make_policy(tmp_path)
    (tmp_path / "pending-approvals.jsonl").write_text(json.dumps({"id": "x", "tool": "old.tool", "status": "pending"}) + "\n")
    gw, up, policy = make_gateway(tmp_path)
    t, res = call_in_thread(gw, {"name": "mail.delete_emails", "arguments": {"ids": [1], "note": "evil\x1b[2J‮"}})
    open_requests(policy.state_dir)
    rc, out, _ = run_cli(["approve", "--policy", str(policy_file)], monkeypatch, capsys, tty=False)
    assert rc == 3 and "\x1b" not in out and "‮" not in out and "old.tool" not in out
    (req,) = ib.list_requests(policy.state_dir)[0]
    ib.write_decision(policy.state_dir, req["id"], "deny", "cli")
    t.join(5)


# ---------------------------------------------------------------------------------- dashboard
def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class UI:
    def __init__(self, args):
        env = {**os.environ, "PYTHONPATH": f"{ROOT / 'src'}:{ROOT / 'ui' / 'src'}"}
        self.proc = subprocess.Popen([sys.executable, "-m", "mcpwarden_ui", "--no-open", "--port", "0", *args], env=env,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        line = self.proc.stdout.readline()
        m = re.search(r"http://127\.0\.0\.1:(\d+)/#t=([\w-]+)", line)
        assert m, (line, self.proc.poll())
        self.port, self.token = int(m.group(1)), m.group(2)
        self.csrf = None

    def req(self, path, method="GET", body=None, headers=None, token=True, origin=True, ctype=True, csrf=None):
        h = {"Host": f"127.0.0.1:{self.port}"}
        if token:
            h["Authorization"] = f"Bearer {self.token}"
        if method == "POST":
            if origin:
                h["Origin"] = f"http://127.0.0.1:{self.port}"
            if ctype:
                h["Content-Type"] = "application/json"
            if csrf is not False:
                h["X-MWG-CSRF"] = csrf or self.csrf or ""
        h.update(headers or {})
        data = body if isinstance(body, bytes) or body is None else json.dumps(body).encode()
        r = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}", data=data, method=method, headers=h)
        try:
            with urllib.request.urlopen(r, timeout=10) as resp:
                return resp.status, json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as e:
            raw = e.read()
            try:
                return e.code, json.loads(raw)
            except ValueError:
                return e.code, {}

    def stop(self):
        self.proc.terminate()
        try:
            self.proc.wait(5)
        except subprocess.TimeoutExpired:
            self.proc.kill()


@pytest.fixture
def ui_inbox(tmp_path):
    policy_file = make_policy(tmp_path)
    (tmp_path / "audit.jsonl").write_text("")
    gw, up, policy = make_gateway(tmp_path)
    ui = UI(["--policy", str(policy_file), "--log", str(tmp_path / "audit.jsonl"), "--inbox"])
    ui.csrf = ui.req("/api/v1/inbox/csrf")[1]["csrf"]
    yield gw, up, policy, ui
    ui.stop()


def test_dashboard_without_inbox_stays_read_only_and_opens_nothing(tmp_path):
    (tmp_path / "audit.jsonl").write_text("")
    ui = UI(["--log", str(tmp_path / "audit.jsonl")])
    try:
        assert ui.req("/api/v1/inbox/" + "a" * 32 + "/decision", "POST", {"decision": "grant"})[0] == 405
        assert ui.req("/api/v1/inbox")[0] == 404
    finally:
        ui.stop()


def test_dashboard_end_to_end_decision_reaches_the_gateway(ui_inbox):
    gw, up, policy, ui = ui_inbox
    t, out = call_in_thread(gw)
    end = time.time() + 5
    while time.time() < end:
        code, body = ui.req("/api/v1/inbox")
        if body.get("requests"):
            break
        time.sleep(0.1)
    (r,) = body["requests"]
    assert code == 200 and r["tool"] == "mail.delete_emails" and 0 < r["remaining_s"] <= 5 and body["invalid"] == 0
    assert {"id", "created_ts", "expires_ts", "control", "reason", "labels_before", "args_names", "destinations", "form",
            "preview"} <= set(r)
    path = f"/api/v1/inbox/{r['id']}/decision"
    assert ui.req(path, "POST", {"decision": "grant"}, token=False)[0] == 401
    assert ui.req(path, "POST", {"decision": "grant"}, csrf="wrong")[0] == 403
    assert ui.req(path, "POST", {"decision": "grant"}, origin=False)[0] == 403
    assert ui.req(path, "POST", {"decision": "grant"}, headers={"Origin": "http://evil.example"})[0] == 403
    assert ui.req(path, "POST", {"decision": "grant"}, ctype=False)[0] == 415
    assert ui.req(path, "POST", {"decision": "perhaps"})[0] == 400
    assert ui.req(path, "POST", b"x" * 2000)[0] == 400
    assert ui.req("/api/v1/inbox/zz/decision", "POST", {"decision": "grant"})[0] == 404
    assert ui.req(path, "POST", {"decision": "grant"}) == (200, {"ok": True})
    t.join(5)
    assert out["r"].get("isError") is None and len(up.calls) == 1
    assert events(gw, "approval_granted")[0]["via"] == "ui"
    assert ui.req(path, "POST", {"decision": "grant"})[0] in (404, 409)      # replay: gone, or not yet picked up


def test_dashboard_post_rate_limit(ui_inbox):
    _, _, _, ui = ui_inbox
    codes = [ui.req(f"/api/v1/inbox/{'b' * 32}/decision", "POST", {"decision": "deny"})[0] for _ in range(9)]
    assert codes[:5] == [404] * 5 and 429 in codes
