"""Smoke tests of mcpwarden-ui (builder): real HTTP requests to a server in a subprocess."""

from __future__ import annotations

import http.client
import json
import re
import socket
import subprocess
import sys
from pathlib import Path

import pytest

from mcpwarden_gate.audit import Audit

from uihelpers import ENTRY_CSS, ENTRY_JS, FAVICON, frontend_sources

ROOT = Path(__file__).resolve().parents[2]
STATIC = ROOT / "ui" / "src" / "mcpwarden_ui" / "static"
ENV = {"PYTHONPATH": f"{ROOT / 'src'}:{ROOT / 'ui' / 'src'}", "PATH": "/usr/bin:/bin"}


def _make_log(directory: Path) -> str:
    a = Audit(directory, directory=True)
    a.profile = "assistant"
    a.log("session_start", policy_sha256="a" * 64, lock_sha256="", gateway_version="t")
    for i in range(5):
        a.log("call_allowed", tool="files.read", labels=["D"], labels_before=["D"], destinations=["x.example"])
    a.log("call_blocked", tool="mail.send", control="rule_of_two", reason="<b>no</b>‮", labels=["D", "U"], labels_before=["D", "U"])
    a.log("session_end", labels=["D", "U"])
    return a.session_id


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    d = tmp_path_factory.mktemp("log")
    sid = _make_log(d)
    proc = subprocess.Popen([sys.executable, "-m", "mcpwarden_ui", "--log", str(d), "--port", "0", "--no-open"],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=ENV)
    line = proc.stdout.readline()
    m = re.search(r"http://127\.0\.0\.1:(\d+)/#t=([A-Za-z0-9_-]+)", line)
    assert m, line
    yield {"port": int(m.group(1)), "token": m.group(2), "sid": sid, "line": line}
    proc.terminate()
    proc.wait(timeout=10)


def get(srv, path, headers=None, method="GET", token=True, host=None):
    c = http.client.HTTPConnection("127.0.0.1", srv["port"], timeout=10)
    h = {"Host": host or f"127.0.0.1:{srv['port']}"}
    if token:
        h["Authorization"] = f"Bearer {srv['token']}"
    h.update(headers or {})
    c.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
    for k, v in h.items():
        c.putheader(k, v)
    c.endheaders()
    r = c.getresponse()
    body = r.read()
    return r.status, {k.lower(): v for k, v in r.getheaders()}, body


def test_start_line_and_health(server):
    assert re.search(r"http://127\.0\.0\.1:\d+/#t=", server["line"]), server["line"]
    st, h, body = get(server, "/api/v1/health")
    assert st == 200 and json.loads(body)["ok"] is True


def test_token_and_headers(server):
    assert get(server, "/api/v1/model", token=False)[0] == 401
    assert get(server, "/api/v1/model", headers={"Authorization": "Bearer nope"}, token=False)[0] == 401
    st, h, _ = get(server, "/api/v1/model")
    assert st == 200
    assert h["cache-control"] == "no-store" and h["x-content-type-options"] == "nosniff"
    assert h["referrer-policy"] == "no-referrer" and h["x-frame-options"] == "DENY"
    assert h["cross-origin-resource-policy"] == "same-origin"
    assert not [k for k in h if k.startswith("access-control")]


def test_host_origin_method(server):
    assert get(server, "/api/v1/health", host="evil.example")[0] == 421
    assert get(server, "/api/v1/health", host=f"localhost.evil:{server['port']}")[0] == 421
    assert get(server, "/api/v1/health", headers={"Origin": "http://evil.example"})[0] == 403
    assert get(server, "/api/v1/health", headers={"Origin": "null"})[0] == 403
    assert get(server, "/api/v1/health", headers={"Sec-Fetch-Site": "cross-site"})[0] == 403
    st, h, _ = get(server, "/api/v1/health", method="POST")
    assert st == 405 and h["allow"] == "GET, HEAD"
    assert get(server, "/api/v1/health", method="HEAD")[0] == 200


def test_static_files_and_csp(server):
    st, h, body = get(server, "/", token=False)
    assert st == 200 and b"<script" in body
    csp = h["content-security-policy"]
    assert "unsafe" not in csp and "script-src 'self'" in csp and "frame-ancestors 'none'" in csp
    assert "font-src 'self'" in csp                                    # the fonts are served by this server
    for p in (ENTRY_JS, ENTRY_CSS, FAVICON, "/theme-init.js", "/manifest.json"):
        assert get(server, p, token=False)[0] == 200, p
    for p in ("/../server.py", "/%2e%2e/server.py", "/static/index.html", "//" + ENTRY_JS.lstrip("/"), ENTRY_JS + "/", "/__init__.py", "/api"):
        assert get(server, p, token=False)[0] in (404, 401), p


def test_model_sessions_and_pagination(server):
    st, _, body = get(server, "/api/v1/model")
    m = json.loads(body)
    assert "events" not in m and m["summary"]["sessions"] == 1 and m["summary"]["blocked"] == 1
    st, _, body = get(server, f"/api/v1/sessions/{server['sid']}?limit=3")
    p = json.loads(body)
    assert len(p["events"]) == 3 and p["truncated"] is True
    st, _, body = get(server, f"/api/v1/sessions/{server['sid']}?after={p['next_after']}&limit=100")
    q = json.loads(body)
    assert q["events"][0]["seq"] == p["next_after"] + 1 and q["truncated"] is False
    assert get(server, "/api/v1/sessions/nothex")[0] == 404
    assert get(server, f"/api/v1/sessions/{server['sid']}?limit=x")[0] == 400


def test_no_raw_dangerous_characters(server):
    _, _, body = get(server, f"/api/v1/sessions/{server['sid']}")
    assert b"\xe2\x80\xae" not in body and "\\u202e" in body.decode()


def test_policy_unknown_without_policy(server):
    assert json.loads(get(server, "/api/v1/policy")[2]) == {"known": False}


def test_stream_first_event(server):
    c = http.client.HTTPConnection("127.0.0.1", server["port"], timeout=10)
    c.request("GET", "/api/v1/stream", headers={"Authorization": f"Bearer {server['token']}"})
    r = c.getresponse()
    assert r.status == 200 and r.getheader("Content-Type").startswith("text/event-stream")
    first = b""
    while b"\n\n" not in first:
        first += r.read1(1024)
    assert first.startswith(b"event: update\n") and b'"changed":true' in first
    c.close()


def test_frontend_source_rules():
    """The D5 ban list over OUR source (the bundle contains library code, see test_ui_frontend_static.py)."""
    banned = ["dangerouslySetInnerHTML", "innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "javascript:",
              "sessionStorage"]
    for name, text in frontend_sources().items():
        for word in banned:
            assert word not in text, (name, word)
        assert not re.search(r"\beval\s*\(|new\s+Function\b", text), name
        assert not re.search(r"set(Timeout|Interval)\(\s*[\"'`]", text)
        assert not re.search(r"\.(href|src)\s*=[^=]", text)
        if "localStorage" in text:
            assert name == "lib/prefs.ts", name                       # the theme, never the token
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    assert not re.search(r"<script(?![^>]*\bsrc=)", html) and " style=" not in html and "onclick" not in html


def test_exit_codes(tmp_path, server):
    def run(*args):
        return subprocess.run([sys.executable, "-m", "mcpwarden_ui", "--no-open", *args], capture_output=True, text=True,
                              env=ENV, timeout=20)
    assert run("--log", str(tmp_path / "missing"), "--port", "0").returncode == 2
    busy = socket.socket()
    busy.bind(("127.0.0.1", 0))
    busy.listen()
    try:
        r = run("--log", str(tmp_path), "--port", str(busy.getsockname()[1]))
        assert r.returncode == 2
    finally:
        busy.close()


def test_approver_token_is_masked_in_stdout(tmp_path):
    """Approver/viewer tokens printed to stdout must show only first 8 chars + ellipsis."""
    d = tmp_path / "log"
    d.mkdir()
    _make_log(d)
    full_token = "abcdef1234567890abcdef1234567890ab"  # 34 chars
    proc = subprocess.Popen(
        [sys.executable, "-m", "mcpwarden_ui", "--log", str(d), "--port", "0",
         "--no-open", "--approver-token", full_token],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=ENV,
    )
    # Server prints exactly 2 lines to stdout: Admin URL and Approver masked token
    line1 = proc.stdout.readline()
    line2 = proc.stdout.readline()
    proc.terminate()
    proc.wait(timeout=10)
    stdout = line1 + line2
    # Must NOT contain the full token
    assert full_token not in stdout, f"Full token leaked in stdout: {stdout!r}"
    # Must contain the masked prefix (first 8 chars)
    assert "abcdef12" in stdout, f"Masked prefix not found in stdout: {stdout!r}"
    # Must contain the ellipsis marker
    assert "…" in stdout, f"Ellipsis not found in stdout: {stdout!r}"


def test_mcpwarden_mcp_env_var_token(tmp_path):
    """mcpwarden-mcp must accept MCPWARDEN_TOKEN env var when --token is not given."""
    env = dict(ENV, MCPWARDEN_TOKEN="dummytokenvalue")
    # Without a running dashboard this will fail on HTTP, but it must NOT fail on 'missing token'
    proc = subprocess.run(
        [sys.executable, "-m", "mcpwarden_ui.mcp_server", "--url", "http://127.0.0.1:19999"],
        capture_output=True, text=True, env=env, timeout=5,
        input="",  # EOF on stdin causes mcp stdio to exit quickly
    )
    # Should NOT print the "provide --token" error
    assert "provide --token" not in proc.stderr, f"Token env var not picked up: {proc.stderr!r}"


def test_mcpwarden_mcp_no_token_exits_with_error():
    """mcpwarden-mcp with no --token and no env var must exit with code 1 and an error message."""
    env = {k: v for k, v in ENV.items() if k not in ("MCPWARDEN_TOKEN", "MCPWARDEN_MCP_TOKEN")}
    proc = subprocess.run(
        [sys.executable, "-m", "mcpwarden_ui.mcp_server", "--url", "http://127.0.0.1:19999"],
        capture_output=True, text=True, env=env, timeout=5,
    )
    assert proc.returncode == 1
    assert "provide --token" in proc.stderr
