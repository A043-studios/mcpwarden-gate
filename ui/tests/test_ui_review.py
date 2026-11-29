"""Findings A1 to A14 of review 4b (docs/SPEC-ui.md, "Entscheidungen (Review 4b)").

Every test here failed against the reviewed code (red tests first). Anything that can hang runs in a child
process with a timeout. The logic of the page that needs no DOM (``static/logic.js``: validation, paging step,
signatures, fragment parsing, text tables) is run with node when it is available; the DOM parts (focus
restore) were checked in the built-in browser (see the report).
"""

from __future__ import annotations

import json
import os
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import textwrap
import time
from pathlib import Path

import pytest

from uihelpers import (REPO, SID1, SID2, SessionWriter, allowed, blocked, dangerous, ev_row, http_raw, rows, run_cli,
                       server_env, start_server, walk_strings, write_log)

STATIC = REPO / "ui" / "src" / "mcpwarden_ui" / "static"
HAVE_NODE = shutil.which("node") is not None
node_only = pytest.mark.skipif(not HAVE_NODE, reason="node not available")
CALL = dict(control="egress", reason="ok", destinations=[], args_sha256="0" * 16)


def first_status(raw: bytes) -> bytes:
    return raw.split(b"\r\n", 1)[0]


def raw_get(port: int, target: str, *, token: str | None = None, extra: str = "", timeout: float = 5.0) -> bytes:
    """The bytes the server sends for one raw GET (an empty answer is the failure under test)."""
    head = f"GET {target} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
    if token:
        head += f"Authorization: Bearer {token}\r\n"
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    try:
        s.sendall((head + extra + "Connection: close\r\n\r\n").encode("latin-1"))
        out = b""
        try:
            while True:
                c = s.recv(65536)
                if not c:
                    break
                out += c
        except OSError:
            pass
        return out
    finally:
        s.close()


@pytest.fixture
def small(tmp_path):
    return write_log(tmp_path / "s.jsonl", rows(SID1, [allowed(0), allowed(1)], ts0=time.time() - 30))


# =========================================================================== A1: no token in the browser's argv
@pytest.fixture
def fake_browser(tmp_path):
    out = tmp_path / "browser-argv.log"
    script = tmp_path / "fakebrowser.sh"
    script.write_text(f'#!/bin/sh\necho "$@" >> "{out}"\n')
    script.chmod(0o755)
    return script, out


def start_opening(log, fake_browser, **kw):
    script, out = fake_browser
    srv = start_server(log, no_open=False, env={"BROWSER": f"{script} %s", "DISPLAY": ":0"}, **kw)
    end = time.time() + 10
    while time.time() < end and not (out.exists() and out.read_text().strip()):
        time.sleep(0.1)
    return srv, out


def test_a1_the_browser_gets_a_one_time_code_not_the_token(small, fake_browser):
    srv, out = start_opening(small, fake_browser)
    try:
        argv = out.read_text().strip()
        assert argv, "the browser was not started"
        assert srv.token not in argv, "the token is in the argv of the browser starter"
        m = re.fullmatch(rf"http://127\.0\.0\.1:{srv.port}/#c=([A-Za-z0-9_-]{{22}})", argv)
        assert m, argv
        assert srv.stdout_text.count(srv.token) == 1, "the token must be on stdout exactly once"
        assert srv.token not in srv.stderr_text
    finally:
        srv.stop()


def test_a1_the_code_is_exchanged_once_for_the_token(small, fake_browser):
    srv, out = start_opening(small, fake_browser)
    try:
        code = re.search(r"#c=([A-Za-z0-9_-]+)", out.read_text()).group(1)
        assert srv.token != code
        r = http_raw(srv.port, "GET", "/api/v1/handoff", headers={"X-Handoff": code})
        assert r.status == 200, r
        assert r.json() == {"token": srv.token}
        assert r.header("cache-control") == "no-store" and "access-control-allow-origin" not in r.headers
        again = http_raw(srv.port, "GET", "/api/v1/handoff", headers={"X-Handoff": code})
        assert again.status == 401 and srv.token not in again.text
        # the token that came out works
        assert http_raw(srv.port, "GET", "/api/v1/health", token=r.json()["token"]).status == 200
    finally:
        srv.stop()


def test_a1_wrong_codes_are_401_and_five_of_them_kill_the_code(small, fake_browser):
    srv, out = start_opening(small, fake_browser)
    try:
        code = re.search(r"#c=([A-Za-z0-9_-]+)", out.read_text()).group(1)
        assert http_raw(srv.port, "GET", "/api/v1/handoff").status == 401            # no header
        assert http_raw(srv.port, "GET", "/api/v1/handoff", headers={"X-Handoff": ""}).status == 401
        for i in range(5):
            r = http_raw(srv.port, "GET", "/api/v1/handoff", headers={"X-Handoff": f"wrong-{i}"})
            assert r.status == 401
        late = http_raw(srv.port, "GET", "/api/v1/handoff", headers={"X-Handoff": code})
        assert late.status == 401, "the code must be invalid after five wrong attempts"
    finally:
        srv.stop()


def test_a1_the_rules_for_host_origin_and_method_still_hold_on_the_handoff(small, fake_browser):
    srv, out = start_opening(small, fake_browser)
    try:
        code = re.search(r"#c=([A-Za-z0-9_-]+)", out.read_text()).group(1)
        h = {"X-Handoff": code}
        assert http_raw(srv.port, "GET", "/api/v1/handoff", headers=h, host="evil.example").status == 421
        assert http_raw(srv.port, "GET", "/api/v1/handoff", headers={**h, "Origin": "http://evil.example"}).status == 403
        assert http_raw(srv.port, "GET", "/api/v1/handoff", headers={**h, "Sec-Fetch-Site": "cross-site"}).status == 403
        assert http_raw(srv.port, "POST", "/api/v1/handoff", headers=h).status == 405
        # none of the refused requests used the code up
        assert http_raw(srv.port, "GET", "/api/v1/handoff", headers=h).status == 200
    finally:
        srv.stop()


def test_a1_only_the_handoff_is_open_without_a_bearer_token(small, fake_browser):
    srv, out = start_opening(small, fake_browser)
    try:
        code = re.search(r"#c=([A-Za-z0-9_-]+)", out.read_text()).group(1)
        for path in ("/api/v1/model", "/api/v1/health", "/api/v1/policy", "/api/v1/stream", "/api/v1/handoff/x",
                     "/api/v1/sessions/" + SID1):
            r = http_raw(srv.port, "GET", path, headers={"X-Handoff": code})
            assert r.status in (401, 404) and (path == "/api/v1/handoff/x" or r.status == 401), (path, r.status)
    finally:
        srv.stop()


def test_a1_without_a_browser_there_is_no_code(small):
    srv = start_server(small)                                                    # --no-open
    try:
        assert http_raw(srv.port, "GET", "/api/v1/handoff", headers={"X-Handoff": "A" * 22}).status == 401
        assert srv.stdout_text.count(srv.token) == 1
    finally:
        srv.stop()


def test_a1_handoff_class_is_once_only_timed_and_limited():
    from mcpwarden_ui.server import Handoff
    now = [100.0]
    h = Handoff(clock=lambda: now[0])
    code = h.issue()
    assert re.fullmatch(r"[A-Za-z0-9_-]{22}", code)
    assert h.redeem(code) is True and h.redeem(code) is False
    code = h.issue()
    now[0] += 29.9
    assert h.redeem(code) is True
    code = h.issue()
    now[0] += 30.1
    assert h.redeem(code) is False, "a code is valid for 30 seconds"
    code = h.issue()
    for i in range(5):
        assert h.redeem("x" * i) is False
    assert h.redeem(code) is False
    assert h.redeem("") is False and h.redeem(None) is False and h.redeem("a" * 5000) is False


def test_a1_limits_doc_describes_the_code():
    text = (REPO / "docs" / "ui-limits.md").read_text()
    assert "#c=" in text and "handoff" in text.lower() and "Einmal" in text


# =========================================================================== A3: the cursor
def paged(srv, sid, limit):
    got, cursor, pages = [], 0, []
    for _ in range(200):
        r = srv.api(f"/sessions/{sid}?cursor={cursor}&limit={limit}")
        assert r.status == 200, r.text
        d = r.json()
        pages.append(d)
        got += d["events"]
        assert isinstance(d["next_cursor"], int)
        if not d["truncated"]:
            return got, pages
        assert d["next_cursor"] > cursor, "no progress: the client would stand still"
        cursor = d["next_cursor"]
    raise AssertionError("paging does not end")


def odd_seq_log(tmp_path, mutate):
    recs = rows(SID1, [allowed(i, labels=["U"], before=[]) for i in range(8)], ts0=time.time() - 20)
    mutate(recs)
    return write_log(tmp_path / "odd.jsonl", recs)


@pytest.mark.parametrize("name,mutate", [
    ("duplicate", lambda r: r[3].__setitem__("seq", r[2]["seq"])),
    ("invalid", lambda r: (r[3].__setitem__("seq", "x"), r[4].__setitem__("seq", 3.5))),
    ("negative", lambda r: r[5].__setitem__("seq", -4)),
    ("all-same", lambda r: [x.__setitem__("seq", 7) for x in r]),
])
def test_a3_paging_by_cursor_delivers_every_row_exactly_once(tmp_path, server_factory, name, mutate):
    srv = server_factory(odd_seq_log(tmp_path, mutate))
    full = srv.api(f"/sessions/{SID1}?limit=500").json()
    assert len(full["events"]) == 10
    for limit in (1, 3, 4, 10):
        got, pages = paged(srv, SID1, limit)
        assert [e["anchor"] for e in got] == [e["anchor"] for e in full["events"]], (name, limit)
        assert len({e["anchor"] for e in got}) == 10
        assert [p["truncated"] for p in pages][-1] is False
        assert all(p["truncated"] for p in pages[:-1])


def test_a3_next_after_stays_for_compatibility(small, server_factory):
    srv = server_factory(small)
    d = srv.api(f"/sessions/{SID1}").json()
    assert "next_after" in d and d["next_cursor"] == len(d["events"]) == 4


def test_a3_cursor_parameter_is_validated(small, server_factory):
    srv = server_factory(small)
    for q in ("cursor=abc", "cursor=-1", "cursor=", "cursor=1&cursor=2", "cursor=1&after=1", "cursor=1.5"):
        assert srv.api(f"/sessions/{SID1}?{q}").status == 400, q
    far = srv.api(f"/sessions/{SID1}?cursor=999999").json()
    assert far["events"] == [] and far["truncated"] is False and far["next_cursor"] == 4


def test_a3_cursor_follows_a_growing_log(tmp_path, server_factory):
    p = tmp_path / "live.jsonl"
    w = SessionWriter(p, sid=SID1, ts=time.time() - 10)
    w.start()
    for i in range(3):
        w.append("call_allowed", tool=f"a.b{i}", **CALL)
    srv = server_factory(p)
    d = srv.api(f"/sessions/{SID1}?cursor=0").json()
    assert d["next_cursor"] == 4
    w.append("call_allowed", tool="a.new1", **CALL)
    w.append("call_allowed", tool="a.new2", **CALL)
    end = time.time() + 8
    while time.time() < end:
        d2 = srv.api(f"/sessions/{SID1}?cursor=4").json()
        if len(d2["events"]) == 2:
            break
        time.sleep(0.3)
    assert [e["tool"] for e in d2["events"]] == ["a.new1", "a.new2"] and d2["next_cursor"] == 6


def test_a3_a_session_over_the_window_says_what_it_dropped(tmp_path, server_factory):
    recs = rows(SID1, [allowed(i % 5) for i in range(2100)], ts0=time.time() - 3000, step=0.5)
    srv = server_factory(write_log(tmp_path / "big.jsonl", recs))
    d = srv.api(f"/sessions/{SID1}?cursor=0&limit=500").json()
    assert d["events_truncated"] == 102 and d["first_cursor"] == 102
    assert d["events"][0]["seq"] == 102 and d["next_cursor"] == 602
    d = srv.api(f"/sessions/{SID1}?cursor=602&limit=500").json()
    assert d["events"][0]["seq"] == 602


# =========================================================================== A4: the policy view counts what it cuts
def write_policy(tmp_path, *, servers=0, egress=0, tools=0, extra="", tool_name="t", args=0, profiles=0):
    lines = ["[gateway]", 'owner = "o@x.example"',
             "egress_allow = [" + ", ".join(f'"h{i}.example"' for i in range(egress)) + "]"]
    for i in range(servers):
        lines += [f"[servers.s{i:04d}]", 'command = ["python", "x.py"]']
    if tools:
        lines += ["[servers.big]", 'command = ["python", "big.py"]']
        for i in range(tools):
            lines += [f'[servers.big.tools."{tool_name}{i:05d}"]', 'effect = "none"']
            if args:
                lines.append("recipient_args = [" + ", ".join(f'"a{j:03d}{"x" * 70}"' for j in range(args)) + "]")
    for i in range(profiles):
        lines += [f"[profiles.p{i:04d}]", 'allow = ["s0000.x"]']
    lines.append(extra)
    p = tmp_path / "gateway.toml"
    p.write_text("\n".join(lines) + "\n")
    return p


def test_a4_cut_lists_are_counted_not_silent(tmp_path, small, server_factory):
    pol = write_policy(tmp_path, servers=600, egress=600, profiles=520)
    srv = server_factory(small, policy=pol)
    r = srv.api("/policy")
    assert r.status == 200
    d = r.json()
    assert len(d["servers"]) == 500 and d["servers_truncated"] == 100
    assert len(d["egress_allow"]) == 500 and d["egress_allow_truncated"] == 100
    assert len(d["profiles"]) == 500 and d["profiles_truncated"] == 20


def test_a4_uncut_lists_report_zero(tmp_path, small, server_factory):
    srv = server_factory(small, policy=write_policy(tmp_path, servers=3, egress=4))
    d = srv.api("/policy").json()
    assert d["servers_truncated"] == 0 and d["egress_allow_truncated"] == 0 and d["profiles_truncated"] == 0
    assert all(s["tools_truncated"] == 0 for s in d["servers"])


def test_a4_tools_of_one_server_are_counted(tmp_path, small, server_factory):
    srv = server_factory(small, policy=write_policy(tmp_path, tools=620))
    d = srv.api("/policy").json()
    big = next(s for s in d["servers"] if s["name"] == "big")
    assert len(big["tools"]) == 500 and big["tools_truncated"] == 120


def test_a4_the_answer_is_bounded_even_for_the_biggest_policy(tmp_path, small, server_factory):
    # about 3.7 MB of policy: more than the budget of the view, under the limit of the loader (4 MB)
    pol = write_policy(tmp_path, tools=480, args=20, tool_name="t" * 30)
    for i in range(3):
        text = pol.read_text() + "\n".join([f"[servers.more{i}]", 'command = ["x"]'] + [
            f'[servers.more{i}.tools."{"t" * 30}{k:05d}"]\neffect = "none"\nrecipient_args = [' +
            ", ".join(f'"a{j:03d}{"x" * 70}"' for j in range(20)) + "]" for k in range(480)]) + "\n"
        pol.write_text(text)
    assert pol.stat().st_size < 4 * 1024 * 1024, pol.stat().st_size
    srv = server_factory(small, policy=pol)
    r = srv.api("/policy")
    assert r.status == 200, r.text[:200]
    assert len(r.body) <= 5 * 1024 * 1024
    d = r.json()
    assert d["size_truncated"] is True
    assert sum(s["tools_truncated"] for s in d["servers"]) > 0


def test_a4_the_whole_allowlist_is_applied_even_where_the_view_cuts_it(tmp_path, server_factory):
    pol = write_policy(tmp_path, egress=600)
    log = write_log(tmp_path / "l.jsonl", rows(SID1, [allowed(0, host="h599.example"), allowed(1, host="h601.example")],
                                              ts0=time.time() - 10))
    srv = server_factory(log, policy=pol)
    egress = {e["host"]: e["allowed"] for e in srv.model()["egress"]}
    assert egress["h599.example"] is True and egress["h601.example"] is False


def test_a4_the_frontend_says_what_the_policy_view_cut(small):
    views = (STATIC / "views.js").read_text()
    for needle in ("servers_truncated", "egress_allow_truncated", "tools_truncated", "profiles_truncated",
                   "size_truncated", "gekürzt"):
        assert needle in views, needle
    app = (STATIC / "app.js").read_text()
    # the targets view needs the policy too (it says when the allowlist is shown cut but applied in full)
    assert re.search(r'route\.view === "egress"[^}]*policy', app, re.S)


# =========================================================================== A6: no way out without an answer
def test_a6_more_than_eight_query_fields_are_400(small, server_factory):
    srv = server_factory(small)
    many = "&".join(f"a{i}=1" for i in range(9))
    for path in (f"/api/v1/sessions/{SID1}?{many}", f"/api/v1/model?{many}", f"/api/v1/health?{many}"):
        r = http_raw(srv.port, "GET", path, token=srv.token)
        assert r.status in (400, 200), (path, r)
        assert r.status != 0, "empty answer"
    r = http_raw(srv.port, "GET", f"/api/v1/sessions/{SID1}?{many}", token=srv.token)
    assert r.status == 400 and r.json() == {"error": "bad_request"}


ODD_QUERIES = ["?after=%00", "?after=%ff", "?after=1&&limit=2", "?after&limit", "?&&&", "?=", "?%", "?%zz=1",
               "?after=%c0%af", "?a=" + "%ff" * 100, "?" + "a=1&" * 20, "?cursor=%00", "?limit=%e2%82", "?;;;",
               "?after=1;limit=2", "?a%00=1"]


@pytest.mark.parametrize("q", ODD_QUERIES)
def test_a6_every_query_gets_an_http_answer(small, server_factory, q):
    srv = server_factory(small)
    for path in (f"/api/v1/sessions/{SID1}{q}", f"/api/v1/model{q}", f"/api/v1/health{q}", f"/app.js{q}"):
        out = raw_get(srv.port, path, token=srv.token)
        assert out.startswith(b"HTTP/1.1 "), (path, out[:80])
        assert first_status(out)[9:12] in (b"200", b"400", b"404"), (path, first_status(out))


# =========================================================================== A7: a wildcard listener counts
@pytest.mark.parametrize("family,addr", [(socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::")])
def test_a7_a_wildcard_listener_on_the_port_means_exit_2(small, family, addr):
    try:
        s = socket.socket(family)
    except OSError:
        pytest.skip("no such address family")
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind((addr, 0))
        except OSError:
            pytest.skip("cannot bind this wildcard")
        s.listen()
        port = s.getsockname()[1]
        t0 = time.time()
        r = run_cli(["--log", str(small), "--port", str(port), "--no-open"], timeout=15)
        assert r.returncode == 2, (r.returncode, r.stdout[:100], r.stderr[:200])
        assert b"port" in r.stderr.lower() and b"Traceback" not in r.stderr
        assert time.time() - t0 < 10
        assert b"listening" not in r.stdout
    finally:
        s.close()


def test_a7_a_free_port_still_starts_and_restarts_quickly(small):
    srv = start_server(small)
    port = srv.port
    for _ in range(5):                                       # the server closes each connection first: TIME_WAIT on the port
        assert srv.api("/health").status == 200
    srv.stop()
    srv2 = start_server(small, port=port)                    # the same port again right after (so SO_REUSEADDR stays)
    try:
        assert srv2.port == port
    finally:
        srv2.stop()


# =========================================================================== A8: the bearer token is compared exactly
def test_a8_whitespace_around_the_token_is_401(small, server_factory):
    srv = server_factory(small)
    t = srv.token
    for value in (f"Bearer  {t}", f"Bearer {t} ", f"Bearer\t{t}", f"Bearer {t}\t", f"Bearer   {t}", f"Bearer{t}",
                  f" Bearer {t}x"):
        r = http_raw(srv.port, "GET", "/api/v1/health", headers={"Authorization": value})
        assert r.status == 401, repr(value)
    for value in (f"Bearer {t}", f"bearer {t}", f"BEARER {t}", f"BeArEr {t}"):
        assert http_raw(srv.port, "GET", "/api/v1/health", headers={"Authorization": value}).status == 200, value


# =========================================================================== A9: --policy that is no regular file
def test_a9_the_cli_refuses_a_fifo_policy_without_hanging(small, tmp_path):
    fifo = tmp_path / "pol.toml"
    os.mkfifo(fifo)
    t0 = time.time()
    try:
        r = run_cli(["--log", str(small), "--policy", str(fifo), "--port", "0", "--no-open"], timeout=12)
    except subprocess.TimeoutExpired:
        pytest.fail("the server hangs on a FIFO as --policy")
    assert r.returncode == 2 and b"Traceback" not in r.stderr and r.stderr.strip()
    assert time.time() - t0 < 10


def test_a9_a_policy_over_the_size_limit_is_exit_2(small, tmp_path):
    big = tmp_path / "big.toml"
    big.write_text("[gateway]\n" + "# " + "x" * (4 * 1024 * 1024 + 10) + "\n")
    r = run_cli(["--log", str(small), "--policy", str(big), "--port", "0", "--no-open"], timeout=20)
    assert r.returncode == 2 and b"large" in r.stderr.lower()


# =========================================================================== A13: non-characters
def test_a13_non_characters_are_escaped_in_every_answer(tmp_path, server_factory):
    bad = "a￾b￿c﷐d﷯e\U0001fffef\U0010ffffg"
    log = write_log(tmp_path / "n.jsonl", rows(SID1, [
        ("call_blocked", dict(tool=bad, control=bad, reason=bad, destinations=[bad], args_sha256="0" * 16,
                              labels=["D"], labels_before=[bad]))], profile=bad, ts0=time.time() - 5), ascii_only=True)
    srv = server_factory(log)
    for path in ("/model", f"/sessions/{SID1}"):
        text = srv.api(path).text
        for s in walk_strings(json.loads(text)):
            nc = [c for c in s if (0xFDD0 <= ord(c) <= 0xFDEF) or (ord(c) & 0xFFFE) == 0xFFFE]
            assert not nc, (path, [hex(ord(c)) for c in nc])
    t = json.dumps(srv.model())
    for esc in ("ufffe", "uffff", "ufdd0", "ufdef", "U0001fffe", "U0010ffff"):
        assert esc in t, esc


# =========================================================================== A14
def test_a14a_read_errors_are_counted_and_shown(small):
    from mcpwarden_ui import api
    hub = api.Hub(small)
    hub.start()
    try:
        assert json.loads(api.route(hub, b"{}", "/api/v1/health", ""))["read_errors"] == 0
        version = hub.snapshot()[0]

        def boom():
            raise OSError("/secret/path exploded")

        hub.tail.poll = boom
        hub._step()
        d = json.loads(api.route(hub, b"{}", "/api/v1/health", ""))
        assert d["read_errors"] == 1 and "secret" not in json.dumps(d)
        v, _, hint = hub.snapshot()
        assert v > version and hint["read_errors"] == 1, "the stream must tell the page"
        assert "secret" not in json.dumps(hint)
    finally:
        hub.close()


def test_a14a_the_banner_says_it():
    text = (STATIC / "views.js").read_text() + (STATIC / "app.js").read_text()
    assert "Lesefehler" in text and "read_errors" in text and "veraltet" in text


def test_a14b_public_names_in_the_core():
    from mcpwarden_gate import logmodel
    assert logmodel.visible is logmodel._vis and logmodel.host_allowed is logmodel._host_allowed
    assert logmodel.visible("a‮b") == "a\\u202eb"
    assert logmodel.host_allowed("a.example.com", ["example.com"]) is True


def test_a14b_the_ui_uses_only_public_names_and_pins_the_core():
    for path in (REPO / "ui" / "src" / "mcpwarden_ui").glob("*.py"):
        text = path.read_text()
        assert not re.search(r"logmodel\._|scan\._|from mcpwarden_gate\.\w+ import [^\n]*\b_\w", text), path.name
    pyproject = (REPO / "ui" / "pyproject.toml").read_text()
    assert '"mcpwarden-gate>=1.1.0.dev0,<1.2"' in pyproject


@pytest.mark.parametrize("a,b", [("/index.html?x", "/index.html"), ("/?x", "/"), ("/app.js?x=1", "/app.js"),
                                 ("/style.css?v=3", "/style.css")])
def test_a14c_a_query_is_ignored_for_static_files(small, server_factory, a, b):
    srv = server_factory(small)
    ra, rb = http_raw(srv.port, "GET", a), http_raw(srv.port, "GET", b)
    assert ra.status == rb.status == 200 and ra.body == rb.body


def test_a14c_unknown_static_names_stay_404_with_a_query(small, server_factory):
    srv = server_factory(small)
    assert http_raw(srv.port, "GET", "/nope.js?x").status == 404


# =========================================================================== B12/B13: the first update is marked
def test_stream_marks_the_first_update_initial(small, server_factory):
    srv = server_factory(small)
    st = srv.stream()
    try:
        first = st.wait_for("update", timeout=8)
        assert json.loads(first)["initial"] is True
    finally:
        st.close()


def test_stream_later_updates_are_not_initial(tmp_path, server_factory):
    p = tmp_path / "live.jsonl"
    w = SessionWriter(p, sid=SID1, ts=time.time() - 10)
    w.start()
    srv = server_factory(p)
    st = srv.stream()
    try:
        assert json.loads(st.wait_for("update", timeout=8))["initial"] is True
        time.sleep(0.5)
        w.append("call_allowed", tool="a.b", **CALL)
        d = json.loads(st.wait_for("update", timeout=8))
        assert d["initial"] is False and d["changed"] is True
    finally:
        st.close()


# =========================================================================== the page logic (node)
def node_json(script: str, *, timeout: float = 30.0):
    """Run ``script`` (it can use ``L``, the exports of static/logic.js) and return its JSON result."""
    prog = ("import * as L from " + json.dumps((STATIC / "logic.js").as_uri()) + ";\n" + textwrap.dedent(script) +
            "\n")
    with tempfile.NamedTemporaryFile("w", suffix=".mjs", delete=False) as f:
        f.write(prog)
        name = f.name
    try:
        r = subprocess.run(["node", "--experimental-default-type=module", name], capture_output=True, text=True,
                           timeout=timeout)
    except subprocess.TimeoutExpired:
        pytest.fail("node still running after the timeout")
    finally:
        os.unlink(name)
    assert r.returncode == 0, r.stderr[-1500:]
    return json.loads(r.stdout.strip().splitlines()[-1])


@pytest.fixture(scope="module")
def real_model(tmp_path_factory):
    base = tmp_path_factory.mktemp("rm")
    now = time.time()
    recs = rows(SID1, [
        allowed(0, labels=["D"], before=["D"]),
        allowed(1, labels=["D", "U"], before=["D"], host="attacker.example"),
        blocked(labels=["D", "U"], before=["D", "U"], host="attacker.example"),
        ev_row("approval_requested", tool="mail.send_email", control="rule_of_two", mode="elicitation"),
        ev_row("approval_granted", tool="mail.send_email", control="rule_of_two", mode="elicitation"),
        ev_row("server_quarantined", server="weather", reason="start command changed"),
        ev_row("result_cleaned", tool="a.b"),
    ], ts0=now - 100)
    srv = start_server(write_log(base / "m.jsonl", recs))
    try:
        model = srv.model()
        page = srv.api(f"/sessions/{SID1}?cursor=0").json()
        path = base / "model.json"
        path.write_text(json.dumps({"model": model, "page": page}))
        yield path
    finally:
        srv.stop()


@node_only
def test_a11_prototype_names_have_no_text_and_no_crash():
    out = node_json("""
        const names = ["constructor", "toString", "__proto__", "hasOwnProperty", "valueOf", "isPrototypeOf"];
        console.log(JSON.stringify({
          proto: names.map((n) => L.kindText(n) === undefined || L.kindText(n) === null),
          known: typeof L.kindText("call_allowed"),
          own: [L.own({a: 1}, "a"), L.own({a: 1}, "toString") ?? null, L.own({a: 1}, 5) ?? null],
          outcome: names.map((n) => L.outcomeText(n) ?? null), outcomeKnown: L.outcomeText("blocked"),
          state: names.map((n) => L.stateHint(n) ?? null), group: names.map((n) => L.groupLabel(n) ?? null),
        }));
    """)
    assert all(out["proto"]) and out["known"] == "string"
    assert out["own"] == [1, None, None]
    assert out["outcome"] == [None] * 6 and out["outcomeKnown"] == "blockiert"
    assert out["state"] == [None] * 6
    assert out["group"] == ["constructor", "toString", "__proto__", "hasOwnProperty", "valueOf", "isPrototypeOf"]


def test_a11_no_direct_indexing_of_text_tables_by_log_strings():
    table = re.compile(r"\b(KIND_TEXT|OUTCOME_TEXT|STATE_HINT|GROUPS|NAMES|MARKS|TRUNC_TEXT)\s*\[")
    for path in sorted(STATIC.glob("*.js")):
        if path.name == "logic.js":
            continue
        m = table.search(path.read_text())
        assert not m, f"{path.name}: direct index {m.group(0)}: use own()/kindText() (prototype names are log strings)"


@node_only
def test_a12_a_real_model_validates_and_broken_shapes_do_not(real_model):
    out = node_json(f"""
        import fs from "node:fs";
        const {{ model, page }} = JSON.parse(fs.readFileSync({json.dumps(str(real_model))}, "utf8"));
        const clone = () => JSON.parse(JSON.stringify(model));
        const muts = {{
          no_sessions: (m) => delete m.sessions, sessions_obj: (m) => m.sessions = {{}}, session_null: (m) => m.sessions[0] = null,
          session_events_str: (m) => m.sessions[0].events = "3", session_state_num: (m) => m.sessions[0].state = 5,
          no_chain: (m) => delete m.chain, chain_ok_str: (m) => m.chain.ok = "yes", chain_no_ok: (m) => delete m.chain.ok,
          ordered_obj: (m) => m.chain.ordered = {{}}, ordered_item: (m) => m.chain.ordered[0] = 5,
          no_summary: (m) => delete m.summary, summary_calls: (m) => m.summary.calls = "x", truncated_null: (m) => m.summary.truncated = null,
          blocks_str: (m) => m.blocks = "x", block_tools: (m) => m.blocks[0].tools = "t", block_reasons: (m) => m.blocks[0].reasons = null,
          egress_obj: (m) => m.egress = {{}}, egress_host: (m) => m.egress[0].host = 5,
          approvals_null: (m) => m.approvals = null, quarantine_str: (m) => m.quarantine = "q",
          version: (m) => m.model_version = 2, version_missing: (m) => delete m.model_version,
          array: (m) => m,
        }};
        const res = {{ good: L.validateModel(model), arr: L.validateModel([]) !== null, nul: L.validateModel(null) !== null,
                      str: L.validateModel("x") !== null, bad: {{}} }};
        for (const [k, f] of Object.entries(muts)) {{
          if (k === "array") continue;
          const m = clone(); f(m); res.bad[k] = L.validateModel(m) !== null;
        }}
        res.pageGood = L.validatePage(page);
        const p1 = JSON.parse(JSON.stringify(page)); p1.events = "x"; res.pageEvents = L.validatePage(p1) !== null;
        const p2 = JSON.parse(JSON.stringify(page)); p2.events[0] = 4; res.pageItem = L.validatePage(p2) !== null;
        const p3 = JSON.parse(JSON.stringify(page)); p3.next_cursor = "3"; res.pageCursor = L.validatePage(p3) !== null;
        const p4 = JSON.parse(JSON.stringify(page)); delete p4.truncated; res.pageTrunc = L.validatePage(p4) !== null;
        console.log(JSON.stringify(res));
    """)
    assert out["good"] is None and out["pageGood"] is None
    assert out["arr"] and out["nul"] and out["str"]
    assert all(out["bad"].values()), [k for k, v in out["bad"].items() if not v]
    assert out["pageEvents"] and out["pageItem"] and out["pageCursor"] and out["pageTrunc"]


@node_only
def test_a12_the_banner_never_says_ok_for_a_model_that_lacks_fields(real_model):
    out = node_json(f"""
        import fs from "node:fs";
        const {{ model }} = JSON.parse(fs.readFileSync({json.dumps(str(real_model))}, "utf8"));
        const c = () => JSON.parse(JSON.stringify(model));
        const a = c(); delete a.chain.ok;
        const b = c(); b.chain.ok = "true";
        const d = c(); delete d.chain;
        const e = c(); e.chain.ok = false;
        const f = c(); f.chain.ordered = [{{code: "x", severity: "problem", text: "x", detail: ""}}];
        console.log(JSON.stringify({{ real: L.bannerState(model), noOk: L.bannerState(a), strOk: L.bannerState(b),
          noChain: L.bannerState(d), broken: L.bannerState(e), problem: L.bannerState(f), empty: L.bannerState({{}}),
          nul: L.bannerState(null) }}));
    """)
    assert out["real"] in ("ok", "warn")
    assert out["noOk"] == out["strOk"] == out["noChain"] == out["empty"] == out["nul"] == "unknown"
    assert out["broken"] == "broken" and out["problem"] == "broken"


@node_only
def test_a12_the_policy_answer_is_validated_too(tmp_path, small, server_factory):
    pol = write_policy(tmp_path, servers=2, egress=3, tools=2, profiles=1)
    srv = server_factory(small, policy=pol)
    good = srv.api("/policy").json()
    unknown = {"known": False}
    out = node_json(f"""
        const good = {json.dumps(good)};
        const c = () => JSON.parse(JSON.stringify(good));
        const muts = {{ servers: (p) => p.servers = "x", server_item: (p) => p.servers[0] = 5, start: (p) => p.servers[0].start = "x",
          tools: (p) => p.servers.find((x) => x.tools.length).tools[0].recipient_args = null, profiles: (p) => p.profiles = {{}}, egress: (p) => p.egress_allow = [1],
          limits: (p) => p.limits.max_calls = "5", controls: (p) => p.controls = null, known: (p) => delete p.known }};
        const res = {{ good: L.validatePolicy(good), unknown: L.validatePolicy({json.dumps(unknown)}), bad: {{}},
                      str: L.validatePolicy("x") !== null, nul: L.validatePolicy(null) !== null }};
        for (const [k, f] of Object.entries(muts)) {{ const p = c(); f(p); res.bad[k] = L.validatePolicy(p) !== null; }}
        console.log(JSON.stringify(res));
    """)
    assert out["good"] is None and out["unknown"] is None and out["str"] and out["nul"]
    assert all(out["bad"].values()), [k for k, v in out["bad"].items() if not v]


def test_a12_the_page_has_an_unreadable_answer_page():
    text = "\n".join(p.read_text() for p in STATIC.glob("*.js"))
    assert "unlesbare Antwort" in text and "Version" in text and "validateModel(" in text and "validatePage(" in text


@node_only
def test_a3_the_client_step_detects_a_page_without_progress():
    out = node_json("""
        console.log(JSON.stringify([
          L.pageStep(0, {events: [1, 2, 3], next_cursor: 3, truncated: true}),
          L.pageStep(3, {events: [], next_cursor: 3, truncated: true}),
          L.pageStep(3, {events: [1], next_cursor: 2, truncated: true}),
          L.pageStep(0, {events: [1], next_cursor: "x", truncated: false}),
          L.pageStep(0, {events: [], next_cursor: 0, truncated: false}),
          L.pageStep(5, {events: [], next_cursor: 4, truncated: false}),
          L.pageStep(0, {events: [1], next_cursor: 1.5, truncated: false}),
          L.pageStep(0, {events: [1], truncated: false}),
        ]));
    """)
    assert out[0] == {"cursor": 3, "more": True, "error": False}
    assert out[1]["error"] is True and out[2]["error"] is True and out[3]["error"] is True
    assert out[4] == {"cursor": 0, "more": False, "error": False}
    assert out[5] == {"cursor": 4, "more": False, "error": False}
    assert out[6]["error"] is True and out[7]["error"] is True


def test_a3_the_client_pages_by_cursor_and_flags_a_stuck_page():
    app = (STATIC / "app.js").read_text()
    assert "cursor=" in app and "pageStep(" in app and "bucket.error" in app


@node_only
def test_a5_fragments_with_a_token_or_a_code_are_recognised():
    tok = "A" * 43
    code = "B" * 22
    out = node_json(f"""
        console.log(JSON.stringify([L.parseCredential("#t={tok}"), L.parseCredential("#c={code}"),
          L.parseCredential("#/sessions"), L.parseCredential("#t=short"), L.parseCredential("#c="), L.parseCredential(""),
          L.parseCredential("#t={tok}&c={code}"), L.parseCredential("#x=1&t={tok}"), L.parseCredential("#t=" + "A".repeat(200)),
          L.parseCredential("#t={tok}<script>"), L.parseCredential("#c={code}!")]));
    """)
    assert out[0] == {"kind": "t", "value": tok} and out[1] == {"kind": "c", "value": code}
    assert out[2] is None and out[3] is None and out[4] is None and out[5] is None
    assert out[6] == {"kind": "t", "value": tok}
    assert out[7] == {"kind": "t", "value": tok}
    assert out[8] is None and out[9] is None and out[10] is None


def test_a5_the_page_handles_a_new_fragment_while_open():
    app = (STATIC / "app.js").read_text()
    net = (STATIC / "net.js").read_text()
    assert re.search(r"hashchange[\s\S]{0,600}takeCredential\(", app), "hashchange does not look for a token or code"
    assert "/api/v1/handoff" in net and "X-Handoff" in net and "replaceState" in net
    assert "restart" in app.lower() or "neu starten" in app.lower() or "resetAll" in app


@node_only
def test_a2_signatures_are_stable_and_change_with_content():
    out = node_json("""
        const a = {x: 1, y: [1, 2, {z: 3, w: 4}]};
        const b = {y: [1, 2, {w: 4, z: 3}], x: 1};
        const c = {x: 1, y: [1, 2, {w: 4, z: 5}]};
        console.log(JSON.stringify([L.stableSig(a) === L.stableSig(b), L.stableSig(a) === L.stableSig(c),
          L.stableSig(undefined), L.stableSig(null), L.stableSig("x") === L.stableSig("x")]));
    """)
    assert out[0] is True and out[1] is False and isinstance(out[2], str) and isinstance(out[3], str) and out[4] is True


def test_a2_views_rebuild_only_on_change_and_keep_focus():
    views = (STATIC / "views.js").read_text()
    dom = (STATIC / "dom.js").read_text()
    assert "keepFocus(" in dom and "activeElement" in dom and "scrollTop" in dom and "data-key" in dom
    assert views.count("stableSig(") >= 4, "the list views must compare a signature before they rebuild"
    assert views.count("keepFocus(") >= 4
    for name in ("viewSessions", "viewSession", "viewFeed"):
        body = views[views.index(f"export function {name}("):]
        body = body[:body.index("\nexport function ", 10)] if "\nexport function " in body[10:] else body
        assert "keepFocus(" in body, name


def test_the_new_module_is_served_and_pure():
    from mcpwarden_ui import server
    assert "/logic.js" in server.STATIC_FILES
    text = (STATIC / "logic.js").read_text()
    assert "document" not in text and "window" not in text and "import " not in text
