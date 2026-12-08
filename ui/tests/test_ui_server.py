"""Start-up, command line, binding, exit codes, shutdown and read-only behaviour of `mcpwarden-ui`.

Written from docs/SPEC-ui.md (B1, B2, B5, B6) only; the implementation was not read. Every test runs the
real package as a subprocess (``python -m mcpwarden_ui ... --port 0 --no-open``).
"""

from __future__ import annotations

import os
import re
import shutil
import signal
import socket
import stat
import subprocess
import time
from pathlib import Path

import pytest

from uihelpers import (ENTRY_CSS, ENTRY_JS, FAVICON, SID1, SID2, T0, SessionWriter, URL_RE, allowed, blocked, free_port, rows, run_cli, sha_tree,
                       start_server, write_dir_log, write_log, ev_row)

TOKEN_RE = re.compile(r"^[A-Za-z0-9_\-]{43,}$")


def _log(tmp_path, name="audit.jsonl"):
    return write_log(tmp_path / name, rows(SID1, [allowed(0), blocked(host="attacker.example")]))


# =========================================================================== start-up line and token
def test_first_stdout_line_carries_url_with_fragment_token(small_log, server_factory):
    srv = server_factory(small_log)
    assert srv.out_lines, "nothing on stdout"
    first = srv.out_lines[0]
    m = URL_RE.search(first)
    assert m, first
    assert re.search(r"http://127\.0\.0\.1:\d+/#t=[A-Za-z0-9_\-]+", first)
    assert int(m.group(1)) == srv.port and srv.port > 0


def test_token_looks_like_token_urlsafe_32(small_log, server_factory):
    srv = server_factory(small_log)
    assert TOKEN_RE.match(srv.token), srv.token            # token_urlsafe(32) is 43 characters


def test_every_start_gets_a_new_token(small_log, server_factory):
    a, b = server_factory(small_log), server_factory(small_log)
    assert a.token != b.token and a.port != b.port


def test_token_is_printed_exactly_once_and_only_on_stdout(small_log, server_factory):
    srv = server_factory(small_log)
    for _ in range(3):
        srv.get("/api/v1/health")
        srv.get("/api/v1/health", auth="wrong-token")
        srv.get("/nope")
    time.sleep(0.3)
    out = srv.stdout_text
    assert out.count(srv.token) == 1, out
    assert srv.token not in srv.stderr_text


def test_token_not_in_server_output_after_requests_with_and_without_token(small_log, server_factory):
    srv = server_factory(small_log)
    srv.get("/api/v1/model")
    srv.get("/api/v1/model", auth=False)
    srv.get("/api/v1/sessions/" + SID1)
    srv.get(f"/{srv.token}")
    srv.get(f"/api/v1/health?t={srv.token}", auth=False)
    time.sleep(0.5)
    assert srv.token not in srv.output_after_first_line


def test_no_access_log_with_paths_or_headers(small_log, server_factory):
    srv = server_factory(small_log)
    marker = "/api/v1/sessions/ffffffffffffffff"
    srv.get(marker)
    srv.get("/some-unique-path-for-the-access-log-test")
    srv.get("/", headers={"User-Agent": "ua-marker-4711"})
    time.sleep(0.5)
    text = srv.output_after_first_line
    assert "some-unique-path-for-the-access-log-test" not in text
    assert marker not in text and "ua-marker-4711" not in text
    assert not re.search(r'"(GET|HEAD|POST) /', text) and "HTTP/1.1" not in text
    assert "Authorization" not in text and "Bearer" not in text


def test_no_traceback_on_stderr_during_normal_use(small_log, server_factory):
    srv = server_factory(small_log)
    for target in ("/", ENTRY_JS, "/api/v1/health", "/api/v1/model", "/api/v1/policy", f"/api/v1/sessions/{SID1}",
                   "/api/v1/nope", "/api/v1/sessions/zz"):
        srv.get(target)
    srv.req("/", "POST")
    time.sleep(0.3)
    assert "Traceback" not in srv.stderr_text, srv.stderr_text


# =========================================================================== binding
def _lan_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("192.0.2.1", 9))
        return s.getsockname()[0]
    except OSError:
        return None
    finally:
        s.close()


def test_listens_on_loopback_and_answers(small_log, server_factory):
    srv = server_factory(small_log)
    assert srv.get("/api/v1/health").status == 200
    s = socket.create_connection(("127.0.0.1", srv.port), timeout=3)
    s.close()


def test_not_reachable_on_a_non_loopback_address(small_log, server_factory):
    ip = _lan_ip()
    if not ip or ip.startswith("127."):
        pytest.skip("no non-loopback address on this machine")
    srv = server_factory(small_log)
    with pytest.raises(OSError):
        socket.create_connection((ip, srv.port), timeout=3).close()


def test_not_reachable_via_other_loopback_alias(small_log, server_factory):
    srv = server_factory(small_log)
    try:
        s = socket.create_connection(("127.0.0.2", srv.port), timeout=2)
    except OSError:
        return                                               # refused or no such alias: bound to 127.0.0.1 only
    s.close()
    pytest.fail("reachable on 127.0.0.2: the server is bound to a wildcard address")


def test_not_listening_on_ipv6(small_log, server_factory):
    srv = server_factory(small_log)
    if not socket.has_ipv6:
        pytest.skip("no ipv6")
    try:
        s = socket.create_connection(("::1", srv.port), timeout=2)
    except OSError:
        return
    s.close()
    pytest.fail("reachable on ::1")


@pytest.mark.skipif(shutil.which("lsof") is None, reason="lsof not available")
def test_lsof_shows_only_127_0_0_1(small_log, server_factory):
    srv = server_factory(small_log)
    out = subprocess.run(["lsof", "-nP", "-a", "-p", str(srv.proc.pid), "-iTCP", "-sTCP:LISTEN"],
                         capture_output=True, text=True, timeout=10).stdout
    lines = [ln for ln in out.splitlines() if "LISTEN" in ln]
    assert lines, out
    for ln in lines:
        assert f"127.0.0.1:{srv.port}" in ln, ln
        assert "*:" not in ln and "[::" not in ln, ln


@pytest.mark.parametrize("flag", [["--host", "0.0.0.0"], ["--host=0.0.0.0"], ["--bind", "0.0.0.0"], ["--listen", "0.0.0.0"]])
def test_there_is_no_host_argument(small_log, flag):
    r = run_cli(["--log", str(small_log), "--port", "0", "--no-open", *flag])
    assert r.returncode == 2, (r.returncode, r.stdout, r.stderr)
    assert b"Traceback" not in r.stderr
    assert not URL_RE.search(r.stdout.decode())


def test_help_lists_documented_options_and_no_host():
    r = run_cli(["--help"])
    assert r.returncode == 0
    text = r.stdout.decode()
    for opt in ("--policy", "--log", "--port", "--no-open", "--stale-after"):
        assert opt in text
    assert "--host" not in text   # host is not user-configurable; 0.0.0.0 may appear in --bind-in-container help
    assert "8421" in text                                    # the documented default port


# =========================================================================== exit codes
def test_port_in_use_exits_2_without_fallback(small_log):
    blocker = socket.socket()
    blocker.bind(("127.0.0.1", 0))
    blocker.listen(5)
    port = blocker.getsockname()[1]
    try:
        r = run_cli(["--log", str(small_log), "--port", str(port), "--no-open"], timeout=20)
    finally:
        blocker.close()
    assert r.returncode == 2, (r.returncode, r.stdout, r.stderr)
    assert b"Traceback" not in r.stderr
    assert r.stderr.strip() or r.stdout.strip(), "no plain-text message"
    assert not URL_RE.search(r.stdout.decode()), "a URL was announced although the port is taken"


def test_missing_log_file_exits_2_with_plain_text(tmp_path):
    r = run_cli(["--log", str(tmp_path / "does-not-exist.jsonl"), "--port", "0", "--no-open"])
    assert r.returncode == 2, (r.returncode, r.stdout, r.stderr)
    msg = (r.stderr + r.stdout).decode()
    assert msg.strip(), "no message"
    assert "Traceback" not in msg
    assert not URL_RE.search(r.stdout.decode())


def test_missing_log_directory_exits_2(tmp_path):
    r = run_cli(["--log", str(tmp_path / "no_such_dir") + "/", "--port", "0", "--no-open"])
    assert r.returncode == 2 and b"Traceback" not in r.stderr


def test_no_log_and_no_policy_exits_2():
    r = run_cli(["--port", "0", "--no-open"])
    assert r.returncode == 2, (r.returncode, r.stdout, r.stderr)
    assert b"Traceback" not in r.stderr


@pytest.mark.parametrize("bad", [["--port", "abc"], ["--port", "70000"], ["--port", "-1"], ["--stale-after", "abc"]])
def test_bad_numeric_arguments_exit_2(small_log, bad):
    r = run_cli(["--log", str(small_log), "--no-open", *bad])
    assert r.returncode == 2, (r.returncode, r.stdout, r.stderr)
    assert b"Traceback" not in r.stderr


@pytest.mark.xfail(strict=False, reason="spec unclear: the spec only fixes exit 2 for a missing log and a busy port, "
                                        "not for a missing policy file")
def test_missing_policy_file_is_an_error(small_log):
    r = run_cli(["--log", str(small_log), "--policy", "/nonexistent/gateway.toml", "--port", "0", "--no-open"])
    assert r.returncode != 0 and b"Traceback" not in r.stderr


def test_log_from_policy_is_the_default(tmp_path, server_factory):
    log = _log(tmp_path)
    toml = tmp_path / "gw.toml"
    toml.write_text(f'[gateway]\nowner = "o@example.org"\negress_allow = ["example.org"]\naudit_log = "{log.as_posix()}"\n'
                    '[profiles.p]\nallow = []\n')
    srv = start_server(None, policy=toml)
    try:
        m = srv.model()
        assert m["summary"]["sessions"] == 1 and m["summary"]["allowed"] == 1
    finally:
        srv.stop()


def test_starts_without_policy_and_with_empty_args_other_than_log(small_log, server_factory):
    srv = server_factory(small_log)
    assert srv.api("/health").status == 200


def test_directory_log_and_file_log_both_serve(tmp_path, server_factory):
    d = write_dir_log(tmp_path / "dlog", {SID1: rows(SID1, [allowed(0)]), SID2: rows(SID2, [allowed(1)], ts0=T0 + 9)})
    f = write_log(tmp_path / "f.jsonl", rows(SID1, [allowed(0)]) + rows(SID2, [allowed(1)], ts0=T0 + 9))
    for path in (d, f):
        srv = server_factory(path)
        m = srv.model()
        assert m["summary"]["sessions"] == 2 and {s["sid"] for s in m["sessions"]} == {SID1, SID2}
    srv_d = server_factory(str(d) + "/")                    # trailing slash as the directory form
    assert srv_d.model()["summary"]["sessions"] == 2


def test_origin_kind_matches_input(tmp_path, server_factory):
    d = write_dir_log(tmp_path / "dlog", {SID1: rows(SID1, [allowed(0)])})
    f = write_log(tmp_path / "f.jsonl", rows(SID1, [allowed(0)]))
    assert server_factory(d).model()["origin"]["kind"] == "directory"
    assert server_factory(f).model()["origin"]["kind"] == "file"


# =========================================================================== --no-open / browser
def _browser_script(tmp_path):
    marker = tmp_path / "browser-marker.txt"
    script = tmp_path / "fake-browser.sh"
    script.write_text(f'#!/bin/sh\nprintf "%s\\n" "$1" >> "{marker}"\n')
    script.chmod(0o755)
    return script, marker


def test_no_open_does_not_open_a_browser(small_log, tmp_path):
    script, marker = _browser_script(tmp_path)
    srv = start_server(small_log, env={"BROWSER": f"{script} %s"}, no_open=True)
    try:
        time.sleep(3)
        assert not marker.exists(), marker.read_text()
    finally:
        srv.stop()


def test_default_opens_the_url_with_a_one_time_code_in_the_browser(small_log, tmp_path):
    """Review 4b, A1: the browser is given a one-time code in the fragment, not the token (the token would be in
    the argument list of the starter and in the browser history)."""
    script, marker = _browser_script(tmp_path)
    srv = start_server(small_log, env={"BROWSER": f"{script} %s"}, no_open=False)
    try:
        end = time.time() + 10
        while time.time() < end and not marker.exists():
            time.sleep(0.2)
        assert marker.exists(), "webbrowser.open was not called by default"
        opened = marker.read_text().strip().splitlines()[0]
        assert re.fullmatch(rf"http://127\.0\.0\.1:{srv.port}/#c=[A-Za-z0-9_-]{{22}}", opened), opened
        assert srv.token not in opened
    finally:
        srv.stop()


# =========================================================================== shutdown
def test_sigterm_ends_the_server_promptly_without_traceback(small_log):
    srv = start_server(small_log)
    t0 = time.time()
    rc = srv.stop(signal.SIGTERM, timeout=10)
    assert time.time() - t0 < 6
    assert rc is not None and "Traceback" not in srv.stderr_text, srv.stderr_text


@pytest.mark.xfail(strict=False, reason="spec unclear: exit code on SIGTERM is not specified (0 is the natural clean value)")
def test_sigterm_exit_code_is_zero(small_log):
    srv = start_server(small_log)
    assert srv.stop(signal.SIGTERM, timeout=10) == 0


def test_sigint_ends_the_server_without_traceback(small_log):
    srv = start_server(small_log)
    srv.stop(signal.SIGINT, timeout=10)
    assert not srv.alive() and "Traceback" not in srv.stderr_text, srv.stderr_text


def test_sigterm_with_open_stream_closes_the_stream(small_log):
    srv = start_server(small_log)
    st = srv.stream()
    assert st.status == 200
    srv.stop(signal.SIGTERM, timeout=10)
    assert st.read_until_closed(8), "the stream connection was left open after SIGTERM"
    assert "Traceback" not in srv.stderr_text
    st.close()


def test_port_is_free_after_sigterm(small_log):
    srv = start_server(small_log)
    port = srv.port
    srv.stop(signal.SIGTERM, timeout=10)
    s = socket.socket()
    try:
        s.bind(("127.0.0.1", port))
    finally:
        s.close()


# =========================================================================== --stale-after
def test_open_session_older_than_default_stale_after_is_stale(tmp_path, server_factory):
    w = SessionWriter(tmp_path / "a.jsonl", ts=time.time() - 3000)
    w.start()
    w.append("call_allowed", tool="x.y", control="egress", reason="ok", destinations=[], args_sha256="0" * 16)
    srv = server_factory(w.path)
    s = srv.model()["sessions"][0]
    assert s["state"] == "stale", s


def test_fresh_open_session_is_open(tmp_path, server_factory):
    w = SessionWriter(tmp_path / "a.jsonl")
    w.start()
    srv = server_factory(w.path)
    assert srv.model()["sessions"][0]["state"] == "open"


def test_stale_after_argument_changes_the_decision(tmp_path, server_factory):
    w = SessionWriter(tmp_path / "a.jsonl", ts=time.time() - 3000)
    w.start()
    big = server_factory(w.path, args=["--stale-after", "100000"])
    small = server_factory(w.path, args=["--stale-after", "10"])
    assert big.model()["sessions"][0]["state"] == "open"
    assert small.model()["sessions"][0]["state"] == "stale"


def test_ended_session_is_never_stale(tmp_path, server_factory):
    w = SessionWriter(tmp_path / "a.jsonl", ts=time.time() - 3000)
    w.start()
    w.end()
    srv = server_factory(w.path, args=["--stale-after", "1"])
    assert srv.model()["sessions"][0]["state"] == "ended"


def test_model_never_claims_a_crash(tmp_path, server_factory):
    w = SessionWriter(tmp_path / "a.jsonl", ts=time.time() - 3000)
    w.start()
    srv = server_factory(w.path, args=["--stale-after", "1"])
    text = srv.api("/model").text.lower()
    for word in ("crash", "abgestürzt", "abgestuerzt", "terminated abnormally"):
        assert word not in text


@pytest.mark.xfail(strict=False, reason="spec unclear: whether a purely time-based change (open -> stale) refreshes the "
                                        "cached model without a new log line")
def test_open_session_turns_stale_with_time_only(tmp_path, server_factory):
    w = SessionWriter(tmp_path / "a.jsonl", ts=time.time() - 1)
    w.start()
    srv = server_factory(w.path, args=["--stale-after", "3"])
    assert srv.model()["sessions"][0]["state"] == "open"
    srv.wait_model(lambda m: m["sessions"][0]["state"] == "stale", timeout=15)


# =========================================================================== read only
def _chmod_tree(root: Path, file_mode, dir_mode):
    root = Path(root)
    for p in root.rglob("*"):
        if p.is_file():
            p.chmod(file_mode)
    root.chmod(dir_mode)


def _restore(root: Path):
    root = Path(root)
    if root.is_dir():
        root.chmod(0o700)
        for p in root.rglob("*"):
            p.chmod(0o700 if p.is_dir() else 0o600)
    elif root.exists():
        root.chmod(0o600)


def _poke_everything(srv, sid):
    for t in ("/", ENTRY_JS, ENTRY_CSS, FAVICON, "/index.html"):
        srv.get(t, auth=False)
    for p in ("/health", "/model", "/policy", f"/sessions/{sid}", f"/sessions/{sid}?after=1&limit=2", "/nope"):
        srv.api(p)
    st = srv.stream()
    st.collect(1.5)
    st.close()
    for m in ("POST", "PUT", "DELETE", "PATCH", "OPTIONS"):
        srv.req("/api/v1/model", m)


def test_server_does_not_touch_log_policy_lock_or_cwd(tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    log = write_log(tmp_path / "audit.jsonl", rows(SID1, [allowed(0), blocked(host="attacker.example")]))
    pol = tmp_path / "pol"
    pol.mkdir()
    toml = pol / "gateway.toml"
    toml.write_text('[gateway]\nowner = "o@example.org"\negress_allow = ["example.org"]\nlockfile = "mcp.lock.json"\n'
                    'audit_log = "../audit.jsonl"\n[profiles.p]\nallow = []\n')
    lock = pol / "mcp.lock.json"
    lock.write_text("{}\n")
    for p in (log, toml, lock):
        p.chmod(0o400)
    pol.chmod(0o500)
    before = {"log": sha_tree(log), "pol": sha_tree(pol), "work": sorted(os.listdir(work))}
    srv = start_server(log, policy=toml, cwd=work)
    try:
        _poke_everything(srv, SID1)
    finally:
        srv.stop()
        after = {"log": sha_tree(log), "pol": sha_tree(pol), "work": sorted(os.listdir(work))}
        pol.chmod(0o700)
    assert before == after
    assert stat.S_IMODE(log.stat().st_mode) == 0o400
    assert stat.S_IMODE(toml.stat().st_mode) == 0o400 and stat.S_IMODE(lock.stat().st_mode) == 0o400


def test_directory_log_with_0400_files_and_0500_dir_is_served_untouched(tmp_path):
    d = write_dir_log(tmp_path / "dlog", {SID1: rows(SID1, [allowed(0), blocked(host="attacker.example")]),
                                          SID2: rows(SID2, [allowed(1)], ts0=T0 + 9)})
    _chmod_tree(d, 0o400, 0o500)
    before = sha_tree(d)
    srv = None
    try:
        srv = start_server(d)
        _poke_everything(srv, SID1)
        m = srv.model()
        assert m["summary"]["sessions"] == 2
    finally:
        if srv:
            srv.stop()
        after = sha_tree(d)
        _restore(d)
    assert before == after


def test_running_server_does_not_change_a_live_log_it_follows(tmp_path):
    w = SessionWriter(tmp_path / "live.jsonl")
    w.start()
    srv = start_server(w.path)
    try:
        for i in range(5):
            w.append("call_allowed", tool=f"t.{i}", control="egress", reason="ok", destinations=[], args_sha256="0" * 16)
            srv.api("/model")
            time.sleep(0.2)
        expected = (tmp_path / "live.jsonl").read_bytes()
        _poke_everything(srv, w.sid)
        time.sleep(1.5)
    finally:
        srv.stop()
    assert (tmp_path / "live.jsonl").read_bytes() == expected


def test_server_runs_with_a_read_only_log_directory_it_cannot_write_to(tmp_path):
    d = write_dir_log(tmp_path / "dlog", {SID1: rows(SID1, [allowed(0)])})
    _chmod_tree(d, 0o400, 0o500)
    srv = None
    try:
        srv = start_server(d)
        assert srv.model()["summary"]["sessions"] == 1
        assert "Traceback" not in srv.stderr_text
    finally:
        if srv:
            srv.stop()
        _restore(d)
