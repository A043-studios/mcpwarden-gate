"""Stage 5b, the dashboard side: ``mcpwarden-ui --inbox`` (docs/SPEC-inbox.md part 5 and 6.6), written from the spec
and docs/SPEC-ui.md only. The server runs as a subprocess (``python -m mcpwarden_ui ... --port 0 --no-open``).

Requests are written by hand in the format of SPEC-inbox section 2; the decision the dashboard writes is checked for
its fields. The shape of the JSON answers of the new endpoints is only partly fixed by the spec: the helpers below
look for the list and the CSRF value defensively, and tests that depend on an unfixed name are xfail(strict=False).
"""

from __future__ import annotations

import json
import re
import secrets
import socket
import sys
import time
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(REPO / "tests"))
sys.path.insert(0, str(HERE))

import inboxkit as ik  # noqa: E402
from inboxkit import (GatewayProc, fake_tool_calls, listing, make_req, make_state, mode_of, proc_policy,  # noqa: E402
                      read_dec, read_key, signed_decision, write_json_atomic, write_policy)
from uihelpers import ENTRY_CSS, frontend_sources, free_port, http_raw, jsx_attributes, run_cli, start_server  # noqa: E402

SIGNED = pytest.mark.xfail(
    strict=False,
    reason="spec unclear: canonical form and encoding of the decision MAC (hex HMAC-SHA256 over "
           "json.dumps(sort_keys=True, ensure_ascii=False) assumed)")

ID_RE = re.compile(r"[0-9a-f]{32}")


# =========================================================================== helpers
def find_list(data):
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for k in ("requests", "items", "inbox", "pending", "open"):
            if isinstance(data.get(k), list):
                return data[k]
        lists = [v for v in data.values() if isinstance(v, list)]
        if len(lists) == 1:
            return lists[0]
    raise AssertionError(f"no list of requests in {str(data)[:300]}")


def find_csrf(data) -> str:
    if isinstance(data, str):
        return data
    if isinstance(data, dict):
        for k in ("csrf", "token", "value", "csrf_token"):
            if isinstance(data.get(k), str):
                return data[k]
        strs = [v for v in data.values() if isinstance(v, str) and len(v) >= 16]
        if len(strs) == 1:
            return strs[0]
    raise AssertionError(f"no CSRF value in {str(data)[:200]}")


class Env:
    """A dashboard with the inbox on, over a hand-made state directory."""

    def __init__(self, tmp_path, make, log, *, args=(), with_key=True):
        self.tmp = tmp_path
        self.state = make_state(tmp_path, "st", key=with_key)
        self.policy = write_policy(tmp_path / "p.toml", state=self.state)
        self.srv = make(log, policy=self.policy, args=["--inbox", *args])
        self._last = 0.0

    def inbox(self, **kw):
        r = self.srv.api("/inbox", **kw)
        assert r.status == 200, (r.status, r.text[:200])
        return r.json()

    def items(self):
        return find_list(self.inbox())

    def csrf(self) -> str:
        r = self.srv.api("/inbox/csrf")
        assert r.status == 200, (r.status, r.text[:200])
        return find_csrf(r.json())

    def req(self, **kw) -> dict:
        return make_req(self.state, **kw)

    def post(self, rid, body=b'{"decision":"deny"}', *, auth=True, csrf="auto", origin="auto", ctype="application/json",
             host=None, extra=(), pace=True, method="POST", target=None, listed=True):
        if listed:                           # a person decides on what the page showed: the dashboard signs only that
            self.srv.api("/inbox")
        if pace:
            time.sleep(max(0.0, 0.26 - (time.time() - self._last)))
        self._last = time.time()
        port = self.srv.port
        if csrf == "auto":
            csrf = self.csrf()
            time.sleep(0.01)
        headers = []
        if ctype is not None:
            headers.append(("Content-Type", ctype))
        if csrf is not None:
            headers.append(("X-MWG-CSRF", csrf))
        if origin == "auto":
            origin = f"http://127.0.0.1:{port}"
        if origin is not None:
            headers.append(("Origin", origin))
        if isinstance(body, (dict, list)):
            body = json.dumps(body)
        body = body.encode() if isinstance(body, str) else body
        headers.append(("Content-Length", str(len(body))))
        headers += list(extra)
        kw = {} if host is None else {"host": host}
        return http_raw(port, method, target or f"/api/v1/inbox/{rid}/decision", headers=headers,
                        token=self.srv.token if auth else None, body=body, **kw)


@pytest.fixture
def env(tmp_path, server_factory, small_log):
    return Env(tmp_path, server_factory, small_log)


def decs(state):
    return [n for n in listing(state) if n.endswith(".dec.json")]


def err(r) -> str:
    try:
        return r.json().get("error", "")
    except ValueError:
        return ""


# =========================================================================== without --inbox: nothing changes
@pytest.fixture
def plain(tmp_path, server_factory, small_log):
    st = make_state(tmp_path, "st")
    pol = write_policy(tmp_path / "p.toml", state=st)
    req = make_req(st)
    srv = server_factory(small_log, policy=pol)
    return srv, st, req


def test_without_inbox_post_to_the_decision_path_is_405(plain):
    srv, st, req = plain
    t = srv.api("/inbox/csrf")
    hdr = [("Content-Type", "application/json"), ("Origin", f"http://127.0.0.1:{srv.port}"), ("X-MWG-CSRF", "x" * 22),
           ("Content-Length", "20")]
    r = http_raw(srv.port, "POST", f"/api/v1/inbox/{req['id']}/decision", headers=hdr, token=srv.token,
                 body=b'{"decision":"grant"}')
    assert r.status == 405
    assert "POST" not in r.header("allow", "")
    assert decs(st) == []
    assert t.status in (404, 405)                                         # the inbox endpoints do not exist


def test_without_inbox_the_inbox_endpoint_is_not_there_and_nothing_is_opened(plain, tmp_path):
    srv, st, req = plain
    assert srv.api("/inbox").status in (404, 405)
    for method in ("POST", "PUT", "DELETE", "PATCH"):
        r = http_raw(srv.port, method, "/api/v1/inbox/" + req["id"] + "/decision", token=srv.token,
                     headers=[("Content-Length", "0")])
        assert r.status == 405
    assert decs(st) == []
    assert (st / "approvals" / f"{req['id']}.req.json").exists()


def test_without_inbox_the_state_dir_is_not_even_created(tmp_path, server_factory, small_log):
    st = tmp_path / "never-created"
    pol = write_policy(tmp_path / "p.toml", state=st)
    srv = server_factory(small_log, policy=pol)
    srv.api("/model")
    srv.api("/inbox")
    assert not st.exists()


def test_without_inbox_a_broken_state_dir_does_not_matter(tmp_path, server_factory, small_log):
    st = make_state(tmp_path, "st")
    import os
    os.chmod(st, 0o755)
    os.chmod(st / "approvals.key", 0o644)
    pol = write_policy(tmp_path / "p.toml", state=st)
    srv = server_factory(small_log, policy=pol)
    assert srv.api("/health").status == 200


def test_without_inbox_the_key_is_not_read(tmp_path, server_factory, small_log):
    """A key that cannot be opened (a directory in its place) is no reason to fail when the inbox is off."""
    st = make_state(tmp_path, "st", key=False)
    (st / "approvals.key").mkdir()
    pol = write_policy(tmp_path / "p.toml", state=st)
    srv = server_factory(small_log, policy=pol)
    assert srv.api("/health").status == 200


def test_inbox_without_a_policy_is_exit_2(tmp_path, small_log):
    r = run_cli(["--log", str(small_log), "--port", "0", "--no-open", "--inbox"])
    assert r.returncode == 2


@pytest.mark.xfail(strict=False, reason="spec unclear: --inbox with a wrong-rights state dir (the rule is stated for the gateway)")
def test_inbox_with_a_state_dir_of_wrong_rights_does_not_start(tmp_path, small_log):
    import os
    st = make_state(tmp_path, "st")
    os.chmod(st, 0o755)
    pol = write_policy(tmp_path / "p.toml", state=st)
    r = run_cli(["--log", str(small_log), "--port", "0", "--no-open", "--inbox", "--policy", str(pol)])
    assert r.returncode == 2


def test_state_dir_option_overrides_the_policy(tmp_path, server_factory, small_log):
    other = make_state(tmp_path, "other")
    st = make_state(tmp_path, "st")
    pol = write_policy(tmp_path / "p.toml", state=st)
    req = make_req(other)
    srv = server_factory(small_log, policy=pol, args=["--inbox", "--state-dir", str(other)])
    ids = [i["id"] for i in find_list(srv.api("/inbox").json())]
    assert ids == [req["id"]]


# =========================================================================== GET endpoints
def test_inbox_lists_open_requests_with_the_specified_fields(env):
    r1 = env.req(expires_ts=time.time() + 200)
    items = env.items()
    assert [i["id"] for i in items] == [r1["id"]]
    it = items[0]
    for k in ("id", "created_ts", "expires_ts", "tool", "control", "reason", "labels_before", "args_names",
              "destinations", "form", "preview", "remaining_s"):
        assert k in it, k
    assert it["tool"] == r1["tool"] and it["form"]["message"] == r1["form"]["message"]
    assert it["preview"] == r1["preview"]
    assert 100 < it["remaining_s"] <= 201


def test_inbox_does_not_hand_out_the_hash_the_mac_or_the_key(env):
    env.req()
    text = env.srv.api("/inbox").text
    assert read_key(env.state).hex() not in text
    assert "mac" not in json.dumps(env.items()[0])


def test_inbox_is_sorted_by_expiry(env):
    now = time.time()
    a = env.req(expires_ts=now + 300)
    b = env.req(expires_ts=now + 100)
    c = env.req(expires_ts=now + 200)
    assert [i["id"] for i in env.items()] == [b["id"], c["id"], a["id"]]


def test_inbox_shows_at_most_100_requests(env):
    now = time.time()
    for i in range(110):
        env.req(expires_ts=now + 100 + i)
    items = env.items()
    assert len(items) == 100
    assert items[0]["expires_ts"] <= items[-1]["expires_ts"]


def test_inbox_requires_the_token(env):
    assert env.srv.api("/inbox", auth=False).status == 401
    assert env.srv.api("/inbox", auth="wrong-token").status == 401
    assert env.srv.api("/inbox/csrf", auth=False).status == 401


def test_inbox_get_has_the_standard_headers_and_no_cors(env):
    r = env.srv.api("/inbox")
    h = r.headers
    assert h["cache-control"] == "no-store" and h["x-content-type-options"] == "nosniff"
    assert h["referrer-policy"] == "no-referrer" and h["x-frame-options"] == "DENY"
    assert not [n for n in r.header_names() if n.startswith("access-control-")]
    assert "set-cookie" not in r.header_names()


@pytest.mark.parametrize("kind", ["fifo", "symlink", "dir", "bigfile", "badjson", "list", "nul"])
def test_invalid_files_are_counted_not_shown_and_do_not_hang(env, kind):
    import os
    good = env.req()
    d = ik.approvals_dir(env.state)
    name = d / f"{secrets.token_hex(16)}.req.json"
    if kind == "fifo":
        os.mkfifo(name, 0o600)
    elif kind == "symlink":
        os.symlink(env.policy, name)
    elif kind == "dir":
        os.mkdir(name)
    elif kind == "bigfile":
        name.write_bytes(b'{"pad":"' + b"x" * 100_000 + b'"}')
    elif kind == "badjson":
        name.write_bytes(b'{"v":1,')
    elif kind == "list":
        name.write_bytes(b"[]")
    else:
        name.write_bytes(b"\x00" * 50)
    data = env.inbox()
    assert [i["id"] for i in find_list(data)] == [good["id"]]
    assert "Traceback" not in env.srv.stderr_text


@pytest.mark.xfail(strict=False, reason="spec unclear: where the counter `invalid` sits in the answer (top level assumed)")
def test_invalid_files_are_counted(env):
    d = ik.approvals_dir(env.state)
    (d / f"{secrets.token_hex(16)}.req.json").write_bytes(b"{")
    (d / f"{secrets.token_hex(16)}.req.json").write_bytes(b"[]")
    env.req()
    assert env.inbox()["invalid"] == 2


@pytest.mark.xfail(strict=False, reason="spec unclear: is a request whose inner id differs from its file name invalid")
def test_a_request_whose_id_does_not_match_its_file_name_is_invalid(env):
    env.req()
    rid = secrets.token_hex(16)
    other = make_req(env.state)
    p = ik.approvals_dir(env.state) / f"{rid}.req.json"
    p.write_text((ik.approvals_dir(env.state) / f"{other['id']}.req.json").read_text())
    ids = [i["id"] for i in env.items()]
    assert rid not in ids and ids.count(other["id"]) == 1


def test_expired_requests_are_not_open(env):
    old = env.req(created_ts=time.time() - 500, expires_ts=time.time() - 100)
    live = env.req()
    ids = [i["id"] for i in env.items()]
    assert live["id"] in ids and old["id"] not in ids


def test_csrf_value_is_random_per_process_and_not_a_cookie(tmp_path, server_factory, small_log):
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    a = Env(tmp_path / "a", server_factory, small_log)
    r = a.srv.api("/inbox/csrf")
    assert r.status == 200 and "set-cookie" not in r.header_names()
    v = find_csrf(r.json())
    assert len(v) >= 16 and re.fullmatch(r"[A-Za-z0-9_-]+", v)
    b = Env(tmp_path / "b", server_factory, small_log)
    assert find_csrf(b.srv.api("/inbox/csrf").json()) != v


def test_hostile_request_content_stays_data(env):
    r = env.req(form={"message": "<script>alert(1)</script>‮", "facts": {}}, preview={"<img src=x onerror=1>": "<b>"})
    resp = env.srv.api("/inbox")
    assert resp.header("content-type", "").startswith("application/json")
    assert resp.status == 200
    item = [i for i in find_list(resp.json()) if i["id"] == r["id"]][0]
    assert item["form"]["message"] == "<script>alert(1)</script>‮"          # data, returned as a JSON string


# =========================================================================== POST rules
def test_a_valid_deny_writes_a_decision_via_ui(env):
    req = env.req()
    r = env.post(req["id"], {"decision": "deny"})
    assert r.status == 200 and r.json() == {"ok": True}, (r.status, r.text)
    d = read_dec(env.state, req["id"])
    assert d["v"] == 1 and d["id"] == req["id"] and d["decision"] == "deny" and d["via"] == "ui"
    assert d["args_sha256"] == req["args_sha256"]
    assert isinstance(d["mac"], str) and d["mac"] and isinstance(d["decided_ts"], (int, float))
    assert mode_of(ik.dec_path(env.state, req["id"])) == 0o600
    assert sorted(listing(env.state)) == sorted([f"{req['id']}.req.json", f"{req['id']}.dec.json"])


def test_a_valid_grant_writes_a_decision(env):
    req = env.req()
    r = env.post(req["id"], {"decision": "grant"})
    assert r.status == 200 and r.json() == {"ok": True}
    assert read_dec(env.state, req["id"])["decision"] == "grant"


@SIGNED
def test_the_ui_mac_is_the_specified_hmac(env):
    req = env.req()
    env.post(req["id"], {"decision": "grant"})
    assert read_dec(env.state, req["id"])["mac"] == signed_decision(read_key(env.state), req, "grant")["mac"]


def test_the_answer_says_only_ok(env):
    req = env.req()
    r = env.post(req["id"], {"decision": "deny"})
    assert r.json() == {"ok": True}
    assert not [n for n in r.header_names() if n.startswith("access-control-")]
    assert r.headers["cache-control"] == "no-store"


def test_missing_token_is_401(env):
    req = env.req()
    assert env.post(req["id"], auth=False).status == 401
    assert decs(env.state) == []


def test_wrong_token_is_401(env):
    req = env.req()
    r = env.post(req["id"], extra=[("Authorization", "Bearer nope")], auth=False)
    assert r.status == 401 and decs(env.state) == []


def test_missing_csrf_is_403(env):
    req = env.req()
    r = env.post(req["id"], csrf=None)
    assert r.status == 403 and decs(env.state) == []


@pytest.mark.parametrize("value", ["", "x", "0" * 22, "A" * 64, "null", " "])
def test_wrong_csrf_is_403(env, value):
    req = env.req()
    r = env.post(req["id"], csrf=value)
    assert r.status == 403 and decs(env.state) == []


def test_csrf_of_another_dashboard_process_is_403(tmp_path, server_factory, small_log):
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    a, b = Env(tmp_path / "a", server_factory, small_log), Env(tmp_path / "b", server_factory, small_log)
    req = a.req()
    assert a.post(req["id"], csrf=b.csrf()).status == 403
    assert decs(a.state) == []


def test_missing_origin_on_post_is_403(env):
    req = env.req()
    r = env.post(req["id"], origin=None)
    assert r.status == 403 and decs(env.state) == []


@pytest.mark.parametrize("origin", ["null", "http://evil.example", "http://127.0.0.1:1", "http://localhost.evil:80",
                                    "https://127.0.0.1", "http://127.0.0.1", "http://127.0.0.1.evil.example"])
def test_wrong_origin_is_403(env, origin):
    req = env.req()
    r = env.post(req["id"], origin=origin)
    assert r.status == 403 and decs(env.state) == []


def test_cross_site_fetch_metadata_is_403(env):
    req = env.req()
    r = env.post(req["id"], extra=[("Sec-Fetch-Site", "cross-site")])
    assert r.status == 403 and decs(env.state) == []


def test_localhost_origin_is_accepted(env):
    req = env.req()
    r = env.post(req["id"], origin=f"http://localhost:{env.srv.port}", host=f"localhost:{env.srv.port}")
    assert r.status == 200, (r.status, r.text)


@pytest.mark.parametrize("host", ["evil.example", "localhost.evil:%d", "127.0.0.1:1", "127.0.0.1", "0.0.0.0:%d"])
def test_wrong_host_is_421(env, host):
    req = env.req()
    h = host % env.srv.port if "%d" in host else host
    r = env.post(req["id"], host=h)
    assert r.status == 421 and decs(env.state) == []


@pytest.mark.parametrize("ctype", ["text/plain", "application/x-www-form-urlencoded", "multipart/form-data",
                                   "application/jsonx", "text/json", "application/xml"])
def test_wrong_content_type_is_415(env, ctype):
    req = env.req()
    r = env.post(req["id"], ctype=ctype)
    assert r.status == 415 and decs(env.state) == []


def test_missing_content_type_is_refused(env):
    req = env.req()
    r = env.post(req["id"], ctype=None)
    assert r.status in (400, 415) and decs(env.state) == []


def test_a_body_over_1_kb_is_refused_and_decides_nothing(env):
    req = env.req()
    body = json.dumps({"decision": "grant", "pad": "x" * 2000})
    r = env.post(req["id"], body)
    assert r.status in (400, 413) and decs(env.state) == []


def test_a_huge_body_does_not_hang_or_decide(env):
    req = env.req()
    r = env.post(req["id"], b"x" * 200_000)
    assert r.status in (400, 413) and decs(env.state) == []
    assert env.srv.alive()


def test_content_length_lies_do_not_decide(env):
    req = env.req()
    r = env.post(req["id"], b'{"decision":"grant"}', extra=[("Content-Length", "5")])
    assert r.status in (400, 413) or decs(env.state) == []
    time.sleep(0.3)
    d = read_dec(env.state, req["id"])
    assert d is None or d["decision"] in ("grant", "deny")


@pytest.mark.parametrize("bad", ["abc", "g" * 32, "0" * 31, "0" * 33, "A" * 32, "../../etc/passwd", "..%2f..%2fx",
                                 "%2e%2e", "0" * 32 + "x", "", "null"])
def test_an_invalid_id_is_400_or_404_and_writes_nothing(env, bad):
    before = ik.tree(env.tmp)
    r = env.post(bad, target=f"/api/v1/inbox/{bad}/decision")
    assert r.status in (400, 404), (r.status, r.text[:100])
    assert ik.tree(env.tmp) == before


def test_an_unknown_but_valid_id_is_404_not_found(env):
    r = env.post(secrets.token_hex(16))
    assert r.status == 404 and err(r) == "not_found"
    assert decs(env.state) == []


@pytest.mark.parametrize("body", [b"", b"{", b"[]", b'"deny"', b"null", b"1", b"{}", b'{"decision":"approve"}',
                                  b'{"decision":"GRANT"}', b'{"decision":"Grant"}', b'{"decision":true}',
                                  b'{"decision":["grant"]}', b'{"decision":null}', b'{"decision":"grant "}',
                                  b'{"Decision":"grant"}', b"\xff\xfe", b'{"decision":"grant"}garbage',
                                  b'[' * 900])
def test_a_bad_body_is_400_bad_request(env, body):
    req = env.req()
    r = env.post(req["id"], body)
    assert r.status == 400 and err(r) == "bad_request", (r.status, r.text[:100])
    assert decs(env.state) == []


def test_extra_fields_in_the_body_never_reach_the_decision(env):
    req = env.req()
    r = env.post(req["id"], {"decision": "deny", "args_sha256": "f" * 16, "mac": "x", "id": "0" * 32, "via": "cli",
                             "tool": "other"})
    if r.status == 200:
        d = read_dec(env.state, req["id"])
        assert d["args_sha256"] == req["args_sha256"] and d["id"] == req["id"] and d["via"] == "ui"
        assert d["mac"] != "x"
    else:
        assert r.status == 400 and decs(env.state) == []


def test_replay_is_already_decided_and_keeps_the_first_decision(env):
    req = env.req()
    assert env.post(req["id"], {"decision": "deny"}).status == 200
    first = (ik.dec_path(env.state, req["id"])).read_bytes()
    r = env.post(req["id"], {"decision": "grant"})
    assert 400 <= r.status < 500 and err(r) == "already_decided", (r.status, r.text)
    assert ik.dec_path(env.state, req["id"]).read_bytes() == first
    r = env.post(req["id"], {"decision": "deny"})
    assert err(r) == "already_decided"


def test_an_expired_request_is_refused_and_writes_nothing(env):
    req = env.req(created_ts=time.time() - 500, expires_ts=time.time() - 5)
    r = env.post(req["id"], {"decision": "grant"})
    assert 400 <= r.status < 500 and err(r) == "expired", (r.status, r.text)
    assert decs(env.state) == []


def test_a_request_that_expires_between_listing_and_click_is_refused(env):
    req = env.req(created_ts=time.time() - 10, expires_ts=time.time() + 2.5)
    assert [i["id"] for i in env.items()] == [req["id"]]
    time.sleep(3.0)
    r = env.post(req["id"], {"decision": "grant"})
    assert err(r) in ("expired", "not_found") and decs(env.state) == []


@pytest.mark.parametrize("method", ["PUT", "DELETE", "PATCH", "GET", "OPTIONS"])
def test_other_methods_on_the_decision_path_are_not_allowed(env, method):
    req = env.req()
    r = env.post(req["id"], method=method, csrf=None, origin=None, ctype=None, pace=False)
    assert r.status in (404, 405) and decs(env.state) == []
    assert not [n for n in r.header_names() if n.startswith("access-control-")]


@pytest.mark.parametrize("path", ["/api/v1/inbox", "/api/v1/inbox/csrf", "/api/v1/model", "/api/v1/health",
                                  "/api/v1/policy", "/api/v1/sessions/0123456789abcdef", "/api/v1/stream", "/",
                                  "/app.js", "/api/v1/handoff"])
def test_only_the_decision_endpoint_allows_post(env, path):
    r = env.post("x", target=path, csrf=env.csrf(), body=b"{}")
    assert r.status in (404, 405), (path, r.status)
    if r.status == 405:
        assert r.header("allow", "") in ("GET, HEAD", "GET,HEAD")


def test_traversal_in_the_decision_path_is_refused(env):
    req = env.req()
    for t in (f"/api/v1/inbox/../inbox/{req['id']}/decision", f"/api/v1/inbox/{req['id']}/../decision",
              f"/api/v1/inbox//{req['id']}/decision", f"/api/v1/inbox/{req['id']}/decision/",
              f"/api/v1/inbox/{req['id']}/decision?x=1&decision=grant"):
        r = env.post(req["id"], {"decision": "grant"}, target=t)
        assert decs(env.state) == [] or r.status == 200, (t, r.status)
    d = read_dec(env.state, req["id"])
    assert d is None or d["via"] == "ui"


def test_the_decision_is_in_the_body_never_in_the_query(env):
    req = env.req()
    r = env.post(req["id"], b"{}", target=f"/api/v1/inbox/{req['id']}/decision?decision=grant")
    assert r.status == 400 and decs(env.state) == []


def test_posting_does_not_touch_the_audit_log_or_the_policy(env, small_log):
    req = env.req()
    # the state directory sits beside the log in this test and gets the decision file (that is the one intended write)
    outside = lambda: {k: v for k, v in ik.tree(small_log.parent).items() if not k.startswith("st")}   # noqa: E731
    before = outside()
    log_before, pol_before = small_log.read_bytes(), env.policy.read_bytes()
    assert env.post(req["id"], {"decision": "deny"}).status == 200
    assert outside() == before and small_log.read_bytes() == log_before and env.policy.read_bytes() == pol_before


def test_the_key_is_never_changed_or_shown(env):
    req = env.req()
    k = read_key(env.state)
    r = env.post(req["id"], {"decision": "deny"})
    assert read_key(env.state) == k and mode_of(env.state / "approvals.key") == 0o600
    assert k.hex() not in r.text and k.hex() not in env.srv.stdout_text + env.srv.stderr_text


def test_server_output_never_carries_request_content(env):
    req = env.req(preview={"ids": "PREVIEW-" + ik.unique_token()})
    env.items()
    env.post(req["id"], {"decision": "deny"})
    out = env.srv.output_after_first_line
    assert "PREVIEW-" not in out and req["id"] not in out and req["args_sha256"] not in out
    assert env.srv.token not in out


def test_rate_limit_is_429_above_5_posts_per_second(tmp_path, server_factory, small_log):
    e = Env(tmp_path, server_factory, small_log)
    c = e.csrf()
    codes, t0 = [], time.time()
    for _ in range(25):
        codes.append(e.post(secrets.token_hex(16), csrf=c, pace=False).status)
    elapsed = time.time() - t0
    assert 429 in codes, codes
    allowed = [x for x in codes if x != 429]
    assert len(allowed) <= 5 * (int(elapsed) + 1) + 1, (codes, elapsed)
    assert all(x in (404, 429) for x in codes)
    r = e.post(secrets.token_hex(16), csrf=c, pace=False)
    assert "traceback" not in r.text.lower()


def test_the_rate_limit_recovers(tmp_path, server_factory, small_log):
    e = Env(tmp_path, server_factory, small_log)
    c = e.csrf()
    for _ in range(15):
        e.post(secrets.token_hex(16), csrf=c, pace=False)
    time.sleep(1.5)
    assert e.post(secrets.token_hex(16), csrf=c, pace=False).status == 404


# =========================================================================== stream
def test_the_stream_update_carries_a_pending_counter_and_no_raw_data(env):
    s = env.srv.stream()
    try:
        assert s.status == 200
        s.wait_for("update", 10)
        req = env.req(preview={"ids": "STREAMLEAK-" + ik.unique_token()}, reason="REASONLEAK" + ik.unique_token())
        seen = []
        end = time.time() + 12
        pending = None
        while time.time() < end:
            d = s.wait_for("update", 3)
            if d:
                seen.append(d)
                try:
                    pending = json.loads(d).get("inbox", {}).get("pending")
                except (ValueError, AttributeError):
                    pending = None
                if pending == 1:
                    break
        s.collect(1.0)
        raw = s.raw.decode("utf-8", "replace")
        assert "STREAMLEAK-" not in raw and "REASONLEAK" not in raw and req["id"] not in raw
        assert read_key(env.state).hex() not in raw
        assert pending == 1, seen[-2:]
    finally:
        s.close()


# =========================================================================== end to end (gateway subprocess + dashboard)
def read_audit(path: Path) -> list[dict]:
    rows = []
    files = [path] if path.is_file() else sorted(p for p in path.glob("*.jsonl") if p.name != "index.jsonl")
    for p in files:
        rows += [json.loads(x) for x in p.read_text().splitlines() if x.strip()]
    return rows


def wait_item(env, timeout=15):
    end = time.time() + timeout
    while time.time() < end:
        r = env.srv.api("/inbox")
        if r.status == 200:
            items = find_list(r.json())
            if items:
                return items[0]
        time.sleep(0.2)
    raise AssertionError("no request in the dashboard inbox")


def e2e_setup(tmp_path, server_factory, timeout=60):
    st = make_state(tmp_path, "st")
    pol, flog, alog = proc_policy(tmp_path, st, timeout=timeout)
    gp = GatewayProc(pol, cwd=tmp_path)
    r = gp.initialize(timeout=20)
    assert r is not None and "result" in r, gp.stderr[-300:]
    e = Env.__new__(Env)
    e.tmp, e.state, e.policy, e._last = tmp_path, st, pol, 0.0
    e.srv = server_factory(alog, policy=pol, args=["--inbox"])
    return gp, e, flog, alog


def test_end_to_end_a_dashboard_deny_blocks_and_a_dashboard_grant_runs_the_call(tmp_path, server_factory):
    gp, e, flog, alog = e2e_setup(tmp_path, server_factory)
    try:
        # call 1: denied in the dashboard
        rid1 = gp.call_tool("fake.delete_emails", {"ids": [1], "note": "first"})
        item = wait_item(e)
        assert item["tool"] == "fake.delete_emails" and item["control"] == "destructive"
        assert e.post(item["id"], {"decision": "deny"}).status == 200
        resp = gp.wait(rid1, 20)
        assert ik.is_refused(resp), ik.result_text(resp)
        assert fake_tool_calls(flog) == []
        # call 2: granted in the dashboard
        end = time.time() + 10
        while time.time() < end and e.items():
            time.sleep(0.2)
        rid2 = gp.call_tool("fake.delete_emails", {"ids": [2], "note": "second"})
        item2 = wait_item(e)
        assert item2["id"] != item["id"]
        r = e.post(item2["id"], {"decision": "grant"})
        assert r.status == 200
        resp2 = gp.wait(rid2, 20)
        assert resp2 and not ik.is_refused(resp2), ik.result_text(resp2)
        calls = fake_tool_calls(flog)
        assert len(calls) == 1 and calls[0]["params"]["arguments"]["ids"] == [2]
        rows = read_audit(alog)
        by = {r["event"]: r for r in rows if r["event"].startswith("approval_")}
        denied = [r for r in rows if r["event"] == "approval_denied"]
        granted = [r for r in rows if r["event"] == "approval_granted"]
        assert denied and denied[0]["request_id"] == item["id"] and denied[0]["via"] == "ui"
        assert granted and granted[0]["request_id"] == item2["id"] and granted[0]["via"] == "ui"
        text = "\n".join(json.dumps(r) for r in rows)
        assert read_key(e.state).hex() not in text
        end = time.time() + 5
        while time.time() < end and [n for n in listing(e.state) if n.endswith((".req.json", ".dec.json"))]:
            time.sleep(0.1)
        assert [n for n in listing(e.state) if n.endswith((".req.json", ".dec.json"))] == []
        assert e.items() == []
    finally:
        gp.stop()


def test_end_to_end_a_replayed_dashboard_decision_does_not_grant_the_next_call(tmp_path, server_factory):
    gp, e, flog, alog = e2e_setup(tmp_path, server_factory)
    try:
        rid1 = gp.call_tool("fake.delete_emails", {"ids": [1]})
        item = wait_item(e)
        assert e.post(item["id"], {"decision": "grant"}).status == 200
        got = ik.dec_path(e.state, item["id"])
        saved = got.read_bytes() if got.exists() else None
        assert not ik.is_refused(gp.wait(rid1, 20))
        rid2 = gp.call_tool("fake.delete_emails", {"ids": [1]})
        item2 = wait_item(e)
        if saved:
            ik.write_json_atomic(ik.dec_path(e.state, item2["id"]), saved)
        resp = gp.wait(rid2, 8) if saved else None
        if saved:
            assert ik.is_refused(resp), "an old decision granted a new call"
            assert len(fake_tool_calls(flog)) == 1
    finally:
        gp.stop()


def test_end_to_end_without_any_decision_the_gateway_times_out_and_the_inbox_empties(tmp_path, server_factory):
    gp, e, flog, alog = e2e_setup(tmp_path, server_factory, timeout=3)
    try:
        rid = gp.call_tool("fake.delete_emails", {"ids": [1]})
        item = wait_item(e)
        resp = gp.wait(rid, 25)
        assert ik.is_refused(resp) and fake_tool_calls(flog) == []
        time.sleep(1.0)
        r = e.post(item["id"], {"decision": "grant"})
        assert 400 <= r.status < 500 and err(r) in ("expired", "not_found")
    finally:
        gp.stop()


# =========================================================================== frontend, checked as source text
@pytest.fixture(scope="module")
def inbox_server(tmp_path_factory, gateway_logs):
    f, _, _, _ = gateway_logs
    base = tmp_path_factory.mktemp("fe")
    st = make_state(base, "st")
    pol = write_policy(base / "p.toml", state=st)
    srv = start_server(f, policy=pol, args=["--inbox"])
    yield srv
    srv.stop()


@pytest.fixture(scope="module")
def js():
    """Our own source text of the interface (ui/frontend/src: ts and tsx, without tests and the development fixtures)."""
    out = {k: v for k, v in frontend_sources().items() if k.endswith((".ts", ".tsx"))}
    assert "pages/inbox.tsx" in out
    return out


@pytest.fixture(scope="module")
def pages(inbox_server):
    out = {}
    for p in ("/index.html", ENTRY_CSS):
        r = inbox_server.get(p, auth=False)
        assert r.status == 200
        out[p] = r.text
    return out


ALL_BANNED = ["dangerouslySetInnerHTML", "innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "javascript:",
              "localStorage", "sessionStorage", "srcdoc", "createContextualFragment", "DOMParser", "execScript"]


@pytest.mark.parametrize("needle", ALL_BANNED)
def test_with_the_inbox_the_banned_sinks_are_still_absent(js, pages, needle):
    for name, text in {**js, **pages}.items():
        if needle == "localStorage" and name == "lib/prefs.ts":
            continue                                                  # the theme; never the token (test_ui_frontend_static)
        assert needle not in text, f"{needle!r} in {name}"


def test_no_eval_or_dynamic_code_with_the_inbox(js):
    for name, text in js.items():
        for rx in (r"\beval\s*\(", r"new\s+Function\b", r"""\bset(?:Timeout|Interval)\s*\(\s*["'`]""",
                   r"""setAttribute\s*\(\s*["']on""", r"""setAttribute\s*\(\s*["']style["']"""):
            assert not re.search(rx, text), (rx, name)


def joined(js):
    return "\n".join(js.values())


def test_the_frontend_has_the_inbox_view_and_talks_to_the_endpoints(js, pages):
    text = joined(js) + pages["/index.html"]
    assert "/api/v1/inbox" in text
    # the view was called "Freigaben (offen)" in the first interface; the new one calls the navigation entry "Inbox"
    assert re.search(r'inbox: "Inbox"', text) and "InboxPage" in text and "approval = inbox" in text
    assert "remaining_s" in text


def test_the_post_sends_all_required_headers(js):
    text = joined(js)
    assert re.search(r"""["']POST["']""", text)
    assert "X-MWG-CSRF" in text and "Authorization" in text and "application/json" in text


def test_the_decision_is_posted_from_one_place_only(js):
    holders = [n for n, t in js.items() if re.search(r"""["']POST["']""", t)]
    assert len(holders) == 1, holders
    assert len(re.findall(r"""["']POST["']""", js[holders[0]])) <= 2


def test_a_confirmation_dialog_exists(js, pages):
    text = joined(js) + pages["/index.html"]
    assert re.search(r"""showModal|role["']?\s*[:,=]\s*["'](?:alertdialog|dialog)|["']dialog["']|<dialog|aria-modal""", text), \
        "no confirmation dialog found"
    assert re.search(r"Ablehnen|Deny|Reject", text)


def test_the_dialog_focuses_deny_and_never_grant(js):
    text = js["pages/inbox.tsx"]
    ctx = [text[max(0, m.start() - 500):m.end() + 200] for m in re.finditer(r"\.focus\(", text)]
    assert ctx, "no focus() call: the dialog does not set a default focus"
    assert any(re.search(r"ablehn|deny|reject|cancel", c, re.I) for c in ctx)
    for c in ctx:
        near = c[-260:]
        assert not (re.search(r"grant|freigeb", near, re.I) and not re.search(r"ablehn|deny|reject|cancel", near, re.I)), near


def test_there_is_no_key_shortcut_for_grant(js, pages):
    text = joined(js) + pages["/index.html"]
    assert "accesskey" not in text.lower()
    for m in re.finditer(r"""key(?:down|up|press)""", text):
        ctx = text[max(0, m.start() - 300):m.end() + 600]
        assert not re.search(r"grant|freigeb", ctx, re.I), ctx


def test_nothing_posts_by_itself(js):
    text = joined(js)
    for m in re.finditer(r"""\bset(?:Timeout|Interval)\s*\(""", text):
        ctx = text[m.start():m.start() + 400]
        assert "POST" not in ctx and not re.search(r"decision\s*\(|decide\w*\s*\(|sendDecision|postDecision", ctx), ctx
    for m in re.finditer(r"""["'](?:load|DOMContentLoaded|hashchange|visibilitychange|focus)["']""", text):
        ctx = text[m.start():m.start() + 300]
        assert "POST" not in ctx, ctx


def test_the_posting_function_is_only_reached_from_a_click(js):
    """The function that sends is called only inside an onClick handler of a button (it was an xfail heuristic in the
    first interface; the markup of the new one makes it exact)."""
    code = re.sub(r"//[^\n]*", "", js["pages/inbox.tsx"])
    calls = list(re.finditer(r"\b(?:send|onSend)\(req, \"(?:grant|deny)\"\)", code))
    assert len(calls) >= 3
    for m in calls:
        assert re.search(r"onClick=\{\(\) => $", code[max(0, m.start() - 24):m.start()]), m.group(0)
    for m in re.finditer(r"use(?:Effect|LayoutEffect)\(\(\) => \{.*?\}, \[", code, re.S):
        assert not re.search(r"decide|\bsend\(|onSend\(", m.group(0)), "an effect must never decide"


def test_texts_are_react_text_nodes_and_no_raw_value_goes_into_attributes(js):
    """Every value of a request (tool, reason, control, message, preview, hosts) is a child of an element; the only
    attribute built from a request is an id made of the checked 32 hex digits."""
    code = js["pages/inbox.tsx"]
    for attr, value in jsx_attributes(code, ("title", "aria-label", "aria-labelledby", "id", "href", "src", "alt", "placeholder",
                                             "name", "value", "data-id")):
        assert not re.search(r"\.(?:tool|reason|control|message|preview|host|raw|effective|flags|names|labels|foreign)\b", value), \
            f"a request value in the attribute {attr}={value}"
        if "req." in value or "${" in value:
            assert re.search(r"req\.id\b", value) and not re.search(r"req\.(?!id)", value), f"{attr}={value}"
    assert "validRequestId" in js["lib/inbox.ts"] and "[0-9a-f]{32}" in js["lib/inbox.ts"]
    assert "dangerouslySetInnerHTML" not in code


def test_errors_are_visible_in_the_inbox_view(js):
    """The page maps the status codes of the decision endpoint (410 expired, 409 already_decided, 404 not_found) to
    German texts; the error codes themselves are the server's, not the page's."""
    text = joined(js)
    for code, word in ((410, "abgelaufen"), (409, "schon entschieden"), (404, "nicht (mehr) offen")):
        assert re.search(rf"\b{code}\s*:\s*\"[^\"]*{re.escape(word)}", text), (code, word)


@pytest.mark.xfail(strict=False, reason="spec unclear: exact wording of the banner; the spec only says 'not read-only any more'")
def test_the_banner_says_the_dashboard_is_no_longer_read_only(js, pages):
    assert re.search(r"nicht mehr nur lesend|no longer read-only", joined(js) + pages["/index.html"], re.I)


# =========================================================================== docs
def test_ui_limits_names_the_inbox_mode():
    text = (REPO / "docs" / "ui-limits.md").read_text(encoding="utf-8")
    assert "--inbox" in text


@pytest.mark.xfail(strict=False, reason="spec unclear: exact wording in docs/ui-limits.md")
def test_ui_limits_says_the_dashboard_is_not_read_only_with_the_inbox():
    text = (REPO / "docs" / "ui-limits.md").read_text(encoding="utf-8")
    assert re.search(r"nicht mehr nur lesend", text)


@pytest.mark.xfail(strict=False, reason="spec unclear: the README text is not specified, only 'correct the docs/README'")
def test_readme_no_longer_describes_the_unconnected_queue():
    text = (REPO / "README.md").read_text(encoding="utf-8")
    assert "inbox" in text.lower()
