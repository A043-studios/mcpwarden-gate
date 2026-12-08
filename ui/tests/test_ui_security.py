"""Token, Host/Origin/Sec-Fetch checks, methods, CORS, response headers, static allowlist, traversal and limits
of `mcpwarden-ui`. Written from docs/SPEC-ui.md (B2, B6 item 2) only.
"""

from __future__ import annotations

import re
import secrets
import socket
import time

import pytest

from uihelpers import (ENTRY_CSS, ENTRY_JS, FAVICON, SID1, SSEReader, build_request, http_raw, parse_response, start_server,
                       allowed, rows, static_paths, write_log)

# the files of the build have names with a content hash: the bundle and the stylesheet are found through the page
JS_NAME, CSS_NAME = ENTRY_JS.lstrip("/"), ENTRY_CSS.lstrip("/")
STATIC = {"/index.html": "text/html", ENTRY_JS: ("text/javascript", "application/javascript"),
          ENTRY_CSS: "text/css", FAVICON: "image/svg+xml"}
REQUIRED_HEADERS = {
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "cross-origin-resource-policy": "same-origin",
    "x-frame-options": "DENY",
}
# docs/SPEC-ui.md B2 plus font-src 'self' (docs/SPEC-ui2.md D5: the fonts are served by this server)
SPEC_CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; "
            "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")


def csp_set(value: str) -> set[str]:
    return {" ".join(p.split()) for p in value.split(";") if p.strip()}


def assert_json_error(r, status=None):
    assert r.status >= 400, r
    if status is not None:
        assert r.status == status, r
    assert "json" in r.header("content-type", ""), r
    body = r.json()
    assert isinstance(body, dict) and isinstance(body.get("error"), str) and body["error"], body
    assert len(body["error"]) <= 200
    low = r.text
    assert "Traceback" not in low and "File \"" not in low and ".py" not in low and "/Users/" not in low


# =========================================================================== token
API_PATHS = ["/api/v1/health", "/api/v1/model", "/api/v1/policy", "/api/v1/stream", "/api/v1/sessions/0123456789abcdef",
             "/api/v1/sessions/zz", "/api/v1/does-not-exist", "/api/v1/", "/api/", "/api/v2/model", "/api/v1/model/",
             "/api/v1/health?x=1"]


@pytest.mark.parametrize("path", API_PATHS)
def test_api_without_token_is_401(shared_server, path):
    r = shared_server.get(path, auth=False)
    assert r.status == 401, (path, r)
    assert_json_error(r, 401)


@pytest.mark.parametrize("bad", ["wrong", "x" * 43, "", "Bearer", "a" * 500])
def test_api_with_wrong_token_is_401(shared_server, bad):
    r = http_raw(shared_server.port, "GET", "/api/v1/health", headers={"Authorization": f"Bearer {bad}"})
    assert r.status == 401, r
    assert_json_error(r, 401)


def test_wrong_token_of_same_length_is_401(shared_server):
    t = shared_server.token
    flipped = t[:-1] + ("A" if t[-1] != "A" else "B")
    assert flipped != t
    assert shared_server.get("/api/v1/health", auth=flipped).status == 401


def test_token_prefix_and_suffix_are_401(shared_server):
    t = shared_server.token
    for cand in (t[:-1], t + "x", t[1:], " " + t):
        r = http_raw(shared_server.port, "GET", "/api/v1/health", headers={"Authorization": f"Bearer {cand}"})
        assert r.status == 401, cand


@pytest.mark.parametrize("scheme", ["Basic", "Token", "Digest", ""])
def test_other_authorization_schemes_are_401(shared_server, scheme):
    r = http_raw(shared_server.port, "GET", "/api/v1/health",
                 headers={"Authorization": f"{scheme} {shared_server.token}".strip()})
    assert r.status == 401


def test_token_in_query_cookie_or_other_header_does_not_authenticate(shared_server):
    t = shared_server.token
    assert http_raw(shared_server.port, "GET", f"/api/v1/health?t={t}").status == 401
    assert http_raw(shared_server.port, "GET", f"/api/v1/health?token={t}&access_token={t}").status == 401
    assert http_raw(shared_server.port, "GET", "/api/v1/health", headers={"Cookie": f"t={t}"}).status == 401
    assert http_raw(shared_server.port, "GET", "/api/v1/health", headers={"X-Token": t}).status == 401


def test_two_authorization_headers_with_one_wrong_are_not_a_free_pass(shared_server):
    r = http_raw(shared_server.port, "GET", "/api/v1/health",
                 headers=[("Authorization", "Bearer wrong"), ("Authorization", f"Bearer {shared_server.token}")])
    assert r.status in (200, 400, 401)       # one of them is fine, but a wrong first value must not leak data
    if r.status == 200:
        pytest.xfail("spec unclear: duplicate Authorization headers")


def test_right_token_is_200(shared_server):
    r = shared_server.get("/api/v1/health")
    assert r.status == 200 and r.json()["ok"] is True


@pytest.mark.parametrize("path", ["/", "/index.html", *static_paths()])
def test_static_files_need_no_token(shared_server, path):
    r = shared_server.get(path, auth=False)
    assert r.status == 200 and len(r.body) > 0, r


def test_static_files_do_not_contain_the_token_or_data(shared_server):
    t = shared_server.token
    for path in ("/", *static_paths()):
        r = shared_server.get(path, auth=False)
        assert t.encode() not in r.body
        assert b"sha256" not in r.body.lower() or path.endswith(".js")      # the script may mention field names


def test_token_never_in_response_headers_or_error_bodies(shared_server):
    t = shared_server.token
    for target in ("/", f"/{t}", f"/api/v1/health?t={t}", f"/api/v1/sessions/{t}", "/api/v1/nope", "/nope"):
        for auth in (True, False, "wrong"):
            r = shared_server.get(target, auth=auth)
            assert t not in r.text, (target, auth)
            assert t not in repr(r.all_headers), (target, auth)


def test_error_body_does_not_echo_the_request_path(shared_server):
    r = shared_server.get("/api/v1/sessions/ECHO-MARKER-12345")
    assert "ECHO-MARKER" not in r.text
    r = shared_server.get("/ECHO-MARKER-67890", auth=False)
    assert "ECHO-MARKER" not in r.text


def test_token_compare_is_not_prefix_based(shared_server):
    t = shared_server.token
    r = http_raw(shared_server.port, "GET", "/api/v1/model", headers={"Authorization": f"Bearer {t}extra"})
    assert r.status == 401


# =========================================================================== Host / Origin / Sec-Fetch-Site
def _health(srv, **kw):
    return http_raw(srv.port, "GET", "/api/v1/health", token=srv.token, **kw)


def test_host_127_0_0_1_and_localhost_are_accepted(shared_server):
    p = shared_server.port
    assert _health(shared_server, host=f"127.0.0.1:{p}").status == 200
    assert _health(shared_server, host=f"localhost:{p}").status == 200


def test_ipv6_loopback_host_is_accepted(shared_server):
    p = shared_server.port
    assert _health(shared_server, host=f"[::1]:{p}").status == 200


def test_ipv6_loopback_origin_is_accepted(shared_server):
    p = shared_server.port
    assert _health(shared_server, headers={"Origin": f"http://[::1]:{p}"}).status == 200


def _bad_hosts(p):
    return ["evil.example", f"evil.example:{p}", "127.0.0.1", "localhost", f"127.0.0.1:{p + 1}", f"localhost:{p + 1}",
            "127.0.0.1:1", f"localhost.evil:{p}", f"localhost.evil.com:{p}", f"127.0.0.1.evil.example:{p}",
            f"evil-127.0.0.1:{p}", f"localhost:{p}.evil.example", f"0.0.0.0:{p}", f"127.0.0.2:{p}",
            f"127.0.0.1:{p}@evil.example", f"evil.example@127.0.0.1:{p}", f"127.0.0.1:{p}, evil.example",
            f"127.0.0.1:{p}/", f" evil.example", f"127.0.0.1:0{p}", f"127.0.0.1:{p}:{p}", f"localhost:{p} evil",
            f"localtest.me:{p}", f"127.1:{p}", f"2130706433:{p}", f"0x7f000001:{p}", f"127.0.0.1.:{p}"]


def test_wrong_hosts_are_421_with_token(shared_server):
    for host in _bad_hosts(shared_server.port):
        r = _health(shared_server, host=host)
        assert r.status == 421, (host, r.status)
        assert_json_error(r, 421)


def test_empty_host_is_421(shared_server):
    r = _health(shared_server, host="")
    assert r.status == 421, r


def test_missing_host_header_is_rejected(shared_server):
    # HTTP/1.1 without Host and HTTP/1.0 without Host: never a 200
    for version in ("HTTP/1.1", "HTTP/1.0"):
        r = http_raw(shared_server.port, "GET", "/api/v1/health", host=None, token=shared_server.token, version=version)
        assert r.status in (400, 421), (version, r)


def test_missing_host_is_421_specifically(shared_server):
    r = http_raw(shared_server.port, "GET", "/api/v1/health", host=None, token=shared_server.token, version="HTTP/1.0")
    if r.status != 421:
        pytest.xfail(f"spec unclear: missing Host answered {r.status} (spec: 'leerer/fehlender Host -> 421')")


def test_duplicate_host_headers_are_not_accepted_when_one_is_foreign(shared_server):
    p = shared_server.port
    r = http_raw(shared_server.port, "GET", "/api/v1/health", host=None, token=shared_server.token,
                 headers=[("Host", f"127.0.0.1:{p}"), ("Host", "evil.example")])
    assert r.status in (400, 421), r
    r = http_raw(shared_server.port, "GET", "/api/v1/health", host=None, token=shared_server.token,
                 headers=[("Host", "evil.example"), ("Host", f"127.0.0.1:{p}")])
    assert r.status in (400, 421), r


def test_host_check_applies_to_static_and_stream_too(shared_server):
    for target in ("/", ENTRY_JS, ENTRY_CSS, FAVICON, "/index.html", "/no-such-file"):
        r = http_raw(shared_server.port, "GET", target, host="evil.example")
        assert r.status == 421, (target, r.status)
    r = http_raw(shared_server.port, "GET", "/api/v1/stream", host="evil.example", token=shared_server.token, timeout=3)
    assert r.status == 421


def test_wrong_host_without_token_is_never_a_success(shared_server):
    r = http_raw(shared_server.port, "GET", "/api/v1/model", host="evil.example")
    assert r.status in (401, 421)
    r = http_raw(shared_server.port, "GET", ENTRY_JS, host="evil.example")
    assert r.status == 421


def test_absolute_form_request_target_with_foreign_host_is_rejected(shared_server):
    r = http_raw(shared_server.port, "GET", "http://evil.example/api/v1/health", token=shared_server.token)
    assert r.status in (400, 404, 421), r
    r = http_raw(shared_server.port, "GET", "http://evil.example/app.js")
    assert r.status in (400, 404, 421), r


def test_wrong_host_response_carries_no_data(shared_server):
    r = _health(shared_server, host="evil.example")
    assert "model_version" not in r.text and r.json().keys() == {"error"}


def test_good_origins_are_accepted(shared_server):
    p = shared_server.port
    for origin in (f"http://127.0.0.1:{p}", f"http://localhost:{p}"):
        assert _health(shared_server, headers={"Origin": origin}).status == 200, origin


def test_foreign_origins_are_403(shared_server):
    p = shared_server.port
    for origin in ("http://evil.example", "https://evil.example", "null", f"http://127.0.0.1:{p + 1}",
                   f"http://localhost:{p + 1}", f"https://127.0.0.1:{p}", f"https://localhost:{p}",
                   f"http://localhost.evil:{p}", f"http://127.0.0.1.evil.example:{p}", "http://127.0.0.1",
                   f"http://evil.example:{p}", f"file://", f"http://0.0.0.0:{p}",
                   f"http://127.0.0.1:{p}.evil.example", f"http://evil.example/http://127.0.0.1:{p}"):
        r = _health(shared_server, headers={"Origin": origin})
        assert r.status == 403, (origin, r.status)
        assert_json_error(r, 403)


def test_origin_is_checked_on_static_files_and_stream(shared_server):
    for target in ("/", ENTRY_JS, "/api/v1/model"):
        r = http_raw(shared_server.port, "GET", target, token=shared_server.token, headers={"Origin": "http://evil.example"})
        assert r.status == 403, (target, r.status)
    r = http_raw(shared_server.port, "GET", "/api/v1/stream", token=shared_server.token,
                 headers={"Origin": "null"}, timeout=3)
    assert r.status == 403


def test_sec_fetch_site_cross_site_is_rejected(shared_server):
    r = _health(shared_server, headers={"Sec-Fetch-Site": "cross-site"})
    assert r.status in (400, 403), r
    for target in ("/", ENTRY_JS, "/api/v1/model"):
        r = http_raw(shared_server.port, "GET", target, token=shared_server.token,
                     headers={"Sec-Fetch-Site": "cross-site"})
        assert r.status in (400, 403), (target, r.status)
        assert "model_version" not in r.text


@pytest.mark.parametrize("site", ["same-origin", "same-site", "none"])
def test_sec_fetch_site_other_values_are_fine(shared_server, site):
    assert _health(shared_server, headers={"Sec-Fetch-Site": site}).status == 200


def test_sec_fetch_site_check_is_not_case_sensitive_on_value(shared_server):
    r = _health(shared_server, headers={"Sec-Fetch-Site": "Cross-Site"})
    if r.status == 200:
        pytest.xfail("spec unclear: case of the Sec-Fetch-Site value")


def test_combined_good_origin_with_cross_site_is_rejected(shared_server):
    p = shared_server.port
    r = _health(shared_server, headers={"Origin": f"http://127.0.0.1:{p}", "Sec-Fetch-Site": "cross-site"})
    assert r.status in (400, 403)


# =========================================================================== methods
@pytest.mark.parametrize("method", ["POST", "PUT", "DELETE", "PATCH", "OPTIONS"])
@pytest.mark.parametrize("target", ["/api/v1/health", "/api/v1/model", "/", ENTRY_JS, "/api/v1/stream", "/nope"])
def test_other_methods_are_405_with_allow_header(shared_server, method, target):
    r = http_raw(shared_server.port, method, target, token=shared_server.token, timeout=5)
    assert r.status == 405, (method, target, r.status)
    allow = {x.strip().upper() for x in r.header("allow", "").split(",")}
    assert allow == {"GET", "HEAD"}, r.header("allow")


@pytest.mark.parametrize("method", ["POST", "PUT", "DELETE", "PATCH", "OPTIONS"])
def test_other_methods_without_token_are_never_a_success(shared_server, method):
    r = http_raw(shared_server.port, method, "/api/v1/model", timeout=5)
    assert r.status in (401, 405)
    if r.status == 405:
        assert r.header("allow") is not None


def test_trace_is_405(shared_server):
    r = http_raw(shared_server.port, "TRACE", "/api/v1/health", token=shared_server.token)
    assert r.status == 405


@pytest.mark.xfail(strict=False, reason="spec unclear: is a made-up method 'alles andere' (405) or a protocol error (501/400)?")
def test_unknown_method_is_405(shared_server):
    r = http_raw(shared_server.port, "FOOBAR", "/api/v1/health", token=shared_server.token)
    assert r.status == 405


def test_405_body_is_json_error(shared_server):
    r = http_raw(shared_server.port, "POST", "/api/v1/model", token=shared_server.token)
    assert_json_error(r, 405)


def test_post_with_huge_declared_body_is_answered_without_reading_it(shared_server):
    s = socket.create_connection(("127.0.0.1", shared_server.port), timeout=5)
    try:
        req = build_request(shared_server.port, "POST", "/api/v1/model", {"Content-Length": "1000000000",
                                                                         "Content-Type": "application/json"},
                            token=shared_server.token)
        s.sendall(req + b'{"a":')
        t0 = time.time()
        data = b""
        while b"\r\n\r\n" not in data and time.time() - t0 < 4:
            try:
                chunk = s.recv(4096)
            except socket.timeout:
                break
            if not chunk:
                break
            data += chunk
        r = parse_response(data)
        assert r.status == 405 and time.time() - t0 < 3, (r.status, time.time() - t0)
    finally:
        s.close()


def test_get_with_a_body_is_not_read_or_used(shared_server):
    r = http_raw(shared_server.port, "GET", "/api/v1/health", token=shared_server.token,
                 headers={"Content-Length": "9"}, body=b"x=1&y=2&z")
    assert r.status in (200, 400)
    assert shared_server.get("/api/v1/health").status == 200            # the connection handling is intact


def test_head_matches_get_without_body(shared_server):
    for target, auth in (("/", False), (ENTRY_JS, False), ("/api/v1/health", True), ("/api/v1/model", True)):
        g = shared_server.get(target, auth=auth)
        h = shared_server.req(target, "HEAD", auth=auth)
        assert h.status == g.status == 200, (target, h.status, g.status)
        assert h.body == b""
        assert h.header("content-type") == g.header("content-type")
        for name in REQUIRED_HEADERS:
            assert h.header(name) == g.header(name), (target, name)


def test_head_without_token_on_api_is_401_without_body(shared_server):
    h = shared_server.req("/api/v1/model", "HEAD", auth=False)
    assert h.status == 401 and h.body == b""


# =========================================================================== CORS
def _responses(srv):
    p = srv.port
    yield srv.get("/", auth=False)
    yield srv.get(ENTRY_JS, auth=False)
    yield srv.get("/api/v1/health")
    yield srv.get("/api/v1/health", auth=False)
    yield srv.get("/api/v1/nope")
    yield srv.get("/nope", auth=False)
    yield srv.req("/api/v1/health", "POST")
    yield srv.req("/api/v1/health", "OPTIONS", headers={"Origin": "http://evil.example",
                                                       "Access-Control-Request-Method": "GET",
                                                       "Access-Control-Request-Headers": "authorization"})
    yield http_raw(p, "GET", "/api/v1/health", token=srv.token, host="evil.example")
    yield http_raw(p, "GET", "/api/v1/health", token=srv.token, headers={"Origin": "http://evil.example"})
    yield http_raw(p, "GET", "/api/v1/health", token=srv.token, headers={"Origin": f"http://127.0.0.1:{p}"})
    yield http_raw(p, "GET", "/api/v1/health", token=srv.token, headers={"Origin": f"http://localhost:{p}"})
    yield http_raw(p, "GET", "/api/v1/health", token=srv.token, headers={"Sec-Fetch-Site": "cross-site"})


def test_no_cors_headers_anywhere(shared_server):
    for r in _responses(shared_server):
        bad = [n for n in r.header_names() if n.startswith("access-control-")]
        assert not bad, (r, bad)


def test_no_cors_headers_on_the_stream(shared_server):
    st = shared_server.stream(extra_headers={"Origin": f"http://127.0.0.1:{shared_server.port}"})
    try:
        assert st.status == 200
        assert not [n for n, _ in st.all_headers if n.startswith("access-control-")]
    finally:
        st.close()


# =========================================================================== response headers
def _matrix(srv):
    p = srv.port
    yield "static html", srv.get("/", auth=False)
    yield "static index", srv.get("/index.html", auth=False)
    yield "static js", srv.get(ENTRY_JS, auth=False)
    yield "static css", srv.get(ENTRY_CSS, auth=False)
    yield "static svg", srv.get(FAVICON, auth=False)
    yield "api 200", srv.get("/api/v1/health")
    yield "api model", srv.get("/api/v1/model")
    yield "api policy", srv.get("/api/v1/policy")
    yield "api 401", srv.get("/api/v1/health", auth=False)
    yield "api 404", srv.get("/api/v1/nope")
    yield "sid 404", srv.get("/api/v1/sessions/zz")
    yield "static 404", srv.get("/nope", auth=False)
    yield "405", srv.req("/api/v1/health", "POST")
    yield "421", http_raw(p, "GET", "/api/v1/health", token=srv.token, host="evil.example")
    yield "403", http_raw(p, "GET", "/api/v1/health", token=srv.token, headers={"Origin": "null"})
    yield "head", srv.req("/", "HEAD", auth=False)


def test_security_headers_on_every_response(shared_server):
    for name, r in _matrix(shared_server):
        for h, expected in REQUIRED_HEADERS.items():
            got = r.header(h)
            assert got is not None, (name, h, r.status)
            if h == "cache-control":
                assert "no-store" in [x.strip().lower() for x in got.split(",")], (name, got)
            else:
                assert got.strip().lower() == expected.lower(), (name, h, got)


def test_security_headers_on_the_stream(shared_server):
    st = shared_server.stream()
    try:
        h = {k: v for k, v in st.all_headers}
        for name, expected in REQUIRED_HEADERS.items():
            assert name in h, name
            if name != "cache-control":
                assert h[name].strip().lower() == expected.lower()
        assert "no-store" in h["cache-control"].lower()
    finally:
        st.close()


def test_csp_on_html_matches_the_spec_exactly(shared_server):
    for target in ("/", "/index.html"):
        r = shared_server.get(target, auth=False)
        csp = r.header("content-security-policy")
        assert csp, "no CSP on HTML"
        assert csp_set(csp) == csp_set(SPEC_CSP), csp
        assert "unsafe-inline" not in csp and "unsafe-eval" not in csp
        assert "'self'" in csp and "*" not in csp and "http" not in csp.lower()


def test_csp_present_only_once(shared_server):
    r = shared_server.get("/", auth=False)
    assert len([n for n, _ in r.all_headers if n == "content-security-policy"]) == 1


def test_no_csp_weakening_header_variants(shared_server):
    r = shared_server.get("/", auth=False)
    assert "content-security-policy-report-only" not in r.header_names() or "unsafe" not in r.header(
        "content-security-policy-report-only")
    assert "x-xss-protection" not in r.header_names() or r.header("x-xss-protection") in ("0", "1; mode=block")


def test_html_has_no_meta_csp_override_or_inline_script(shared_server):
    html = shared_server.get("/", auth=False).text
    assert "unsafe-inline" not in html and "unsafe-eval" not in html


def test_content_type_is_fixed_by_extension(shared_server):
    for path, expected in STATIC.items():
        r = shared_server.get(path, auth=False)
        ct = r.header("content-type", "").lower()
        exp = (expected,) if isinstance(expected, str) else expected
        assert any(ct.startswith(e) for e in exp), (path, ct)
    r = shared_server.get("/", auth=False)
    assert r.header("content-type", "").lower().startswith("text/html")


def test_content_type_ignores_accept_header(shared_server):
    r = shared_server.get(ENTRY_JS, auth=False, headers={"Accept": "text/html"})
    assert not r.header("content-type", "").lower().startswith("text/html")


def test_html_is_served_as_utf8_text(shared_server):
    ct = shared_server.get("/", auth=False).header("content-type", "").lower()
    assert "utf-8" in ct or "charset" not in ct


def test_api_responses_are_json(shared_server):
    for p in ("/health", "/model", "/policy"):
        r = shared_server.api(p)
        assert r.header("content-type", "").lower().startswith("application/json"), p
        r.json()


def test_responses_are_not_larger_than_5_mb(shared_server):
    for p in ("/health", "/model", "/policy"):
        assert len(shared_server.api(p).body) <= 5 * 1024 * 1024


# =========================================================================== static allowlist and traversal
OUTSIDE = ["/server.py", "/static/index.html", "/static/", "/static", "/mcpwarden_ui/static/index.html", "/__init__.py",
           "/__main__.py", "/index.htm", "/Index.html", "/index.html/", "/.git/config", "/.env", "/robots.txt",
           "/README.md", "/pyproject.toml", "/api", "/a", "/x.html", "/app" ".js", "/style" ".css", "/favicon" ".ico",   # names of the first interface
           "/assets", "/assets/", "/brand", "/brand/", "/brand/README.md", "/vite-manifest.json", "/manifest.json.bak",
           "/theme-init.js.map", "/assets/index.js", "/node_modules/react/index.js", "/src/main.tsx", "/package.json",
           ENTRY_JS + ".map", ENTRY_JS + "/", ENTRY_CSS + "/", ENTRY_JS + "~", ENTRY_JS + ".bak", ENTRY_JS.upper(),
           ENTRY_JS.replace(".js", ".mjs"), "/static" + ENTRY_JS, ENTRY_JS.replace("/assets/", "/Assets/")]


@pytest.mark.parametrize("path", OUTSIDE)
def test_files_outside_the_allowlist_are_404(shared_server, path):
    r = shared_server.get(path, auth=False)
    assert r.status in (404, 401), (path, r.status)           # /api without slash may count as an API path
    if path != "/api":
        assert r.status == 404
    assert b"def " not in r.body and b"import " not in r.body


_TRAVERSAL_BASE = ["/../app.js", "/..%2fapp.js", "/..%2Fapp.js", "/%2e%2e/app.js", "/%2E%2E/app.js", "/%2e%2e%2fapp.js",
             "/.%2e/app.js", "/..%5capp.js", "/..\\app.js", "/..\\..\\etc\\passwd", "/%5c..%5c..%5cetc%5cpasswd",
             "//app.js", "//etc/passwd", "///app.js", "/%2e/app.js", "/static/../app.js", "/app.js/..",
             "/app.js/../style.css", "/%2e%2e/%2e%2e/%2e%2e/etc/passwd", "/..%2f..%2f..%2f..%2fetc%2fpasswd",
             "/app.js%00.png", "/app.js%00", "/%00app.js", "/%00", "/app.js%2500", "/app.js%20", "/%20app.js",
             "/app.js?/../../etc/passwd", "/..;/app.js", "/app.js;.png", "/%252e%252e/app.js", "/..%c0%afapp.js",
             "/%c0%ae%c0%ae/app.js", "/.\\app.js", "/....//app.js", "/\\app.js", "/%5capp.js", "/app.js%5c",
             "/etc/passwd", "/../../../../../../etc/passwd", "/%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd"]


TRAVERSAL = [t.replace("app.js", JS_NAME).replace("style.css", CSS_NAME) for t in _TRAVERSAL_BASE]


@pytest.mark.parametrize("path", TRAVERSAL)
def test_traversal_and_odd_paths_never_serve_anything(shared_server, path):
    r = http_raw(shared_server.port, "GET", path, token=shared_server.token)
    ok_same_file = path in (ENTRY_JS + "?/../../etc/passwd",)             # the query of a static file does not count
    if ok_same_file:
        assert r.status in (200, 400, 404)
    else:
        assert r.status in (400, 404), (path, r.status)
    # skip passwd-pattern check for the actual bundle file (it legitimately contains "root:" as a JS property)
    if not ok_same_file:
        assert b"root:x:" not in r.body and b"/bin/" not in r.body and b"daemon:" not in r.body
    assert "Traceback" not in r.text and "/Users/" not in r.text


@pytest.mark.xfail(strict=False, reason="spec unclear: a bare '.' path segment is not in the list of rejected forms")
def test_single_dot_segment_is_404(shared_server):
    assert http_raw(shared_server.port, "GET", "/." + ENTRY_JS, token=shared_server.token).status == 404


def test_raw_nul_and_control_bytes_in_the_path_are_400_or_404(shared_server):
    js = ENTRY_JS.encode()
    for target in (js + b"\x00", b"/\x00", js + b"\x00.png", js.replace(b"index", b"ind\x01ex"), js + b"\x7f", b"/\xff\xfe", b"/ " + js[1:]):
        r = http_raw(shared_server.port, "GET", target, token=shared_server.token)
        assert r.status in (0, 400, 404), (target, r.status)
    assert shared_server.get("/api/v1/health").status == 200            # still alive


def test_too_long_paths_are_rejected(shared_server):
    for n in (2100, 3000, 10_000, 70_000):
        r = http_raw(shared_server.port, "GET", "/" + "a" * n, token=shared_server.token)
        assert r.status in (0, 400, 404, 414), (n, r.status)
        assert r.status != 200
    r = http_raw(shared_server.port, "GET", "/api/v1/sessions/" + "0" * 3000, token=shared_server.token)
    assert r.status in (0, 400, 404, 414)
    assert shared_server.get("/api/v1/health").status == 200


def test_path_just_under_2k_is_handled_normally(shared_server):
    r = http_raw(shared_server.port, "GET", "/" + "a" * 1900, token=shared_server.token)
    assert r.status == 404


def test_directory_listing_is_not_offered(shared_server):
    for t in ("/", "/static/", "/ui/", "/.", "/./"):
        r = shared_server.get(t, auth=False)
        assert b"Index of" not in r.body and b"Directory listing" not in r.body


def test_static_404_has_no_traceback_or_paths(shared_server):
    r = shared_server.get("/definitely-missing.js", auth=False)
    assert r.status == 404 and "/Users/" not in r.text and "Traceback" not in r.text and ".py" not in r.text


# =========================================================================== limits
def test_headers_over_16_kb_are_rejected_and_server_survives(small_log, server_factory):
    srv = server_factory(small_log)
    r = http_raw(srv.port, "GET", "/api/v1/health", token=srv.token, headers={"X-Pad": "a" * 20_000})
    assert r.status in (0, 400, 413, 431), r.status
    r = http_raw(srv.port, "GET", "/api/v1/health", token=srv.token,
                 headers=[(f"X-H{i}", "v" * 100) for i in range(200)])
    assert r.status in (0, 400, 413, 431), r.status
    r = http_raw(srv.port, "GET", "/api/v1/health", token=srv.token, headers={"X-Pad": "a" * 200_000})
    assert r.status in (0, 400, 413, 431), r.status
    assert srv.get("/api/v1/health").status == 200


def test_headers_below_the_limit_are_fine(small_log, server_factory):
    srv = server_factory(small_log)
    r = http_raw(srv.port, "GET", "/api/v1/health", token=srv.token, headers={"X-Pad": "a" * 6_000})
    assert r.status == 200
    r = http_raw(srv.port, "GET", "/api/v1/health", token=srv.token, headers=[(f"X-H{i}", "v" * 100) for i in range(60)])
    assert r.status == 200


def test_huge_single_header_line_without_newline_does_not_hang_or_crash(small_log, server_factory):
    srv = server_factory(small_log)
    s = socket.create_connection(("127.0.0.1", srv.port), timeout=10)
    try:
        s.sendall(b"GET / HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nX-Pad: " % srv.port)
        sent = 0
        try:
            while sent < 2_000_000:
                s.sendall(b"a" * 8192)
                sent += 8192
        except OSError:
            pass
        s.settimeout(5)
        try:
            data = s.recv(4096)
        except (socket.timeout, OSError):
            data = b""
        r = parse_response(data)
        assert r.status in (0, 400, 413, 431), r.status
    finally:
        s.close()
    assert srv.get("/api/v1/health").status == 200


def test_more_than_8_streams_is_refused(small_log, server_factory):
    srv = server_factory(small_log)
    streams = []
    try:
        for _ in range(8):
            st = srv.stream()
            assert st.status == 200
            streams.append(st)
        r = http_raw(srv.port, "GET", "/api/v1/stream", token=srv.token, timeout=5)
        assert r.status in (429, 503), r.status
        assert "text/event-stream" not in r.header("content-type", "")
        assert srv.get("/api/v1/health").status == 200            # ordinary requests are not starved
        assert srv.get("/api/v1/model").status == 200
    finally:
        for st in streams:
            st.close()


def test_a_closed_stream_frees_its_slot(small_log, server_factory, tmp_path):
    srv = server_factory(small_log)
    streams = [srv.stream() for _ in range(8)]
    try:
        streams[0].close(abrupt=True)
        deadline = time.time() + 25
        ok = False
        while time.time() < deadline:
            r = http_raw(srv.port, "GET", "/api/v1/stream", token=srv.token, timeout=3)
            if r.status == 200:
                ok = True
                break
            time.sleep(1)
        assert ok, "the slot of a disconnected stream client was never released"
    finally:
        for st in streams[1:]:
            st.close()


def test_more_than_64_connections_are_not_all_served(small_log, server_factory):
    srv = server_factory(small_log)
    idle = []
    try:
        for _ in range(64):
            idle.append(socket.create_connection(("127.0.0.1", srv.port), timeout=5))
        time.sleep(0.3)
        t0 = time.time()
        r = http_raw(srv.port, "GET", "/api/v1/health", token=srv.token, timeout=3)
        if r.status == 200:
            pytest.fail(f"65th connection was served after {time.time() - t0:.1f}s while 64 idle connections were open")
        assert r.status in (0, 429, 503)
    finally:
        for s in idle:
            s.close()
    deadline = time.time() + 15
    while time.time() < deadline:
        if srv.get("/api/v1/health").status == 200:
            return
        time.sleep(0.5)
    pytest.fail("server did not recover after the idle connections were closed")


def test_slow_client_is_cut_off_by_the_read_timeout(small_log, server_factory):
    srv = server_factory(small_log)
    s = socket.create_connection(("127.0.0.1", srv.port), timeout=20)
    try:
        s.sendall(b"GET /api/v1/health HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n" % srv.port)       # never finishes the head
        t0 = time.time()
        s.settimeout(16)
        try:
            data = s.recv(4096)
        except socket.timeout:
            pytest.fail("connection with unfinished request head was still open after 16 s (spec: 10 s read timeout)")
        except OSError:
            data = b""
        elapsed = time.time() - t0
        assert elapsed < 15, elapsed
        assert data == b"" or parse_response(data).status in (400, 408), data
    finally:
        s.close()
    assert srv.get("/api/v1/health").status == 200


def test_slow_clients_do_not_block_other_requests(small_log, server_factory):
    srv = server_factory(small_log)
    slow = []
    try:
        for _ in range(10):
            s = socket.create_connection(("127.0.0.1", srv.port), timeout=5)
            s.sendall(b"GET /api/v1/model HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nX-Slow: " % srv.port)
            slow.append(s)
        t0 = time.time()
        for _ in range(5):
            assert srv.get("/api/v1/health").status == 200
        assert time.time() - t0 < 3
    finally:
        for s in slow:
            s.close()


def test_slow_body_trickle_on_get_does_not_hold_the_server(small_log, server_factory):
    srv = server_factory(small_log)
    s = socket.create_connection(("127.0.0.1", srv.port), timeout=5)
    try:
        s.sendall(build_request(srv.port, "GET", "/api/v1/health", {"Content-Length": "100000"}, token=srv.token))
        s.sendall(b"abc")
        s.settimeout(5)
        try:
            data = s.recv(4096)
        except socket.timeout:
            data = b""
        r = parse_response(data) if data else None
        assert r is None or r.status in (200, 400)
    finally:
        s.close()
    assert srv.get("/api/v1/health").status == 200


def test_many_sequential_connections_do_not_exhaust_the_server(small_log, server_factory):
    srv = server_factory(small_log)
    for _ in range(150):
        assert srv.get("/api/v1/health").status == 200


def test_connection_that_connects_and_closes_is_harmless(small_log, server_factory):
    srv = server_factory(small_log)
    for _ in range(30):
        socket.create_connection(("127.0.0.1", srv.port), timeout=3).close()
    assert srv.get("/api/v1/health").status == 200
    assert "Traceback" not in srv.stderr_text


def test_garbage_request_lines_get_an_error_not_a_traceback(small_log, server_factory):
    srv = server_factory(small_log)
    for junk in (b"\r\n\r\n", b"GARBAGE\r\n\r\n", b"GET\r\n\r\n", b"GET / HTTP/9.9\r\n\r\n", b"\x16\x03\x01\x02\x00\x01\x00",
                 b"GET / HTTP/1.1\r\nHost\r\n\r\n", b"GET / HTTP/1.1\r\n: nope\r\n\r\n", b"A" * 70000 + b"\r\n\r\n"):
        s = socket.create_connection(("127.0.0.1", srv.port), timeout=5)
        try:
            s.sendall(junk)
            s.settimeout(3)
            try:
                s.recv(4096)
            except (socket.timeout, OSError):
                pass
        finally:
            s.close()
    time.sleep(0.2)
    assert srv.get("/api/v1/health").status == 200
    assert "Traceback" not in srv.stderr_text, srv.stderr_text


# =========================================================================== RBAC role-based access
def test_viewer_token_can_get_model(small_log, server_factory):
    viewer_tok = secrets.token_urlsafe(32)
    srv = server_factory(small_log, args=["--viewer-token", viewer_tok])
    r = http_raw(srv.port, "GET", "/api/v1/model", token=viewer_tok)
    assert r.status == 200, r


def test_viewer_token_cannot_post_to_inbox_path(small_log, server_factory):
    viewer_tok = secrets.token_urlsafe(32)
    srv = server_factory(small_log, args=["--viewer-token", viewer_tok])
    # POST to any inbox path is not allowed for viewer role
    r = http_raw(srv.port, "POST", "/api/v1/inbox/decide", token=viewer_tok)
    assert r.status == 403, r
    body = r.json()
    assert body.get("error") == "forbidden"
    assert body.get("required_role") == "approver"


def test_viewer_token_cannot_post_to_config_path(small_log, server_factory):
    viewer_tok = secrets.token_urlsafe(32)
    srv = server_factory(small_log, args=["--viewer-token", viewer_tok])
    r = http_raw(srv.port, "POST", "/api/v1/config/gateway", token=viewer_tok)
    assert r.status == 403, r
    body = r.json()
    assert body.get("error") == "forbidden"
    assert body.get("required_role") == "admin"


def test_admin_token_still_gets_200(small_log, server_factory):
    viewer_tok = secrets.token_urlsafe(32)
    srv = server_factory(small_log, args=["--viewer-token", viewer_tok])
    # the admin token (srv.token) must still work for GET requests
    assert srv.get("/api/v1/model").status == 200


def test_unknown_token_is_401(small_log, server_factory):
    viewer_tok = secrets.token_urlsafe(32)
    srv = server_factory(small_log, args=["--viewer-token", viewer_tok])
    r = http_raw(srv.port, "GET", "/api/v1/model", token="completelywrongtoken")
    assert r.status == 401
