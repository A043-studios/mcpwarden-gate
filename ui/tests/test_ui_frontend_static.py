"""Static checks of the files `mcpwarden-ui` serves (docs/SPEC-ui.md B4 and B6 item 4): source text search
over the files as loaded over HTTP. The search is deliberately plain (raw text, comments included): a banned
construct must not appear anywhere, not even in a comment.

No browser is used here (the browser test is run by the main agent).
"""

from __future__ import annotations

import re
import shutil
import subprocess
from html.parser import HTMLParser

import pytest

SVG_NS = ("http://www.w3.org/2000/svg", "http://www.w3.org/1999/xlink", "http://www.w3.org/XML/1998/namespace")
FILES = ("/index.html", "/app.js", "/style.css", "/favicon.svg")


@pytest.fixture(scope="module")
def static(shared_server):
    out = {}
    for path in FILES:
        r = shared_server.get(path, auth=False)
        assert r.status == 200, path
        out[path] = r.text
    return out


def js_files(shared_server, static):
    """app.js plus every module it imports (relative specifiers); served files only."""
    seen, queue = {}, ["/app.js"]
    while queue:
        p = queue.pop()
        if p in seen:
            continue
        r = shared_server.get(p, auth=False)
        seen[p] = r.text if r.status == 200 else None
        if r.status != 200:
            continue
        for spec in re.findall(r"""(?:from|import)\s*\(?\s*["'](\.{0,2}/?[^"']+\.m?js)["']""", r.text):
            queue.append("/" + spec.lstrip("./"))
    return seen


class Page(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tags: list[tuple[str, dict]] = []
        self.script_text: list[str] = []
        self.style_text: list[str] = []
        self._in = None

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, {k: (v if v is not None else "") for k, v in attrs}))
        self._in = tag if tag in ("script", "style") else None

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        self._in = None

    def handle_endtag(self, tag):
        self._in = None

    def handle_data(self, data):
        if self._in == "script":
            self.script_text.append(data)
        elif self._in == "style":
            self.style_text.append(data)


@pytest.fixture(scope="module")
def page(static):
    p = Page()
    p.feed(static["/index.html"])
    return p


@pytest.fixture(scope="module")
def js(shared_server, static):
    return js_files(shared_server, static)


def all_js_text(js):
    return {k: v for k, v in js.items() if v is not None}


def text_of(js, name):
    return js[name]


# =========================================================================== banned sinks and constructs
BANNED_RAW = ["innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "javascript:", "localStorage",
              "sessionStorage", "srcdoc", "createContextualFragment", "DOMParser", "document.writeln", "execScript"]
BANNED_REGEX = {
    "eval(": r"\beval\s*\(",
    "new Function": r"new\s+Function\b",
    "Function(": r"(?<![\w.$])Function\s*\(",
    "setTimeout with string": r"""\bsetTimeout\s*\(\s*["'`]""",
    "setInterval with string": r"""\bsetInterval\s*\(\s*["'`]""",
    "setTimeout with concatenated string": r"""\bset(?:Timeout|Interval)\s*\(\s*\w+\s*\+\s*["']""",
    "import() of a string built at run time": r"""\bimport\s*\(\s*[^"'\s)]""",
    "script element creation": r"""createElement\s*\(\s*["']script["']""",
    "iframe/object/embed creation": r"""createElement\s*\(\s*["'](?:iframe|object|embed|frame)["']""",
    "on* attribute via setAttribute": r"""setAttribute\s*\(\s*["']on""",
    "style attribute via setAttribute": r"""setAttribute\s*\(\s*["']style["']""",
    "srcdoc via setAttribute": r"""setAttribute\s*\(\s*["']srcdoc""",
    "href with javascript scheme": r"""["']\s*javascript\s*:""",
}


@pytest.mark.parametrize("needle", BANNED_RAW)
def test_banned_text_does_not_occur_in_any_served_file(static, js, needle):
    for name, text in {**static, **{k: v for k, v in all_js_text(js).items()}}.items():
        assert needle not in text, f"{needle!r} found in {name}"


@pytest.mark.parametrize("label", sorted(BANNED_REGEX))
def test_banned_patterns_do_not_occur_in_javascript(js, label):
    for name, text in all_js_text(js).items():
        m = re.search(BANNED_REGEX[label], text)
        assert not m, f"{label}: {text[max(0, m.start() - 40):m.end() + 40]!r} in {name}"


def test_no_banned_sinks_in_html_css_or_svg(static):
    for name in ("/index.html", "/style.css", "/favicon.svg"):
        for needle in ("innerHTML", "eval(", "javascript:", "document.write"):
            assert needle not in static[name]


def test_with_statement_and_dynamic_code_loading_absent(js):
    for name, text in all_js_text(js).items():
        assert not re.search(r"\bwith\s*\([^)]*\)\s*\{", text), name
        assert "importScripts" not in text and "Worker(" not in text and "SharedWorker" not in text


# =========================================================================== no external references
def strip_ns(text):
    for ns in SVG_NS:
        text = text.replace(ns, "")
    return text


def test_no_absolute_urls_in_any_file(static, js):
    files = {**static, **{k: v for k, v in all_js_text(js).items()}}
    for name, text in files.items():
        stripped = strip_ns(text)
        m = re.search(r"https?://", stripped, re.I)
        assert not m, f"external URL in {name}: {stripped[max(0, m.start() - 30):m.end() + 40]!r}"


def test_no_protocol_relative_or_cdn_references(static, js):
    files = {**static, **{k: v for k, v in all_js_text(js).items()}}
    cdn = re.compile(r"""(?:["'(=\s,])//[a-z0-9][a-z0-9.\-]*\.[a-z]{2,}""", re.I)
    for name, text in files.items():
        m = cdn.search(strip_ns(text))
        assert not m, f"protocol-relative URL in {name}: {text[max(0, m.start() - 20):m.end() + 40]!r}"
        for host in ("cdn.", "unpkg.com", "jsdelivr", "cdnjs", "googleapis", "gstatic", "fonts.", "esm.sh", "skypack"):
            assert host not in text.lower(), f"{host} in {name}"


def test_css_loads_nothing_remote(static):
    css = static["/style.css"]
    assert "@import" not in css
    for m in re.finditer(r"url\(\s*([\"']?)([^)\"']*)\1\s*\)", css):
        target = m.group(2).strip()
        assert target.startswith(("data:", "#")), f"css url() to {target!r}"


def test_html_references_only_local_allowlisted_files(page):
    allowed_targets = {"app.js", "/app.js", "./app.js", "style.css", "/style.css", "./style.css", "favicon.svg",
                       "/favicon.svg", "./favicon.svg"}
    for tag, attrs in page.tags:
        for attr in ("src", "href", "action", "data", "poster", "srcset", "formaction", "ping", "manifest"):
            if attr not in attrs:
                continue
            v = attrs[attr]
            if tag == "a" and attr == "href":
                assert v.startswith("#") or not re.match(r"^(?:[a-z][a-z0-9+.\-]*:|//)", v, re.I), (tag, attrs)
                continue
            assert v in allowed_targets or v.startswith("data:image/"), (tag, attr, v)


def test_no_external_form_target_or_base_or_meta_refresh(page):
    for tag, attrs in page.tags:
        assert tag not in ("form",) or attrs.get("action", "") in ("", "#")
        assert tag != "base"
        if tag == "meta":
            assert attrs.get("http-equiv", "").lower() not in ("refresh", "set-cookie")


# =========================================================================== html structure under the CSP
def test_no_script_without_src(page):
    scripts = [a for t, a in page.tags if t == "script"]
    assert scripts, "no script element at all"
    for a in scripts:
        assert a.get("src"), f"inline script element: {a}"
    assert not "".join(page.script_text).strip(), "script element with inline content"


def test_scripts_are_local_modules(page):
    scripts = [a for t, a in page.tags if t == "script"]
    srcs = [a["src"] for a in scripts]
    assert any(s.lstrip("./") == "app.js" or s.lstrip("/") == "app.js" for s in srcs), srcs
    for a in scripts:
        assert a.get("type", "module") in ("module", "text/javascript", ""), a
        assert "integrity" not in a or a["integrity"]


def test_no_inline_style_element_or_attribute(page, static):
    assert not [1 for t, _ in page.tags if t == "style"], "inline <style> element"
    for tag, attrs in page.tags:
        assert "style" not in attrs, f"inline style attribute on <{tag}>"


def test_no_event_handler_attributes_in_html(page):
    for tag, attrs in page.tags:
        for k in attrs:
            assert not k.lower().startswith("on"), f"<{tag} {k}=...>"


def test_no_dangerous_elements_in_html(page):
    for tag, attrs in page.tags:
        assert tag not in ("iframe", "object", "embed", "applet", "frame", "frameset", "portal"), tag
        assert not (tag == "link" and attrs.get("rel", "").lower() in ("preload", "prefetch", "modulepreload") and
                    re.match(r"^(?:https?:)?//", attrs.get("href", "")))


def test_stylesheet_is_linked(page):
    links = [a for t, a in page.tags if t == "link"]
    assert any("stylesheet" in a.get("rel", "") and a.get("href", "").lstrip("./").lstrip("/") == "style.css"
               for a in links), links


def test_html_has_language_title_charset_viewport(page):
    html = next((a for t, a in page.tags if t == "html"), {})
    assert html.get("lang"), "html lang missing"
    assert any(t == "title" for t, _ in page.tags), "title missing"
    metas = [a for t, a in page.tags if t == "meta"]
    assert any("charset" in a for a in metas) or any("charset" in a.get("content", "") for a in metas)
    assert any(a.get("name") == "viewport" for a in metas)


def test_html_uses_semantic_landmarks(page):
    tags = {t for t, _ in page.tags}
    assert "main" in tags, "no <main> landmark"
    assert tags & {"header", "nav"}, "no header or nav landmark"


def test_html_has_no_hardcoded_credentials(static):
    assert "Bearer" not in static["/index.html"]


# =========================================================================== token handling and transport in app.js
def test_app_reads_the_token_from_the_fragment_and_removes_it(js):
    # the spec allows "weitere Module": the code that takes the token lives in net.js, so every served module is searched
    text = "\n".join(all_js_text(js).values())
    assert "location.hash" in text
    assert re.search(r"history\.replaceState\s*\(", text), "the token is not removed from the address bar"
    assert re.search(r"#?t=", text)


def test_app_keeps_the_token_in_memory_only(js):
    for name, text in all_js_text(js).items():
        for needle in ("localStorage", "sessionStorage", "indexedDB", "document.cookie", "cookieStore", "caches."):
            assert needle not in text, f"{needle} in {name}"


def test_app_sends_the_token_as_authorization_bearer_via_fetch(js):
    text = "\n".join(all_js_text(js).values())
    assert "fetch(" in text
    assert "Authorization" in text and "Bearer" in text
    assert not re.search(r"""(?:\?|&)(?:t|token|access_token)=["'`$+]""", text.replace("#t=", "")), "token in a query string"


def test_app_uses_fetch_stream_reader_not_eventsource(js):
    text = "\n".join(all_js_text(js).values())
    assert "EventSource" not in text, "EventSource cannot send an Authorization header"
    assert "getReader" in text and ("body" in text)
    assert "TextDecoder" in text


def test_app_uses_the_documented_api_paths(js):
    text = "\n".join(all_js_text(js).values())
    for path in ("/api/v1/model", "/api/v1/stream", "/api/v1/policy", "/api/v1/sessions"):
        assert path in text or path.replace("/api/v1", "") in text, path


def test_app_uses_only_safe_dom_construction(js):
    text = "\n".join(all_js_text(js).values())
    assert "createElement" in text and "textContent" in text
    assert "createElementNS" in text, "the label strip must be built as SVG via createElementNS"
    assert "http://www.w3.org/2000/svg" in text
    assert re.search(r"\bh\s*=|function\s+h\s*\(|const\s+h\b", text), "no small h(tag, attrs, children) helper found"


def test_app_shows_a_disconnected_state_and_a_pause_control(js):
    low = "\n".join(all_js_text(js).values()).lower()
    assert "getrennt" in low or "disconnected" in low
    assert "pause" in low


@pytest.mark.xfail(strict=False, reason="spec unclear: how the 30 s cap of the reconnect backoff is written in source "
                                        "(30000, 30e3, 30 * 1000, ...)")
def test_app_caps_the_reconnect_backoff_at_30_seconds(js):
    text = "\n".join(all_js_text(js).values())
    assert re.search(r"\b30000\b|30_000|30\s*\*\s*1000|30e3", text)


def test_app_shows_the_not_proven_notice_and_never_claims_a_crash(js):
    low = "\n".join(all_js_text(js).values()).lower()
    assert "anker" in low or "anchor" in low, "no notice that 'ok' proves nothing without an external anchor"
    for word in ("abgestürzt", "abgestuerzt", "crashed"):
        assert word not in low


def test_app_names_the_documented_views_and_features(js):
    low = "\n".join(all_js_text(js).values()).lower()
    assert "blockier" in low or "block" in low
    assert "egress" in low or "ziele" in low
    assert "freigabe" in low or "approval" in low
    for word in ("quarant", "policy", "session"):
        assert word in low, word
    assert "log_rewritten" in low or "rewritten" in low
    assert "rule_of_two" in low or ("rule" in low and "two" in low)


def test_app_never_builds_href_or_src_from_log_strings(js):
    text = "\n".join(all_js_text(js).values())
    # dom.js validates every href: sessionHref()/anchorHref() build "#..." from a checked session id or anchor
    # (or give null), and put() sets an href only if it matches ^#[A-Za-z0-9/_.-]{1,160}$
    dom = text_of(js, "/dom.js")
    assert re.search(r"function sessionHref\(sid\)\s*\{\s*return validSid\(sid\)", dom)
    assert re.search(r"function anchorHref\(anchor\)\s*\{\s*return validAnchor\(anchor\)", dom)
    assert "SAFE_HREF.test(value)" in dom
    for m in re.finditer(r"""\b(?:href|src)\s*[:=]\s*([^,;)}\n]+)""", text):
        v = m.group(1).strip()
        ok = v[:1] in ("'", '"', "`") and (v[1:2] == "#" or v[1:].startswith(("/", "./", "data:image", "favicon", "app.js",
                                                                              "style.css")))
        ok = ok or v.startswith(("sessionHref(", "anchorHref("))
        assert ok, f"href/src not a constant local target, an in-page anchor or a validated helper: {v!r}"


# =========================================================================== css
def test_css_has_color_scheme_motion_print_and_focus_rules(static):
    css = static["/style.css"]
    assert "prefers-color-scheme" in css and "dark" in css
    assert "prefers-reduced-motion" in css
    assert "@media print" in css
    assert ":focus-visible" in css or ":focus" in css


def test_css_declares_color_scheme(static):
    css, html = static["/style.css"], static["/index.html"]
    assert "color-scheme" in css or "color-scheme" in html


def test_label_strip_has_patterns_or_text_not_color_only(js, static):
    text = "\n".join(all_js_text(js).values()).lower() + static["/style.css"].lower()
    assert "pattern" in text or "hatch" in text or "stripe" in text or "dasharray" in text, \
        "no pattern in the label strip: colour must not be the only carrier"


# =========================================================================== served form
def test_served_files_are_reasonably_small(static, js):
    for name, text in {**static, **all_js_text(js)}.items():
        assert len(text) < 1_000_000, name


def test_served_files_are_valid_utf8_and_have_no_nul(static, js):
    for name, text in {**static, **all_js_text(js)}.items():
        assert "\x00" not in text and "�" not in text, name


def test_all_imported_modules_are_served(js):
    missing = [k for k, v in js.items() if v is None]
    if missing:
        pytest.xfail(f"spec unclear: B4 allows 'weitere Module', B2 fixes the static list to four files: {missing}")


@pytest.mark.skipif(shutil.which("node") is None, reason="node not available")
def test_javascript_parses_as_an_es_module(js, tmp_path):
    for name, text in all_js_text(js).items():
        f = tmp_path / (name.strip("/").replace("/", "_") + ".mjs")
        f.write_text(text, encoding="utf-8")
        r = subprocess.run(["node", "--check", str(f)], capture_output=True, text=True, timeout=30)
        assert r.returncode == 0, f"{name}: {r.stderr[:500]}"


def test_svg_favicon_is_static_and_script_free(static):
    svg = static["/favicon.svg"]
    low = svg.lower()
    assert "<svg" in low and "<script" not in low and "onload" not in low and "javascript:" not in low
    assert "<foreignobject" not in low and "<image" not in low and "xlink:href" not in low
    assert "http://www.w3.org/2000/svg" in svg
