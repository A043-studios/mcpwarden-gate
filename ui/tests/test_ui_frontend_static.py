"""Static checks of the interface (docs/SPEC-ui.md B4 and B6 item 4, as changed by docs/SPEC-ui2.md D5 and part 5).

Since the interface is React, two things are checked, each where it can be checked:

* OUR OWN SOURCE TEXT (``ui/frontend/src``, plain text search, comments included): the D5 ban list (no
  ``dangerouslySetInnerHTML``, ``innerHTML``, ``outerHTML``, ``insertAdjacentHTML``, ``document.write``, ``eval``,
  ``new Function``, no dynamic ``href``/``src``, no ``localStorage`` outside the one file for the theme, the token is
  never persisted, ...). The bundle contains library code (React itself writes ``innerHTML`` for SVG), so the bundle is
  not searched for these words; the browser test under the CSP covers it (and ``finalize-build.mjs`` checks the bundle
  for ``eval`` and the like at every build).
* THE FILES AS SERVED over HTTP (the checked-in build, found through ``manifest.json``): the HTML structure, no inline
  script or style, no external reference, the CSS and the SVG, that every JavaScript file parses.

No browser is used here (the browser test is made by hand, see docs/ui2-frontend.md).
"""

from __future__ import annotations

import re
import shutil
import subprocess
from html.parser import HTMLParser

import pytest

from uihelpers import ENTRY_CSS, ENTRY_JS, FAVICON, FRONTEND, frontend_sources, jsx_attributes, static_paths

SVG_NS = ("http://www.w3.org/2000/svg", "http://www.w3.org/1999/xlink", "http://www.w3.org/XML/1998/namespace",
          "http://www.w3.org/1999/xhtml", "http://www.w3.org/1998/Math/MathML")
# the only places where an absolute URL may stand: XML namespaces, the link to the maker (a constant), and the
# documentation links that libraries put into their error messages (never fetched)
JS_URL_HOSTS = {"www.w3.org", "www.a043.xyz", "reactjs.org", "redux.js.org", "redux-toolkit.js.org", "bit.ly",
                "tailwindcss.com"}
THEME_FILES = {"lib/prefs.ts"}                                   # the only source file that may touch localStorage


# =========================================================================== fixtures
@pytest.fixture(scope="module")
def src():
    out = frontend_sources()
    assert len(out) > 30, "the frontend source was not found"
    return out


@pytest.fixture(scope="module")
def tsx(src):
    return {k: v for k, v in src.items() if k.endswith((".ts", ".tsx"))}


@pytest.fixture(scope="module")
def served(shared_server):
    """Every file of the build as the server delivers it (text of html, js, css, svg; bytes length of the rest)."""
    out = {}
    for path in ["/"] + static_paths():
        r = shared_server.get(path, auth=False)
        assert r.status == 200, path
        out[path] = r.text if path.endswith((".html", ".js", ".css", ".svg")) or path == "/" else r.body
    return out


def text_files(served):
    return {k: v for k, v in served.items() if isinstance(v, str)}


def js_served(served):
    return {k: v for k, v in served.items() if k.endswith(".js") and isinstance(v, str)}


class Page(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tags: list[tuple[str, dict]] = []
        self.script_text: list[str] = []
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
        if self._in in ("script", "style"):
            self.script_text.append(data)


@pytest.fixture(scope="module")
def page(served):
    p = Page()
    p.feed(served["/"])
    return p


# =========================================================================== D5: banned constructs in OUR source
BANNED_RAW = ["dangerouslySetInnerHTML", "innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "javascript:",
              "sessionStorage", "indexedDB", "srcdoc", "srcDoc", "createContextualFragment", "DOMParser",
              "document.writeln", "execScript", "document.cookie", "cookieStore", "importScripts", "SharedWorker",
              "EventSource"]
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
    "href with javascript scheme": r"""["']\s*javascript\s*:""",
    "with statement": r"\bwith\s*\([^)]*\)\s*\{",
    "window.open": r"\bwindow\.open\s*\(",
    "Worker": r"\bnew\s+(?:Shared)?Worker\s*\(",
}


@pytest.mark.parametrize("needle", BANNED_RAW)
def test_banned_text_does_not_occur_in_our_source(src, needle):
    for name, text in src.items():
        assert needle not in text, f"{needle!r} found in src/{name}"


@pytest.mark.parametrize("label", sorted(BANNED_REGEX))
def test_banned_patterns_do_not_occur_in_our_source(tsx, label):
    for name, text in tsx.items():
        m = re.search(BANNED_REGEX[label], text)
        assert not m, f"{label}: {text[max(0, m.start() - 40):m.end() + 40]!r} in src/{name}"


def test_local_storage_only_for_the_theme(src):
    users = sorted(k for k, v in src.items() if "localStorage" in v)
    assert users == sorted(THEME_FILES), users
    prefs = src["lib/prefs.ts"]
    assert "mcpwarden-ui.theme" in prefs and "try" in prefs and "catch" in prefs     # wrapped: the storage can throw
    assert not re.search(r"localStorage\.setItem\([^)]*token", prefs, re.I)
    theme = (FRONTEND / "public" / "theme-init.js").read_text(encoding="utf-8")
    assert "localStorage" in theme and "token" not in theme.lower().replace("never the token", "")


def test_no_dynamic_href_or_src_in_our_source(tsx):
    """href/src/action/poster only as a literal or as the result of a checked helper (sessionHref, anchorHref, safeHref,
    routeHref) or the constant A043_URL: nothing from the log becomes a URL (the ESLint rule says the same)."""
    helper = re.compile(r"^(?:sessionHref|anchorHref|safeHref|routeHref)\(.*\)$", re.S)
    seen = 0
    for name, text in tsx.items():
        if name.startswith("components/ui/"):
            continue                                                 # shadcn sources forward props from our own code
        for attr, value in jsx_attributes(text, ("href", "src", "action", "formAction", "poster", "srcSet")):
            seen += 1
            if value[0] in "\"'":
                assert value[1:2] in ("#", "/") or value[1:].startswith("data:image"), (name, attr, value)
                continue
            inner = value[1:-1].strip()
            assert bool(helper.match(inner)) or inner == "A043_URL", f"dynamic {attr} in src/{name}: {value!r}"
    assert seen > 10, "the scan found no links at all: the test is broken"


def test_no_attribute_spread_in_our_own_markup(tsx):
    for name, text in tsx.items():
        if name.startswith("components/ui/"):
            continue
        assert not re.search(r"<[A-Za-z][\w.]*\s[^>]*\{\.\.\.", text), f"attribute spread in src/{name}"


def test_title_attributes_carry_no_built_strings(tsx):
    """A title may hold a string of the API as it is (already made visible and cut by the server) or a fixed text, never
    one put together from several parts (docs/ui2-frontend.md, rule for title attributes)."""
    for name, text in tsx.items():
        for m in re.finditer(r"\btitle=\{([^}]*)\}", text):
            expr = m.group(1)
            assert "`" not in expr and "+" not in expr.replace("++", ""), f"built title in src/{name}: {m.group(0)!r}"


def test_the_token_stays_in_memory_and_in_one_module(tsx):
    api = tsx["lib/api.ts"]
    assert re.search(r"^let token = \"\";", api, re.M)
    assert re.search(r"history\.replaceState\s*\(", api), "the credential is not removed from the address bar"
    assert "window.location.hash" in api and "#" in tsx["lib/credential.ts"]
    for name, text in tsx.items():
        if name != "lib/api.ts":
            assert not re.search(r"\btoken\s*=[^=]", text) or name in ("lib/credential.ts",), f"token assigned in src/{name}"
    for name, text in tsx.items():
        for needle in ("localStorage", "sessionStorage", "indexedDB", "document.cookie", "caches."):
            if needle == "localStorage" and name in THEME_FILES:
                continue
            assert needle not in text, f"{needle} in src/{name}"


def test_the_token_goes_in_an_authorization_header_never_in_a_query(tsx):
    api = tsx["lib/api.ts"]
    assert "Authorization" in api and "Bearer" in api and "fetch(" in api
    text = "\n".join(tsx.values())
    assert not re.search(r"""(?:\?|&)(?:t|token|access_token)=["'`$+]""", text.replace("#t=", "")), "token in a query string"
    assert "credentials: \"omit\"" in api and "referrerPolicy" in api


def test_the_stream_is_read_with_fetch_not_eventsource(tsx):
    stream = tsx["lib/stream.ts"]
    assert "getReader" in stream and "TextDecoder" in stream and "streamInit" in stream
    assert "30000" in stream, "the reconnect backoff is not capped at 30 s"            # the old test was an xfail on this


def test_the_documented_api_paths_are_used(tsx):
    text = "\n".join(tsx.values())
    for path in ("/api/v1/model", "/api/v1/stream", "/api/v1/policy", "/api/v1/sessions", "/api/v1/stats", "/api/v1/handoff",
                 "/api/v1/health", "/api/v1/inbox"):
        assert path in text, path


def test_the_page_shows_a_disconnected_state_and_a_pause_control(src):
    low = src["i18n/de.ts"].lower()
    assert "getrennt, neuer versuch in" in low
    assert "pause" in low and "fortsetzen" in low
    assert "aria-pressed" in src["pages/live.tsx"]


def test_the_page_shows_the_not_proven_notice_and_never_claims_a_crash(src):
    low = "\n".join(src.values()).lower()
    assert "externen anker" in low or "externer anker" in low, "no notice that 'ok' proves nothing without an external anchor"
    for word in ("abgestürzt", "abgestuerzt", "crashed"):
        assert word not in low
    assert "gebrochen" in low and "log_rewritten" in low                   # a broken chain and a rewritten log are shown
    frame = src["App.tsx"]
    assert "ChainBanner" in frame and "LimitsNote" in frame, "the status and the limits belong to every page"


def test_the_page_names_the_documented_views_and_features(src):
    de = src["i18n/de.ts"]
    low = de.lower()
    for word in ("blockier", "ziele", "freigabe", "quarant", "policy", "session", "inbox", "label-streifen", "zeitleiste",
                 "warum", "labels vorher → nachher", "neueste zuerst", "approval-fatigue",
                 "ohne prüfung durchgelassen", "heuristik", "nicht protokolliert", "unlesbare antwort"):
        assert word in low, word
    everything = "\n".join(src.values())
    assert "rule_of_two" in everything and "integrity" in everything, "the two controls of the flow protection"
    routes = src["lib/safe-href.ts"]
    for hashroute in ("#/live", "#/sessions", "#/blocks", "#/egress", "#/approvals", "#/quarantine", "#/policy", "#/inbox",
                      "#/session/", "#(s-"):
        assert hashroute in routes, hashroute
    app = src["App.tsx"]
    for page in ("LivePage", "SessionsPage", "SessionPage", "BlocksPage", "EgressPage", "ApprovalsPage", "QuarantinePage",
                 "PolicyPage", "InboxPage", "OverviewPage"):
        assert page in app, page


def test_label_strip_has_patterns_and_letters_not_colour_only(src):
    strip = src["components/session-strip.tsx"]
    defs = src["components/label-strip.tsx"]
    assert "<pattern" in defs and "url(#pat-" in strip and "de.labels.mark" in strip      # a pattern AND a letter per segment
    assert "<title>" in strip and "aria-label" in strip and "role=\"img\"" in strip
    assert "<details>" in strip and "<Table" in strip, "no table alternative of the strip"
    assert "StripLegend" in strip, "no legend"
    assert "flow_trigger_seq" in strip and "flow_trigger_control" in strip, "no trigger mark"
    series = src["components/series-patterns.tsx"]
    assert "<pattern" in series and series.count("<pattern") == 4, "the chart series have no patterns of their own"


def test_the_pages_build_text_nodes_and_never_attributes_from_log_strings(src):
    session = src["pages/session.tsx"]
    assert re.search(r"id=\{e\.anchor \|\| undefined\}", session), "the row id is the validated anchor"
    assert "validAnchor" in session
    events = src["lib/events.ts"]
    assert "validAnchor(x.anchor)" in events, "an anchor of the log must be validated before it is used"
    own = src["lib/own.ts"]
    assert "Object.hasOwn" in own, "tables indexed with log strings must go through own()"


def test_no_direct_indexing_of_text_tables_by_log_strings(tsx):
    """A log can name an event 'constructor': a text table indexed with such a string must go through own()."""
    table = re.compile(r"\bde\.(?:texts|sessions\.stateHint|sessions\.state|sessionsPage\.cols|session\.strip\.names|labels\.legend|labels\.mark)\.?\w*\s*\[")
    for name, text in tsx.items():
        m = table.search(text)
        if name in ("components/label-strip.tsx", "components/session-strip.tsx"):
            continue                                                 # indexed with a checked StripState, see stripState()
        assert not m, f"src/{name}: direct index {m.group(0)}: use own() (prototype names are log strings)"
    assert "export function stripState" in "\n".join(tsx.values())


def test_the_ui_package_imports_only_public_names_of_the_core():
    # the Python side: the dashboard uses only the public names of logmodel
    from pathlib import Path
    root = Path(__file__).resolve().parents[1] / "src" / "mcpwarden_ui"
    for f in root.glob("*.py"):
        assert "logmodel._" not in f.read_text(encoding="utf-8").replace("logmodel.__", ""), f.name


# =========================================================================== the files as served
def test_the_served_html_has_language_title_charset_viewport_and_a_root(page, served):
    html = next((a for t, a in page.tags if t == "html"), {})
    assert html.get("lang"), "html lang missing"
    assert any(t == "title" for t, _ in page.tags), "title missing"
    metas = [a for t, a in page.tags if t == "meta"]
    assert any("charset" in a for a in metas)
    assert any(a.get("name") == "viewport" for a in metas)
    assert any(a.get("name") == "color-scheme" for a in metas)
    assert any(t == "div" and a.get("id") == "root" for t, a in page.tags), "no root element for the app"
    assert any(t == "noscript" for t, _ in page.tags), "no note for a browser without JavaScript"


def test_the_landmarks_come_from_the_app(src):
    app, side = src["App.tsx"], src["components/app-sidebar.tsx"]
    assert "<main" in app and "<header" in src["components/page-header.tsx"] and "<nav" in side and "<aside" in side
    assert "href=\"#main\"" in app, "no skip link"
    assert "aria-current" in side, "the current page is not marked"


def test_html_references_only_local_files_of_the_manifest(page):
    paths = set(static_paths())
    for tag, attrs in page.tags:
        for attr in ("src", "href", "action", "data", "poster", "srcset", "formaction", "ping", "manifest"):
            if attr not in attrs:
                continue
            v = attrs[attr]
            if tag == "a" and attr == "href":
                assert v.startswith("#") or not re.match(r"^(?:[a-z][a-z0-9+.\-]*:|//)", v, re.I), (tag, attrs)
                continue
            assert v in paths, f"<{tag} {attr}={v!r}> is not a file of the build"


def test_no_external_form_target_or_base_or_meta_refresh(page):
    for tag, attrs in page.tags:
        assert tag not in ("form",) or attrs.get("action", "") in ("", "#")
        assert tag != "base"
        if tag == "meta":
            assert attrs.get("http-equiv", "").lower() not in ("refresh", "set-cookie")


def test_no_script_without_src_and_the_app_is_a_local_module(page):
    scripts = [a for t, a in page.tags if t == "script"]
    assert scripts, "no script element at all"
    for a in scripts:
        assert a.get("src", "").startswith("/"), f"inline or external script element: {a}"
        assert "integrity" not in a or a["integrity"]
    assert not "".join(page.script_text).strip(), "script or style element with inline content"
    mods = [a for a in scripts if a.get("type") == "module"]
    assert [a["src"] for a in mods] == [ENTRY_JS]


def test_no_inline_style_element_or_attribute_and_no_event_handlers(page):
    assert not [1 for t, _ in page.tags if t == "style"], "inline <style> element"
    for tag, attrs in page.tags:
        assert "style" not in attrs, f"inline style attribute on <{tag}>"
        for k in attrs:
            assert not k.lower().startswith("on"), f"<{tag} {k}=...>"


def test_no_dangerous_elements_in_html(page):
    for tag, attrs in page.tags:
        assert tag not in ("iframe", "object", "embed", "applet", "frame", "frameset", "portal"), tag
        assert not (tag == "link" and attrs.get("rel", "").lower() in ("preload", "prefetch", "modulepreload")
                    and re.match(r"^(?:https?:)?//", attrs.get("href", "")))


def test_stylesheet_and_icons_are_linked(page):
    links = [a for t, a in page.tags if t == "link"]
    assert any("stylesheet" in a.get("rel", "") and a.get("href") == ENTRY_CSS for a in links), links
    assert any(a.get("rel") == "icon" and a.get("href") == FAVICON for a in links), links


def test_html_has_no_hardcoded_credentials(served):
    assert "Bearer" not in served["/"]


def test_no_absolute_urls_in_html_css_or_svg(served):
    for name, text in text_files(served).items():
        if name.endswith(".js"):
            continue
        stripped = text
        for ns in SVG_NS:
            stripped = stripped.replace(ns, "")
        stripped = re.sub(r"/\*.*?\*/", "", stripped, flags=re.S)                  # a licence comment of the stylesheet
        m = re.search(r"https?://", stripped, re.I)
        assert not m, f"external URL in {name}: {stripped[max(0, m.start() - 30):m.end() + 40]!r}"


def test_javascript_names_no_host_but_namespaces_and_library_documentation(served):
    for name, text in js_served(served).items():
        for m in re.finditer(r"https?://([A-Za-z0-9.\-]+)", text):
            assert m.group(1) in JS_URL_HOSTS, f"{m.group(0)} in {name}: a new host in the bundle must be looked at"
        for host in ("cdn.", "unpkg.com", "jsdelivr", "cdnjs", "googleapis", "gstatic", "esm.sh", "skypack"):
            assert host not in text.lower(), f"{host} in {name}"


def test_css_loads_nothing_remote_and_has_theme_motion_print_and_focus_rules(served):
    css = served[ENTRY_CSS]
    assert "@import" not in css
    for m in re.finditer(r"url\(\s*([\"']?)([^)\"']*)\1\s*\)", css):
        target = m.group(2).strip()
        assert target.startswith(("/assets/", "#")), f"css url() to {target!r}"
    assert "prefers-reduced-motion" in css and "@media print" in css and ":focus-visible" in css
    assert "color-scheme" in css and "data-theme" in css
    assert "font-face" in css and "woff2" in css, "the fonts are served by this server"
    theme = served["/theme-init.js"]
    assert "prefers-color-scheme" in theme, "the theme follows the system"


def test_the_bundle_has_no_fixtures_no_eval_no_sourcemap(served):
    for name, text in js_served(served).items():
        for mark in ("MWG_MOCK_FIXTURE_SENTINEL", "onerror=alert(1)", "createMockTransport"):
            assert mark not in text, f"development fixture in the production bundle {name}"
        assert not re.search(r"\bnew Function\(|\beval\(", text), f"eval or new Function in {name}"
        assert "sourceMappingURL" not in text, name


def test_served_files_are_reasonably_small_and_valid_utf8(served):
    for name, text in served.items():
        size = len(text.encode("utf-8")) if isinstance(text, str) else len(text)
        assert size < 1_000_000, f"{name}: {size} bytes"
        if isinstance(text, str):
            assert "\x00" not in text and "�" not in text, name


@pytest.mark.skipif(shutil.which("node") is None, reason="node not available")
def test_every_javascript_file_parses_as_an_es_module(served, tmp_path):
    for name, text in js_served(served).items():
        f = tmp_path / (name.strip("/").replace("/", "_") + ".mjs")
        f.write_text(text, encoding="utf-8")
        r = subprocess.run(["node", "--check", str(f)], capture_output=True, text=True, timeout=60)
        assert r.returncode == 0, f"{name}: {r.stderr[:500]}"


def test_svg_favicon_is_static_and_script_free(served):
    svg = served[FAVICON]
    low = svg.lower()
    assert "<svg" in low and "<script" not in low and "onload" not in low and "javascript:" not in low
    assert "<foreignobject" not in low and "<image" not in low and "xlink:href" not in low
    assert "http://www.w3.org/2000/svg" in svg
