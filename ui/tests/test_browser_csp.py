"""The new interface in a real browser, under the strict CSP (docs/SPEC-ui2.md D5, D6; docs/ui2-frontend.md).

Chrome or Chromium runs headless and is driven over the DevTools protocol by a small client that needs only the standard
library (WebSocket by hand, template: docs/e2e/cdp.py). The server is the real ``python -m mcpwarden_ui`` subprocess.

* every route, light and dark: no CSP violation (``securitypolicyviolation``, a listener installed before the page
  scripts run), no console warning or error, no ``Log.entryAdded`` warning or error, no exception;
* a hostile log: no element is made from log strings (no img/script/iframe/object/embed from text, no ``on*``
  attribute, no ``javascript:`` target), ``window.__pwned`` stays undefined, the strings show up as text;
* positive control: a hand-made ``<style>`` is a CSP violation and the test notices it (so a quiet run means something);
* with ``--inbox``: the request shows up, the dialog puts the focus on "Ablehnen", "Ablehnen" works, and a second try
  with the same request ends in the message of 404/409/410 and the dialog closes.

Chrome is looked for in CHROME_BIN, then ``google-chrome``, ``chromium``, the macOS application. Without it the tests
are skipped with a clear message, except when REQUIRE_BROWSER=1 (the CI lane ubuntu/python 3.12): then a missing Chrome
is an error. NO_BROWSER=1 skips the file (the other CI lanes).
"""

from __future__ import annotations

import base64
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(REPO / "tests"))
sys.path.insert(0, str(HERE))

from inboxkit import make_req, make_state, read_dec, write_policy  # noqa: E402
from uihelpers import SID1, SID2, T0, allowed, blocked, ev_row, rows, start_server, write_log  # noqa: E402

MAC_CHROME = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"


def find_chrome() -> str | None:
    env = os.environ.get("CHROME_BIN")
    if env:
        return env if (Path(env).is_file() or shutil.which(env)) else None
    for name in ("google-chrome", "chromium", "chromium-browser", "chrome"):
        p = shutil.which(name)
        if p:
            return p
    return MAC_CHROME if Path(MAC_CHROME).is_file() else None


# =========================================================================== a tiny CDP client (standard library only)
class CDPError(RuntimeError):
    pass


class WS:
    """A client WebSocket (RFC 6455: text frames, masking, fragmentation) and the DevTools request/answer loop."""

    def __init__(self, url: str, timeout: float = 20.0):
        assert url.startswith("ws://")
        host, rest = url[5:].split("/", 1)
        h, p = host.rsplit(":", 1)
        self.s = socket.create_connection((h, int(p)), timeout=timeout)
        key = base64.b64encode(os.urandom(16)).decode()
        self.s.sendall((f"GET /{rest} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                        f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = self.s.recv(4096)
            if not chunk:
                raise CDPError("the DevTools socket closed during the handshake")
            buf += chunk
        head, self.buf = buf.split(b"\r\n\r\n", 1)
        if b" 101 " not in head.split(b"\r\n", 1)[0]:
            raise CDPError(f"no WebSocket upgrade: {head[:100]!r}")
        self.n = 0
        self.events: list[dict] = []

    def _read(self, k: int) -> bytes:
        while len(self.buf) < k:
            d = self.s.recv(1 << 20)
            if not d:
                raise CDPError("the DevTools socket closed")
            self.buf += d
        out, self.buf = self.buf[:k], self.buf[k:]
        return out

    def _send(self, obj: dict) -> None:
        data = json.dumps(obj).encode()
        hdr = bytearray([0x81])
        n = len(data)
        if n < 126:
            hdr.append(0x80 | n)
        elif n < 65536:
            hdr += bytes([0x80 | 126]) + struct.pack(">H", n)
        else:
            hdr += bytes([0x80 | 127]) + struct.pack(">Q", n)
        mask = os.urandom(4)
        self.s.sendall(bytes(hdr) + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))

    def _recv(self) -> dict | None:
        msg = b""
        while True:
            b1, b2 = self._read(2)
            n = b2 & 0x7F
            if n == 126:
                n = struct.unpack(">H", self._read(2))[0]
            elif n == 127:
                n = struct.unpack(">Q", self._read(8))[0]
            payload = self._read(n)
            op = b1 & 0x0F
            if op == 0x9:                       # ping: ignore (Chrome does not send them)
                continue
            if op == 0x8:
                raise CDPError("the DevTools socket was closed by the browser")
            msg += payload
            if b1 & 0x80:
                return json.loads(msg)

    def call(self, method: str, **params):
        self.n += 1
        i = self.n
        self._send({"id": i, "method": method, "params": params})
        while True:
            m = self._recv()
            if m is None:
                continue
            if m.get("id") == i:
                if "error" in m:
                    raise CDPError(f"{method}: {m['error']}")
                return m["result"]
            if "method" in m:
                self.events.append(m)

    def pump(self, seconds: float) -> None:
        """Collect events for a while (the socket times out when nothing comes)."""
        end = time.time() + seconds
        old = self.s.gettimeout()
        try:
            while True:
                left = end - time.time()
                if left <= 0:
                    return
                self.s.settimeout(left)
                try:
                    m = self._recv()
                except (socket.timeout, TimeoutError):
                    return
                if m and "method" in m:
                    self.events.append(m)
        finally:
            self.s.settimeout(old)

    def close(self) -> None:
        try:
            self.s.close()
        except OSError:
            pass


class Browser:
    def __init__(self, exe: str):
        self.prof = tempfile.mkdtemp(prefix="mwg-chrome-")
        args = [exe, "--headless=new", "--disable-gpu", "--no-sandbox", "--no-first-run", "--no-default-browser-check",
                "--disable-extensions", "--disable-background-networking", "--hide-scrollbars",
                f"--user-data-dir={self.prof}", "--remote-debugging-port=0", "about:blank"]
        self.proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        port_file = Path(self.prof) / "DevToolsActivePort"
        end = time.time() + 30
        while not port_file.exists():
            if self.proc.poll() is not None:
                raise CDPError(f"the browser exited at start (code {self.proc.returncode})")
            if time.time() > end:
                raise CDPError("the browser did not open its DevTools port")
            time.sleep(0.1)
        self.port = int(port_file.read_text().splitlines()[0])

    def _http(self, path: str, method: str = "GET"):
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}", method=method)
        with urllib.request.urlopen(req, timeout=10) as r:
            return json.loads(r.read() or b"null") if method == "GET" or path.startswith("/json/new") else r.read()

    def new_page(self) -> tuple["Page", str]:
        tab = self._http("/json/new?about:blank", "PUT")
        return Page(WS(tab["webSocketDebuggerUrl"])), tab["id"]

    def close_page(self, page: "Page", tab_id: str) -> None:
        page.ws.close()
        try:
            self._http(f"/json/close/{tab_id}")
        except Exception:
            pass

    def stop(self) -> None:
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(5)
        shutil.rmtree(self.prof, ignore_errors=True)


# a listener installed before any script of the page runs: it counts CSP violations (and keeps the details)
HOOK = """
window.__csp = [];
document.addEventListener('securitypolicyviolation', function (e) {
  window.__csp.push(e.violatedDirective + ' | ' + e.blockedURI + ' | ' + String(e.sample || '').slice(0, 80));
}, true);
"""


class Page:
    def __init__(self, ws: WS):
        self.ws = ws
        ws.call("Page.enable")
        ws.call("Runtime.enable")
        ws.call("Log.enable")
        ws.call("Page.addScriptToEvaluateOnNewDocument", source=HOOK)

    # ---- driving
    def eval(self, expr: str):
        r = self.ws.call("Runtime.evaluate", expression=expr, returnByValue=True, awaitPromise=True)
        if "exceptionDetails" in r:
            raise CDPError(f"evaluate failed: {r['exceptionDetails'].get('text')} {expr[:120]}")
        return r["result"].get("value")

    def wait_for(self, expr: str, timeout: float = 15.0, what: str = ""):
        end = time.time() + timeout
        last = None
        while time.time() < end:
            last = self.eval(f"!!({expr})")
            if last:
                return last
            time.sleep(0.1)
        raise AssertionError(f"timeout waiting for {what or expr}; last value {last!r}")

    def size(self, width: int, height: int = 900, mobile: bool = False) -> None:
        self.ws.call("Emulation.setDeviceMetricsOverride", width=width, height=height, deviceScaleFactor=1, mobile=mobile)

    def scheme(self, name: str) -> None:
        self.ws.call("Emulation.setEmulatedMedia", features=[{"name": "prefers-color-scheme", "value": name}])

    def open(self, url: str) -> None:
        self.ws.call("Page.navigate", url=url)

    def goto(self, route: str, title: str) -> None:
        """Another view (the address fragment); waits for its tab title and lets the page settle."""
        self.eval(f"location.hash = {json.dumps(route)}")
        self.wait_for(f"document.title.startsWith({json.dumps(title)})", what=f"title {title!r} of {route}")
        self.ws.pump(0.5)

    # ---- what went wrong (everything that must stay empty)
    def problems(self) -> list[str]:
        self.ws.pump(0.2)
        out: list[str] = []
        for ev in self.ws.events:
            m, p = ev["method"], ev["params"]
            if m == "Runtime.exceptionThrown":
                d = p["exceptionDetails"]
                out.append(f"exception: {d.get('text')} {(d.get('exception') or {}).get('description', '')[:200]}")
            elif m == "Runtime.consoleAPICalled" and p["type"] in ("error", "warning", "assert"):
                out.append(f"console.{p['type']}: " + " ".join(str(a.get("value", a.get("description", ""))) for a in p["args"])[:300])
            elif m == "Log.entryAdded" and p["entry"]["level"] in ("warning", "error"):
                e = p["entry"]
                out.append(f"log {e['level']} ({e.get('source')}): {e.get('text')} {e.get('url', '')}"[:300])
        csp = self.eval("window.__csp") or []
        out += [f"CSP violation: {v}" for v in csp]
        return out


# =========================================================================== fixtures
@pytest.fixture(scope="module")
def browser():
    if os.environ.get("NO_BROWSER") == "1":
        pytest.skip("NO_BROWSER=1 (this CI lane does not run the browser tests; the ubuntu lane with python 3.12 does)")
    exe = find_chrome()
    if exe is None:
        msg = ("no Chrome or Chromium found (CHROME_BIN, google-chrome, chromium, "
               f"{MAC_CHROME}): the browser tests under the CSP did not run")
        if os.environ.get("REQUIRE_BROWSER") == "1":
            pytest.fail(msg + " (REQUIRE_BROWSER=1)")
        pytest.skip(msg)
    b = Browser(exe)
    yield b
    b.stop()


@pytest.fixture
def page(browser):
    p, tab = browser.new_page()
    p.size(1280)
    yield p
    browser.close_page(p, tab)


def base_url(srv) -> str:
    return f"http://127.0.0.1:{srv.port}/"


def small_log(tmp_path) -> Path:
    recs = rows(SID1, [allowed(0, tool="fs.read_text_file"), allowed(1, tool="fs.list_directory"),
                       blocked(host="attacker.example"), ev_row("call_unknown", tool="nope.tool")], ts0=T0)
    recs += rows(SID2, [allowed(2, host="attacker.example"),
                        ev_row("approval_requested", tool="mail.send_email", control="rule_of_two", mode="elicitation"),
                        ev_row("approval_granted", tool="mail.send_email", control="rule_of_two"),
                        ev_row("tool_quarantined", server="mail", tool="mail.send_email")],
                 ts0=T0 + 100, profile="assistant")
    return write_log(tmp_path / "small.jsonl", recs)


# every string a hostile log can use to make an element, run a script or open a URL
EVIL = [
    '<img src=x onerror="window.__pwned=1">',
    "<script>window.__pwned=2</script>",
    '"><iframe src="javascript:window.__pwned=3"></iframe>',
    '<svg onload="window.__pwned=4"><a href="javascript:window.__pwned=5">x</a></svg>',
    "<style>body{display:none}</style><object data=x></object><embed src=x>",
    "\u202e\u2066TOOL\u2069",  # Bidi-Override (RLO) + LRI + PDI: visible() must escape to \u202e\u2066TOOL\u2069
]


def hostile_log(tmp_path) -> Path:
    e = EVIL
    recs = rows(SID1, [
        allowed(0, tool=e[0], host=e[2]),
        blocked(control=e[1], tool=e[3], reason=e[4], host=e[0]),
        blocked(control=e[3], tool=e[4], reason=e[0]),
        ev_row("call_unknown", tool=e[2]),
        ev_row("approval_requested", tool=e[1], control=e[2], mode="elicitation"),
        ev_row("approval_granted", tool=e[1], control=e[2]),
        ev_row("tool_quarantined", server=e[4], tool=e[3]),
        ev_row("server_quarantined", server=e[0]),
    ], ts0=T0, profile=e[3])
    recs += rows(SID2, [allowed(1, tool=e[2], host=e[3])], ts0=T0 + 50, profile=e[0])
    return write_log(tmp_path / "hostile.jsonl", recs)


PAGES = [("#/", "Übersicht"), ("#/live", "Live"), ("#/sessions", "Sessions"), (f"#/session/{SID1}", "Session"),
         ("#/blocks", "Blockierungen"), ("#/egress", "Ziele"), ("#/approvals", "Freigaben"), ("#/quarantine", "Quarantäne"),
         ("#/policy", "Policy"), ("#/about", "Über das Projekt")]


def open_dashboard(page: Page, srv) -> None:
    page.open(f"{base_url(srv)}#t={srv.token}")
    page.wait_for("document.title.startsWith('Übersicht')", what="the first view")
    page.ws.pump(1.0)


def visit_all(page: Page, srv, pages, schemes=("light", "dark")) -> list[str]:
    seen: list[str] = []
    for scheme in schemes:
        page.scheme(scheme)
        assert page.eval(f"matchMedia('(prefers-color-scheme: {scheme})').matches") is True
        for route, title in pages:
            page.goto(route, title)
            text = page.eval("document.querySelector('main') ? document.querySelector('main').innerText.length : 0")
            assert text > 20, f"{route} ({scheme}) shows (almost) nothing"
            seen.append(f"{route}:{scheme}")
    return seen


# =========================================================================== tests
def test_every_route_light_and_dark_is_quiet_under_the_csp(page, tmp_path, server_factory):
    srv = server_factory(small_log(tmp_path), policy=REPO / "gateway.toml")
    open_dashboard(page, srv)
    seen = visit_all(page, srv, PAGES)
    assert len(seen) == 2 * len(PAGES)
    # manage/csrf 404 is expected when the server has no manage API
    assert [p for p in page.problems() if "manage/csrf" not in p] == []


def test_no_horizontal_page_overflow_on_a_phone(page, tmp_path, server_factory):
    srv = server_factory(small_log(tmp_path), policy=REPO / "gateway.toml")
    page.size(375, 800, mobile=True)
    open_dashboard(page, srv)
    for route, title in PAGES:
        page.goto(route, title)
        wide = page.eval("document.documentElement.scrollWidth - document.documentElement.clientWidth")
        assert wide <= 0, f"{route} overflows the page by {wide}px at 375px"
    # manage/csrf 404 is expected when the server has no manage API
    assert [p for p in page.problems() if "manage/csrf" not in p] == []


def test_tool_names_do_not_break_in_the_middle_of_a_part(page, tmp_path, server_factory):
    srv = server_factory(small_log(tmp_path), policy=REPO / "gateway.toml")
    open_dashboard(page, srv)
    for width in (1360, 1024, 375):
        page.size(width, 900, mobile=width < 500)
        page.ws.pump(0.5)
        for route, title in (("#/live", "Live"), (f"#/session/{SID1}", "Session")):
            page.goto(route, title)
            mid = page.eval("""(() => { const bad = [];
              for (const c of document.querySelectorAll('td code')) { if (!c.querySelector('wbr')) continue;
                for (const t of c.childNodes) { if (t.nodeType !== 3) continue;
                  const r = document.createRange(); r.selectNodeContents(t);
                  if (new Set([...r.getClientRects()].map(x => Math.round(x.top))).size > 1) bad.push(c.textContent); } }
              return bad; })()""")
            assert mid == [], f"{route} at {width}px: tool names broken inside a part: {mid[:3]}"


def test_hostile_log_makes_no_element_and_runs_nothing(page, tmp_path, server_factory):
    srv = server_factory(hostile_log(tmp_path), policy=REPO / "gateway.toml")
    open_dashboard(page, srv)
    visit_all(page, srv, [(r, t) for r, t in PAGES if r != f"#/session/{SID1}"] + [(f"#/session/{SID1}", "Session"),
                                                                                       (f"#/session/{SID2}", "Session")],
              schemes=("light",))
    # the cell of the sessions page / blocks page really holds the string, as text
    page.goto("#/blocks", "Blockierungen")
    assert "<script>window.__pwned=2</script>" in page.eval("document.querySelector('main').innerText")
    page.goto(f"#/session/{SID1}", "Session")
    assert "<img src=x" in page.eval("document.querySelector('main').innerText")
    for route, title in PAGES:
        page.goto(route, title)
        found = page.eval("""(() => { const out = [];
          const root = document.querySelector('main') || document.body;
          for (const el of root.querySelectorAll('img, script, iframe, object, embed, style, link, base, meta, form')) out.push('tag ' + el.tagName);
          for (const el of document.body.querySelectorAll('*')) {
            for (const a of el.attributes) {
              if (/^on/i.test(a.name)) out.push('attr ' + a.name + ' on ' + el.tagName);
              if (/^(href|src|data|action|formaction|xlink:href)$/i.test(a.name) && /^\\s*(javascript|data|vbscript):/i.test(a.value)) out.push('url ' + a.name + '=' + a.value.slice(0, 40));
            } }
          for (const s of document.body.querySelectorAll('script, iframe, object, embed')) out.push('body ' + s.tagName);
          const imgs = [...document.body.querySelectorAll('img')].map(i => i.getAttribute('src'));
          for (const s of imgs) if (!/^\\/brand\\//.test(s || '')) out.push('img ' + s);
          return out; })()""")
        assert found == [], f"{route}: elements made from log strings: {found}"
    assert page.eval("typeof window.__pwned") == "undefined"
    # manage/csrf 404 is expected when the server has no manage API
    assert [p for p in page.problems() if "manage/csrf" not in p] == []


def test_positive_control_a_handmade_style_is_a_csp_violation(page, tmp_path, server_factory):
    srv = server_factory(small_log(tmp_path), policy=REPO / "gateway.toml")
    open_dashboard(page, srv)
    assert page.eval("window.__csp.length") == 0
    page.eval("(() => { const s = document.createElement('style'); s.textContent = 'a{color:red}'; document.head.appendChild(s); })()")
    page.ws.pump(0.5)
    found = page.problems()
    assert any(p.startswith("CSP violation") and "style" in p for p in found), found
    # and an inline event handler attribute is refused, too (script-src without unsafe-inline)
    page.eval("window.__csp.length = 0")
    page.eval("(() => { const b = document.createElement('button'); b.setAttribute('onclick', 'window.__pwned=9'); document.body.appendChild(b); b.click(); })()")
    page.ws.pump(0.3)
    assert page.eval("typeof window.__pwned") == "undefined"
    assert page.eval("window.__csp.length") >= 1


# ---------------------------------------------------------------------------- inbox
GRANT = "Freigeben …"

def click_in(page: Page, selector: str, label: str) -> None:
    ok = page.eval(f"""(() => {{ const root = document.querySelector({json.dumps(selector)});
      if (!root) return false;
      const b = [...root.querySelectorAll('button')].find(x => x.textContent.trim() === {json.dumps(label)});
      if (!b || b.disabled) return false; b.click(); return true; }})()""")
    assert ok, f"no enabled button {label!r} in {selector}"


def test_inbox_routes_and_decisions_in_the_browser(page, tmp_path, server_factory):
    from test_inbox_ui import Env  # noqa: E402  (the helper that serves a hand-made state directory)

    env = Env(tmp_path, server_factory, small_log(tmp_path))
    r1 = env.req(tool="first.tool")
    r2 = env.req(tool="second.tool")
    srv = env.srv
    open_dashboard(page, srv)
    visit_all(page, srv, PAGES + [("#/inbox", "Inbox")])
    page.goto("#/inbox", "Inbox")
    card1, card2 = f'[aria-labelledby="req-{r1["id"]}"]', f'[aria-labelledby="req-{r2["id"]}"]'
    page.wait_for(f"document.querySelector({json.dumps(card1)}) && document.querySelector({json.dumps(card2)})", what="both cards")
    assert "first.tool" in page.eval(f"document.querySelector({json.dumps(card1)}).innerText")

    # the dialog: the focus starts on "Ablehnen" (the default is to deny), nothing is sent by opening it
    click_in(page, card1, GRANT)
    page.wait_for("document.querySelector('dialog[open]')", what="the open dialog")
    assert page.eval("document.activeElement && document.activeElement.textContent.trim()") == "Ablehnen"
    assert page.eval("document.activeElement.closest('dialog') !== null") is True
    assert read_dec(env.state, r1["id"]) is None
    page.eval("document.querySelector('dialog[open]').close()")   # Escape: closes without a decision
    page.ws.pump(0.3)
    assert read_dec(env.state, r1["id"]) is None

    # "Ablehnen" on the card works
    click_in(page, card2, "Ablehnen")
    page.wait_for("[...document.querySelectorAll('[role=status]')].some(e => e.textContent.includes('second.tool'))", what="the answer")
    deadline = time.time() + 10
    while read_dec(env.state, r2["id"]) is None and time.time() < deadline:
        time.sleep(0.1)
    dec = read_dec(env.state, r2["id"])
    assert dec is not None and dec.get("decision") == "deny"

    # a second try with the same request: the page's list is frozen (it still shows r1 although r1 gets decided behind its
    # back); the dashboard answers 404, 409 or 410, the page says so and closes the dialog
    frozen = json.dumps(json.dumps(env.inbox()))
    page.eval(f"""(() => {{ const real = window.fetch.bind(window); const body = {frozen};
      window.fetch = (u, o) => {{ if (String(u).endsWith('/api/v1/inbox') && (!o || !o.method || o.method === 'GET'))
        return Promise.resolve(new Response(body, {{ status: 200, headers: {{ 'Content-Type': 'application/json' }} }}));
        return real(u, o); }}; }})()""")
    assert env.post(r1["id"]).status == 200
    page.ws.pump(1.5)
    assert "first.tool" in page.eval(f"document.querySelector({json.dumps(card1)}).innerText")   # still shown
    click_in(page, card1, GRANT)
    page.wait_for("document.querySelector('dialog[open]')", what="the dialog for the decided request")
    assert page.eval("document.activeElement.textContent.trim()") == "Ablehnen"
    click_in(page, "dialog[open]", "Ablehnen")
    texts = ("Die Anfrage ist abgelaufen", "Die Anfrage ist nicht (mehr) offen", "Über diese Anfrage wurde schon entschieden")
    page.wait_for("[...document.querySelectorAll('[role=status]')].some(e => e.textContent.includes('Anfrage'))",
                  what="the message of the second try")
    shown = page.eval("[...document.querySelectorAll('[role=status]')].map(e => e.textContent).join(' | ')")
    assert any(t in shown for t in texts), shown
    assert page.eval("document.querySelector('dialog[open]') === null") is True
    # the browser logs the refused request itself ("Failed to load resource ... 4xx"): that one is expected here, nothing else
    assert [p for p in page.problems() if "Failed to load resource" not in p] == []
