import base64, json, os, subprocess, sys, time, urllib.request
sys.path.insert(0, os.path.dirname(__file__))
from cdp import WS, CH
base, token, out = sys.argv[1], sys.argv[2], sys.argv[3]
w, h = 1360, 900
proc = subprocess.Popen([CH, "--headless=new", "--disable-gpu", f"--user-data-dir={os.path.dirname(__file__)}/chrome-prof4", "--remote-debugging-port=9334",
                         "--hide-scrollbars", f"--window-size={w},{h}", "about:blank"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
def ev(ws, js):
    r = ws.call("Runtime.evaluate", expression=js, returnByValue=True, awaitPromise=True)
    return r.get("result", {}).get("value")
def shot(ws, name):
    lm = ws.call("Page.getLayoutMetrics"); cs = lm.get("cssContentSize") or lm["contentSize"]
    hh = int(min(max(cs["height"], h), 2600))
    ws.call("Emulation.setDeviceMetricsOverride", width=w, height=hh, deviceScaleFactor=1, mobile=False); time.sleep(0.4)
    open(os.path.join(out, name + ".png"), "wb").write(base64.b64decode(ws.call("Page.captureScreenshot", format="png")["data"]))
    ws.call("Emulation.setDeviceMetricsOverride", width=w, height=h, deviceScaleFactor=1, mobile=False); print("saved", name)
try:
    for _ in range(50):
        try: tabs = json.load(urllib.request.urlopen("http://127.0.0.1:9334/json", timeout=2)); break
        except Exception: time.sleep(0.2)
    ws = WS([t for t in tabs if t["type"] == "page"][0]["webSocketDebuggerUrl"])
    ws.call("Page.enable"); ws.call("Runtime.enable")
    ws.call("Emulation.setDeviceMetricsOverride", width=w, height=h, deviceScaleFactor=1, mobile=False)
    ws.call("Page.navigate", url=f"{base}#t={token}"); time.sleep(3)
    ev(ws, "location.hash = '#/inbox'"); time.sleep(2.5)
    shot(ws, "13-inbox-pending-request")
    print("grant button:", ev(ws, "!!document.querySelector('[data-key^=\"grant:\"]')"))
    ev(ws, "document.querySelector('[data-key^=\"grant:\"]').click()"); time.sleep(1.2)
    print("focus:", ev(ws, "document.activeElement && document.activeElement.getAttribute('data-key')"))
    shot(ws, "14-inbox-confirm-dialog")
    ev(ws, "document.querySelector('[data-key=\"dlg-grant\"]').click()"); time.sleep(3)
    shot(ws, "15-inbox-after-grant")
    ev(ws, "location.hash = '#/live'"); time.sleep(3)
    shot(ws, "16-live-feed-with-inbox-decisions")
    print("console-ish status:", ev(ws, "document.title"))
finally:
    proc.terminate()
