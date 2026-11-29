"""Tiny Chrome DevTools client (stdlib only) to take dashboard screenshots to files."""
import base64, json, os, socket, struct, subprocess, sys, time, urllib.request

CH = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"

class WS:
    def __init__(self, url):
        host, rest = url[5:].split("/", 1)
        h, p = host.split(":")
        self.s = socket.create_connection((h, int(p)))
        key = base64.b64encode(os.urandom(16)).decode()
        self.s.sendall((f"GET /{rest} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                        f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
        buf = b""
        while b"\r\n\r\n" not in buf:
            buf += self.s.recv(4096)
        self.buf = buf.split(b"\r\n\r\n", 1)[1]
        self.n = 0
    def _read(self, k):
        while len(self.buf) < k:
            d = self.s.recv(1 << 20)
            if not d: raise EOFError
            self.buf += d
        out, self.buf = self.buf[:k], self.buf[k:]
        return out
    def send(self, obj):
        data = json.dumps(obj).encode()
        hdr = bytearray([0x81]); n = len(data)
        if n < 126: hdr.append(0x80 | n)
        elif n < 65536: hdr += bytes([0x80 | 126]) + struct.pack(">H", n)
        else: hdr += bytes([0x80 | 127]) + struct.pack(">Q", n)
        mask = os.urandom(4)
        self.s.sendall(bytes(hdr) + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))
    def recv(self):
        msg = b""
        while True:
            b1, b2 = self._read(2)
            n = b2 & 0x7F
            if n == 126: n = struct.unpack(">H", self._read(2))[0]
            elif n == 127: n = struct.unpack(">Q", self._read(8))[0]
            msg += self._read(n)
            if b1 & 0x80: break
        return json.loads(msg)
    def call(self, method, **params):
        self.n += 1; i = self.n
        self.send({"id": i, "method": method, "params": params})
        while True:
            m = self.recv()
            if m.get("id") == i:
                if "error" in m: raise RuntimeError(m["error"])
                return m["result"]

def main(base, token, shots, outdir, w=1360, h=900):
    prof = os.path.join(os.path.dirname(__file__), "chrome-prof2")
    proc = subprocess.Popen([CH, "--headless=new", "--disable-gpu", f"--user-data-dir={prof}", "--remote-debugging-port=9333",
                             "--hide-scrollbars", f"--window-size={w},{h}", "about:blank"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(50):
            try:
                tabs = json.load(urllib.request.urlopen("http://127.0.0.1:9333/json", timeout=2)); break
            except Exception: time.sleep(0.2)
        page = [t for t in tabs if t["type"] == "page"][0]
        ws = WS(page["webSocketDebuggerUrl"])
        ws.call("Page.enable"); ws.call("Runtime.enable")
        ws.call("Emulation.setDeviceMetricsOverride", width=w, height=h, deviceScaleFactor=1, mobile=False)
        ws.call("Page.navigate", url=f"{base}#t={token}")
        time.sleep(3)
        for name, route, scheme in shots:
            ws.call("Emulation.setEmulatedMedia", features=[{"name": "prefers-color-scheme", "value": scheme}])
            ws.call("Runtime.evaluate", expression=f"location.hash = {json.dumps(route)}")
            time.sleep(2.5)
            lm = ws.call("Page.getLayoutMetrics")
            cs = lm.get("cssContentSize") or lm["contentSize"]
            hh = int(min(max(cs["height"], h), 2600))
            ws.call("Emulation.setDeviceMetricsOverride", width=w, height=hh, deviceScaleFactor=1, mobile=False)
            time.sleep(0.4)
            shot = ws.call("Page.captureScreenshot", format="png")
            open(os.path.join(outdir, name + ".png"), "wb").write(base64.b64decode(shot["data"]))
            ws.call("Emulation.setDeviceMetricsOverride", width=w, height=h, deviceScaleFactor=1, mobile=False)
            print("saved", name, hh)
    finally:
        proc.terminate()

if __name__ == "__main__":
    spec = json.load(open(sys.argv[1]))
    main(spec["base"], spec["token"], [tuple(x) for x in spec["shots"]], spec["outdir"])
