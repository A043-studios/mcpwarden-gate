"""Shared helpers for the `mcpwarden-ui` spec tests (docs/SPEC-ui.md, part B).

Everything here talks to the UI package only through its documented command line and HTTP
interface. Nothing from `mcpwarden_ui` is imported.

Assumptions (see the report of the spec tester):
- the server is started as ``python -m mcpwarden_ui --log X --port 0 --no-open`` with
  ``PYTHONPATH=<repo>/src:<repo>/ui/src``; the first stdout line contains
  ``http://127.0.0.1:PORT/#t=TOKEN``.
- logs are produced with the public core API (``Audit``, ``Gateway``) or with an own writer that
  follows docs/SPEC-audit-v2.md section 2 (hash chain over the canonical JSON).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import signal
import socket
import subprocess
import sys
import threading
import time
import unicodedata
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
GENESIS = "mcpgate-evidence-v1"
T0 = 1_000_000_000.0
POLICY_A = hashlib.sha256(b"policy-a").hexdigest()
SID1, SID2, SID3 = "0123456789abcdef", "fedcba9876543210", "00112233445566ff"
SECRET = "S3CR3T-PAYLOAD-VALUE-9f8e7d"

# ---- the checked-in build of the interface (docs/SPEC-ui2.md D3): the files the server serves are the ones that
# static/manifest.json lists. The names of the bundles carry a content hash, so tests find them through the page.
STATIC_DIR = REPO / "ui" / "src" / "mcpwarden_ui" / "static"
FRONTEND = REPO / "ui" / "frontend"


def static_manifest() -> dict:
    return json.loads((STATIC_DIR / "manifest.json").read_text(encoding="utf-8"))


def static_paths() -> list[str]:
    """URL paths of every file of the build (as the manifest lists them), without '/' and '/manifest.json'."""
    return ["/" + f["path"] for f in static_manifest()["files"]]


_INDEX = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
ENTRY_JS = re.search(r'<script[^>]*type="module"[^>]*src="(/assets/[^"]+\.js)"', _INDEX).group(1)    # the app's module
ENTRY_CSS = re.search(r'<link[^>]*rel="stylesheet"[^>]*href="(/assets/[^"]+\.css)"', _INDEX).group(1)
FAVICON = "/brand/favicon.svg"


def frontend_sources(*, with_tests=False, with_mock=False) -> dict[str, str]:
    """Our own source text under ui/frontend/src (ts, tsx, css), keyed by path relative to ui/frontend/src. The
    development fixtures (src/mock, hostile strings on purpose) and the tests are left out unless asked for."""
    out = {}
    root = FRONTEND / "src"
    for f in sorted(root.rglob("*")):
        if not f.is_file() or f.suffix not in (".ts", ".tsx", ".css"):
            continue
        rel = f.relative_to(root).as_posix()
        if rel.startswith("mock/") and not with_mock:
            continue
        if (rel.endswith(".test.ts") or rel.endswith(".test.tsx")) and not with_tests:
            continue
        out[rel] = f.read_text(encoding="utf-8")
    return out


def jsx_attributes(text: str, names: tuple[str, ...]):
    """(attribute, value) pairs of JSX attributes; a value is a quoted string or the text inside balanced braces."""
    for m in re.finditer(r"\b(" + "|".join(names) + r")=", text):
        i = m.end()
        if text[i] in "\"'":
            j = text.index(text[i], i + 1)
            yield m.group(1), text[i:j + 1]
        elif text[i] == "{":
            depth, j = 0, i
            while j < len(text):
                depth += {"{": 1, "}": -1}.get(text[j], 0)
                j += 1
                if depth == 0:
                    break
            yield m.group(1), text[i:j]


URL_RE = re.compile(r"http://127\.0\.0\.1:(\d+)/#t=([A-Za-z0-9_\-]+)")
_DEFAULT = object()


# --------------------------------------------------------------------------- log writing (SPEC-audit-v2 section 2)
def canon(body: dict) -> str:
    return json.dumps(body, sort_keys=True, ensure_ascii=False)


def digest(prev: str, body: dict) -> str:
    return hashlib.sha256((prev + "\n" + canon(body)).encode("utf-8", "surrogatepass")).hexdigest()


def rows(sid, specs, profile="inbox_summary", ts0=T0, policy=POLICY_A, start=True, end=True,
         end_labels=("D", "U"), step=1.0):
    """Chained v2 rows. ``specs`` = [(event, {fields}), ...]."""
    seq_specs = []
    if start:
        seq_specs.append(("session_start", {"policy_sha256": policy, "lock_sha256": "",
                                            "gateway_version": "1.0.0", "protocol_version": "2025-11-25"}))
    seq_specs += list(specs)
    if end:
        seq_specs.append(("session_end", {"calls": len(specs), "blocked": 0, "approvals": 0,
                                          "labels": list(end_labels)}))
    out, prev = [], GENESIS
    for seq, (event, fields) in enumerate(seq_specs):
        body = {"v": 2, "session_id": sid, "seq": seq, "ts": ts0 + seq * step, "event": event, **fields,
                "profile": profile, "identity": ""}
        d = digest(prev, body)
        out.append({**body, "prev_hash": prev, "hash": d})
        prev = d
    return out


def dumps_rows(records, ascii_only=False) -> str:
    return "".join(json.dumps(r, ensure_ascii=ascii_only) + "\n" for r in records)


def write_log(path, records, ascii_only=False) -> Path:
    Path(path).write_text(dumps_rows(records, ascii_only), encoding="utf-8")
    return Path(path)


def write_dir_log(root, sessions: dict, index=True) -> Path:
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    entries = []
    for sid, recs in sessions.items():
        write_log(root / f"{sid}.jsonl", recs)
        entries.append({"session_id": sid, "start_ts": recs[0]["ts"], "profile": recs[0]["profile"],
                        "policy_sha256": recs[0].get("policy_sha256", "")})
    if index:
        (root / "index.jsonl").write_text("".join(json.dumps(e) + "\n" for e in entries), encoding="utf-8")
    return root


def allowed(i=0, labels=None, before=None, tool=None, host="yourcompany.example"):
    f = {"tool": tool or f"mail.send_{i}", "control": "egress", "reason": "ok", "destinations": [host],
         "args_sha256": "0" * 16}
    if labels is not None:
        f["labels"] = labels
    if before is not None:
        f["labels_before"] = before
    return ("call_allowed", f)


def blocked(control="egress", tool="mail.send_email", reason="recipient not allowed", labels=None, before=None,
            host=None):
    f = {"tool": tool, "control": control, "reason": reason}
    if host:
        f["destinations"] = [host]
    if labels is not None:
        f["labels"] = labels
    if before is not None:
        f["labels_before"] = before
    return ("call_blocked", f)


def ev_row(event, **fields):
    return (event, fields)


class SessionWriter:
    """Appends valid chained rows of one session to a file, one ``append`` at a time (live logs)."""

    def __init__(self, path, sid=None, profile="inbox_summary", policy=POLICY_A, ts=None):
        self.path = Path(path)
        self.sid = sid or secrets.token_hex(8)
        self.profile = profile
        self.policy = policy
        self.seq = 0
        self.prev = GENESIS
        self.ts = ts if ts is not None else time.time()

    def line(self, event, **fields) -> str:
        body = {"v": 2, "session_id": self.sid, "seq": self.seq, "ts": round(self.ts, 3), "event": event,
                **fields, "profile": self.profile, "identity": ""}
        d = digest(self.prev, body)
        rec = {**body, "prev_hash": self.prev, "hash": d}
        self.prev, self.seq = d, self.seq + 1
        self.ts += 0.01
        return json.dumps(rec, ensure_ascii=False)

    def append(self, event, **fields) -> str:
        text = self.line(event, **fields)
        with open(self.path, "ab") as f:
            f.write(text.encode("utf-8") + b"\n")
        return text

    def start(self):
        return self.append("session_start", policy_sha256=self.policy, lock_sha256="", gateway_version="1.0.0",
                           protocol_version="2025-11-25")

    def end(self):
        return self.append("session_end", calls=0, blocked=0, approvals=0, labels=["D"])


# --------------------------------------------------------------------------- inspection helpers
_ESCAPED = {"Cc", "Cf", "Zl", "Zp", "Cs"}
_EXTRA = frozenset("ᅟᅠㅤ⠀͏ﾠ")


def walk_strings(obj):
    """Every string of a parsed JSON value, dict keys included."""
    stack = [obj]
    while stack:
        o = stack.pop()
        if isinstance(o, str):
            yield o
        elif isinstance(o, dict):
            for k, v in o.items():
                if isinstance(k, str):
                    yield k
                stack.append(v)
        elif isinstance(o, (list, tuple)):
            stack.extend(o)


def dangerous(s: str) -> list[str]:
    return [c for c in s if unicodedata.category(c) in _ESCAPED or c in _EXTRA
            or (unicodedata.category(c) == "Zs" and c != " ")]


def sha_tree(path) -> dict:
    """{relative path: (sha256, mtime_ns, mode)} of a file or a directory tree (links not followed)."""
    path = Path(path)
    out = {}
    if path.is_dir() and not path.is_symlink():
        for p in sorted(path.rglob("*")):
            st = p.lstat()
            h = hashlib.sha256(p.read_bytes()).hexdigest() if p.is_file() and not p.is_symlink() else ""
            out[str(p.relative_to(path))] = (h, st.st_mtime_ns, st.st_mode)
    else:
        st = path.lstat()
        out["."] = (hashlib.sha256(path.read_bytes()).hexdigest(), st.st_mtime_ns, st.st_mode)
    return out


# --------------------------------------------------------------------------- raw HTTP client
class Resp:
    def __init__(self, status, reason, headers, body, raw_head=b""):
        self.status = status
        self.reason = reason
        self.headers = headers          # lower-case name -> value (last wins)
        self.all_headers = []           # [(lower name, value)]
        self.body = body
        self.raw_head = raw_head

    def json(self):
        return json.loads(self.body.decode("utf-8"))

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")

    def header(self, name, default=None):
        return self.headers.get(name.lower(), default)

    def header_names(self):
        return {n for n, _ in self.all_headers}

    def __repr__(self):
        return f"<Resp {self.status} {self.headers.get('content-type')} {len(self.body)}B>"


def _dechunk(data: bytes) -> bytes:
    out, i = b"", 0
    while True:
        j = data.find(b"\r\n", i)
        if j < 0:
            return out
        size = int(data[i:j].split(b";")[0] or b"0", 16)
        if size == 0:
            return out
        out += data[j + 2:j + 2 + size]
        i = j + 2 + size + 2


def parse_response(data: bytes, head_only=False) -> Resp:
    if not data:
        return Resp(0, "", {}, b"")
    head, sep, body = data.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    m = re.match(rb"HTTP/\d\.\d (\d{3})\s*(.*)", lines[0])
    if not m:
        return Resp(-1, lines[0].decode("latin-1"), {}, data)
    headers, allh = {}, []
    for ln in lines[1:]:
        if b":" in ln:
            k, v = ln.split(b":", 1)
            name = k.decode("latin-1").strip().lower()
            val = v.decode("utf-8", "replace").strip()
            headers[name] = val
            allh.append((name, val))
    if "chunked" in headers.get("transfer-encoding", "").lower():
        try:
            body = _dechunk(body)
        except ValueError:
            pass
    r = Resp(int(m.group(1)), m.group(2).decode("latin-1"), headers, b"" if head_only else body, head)
    r.all_headers = allh
    return r


def _b(x) -> bytes:
    return x if isinstance(x, bytes) else str(x).encode("utf-8", "surrogateescape")


def build_request(port, method="GET", target="/", headers=None, host=_DEFAULT, token=None, version="HTTP/1.1",
                  close=True) -> bytes:
    hdrs = []
    if host is _DEFAULT:
        hdrs.append(("Host", f"127.0.0.1:{port}"))
    elif host is not None:
        hdrs.append(("Host", host))
    if token:
        hdrs.append(("Authorization", f"Bearer {token}"))
    if headers:
        hdrs += list(headers.items()) if isinstance(headers, dict) else list(headers)
    if close:
        hdrs.append(("Connection", "close"))
    head = _b(method) + b" " + _b(target) + b" " + _b(version) + b"\r\n"
    for k, v in hdrs:
        head += _b(k) + b": " + _b(v) + b"\r\n"
    return head + b"\r\n"


def http_raw(port, method="GET", target="/", headers=None, host=_DEFAULT, token=None, body=b"", timeout=10.0,
             version="HTTP/1.1", send_extra=None, ip="127.0.0.1") -> Resp:
    """One request over a fresh socket; reads until the server closes (``Connection: close``)."""
    req = build_request(port, method, target, headers, host, token, version) + body
    s = socket.create_connection((ip, port), timeout=timeout)
    try:
        s.settimeout(timeout)
        try:
            s.sendall(req)
            if send_extra:
                s.sendall(send_extra)
        except OSError:
            pass                                    # the server may answer and close before we finish
        data = b""
        try:
            while True:
                chunk = s.recv(65536)
                if not chunk:
                    break
                data += chunk
                if method.upper() == "HEAD" and b"\r\n\r\n" in data:
                    break
        except (socket.timeout, ConnectionResetError, OSError):
            pass
        return parse_response(data, head_only=method.upper() == "HEAD")
    finally:
        s.close()


# --------------------------------------------------------------------------- the server under test
class SSEReader:
    """Reads an event stream over a raw socket."""

    def __init__(self, port, token, path="/api/v1/stream", host=_DEFAULT, extra_headers=None, timeout=30.0):
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=timeout)
        self.sock.settimeout(timeout)
        self.buf = b""
        self.raw = b""
        self.events: list[tuple[str, str]] = []
        self.closed = False
        self.status = None
        self.headers: dict[str, str] = {}
        self.all_headers: list = []
        req = build_request(port, "GET", path, extra_headers, host, token, close=False)
        self.sock.sendall(req)
        self._read_head()

    def _read_head(self):
        while b"\r\n\r\n" not in self.buf:
            chunk = self.sock.recv(65536)
            if not chunk:
                self.closed = True
                break
            self.buf += chunk
            self.raw += chunk
        head, _, rest = self.buf.partition(b"\r\n\r\n")
        r = parse_response(head + b"\r\n\r\n", head_only=True)
        self.status, self.headers, self.all_headers = r.status, r.headers, r.all_headers
        self.buf = rest
        self.chunked = "chunked" in self.headers.get("transfer-encoding", "").lower()
        self._chunk_rest = b""

    def _recv(self, timeout):
        self.sock.settimeout(timeout)
        try:
            chunk = self.sock.recv(65536)
        except socket.timeout:
            return None
        except OSError:
            self.closed = True
            return b""
        if not chunk:
            self.closed = True
        else:
            self.raw += chunk
        return chunk

    def _payload(self, chunk: bytes) -> bytes:
        if not self.chunked:
            return chunk
        self._chunk_rest += chunk
        out = b""
        while True:
            j = self._chunk_rest.find(b"\r\n")
            if j < 0:
                break
            try:
                size = int(self._chunk_rest[:j].split(b";")[0] or b"0", 16)
            except ValueError:
                break
            if len(self._chunk_rest) < j + 2 + size + 2:
                break
            out += self._chunk_rest[j + 2:j + 2 + size]
            self._chunk_rest = self._chunk_rest[j + 2 + size + 2:]
            if size == 0:
                self.closed = True
        return out

    def _drain_buffer(self):
        while b"\n\n" in self.buf.replace(b"\r\n", b"\n"):
            norm = self.buf.replace(b"\r\n", b"\n")
            block, _, rest = norm.partition(b"\n\n")
            self.buf = rest
            name, data = "message", []
            for ln in block.decode("utf-8", "replace").split("\n"):
                if ln.startswith(":"):
                    continue
                if ln.startswith("event:"):
                    name = ln[6:].strip()
                elif ln.startswith("data:"):
                    data.append(ln[5:].lstrip(" "))
            if data or name != "message":
                self.events.append((name, "\n".join(data)))

    def wait_for(self, name, timeout=10.0):
        """Next event with this name (events seen before this call are scanned first). None on timeout/close."""
        end = time.time() + timeout
        seen = 0
        while True:
            self._drain_buffer()
            while seen < len(self.events):
                n, d = self.events[seen]
                seen += 1
                if n == name:
                    self.events = self.events[seen:]
                    return d
            if self.closed or time.time() >= end:
                return None
            chunk = self._recv(min(1.0, max(0.05, end - time.time())))
            if chunk:
                self.buf += self._payload(chunk)

    def read_until_closed(self, timeout=10.0) -> bool:
        end = time.time() + timeout
        while not self.closed and time.time() < end:
            chunk = self._recv(min(0.5, max(0.05, end - time.time())))
            if chunk:
                self.buf += self._payload(chunk)
        self._drain_buffer()
        return self.closed

    def collect(self, seconds: float):
        end = time.time() + seconds
        while time.time() < end and not self.closed:
            chunk = self._recv(min(0.3, max(0.05, end - time.time())))
            if chunk:
                self.buf += self._payload(chunk)
        self._drain_buffer()

    def close(self, abrupt=False):
        try:
            if abrupt:
                import struct
                self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            self.sock.close()
        except OSError:
            pass


class Server:
    def __init__(self, proc, cmd):
        self.proc = proc
        self.cmd = cmd
        self.port = None
        self.token = None
        self.first_line = ""
        self.out_lines: list[str] = []
        self.err_chunks: list[str] = []
        self._lock = threading.Lock()
        self._first = threading.Event()
        self._t_out = threading.Thread(target=self._pump_out, daemon=True)
        self._t_err = threading.Thread(target=self._pump_err, daemon=True)
        self._t_out.start()
        self._t_err.start()

    def _pump_out(self):
        for raw in iter(self.proc.stdout.readline, b""):
            line = raw.decode("utf-8", "replace")
            with self._lock:
                self.out_lines.append(line)
            if not self._first.is_set():
                m = URL_RE.search(line)
                if m:
                    self.first_line = line
                    self.port, self.token = int(m.group(1)), m.group(2)
                    self._first.set()

    def _pump_err(self):
        for raw in iter(self.proc.stderr.readline, b""):
            with self._lock:
                self.err_chunks.append(raw.decode("utf-8", "replace"))

    def wait_ready(self, timeout=20.0):
        end = time.time() + timeout
        while time.time() < end:
            if self._first.wait(0.1):
                return True
            if self.proc.poll() is not None:
                self._t_out.join(1)
                self._t_err.join(1)
                return self._first.is_set()
        return False

    @property
    def stdout_text(self) -> str:
        with self._lock:
            return "".join(self.out_lines)

    @property
    def stderr_text(self) -> str:
        with self._lock:
            return "".join(self.err_chunks)

    @property
    def output_after_first_line(self) -> str:
        with self._lock:
            lines = list(self.out_lines)
        idx = next((i for i, ln in enumerate(lines) if URL_RE.search(ln)), None)
        rest = lines[:idx] + lines[idx + 1:] if idx is not None else lines
        return "".join(rest) + self.stderr_text

    def alive(self) -> bool:
        return self.proc.poll() is None

    def stop(self, sig=signal.SIGTERM, timeout=10.0):
        if self.proc.poll() is None:
            try:
                self.proc.send_signal(sig)
            except ProcessLookupError:
                pass
            try:
                self.proc.wait(timeout)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(5)
        self._t_out.join(2)
        self._t_err.join(2)
        return self.proc.returncode

    # ---- requests
    def req(self, target="/", method="GET", auth=True, **kw) -> Resp:
        token = self.token if auth is True else (auth if isinstance(auth, str) else None)
        return http_raw(self.port, method, target, token=token, **kw)

    def get(self, target="/", auth=True, **kw) -> Resp:
        return self.req(target, "GET", auth, **kw)

    def api(self, path, **kw):
        return self.get("/api/v1" + path, **kw)

    def model(self) -> dict:
        r = self.api("/model")
        assert r.status == 200, r
        return r.json()

    def stream(self, **kw) -> SSEReader:
        return SSEReader(self.port, kw.pop("token", self.token), **kw)

    def wait_model(self, pred, timeout=15.0, interval=0.25):
        end = time.time() + timeout
        last = None
        while time.time() < end:
            r = self.api("/model")
            if r.status == 200:
                last = r.json()
                if pred(last):
                    return last
            time.sleep(interval)
        raise AssertionError(f"model condition not reached within {timeout}s; last summary: "
                             f"{(last or {}).get('summary')}, chain: {(last or {}).get('chain')}")


def server_env(extra=None) -> dict:
    env = dict(os.environ)
    env["PYTHONPATH"] = f"{REPO / 'src'}:{REPO / 'ui' / 'src'}"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONUNBUFFERED"] = "1"
    env.pop("PYTHONSAFEPATH", None)
    if extra:
        env.update(extra)
    return env


def start_server(log, *, policy=None, args=(), cwd=None, env=None, port="0", wait=True, timeout=25.0,
                 no_open=True, log_flag=True) -> Server:
    cmd = [sys.executable, "-m", "mcpwarden_ui"]
    if log_flag and log is not None:
        cmd += ["--log", str(log)]
    cmd += ["--port", str(port)]
    if no_open:
        cmd.append("--no-open")
    if policy is not None:
        cmd += ["--policy", str(policy)]
    cmd += list(args)
    proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            env=server_env(env), cwd=str(cwd) if cwd else None)
    srv = Server(proc, cmd)
    if wait and not srv.wait_ready(timeout):
        rc = srv.stop(timeout=2)
        raise AssertionError(f"server did not print its URL (rc={rc}); cmd={cmd}\nstdout={srv.stdout_text!r}\n"
                             f"stderr={srv.stderr_text!r}")
    return srv


def run_cli(args, *, cwd=None, env=None, timeout=20.0):
    cmd = [sys.executable, "-m", "mcpwarden_ui", *args]
    return subprocess.run(cmd, capture_output=True, timeout=timeout, env=server_env(env), cwd=str(cwd) if cwd else None,
                          stdin=subprocess.DEVNULL)


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p
