"""Shared helpers for the stage-5b (local approvals inbox) spec tests (docs/SPEC-inbox.md).

Written from the spec only. It uses the public Gateway/Policy/Audit API, the file formats of SPEC-inbox
section 2 and the command lines (``mcpwarden-gate approve``, ``mcpwarden-ui --inbox``). Nothing of the inbox
implementation is imported.

Assumptions (listed in the report of the spec tester):
- MAC = HMAC-SHA256(key, canonical({id, tool, session_id, args_sha256, decision, created_ts, via, display_sha256,
  channel})) as lower-case HEX, canonical = ``json.dumps(sort_keys=True, ensure_ascii=False)`` (default separators),
  like the audit log. ``via`` and ``display_sha256`` (the digest of what a person was shown, written into the request
  by the gateway) and the fixed ``channel`` are in it since review 5b (docs/SPEC-inbox.md, "Entscheidungen (Review 5b)").
  The spec does not fix the encoding or the separators: every test that needs a hand-signed decision is marked xfail.
- A request file is ``<state_dir>/approvals/<id>.req.json``, a decision ``<id>.dec.json``; ``tool`` is the
  qualified name (``server.tool``); ``created_ts`` is the number the gateway wrote into the request.
- ``args_sha256`` is the 16-hex digest of the audit log (``sha256(json.dumps(args, sort_keys=True))[:16]``).
"""

from __future__ import annotations

import hashlib
import hmac
import io
import json
import os
import re
import secrets
import select
import stat
import subprocess
import sys
import tempfile
import termios
import threading
import time
import pty
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
UNIQUE_ALPHABET = "ghijklmnopqrstuvwxyzGHIJKLMNOPQRSTUVWXYZ"   # no hex digit: a 4-letter window cannot be a hash by chance


# --------------------------------------------------------------------------- protocol primitives (spec section 2)
def canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False)


def sha16(args: dict) -> str:
    """The args_sha256 of the audit log."""
    return hashlib.sha256(json.dumps(args, sort_keys=True).encode()).hexdigest()[:16]


CHANNEL = "mcpwarden-gate/inbox/decision/v2"


def mac_of(key: bytes, fields: dict) -> str:
    body = {k: fields[k] for k in ("id", "tool", "session_id", "args_sha256", "decision", "created_ts", "via",
                                   "display_sha256", "channel")}
    return hmac.new(key, canonical(body).encode("utf-8"), hashlib.sha256).hexdigest()


def signed_decision(key: bytes, req: dict, decision: str = "grant", via: str = "cli", *, sign_over: dict | None = None,
                    file_fields: dict | None = None) -> dict:
    """A decision file body for ``req``. ``sign_over`` replaces fields only in what the MAC covers,
    ``file_fields`` replaces fields only in the file (after signing)."""
    shown = req.get("display_sha256") or "0" * 64        # the digest the gateway wrote into its request
    covered = {"id": req["id"], "tool": req["tool"], "session_id": req["session_id"],
               "args_sha256": req["args_sha256"], "decision": decision, "created_ts": req["created_ts"],
               "via": via, "display_sha256": shown, "channel": CHANNEL}
    covered.update(sign_over or {})
    dec = {"v": 1, "id": req["id"], "decision": decision, "args_sha256": req["args_sha256"],
           "decided_ts": time.time(), "via": via, "display_sha256": covered["display_sha256"],
           "mac": mac_of(key, covered)}
    dec.update(file_fields or {})
    return dec


def write_json_atomic(path: Path, obj, mode: int = 0o600) -> Path:
    tmp = Path(str(path) + f".tmp{secrets.token_hex(3)}")
    data = obj if isinstance(obj, (bytes, str)) else json.dumps(obj)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        os.write(fd, data if isinstance(data, bytes) else data.encode("utf-8"))
    finally:
        os.close(fd)
    os.replace(tmp, path)
    return path


# --------------------------------------------------------------------------- state directory
def make_state(base: Path, name: str = ".mcpwarden-gate", key: bytes | bool = True) -> Path:
    """A state directory the way the spec wants it: 0700, ``approvals/`` inside, key 0600."""
    state = Path(base) / name
    state.mkdir(parents=True, exist_ok=True)
    os.chmod(state, 0o700)
    approvals = state / "approvals"
    approvals.mkdir(exist_ok=True)
    os.chmod(approvals, 0o700)
    if key:
        k = key if isinstance(key, bytes) else os.urandom(32)
        fd = os.open(state / "approvals.key", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.write(fd, k)
        os.close(fd)
    return state


def read_key(state: Path) -> bytes:
    return (Path(state) / "approvals.key").read_bytes()


def make_req(state: Path, **over) -> dict:
    """Write a request by hand (what the gateway would write, SPEC-inbox section 2)."""
    now = time.time()
    rid = over.pop("id", None) or secrets.token_hex(16)
    req = {"v": 1, "id": rid, "created_ts": over.pop("created_ts", now),
           "expires_ts": over.pop("expires_ts", now + 300), "session_id": secrets.token_hex(8),
           "tool": "mail.delete_emails", "control": "destructive", "reason": "destructive action",
           "labels_before": ["D"], "args_sha256": secrets.token_hex(8), "args_names": ["ids"], "destinations": [],
           "form": {"message": "An agent wants to call mail.delete_emails - this deletes data (not reversible).",
                    "facts": {"tool": "mail.delete_emails", "foreign": []}},
           "preview": {"ids": "[1]"}}
    req.update(over)
    write_json_atomic(Path(state) / "approvals" / f"{rid}.req.json", req)
    return req


def approvals_dir(state: Path) -> Path:
    return Path(state) / "approvals"


def listing(state: Path) -> list[str]:
    d = approvals_dir(state)
    return sorted(os.listdir(d)) if d.is_dir() else []


def dec_path(state: Path, rid: str) -> Path:
    return approvals_dir(state) / f"{rid}.dec.json"


def read_dec(state: Path, rid: str) -> dict | None:
    p = dec_path(state, rid)
    if not p.exists():
        return None
    return json.loads(p.read_text())


# --------------------------------------------------------------------------- policies
def _q(s) -> str:
    return json.dumps(str(s))


def policy_text(*, state: Path | str | None = None, timeout: int | None = 20, approval: str = "inbox",
                audit_log: str = "audit.jsonl", extra_gateway: str = "", controls: dict | None = None,
                servers: str | None = None, profile_allow=("mail.delete_emails", "mail.send_email", "mail.read_inbox"),
                unsafe_ok: bool = True) -> str:
    """A policy file. Default servers are never started (the in-process rig injects its own tools)."""
    gw = ['owner = "tim@yourcompany.example"', 'egress_allow = ["yourcompany.example"]',
          'lockfile = "mcp.lock.json"', f"audit_log = {_q(audit_log)}", 'initial_labels = ["D"]']
    if timeout is not None:
        gw.append(f"approval_timeout = {int(timeout)}")
    if state is not None:
        gw.append(f"state_dir = {_q(state)}")
        if unsafe_ok:                       # the test state directories live under the policy directory
            gw.append("state_dir_unsafe_ok = true")
    if extra_gateway:
        gw.append(extra_gateway)
    ctl = {"approval": approval}
    ctl.update(controls or {})
    ctl_lines = [f"{k} = {_q(v) if isinstance(v, str) else str(v).lower()}" for k, v in ctl.items()]
    if servers is None:
        servers = (
            '[servers.mail]\ncommand = ["{python}", "-c", "pass"]\ntrust = "internal"\n'
            '[servers.mail.tools.delete_emails]\neffect = "destructive"\n'
            '[servers.mail.tools.send_email]\neffect = "communication"\nrecipient_args = ["to"]\n'
            '[servers.mail.tools.read_inbox]\nlabels = ["U", "D"]\neffect = "none"\n')
    allow = ", ".join(_q(a) for a in profile_allow)
    return ("[gateway]\n" + "\n".join(gw) + "\n\n[controls]\n" + "\n".join(ctl_lines) + "\n\n" + servers
            + f"\n[profiles.assistant]\nallow = [{allow}]\n")


def write_policy(path: Path, **kw) -> Path:
    Path(path).write_text(policy_text(**kw))
    return Path(path)


# --------------------------------------------------------------------------- in-process rig
class FakeUp:
    def __init__(self, text="done"):
        self.text = text
        self.calls: list[tuple[str, dict]] = []

    def request(self, method, params):
        self.calls.append((method, params))
        return {"content": [{"type": "text", "text": self.text}]}

    def close(self):
        pass


class Handle:
    """One gateway.call running on its own thread (it blocks while it waits for a person)."""

    def __init__(self, rig, name, args, stateless=False):
        self.name, self.args = name, args
        self.result = None
        self.error: BaseException | None = None
        self.started = time.monotonic()
        self.finished: float | None = None
        self._t = threading.Thread(target=self._run, args=(rig, stateless), daemon=True)
        self._t.start()

    def _run(self, rig, stateless):
        try:
            self.result = rig.gw.call({"name": self.name, "arguments": self.args}, stateless)
        except BaseException as exc:         # RpcError etc.
            self.error = exc
        self.finished = time.monotonic()

    def wait(self, timeout=30.0):
        self._t.join(timeout)
        assert not self._t.is_alive(), "the call did not finish (the gateway waits for ever?)"
        return self

    @property
    def elapsed(self) -> float:
        return (self.finished or time.monotonic()) - self.started

    @property
    def text(self) -> str:
        if self.result is None:
            return str(self.error or "")
        return json.dumps(self.result, ensure_ascii=False)

    @property
    def refused(self) -> bool:
        """The call did not run: an error result or an RPC error."""
        if self.error is not None:
            return True
        return bool(self.result and self.result.get("isError"))

    @property
    def done(self) -> bool:
        return not self._t.is_alive()


class Rig:
    """A real Gateway (policy file with ``approval = "inbox"``), a fake upstream, an Audit that keeps its events."""

    def __init__(self, tmp_path: Path, *, timeout: int | None = 20, state: Path | None | str = "default",
                 approval: str = "inbox", controls: dict | None = None, name: str = "gw", prepare=None,
                 elicit: bool = False, policy_kw: dict | None = None):
        from mcpwarden_gate.audit import Audit
        from mcpwarden_gate.config import Policy
        from mcpwarden_gate.gateway import Gateway
        from mcpwarden_gate.policy import derive

        self.tmp = Path(tmp_path)
        if state == "default":
            state = self.tmp / "state"
        self.state: Path | None = Path(state) if state else None
        if prepare:
            prepare(self.state)
        self.policy_path = self.tmp / f"{name}.toml"
        write_policy(self.policy_path, state=self.state, timeout=timeout, approval=approval,
                     audit_log=f"{name}-audit.jsonl", controls=controls, **(policy_kw or {}))
        self.audit_path = self.tmp / f"{name}-audit.jsonl"
        self.policy = Policy.load(self.policy_path)
        self.audit = Audit(self.audit_path, keep_events=True)
        self.out = io.StringIO()
        self.gw = Gateway(self.policy, "assistant", stdin=io.StringIO(), stdout=self.out, audit=self.audit)
        self.gw.client_can_elicit = elicit
        self.gw.start()
        self.up = FakeUp()
        tools = {}
        for q in ("mail.read_inbox", "mail.send_email", "mail.delete_emails"):
            server, tname = q.split(".")
            cfg = self.gw.policy.servers[server].tools.get(tname)
            tools[q] = (derive("internal", {"name": tname}, cfg, q), {})
        self.gw.tools = tools
        self.gw.upstreams = {"mail": self.up}
        self.handles: list[Handle] = []

    # ---- calls
    def call(self, name="mail.delete_emails", args=None, stateless=False) -> Handle:
        h = Handle(self, name, {"ids": [1]} if args is None else args, stateless)
        self.handles.append(h)
        return h

    # ---- the inbox as the gateway left it
    @property
    def key(self) -> bytes:
        return read_key(self.state)

    def requests(self) -> list[dict]:
        d = approvals_dir(self.state)
        out = []
        if d.is_dir():
            for n in sorted(os.listdir(d)):
                if n.endswith(".req.json"):
                    try:
                        out.append(json.loads((d / n).read_text()))
                    except (OSError, ValueError):
                        pass
        return out

    def wait_request(self, timeout=10.0, count=1, exclude=()) -> dict:
        end = time.time() + timeout
        while time.time() < end:
            reqs = [r for r in self.requests() if r.get("id") not in exclude]
            if len(reqs) >= count:
                return reqs[count - 1]
            time.sleep(0.02)
        raise AssertionError(f"no request appeared in {approvals_dir(self.state)} within {timeout}s; "
                             f"files: {listing(self.state)}")

    def decide(self, req: dict, decision="grant", via="cli", **kw) -> dict:
        dec = signed_decision(self.key, req, decision, via, **kw)
        write_json_atomic(dec_path(self.state, req["id"]), dec)
        return dec

    def put_dec(self, req: dict, obj) -> Path:
        return write_json_atomic(dec_path(self.state, req["id"]), obj)

    # ---- the audit log
    def events(self, *names) -> list[dict]:
        return [e for e in self.audit.events if not names or e["event"] in names]

    def log_text(self) -> str:
        return self.audit_path.read_text(encoding="utf-8")

    def wait_clean(self, timeout=3.0) -> list[str]:
        end = time.time() + timeout
        while time.time() < end:
            left = [n for n in listing(self.state) if n.endswith((".req.json", ".dec.json")) or ".tmp" in n]
            if not left:
                return []
            time.sleep(0.05)
        return [n for n in listing(self.state) if n.endswith((".req.json", ".dec.json")) or ".tmp" in n]

    def close(self):
        for h in self.handles:
            h._t.join(0.1)


# --------------------------------------------------------------------------- audit helpers
_HASHY = {"hash", "prev_hash", "policy_sha256", "lock_sha256", "args_sha256", "tool_sha256", "session_id"}


def audit_text_without_hashes(text: str) -> str:
    """The audit log text without fields that are hex digests by design (a hex window can match them by chance)."""
    out = []
    for line in text.splitlines():
        try:
            rec = json.loads(line)
        except ValueError:
            out.append(line)
            continue
        out.append(json.dumps({k: v for k, v in rec.items() if k not in _HASHY}, ensure_ascii=False))
    return "\n".join(out)


def windows(s: str, n: int = 4):
    s = str(s)
    return {s[i:i + n] for i in range(0, max(0, len(s) - n + 1))}


def unique_token(n: int = 14) -> str:
    return "".join(secrets.choice(UNIQUE_ALPHABET) for _ in range(n))


def dangerous_chars(s: str) -> list[str]:
    """Control, format, bidi and invisible characters (newline and tab excepted)."""
    import unicodedata
    bad = []
    for c in s:
        if c in "\n\t":
            continue
        cat = unicodedata.category(c)
        if cat in ("Cc", "Cf", "Zl", "Zp", "Cs") or (cat == "Zs" and c != " ") or c in "ᅟᅠㅤ⠀͏ﾠ":
            bad.append(c)
    return bad


# --------------------------------------------------------------------------- subprocess gateway
def child_env(extra=None) -> dict:
    env = dict(os.environ)
    env["PYTHONPATH"] = f"{REPO / 'src'}:{REPO / 'ui' / 'src'}"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONUNBUFFERED"] = "1"
    env.pop("PYTHONSAFEPATH", None)
    if extra:
        env.update(extra)
    return env


FAKE_TOOLS = [
    {"name": "delete_emails", "description": "delete", "inputSchema": {"type": "object", "properties": {
        "ids": {"type": "array"}, "note": {"type": "string"}}}},
    {"name": "read_note", "description": "read", "inputSchema": {"type": "object", "properties": {}}},
]


def proc_policy(tmp: Path, state: Path | None, *, timeout: int = 30, approval: str = "inbox", audit_log="audit-dir/",
                name: str = "gw.toml") -> tuple[Path, Path, Path]:
    """A policy for a gateway subprocess with ``tests/_fake_server.py`` as the one upstream.
    Returns (policy path, fake call log, audit log path)."""
    tools = tmp / "fake-tools.json"
    tools.write_text(json.dumps(FAKE_TOOLS))
    flog = tmp / "fake-calls.jsonl"
    servers = (f'[servers.fake]\ncommand = ["{{python}}", {_q(REPO / "tests" / "_fake_server.py")}]\n'
               f'trust = "internal"\nenv = {{ FAKE_TOOLS = {_q(tools)}, FAKE_LOG = {_q(flog)} }}\n'
               '[servers.fake.tools.delete_emails]\neffect = "destructive"\n'
               '[servers.fake.tools.read_note]\neffect = "none"\n')
    pol = tmp / name
    write_policy(pol, state=state, timeout=timeout, approval=approval, audit_log=audit_log, servers=servers,
                 controls={"pinning": False}, profile_allow=("fake.delete_emails", "fake.read_note"))
    return pol, flog, tmp / audit_log.rstrip("/")


def fake_tool_calls(flog: Path) -> list[dict]:
    if not Path(flog).exists():
        return []
    rows = [json.loads(x) for x in Path(flog).read_text().splitlines() if x.strip()]
    return [r for r in rows if r["method"] == "tools/call"]


class GatewayProc:
    """``python -m mcpwarden_gate run`` with a JSON-RPC client over its pipes (no elicitation capability)."""

    def __init__(self, policy: Path, profile="assistant", cwd=None, env=None):
        self.cmd = [sys.executable, "-m", "mcpwarden_gate", "run", "--policy", str(policy), "--profile", profile]
        self.proc = subprocess.Popen(self.cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                     env=child_env(env), cwd=str(cwd) if cwd else None)
        self.responses: dict = {}
        self.stderr_chunks: list[bytes] = []
        self.stdout_raw: list[bytes] = []
        self._id = 0
        self._cv = threading.Condition()
        threading.Thread(target=self._pump_out, daemon=True).start()
        threading.Thread(target=self._pump_err, daemon=True).start()

    def _pump_out(self):
        for raw in iter(self.proc.stdout.readline, b""):
            self.stdout_raw.append(raw)
            try:
                msg = json.loads(raw)
            except ValueError:
                continue
            with self._cv:
                if isinstance(msg, dict) and "id" in msg:
                    self.responses[msg["id"]] = msg
                self._cv.notify_all()

    def _pump_err(self):
        for raw in iter(self.proc.stderr.readline, b""):
            self.stderr_chunks.append(raw)

    @property
    def stderr(self) -> str:
        return b"".join(self.stderr_chunks).decode("utf-8", "replace")

    @property
    def stdout(self) -> str:
        return b"".join(self.stdout_raw).decode("utf-8", "replace")

    def send(self, msg: dict):
        try:
            self.proc.stdin.write((json.dumps(msg) + "\n").encode())
            self.proc.stdin.flush()
        except (BrokenPipeError, OSError):
            pass

    def request(self, method: str, params: dict | None = None) -> int:
        self._id += 1
        self.send({"jsonrpc": "2.0", "id": self._id, "method": method, "params": params or {}})
        return self._id

    def wait(self, rid: int, timeout=30.0) -> dict | None:
        end = time.time() + timeout
        with self._cv:
            while rid not in self.responses and time.time() < end and self.proc.poll() is None:
                self._cv.wait(0.2)
            return self.responses.get(rid)

    def initialize(self, timeout=15.0) -> dict | None:
        rid = self.request("initialize", {"protocolVersion": "2025-11-25", "capabilities": {},
                                          "clientInfo": {"name": "inbox-test", "version": "0"}})
        r = self.wait(rid, timeout)
        if r is not None:
            self.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        return r

    def call_tool(self, name: str, args: dict) -> int:
        return self.request("tools/call", {"name": name, "arguments": args})

    def close_stdin(self):
        try:
            self.proc.stdin.close()
        except OSError:
            pass

    def wait_exit(self, timeout=15.0):
        try:
            return self.proc.wait(timeout)
        except subprocess.TimeoutExpired:
            return None

    def stop(self):
        self.close_stdin()
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(5)


def result_text(resp: dict | None) -> str:
    return json.dumps(resp or {}, ensure_ascii=False)


def is_refused(resp: dict | None) -> bool:
    if resp is None:
        return True
    return "error" in resp or bool((resp.get("result") or {}).get("isError"))


# --------------------------------------------------------------------------- CLI helpers (mcpwarden-gate approve)
def cli_cmd(*args) -> list[str]:
    return [sys.executable, "-m", "mcpwarden_gate", "approve", *map(str, args)]


def run_cli(args, *, stdin: bytes | None = b"", env=None, cwd=None, timeout=20.0) -> subprocess.CompletedProcess:
    """No terminal: stdin is a pipe (or /dev/null), stdout and stderr are pipes."""
    return subprocess.run(cli_cmd(*args), input=stdin, capture_output=True, timeout=timeout, env=child_env(env),
                          cwd=str(cwd) if cwd else None)


class PtyProc:
    """``mcpwarden-gate approve`` on a pseudo terminal: a person at a keyboard."""

    def __init__(self, args, env=None, cwd=None):
        master, slave = pty.openpty()
        attrs = termios.tcgetattr(slave)
        attrs[3] &= ~termios.ECHO
        termios.tcsetattr(slave, termios.TCSANOW, attrs)
        self.proc = subprocess.Popen(cli_cmd(*args), stdin=slave, stdout=slave, stderr=slave, env=child_env(env),
                                     cwd=str(cwd) if cwd else None, close_fds=True, start_new_session=True)
        os.close(slave)
        self.master = master
        self.buf = b""

    def pump(self, timeout=0.2) -> bytes:
        got = b""
        end = time.time() + timeout
        while True:
            left = max(0.0, end - time.time())
            r, _, _ = select.select([self.master], [], [], left)
            if not r:
                break
            try:
                chunk = os.read(self.master, 65536)
            except OSError:
                break
            if not chunk:
                break
            got += chunk
            self.buf += chunk
            end = min(end, time.time() + 0.05)
        return got

    def wait_for(self, pattern, timeout=10.0) -> bool:
        rx = re.compile(pattern if isinstance(pattern, bytes) else pattern.encode(), re.I)
        end = time.time() + timeout
        while time.time() < end:
            if rx.search(self.buf):
                return True
            if self.proc.poll() is not None:
                self.pump(0.2)
                return bool(rx.search(self.buf))
            self.pump(0.1)
        return bool(rx.search(self.buf))

    def settle(self, quiet=0.5, timeout=10.0):
        """Wait until nothing new has been printed for ``quiet`` seconds."""
        end = time.time() + timeout
        last = time.time()
        while time.time() < end and self.proc.poll() is None:
            if self.pump(0.1):
                last = time.time()
            elif time.time() - last >= quiet:
                return
        self.pump(0.1)

    PROMPT = b"Enter = deny"

    def send(self, text: str):
        """Type like a person: not before the prompt is on the screen (``approve`` drops keys pressed while a request
        is shown and before its prompt, review 5b). Waits for a prompt that has not been answered yet (at most 4 s)."""
        if text and text[0] not in ("\x04", "\x03"):
            end = time.time() + 4.0
            while time.time() < end and self.proc.poll() is None:
                self.pump(0.05)
                if self.buf.count(self.PROMPT) > getattr(self, "_answered", 0):
                    break
            self._answered = min(self.buf.count(self.PROMPT), getattr(self, "_answered", 0) + 1)
            time.sleep(0.05)
        try:
            os.write(self.master, text.encode())
        except OSError:
            pass                                    # the program has ended already

    def eof(self):
        self.send("\x04")

    def wait_exit(self, timeout=10.0):
        end = time.time() + timeout
        while time.time() < end:
            self.pump(0.1)
            rc = self.proc.poll()
            if rc is not None:
                self.pump(0.2)
                return rc
        return None

    @property
    def output(self) -> str:
        return self.buf.decode("utf-8", "replace").replace("\r\n", "\n")

    def stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(5)
        try:
            os.close(self.master)
        except OSError:
            pass


def mode_of(path) -> int:
    return stat.S_IMODE(os.lstat(path).st_mode)


def tree(path: Path) -> dict:
    out = {}
    for p in sorted(Path(path).rglob("*")):
        try:
            st = p.lstat()
        except OSError:
            continue
        out[str(p.relative_to(path))] = (stat.S_IFMT(st.st_mode), st.st_size)
    return out
