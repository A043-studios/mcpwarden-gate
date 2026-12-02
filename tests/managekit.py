"""Shared helpers of the stage M2a acceptance tests (docs/SPEC-manage.md, version 4, sections 10.3 and 11).

Written from the spec only (blind spec tester, AGENTS.md): nothing here reads the builder's code. The module
itself imports nothing of ``mcpwarden_gate.manage*`` at import time (the test modules do, so that a missing
module shows up as a red collection error there). Everything the kit assumes about formats comes from the spec:

- proposal file ``proposals/<id>.prop.json`` and its MAC (4.1), log line format, chain and MAC (5);
- ``canonical`` = ``json.dumps(obj, ensure_ascii=True, sort_keys=True, separators=(",", ":"))`` (4.2);
- hooks ``HOOKS`` (4.4, 10.3).

Assumptions the spec leaves open are listed in ``docs/m2a-test-fragen.md``.
"""

from __future__ import annotations

import base64
import contextlib
import copy
import hashlib
import hmac
import io
import json
import os
import pty
import select
import shutil
import stat
import subprocess
import sys
import threading
import time
try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib  # type: ignore[no-redef]
from dataclasses import dataclass, field
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
PY = sys.executable
CRASH_EXIT = 87            # the exit code of a hook that ends the process (``os._exit``), distinct from a traceback (1)

DAY = 86400.0


# ----------------------------------------------------------------------------------------------------- basics
def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical(obj) -> bytes:
    """Spec 4.2: identical to this ``json.dumps`` call (the production ``manage.canonical`` is tested against it)."""
    return json.dumps(obj, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("utf-8")


class Clock:
    """The ``clock=`` of the library: wall clock seconds, set by the test. Starts at the real time so that file
    modification times (real) and ``clock()`` are comparable (temp files older than 10 minutes, 4.4)."""

    def __init__(self, t: float | None = None):
        self.t = time.time() if t is None else t

    def __call__(self) -> float:
        return self.t

    def advance(self, dt: float) -> None:
        self.t += dt


@pytest.fixture(autouse=True)
def hooks_clean():
    """HOOKS is a module dictionary, empty in production; every test leaves it empty (10.3)."""
    yield
    mod = sys.modules.get("mcpwarden_gate.manage")
    if mod is not None and hasattr(mod, "HOOKS"):
        mod.HOOKS.clear()


# ----------------------------------------------------------------------------------------------------- policies
def base_text(gateway_extra: str = "", *, state_dir: bool = True, approval: str = "elicit", servers_extra: str = "",
              profiles_extra: str = "") -> str:
    """The policy most tests start from: servers x (internal) and y (third party), profiles p1, p2, one egress entry."""
    gw = ('[gateway]\nowner = "o@example.org"\negress_allow = ["a.example"]\nlockfile = "mcp.lock.json"\n'
          'audit_log = "audit.jsonl"\n')
    if state_dir:
        gw += 'state_dir = "state"\n'
    gw += gateway_extra
    return (f"# manage test policy\n{gw}\n[controls]\napproval = \"{approval}\"\n\n"
            '[servers.x]\ncommand = ["true"]\ntrust = "internal"\n\n'
            '[servers.y]\ncommand = ["true"]\ntrust = "third_party"\n' + servers_extra + "\n"
            '[profiles.p1]\nallow = ["x.a", "y.b"]\n\n[profiles.p2]\nallow = ["x.a"]\n' + profiles_extra)


BASE = base_text()

LOCK_TOOLS = {"x": ["a", "b", "c", "d"], "y": ["b", "e"]}


def lock_bytes(tools: dict[str, list[str]] | None = None) -> bytes:
    tools = LOCK_TOOLS if tools is None else tools
    doc = {"version": 1, "servers": {s: {"command": "sha256:" + "0" * 64,
                                         "tools": {t: "sha256:" + "1" * 64 for t in ts}} for s, ts in tools.items()}}
    return (json.dumps(doc, indent=2) + "\n").encode()


@dataclass
class Env:
    tmp: Path
    pol_dir: Path
    policy: Path
    manage_dir: Path
    cwd: Path
    clock: Clock
    err: io.StringIO = field(default_factory=io.StringIO)

    @property
    def text(self) -> str:
        return self.policy.read_bytes().decode("utf-8")

    def write_policy(self, data: bytes | str) -> None:
        raw = data.encode("utf-8") if isinstance(data, str) else data
        self.policy.write_bytes(raw)

    @property
    def sha(self) -> str:
        return sha(self.policy.read_bytes())

    def log_path(self) -> Path:
        return self.manage_dir / "manage-log.jsonl"


def make_env(tmp_path: Path, monkeypatch, text: str | bytes = BASE, *, lock: bytes | None = None,
             name: str = "gateway.toml", chdir: bool = True) -> Env:
    """Directories: ``pol/`` (policy, lock, audit log), ``mg/`` (manage_dir, 0700), ``cwd/`` (working directory).
    They are siblings, so that none lies in or above another (1.2 Punkt 2)."""
    tmp = tmp_path.resolve()
    pol, mg, cwd = tmp / "pol", tmp / "mg", tmp / "cwd"
    for d in (pol, cwd):
        d.mkdir()
    mg.mkdir(mode=0o700)
    os.chmod(mg, 0o700)
    policy = pol / name
    policy.write_bytes(text.encode("utf-8") if isinstance(text, str) else text)
    os.chmod(policy, 0o644)
    (pol / "mcp.lock.json").write_bytes(lock if lock is not None else lock_bytes())
    if chdir:
        monkeypatch.chdir(cwd)
    return Env(tmp=tmp, pol_dir=pol, policy=policy, manage_dir=mg, cwd=cwd, clock=Clock())


def open_mgr(env: Env, **kw):
    from mcpwarden_gate import manage
    kw.setdefault("clock", env.clock)
    kw.setdefault("stderr", env.err)
    return manage.open_manage(env.policy, manage_dir=env.manage_dir, **kw)


def propose(mgr, ops):
    return mgr.propose(mgr.policy_sha256, ops)


def do(mgr, ops):
    """Propose and apply in one go (the display hash the client would send)."""
    p = propose(mgr, ops)
    return p, mgr.apply(p.id, p.display_sha256)


def add_egress(d):
    return {"op": "add_egress", "domain": d}


def remove_egress(d):
    return {"op": "remove_egress", "domain": d}


def allow_tool(p, t):
    return {"op": "allow_tool", "profile": p, "tool": t}


def disallow_tool(p, t):
    return {"op": "disallow_tool", "profile": p, "tool": t}


def remove_server(s):
    return {"op": "remove_server", "server": s}


def domains(n: int, prefix: str = "d") -> list[str]:
    return [f"{prefix}{i:03d}.example" for i in range(n)]


def expect_error(callable_, code: str, reason: str | None = None):
    """Run ``callable_`` and require ``ManageError(code, reason)``; return the exception."""
    from mcpwarden_gate import manage
    with pytest.raises(manage.ManageError) as ei:
        callable_()
    assert ei.value.code == code, f"expected {code}, got {ei.value.code} ({ei.value.reason})"
    if reason is not None:
        assert ei.value.reason == reason, f"expected reason {reason}, got {ei.value.reason}"
    return ei.value


# ----------------------------------------------------------------------------------------------------- reference model
def ref_model(old: dict, ops: list[dict]) -> dict:
    """The semantics of the five M2a operations on raw TOML data, written from the spec (2.1, 2.3 Nr. 7, 3.2) and
    independent of the production model. Used by the fuzz test and by the property tests."""
    raw = copy.deepcopy(old)
    for op in ops:
        k = op["op"]
        if k == "add_egress":
            gw = raw.setdefault("gateway", {})
            gw.setdefault("egress_allow", []).append(op["domain"])
        elif k == "remove_egress":
            gw = raw.get("gateway", {})
            if "egress_allow" in gw:
                gw["egress_allow"] = [e for e in gw["egress_allow"] if e.lower() != op["domain"].lower()]
        elif k == "allow_tool":
            prof = raw["profiles"][op["profile"]]
            prof.setdefault("allow", []).append(op["tool"])
        elif k == "disallow_tool":
            prof = raw["profiles"][op["profile"]]
            if "allow" in prof:
                prof["allow"] = [t for t in prof["allow"] if t != op["tool"]]
        elif k == "remove_server":
            s = op["server"]
            raw.get("servers", {}).pop(s, None)
            for prof in raw.get("profiles", {}).values():
                for key in ("allow", "allow_resources", "allow_prompts"):
                    if key in prof:
                        prof[key] = [e for e in prof[key] if not e.startswith(s + ".")]
        else:                                                      # pragma: no cover - the kit knows five operations
            raise AssertionError(k)
    return raw


def changed_paths(old, new, prefix=()) -> set[tuple]:
    """The raw paths (tuples) at which two TOML documents differ; descends dicts, compares lists as a whole."""
    out: set[tuple] = set()
    if isinstance(old, dict) and isinstance(new, dict):
        for k in set(old) | set(new):
            if k not in old or k not in new:
                out.add(prefix + (k,))
            else:
                out |= changed_paths(old[k], new[k], prefix + (k,))
    elif old != new:
        out.add(prefix)
    return out


# ----------------------------------------------------------------------------------------------------- the log
def log_lines(env_or_dir) -> list[dict]:
    """The complete lines of ``manage-log.jsonl`` (a torn last line without ``\\n`` is not a line)."""
    d = env_or_dir.manage_dir if isinstance(env_or_dir, Env) else Path(env_or_dir)
    p = d / "manage-log.jsonl"
    if not p.exists():
        return []
    raw = p.read_bytes()
    parts = raw.split(b"\n")
    complete = parts[:-1]
    return [json.loads(x) for x in complete if x]


def events(env, name: str) -> list[dict]:
    return [ln for ln in log_lines(env) if ln.get("event") == name]


def genesis() -> str:
    return sha(b"mcpwarden-manage-v1")


def chain_check(env_or_dir, *, key: bytes | None = None) -> tuple[bool, str]:
    """An independent verifier of the chain and the MACs of 5 (hex digests assumed): returns (valid, reason)."""
    d = env_or_dir.manage_dir if isinstance(env_or_dir, Env) else Path(env_or_dir)
    key = (d / "manage.key").read_bytes() if key is None else key
    prev = genesis()
    for i, ln in enumerate(log_lines(d)):
        if ln.get("prev") != prev:
            return False, f"bad_prev at line {i}"
        body = {k: v for k, v in ln.items() if k != "mac"}
        want = hmac.new(key, canonical(body), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(want, str(ln.get("mac"))):
            return False, f"bad_mac at line {i}"
        prev = sha(canonical(ln))
    return True, "ok"


def read_key(env) -> bytes:
    return (env.manage_dir / "manage.key").read_bytes()


def backups(env) -> list[Path]:
    d = env.manage_dir / "backups"
    return sorted(d.iterdir()) if d.exists() else []


def proposal_files(env) -> list[Path]:
    d = env.manage_dir / "proposals"
    return sorted(p for p in d.glob("*.prop.json")) if d.exists() else []


def used_files(env) -> list[Path]:
    d = env.manage_dir / "proposals" / "used"
    return sorted(d.glob("*.prop.json")) if d.exists() else []


def mode_of(p: Path) -> int:
    return stat.S_IMODE(p.stat().st_mode)


# ----------------------------------------------------------------------------------------------------- forging proposals
def read_proposal_file(env, pid: str) -> dict:
    return json.loads((env.manage_dir / "proposals" / f"{pid}.prop.json").read_bytes())


def mac_fields(doc: dict) -> dict:
    keys = ("v", "id", "created_ts", "expires_ts", "confirm", "policy_path_sha256", "base_sha256", "new_sha256", "ops",
            "notes_sha256")
    body = {k: doc[k] for k in keys}
    body["channel"] = "mcpwarden-gate/manage/proposal/v1"
    return body


def proposal_mac(doc: dict, key: bytes) -> str:
    return hmac.new(key, canonical(mac_fields(doc)), hashlib.sha256).hexdigest()


def write_proposal_file(env, doc: dict, *, resign: bool = True, key: bytes | None = None, name: str | None = None) -> None:
    doc = dict(doc)
    if resign:
        doc["mac"] = proposal_mac(doc, read_key(env) if key is None else key)
    path = env.manage_dir / "proposals" / f"{name or doc['id']}.prop.json"
    path.write_bytes(json.dumps(doc).encode("utf-8"))
    os.chmod(path, 0o600)


def new_text_of(env, pid: str) -> bytes:
    return base64.b64decode(read_proposal_file(env, pid)["new_text_b64"])


# ----------------------------------------------------------------------------------------------------- subprocesses
CHILD_APPLY = r"""
import json, os, site, sys
cfg = json.loads(sys.argv[1])
sys.path.insert(0, cfg["src"])
_usp = site.getusersitepackages() if hasattr(site, "getusersitepackages") else []
for _p in ([_usp] if isinstance(_usp, str) else _usp):
    if _p not in sys.path:
        sys.path.append(_p)
from mcpwarden_gate import manage
t = cfg["t"]
mgr = manage.open_manage(cfg["policy"], manage_dir=cfg["manage_dir"], clock=lambda: t, stderr=sys.stderr)
CRASH = cfg["crash_code"]
def die():
    os._exit(CRASH)
if cfg.get("hook") == "write":
    real = os.write
    def w(fd, data):
        try:
            ev = json.loads(data.decode("utf-8")).get("event")
        except Exception:
            ev = None
        if ev == cfg["event"]:
            real(fd, data[: max(1, len(data) // 2)])
            os._exit(CRASH)
        return real(fd, data)
    manage.HOOKS["write"] = w
elif cfg.get("hook"):
    manage.HOOKS[cfg["hook"]] = die
if cfg.get("signal_hook"):
    import signal
    def sig():
        os.kill(os.getpid(), getattr(signal, cfg["signal_hook"]))
    manage.HOOKS[cfg["signal_at"]] = sig
r = mgr.apply(cfg["id"], cfg["display"])
print("APPLIED", r.new_sha256, r.log)
"""


def child_apply(env: Env, proposal, *, hook: str | None = None, event: str | None = None, t: float | None = None,
                signal_name: str | None = None, signal_at: str | None = None, timeout: float = 60):
    """Run ``Manager.apply`` in a fresh interpreter (``python -I``) whose hook ends the process with ``os._exit``."""
    cfg = {"src": str(SRC), "policy": str(env.policy), "manage_dir": str(env.manage_dir), "t": env.clock.t if t is None else t,
           "id": proposal.id, "display": proposal.display_sha256, "hook": hook, "event": event,
           "crash_code": CRASH_EXIT, "signal_hook": signal_name, "signal_at": signal_at}
    return subprocess.run([PY, "-I", "-c", CHILD_APPLY, json.dumps(cfg)], capture_output=True, timeout=timeout)


CLI_CODE = ("import site, sys; sys.path.insert(0, %r); "
            "_usp=site.getusersitepackages() if hasattr(site,'getusersitepackages') else []; "
            "[sys.path.append(p) for p in ([_usp] if isinstance(_usp,str) else _usp) if p not in sys.path]; "
            "from mcpwarden_gate.manage_cli import main; "
            "sys.exit(main(sys.argv[1:]))" % str(SRC))


def cli_env(env: Env | None = None) -> dict:
    e = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(Path.home()), "LANG": "C.UTF-8"}
    if "XDG_STATE_HOME" in os.environ:
        e["XDG_STATE_HOME"] = os.environ["XDG_STATE_HOME"]
    return e


def _ctty(slave_fd: int):
    import fcntl
    import termios

    def pre():
        os.setsid()
        fcntl.ioctl(slave_fd, termios.TIOCSCTTY, 0)
    return pre


def run_cli_pty(args: list[str], *, answer: bytes | None = None, prompt: bytes = b"[y/N]", timeout: float = 60,
                stdin_stdout: str = "pty", cwd: Path | None = None, early_input: bytes | None = None):
    """Run ``manage_cli.main(args)`` in a fresh interpreter with a pseudo terminal as the controlling terminal.

    ``stdin_stdout="pty"``: stdin and stdout are the slave as well (the normal terminal case), stderr is a pipe.
    ``"pipe-stdout"``: stdout is a pipe (captured output: the CLI must refuse, exit 3).
    ``"foreign-pty"``: stdin/stdout are a second pty Q, the controlling terminal is T (4.5, R3-16).
    ``answer`` is typed when ``prompt`` shows on the terminal output. Returns (exit code, terminal bytes, stderr bytes,
    stdout bytes)."""
    master, slave = pty.openpty()
    q_master = q_slave = None
    if stdin_stdout == "foreign-pty":
        q_master, q_slave = pty.openpty()
        sin = sout = q_slave
    elif stdin_stdout == "pipe-stdout":
        sin, sout = slave, subprocess.PIPE
    else:
        sin = sout = slave
    proc = subprocess.Popen([PY, "-I", "-c", CLI_CODE, *args], stdin=sin, stdout=sout, stderr=subprocess.PIPE,
                            preexec_fn=_ctty(slave), close_fds=True, env=cli_env(), cwd=str(cwd) if cwd else None)
    if q_slave is not None:
        os.close(q_slave)
    err_chunks: list[bytes] = []
    out_chunks: list[bytes] = []
    threads = [threading.Thread(target=lambda: err_chunks.append(proc.stderr.read()), daemon=True)]
    if sout is subprocess.PIPE:
        threads.append(threading.Thread(target=lambda: out_chunks.append(proc.stdout.read()), daemon=True))
    for th in threads:
        th.start()
    if early_input:
        os.write(master, early_input)
    got = b""
    answered = False
    deadline = time.monotonic() + timeout
    last_activity = time.monotonic()
    while time.monotonic() < deadline:
        r, _, _ = select.select([master], [], [], 0.2)
        if r:
            try:
                chunk = os.read(master, 65536)
            except OSError:
                break
            if not chunk:
                break
            got += chunk
            last_activity = time.monotonic()
            if answer is not None and not answered and prompt in got:
                os.write(master, answer)
                answered = True
        elif answer is not None and not answered and proc.poll() is None \
                and time.monotonic() - last_activity > (2.5 if got else 6.0):
            os.write(master, answer)                  # the prompt text is the builder's: answer when the terminal went quiet
            answered = True
        elif proc.poll() is not None:
            # drain whatever is left, then stop
            try:
                while select.select([master], [], [], 0.2)[0]:
                    chunk = os.read(master, 65536)
                    if not chunk:
                        break
                    got += chunk
            except OSError:
                pass
            break
    try:
        rc = proc.wait(timeout=max(1.0, deadline - time.monotonic()))
    except subprocess.TimeoutExpired:
        proc.kill()
        rc = proc.wait()
        got += b"\n<<timeout>>"
    for th in threads:
        th.join(5)
    for fd in (master, q_master, slave):                    # the slave stayed open here so that input to it never fails
        if fd is not None:
            with contextlib.suppress(OSError):
                os.close(fd)
    return rc, got, b"".join(err_chunks), b"".join(out_chunks)


def run_cli_plain(args: list[str], *, timeout: float = 60):
    """The CLI without any terminal (own session, no controlling terminal, stdin from /dev/null)."""
    return subprocess.run([PY, "-I", "-c", CLI_CODE, *args], stdin=subprocess.DEVNULL, capture_output=True,
                          timeout=timeout, env=cli_env(), start_new_session=True)


def cli_args(env: Env, *rest: str) -> list[str]:
    return [*rest, "--policy", str(env.policy), "--manage-dir", str(env.manage_dir)]


def copy_tree_bytes(src: Path) -> dict[str, bytes]:
    """All regular files below ``src`` as {relative path: bytes} (for before/after comparisons)."""
    out = {}
    for p in sorted(src.rglob("*")):
        if p.is_file() and not p.is_symlink():
            out[str(p.relative_to(src))] = p.read_bytes()
    return out


def fill_widening(env: Env, mgr, n: int, *, prefix: str = "w", step: float = 1000.0) -> list[str]:
    """Apply ``n`` widening changes (one new domain each). The clock advances ``step`` seconds per change: with a
    fixed clock ``used/`` would hold 200 unexpired files after 200 changes and refuse every widening proposal (4.1);
    see docs/m2a-test-fragen.md."""
    out = []
    for i, d in enumerate(domains(n, prefix)):
        env.clock.advance(step)
        do(mgr, [add_egress(d)])
        out.append(d)
    return out


def tomllib_loads(data: bytes | str) -> dict:
    return tomllib.loads(data.decode("utf-8") if isinstance(data, bytes) else data)


def remove_tree(p: Path) -> None:
    shutil.rmtree(p, ignore_errors=True)


# ----------------------------------------------------------------------------------------------------- edit lists
def compose(old: bytes, edits) -> bytes:
    """Re-assemble a new text from the old bytes and ``[(start, end, replacement)]`` (3.4 C3 (i))."""
    out, last = b"", 0
    for s, e, r in edits:
        assert last <= s <= e <= len(old), (last, s, e)
        out += old[last:s] + r
        last = e
    return out + old[last:]


def edits_wellformed(old: bytes, res) -> None:
    """Sorted, non-overlapping, and exactly reproducing ``res.text`` (3.4 C3 (i))."""
    prev = 0
    for s, e, _ in res.edits:
        assert prev <= s <= e <= len(old)
        prev = e
    assert compose(old, res.edits) == res.text
