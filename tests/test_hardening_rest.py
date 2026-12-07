"""Hardening, leftovers of review 5a (H1-H4). Written before the fix (red first).

Anything that could hang (FIFO) runs in a subprocess with a hard timeout. Decisions and limits:
docs/SPEC-base-hardening.md, "Nachtrag Härtung (Reste 5a)".
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
TIMEOUT = 20

POLICY = """
[gateway]
owner = "o@x.example"
egress_allow = []
lockfile = "{lock}"
audit_log = "{audit}"

[controls]
pinning = true

[servers.s]
command = ["{py}", "-c", "pass"]

[profiles.p]
allow = []
"""


class Res:
    def __init__(self, rc, out, err):
        self.rc, self.out, self.err = rc, out, err

    @property
    def both(self):
        return self.out + "\n" + self.err


def sp(args, timeout=TIMEOUT, stdin=b""):
    env = {**os.environ, "PYTHONPATH": str(SRC)}
    try:
        r = subprocess.run([sys.executable, "-m", "mcpwarden_gate", *[str(a) for a in args]], capture_output=True,
                           timeout=timeout, env=env, input=stdin)
    except subprocess.TimeoutExpired:
        pytest.fail(f"hang: {args[:2]} still running after {timeout}s")
    return Res(r.returncode, r.stdout.decode("utf-8", "replace"), r.stderr.decode("utf-8", "replace"))


def py(code: str, timeout=TIMEOUT):
    env = {**os.environ, "PYTHONPATH": str(SRC)}
    try:
        r = subprocess.run([sys.executable, "-c", textwrap.dedent(code)], capture_output=True, timeout=timeout,
                           env=env, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        pytest.fail(f"hang: python snippet still running after {timeout}s")
    return Res(r.returncode, r.stdout.decode("utf-8", "replace"), r.stderr.decode("utf-8", "replace"))


def policy(tmp_path, lock="mcp.lock.json", audit="audit.jsonl") -> Path:
    p = tmp_path / "gateway.toml"
    p.write_text(POLICY.format(lock=lock, audit=audit, py=sys.executable.replace("\\", "/")), encoding="utf-8")
    return p


def fifo(path: Path) -> Path:
    os.mkfifo(path)
    return path


needs_fifo = pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no FIFOs on this platform")
SECRET = "SUPERSECRETCONTENT"


# =========================================================================== H1: the lock file
@needs_fifo
@pytest.mark.parametrize("cmd", ["review", "lock", "probe", "test", "run"])
def test_a_fifo_as_lockfile_is_refused_not_waited_for(tmp_path, cmd):
    pol = policy(tmp_path)
    fifo(tmp_path / "mcp.lock.json")
    r = sp([cmd, "--policy", pol])
    assert r.rc == 2, r.both
    assert "lock file" in r.both and "regular file" in r.both
    assert "Traceback" not in r.both


@pytest.mark.parametrize("cmd", ["review", "lock", "probe", "test", "run"])
def test_a_symlink_as_lockfile_is_not_followed(tmp_path, cmd):
    pol = policy(tmp_path)
    real = tmp_path / "real.json"
    real.write_text(json.dumps({"servers": {}}), encoding="utf-8")
    os.symlink(real, tmp_path / "mcp.lock.json")
    r = sp([cmd, "--policy", pol])
    assert r.rc == 2, r.both
    assert "symlink" in r.both.lower() and "Traceback" not in r.both


def test_a_huge_lockfile_is_refused(tmp_path):
    pol = policy(tmp_path)
    with open(tmp_path / "mcp.lock.json", "wb") as fh:
        fh.truncate(5 * 1024 * 1024)
    r = sp(["review", "--policy", pol])
    assert r.rc == 2 and "too large" in r.both and "Traceback" not in r.both


def test_a_directory_as_lockfile_is_refused(tmp_path):
    pol = policy(tmp_path)
    (tmp_path / "mcp.lock.json").mkdir()
    r = sp(["review", "--policy", pol])
    assert r.rc == 2 and "regular file" in r.both and "Traceback" not in r.both


def test_a_broken_lockfile_names_no_content(tmp_path):
    pol = policy(tmp_path)
    (tmp_path / "mcp.lock.json").write_text("{" + SECRET, encoding="utf-8")
    r = sp(["review", "--policy", pol])
    assert r.rc == 2 and SECRET not in r.both and "Traceback" not in r.both


def test_a_lockfile_that_is_not_an_object_is_refused(tmp_path):
    pol = policy(tmp_path)
    (tmp_path / "mcp.lock.json").write_text(json.dumps([SECRET]), encoding="utf-8")
    r = sp(["review", "--policy", pol])
    assert r.rc == 2 and SECRET not in r.both and "Traceback" not in r.both


def test_a_missing_lockfile_stays_as_before(tmp_path):
    pol = policy(tmp_path)
    r = sp(["probe", "--policy", pol])
    assert r.rc == 2 and "no lock file" in r.both
    r = sp(["review", "--policy", pol])
    assert "Traceback" not in r.both and "no lock file" in r.both.lower()


def test_load_api(tmp_path):
    from mcpwarden_gate.pinning import LockFile, LockFileError
    assert LockFile.load(tmp_path / "none.json") is None
    good = tmp_path / "ok.json"
    good.write_text(json.dumps({"version": 1, "servers": {"a": {"command": "x", "tools": {}}}}), encoding="utf-8")
    assert LockFile.load(good).servers == {"a": {"command": "x", "tools": {}}}
    (tmp_path / "d").mkdir()
    with pytest.raises(LockFileError):
        LockFile.load(tmp_path / "d")
    os.symlink(good, tmp_path / "link.json")
    with pytest.raises(LockFileError):
        LockFile.load(tmp_path / "link.json")
    assert issubclass(LockFileError, ValueError)


def test_the_gateway_class_refuses_a_bad_lockfile(tmp_path):
    policy(tmp_path)
    r = py(f"""
        import io, sys
        from pathlib import Path
        from mcpwarden_gate.config import Policy
        from mcpwarden_gate.gateway import Gateway
        from mcpwarden_gate.pinning import LockFileError
        d = Path({str(tmp_path)!r})
        import os
        os.mkdir(d / "mcp.lock.json")
        pol = Policy.load(d / "gateway.toml")
        try:
            Gateway(pol, "p", stdin=io.StringIO(), stdout=io.StringIO())
        except LockFileError as exc:
            print("refused", exc)
        """)
    assert "refused" in r.out, r.both


# =========================================================================== H2: the audit log
@needs_fifo
def test_a_fifo_as_audit_log_does_not_hang_the_gateway_start(tmp_path):
    pol = policy(tmp_path)
    fifo(tmp_path / "audit.jsonl")
    # a reader keeps the FIFO open, so a blocking open(O_WRONLY) would succeed: the type check must refuse
    fd = os.open(tmp_path / "audit.jsonl", os.O_RDONLY | os.O_NONBLOCK)
    try:
        r = sp(["run", "--policy", pol, "--profile", "p"], stdin=b"")
    finally:
        os.close(fd)
    assert r.rc == 2, r.both
    assert "audit log" in r.both and "regular file" in r.both and "Traceback" not in r.both


@needs_fifo
def test_a_fifo_as_audit_log_without_reader_does_not_hang(tmp_path):
    pol = policy(tmp_path)
    fifo(tmp_path / "audit.jsonl")
    r = sp(["run", "--policy", pol, "--profile", "p"])
    assert r.rc == 2, r.both
    assert "audit log" in r.both and "Traceback" not in r.both


@needs_fifo
def test_audit_append_refuses_a_fifo_with_oserror(tmp_path):
    r = py(f"""
        import os
        from pathlib import Path
        from mcpwarden_gate.audit import Audit
        p = Path({str(tmp_path)!r}) / "a.jsonl"
        os.mkfifo(p)
        rd = os.open(p, os.O_RDONLY | os.O_NONBLOCK)
        try:
            Audit(p).log("x")
        except OSError as exc:
            print("oserror", exc)
        """)
    assert "oserror" in r.out, r.both


def test_audit_append_refuses_a_symlink_and_a_device(tmp_path):
    from mcpwarden_gate.audit import Audit
    real = tmp_path / "real.jsonl"
    real.write_text("", encoding="utf-8")
    os.symlink(real, tmp_path / "l.jsonl")
    with pytest.raises(OSError):
        Audit(tmp_path / "l.jsonl").log("x")
    if os.path.exists("/dev/null"):
        with pytest.raises(OSError, match="regular file"):
            Audit(Path("/dev/null")).log("x")
    assert real.read_text() == ""


def test_audit_for_normal_files_is_unchanged(tmp_path):
    from mcpwarden_gate.audit import Audit
    p = tmp_path / "a.jsonl"
    a = Audit(p)
    a.log("one", k=1)
    a.log("two")
    rows = [json.loads(x) for x in p.read_text().splitlines()]
    assert [r["seq"] for r in rows] == [0, 1] and rows[1]["prev_hash"] == rows[0]["hash"]
    assert stat.S_IMODE(p.stat().st_mode) == 0o600


# =========================================================================== H3: report.source_sha256
@needs_fifo
def test_report_source_sha256_does_not_hang_on_a_fifo(tmp_path):
    f = fifo(tmp_path / "log.jsonl")
    r = py(f"""
        from mcpwarden_gate import report
        try:
            report.source_sha256({str(f)!r})
        except OSError as exc:
            print("oserror", type(exc).__name__)
        """)
    assert "oserror" in r.out, r.both


def test_report_source_sha256_does_not_follow_a_symlink(tmp_path):
    from mcpwarden_gate import report
    real = tmp_path / "real.jsonl"
    real.write_text("x\n", encoding="utf-8")
    os.symlink(real, tmp_path / "l.jsonl")
    with pytest.raises(OSError):
        report.source_sha256(tmp_path / "l.jsonl")


def test_report_source_sha256_is_the_evidence_one_and_unchanged_for_files(tmp_path):
    from mcpwarden_gate import evidence as ev
    from mcpwarden_gate import report
    f = tmp_path / "log.jsonl"
    f.write_bytes(b'{"a":1}\n{"b":2}\n')
    assert report.source_sha256(f) == hashlib.sha256(b'{"a":1}\n{"b":2}\n').hexdigest()
    assert ev.source_sha256(f) == report.source_sha256(f)
    d = tmp_path / "dir"
    d.mkdir()
    (d / "a.jsonl").write_bytes(b"1\n")
    (d / "b.jsonl").write_bytes(b"2\n")
    assert report.source_sha256(d) == ev.source_sha256(d)


def test_the_report_module_hash_is_adapted_with_a_reason():
    text = (ROOT / "tests" / "test_flow_marker.py").read_text(encoding="utf-8")
    assert "source_sha256" in text and "REPORT_SHA256" in text
    assert hashlib.sha256((SRC / "mcpwarden_gate" / "report.py").read_bytes()).hexdigest() in text


# =========================================================================== H4: scan --suggest-policy in English
GERMAN = re.compile(r"\b(Erzeugt|Unvollständig|keine|kein|Umgebung|setzen|einchecken|Geheimnis|absichtlich|"
                    r"unterstützt|bekannt|liefern|Zum Füllen|eintragen|nie|zur Laufzeit|stand|vor dem Start)\b")


def test_suggest_policy_text_is_english(tmp_path):
    cfg = tmp_path / "mcp.json"
    cfg.write_text(json.dumps({"mcpServers": {
        "a": {"command": "npx", "args": ["-y", "pkg", "--token", "sk-ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcd"],
              "env": {"API_KEY": "x"}},
        "b": {"url": "https://remote.example/mcp"},
    }}), encoding="utf-8")
    out = tmp_path / "gateway.toml"
    r = sp(["scan", "--root", tmp_path, "--home", tmp_path / "home", "--path", cfg, "--suggest-policy", out, "--force"])
    assert out.exists(), r.both
    text = out.read_text(encoding="utf-8")
    assert not GERMAN.search(text), GERMAN.findall(text)
    for word in ("Generated", "env:", "remote", "no tool known"):
        assert word.lower() in text.lower(), (word, text)
    try:
        import tomllib
    except ImportError:
        import tomli as tomllib  # type: ignore[no-redef]
    tomllib.loads(text)
