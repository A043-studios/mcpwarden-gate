"""B5, macOS: the sandbox-exec profile against the REAL ``sandbox-exec`` (write isolation).

Background (review R2-3): the profile used to contain an unqualified ``(allow file-write-data)``. That rule let a
sandboxed process overwrite and append to EXISTING files anywhere (``>``, ``>>``, ``truncate``; creating new files was
denied), which defeated the "no writes outside state_dir" promise of B5.

These tests start a real child under ``sandbox-exec``. They are skipped on every other platform and when
``sandbox-exec`` cannot be applied (for example inside another sandbox). The Linux/bwrap path is not touched; its
write isolation (``--ro-bind / /``) is covered by the argument checks in ``test_b5_sandbox.py``.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import pytest

from mcpwarden_gate.sandbox import sandbox_command

SANDBOX_EXEC = "/usr/bin/sandbox-exec"


def _sandbox_exec_usable() -> tuple[bool, str]:
    if sys.platform != "darwin":
        return False, f"macOS only (platform is {sys.platform!r})"
    if not os.path.exists(SANDBOX_EXEC):
        return False, f"{SANDBOX_EXEC} not present"
    try:
        r = subprocess.run(
            [SANDBOX_EXEC, "-p", "(version 1)(allow default)", "/usr/bin/true"],
            capture_output=True, text=True, timeout=20,
        )
    except Exception as exc:  # pragma: no cover - environment dependent
        return False, f"sandbox-exec could not be run: {exc}"
    if r.returncode != 0:
        return False, f"sandbox-exec cannot be applied here (rc={r.returncode}: {r.stderr.strip()[:120]})"
    return True, ""


_USABLE, _WHY = _sandbox_exec_usable()
needs_sandbox_exec = pytest.mark.skipif(not _USABLE, reason=f"real sandbox-exec test: {_WHY}")


def _run(script: str, state_dir: Path) -> subprocess.CompletedProcess:
    """Run *script* with /bin/sh inside the gateway's macOS profile (sandbox = "strict")."""
    cfg = SimpleNamespace(sandbox="strict", name="realtest")
    cmd = sandbox_command(["/bin/sh", "-c", script], cfg, state_dir)
    assert cmd[0] == SANDBOX_EXEC
    return subprocess.run(cmd, capture_output=True, text=True, timeout=60)


def _probe(script: str, state_dir: Path) -> subprocess.CompletedProcess:
    """Like ``_run``, but proves the child really started (so a refused write is not just a failed start)."""
    r = _run("echo STARTED; " + script, state_dir)
    assert r.stdout.startswith("STARTED\n"), f"sandboxed child did not start: {r}"
    return r


@pytest.fixture
def layout(tmp_path):
    base = tmp_path.resolve()
    state = base / "state"
    outside = base / "outside"
    state.mkdir()
    outside.mkdir()
    victim = outside / "victim.txt"
    victim.write_text("ORIGINAL\n")
    return SimpleNamespace(state=state, outside=outside, victim=victim)


# ---------------------------------------------------------------------------
# Profile text (runs everywhere): no write rule without a path/device filter
# ---------------------------------------------------------------------------

_UNFILTERED_WRITE = re.compile(r"\(\s*allow\s+file-write[\w*-]*\s*\)")


def test_profile_has_no_unfiltered_file_write_rule(tmp_path):
    with mock.patch.object(sys, "platform", "darwin"), \
         mock.patch("mcpwarden_gate.sandbox.os.path.exists", return_value=True):
        cmd = sandbox_command(["python", "-c", "pass"], SimpleNamespace(sandbox="auto", name="s"), tmp_path)
    profile = Path(cmd[2]).read_text()
    code = "\n".join(line.split(";", 1)[0] for line in profile.splitlines())  # drop comments
    assert not _UNFILTERED_WRITE.search(code), "unfiltered (allow file-write...) rule in profile"


# ---------------------------------------------------------------------------
# Real sandbox-exec
# ---------------------------------------------------------------------------

@needs_sandbox_exec
def test_child_starts_and_stdio_works(layout):
    r = _run("echo out; echo err >&2", layout.state)
    assert r.returncode == 0, r
    assert r.stdout == "out\n"
    assert r.stderr.strip() == "err"


FORBIDDEN = {
    "overwrite (>)": "echo X > {v}",
    "append (>>)": "echo X >> {v}",
    "truncate (: >)": ": > {v}",
    "truncate (truncate -s 0)": "/usr/bin/truncate -s 0 {v}",
    "in-place write (dd conv=notrunc)": "printf Z | /bin/dd of={v} conv=notrunc 2>/dev/null",
}


@needs_sandbox_exec
@pytest.mark.parametrize("label", list(FORBIDDEN))
def test_cannot_modify_existing_file_outside_state_dir(layout, label):
    r = _probe(FORBIDDEN[label].format(v=layout.victim), layout.state)
    assert r.returncode != 0, f"{label}: write was ALLOWED (rc=0): {r}"
    assert layout.victim.read_text() == "ORIGINAL\n", f"{label}: content changed"


@needs_sandbox_exec
def test_cannot_create_file_outside_state_dir(layout):
    new = layout.outside / "new.txt"
    r = _probe(f"echo X > {new}", layout.state)
    assert r.returncode != 0
    assert not new.exists()


@needs_sandbox_exec
@pytest.mark.parametrize("script", [
    "rm -f {v}",
    "mv {v} {v}.moved",
    "chmod 000 {v}",
], ids=["unlink", "rename", "chmod"])
def test_cannot_unlink_rename_or_chmod_outside_state_dir(layout, script):
    mode = layout.victim.stat().st_mode
    _probe(script.format(v=layout.victim), layout.state)
    assert layout.victim.exists() and not (layout.outside / "victim.txt.moved").exists()
    assert layout.victim.read_text() == "ORIGINAL\n"
    assert layout.victim.stat().st_mode == mode


@needs_sandbox_exec
def test_state_dir_stays_writable(layout):
    f = layout.state / "work.txt"
    r = _run(f"echo one > {f} && echo two > {f} && echo three >> {f}", layout.state)
    assert r.returncode == 0, r
    assert f.read_text() == "two\nthree\n"


@needs_sandbox_exec
def test_dev_null_and_std_streams_stay_writable(layout):
    r = _run(
        "echo x > /dev/null || exit 11; "
        "echo via-stderr-path > /dev/stderr || exit 12; "
        "echo via-stdout-path > /dev/stdout || exit 13; "
        "echo plain-out",
        layout.state,
    )
    assert r.returncode == 0, r
    assert "via-stderr-path" in r.stderr
    assert "via-stdout-path" in r.stdout and "plain-out" in r.stdout
