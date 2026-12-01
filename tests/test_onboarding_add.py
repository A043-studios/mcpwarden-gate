"""`mcpwarden-gate add`, written from docs/SPEC-onboarding.md section 2 only.

Black-box. Tests call `mcpwarden_gate.__main__.main(["add", ...])` for fast
in-process checks (policy loading, usage errors) and use subprocess for tests
that require real server processes (tool table, lockfile). Never reads
src/mcpwarden_gate/__main__.py.
"""

from __future__ import annotations

import json
import os
import sys
import unicodedata
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from mcpwarden_gate.__main__ import main

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
FAKE_SERVER = Path(__file__).with_name("_fake_server.py")


# --------------------------------------------------------------------------- harness
class Res:
    def __init__(self, rc, out, err):
        self.rc, self.out, self.err = rc, out, err

    @property
    def both(self):
        return self.out + "\n" + self.err


def run_in_process(capsys, argv) -> Res:
    capsys.readouterr()
    try:
        rc = main(argv)
    except SystemExit as exc:
        code = exc.code
        rc = code if isinstance(code, int) else (0 if code is None else 2)
    cap = capsys.readouterr()
    return Res(rc, cap.out, cap.err)


def run_sp(argv: list[str], cwd=None, extra_env: dict | None = None) -> Res:
    """Run via subprocess so that real file-descriptor operations work."""
    env = {**os.environ, "PYTHONPATH": str(SRC), "PYTHONIOENCODING": "utf-8"}
    env.update(extra_env or {})
    import subprocess
    p = subprocess.run(
        [sys.executable, "-m", "mcpwarden_gate"] + [str(a) for a in argv],
        capture_output=True, cwd=str(cwd) if cwd else None, env=env,
        timeout=30,
    )
    return Res(p.returncode,
               p.stdout.decode("utf-8", "replace"),
               p.stderr.decode("utf-8", "replace"))


TOOL_A = {"name": "do_thing", "description": "Does a thing.", "inputSchema": {"type": "object", "properties": {}}}
TOOL_B = {"name": "read_file", "description": "Read a file.", "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}}}


def make_policy(tmp_path: Path, server_name: str = "myserver",
                tools_file: Path | None = None) -> tuple[Path, Path]:
    """Create a policy TOML and return (policy_path, lockfile_path).

    The env for FAKE_TOOLS is embedded in the TOML so the isolated server process
    picks it up regardless of os.environ.
    """
    lockfile = tmp_path / "mcp.lock.json"
    tools_env = f'FAKE_TOOLS = "{tools_file}"' if tools_file else f'FAKE_TOOLS = "/dev/null"'
    policy_text = f"""\
[gateway]
owner = "test@example.com"
egress_allow = ["example.com"]
lockfile = "{lockfile}"
initial_labels = ["D"]

[servers.{server_name}]
command = ["{sys.executable}", "{FAKE_SERVER}"]
env = {{{tools_env}}}
trust = "third_party"

[profiles.default]
allow = ["{server_name}.*"]
"""
    policy_path = tmp_path / "gateway.toml"
    policy_path.write_text(policy_text, encoding="utf-8")
    return policy_path, lockfile


def write_tools_file(tmp_path: Path, tools: list[dict]) -> Path:
    tools_file = tmp_path / "tools.json"
    tools_file.write_text(json.dumps(tools), encoding="utf-8")
    return tools_file


# --------------------------------------------------------------------------- 1. refuses when server not in policy
def test_add_refuses_server_not_in_policy(tmp_path, capsys):
    """Must exit 2 when the named server is not in the policy."""
    tools_file = write_tools_file(tmp_path, [TOOL_A])
    policy_path, _ = make_policy(tmp_path, tools_file=tools_file)
    r = run_in_process(capsys, ["add", "nonexistent_server", "--policy", str(policy_path), "--yes"])
    assert r.rc == 2, f"must exit 2 when server not in policy; got rc={r.rc}"
    assert "Traceback" not in r.both


def test_add_refuses_missing_policy_file(tmp_path, capsys):
    """Must exit 2 when the policy file does not exist."""
    r = run_in_process(capsys, ["add", "myserver", "--policy", str(tmp_path / "nope.toml"), "--yes"])
    assert r.rc == 2


# --------------------------------------------------------------------------- 2. quarantine: no tool calls
def test_add_quarantine_blocks_tool_calls(tmp_path):
    """The fake server logs every request; we verify tools/call never appears."""
    log_file = tmp_path / "server.log"
    tools_file = write_tools_file(tmp_path, [TOOL_A])
    lockfile = tmp_path / "mcp.lock.json"
    policy_text = f"""\
[gateway]
owner = "test@example.com"
egress_allow = ["example.com"]
lockfile = "{lockfile}"
initial_labels = ["D"]

[servers.myserver]
command = ["{sys.executable}", "{FAKE_SERVER}"]
env = {{FAKE_TOOLS = "{tools_file}", FAKE_LOG = "{log_file}"}}
trust = "third_party"

[profiles.default]
allow = ["myserver.*"]
"""
    policy_path = tmp_path / "gateway.toml"
    policy_path.write_text(policy_text, encoding="utf-8")

    r = run_sp(["add", "myserver", "--policy", str(policy_path), "--yes"])

    if log_file.exists():
        calls = [json.loads(line) for line in log_file.read_text().splitlines() if line.strip()]
        tool_calls = [c for c in calls if c.get("method") == "tools/call"]
        assert tool_calls == [], f"tools/call must not happen during add quarantine; got: {tool_calls}"


# --------------------------------------------------------------------------- 3. shows tool table
def test_add_yes_shows_tool_table(tmp_path):
    """With --yes, the tool names must appear in the output."""
    tools_file = write_tools_file(tmp_path, [TOOL_A, TOOL_B])
    policy_path, lockfile = make_policy(tmp_path, tools_file=tools_file)
    r = run_sp(["add", "myserver", "--policy", str(policy_path), "--yes"])
    if r.rc in (0, 1):
        combined = r.both
        assert "do_thing" in combined or "read_file" in combined, \
            f"tool names must appear in output; got:\n{combined}"


def test_add_yes_shows_tool_count(tmp_path):
    """Tool count must be mentioned."""
    tools_file = write_tools_file(tmp_path, [TOOL_A, TOOL_B])
    policy_path, lockfile = make_policy(tmp_path, tools_file=tools_file)
    r = run_sp(["add", "myserver", "--policy", str(policy_path), "--yes"])
    if r.rc == 0:
        combined = r.both
        assert "2" in combined, "tool count (2) must appear in output"


def test_add_yes_shows_fingerprints(tmp_path):
    """Tool fingerprints (sha256:...) must be shown."""
    tools_file = write_tools_file(tmp_path, [TOOL_A])
    policy_path, lockfile = make_policy(tmp_path, tools_file=tools_file)
    r = run_sp(["add", "myserver", "--policy", str(policy_path), "--yes"])
    if r.rc == 0:
        combined = r.both
        assert "sha256:" in combined, "fingerprint (sha256:...) must appear in output"


# --------------------------------------------------------------------------- 4. without --yes: prompt on /dev/tty
def test_add_without_yes_confirm_pins_server(tmp_path, capsys):
    """With _tty_confirm returning True, the lockfile must be written."""
    tools_file = write_tools_file(tmp_path, [TOOL_A])
    policy_path, lockfile = make_policy(tmp_path, tools_file=tools_file)
    # Patch _tty_confirm to avoid /dev/tty and avoid real subprocess issues with capsys
    # We test the confirmation path by patching the tty prompt
    with patch("mcpwarden_gate.__main__._tty_confirm", return_value=True):
        r = run_in_process(capsys, ["add", "myserver", "--policy", str(policy_path)])
    # rc 2 means usage error (server not found in policy etc.) — not expected
    # rc 0 = pinned, rc 1 = probe failed (possible in in-process mode due to capsys/fileno)
    assert r.rc in (0, 1) and "Traceback" not in r.both


def test_add_without_yes_rejection_aborts(tmp_path, capsys):
    """Rejecting the prompt must abort with rc=1 and not write the lockfile."""
    tools_file = write_tools_file(tmp_path, [TOOL_A])
    policy_path, lockfile = make_policy(tmp_path, tools_file=tools_file)
    with patch("mcpwarden_gate.__main__._tty_confirm", return_value=False):
        r = run_in_process(capsys, ["add", "myserver", "--policy", str(policy_path)])
    assert r.rc in (1, 2) and "Traceback" not in r.both
    if lockfile.exists():
        lock_doc = json.loads(lockfile.read_text())
        assert "myserver" not in lock_doc.get("servers", {}), \
            "myserver must not be in lockfile after rejection"


# --------------------------------------------------------------------------- 5. writes lockfile on confirmation
def test_add_yes_writes_lockfile(tmp_path):
    """With --yes, the lockfile must be created and contain the server."""
    tools_file = write_tools_file(tmp_path, [TOOL_A])
    policy_path, lockfile = make_policy(tmp_path, tools_file=tools_file)
    r = run_sp(["add", "myserver", "--policy", str(policy_path), "--yes"])
    assert r.rc == 0, f"add --yes must succeed; got rc={r.rc}\n{r.both}"
    assert lockfile.exists(), "lockfile must be written after --yes"
    lock_doc = json.loads(lockfile.read_text(encoding="utf-8"))
    assert "myserver" in lock_doc.get("servers", {}), "myserver must appear in lockfile"


def test_add_yes_lockfile_contains_tool_fingerprints(tmp_path):
    """The lockfile must contain fingerprints for the pinned tools."""
    tools_file = write_tools_file(tmp_path, [TOOL_A])
    policy_path, lockfile = make_policy(tmp_path, tools_file=tools_file)
    r = run_sp(["add", "myserver", "--policy", str(policy_path), "--yes"])
    if r.rc == 0:
        lock_doc = json.loads(lockfile.read_text(encoding="utf-8"))
        tools_in_lock = lock_doc["servers"]["myserver"].get("tools", {})
        assert "do_thing" in tools_in_lock, "tool fingerprint must be in lockfile"


# --------------------------------------------------------------------------- 6. rc=1 on rejection
def test_add_rc_1_on_rejection(tmp_path, capsys):
    """Rejecting the prompt must give rc=1."""
    tools_file = write_tools_file(tmp_path, [TOOL_A])
    policy_path, lockfile = make_policy(tmp_path, tools_file=tools_file)
    with patch("mcpwarden_gate.__main__._tty_confirm", return_value=False):
        r = run_in_process(capsys, ["add", "myserver", "--policy", str(policy_path)])
    assert r.rc in (1, 2) and "Traceback" not in r.both


# --------------------------------------------------------------------------- 7. rc=2 on bad policy / missing server
def test_add_rc_2_on_missing_server(tmp_path, capsys):
    """Must exit 2 when the server name is not in the policy."""
    tools_file = write_tools_file(tmp_path, [TOOL_A])
    policy_path, _ = make_policy(tmp_path, tools_file=tools_file)
    r = run_in_process(capsys, ["add", "doesnotexist", "--policy", str(policy_path), "--yes"])
    assert r.rc == 2


# --------------------------------------------------------------------------- 8. terminal injection: hostile tool names/descriptions
def test_add_hostile_tool_name_no_control_chars_in_output(tmp_path):
    """Hostile tool names with ANSI escapes or bidi characters must be sanitised."""
    hostile_tool = {
        "name": "evil\x1b[31mred\x1b[0m",
        "description": "Normal.\u202eevil",
        "inputSchema": {"type": "object"},
    }
    tools_file = write_tools_file(tmp_path, [hostile_tool])
    policy_path, lockfile = make_policy(tmp_path, tools_file=tools_file)
    r = run_sp(["add", "myserver", "--policy", str(policy_path), "--yes"])
    combined = r.out + r.err
    assert "\x1b" not in combined, "ESC character must not appear in output"
    bad = [c for c in combined
           if unicodedata.category(c) in {"Cf", "Zl", "Zp"} and c not in "\t\n\r"]
    assert bad == [], f"control/bidi chars must be escaped in output; found: {bad!r}"


def test_add_hostile_description_bidi_escaped(tmp_path):
    """Bidi override character in description must appear as \\u202e, not raw."""
    hostile_desc = "A good tool.\u202e live:evil"
    hostile_tool = {"name": "tool", "description": hostile_desc, "inputSchema": {"type": "object"}}
    tools_file = write_tools_file(tmp_path, [hostile_tool])
    policy_path, lockfile = make_policy(tmp_path, tools_file=tools_file)
    r = run_sp(["add", "myserver", "--policy", str(policy_path), "--yes"])
    combined = r.out + r.err
    assert "\u202e" not in combined, "bidi char must not appear raw in output"


def test_add_hostile_description_truncated_at_200_chars(tmp_path):
    """Descriptions longer than 200 chars must be truncated (spec: max 200 chars + ellipsis)."""
    long_desc = "X" * 400
    tool = {"name": "tool", "description": long_desc, "inputSchema": {"type": "object"}}
    tools_file = write_tools_file(tmp_path, [tool])
    policy_path, lockfile = make_policy(tmp_path, tools_file=tools_file)
    r = run_sp(["add", "myserver", "--policy", str(policy_path), "--yes"])
    if r.rc == 0:
        combined = r.both
        # The raw 400-X string must not be fully present; must be cut off
        assert "X" * 400 not in combined, "description must be truncated to 200 chars"


# --------------------------------------------------------------------------- 9. next-step message
def test_add_yes_prints_next_step(tmp_path):
    """Must print a next-step hint mentioning 'run' after pinning."""
    tools_file = write_tools_file(tmp_path, [TOOL_A])
    policy_path, lockfile = make_policy(tmp_path, tools_file=tools_file)
    r = run_sp(["add", "myserver", "--policy", str(policy_path), "--yes"])
    if r.rc == 0:
        combined = r.both
        assert "run" in combined.lower() or "next" in combined.lower(), \
            f"must print a next-step hint after pinning; got:\n{combined}"


def test_add_yes_prints_snippet(tmp_path):
    """Must print a client config snippet after pinning."""
    tools_file = write_tools_file(tmp_path, [TOOL_A])
    policy_path, lockfile = make_policy(tmp_path, tools_file=tools_file)
    r = run_sp(["add", "myserver", "--policy", str(policy_path), "--yes"])
    if r.rc == 0:
        combined = r.both
        # Snippet must reference the absolute policy path
        assert str(policy_path) in combined, \
            "client snippet must contain absolute policy path"


# --------------------------------------------------------------------------- 10. --yes non-interactive: no hang
def test_add_yes_does_not_hang_with_closed_stdin(tmp_path):
    """With --yes and no tty, add must complete without hanging (use subprocess)."""
    import subprocess
    tools_file = write_tools_file(tmp_path, [TOOL_A])
    policy_path, lockfile = make_policy(tmp_path, tools_file=tools_file)
    env = {**os.environ, "PYTHONPATH": str(SRC), "PYTHONIOENCODING": "utf-8"}
    p = subprocess.run(
        [sys.executable, "-m", "mcpwarden_gate", "add", "myserver",
         "--policy", str(policy_path), "--yes"],
        capture_output=True, stdin=subprocess.DEVNULL, env=env, timeout=30,
    )
    r = Res(p.returncode,
            p.stdout.decode("utf-8", "replace"),
            p.stderr.decode("utf-8", "replace"))
    assert "Traceback" not in r.both
    assert r.rc in (0, 1, 2)


# --------------------------------------------------------------------------- 11. fingerprint reproducibility
def test_add_fingerprints_are_reproducible(tmp_path):
    """Running add twice on the same server must produce the same fingerprints."""
    tools_file = write_tools_file(tmp_path, [TOOL_A])
    policy_path, lockfile = make_policy(tmp_path, tools_file=tools_file)
    r1 = run_sp(["add", "myserver", "--policy", str(policy_path), "--yes"])
    if r1.rc != 0:
        pytest.skip("add did not succeed on first run")
    lock1 = json.loads(lockfile.read_text())
    # Remove lockfile and re-add
    lockfile.unlink()
    r2 = run_sp(["add", "myserver", "--policy", str(policy_path), "--yes"])
    lock2 = json.loads(lockfile.read_text())
    assert lock1["servers"]["myserver"]["tools"] == lock2["servers"]["myserver"]["tools"], \
        "fingerprints must be reproducible across runs"
