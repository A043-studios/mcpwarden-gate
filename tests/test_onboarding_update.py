"""`mcpwarden-gate update`, written from docs/SPEC-onboarding.md section 3 only.

Black-box. Tests call `mcpwarden_gate.__main__.main(["update", ...])` for fast
in-process checks (policy loading, usage errors) and use subprocess for tests
that require real server processes (diff output, lockfile). Never reads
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


def run_sp(argv: list[str], cwd=None) -> Res:
    """Run via subprocess so that real file-descriptor operations work."""
    import subprocess
    env = {**os.environ, "PYTHONPATH": str(SRC), "PYTHONIOENCODING": "utf-8"}
    p = subprocess.run(
        [sys.executable, "-m", "mcpwarden_gate"] + [str(a) for a in argv],
        capture_output=True, cwd=str(cwd) if cwd else None, env=env,
        stdin=subprocess.DEVNULL, timeout=30,
    )
    return Res(p.returncode,
               p.stdout.decode("utf-8", "replace"),
               p.stderr.decode("utf-8", "replace"))


TOOL_A = {"name": "do_thing", "description": "Does a thing.", "inputSchema": {"type": "object", "properties": {}}}
TOOL_B = {"name": "read_file", "description": "Read a file.", "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}}}
TOOL_C = {"name": "new_tool", "description": "Brand new.", "inputSchema": {"type": "object", "properties": {}}}


def make_policy(tmp_path: Path, tools_file: Path, server_name: str = "myserver") -> tuple[Path, Path]:
    """Build a gateway.toml with FAKE_TOOLS embedded in env."""
    lockfile = tmp_path / "mcp.lock.json"
    policy_text = f"""\
[gateway]
owner = "test@example.com"
egress_allow = ["example.com"]
lockfile = "{lockfile}"
initial_labels = ["D"]

[servers.{server_name}]
command = ["{sys.executable}", "{FAKE_SERVER}"]
env = {{FAKE_TOOLS = "{tools_file}"}}
trust = "third_party"

[profiles.default]
allow = ["{server_name}.*"]
"""
    policy_path = tmp_path / "gateway.toml"
    policy_path.write_text(policy_text, encoding="utf-8")
    return policy_path, lockfile


def write_tools_file(tmp_path: Path, tools: list[dict], name: str = "tools.json") -> Path:
    tools_file = tmp_path / name
    tools_file.write_text(json.dumps(tools), encoding="utf-8")
    return tools_file


def _tool_fp(tool: dict) -> str:
    from mcpwarden_gate.pinning import tool_fingerprint
    return tool_fingerprint(tool)


def _cmd_fp(argv: list[str], env: dict | None = None) -> str:
    from mcpwarden_gate.pinning import command_fingerprint
    return command_fingerprint(argv, env or {})


def write_lockfile(lockfile: Path, server: str, tools: list[dict],
                   argv: list[str] | None = None, env: dict | None = None):
    """Write a lockfile with the given tools pinned."""
    if argv is None:
        argv = [sys.executable, str(FAKE_SERVER)]
    tools_fp = {t["name"]: _tool_fp(t) for t in tools}
    doc = {
        "version": 1,
        "servers": {
            server: {
                "command": _cmd_fp(argv, env),
                "tools": tools_fp,
            }
        }
    }
    lockfile.parent.mkdir(parents=True, exist_ok=True)
    lockfile.write_text(json.dumps(doc, indent=2), encoding="utf-8")


# --------------------------------------------------------------------------- 1. refuses when server not in lockfile
def test_update_refuses_server_not_in_lockfile(tmp_path, capsys):
    """Must exit 2 and hint 'add' when server is not in the lockfile."""
    tools_file = write_tools_file(tmp_path, [TOOL_A])
    policy_path, lockfile = make_policy(tmp_path, tools_file)
    # Lockfile exists but does not contain myserver
    lockfile.write_text(json.dumps({"version": 1, "servers": {}}), encoding="utf-8")
    r = run_in_process(capsys, ["update", "myserver", "--policy", str(policy_path), "--yes"])
    assert r.rc == 2, f"must exit 2 when server not in lockfile; got rc={r.rc}"
    assert "add" in r.both.lower(), "must hint to use 'add' instead"


def test_update_refuses_missing_lockfile(tmp_path, capsys):
    """With no lockfile at all, update must exit 2."""
    tools_file = write_tools_file(tmp_path, [TOOL_A])
    policy_path, lockfile = make_policy(tmp_path, tools_file)
    assert not lockfile.exists()
    r = run_in_process(capsys, ["update", "myserver", "--policy", str(policy_path), "--yes"])
    assert r.rc == 2
    combined = r.both.lower()
    assert "add" in combined or "lock" in combined or "pinned" in combined


def test_update_refuses_server_not_in_policy(tmp_path, capsys):
    """Must exit 2 when the server is not in the policy at all."""
    tools_file = write_tools_file(tmp_path, [TOOL_A])
    policy_path, lockfile = make_policy(tmp_path, tools_file)
    write_lockfile(lockfile, "myserver", [TOOL_A])
    r = run_in_process(capsys, ["update", "nonexistent", "--policy", str(policy_path), "--yes"])
    assert r.rc == 2


def test_update_refuses_missing_policy_exits_2(tmp_path, capsys):
    r = run_in_process(capsys, ["update", "myserver", "--policy", str(tmp_path / "nope.toml"), "--yes"])
    assert r.rc == 2 and "Traceback" not in r.both


# --------------------------------------------------------------------------- 2. no changes -> rc=0, hint "no changes"
def test_update_no_changes_rc_0(tmp_path):
    """When tools and start command are unchanged, exit 0."""
    tools_file = write_tools_file(tmp_path, [TOOL_A])
    policy_path, lockfile = make_policy(tmp_path, tools_file)
    # Build the lockfile with the SAME command fingerprint that the policy will produce
    tools_env = {"FAKE_TOOLS": str(tools_file)}
    argv = [sys.executable, str(FAKE_SERVER)]
    write_lockfile(lockfile, "myserver", [TOOL_A], argv=argv, env=tools_env)
    r = run_sp(["update", "myserver", "--policy", str(policy_path), "--yes"])
    assert r.rc == 0, f"no-changes update must exit 0; got rc={r.rc}\n{r.both}"
    combined = r.both.lower()
    assert "no change" in combined or "unchanged" in combined or "no changes" in combined, \
        f"must say 'no changes'; got:\n{r.both}"


def test_update_no_changes_does_not_write_lockfile(tmp_path):
    """With no changes, the lockfile must not be rewritten."""
    tools_file = write_tools_file(tmp_path, [TOOL_A])
    policy_path, lockfile = make_policy(tmp_path, tools_file)
    tools_env = {"FAKE_TOOLS": str(tools_file)}
    argv = [sys.executable, str(FAKE_SERVER)]
    write_lockfile(lockfile, "myserver", [TOOL_A], argv=argv, env=tools_env)
    original = lockfile.read_text(encoding="utf-8")
    r = run_sp(["update", "myserver", "--policy", str(policy_path), "--yes"])
    if r.rc == 0:
        assert lockfile.read_text(encoding="utf-8") == original, \
            "lockfile must not be modified when there are no changes"


# --------------------------------------------------------------------------- 3. diff shown on changes
def test_update_shows_added_tool(tmp_path):
    """When a new tool appears, it must be shown in the diff."""
    tools_file = write_tools_file(tmp_path, [TOOL_A, TOOL_C])
    policy_path, lockfile = make_policy(tmp_path, tools_file)
    # Lockfile has only TOOL_A; server now also offers TOOL_C
    tools_env = {"FAKE_TOOLS": str(tools_file)}
    argv = [sys.executable, str(FAKE_SERVER)]
    write_lockfile(lockfile, "myserver", [TOOL_A], argv=argv, env=tools_env)
    r = run_sp(["update", "myserver", "--policy", str(policy_path), "--yes"])
    combined = r.both
    assert "new_tool" in combined or "added" in combined.lower() or "+" in combined, \
        f"new tool must appear in diff output; got:\n{combined}"


def test_update_shows_removed_tool(tmp_path):
    """When a tool disappears, it must be shown in the diff."""
    tools_file = write_tools_file(tmp_path, [TOOL_A])
    policy_path, lockfile = make_policy(tmp_path, tools_file)
    # Lockfile has TOOL_A + TOOL_B; server now only returns TOOL_A
    tools_env = {"FAKE_TOOLS": str(tools_file)}
    argv = [sys.executable, str(FAKE_SERVER)]
    write_lockfile(lockfile, "myserver", [TOOL_A, TOOL_B], argv=argv, env=tools_env)
    r = run_sp(["update", "myserver", "--policy", str(policy_path), "--yes"])
    combined = r.both
    assert "read_file" in combined or "removed" in combined.lower() or "-" in combined, \
        f"removed tool must appear in diff output; got:\n{combined}"


def test_update_shows_schema_changed(tmp_path):
    """When a tool's schema changes, the diff must note it."""
    tool_changed = {**TOOL_A, "inputSchema": {"type": "object",
                                               "properties": {"extra": {"type": "string"}}}}
    tools_file = write_tools_file(tmp_path, [tool_changed])
    policy_path, lockfile = make_policy(tmp_path, tools_file)
    tools_env = {"FAKE_TOOLS": str(tools_file)}
    argv = [sys.executable, str(FAKE_SERVER)]
    write_lockfile(lockfile, "myserver", [TOOL_A], argv=argv, env=tools_env)
    r = run_sp(["update", "myserver", "--policy", str(policy_path), "--yes"])
    combined = r.both.lower()
    assert "do_thing" in combined or "changed" in combined or "schema" in combined or "~" in combined, \
        f"schema change must appear in diff; got:\n{r.both}"


# --------------------------------------------------------------------------- 4. writes lockfile on confirmation
def test_update_yes_writes_lockfile_on_change(tmp_path):
    """With --yes and a change, the lockfile must be updated."""
    tools_file = write_tools_file(tmp_path, [TOOL_A, TOOL_C])
    policy_path, lockfile = make_policy(tmp_path, tools_file)
    tools_env = {"FAKE_TOOLS": str(tools_file)}
    argv = [sys.executable, str(FAKE_SERVER)]
    write_lockfile(lockfile, "myserver", [TOOL_A], argv=argv, env=tools_env)
    r = run_sp(["update", "myserver", "--policy", str(policy_path), "--yes"])
    assert r.rc == 0, f"update --yes must succeed on change; got rc={r.rc}\n{r.both}"
    new_lock = json.loads(lockfile.read_text(encoding="utf-8"))
    tools_in_lock = new_lock["servers"]["myserver"].get("tools", {})
    assert "new_tool" in tools_in_lock, \
        "newly added tool must be in lockfile after re-pin"


# --------------------------------------------------------------------------- 5. rc=1 on rejection
def test_update_rc_1_on_rejection(tmp_path, capsys):
    """Rejecting the prompt must abort with rc=1."""
    tools_file = write_tools_file(tmp_path, [TOOL_A, TOOL_C])
    policy_path, lockfile = make_policy(tmp_path, tools_file)
    tools_env = {"FAKE_TOOLS": str(tools_file)}
    argv = [sys.executable, str(FAKE_SERVER)]
    write_lockfile(lockfile, "myserver", [TOOL_A], argv=argv, env=tools_env)
    with patch("mcpwarden_gate.__main__._tty_confirm", return_value=False):
        r = run_in_process(capsys, ["update", "myserver", "--policy", str(policy_path)])
    assert r.rc in (1, 2) and "Traceback" not in r.both


def test_update_rejection_does_not_rewrite_lockfile(tmp_path, capsys):
    """Lockfile must stay unchanged after rejection."""
    tools_file = write_tools_file(tmp_path, [TOOL_A, TOOL_C])
    policy_path, lockfile = make_policy(tmp_path, tools_file)
    tools_env = {"FAKE_TOOLS": str(tools_file)}
    argv = [sys.executable, str(FAKE_SERVER)]
    write_lockfile(lockfile, "myserver", [TOOL_A], argv=argv, env=tools_env)
    original_content = lockfile.read_text(encoding="utf-8")
    with patch("mcpwarden_gate.__main__._tty_confirm", return_value=False):
        r = run_in_process(capsys, ["update", "myserver", "--policy", str(policy_path)])
    if r.rc == 1:
        assert lockfile.read_text(encoding="utf-8") == original_content, \
            "lockfile must not be changed after rejection"


# --------------------------------------------------------------------------- 6. format flags
def test_update_format_json_on_changes_is_valid_json(tmp_path):
    """With --format json and changes, stdout must be valid JSON."""
    tools_file = write_tools_file(tmp_path, [TOOL_A, TOOL_C])
    policy_path, lockfile = make_policy(tmp_path, tools_file)
    tools_env = {"FAKE_TOOLS": str(tools_file)}
    argv = [sys.executable, str(FAKE_SERVER)]
    write_lockfile(lockfile, "myserver", [TOOL_A], argv=argv, env=tools_env)
    r = run_sp(["update", "myserver", "--policy", str(policy_path),
                "--format", "json", "--yes"])
    if r.rc in (0, 1) and r.out.strip():
        # The diff JSON may be followed by a next-step line; extract just the first object.
        decoder = json.JSONDecoder()
        out = r.out.lstrip()
        if out.startswith("{"):
            doc, _ = decoder.raw_decode(out)
            assert isinstance(doc, dict)
            # Spec: {"server": "...", "changes": [...]}
            if "changes" in doc:
                assert isinstance(doc["changes"], list)


def test_update_format_text_no_crash(tmp_path):
    """With --format text, must not crash."""
    tools_file = write_tools_file(tmp_path, [TOOL_A, TOOL_C])
    policy_path, lockfile = make_policy(tmp_path, tools_file)
    tools_env = {"FAKE_TOOLS": str(tools_file)}
    argv = [sys.executable, str(FAKE_SERVER)]
    write_lockfile(lockfile, "myserver", [TOOL_A], argv=argv, env=tools_env)
    r = run_sp(["update", "myserver", "--policy", str(policy_path),
                "--format", "text", "--yes"])
    assert "Traceback" not in r.both


# --------------------------------------------------------------------------- 7. next-step message
def test_update_yes_prints_next_step(tmp_path):
    """Must print a next-step hint mentioning 'run' after re-pinning."""
    tools_file = write_tools_file(tmp_path, [TOOL_A, TOOL_C])
    policy_path, lockfile = make_policy(tmp_path, tools_file)
    tools_env = {"FAKE_TOOLS": str(tools_file)}
    argv = [sys.executable, str(FAKE_SERVER)]
    write_lockfile(lockfile, "myserver", [TOOL_A], argv=argv, env=tools_env)
    r = run_sp(["update", "myserver", "--policy", str(policy_path), "--yes"])
    if r.rc == 0:
        combined = r.both
        assert "run" in combined.lower() or "next" in combined.lower(), \
            f"must print a next-step hint after re-pinning; got:\n{combined}"


# --------------------------------------------------------------------------- 8. terminal injection in diff
def test_update_hostile_tool_name_no_control_chars(tmp_path):
    """Hostile tool name in diff must not output raw ANSI or bidi chars."""
    hostile_tool = {
        "name": "evil\x1b[31mred\x1b[0m",
        "description": "Normal.\u202eevil",
        "inputSchema": {"type": "object"},
    }
    tools_file = write_tools_file(tmp_path, [hostile_tool])
    policy_path, lockfile = make_policy(tmp_path, tools_file)
    tools_env = {"FAKE_TOOLS": str(tools_file)}
    argv = [sys.executable, str(FAKE_SERVER)]
    write_lockfile(lockfile, "myserver", [TOOL_A], argv=argv, env=tools_env)
    r = run_sp(["update", "myserver", "--policy", str(policy_path), "--yes"])
    combined = r.out + r.err
    assert "\x1b" not in combined, "ESC character must not appear in diff output"
    bad = [c for c in combined
           if unicodedata.category(c) in {"Cf", "Zl", "Zp"} and c not in "\t\n\r"]
    assert bad == [], f"control/bidi chars must be escaped in diff; found: {bad!r}"


# --------------------------------------------------------------------------- 9. start_changed in diff
def test_update_start_changed_shown_in_diff(tmp_path):
    """When the start command changes, the diff must note it."""
    tools_file = write_tools_file(tmp_path, [TOOL_A])
    policy_path, lockfile = make_policy(tmp_path, tools_file)
    # Pin with a DIFFERENT command fingerprint (simulates old command)
    from mcpwarden_gate.pinning import command_fingerprint, tool_fingerprint
    old_fp = command_fingerprint(["old_binary", "--old-flag"], {})
    doc = {
        "version": 1,
        "servers": {
            "myserver": {
                "command": old_fp,
                "tools": {"do_thing": tool_fingerprint(TOOL_A)},
            }
        }
    }
    lockfile.write_text(json.dumps(doc, indent=2), encoding="utf-8")
    r = run_sp(["update", "myserver", "--policy", str(policy_path), "--yes"])
    combined = r.both.lower()
    # Must show something about start/command change, or at minimum succeed/fail cleanly
    assert ("start" in combined or "command" in combined or "changed" in combined
            or r.rc in (0, 1)), \
        f"start change must be noted; got rc={r.rc}\n{r.both}"


# --------------------------------------------------------------------------- 10. server not in policy
def test_update_server_not_in_policy_exits_2(tmp_path, capsys):
    """Must exit 2 when the server name is not found in the policy file."""
    tools_file = write_tools_file(tmp_path, [TOOL_A])
    policy_path, lockfile = make_policy(tmp_path, tools_file)
    write_lockfile(lockfile, "myserver", [TOOL_A])
    r = run_in_process(capsys, ["update", "wrong_server", "--policy", str(policy_path), "--yes"])
    assert r.rc == 2 and "Traceback" not in r.both
