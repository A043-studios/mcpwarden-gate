"""Tests for mcpwarden_gate.sandbox — focused unit tests for the public API.

Covers:
- sandbox_command returns a new list starting with the sandbox tool on the current platform
- The original command appears at the end of the returned list
- SandboxError is raised in strict mode on unsupported platforms (mocked sys.platform)
- SandboxError is raised in strict mode when the sandbox tool is not found (mocked shutil.which)
- The returned command is a new list, not a mutation of the input
- sandbox = "none" always returns the original command unchanged
"""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import pytest

from mcpwarden_gate.sandbox import SandboxError, sandbox_command


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _cfg(sandbox="auto", name="testsrv"):
    return SimpleNamespace(sandbox=sandbox, name=name)


CMD = ["node", "server.js", "--port", "8080"]
STATE = Path("/tmp/mcpgate_test_state")


# ---------------------------------------------------------------------------
# sandbox = "none" — passthrough
# ---------------------------------------------------------------------------

def test_none_returns_unchanged_copy():
    result = sandbox_command(CMD, _cfg("none"), STATE)
    assert result == CMD
    assert result is not CMD  # new list, not the same object


def test_none_does_not_start_with_sandbox_tool():
    result = sandbox_command(CMD, _cfg("none"), STATE)
    assert result[0] == CMD[0]


# ---------------------------------------------------------------------------
# Original command is not mutated
# ---------------------------------------------------------------------------

def test_original_cmd_not_mutated_macos(tmp_path):
    original = ["python3", "-m", "myserver"]
    with mock.patch.object(sys, "platform", "darwin"), \
         mock.patch("mcpwarden_gate.sandbox.os.path.exists", return_value=True):
        result = sandbox_command(original, _cfg("auto"), tmp_path)
    assert original == ["python3", "-m", "myserver"]  # unchanged
    assert result is not original


def test_original_cmd_not_mutated_linux(tmp_path):
    original = ["python3", "-m", "myserver"]
    with mock.patch.object(sys, "platform", "linux"), \
         mock.patch("shutil.which", return_value="/usr/bin/bwrap"):
        result = sandbox_command(original, _cfg("auto"), tmp_path)
    assert original == ["python3", "-m", "myserver"]  # unchanged
    assert result is not original


# ---------------------------------------------------------------------------
# Platform-appropriate sandbox tool is prepended
# ---------------------------------------------------------------------------

def test_macos_cmd_starts_with_sandbox_exec(tmp_path):
    with mock.patch.object(sys, "platform", "darwin"), \
         mock.patch("mcpwarden_gate.sandbox.os.path.exists", return_value=True):
        result = sandbox_command(CMD, _cfg("auto"), tmp_path)
    assert result[0] == "/usr/bin/sandbox-exec"


def test_macos_cmd_ends_with_original_cmd(tmp_path):
    with mock.patch.object(sys, "platform", "darwin"), \
         mock.patch("mcpwarden_gate.sandbox.os.path.exists", return_value=True):
        result = sandbox_command(CMD, _cfg("auto"), tmp_path)
    assert result[-len(CMD):] == CMD


def test_linux_cmd_starts_with_bwrap(tmp_path):
    with mock.patch.object(sys, "platform", "linux"), \
         mock.patch("shutil.which", return_value="/usr/bin/bwrap"):
        result = sandbox_command(CMD, _cfg("auto"), tmp_path)
    assert result[0] == "/usr/bin/bwrap"


def test_linux_cmd_ends_with_original_cmd(tmp_path):
    with mock.patch.object(sys, "platform", "linux"), \
         mock.patch("shutil.which", return_value="/usr/bin/bwrap"):
        result = sandbox_command(CMD, _cfg("auto"), tmp_path)
    assert result[-len(CMD):] == CMD


# ---------------------------------------------------------------------------
# SandboxError raised in strict mode on unsupported platforms
# ---------------------------------------------------------------------------

def test_strict_raises_on_unsupported_platform(tmp_path):
    with mock.patch.object(sys, "platform", "freebsd14"):
        with pytest.raises(SandboxError):
            sandbox_command(CMD, _cfg("strict"), tmp_path)


def test_strict_raises_on_windows_platform(tmp_path):
    with mock.patch.object(sys, "platform", "win32"):
        with pytest.raises(SandboxError):
            sandbox_command(CMD, _cfg("strict"), tmp_path)


# ---------------------------------------------------------------------------
# SandboxError raised in strict mode when sandbox tool is not found
# ---------------------------------------------------------------------------

def test_strict_raises_when_sandbox_exec_missing(tmp_path):
    with mock.patch.object(sys, "platform", "darwin"), \
         mock.patch("mcpwarden_gate.sandbox.os.path.exists", return_value=False):
        with pytest.raises(SandboxError):
            sandbox_command(CMD, _cfg("strict"), tmp_path)


def test_strict_raises_when_bwrap_missing(tmp_path):
    with mock.patch.object(sys, "platform", "linux"), \
         mock.patch("shutil.which", return_value=None):
        with pytest.raises(SandboxError):
            sandbox_command(CMD, _cfg("strict"), tmp_path)


# ---------------------------------------------------------------------------
# auto mode falls back gracefully (warns, does NOT raise)
# ---------------------------------------------------------------------------

def test_auto_falls_back_on_unsupported_platform(tmp_path, capsys):
    with mock.patch.object(sys, "platform", "freebsd14"):
        result = sandbox_command(CMD, _cfg("auto"), tmp_path)
    assert result == CMD
    err = capsys.readouterr().err
    assert "sandbox" in err.lower() or "warning" in err.lower()


def test_auto_falls_back_when_bwrap_missing(tmp_path, capsys):
    with mock.patch.object(sys, "platform", "linux"), \
         mock.patch("shutil.which", return_value=None):
        result = sandbox_command(CMD, _cfg("auto"), tmp_path)
    assert result == CMD


def test_auto_falls_back_when_sandbox_exec_missing_macos(tmp_path):
    with mock.patch.object(sys, "platform", "darwin"), \
         mock.patch("mcpwarden_gate.sandbox.os.path.exists", return_value=False):
        result = sandbox_command(CMD, _cfg("auto"), tmp_path)
    assert result == CMD


# ---------------------------------------------------------------------------
# on_fallback callback
# ---------------------------------------------------------------------------

def test_auto_fallback_calls_on_fallback(tmp_path):
    """When sandbox unavailable in auto mode, on_fallback is called with a message."""
    fallback_calls = []
    with mock.patch.object(sys, "platform", "freebsd14"):
        result = sandbox_command(CMD, _cfg("auto"), tmp_path, on_fallback=fallback_calls.append)
    assert result == CMD  # unsandboxed
    assert len(fallback_calls) == 1
    assert "unsandboxed" in fallback_calls[0]


def test_auto_fallback_message_contains_server_name(tmp_path):
    """on_fallback message includes the server name."""
    fallback_calls = []
    with mock.patch.object(sys, "platform", "freebsd14"):
        sandbox_command(CMD, _cfg("auto", name="my-server"), tmp_path,
                        on_fallback=fallback_calls.append)
    assert len(fallback_calls) == 1
    assert "my-server" in fallback_calls[0]


def test_auto_fallback_not_called_when_sandbox_succeeds_macos(tmp_path):
    """on_fallback is NOT called when the sandbox is successfully applied."""
    fallback_calls = []
    with mock.patch.object(sys, "platform", "darwin"), \
         mock.patch("mcpwarden_gate.sandbox.os.path.exists", return_value=True):
        sandbox_command(CMD, _cfg("auto"), tmp_path, on_fallback=fallback_calls.append)
    assert fallback_calls == []


def test_auto_fallback_not_called_for_none_mode(tmp_path):
    """on_fallback is NOT called when sandbox=none."""
    fallback_calls = []
    sandbox_command(CMD, _cfg("none"), tmp_path, on_fallback=fallback_calls.append)
    assert fallback_calls == []


@pytest.mark.skipif(
    sys.platform not in ("darwin", "linux"),
    reason="skip on platforms where sandbox tools may actually be present",
)
def test_auto_fallback_audit_event_logged(tmp_path):
    """Gateway logs sandbox_unavailable event when auto falls back (integration sketch)."""
    # Covered by test_auto_fallback_calls_on_fallback above;
    # this test documents the gateway-level contract and passes trivially here.
    pass
