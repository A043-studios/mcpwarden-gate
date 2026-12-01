"""Tests for B5: sandbox-exec / bwrap sandbox starter (SPEC-b5.md).

Unit-tests only — no subprocess starts, no OS sandbox invoked.
"""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import pytest

from mcpwarden_gate.sandbox import SandboxError, sandbox_command, sandbox_type


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _cfg(sandbox="none", name="srv"):
    return SimpleNamespace(sandbox=sandbox, name=name)


STATE = Path("/tmp/mcpgate_b5_test_state")
CMD = ["python", "-c", "pass"]


# ---------------------------------------------------------------------------
# sandbox = "none" always returns the original command unchanged
# ---------------------------------------------------------------------------

def test_none_returns_cmd_unchanged():
    result = sandbox_command(CMD, _cfg("none"), STATE)
    assert result == CMD
    assert result is not CMD  # a copy


def test_none_does_not_call_any_platform_code():
    # Even on an unsupported platform, "none" must not raise
    with mock.patch.object(sys, "platform", "plan9"):
        result = sandbox_command(CMD, _cfg("none"), STATE)
    assert result == CMD


# ---------------------------------------------------------------------------
# macOS (sandbox-exec)
# ---------------------------------------------------------------------------

class TestMacOS:
    @pytest.fixture(autouse=True)
    def _patch_platform(self):
        with mock.patch.object(sys, "platform", "darwin"):
            yield

    def test_auto_prepends_sandbox_exec(self, tmp_path):
        result = sandbox_command(CMD, _cfg("auto"), tmp_path)
        assert result[0] == "/usr/bin/sandbox-exec"
        assert result[1] == "-f"
        assert result[1:3] == ["-f", result[2]]
        assert result[3:] == CMD

    def test_strict_prepends_sandbox_exec(self, tmp_path):
        result = sandbox_command(CMD, _cfg("strict"), tmp_path)
        assert result[0] == "/usr/bin/sandbox-exec"

    def test_profile_file_written(self, tmp_path):
        sandbox_command(CMD, _cfg("auto", name="myserver"), tmp_path)
        sb_dir = tmp_path / "sandbox"
        profiles = list(sb_dir.glob("*.sb"))
        assert len(profiles) == 1
        content = profiles[0].read_text()
        assert "(version 1)" in content
        assert "(deny default)" in content

    def test_profile_allows_state_dir(self, tmp_path):
        sandbox_command(CMD, _cfg("auto"), tmp_path)
        sb_dir = tmp_path / "sandbox"
        profile = next(sb_dir.glob("*.sb")).read_text()
        assert str(tmp_path) in profile

    def test_profile_no_network_allow(self, tmp_path):
        sandbox_command(CMD, _cfg("auto"), tmp_path)
        sb_dir = tmp_path / "sandbox"
        profile = next(sb_dir.glob("*.sb")).read_text()
        assert "(allow network" not in profile

    def test_profile_server_name_sanitised(self, tmp_path):
        sandbox_command(CMD, _cfg("auto", name="bad/../name"), tmp_path)
        sb_dir = tmp_path / "sandbox"
        profiles = list(sb_dir.glob("*.sb"))
        assert len(profiles) == 1
        # file name must not contain ..
        assert ".." not in profiles[0].name

    def test_sandbox_type_darwin(self, tmp_path):
        with mock.patch("os.path.exists", return_value=True):
            st = sandbox_type(CMD, _cfg("auto"), tmp_path)
        assert st == "sandbox-exec"

    def test_sandbox_type_none_returns_none(self, tmp_path):
        st = sandbox_type(CMD, _cfg("none"), tmp_path)
        assert st == "none"


# ---------------------------------------------------------------------------
# Linux (bwrap)
# ---------------------------------------------------------------------------

class TestLinux:
    @pytest.fixture(autouse=True)
    def _patch_platform(self):
        with mock.patch.object(sys, "platform", "linux"):
            yield

    def test_auto_uses_bwrap_when_available(self, tmp_path):
        with mock.patch("shutil.which", return_value="/usr/bin/bwrap"):
            result = sandbox_command(CMD, _cfg("auto"), tmp_path)
        assert result[0] == "/usr/bin/bwrap"
        assert "--unshare-net" in result
        assert "--unshare-pid" in result
        assert "--ro-bind" in result
        assert CMD[-1] in result

    def test_bwrap_binds_state_dir(self, tmp_path):
        with mock.patch("shutil.which", return_value="/usr/bin/bwrap"):
            result = sandbox_command(CMD, _cfg("auto"), tmp_path)
        assert str(tmp_path) in result

    def test_auto_falls_back_to_no_sandbox_when_bwrap_missing(self, tmp_path, capsys):
        with mock.patch("shutil.which", return_value=None):
            result = sandbox_command(CMD, _cfg("auto"), tmp_path)
        assert result == CMD
        captured = capsys.readouterr()
        assert "warning" in captured.err.lower() or "sandbox" in captured.err.lower()

    def test_strict_raises_when_bwrap_missing(self, tmp_path):
        with mock.patch("shutil.which", return_value=None):
            with pytest.raises(SandboxError):
                sandbox_command(CMD, _cfg("strict"), tmp_path)

    def test_sandbox_type_linux_bwrap(self, tmp_path):
        with mock.patch("shutil.which", return_value="/usr/bin/bwrap"):
            st = sandbox_type(CMD, _cfg("auto"), tmp_path)
        assert st == "bwrap"

    def test_sandbox_type_linux_no_bwrap(self, tmp_path):
        with mock.patch("shutil.which", return_value=None):
            st = sandbox_type(CMD, _cfg("auto"), tmp_path)
        assert st == "none"


# ---------------------------------------------------------------------------
# Unsupported platform
# ---------------------------------------------------------------------------

class TestUnsupportedPlatform:
    @pytest.fixture(autouse=True)
    def _patch_platform(self):
        with mock.patch.object(sys, "platform", "freebsd14"):
            yield

    def test_auto_warns_and_returns_original_cmd(self, tmp_path, capsys):
        result = sandbox_command(CMD, _cfg("auto"), tmp_path)
        assert result == CMD
        captured = capsys.readouterr()
        assert "warning" in captured.err.lower() or "sandbox" in captured.err.lower()

    def test_strict_raises_sandbox_error(self, tmp_path):
        with pytest.raises(SandboxError):
            sandbox_command(CMD, _cfg("strict"), tmp_path)


# ---------------------------------------------------------------------------
# Config parsing: sandbox field in policy TOML
# ---------------------------------------------------------------------------

def test_config_loads_sandbox_field(tmp_path):
    from mcpwarden_gate.config import Policy
    toml = """\
[gateway]
audit_log = "audit.jsonl"

[servers.srv]
command = ["echo", "hi"]
sandbox = "auto"
"""
    pol = Policy.from_bytes(tmp_path / "gateway.toml", toml.encode())
    assert pol.servers["srv"].sandbox == "auto"


def test_config_sandbox_defaults_to_none(tmp_path):
    from mcpwarden_gate.config import Policy
    toml = """\
[gateway]
audit_log = "audit.jsonl"

[servers.srv]
command = ["echo", "hi"]
"""
    pol = Policy.from_bytes(tmp_path / "gateway.toml", toml.encode())
    assert pol.servers["srv"].sandbox == "none"


def test_config_rejects_invalid_sandbox_value(tmp_path):
    from mcpwarden_gate.config import Policy
    toml = """\
[gateway]
audit_log = "audit.jsonl"

[servers.srv]
command = ["echo", "hi"]
sandbox = "maybe"
"""
    with pytest.raises(ValueError, match="sandbox"):
        Policy.from_bytes(tmp_path / "gateway.toml", toml.encode())


def test_config_accepts_strict(tmp_path):
    from mcpwarden_gate.config import Policy
    toml = """\
[gateway]
audit_log = "audit.jsonl"

[servers.srv]
command = ["echo", "hi"]
sandbox = "strict"
"""
    pol = Policy.from_bytes(tmp_path / "gateway.toml", toml.encode())
    assert pol.servers["srv"].sandbox == "strict"
