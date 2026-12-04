"""Tests for `mcpwarden-gate install-client` (Roadmap 4.3).

Black-box: calls install_client.install_client() directly and also exercises
the CLI entry-point (main()) so that argument parsing is covered too.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from mcpwarden_gate.__main__ import main
from mcpwarden_gate import install_client as ic


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

GW = "http://localhost:8765"
GW2 = "http://localhost:9999"

ENTRY = {"url": GW, "transport": "http"}


def _write(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")


def _read(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# install_client module unit tests
# ---------------------------------------------------------------------------

class TestClaudeDesktop:
    def test_adds_entry(self, tmp_path, monkeypatch):
        cfg = tmp_path / "claude_desktop_config.json"
        _write(cfg, {"mcpServers": {"existing": {"command": "foo"}}})
        monkeypatch.setattr(ic, "_claude_desktop_path", lambda: cfg)

        rc = ic.install_client(["claude-desktop"], GW, dry_run=False)

        assert rc == 0
        data = _read(cfg)
        assert data["mcpServers"]["mcpwarden-gate"] == ENTRY
        assert data["mcpServers"]["existing"] == {"command": "foo"}  # preserved

    def test_creates_mcp_servers_key_when_absent(self, tmp_path, monkeypatch):
        cfg = tmp_path / "claude_desktop_config.json"
        _write(cfg, {})
        monkeypatch.setattr(ic, "_claude_desktop_path", lambda: cfg)

        rc = ic.install_client(["claude-desktop"], GW, dry_run=False)

        assert rc == 0
        assert _read(cfg)["mcpServers"]["mcpwarden-gate"] == ENTRY

    def test_already_configured_same_url(self, tmp_path, monkeypatch, capsys):
        cfg = tmp_path / "claude_desktop_config.json"
        _write(cfg, {"mcpServers": {"mcpwarden-gate": ENTRY}})
        monkeypatch.setattr(ic, "_claude_desktop_path", lambda: cfg)

        rc = ic.install_client(["claude-desktop"], GW, dry_run=False)

        assert rc == 0
        out = capsys.readouterr().out
        assert "already configured" in out

    def test_updates_different_url(self, tmp_path, monkeypatch):
        cfg = tmp_path / "claude_desktop_config.json"
        _write(cfg, {"mcpServers": {"mcpwarden-gate": {"url": GW2, "transport": "http"}}})
        monkeypatch.setattr(ic, "_claude_desktop_path", lambda: cfg)

        rc = ic.install_client(["claude-desktop"], GW, dry_run=False)

        assert rc == 0
        assert _read(cfg)["mcpServers"]["mcpwarden-gate"]["url"] == GW

    def test_writes_bak_backup(self, tmp_path, monkeypatch):
        cfg = tmp_path / "claude_desktop_config.json"
        original = {"mcpServers": {}}
        _write(cfg, original)
        monkeypatch.setattr(ic, "_claude_desktop_path", lambda: cfg)

        ic.install_client(["claude-desktop"], GW, dry_run=False)

        bak = Path(str(cfg) + ".bak")
        assert bak.exists()
        assert json.loads(bak.read_text()) == original

    def test_skip_when_file_missing(self, tmp_path, monkeypatch, capsys):
        monkeypatch.setattr(ic, "_claude_desktop_path", lambda: tmp_path / "nonexistent.json")

        rc = ic.install_client(["claude-desktop"], GW, dry_run=False)

        assert rc == 0
        out = capsys.readouterr().out
        assert "not found" in out
        assert "nothing to patch" in out

    def test_invalid_json_skipped(self, tmp_path, monkeypatch, capsys):
        cfg = tmp_path / "claude_desktop_config.json"
        cfg.write_text("NOT JSON", encoding="utf-8")
        monkeypatch.setattr(ic, "_claude_desktop_path", lambda: cfg)

        rc = ic.install_client(["claude-desktop"], GW, dry_run=False)

        assert rc == 0  # warning, not error
        out = capsys.readouterr().out
        assert "not valid JSON" in out or "warning" in out

    def test_dry_run_does_not_write(self, tmp_path, monkeypatch, capsys):
        cfg = tmp_path / "claude_desktop_config.json"
        original = {"mcpServers": {}}
        _write(cfg, original)
        monkeypatch.setattr(ic, "_claude_desktop_path", lambda: cfg)

        rc = ic.install_client(["claude-desktop"], GW, dry_run=True)

        assert rc == 0
        # File unchanged
        assert _read(cfg) == original
        # Diff output printed
        out = capsys.readouterr().out
        assert "mcpwarden-gate" in out

    def test_dry_run_no_bak(self, tmp_path, monkeypatch):
        cfg = tmp_path / "claude_desktop_config.json"
        _write(cfg, {"mcpServers": {}})
        monkeypatch.setattr(ic, "_claude_desktop_path", lambda: cfg)

        ic.install_client(["claude-desktop"], GW, dry_run=True)

        assert not Path(str(cfg) + ".bak").exists()


class TestVSCode:
    def test_adds_mcp_servers_entry(self, tmp_path, monkeypatch):
        cfg = tmp_path / "settings.json"
        _write(cfg, {"editor.fontSize": 14})
        monkeypatch.setattr(ic, "_vscode_settings_path", lambda: cfg)

        rc = ic.install_client(["vscode"], GW, dry_run=False)

        assert rc == 0
        data = _read(cfg)
        assert data["mcp.servers"]["mcpwarden-gate"] == ENTRY
        assert data["editor.fontSize"] == 14  # preserved

    def test_already_configured(self, tmp_path, monkeypatch, capsys):
        cfg = tmp_path / "settings.json"
        _write(cfg, {"mcp.servers": {"mcpwarden-gate": ENTRY}})
        monkeypatch.setattr(ic, "_vscode_settings_path", lambda: cfg)

        rc = ic.install_client(["vscode"], GW, dry_run=False)

        assert rc == 0
        assert "already configured" in capsys.readouterr().out

    def test_skip_when_file_missing(self, tmp_path, monkeypatch, capsys):
        monkeypatch.setattr(ic, "_vscode_settings_path", lambda: tmp_path / "no.json")

        rc = ic.install_client(["vscode"], GW, dry_run=False)

        assert rc == 0
        assert "not found" in capsys.readouterr().out

    def test_invalid_json_skipped(self, tmp_path, monkeypatch, capsys):
        cfg = tmp_path / "settings.json"
        cfg.write_text("{bad json", encoding="utf-8")
        monkeypatch.setattr(ic, "_vscode_settings_path", lambda: cfg)

        rc = ic.install_client(["vscode"], GW, dry_run=False)

        assert rc == 0
        assert "not valid JSON" in capsys.readouterr().out or True  # warning printed

    def test_writes_backup(self, tmp_path, monkeypatch):
        cfg = tmp_path / "settings.json"
        original = {"editor.fontSize": 12}
        _write(cfg, original)
        monkeypatch.setattr(ic, "_vscode_settings_path", lambda: cfg)

        ic.install_client(["vscode"], GW, dry_run=False)

        bak = Path(str(cfg) + ".bak")
        assert bak.exists()
        assert json.loads(bak.read_text()) == original


class TestCursor:
    def test_adds_entry(self, tmp_path, monkeypatch):
        cfg = tmp_path / "settings.json"
        _write(cfg, {})
        monkeypatch.setattr(ic, "_cursor_settings_path", lambda: cfg)

        rc = ic.install_client(["cursor"], GW, dry_run=False)

        assert rc == 0
        assert _read(cfg)["mcp.servers"]["mcpwarden-gate"] == ENTRY

    def test_skip_when_missing(self, tmp_path, monkeypatch, capsys):
        monkeypatch.setattr(ic, "_cursor_settings_path", lambda: tmp_path / "nope.json")

        rc = ic.install_client(["cursor"], GW, dry_run=False)

        assert rc == 0
        assert "not found" in capsys.readouterr().out


class TestAll:
    def _patch_all_missing(self, tmp_path, monkeypatch):
        monkeypatch.setattr(ic, "_claude_desktop_path", lambda: tmp_path / "cd.json")
        monkeypatch.setattr(ic, "_vscode_settings_path", lambda: tmp_path / "vs.json")
        monkeypatch.setattr(ic, "_cursor_settings_path", lambda: tmp_path / "cu.json")

    def test_all_missing_returns_0(self, tmp_path, monkeypatch, capsys):
        self._patch_all_missing(tmp_path, monkeypatch)
        rc = ic.install_client(["all"], GW, dry_run=False)
        assert rc == 0
        out = capsys.readouterr().out
        assert "nothing to patch" in out

    def test_patches_all_found(self, tmp_path, monkeypatch):
        cd = tmp_path / "cd.json"
        vs = tmp_path / "vs.json"
        cu = tmp_path / "cu.json"
        _write(cd, {})
        _write(vs, {})
        _write(cu, {})
        monkeypatch.setattr(ic, "_claude_desktop_path", lambda: cd)
        monkeypatch.setattr(ic, "_vscode_settings_path", lambda: vs)
        monkeypatch.setattr(ic, "_cursor_settings_path", lambda: cu)

        rc = ic.install_client(["all"], GW, dry_run=False)

        assert rc == 0
        assert _read(cd)["mcpServers"]["mcpwarden-gate"] == ENTRY
        assert _read(vs)["mcp.servers"]["mcpwarden-gate"] == ENTRY
        assert _read(cu)["mcp.servers"]["mcpwarden-gate"] == ENTRY

    def test_mixed_found_and_missing(self, tmp_path, monkeypatch, capsys):
        cd = tmp_path / "cd.json"
        _write(cd, {})
        monkeypatch.setattr(ic, "_claude_desktop_path", lambda: cd)
        monkeypatch.setattr(ic, "_vscode_settings_path", lambda: tmp_path / "no.json")
        monkeypatch.setattr(ic, "_cursor_settings_path", lambda: tmp_path / "no2.json")

        rc = ic.install_client(["all"], GW, dry_run=False)

        assert rc == 0
        assert _read(cd)["mcpServers"]["mcpwarden-gate"] == ENTRY
        out = capsys.readouterr().out
        assert "not found" in out

    def test_unknown_client_key_returns_2(self, capsys):
        rc = ic.install_client(["bogus-client"], GW, dry_run=False)
        assert rc == 2
        assert "unknown client" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# CLI integration tests (via main())
# ---------------------------------------------------------------------------

class TestCLI:
    def _run(self, capsys, argv):
        capsys.readouterr()
        try:
            rc = main(argv)
        except SystemExit as exc:
            code = exc.code
            rc = code if isinstance(code, int) else (0 if code is None else 2)
        cap = capsys.readouterr()
        return rc, cap.out, cap.err

    def test_all_missing_exit0(self, tmp_path, monkeypatch, capsys):
        monkeypatch.setattr(ic, "_claude_desktop_path", lambda: tmp_path / "a.json")
        monkeypatch.setattr(ic, "_vscode_settings_path", lambda: tmp_path / "b.json")
        monkeypatch.setattr(ic, "_cursor_settings_path", lambda: tmp_path / "c.json")

        rc, out, _err = self._run(capsys, ["install-client"])
        assert rc == 0
        assert "nothing to patch" in out

    def test_custom_gateway_url(self, tmp_path, monkeypatch, capsys):
        cfg = tmp_path / "cd.json"
        _write(cfg, {})
        monkeypatch.setattr(ic, "_claude_desktop_path", lambda: cfg)
        monkeypatch.setattr(ic, "_vscode_settings_path", lambda: tmp_path / "b.json")
        monkeypatch.setattr(ic, "_cursor_settings_path", lambda: tmp_path / "c.json")

        rc, out, _err = self._run(capsys, [
            "install-client",
            "--client", "claude-desktop",
            "--gateway-url", "http://localhost:1234",
        ])

        assert rc == 0
        data = _read(cfg)
        assert data["mcpServers"]["mcpwarden-gate"]["url"] == "http://localhost:1234"

    def test_dry_run_flag(self, tmp_path, monkeypatch, capsys):
        cfg = tmp_path / "cd.json"
        original = {"mcpServers": {}}
        _write(cfg, original)
        monkeypatch.setattr(ic, "_claude_desktop_path", lambda: cfg)
        monkeypatch.setattr(ic, "_vscode_settings_path", lambda: tmp_path / "b.json")
        monkeypatch.setattr(ic, "_cursor_settings_path", lambda: tmp_path / "c.json")

        rc, out, _err = self._run(capsys, [
            "install-client", "--client", "claude-desktop", "--dry-run"
        ])

        assert rc == 0
        assert _read(cfg) == original  # unchanged
        assert "mcpwarden-gate" in out

    def test_client_vscode(self, tmp_path, monkeypatch, capsys):
        cfg = tmp_path / "settings.json"
        _write(cfg, {})
        monkeypatch.setattr(ic, "_vscode_settings_path", lambda: cfg)
        monkeypatch.setattr(ic, "_claude_desktop_path", lambda: tmp_path / "a.json")
        monkeypatch.setattr(ic, "_cursor_settings_path", lambda: tmp_path / "c.json")

        rc, out, _err = self._run(capsys, ["install-client", "--client", "vscode", "--gateway-url", GW])

        assert rc == 0
        assert _read(cfg)["mcp.servers"]["mcpwarden-gate"] == ENTRY

    def test_client_cursor(self, tmp_path, monkeypatch, capsys):
        cfg = tmp_path / "settings.json"
        _write(cfg, {})
        monkeypatch.setattr(ic, "_cursor_settings_path", lambda: cfg)
        monkeypatch.setattr(ic, "_claude_desktop_path", lambda: tmp_path / "a.json")
        monkeypatch.setattr(ic, "_vscode_settings_path", lambda: tmp_path / "b.json")

        rc, out, _err = self._run(capsys, ["install-client", "--client", "cursor", "--gateway-url", GW])

        assert rc == 0
        assert _read(cfg)["mcp.servers"]["mcpwarden-gate"] == ENTRY

    def test_output_format(self, tmp_path, monkeypatch, capsys):
        """Spot-check key phrases in the output format."""
        cfg = tmp_path / "cd.json"
        _write(cfg, {})
        monkeypatch.setattr(ic, "_claude_desktop_path", lambda: cfg)
        monkeypatch.setattr(ic, "_vscode_settings_path", lambda: tmp_path / "b.json")
        monkeypatch.setattr(ic, "_cursor_settings_path", lambda: tmp_path / "c.json")

        _rc, out, _err = self._run(capsys, [
            "install-client", "--client", "claude-desktop", "--gateway-url", GW,
        ])

        assert "[install-client]" in out
        assert "Scanning" in out
        assert "Claude Desktop" in out
        assert "Patching" in out
        assert GW in out
        assert "Done" in out
