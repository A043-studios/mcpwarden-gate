"""Tests for B9 known-limits fixes: H2/M1/M2 (atomic LockFile.save), K2 (TOCTOU _write_atomic), M9 (3-client snippets)."""
from __future__ import annotations

import os
import stat
import tempfile
import threading
from pathlib import Path

import pytest


# ── H2/M1/M2: _save_locked / LockFile.save ────────────────────────────────

def test_save_locked_creates_file(tmp_path):
    from mcpwarden_gate.pinning import _save_locked
    target = tmp_path / "test.lock"
    _save_locked(target, b'{"hello": "world"}')
    assert target.read_bytes() == b'{"hello": "world"}'


def test_save_locked_creates_lock_file(tmp_path):
    from mcpwarden_gate.pinning import _save_locked
    target = tmp_path / "lock.json"
    _save_locked(target, b"data")
    assert (tmp_path / "lock.json.lock").exists()


def test_save_locked_overwrites_atomically(tmp_path):
    from mcpwarden_gate.pinning import _save_locked
    target = tmp_path / "lock.json"
    _save_locked(target, b"first")
    _save_locked(target, b"second")
    assert target.read_bytes() == b"second"


def test_lockfile_save_uses_atomic_write(tmp_path):
    from mcpwarden_gate.pinning import LockFile
    lf = LockFile(servers={"myserver": {"command": "sha256:abc", "tools": {}}})
    out = tmp_path / "mcp.lock"
    lf.save(out)
    assert out.exists()
    # check .lock sentinel was created
    assert (tmp_path / "mcp.lock.lock").exists()


def test_lockfile_save_roundtrip(tmp_path):
    from mcpwarden_gate.pinning import LockFile
    servers = {"s1": {"command": "sha256:aabbcc", "tools": {"mytool": "sha256:ddeeff"}}}
    lf = LockFile(servers=servers)
    out = tmp_path / "mcp.lock"
    lf.save(out)
    loaded = LockFile.load(out)
    assert loaded is not None
    assert loaded.servers == servers


def test_save_locked_concurrent_writes(tmp_path):
    """Concurrent writes must not corrupt the file — final content must be valid."""
    from mcpwarden_gate.pinning import _save_locked
    target = tmp_path / "concurrent.json"
    errors = []

    def writer(payload: bytes):
        try:
            _save_locked(target, payload)
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=writer, args=(f'{{"n":{i}}}'.encode(),)) for i in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert not errors
    # file must contain valid JSON written by one of the threads
    import json
    data = json.loads(target.read_bytes())
    assert "n" in data


# ── K2: _write_atomic symlink guard ───────────────────────────────────────

def test_write_atomic_normal(tmp_path):
    from mcpwarden_gate.__main__ import _write_atomic
    out = str(tmp_path / "output.html")
    _write_atomic(out, b"<html/>")
    assert Path(out).read_bytes() == b"<html/>"


def test_write_atomic_refuses_symlink_destination(tmp_path):
    from mcpwarden_gate.__main__ import _write_atomic
    real = tmp_path / "real.txt"
    real.write_bytes(b"original")
    link = tmp_path / "link.html"
    link.symlink_to(real)

    with pytest.raises(OSError, match="symlink"):
        _write_atomic(str(link), b"attack")

    # original must be untouched
    assert real.read_bytes() == b"original"


def test_write_atomic_new_file_no_symlink(tmp_path):
    """When destination does not exist yet, _write_atomic must succeed."""
    from mcpwarden_gate.__main__ import _write_atomic
    out = str(tmp_path / "new.html")
    _write_atomic(out, b"content")
    assert Path(out).read_bytes() == b"content"


# ── M9: _client_snippets — three separate sections ────────────────────────

def test_client_snippets_three_sections(tmp_path):
    from mcpwarden_gate.__main__ import _client_snippets
    policy_path = str(tmp_path / "gateway.toml")
    result = _client_snippets(policy_path, "myserver")
    assert "Claude Desktop" in result
    assert "Claude Code" in result
    assert "Cursor" in result
    # must appear as three separate blocks
    assert result.count("mcpwarden-gate") >= 3


def test_client_snippets_no_env_hint_without_srv(tmp_path):
    from mcpwarden_gate.__main__ import _client_snippets
    result = _client_snippets(str(tmp_path / "gateway.toml"), "srv")
    assert "export" not in result


def test_client_snippets_env_hint_with_passthrough(tmp_path):
    from mcpwarden_gate.__main__ import _client_snippets
    from types import SimpleNamespace
    srv = SimpleNamespace(env_passthrough=["API_KEY", "TOKEN"])
    result = _client_snippets(str(tmp_path / "gateway.toml"), "srv", srv=srv)
    assert "API_KEY" in result
    assert "TOKEN" in result
    assert "export" in result


def test_client_snippets_no_env_hint_empty_passthrough(tmp_path):
    from mcpwarden_gate.__main__ import _client_snippets
    from types import SimpleNamespace
    srv = SimpleNamespace(env_passthrough=[])
    result = _client_snippets(str(tmp_path / "gateway.toml"), "srv", srv=srv)
    assert "export" not in result


def test_client_snippets_contains_policy_path(tmp_path):
    from mcpwarden_gate.__main__ import _client_snippets
    policy_path = str(tmp_path / "gateway.toml")
    result = _client_snippets(policy_path, "myserver")
    assert os.path.abspath(policy_path) in result
