"""Unit tests for init_wizard.py."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(SRC))

from mcpwarden_gate.init_wizard import KNOWN_SERVERS, generate_policy_toml


def test_generate_policy_toml_basic():
    servers = [
        {"name": "filesystem", "trust": "official",
         "command": ["npx", "-y", "@modelcontextprotocol/server-filesystem", "/tmp"]},
        {"name": "fetch", "trust": "official",
         "command": ["uvx", "mcp-server-fetch"]},
    ]
    toml = generate_policy_toml(servers, "./audit.jsonl")
    assert "filesystem" in toml
    assert "fetch" in toml
    assert "[[servers]]" in toml
    assert "[controls]" in toml


def test_generate_policy_toml_audit_log():
    servers = []
    toml = generate_policy_toml(servers, "/var/log/mcp-audit.jsonl")
    assert '/var/log/mcp-audit.jsonl' in toml
    assert "[audit]" in toml
    assert 'log = "/var/log/mcp-audit.jsonl"' in toml


def test_known_servers_have_required_fields():
    required = {"name", "trust", "command", "description"}
    for srv in KNOWN_SERVERS:
        missing = required - set(srv.keys())
        assert not missing, f"Server {srv.get('name', '?')} is missing fields: {missing}"
        assert isinstance(srv["command"], list), f"command for {srv['name']} must be a list"
        assert len(srv["command"]) > 0, f"command for {srv['name']} must not be empty"
