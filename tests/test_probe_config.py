from __future__ import annotations
"""Tests for POST /api/v1/servers/probe-config — validation and TOML snippet generation."""
import re

import pytest

from mcpwarden_ui.server import _build_toml_snippet


# ---- _build_toml_snippet unit tests

def test_probe_config_toml_snippet_stdio():
    snippet = _build_toml_snippet(
        name="filesystem",
        transport="stdio",
        trust="official",
        command=["npx", "-y", "@modelcontextprotocol/server-filesystem", "/tmp"],
        url="",
    )
    assert snippet.startswith("[[servers]]\n")
    assert 'name = "filesystem"' in snippet
    assert 'trust = "official"' in snippet
    assert '"npx"' in snippet
    assert '"-y"' in snippet
    assert '"@modelcontextprotocol/server-filesystem"' in snippet
    assert '"/tmp"' in snippet
    assert 'transport = "http"' not in snippet
    assert snippet.endswith("\n")


def test_probe_config_toml_snippet_http():
    snippet = _build_toml_snippet(
        name="my-server",
        transport="http",
        trust="third_party",
        command=[],
        url="https://example.com/mcp",
    )
    assert '[[servers]]' in snippet
    assert 'name = "my-server"' in snippet
    assert 'trust = "third_party"' in snippet
    assert 'transport = "http"' in snippet
    assert 'url = "https://example.com/mcp"' in snippet


# ---- Validation helpers (tested without HTTP round-trip)

_NAME_RE = re.compile(r'^[A-Za-z0-9_-]+$')


def _validate_probe_config_body(doc: dict) -> str | None:
    """Mirror of server.py _probe_config validation logic. Returns error string or None."""
    if not isinstance(doc, dict):
        return "bad_request"
    name = doc.get("name", "")
    if not isinstance(name, str) or not (1 <= len(name) <= 80) or not _NAME_RE.match(name):
        return "invalid name"
    transport = doc.get("transport", "stdio")
    if transport not in ("stdio", "http"):
        return "invalid transport"
    trust = doc.get("trust", "third_party")
    if trust not in ("official", "community", "third_party"):
        return "invalid trust"
    if transport == "stdio":
        command = doc.get("command", [])
        if not isinstance(command, list) or not command or not all(isinstance(c, str) for c in command):
            return "invalid command"
    else:
        url = doc.get("url", "")
        if not isinstance(url, str):
            return "invalid url"
        if not (url.startswith("https://") or url.startswith("http://127.") or url.startswith("http://localhost")):
            return "invalid url"
    return None


def test_probe_config_validation_bad_name():
    # Empty name
    assert _validate_probe_config_body({"name": "", "transport": "stdio", "command": ["npx"]}) == "invalid name"
    # Name too long
    assert _validate_probe_config_body({"name": "a" * 81, "transport": "stdio", "command": ["npx"]}) == "invalid name"
    # Invalid characters
    assert _validate_probe_config_body({"name": "my server", "transport": "stdio", "command": ["npx"]}) == "invalid name"
    assert _validate_probe_config_body({"name": "my/server", "transport": "stdio", "command": ["npx"]}) == "invalid name"
    # Valid name passes
    assert _validate_probe_config_body({"name": "my-server_1", "transport": "stdio", "command": ["npx"]}) is None


def test_probe_config_validation_bad_transport():
    # Unknown transport
    assert _validate_probe_config_body({"name": "srv", "transport": "websocket", "command": ["npx"]}) == "invalid transport"
    assert _validate_probe_config_body({"name": "srv", "transport": "", "command": ["npx"]}) == "invalid transport"
    # Valid transports pass
    assert _validate_probe_config_body({"name": "srv", "transport": "stdio", "command": ["npx"]}) is None
    assert _validate_probe_config_body({"name": "srv", "transport": "http", "url": "https://example.com/mcp"}) is None
