"""Tests for the optional OpenTelemetry instrumentation module."""
from __future__ import annotations
import sys
import types
import unittest.mock as mock
from pathlib import Path

import pytest


# ---- setup() returns False when opentelemetry is not installed

def test_setup_returns_false_when_otel_not_available(monkeypatch):
    """setup() must return False gracefully when opentelemetry is not installed."""
    import mcpwarden_gate.telemetry as tel

    # Patch _OTEL_AVAILABLE to simulate missing package
    monkeypatch.setattr(tel, "_OTEL_AVAILABLE", False)
    monkeypatch.setattr(tel, "_initialized", False)

    result = tel.setup("http://localhost:4318", "mcpwarden-gate")
    assert result is False
    assert tel._initialized is False


def test_setup_returns_false_for_empty_endpoint(monkeypatch):
    """setup() must return False when endpoint is empty string."""
    import mcpwarden_gate.telemetry as tel

    monkeypatch.setattr(tel, "_OTEL_AVAILABLE", True)
    monkeypatch.setattr(tel, "_initialized", False)

    result = tel.setup("", "mcpwarden-gate")
    assert result is False


def test_record_call_is_noop_when_not_initialized(monkeypatch):
    """record_call() must not raise when setup() was not called."""
    import mcpwarden_gate.telemetry as tel

    monkeypatch.setattr(tel, "_initialized", False)
    # Should not raise
    tel.record_call(tool="srv.tool", session="abc", decision="allowed", control=None, latency_ms=5.0)


def test_record_session_start_end_noop_when_not_initialized(monkeypatch):
    """record_session_start/end must not raise when not initialized."""
    import mcpwarden_gate.telemetry as tel

    monkeypatch.setattr(tel, "_initialized", False)
    tel.record_session_start("sid1")
    tel.record_session_end("sid1")


# ---- config parses otel_endpoint and otel_service_name

def test_config_otel_fields_default_values():
    """Policy.load() sets default otel_endpoint='' and otel_service_name='mcpwarden-gate'."""
    from mcpwarden_gate.config import Policy
    root = Path(__file__).resolve().parents[1]
    policy = Policy.load(root / "gateway.toml")
    assert policy.otel_endpoint == ""
    assert policy.otel_service_name == "mcpwarden-gate"


def test_config_otel_fields_parsed_from_toml(tmp_path):
    """Policy.from_bytes() correctly parses otel_endpoint and otel_service_name."""
    from mcpwarden_gate.config import Policy

    toml = b"""
[gateway]
owner = "test"
audit_log = "audit.jsonl"
egress_allow = []
otel_endpoint = "http://localhost:4318"
otel_service_name = "my-service"

[servers.demo]
command = ["python3", "demo.py"]

[profiles.default]
allow = []
"""
    policy = Policy.from_bytes(tmp_path / "gateway.toml", toml)
    assert policy.otel_endpoint == "http://localhost:4318"
    assert policy.otel_service_name == "my-service"
