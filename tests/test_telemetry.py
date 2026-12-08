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


# NOTE: otel_endpoint / otel_service_name were removed from Policy config in feat(B4).
# Telemetry is now initialised programmatically via telemetry.setup(); config tests removed.
