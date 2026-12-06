"""Tests for src/mcpwarden_gate/siem.py"""

from __future__ import annotations

import hashlib
import hmac
import json
import threading
import time
import urllib.request
from unittest.mock import MagicMock, patch

import pytest

from mcpwarden_gate.siem import (
    ElasticForwarder,
    SiemForwarder,
    SplunkHecForwarder,
    WebhookForwarder,
    build_forwarders,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

class _FakeConfig:
    """Minimal object standing in for a Policy."""
    splunk_hec_url: str = ""
    splunk_hec_token: str = ""
    splunk_index: str = ""
    elastic_url: str = ""
    elastic_index: str = "mcpwarden-gate"
    elastic_api_key: str = ""
    siem_webhook_url: str = ""
    siem_webhook_secret: str = ""


def _make_event() -> dict:
    return {"event": "call_allowed", "ts": 1700000000.0, "session_id": "abcd1234"}


# ---------------------------------------------------------------------------
# test_splunk_forwarder_no_url
# ---------------------------------------------------------------------------

def test_splunk_forwarder_no_url():
    """Empty URL means no HTTP request is made."""
    fwd = SplunkHecForwarder(url="", token="tok")
    with patch("urllib.request.urlopen") as mock_open:
        fwd._send(_make_event())
        mock_open.assert_not_called()


# ---------------------------------------------------------------------------
# test_build_forwarders_empty_config
# ---------------------------------------------------------------------------

def test_build_forwarders_empty_config():
    """No SIEM config returns an empty list."""
    cfg = _FakeConfig()
    result = build_forwarders(cfg)
    assert result == []


# ---------------------------------------------------------------------------
# test_build_forwarders_splunk
# ---------------------------------------------------------------------------

def test_build_forwarders_splunk():
    """Splunk URL set → one SplunkHecForwarder."""
    cfg = _FakeConfig()
    cfg.splunk_hec_url = "https://splunk.example:8088"
    cfg.splunk_hec_token = "tok123"
    result = build_forwarders(cfg)
    assert len(result) == 1
    assert isinstance(result[0], SplunkHecForwarder)
    assert result[0].url == "https://splunk.example:8088"


# ---------------------------------------------------------------------------
# test_webhook_hmac_header
# ---------------------------------------------------------------------------

def test_webhook_hmac_header():
    """When a secret is set the HMAC header is computed correctly."""
    secret = "test-secret"
    fwd = WebhookForwarder(url="https://hook.example/ingest", secret=secret)
    event = _make_event()
    captured_headers: dict = {}

    def _fake_urlopen(req, timeout=None):
        captured_headers.update(dict(req.headers))
        return MagicMock().__enter__.return_value

    with patch("urllib.request.urlopen", side_effect=_fake_urlopen):
        fwd._send(event)

    sig_header = captured_headers.get("X-mcpwarden-signature", "")
    assert sig_header.startswith("sha256=")
    expected_body = json.dumps(event, ensure_ascii=False).encode()
    expected_sig = "sha256=" + hmac.new(
        secret.encode(), expected_body, hashlib.sha256
    ).hexdigest()
    assert sig_header == expected_sig


# ---------------------------------------------------------------------------
# test_elastic_forwarder_no_url
# ---------------------------------------------------------------------------

def test_elastic_forwarder_no_url():
    """Empty URL → no HTTP request."""
    fwd = ElasticForwarder(url="")
    with patch("urllib.request.urlopen") as mock_open:
        fwd._send(_make_event())
        mock_open.assert_not_called()


# ---------------------------------------------------------------------------
# test_forward_is_non_blocking
# ---------------------------------------------------------------------------

def test_forward_is_non_blocking():
    """forward() should return before any network I/O completes (daemon thread)."""
    done = threading.Event()

    class SlowForwarder(SiemForwarder):
        def _send(self, event: dict) -> None:
            time.sleep(0.5)
            done.set()

    fwd = SlowForwarder()
    start = time.monotonic()
    fwd.forward(_make_event())
    elapsed = time.monotonic() - start
    assert elapsed < 0.4, "forward() should return immediately"
    # let the thread finish to avoid orphaned threads in test runner
    done.wait(timeout=2.0)


# ---------------------------------------------------------------------------
# test_build_forwarders_all_three
# ---------------------------------------------------------------------------

def test_build_forwarders_all_three():
    """All three targets configured → three forwarders."""
    cfg = _FakeConfig()
    cfg.splunk_hec_url = "https://splunk.example:8088"
    cfg.splunk_hec_token = "tok"
    cfg.elastic_url = "https://elastic.example:9200"
    cfg.siem_webhook_url = "https://hook.example/ingest"
    result = build_forwarders(cfg)
    assert len(result) == 3
    assert isinstance(result[0], SplunkHecForwarder)
    assert isinstance(result[1], ElasticForwarder)
    assert isinstance(result[2], WebhookForwarder)


# ---------------------------------------------------------------------------
# test_splunk_payload_shape
# ---------------------------------------------------------------------------

def test_splunk_payload_shape():
    """SplunkHecForwarder sends the correct HEC payload structure."""
    fwd = SplunkHecForwarder(
        url="https://splunk.example:8088",
        token="tok",
        index="myindex",
        source="mcpwarden-gate",
        sourcetype="_json",
    )
    event = _make_event()
    sent_data: list[bytes] = []

    def _fake_urlopen(req, timeout=None):
        sent_data.append(req.data)
        return MagicMock().__enter__.return_value

    with patch("urllib.request.urlopen", side_effect=_fake_urlopen):
        fwd._send(event)

    assert sent_data, "urlopen should have been called"
    payload = json.loads(sent_data[0].decode())
    assert payload["event"] == event
    assert payload["index"] == "myindex"
    assert payload["source"] == "mcpwarden-gate"
    assert payload["sourcetype"] == "_json"
    assert payload["time"] == event["ts"]
