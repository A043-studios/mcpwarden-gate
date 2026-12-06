"""Unit tests for MCPWardenClient using mocked urllib.request.urlopen."""

import io
import json
import unittest
import urllib.error
import urllib.request
from http.client import HTTPMessage
from unittest.mock import MagicMock, patch

from mcpwarden.client import MCPWardenClient, MCPWardenError


def _make_response(payload, *, status=200, content_type="application/json"):
    """Return a mock response compatible with urllib.request.urlopen context manager."""
    if isinstance(payload, (dict, list)):
        body = json.dumps(payload).encode()
    elif isinstance(payload, str):
        body = payload.encode()
    else:
        body = payload

    mock_resp = MagicMock()
    mock_resp.read.return_value = body
    msg = HTTPMessage()
    msg["Content-Type"] = content_type
    mock_resp.headers = msg
    mock_resp.__enter__ = lambda s: s
    mock_resp.__exit__ = MagicMock(return_value=False)
    return mock_resp


def _make_http_error(status: int, body: str = "Unauthorized"):
    exc = urllib.error.HTTPError(
        url="http://localhost:4433/api/v1/sessions",
        code=status,
        msg=body,
        hdrs=HTTPMessage(),
        fp=io.BytesIO(body.encode()),
    )
    return exc


class TestSessionsOk(unittest.TestCase):
    def test_sessions_ok(self):
        expected = [{"id": "s1", "status": "active"}, {"id": "s2", "status": "idle"}]
        with patch("urllib.request.urlopen", return_value=_make_response(expected)):
            client = MCPWardenClient()
            result = client.sessions()
        self.assertEqual(result, expected)
        self.assertIsInstance(result, list)
        self.assertEqual(len(result), 2)

    def test_single_session(self):
        expected = {"id": "s1", "status": "active", "tool_calls": 3}
        with patch("urllib.request.urlopen", return_value=_make_response(expected)):
            client = MCPWardenClient()
            result = client.session("s1")
        self.assertEqual(result["id"], "s1")


class TestSessionsError(unittest.TestCase):
    def test_sessions_error(self):
        with patch("urllib.request.urlopen", side_effect=_make_http_error(401)):
            client = MCPWardenClient()
            with self.assertRaises(MCPWardenError) as ctx:
                client.sessions()
        self.assertEqual(ctx.exception.status_code, 401)

    def test_404_raises_error(self):
        with patch("urllib.request.urlopen", side_effect=_make_http_error(404, "Not Found")):
            client = MCPWardenClient()
            with self.assertRaises(MCPWardenError) as ctx:
                client.session("missing")
        self.assertEqual(ctx.exception.status_code, 404)


class TestGetPolicy(unittest.TestCase):
    def test_get_policy(self):
        toml_str = '[gateway]\nallow_all = false\n'
        with patch(
            "urllib.request.urlopen",
            return_value=_make_response(toml_str, content_type="text/plain"),
        ):
            client = MCPWardenClient()
            result = client.get_policy()
        self.assertIsInstance(result, str)
        self.assertIn("gateway", result)

    def test_set_policy(self):
        response = {"ok": True}
        with patch("urllib.request.urlopen", return_value=_make_response(response)):
            client = MCPWardenClient()
            result = client.set_policy('[gateway]\nallow_all = false\n')
        self.assertTrue(result["ok"])


class TestHealth(unittest.TestCase):
    def test_health(self):
        expected = {"status": "ok", "version": "1.1.0"}
        with patch("urllib.request.urlopen", return_value=_make_response(expected)):
            client = MCPWardenClient()
            result = client.health()
        self.assertIsInstance(result, dict)
        self.assertEqual(result["status"], "ok")

    def test_stats(self):
        expected = {"total_calls": 42, "blocked": 3}
        with patch("urllib.request.urlopen", return_value=_make_response(expected)):
            client = MCPWardenClient()
            result = client.stats()
        self.assertEqual(result["total_calls"], 42)

    def test_cost(self):
        expected = {"total_tokens": 1000, "estimated_usd": 0.02}
        with patch("urllib.request.urlopen", return_value=_make_response(expected)):
            client = MCPWardenClient()
            result = client.cost()
        self.assertIn("total_tokens", result)


if __name__ == "__main__":
    unittest.main()
