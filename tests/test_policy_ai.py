"""Comprehensive tests for src/mcpwarden_gate/policy_ai.py and the /api/v1/policy-ai/* HTTP endpoints."""

from __future__ import annotations

import json
import os
import pathlib
import sys
import tempfile
import threading
import types
import unittest
from http.client import HTTPConnection
from unittest.mock import MagicMock, patch

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

VALID_TOML = '[gateway]\nowner = "test@example.com"\negress_allow = ["api.example.com"]\n'
INVALID_TOML = "this is not valid toml ][["


def _make_fake_anthropic(response_text: str) -> types.ModuleType:
    fake_content = MagicMock()
    fake_content.text = response_text
    fake_message = MagicMock()
    fake_message.content = [fake_content]
    fake_client = MagicMock()
    fake_client.messages.create.return_value = fake_message
    mod = MagicMock()
    mod.Anthropic.return_value = fake_client
    return mod


# ===========================================================================
# Unit tests: is_available / availability_reason
# ===========================================================================

class TestAvailability(unittest.TestCase):

    def test_no_sdk_returns_false(self):
        from mcpwarden_gate import policy_ai
        with patch.object(policy_ai, "_ANTHROPIC_AVAILABLE", False), \
             patch.object(policy_ai, "_OPENAI_AVAILABLE", False):
            self.assertFalse(policy_ai.is_available())
            self.assertEqual(policy_ai.availability_reason(), "no_sdk")

    def test_sdk_but_no_key_returns_false(self):
        from mcpwarden_gate import policy_ai
        env = {k: v for k, v in os.environ.items() if k != "ANTHROPIC_API_KEY"}
        with patch.object(policy_ai, "_ANTHROPIC_AVAILABLE", True):
            with patch.dict(os.environ, env, clear=True):
                self.assertFalse(policy_ai.is_available())
                self.assertEqual(policy_ai.availability_reason(), "no_key")

    def test_sdk_and_key_returns_true(self):
        from mcpwarden_gate import policy_ai
        with patch.object(policy_ai, "_ANTHROPIC_AVAILABLE", True):
            with patch.dict(os.environ, {"ANTHROPIC_API_KEY": "sk-test"}):
                self.assertTrue(policy_ai.is_available())
                self.assertEqual(policy_ai.availability_reason(), "ok")


# ===========================================================================
# Unit tests: generate_policy
# ===========================================================================

class TestGeneratePolicy(unittest.TestCase):

    def _run(self, response_text: str) -> dict:
        from mcpwarden_gate import policy_ai
        fake = _make_fake_anthropic(response_text)
        with patch.object(policy_ai, "_ANTHROPIC_AVAILABLE", True):
            with patch.dict(os.environ, {"ANTHROPIC_API_KEY": "sk-test"}):
                with patch.object(policy_ai, "anthropic", fake, create=True):
                    return policy_ai.generate_policy("some use case")

    def test_raises_when_no_sdk(self):
        from mcpwarden_gate import policy_ai
        with patch.object(policy_ai, "_ANTHROPIC_AVAILABLE", False):
            with self.assertRaises(policy_ai.PolicyAiError):
                policy_ai.generate_policy("x")

    def test_raises_when_no_key(self):
        from mcpwarden_gate import policy_ai
        env = {k: v for k, v in os.environ.items() if k != "ANTHROPIC_API_KEY"}
        with patch.object(policy_ai, "_ANTHROPIC_AVAILABLE", True):
            with patch.dict(os.environ, env, clear=True):
                with self.assertRaises(policy_ai.PolicyAiError):
                    policy_ai.generate_policy("x")

    def test_invalid_toml_raises(self):
        from mcpwarden_gate import policy_ai
        with self.assertRaises(policy_ai.PolicyAiError) as ctx:
            self._run(INVALID_TOML)
        self.assertIn("TOML", str(ctx.exception))

    def test_parses_explanation(self):
        result = self._run(VALID_TOML + "\nEXPLANATION: foo bar baz")
        self.assertEqual(result["explanation"], "foo bar baz")
        self.assertIn("[gateway]", result["toml"])

    def test_no_explanation_section(self):
        result = self._run(VALID_TOML)
        self.assertEqual(result["explanation"], "")
        self.assertIn("[gateway]", result["toml"])

    def test_toml_stripped(self):
        result = self._run("  \n" + VALID_TOML + "  \nEXPLANATION: x")
        self.assertFalse(result["toml"].startswith(" "))

    def test_api_error_raises_policy_ai_error(self):
        from mcpwarden_gate import policy_ai
        fake = MagicMock()
        fake.Anthropic.return_value.messages.create.side_effect = RuntimeError("network")
        with patch.object(policy_ai, "_ANTHROPIC_AVAILABLE", True):
            with patch.dict(os.environ, {"ANTHROPIC_API_KEY": "sk-test"}):
                with patch.object(policy_ai, "anthropic", fake, create=True):
                    with self.assertRaises(policy_ai.PolicyAiError) as ctx:
                        policy_ai.generate_policy("x")
                    self.assertIn("RuntimeError", str(ctx.exception))

    def test_empty_content_list_raises(self):
        from mcpwarden_gate import policy_ai
        fake = _make_fake_anthropic("")
        fake.Anthropic.return_value.messages.create.return_value.content = []
        with patch.object(policy_ai, "_ANTHROPIC_AVAILABLE", True):
            with patch.dict(os.environ, {"ANTHROPIC_API_KEY": "sk-test"}):
                with patch.object(policy_ai, "anthropic", fake, create=True):
                    with self.assertRaises(policy_ai.PolicyAiError):
                        policy_ai.generate_policy("x")


# ===========================================================================
# Unit tests: write_policy
# ===========================================================================

class TestWritePolicy(unittest.TestCase):

    def test_writes_valid_toml(self):
        from mcpwarden_gate import policy_ai
        with tempfile.TemporaryDirectory() as d:
            dest = str(pathlib.Path(d) / "gateway.toml")
            written = policy_ai.write_policy(VALID_TOML, dest)
            self.assertEqual(written, str(pathlib.Path(dest).resolve()))
            self.assertIn("[gateway]", pathlib.Path(dest).read_text())

    def test_always_ends_with_newline(self):
        from mcpwarden_gate import policy_ai
        with tempfile.TemporaryDirectory() as d:
            dest = str(pathlib.Path(d) / "out.toml")
            policy_ai.write_policy(VALID_TOML.rstrip("\n"), dest)
            self.assertTrue(pathlib.Path(dest).read_text().endswith("\n"))

    def test_creates_parent_directories(self):
        from mcpwarden_gate import policy_ai
        with tempfile.TemporaryDirectory() as d:
            dest = str(pathlib.Path(d) / "nested" / "dir" / "gateway.toml")
            policy_ai.write_policy(VALID_TOML, dest)
            self.assertTrue(pathlib.Path(dest).exists())

    def test_overwrites_existing_file(self):
        from mcpwarden_gate import policy_ai
        with tempfile.TemporaryDirectory() as d:
            dest = pathlib.Path(d) / "gateway.toml"
            dest.write_text("old content\n")
            policy_ai.write_policy(VALID_TOML, str(dest))
            self.assertIn("[gateway]", dest.read_text())
            self.assertNotIn("old content", dest.read_text())

    def test_raises_on_invalid_toml(self):
        from mcpwarden_gate import policy_ai
        with tempfile.TemporaryDirectory() as d:
            dest = str(pathlib.Path(d) / "bad.toml")
            with self.assertRaises(policy_ai.PolicyAiError) as ctx:
                policy_ai.write_policy(INVALID_TOML, dest)
            self.assertIn("TOML", str(ctx.exception))
            self.assertFalse(pathlib.Path(dest).exists())

    def test_raises_on_null_byte_in_path(self):
        from mcpwarden_gate import policy_ai
        with self.assertRaises(policy_ai.PolicyAiError):
            policy_ai.write_policy(VALID_TOML, "/tmp/gate\x00way.toml")

    def test_returns_absolute_path(self):
        from mcpwarden_gate import policy_ai
        with tempfile.TemporaryDirectory() as d:
            dest = str(pathlib.Path(d) / "relative.toml")
            returned = policy_ai.write_policy(VALID_TOML, dest)
            self.assertTrue(pathlib.Path(returned).is_absolute())

    def test_atomic_original_intact_on_permission_error(self):
        """When the parent directory is not writable, write_policy raises without touching the destination."""
        from mcpwarden_gate import policy_ai
        with tempfile.TemporaryDirectory() as outer:
            inner = pathlib.Path(outer) / "locked"
            inner.mkdir()
            dest = inner / "gateway.toml"
            dest.write_text("original\n")
            inner.chmod(0o555)   # read-only dir: cannot create temp file inside
            try:
                with self.assertRaises(policy_ai.PolicyAiError):
                    policy_ai.write_policy(VALID_TOML, str(dest))
                self.assertEqual(dest.read_text(), "original\n")
            finally:
                inner.chmod(0o755)

    def test_no_temp_files_left_behind(self):
        from mcpwarden_gate import policy_ai
        with tempfile.TemporaryDirectory() as d:
            dest = str(pathlib.Path(d) / "gateway.toml")
            policy_ai.write_policy(VALID_TOML, dest)
            files = list(pathlib.Path(d).iterdir())
            self.assertEqual(len(files), 1)
            self.assertEqual(files[0].name, "gateway.toml")


# ===========================================================================
# HTTP endpoint integration tests
# ===========================================================================

ROOT = pathlib.Path(__file__).resolve().parents[1]
_PORT = 19887
_server_started = False
_server_token = ""
_server_csrf = ""
_server_tmpdir: tempfile.TemporaryDirectory | None = None


def _ensure_server():
    import secrets, socket, time
    global _server_started, _server_token, _server_csrf, _server_tmpdir
    if _server_started:
        return
    _server_tmpdir = tempfile.TemporaryDirectory()
    log_file = pathlib.Path(_server_tmpdir.name) / "audit.jsonl"
    log_file.touch()

    for src in (ROOT / "ui" / "src", ROOT / "src"):
        s = str(src)
        if s not in sys.path:
            sys.path.insert(0, s)

    from mcpwarden_ui import server as srv_mod, api as api_mod, policyview

    token = secrets.token_urlsafe(32)
    hub = api_mod.Hub(str(log_file), stale_after=300)
    policy_json = api_mod.dumps(policyview.unknown())

    srv = srv_mod.UIServer(
        _PORT,
        hub,
        token,
        policy_json,
        None,   # handoff
        None,   # inbox
        None,   # static (loads from disk)
        manage=None,
        policy=None,
    )
    _server_token = srv.token.decode("latin-1")
    _server_csrf = srv.csrf

    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()

    for _ in range(40):
        try:
            s = socket.create_connection(("127.0.0.1", _PORT), timeout=0.3)
            s.close()
            break
        except OSError:
            time.sleep(0.1)

    _server_started = True


class TestPolicyAiHttpEndpoints(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        try:
            _ensure_server()
        except Exception as e:
            raise unittest.SkipTest(f"Could not start UIServer: {e}") from e

    def _conn(self) -> HTTPConnection:
        return HTTPConnection("127.0.0.1", _PORT, timeout=5)

    def _auth_headers(self, *, csrf: str = "", origin_ok: bool = True) -> dict:
        hdrs = {
            "Authorization": f"Bearer {_server_token}",
            "Host": f"127.0.0.1:{_PORT}",
        }
        if origin_ok:
            hdrs["Origin"] = f"http://127.0.0.1:{_PORT}"
        else:
            hdrs["Origin"] = "http://evil.example.com"
        if csrf:
            hdrs["X-MWG-CSRF"] = csrf
        return hdrs

    def _get(self, path: str, auth: bool = True) -> tuple[int, dict]:
        c = self._conn()
        hdrs = self._auth_headers() if auth else {"Host": f"127.0.0.1:{_PORT}"}
        c.request("GET", path, headers=hdrs)
        r = c.getresponse()
        try:
            return r.status, json.loads(r.read())
        except Exception:
            return r.status, {}

    def _post(self, path: str, body: dict, *, csrf: str = "", origin_ok: bool = True, auth: bool = True) -> tuple[int, dict]:
        payload = json.dumps(body).encode()
        hdrs = self._auth_headers(csrf=csrf, origin_ok=origin_ok) if auth else {
            "Host": f"127.0.0.1:{_PORT}",
            "Origin": f"http://127.0.0.1:{_PORT}",
        }
        hdrs.update({"Content-Type": "application/json", "Content-Length": str(len(payload))})
        c = self._conn()
        c.request("POST", path, body=payload, headers=hdrs)
        r = c.getresponse()
        try:
            return r.status, json.loads(r.read())
        except Exception:
            return r.status, {}

    # --- /api/v1/policy-ai/status ---

    def test_status_200(self):
        status, body = self._get("/api/v1/policy-ai/status")
        self.assertEqual(status, 200)
        self.assertIn("available", body)
        self.assertIn(body["reason"], ("ok", "no_sdk", "no_key"))

    def test_status_requires_bearer(self):
        status, _ = self._get("/api/v1/policy-ai/status", auth=False)
        self.assertEqual(status, 401)

    def test_status_unavailable_without_key(self):
        from mcpwarden_gate import policy_ai
        env = {k: v for k, v in os.environ.items() if k != "ANTHROPIC_API_KEY"}
        with patch.object(policy_ai, "_ANTHROPIC_AVAILABLE", False), \
             patch.object(policy_ai, "_OPENAI_AVAILABLE", False):
            with patch.dict(os.environ, env, clear=True):
                status, body = self._get("/api/v1/policy-ai/status")
        self.assertEqual(status, 200)
        self.assertFalse(body["available"])
        self.assertEqual(body["reason"], "no_sdk")

    # --- /api/v1/policy-ai/csrf ---

    def test_csrf_returns_server_token(self):
        status, body = self._get("/api/v1/policy-ai/csrf")
        self.assertEqual(status, 200)
        self.assertEqual(body.get("csrf"), _server_csrf)

    def test_csrf_requires_bearer(self):
        status, _ = self._get("/api/v1/policy-ai/csrf", auth=False)
        self.assertEqual(status, 401)

    # --- /api/v1/policy-ai/generate ---

    def test_generate_requires_bearer(self):
        status, _ = self._post("/api/v1/policy-ai/generate", {"description": "x"}, auth=False)
        self.assertEqual(status, 401)

    def test_generate_rejects_cross_origin(self):
        status, _ = self._post("/api/v1/policy-ai/generate", {"description": "x"}, origin_ok=False)
        self.assertEqual(status, 403)

    def test_generate_missing_description_400(self):
        status, _ = self._post("/api/v1/policy-ai/generate", {})
        self.assertEqual(status, 400)

    def test_generate_too_long_description_400(self):
        status, _ = self._post("/api/v1/policy-ai/generate", {"description": "x" * 10_001})
        self.assertEqual(status, 400)

    def test_generate_unavailable_returns_503(self):
        from mcpwarden_gate import policy_ai
        with patch.object(policy_ai, "_ANTHROPIC_AVAILABLE", False):
            status, _ = self._post("/api/v1/policy-ai/generate", {"description": "some agent"})
        self.assertEqual(status, 503)

    def test_generate_success_mocked(self):
        from mcpwarden_gate import policy_ai
        fake = _make_fake_anthropic(VALID_TOML + "\nEXPLANATION: good config")
        with patch.object(policy_ai, "_ANTHROPIC_AVAILABLE", True):
            with patch.dict(os.environ, {"ANTHROPIC_API_KEY": "sk-test"}):
                with patch.object(policy_ai, "anthropic", fake, create=True):
                    status, body = self._post("/api/v1/policy-ai/generate", {"description": "read-only agent"})
        self.assertEqual(status, 200)
        self.assertIn("[gateway]", body.get("toml", ""))
        self.assertEqual(body.get("explanation"), "good config")

    def test_generate_invalid_toml_from_model_returns_500(self):
        from mcpwarden_gate import policy_ai
        fake = _make_fake_anthropic(INVALID_TOML)
        with patch.object(policy_ai, "_ANTHROPIC_AVAILABLE", True):
            with patch.dict(os.environ, {"ANTHROPIC_API_KEY": "sk-test"}):
                with patch.object(policy_ai, "anthropic", fake, create=True):
                    status, body = self._post("/api/v1/policy-ai/generate", {"description": "agent"})
        self.assertEqual(status, 500)
        self.assertIn("error", body)

    # --- /api/v1/policy-ai/save ---

    def test_save_requires_bearer(self):
        status, _ = self._post("/api/v1/policy-ai/save",
                               {"toml": VALID_TOML, "path": "/tmp/x.toml"}, auth=False)
        self.assertEqual(status, 401)

    def test_save_requires_csrf(self):
        status, _ = self._post("/api/v1/policy-ai/save",
                               {"toml": VALID_TOML, "path": "/tmp/x.toml"})
        self.assertEqual(status, 403)

    def test_save_rejects_bad_csrf(self):
        status, _ = self._post("/api/v1/policy-ai/save",
                               {"toml": VALID_TOML, "path": "/tmp/x.toml"},
                               csrf="WRONG")
        self.assertEqual(status, 403)

    def test_save_rejects_cross_origin(self):
        status, _ = self._post("/api/v1/policy-ai/save",
                               {"toml": VALID_TOML, "path": "/tmp/x.toml"},
                               csrf=_server_csrf, origin_ok=False)
        self.assertEqual(status, 403)

    def test_save_missing_toml_400(self):
        status, _ = self._post("/api/v1/policy-ai/save",
                               {"path": "/tmp/x.toml"}, csrf=_server_csrf)
        self.assertEqual(status, 400)

    def test_save_missing_path_400(self):
        status, _ = self._post("/api/v1/policy-ai/save",
                               {"toml": VALID_TOML}, csrf=_server_csrf)
        self.assertEqual(status, 400)

    def test_save_invalid_toml_400(self):
        with tempfile.TemporaryDirectory() as d:
            dest = str(pathlib.Path(d) / "bad.toml")
            status, body = self._post("/api/v1/policy-ai/save",
                                      {"toml": INVALID_TOML, "path": dest},
                                      csrf=_server_csrf)
        self.assertEqual(status, 400)
        self.assertIn("error", body)

    def test_save_writes_file(self):
        with tempfile.TemporaryDirectory() as d:
            dest = str(pathlib.Path(d) / "gateway.toml")
            status, body = self._post("/api/v1/policy-ai/save",
                                      {"toml": VALID_TOML, "path": dest},
                                      csrf=_server_csrf)
            self.assertEqual(status, 200)
            self.assertTrue(body.get("ok"))
            self.assertIn("written", body)
            self.assertIn("[gateway]", pathlib.Path(dest).read_text())

    def test_save_creates_nested_dirs(self):
        with tempfile.TemporaryDirectory() as d:
            dest = str(pathlib.Path(d) / "a" / "b" / "gateway.toml")
            status, body = self._post("/api/v1/policy-ai/save",
                                      {"toml": VALID_TOML, "path": dest},
                                      csrf=_server_csrf)
            self.assertEqual(status, 200)
            self.assertTrue(pathlib.Path(dest).exists())

    def test_save_returned_path_is_absolute(self):
        with tempfile.TemporaryDirectory() as d:
            dest = str(pathlib.Path(d) / "gateway.toml")
            _, body = self._post("/api/v1/policy-ai/save",
                                 {"toml": VALID_TOML, "path": dest},
                                 csrf=_server_csrf)
            self.assertTrue(pathlib.Path(body.get("written", "")).is_absolute())

    def test_save_get_not_allowed(self):
        status, _ = self._get("/api/v1/policy-ai/save")
        self.assertIn(status, (404, 405))


if __name__ == "__main__":
    unittest.main()
