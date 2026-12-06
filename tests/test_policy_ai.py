"""Unit tests for src/mcpwarden_gate/policy_ai.py."""

import os
import sys
import types
import unittest
from unittest.mock import MagicMock, patch


class TestIsAvailableNoSdk(unittest.TestCase):
    """When the anthropic package is not installed, is_available() returns False."""

    def test_is_available_no_sdk(self):
        # Remove anthropic from sys.modules and reload policy_ai with _ANTHROPIC_AVAILABLE = False
        saved = sys.modules.pop("anthropic", None)
        sys.modules.pop("mcpwarden_gate.policy_ai", None)
        try:
            # Ensure import fails by putting a broken stub
            broken = types.ModuleType("anthropic")
            broken.__spec__ = None  # type: ignore[attr-defined]

            with patch.dict(sys.modules, {"anthropic": None}):  # None triggers ImportError path
                import importlib
                import mcpwarden_gate.policy_ai as pa
                importlib.reload(pa)
                # Temporarily override the flag
                orig = pa._ANTHROPIC_AVAILABLE
                pa._ANTHROPIC_AVAILABLE = False
                try:
                    result = pa.is_available()
                finally:
                    pa._ANTHROPIC_AVAILABLE = orig
                self.assertFalse(result)
        finally:
            if saved is not None:
                sys.modules["anthropic"] = saved
            elif "anthropic" in sys.modules:
                del sys.modules["anthropic"]


class TestIsAvailableNoKey(unittest.TestCase):
    """When SDK is present but ANTHROPIC_API_KEY is not set, is_available() returns False."""

    def test_is_available_no_key(self):
        from mcpwarden_gate import policy_ai
        env = {k: v for k, v in os.environ.items() if k != "ANTHROPIC_API_KEY"}
        with patch.dict(os.environ, env, clear=True):
            with patch.object(policy_ai, "_ANTHROPIC_AVAILABLE", True):
                self.assertFalse(policy_ai.is_available())


class TestGeneratePolicyInvalidToml(unittest.TestCase):
    """If Claude returns non-TOML content, generate_policy raises PolicyAiError."""

    def test_generate_policy_invalid_toml(self):
        from mcpwarden_gate import policy_ai

        # Build a minimal fake anthropic module
        fake_content = MagicMock()
        fake_content.text = "this is not valid toml ][["

        fake_message = MagicMock()
        fake_message.content = [fake_content]

        fake_client = MagicMock()
        fake_client.messages.create.return_value = fake_message

        fake_anthropic_mod = MagicMock()
        fake_anthropic_mod.Anthropic.return_value = fake_client

        with patch.object(policy_ai, "_ANTHROPIC_AVAILABLE", True):
            with patch.dict(os.environ, {"ANTHROPIC_API_KEY": "test-key"}):
                with patch.dict(sys.modules, {"anthropic": fake_anthropic_mod}):
                    with patch.object(policy_ai, "anthropic", fake_anthropic_mod, create=True):
                        with self.assertRaises(policy_ai.PolicyAiError) as ctx:
                            policy_ai.generate_policy("some use case")
                        self.assertIn("TOML", str(ctx.exception))


class TestGeneratePolicyParsesExplanation(unittest.TestCase):
    """Mock response with 'EXPLANATION: foo' → explanation == 'foo'."""

    def test_generate_policy_parses_explanation(self):
        from mcpwarden_gate import policy_ai

        valid_toml = '[gateway]\nowner = "test@example.com"\n'
        response_text = valid_toml + "\nEXPLANATION: foo bar baz"

        fake_content = MagicMock()
        fake_content.text = response_text

        fake_message = MagicMock()
        fake_message.content = [fake_content]

        fake_client = MagicMock()
        fake_client.messages.create.return_value = fake_message

        fake_anthropic_mod = MagicMock()
        fake_anthropic_mod.Anthropic.return_value = fake_client

        with patch.object(policy_ai, "_ANTHROPIC_AVAILABLE", True):
            with patch.dict(os.environ, {"ANTHROPIC_API_KEY": "test-key"}):
                with patch.object(policy_ai, "anthropic", fake_anthropic_mod, create=True):
                    result = policy_ai.generate_policy("some use case")
                    self.assertEqual(result["explanation"], "foo bar baz")
                    self.assertIn("[gateway]", result["toml"])


if __name__ == "__main__":
    unittest.main()
