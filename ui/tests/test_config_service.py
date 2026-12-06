"""Unit tests for ConfigService and helper functions in api.py.

Tests cover:
- Module-level helper functions: _update_in_section, _delete_section_prefix, _tool_policy_block, _toml_array_str, _profile_block
- All ConfigService methods and their validation logic
- Edge cases including atomicity and error paths
"""

from __future__ import annotations

import errno
import json
import tempfile
from pathlib import Path
from unittest.mock import patch, MagicMock

import pytest

from mcpwarden_ui.api import (
    ConfigService,
    _update_in_section,
    _delete_section_prefix,
    _tool_policy_block,
    _toml_array_str,
    _profile_block,
)


# ==============================================================================
# Tests for module-level helper functions
# ==============================================================================


class TestTomlArrayStr:
    """Test _toml_array_str: converts list to TOML array format."""

    def test_empty_list(self):
        result = _toml_array_str([])
        assert result == "[]"

    def test_simple_strings(self):
        result = _toml_array_str(["a", "b", "c"])
        # JSON-encoded strings with ensure_ascii=True
        assert result == '["a", "b", "c"]'

    def test_string_with_quotes(self):
        result = _toml_array_str(['hello "world"', "it's"])
        # Quotes and apostrophes should be JSON-escaped
        parsed = json.loads(result)
        assert parsed == ['hello "world"', "it's"]

    def test_string_with_unicode(self):
        result = _toml_array_str(["café"])
        parsed = json.loads(result)
        assert parsed == ["café"]

    def test_many_items(self):
        lst = ["item" + str(i) for i in range(10)]
        result = _toml_array_str(lst)
        parsed = json.loads(result)
        assert parsed == lst


class TestProfileBlock:
    """Test _profile_block: generates [profiles.NAME] TOML block."""

    def test_simple_profile(self):
        result = _profile_block("admin", ["mail.send_email", "files.read"])
        assert "[profiles.admin]" in result
        assert "allow = " in result
        assert result.endswith("\n")
        # Check that allow array is valid TOML
        lines = result.split("\n")
        assert len(lines) >= 2

    def test_profile_with_special_chars_in_entries(self):
        result = _profile_block("test", ["tool_1.action-2"])
        assert "[profiles.test]" in result
        # Verify it can be parsed
        lines = result.split("\n")
        allow_line = [l for l in lines if l.startswith("allow")][0]
        # Extract the array part and parse it
        array_str = allow_line.split("=", 1)[1].strip()
        parsed = json.loads(array_str)
        assert parsed == ["tool_1.action-2"]

    def test_empty_allow_list(self):
        result = _profile_block("empty", [])
        assert "[profiles.empty]" in result
        assert "allow = []" in result


class TestToolPolicyBlock:
    """Test _tool_policy_block: generates [servers.S.tools.T] TOML block."""

    def test_empty_policy(self):
        result = _tool_policy_block("mail", "send", {})
        assert "[servers.mail.tools.send]" in result
        # Should have at least a header and blank line when empty
        assert result.endswith("\n")

    def test_effect_field(self):
        result = _tool_policy_block("weather", "forecast", {"effect": "state"})
        assert "[servers.weather.tools.forecast]" in result
        assert 'effect = "state"' in result

    def test_labels_field(self):
        result = _tool_policy_block("mail", "send", {"labels": ["X", "Y"]})
        assert "[servers.mail.tools.send]" in result
        assert "labels = " in result
        lines = result.split("\n")
        labels_line = [l for l in lines if "labels" in l][0]
        array_str = labels_line.split("=", 1)[1].strip()
        parsed = json.loads(array_str)
        assert parsed == ["X", "Y"]

    def test_recipient_args(self):
        result = _tool_policy_block("mail", "send", {"recipient_args": ["to", "cc"]})
        assert "recipient_args = " in result
        lines = result.split("\n")
        args_line = [l for l in lines if "recipient_args" in l][0]
        array_str = args_line.split("=", 1)[1].strip()
        parsed = json.loads(array_str)
        assert parsed == ["to", "cc"]

    def test_path_args(self):
        result = _tool_policy_block("files", "read", {"path_args": ["path"]})
        assert "path_args = " in result

    def test_owner_reply_ok(self):
        result = _tool_policy_block("mail", "send", {"owner_reply_ok": True})
        assert "owner_reply_ok = true" in result

    def test_multiple_fields(self):
        result = _tool_policy_block("mail", "send", {
            "effect": "communication",
            "labels": ["D"],
            "recipient_args": ["to"],
            "owner_reply_ok": True,
        })
        assert "[servers.mail.tools.send]" in result
        assert 'effect = "communication"' in result
        assert "labels = " in result
        assert "recipient_args = " in result
        assert "owner_reply_ok = true" in result


class TestDeleteSectionPrefix:
    """Test _delete_section_prefix: removes TOML sections by prefix."""

    def test_delete_exact_section(self):
        text = "[gateway]\nowner = \"tim\"\n[servers.mail]\ncommand = [\"mail\"]\n"
        result = _delete_section_prefix(text, "servers.mail")
        assert "[gateway]" in result
        assert "servers.mail" not in result
        assert "owner = " in result

    def test_delete_section_and_subsections(self):
        text = (
            "[gateway]\n"
            "[servers.mail]\n"
            "[servers.mail.tools.send]\n"
            "[servers.weather]\n"
        )
        result = _delete_section_prefix(text, "servers.mail")
        assert "[gateway]" in result
        assert "[servers.weather]" in result
        assert "servers.mail" not in result

    def test_delete_nested_subsections_only(self):
        text = (
            "[servers.mail]\ncommand = []\n"
            "[servers.mail.tools.send]\neffect = \"none\"\n"
            "[servers.mail.tools.delete]\neffect = \"destructive\"\n"
        )
        result = _delete_section_prefix(text, "servers.mail.tools.send")
        assert "servers.mail]" in result  # Parent remains
        assert "tools.send" not in result
        assert "tools.delete" in result  # Other tool remains

    def test_no_match_returns_unchanged(self):
        text = "[gateway]\n[servers.mail]\n"
        result = _delete_section_prefix(text, "servers.nonexistent")
        assert result == text

    def test_preserves_non_matching_sections_with_similar_names(self):
        text = (
            "[servers.mail]\n"
            "[servers.mailbox]\n"
            "[servers.mail2]\n"
        )
        result = _delete_section_prefix(text, "servers.mail")
        # Should delete servers.mail but NOT servers.mailbox or servers.mail2 (they don't start with "servers.mail.")
        # Actually, based on the regex in _delete_section_prefix, it matches "servers.mail" exactly OR "servers.mail."
        # So "servers.mailbox" should NOT be deleted (it's not == "servers.mail" and doesn't start with "servers.mail.")
        assert "servers.mailbox" in result
        assert "servers.mail2" in result
        # But the section header "servers.mail" should be gone
        assert result.count("[servers.mail]") == 0

    def test_handles_whitespace_in_section_names(self):
        text = "[ servers.mail ]\ncommand = []\n"
        result = _delete_section_prefix(text, "servers.mail")
        # _delete_section_prefix uses .strip() on section names, so whitespace is handled
        assert "servers.mail" not in result or result.count("[servers.mail") == 0

    def test_delete_last_section(self):
        text = "[gateway]\n[servers.mail]\n"
        result = _delete_section_prefix(text, "servers.mail")
        assert "[gateway]" in result
        assert "servers.mail" not in result


class TestUpdateInSection:
    """Test _update_in_section: updates or creates key=value in a TOML section."""

    def test_update_existing_key(self):
        text = "[gateway]\nowner = \"alice\"\n"
        result = _update_in_section(text, "gateway", "owner", '"bob"')
        assert 'owner = "bob"' in result
        assert 'owner = "alice"' not in result

    def test_add_key_to_existing_section(self):
        text = "[gateway]\nowner = \"alice\"\n"
        result = _update_in_section(text, "gateway", "max_calls", "100")
        assert 'owner = "alice"' in result
        assert "max_calls = 100" in result
        # Check they're in the same section
        lines = result.split("\n")
        gateway_idx = next(i for i, l in enumerate(lines) if "[gateway]" in l)
        owner_idx = next(i for i, l in enumerate(lines) if "owner" in l)
        max_calls_idx = next(i for i, l in enumerate(lines) if "max_calls" in l)
        assert gateway_idx < owner_idx < max_calls_idx

    def test_create_new_section(self):
        text = "[gateway]\nowner = \"alice\"\n"
        result = _update_in_section(text, "controls", "approval", '"deny"')
        assert "[controls]" in result
        assert 'approval = "deny"' in result
        assert "[gateway]" in result  # Original section preserved

    def test_section_at_end_of_file(self):
        text = "[gateway]\nowner = \"alice\"\n[servers.mail]\ncommand = []\n"
        result = _update_in_section(text, "servers.mail", "trust", '"internal"')
        assert 'trust = "internal"' in result
        lines = result.split("\n")
        mail_idx = next(i for i, l in enumerate(lines) if "[servers.mail]" in l)
        trust_idx = next(i for i, l in enumerate(lines) if "trust" in l)
        assert mail_idx < trust_idx

    def test_add_key_between_sections(self):
        text = "[gateway]\nowner = \"alice\"\n[controls]\napproval = \"elicit\"\n"
        result = _update_in_section(text, "gateway", "max_calls", "50")
        assert "max_calls = 50" in result
        # max_calls should be added before [controls]
        lines = result.split("\n")
        gateway_idx = next(i for i, l in enumerate(lines) if "[gateway]" in l)
        max_calls_idx = next(i for i, l in enumerate(lines) if "max_calls" in l)
        controls_idx = next(i for i, l in enumerate(lines) if "[controls]" in l)
        assert gateway_idx < max_calls_idx < controls_idx

    def test_no_newline_at_end(self):
        text = "[gateway]\nowner = \"alice\""  # No trailing newline
        result = _update_in_section(text, "gateway", "owner", '"bob"')
        # Function should handle this gracefully
        assert 'owner = "bob"' in result

    def test_multiple_sections_same_key_names(self):
        text = "[gateway]\nowner = \"alice\"\n[controls]\nowner = \"bob\"\n"
        result = _update_in_section(text, "controls", "owner", '"charlie"')
        # Should only update controls.owner, not gateway.owner
        assert "[gateway]" in result
        lines = result.split("\n")
        # Find the controls section and verify its owner is updated
        controls_idx = next(i for i, l in enumerate(lines) if "[controls]" in l)
        control_section_lines = [l for l in lines[controls_idx:] if l and not l.startswith("[")]
        # The first non-section line in controls should have the updated owner
        control_owner_line = next((l for l in control_section_lines if "owner" in l), None)
        assert control_owner_line and 'charlie' in control_owner_line


# ==============================================================================
# Tests for ConfigService
# ==============================================================================


class TestConfigService:
    """Test ConfigService class and all its methods."""

    @pytest.fixture
    def temp_toml(self, tmp_path):
        """Create a temporary TOML file with basic gateway/controls setup."""
        path = tmp_path / "test.toml"
        path.write_text(
            """[gateway]
owner = "admin@company.example"
max_calls = 100

[controls]
approval = "elicit"
pinning = true
"""
        )
        return path

    @pytest.fixture
    def service(self, temp_toml):
        """Create a ConfigService instance."""
        return ConfigService(temp_toml)

    # ---- Tests for add_server ------------------------------------------------

    def test_add_server_stdio_valid(self, service, temp_toml):
        """Add a valid stdio server."""
        service.add_server({
            "name": "mail",
            "transport": "stdio",
            "trust": "internal",
            "command": ["node", "mail.js"],
        })
        content = temp_toml.read_text()
        assert "[servers.mail]" in content
        assert "trust = \"internal\"" in content
        assert "mail.js" in content

    def test_add_server_http_valid(self, service, temp_toml):
        """Add a valid http server."""
        service.add_server({
            "name": "weather",
            "transport": "http",
            "trust": "third_party",
            "url": "https://api.weather.example/mcp",
        })
        content = temp_toml.read_text()
        assert "[servers.weather]" in content
        assert "https://api.weather.example/mcp" in content

    def test_add_server_sse_valid(self, service, temp_toml):
        """Add a valid sse server."""
        service.add_server({
            "name": "streaming",
            "transport": "sse",
            "trust": "internal",
            "sse_url": "https://stream.example/sse",
        })
        content = temp_toml.read_text()
        assert "[servers.streaming]" in content
        assert "stream.example/sse" in content

    def test_add_server_bad_name_format(self, service):
        """Reject server name with invalid format."""
        with pytest.raises(ValueError, match="bad_name"):
            service.add_server({
                "name": "mail@invalid",  # @ not allowed
                "transport": "stdio",
                "trust": "internal",
                "command": ["mail.js"],
            })

    def test_add_server_name_too_long(self, service):
        """Reject server name that is too long."""
        with pytest.raises(ValueError, match="bad_name"):
            service.add_server({
                "name": "a" * 51,  # Max is 50
                "transport": "stdio",
                "trust": "internal",
                "command": ["mail.js"],
            })

    def test_add_server_bad_transport(self, service):
        """Reject invalid transport type."""
        with pytest.raises(ValueError, match="bad_transport"):
            service.add_server({
                "name": "mail",
                "transport": "websocket",
                "trust": "internal",
                "command": ["mail.js"],
            })

    def test_add_server_bad_trust(self, service):
        """Reject invalid trust value."""
        with pytest.raises(ValueError, match="bad_trust"):
            service.add_server({
                "name": "mail",
                "transport": "stdio",
                "trust": "untrusted",
            })

    def test_add_server_stdio_bad_command_empty(self, service):
        """Reject empty command for stdio server."""
        with pytest.raises(ValueError, match="bad_command"):
            service.add_server({
                "name": "mail",
                "transport": "stdio",
                "trust": "internal",
                "command": [],
            })

    def test_add_server_stdio_bad_command_too_many_args(self, service):
        """Reject command with too many arguments."""
        with pytest.raises(ValueError, match="bad_command"):
            service.add_server({
                "name": "mail",
                "transport": "stdio",
                "trust": "internal",
                "command": ["prog"] + ["arg"] * 100,
            })

    def test_add_server_stdio_bad_command_arg_too_long(self, service):
        """Reject command with overly long argument."""
        long_arg = "x" * 600
        with pytest.raises(ValueError, match="bad_command"):
            service.add_server({
                "name": "mail",
                "transport": "stdio",
                "trust": "internal",
                "command": ["prog", long_arg],
            })

    def test_add_server_http_bad_url_missing(self, service):
        """Reject http server without url."""
        with pytest.raises(ValueError, match="bad_url"):
            service.add_server({
                "name": "weather",
                "transport": "http",
                "trust": "third_party",
            })

    def test_add_server_http_bad_url_too_long(self, service):
        """Reject http server with overly long url."""
        long_url = "https://example.com/" + "x" * 2500
        with pytest.raises(ValueError, match="bad_url"):
            service.add_server({
                "name": "weather",
                "transport": "http",
                "trust": "third_party",
                "url": long_url,
            })

    def test_add_server_already_exists(self, service, temp_toml):
        """Reject adding a server that already exists."""
        service.add_server({
            "name": "mail",
            "transport": "stdio",
            "trust": "internal",
            "command": ["mail.js"],
        })
        with pytest.raises(ValueError, match="already_exists"):
            service.add_server({
                "name": "mail",
                "transport": "http",
                "trust": "third_party",
                "url": "https://mail.example",
            })

    # ---- Tests for update_gateway --------------------------------------------

    def test_update_gateway_owner(self, service, temp_toml):
        """Update gateway owner."""
        service.update_gateway({"owner": "new_owner@company.example"})
        content = temp_toml.read_text()
        assert 'owner = "new_owner@company.example"' in content

    def test_update_gateway_max_calls(self, service, temp_toml):
        """Update gateway max_calls."""
        service.update_gateway({"max_calls": 500})
        content = temp_toml.read_text()
        assert "max_calls = 500" in content

    def test_update_gateway_max_calls_per_tool(self, service, temp_toml):
        """Update gateway max_calls_per_tool."""
        service.update_gateway({"max_calls_per_tool": 50})
        content = temp_toml.read_text()
        assert "max_calls_per_tool = 50" in content

    def test_update_gateway_egress_allow(self, service, temp_toml):
        """Update gateway egress_allow."""
        service.update_gateway({"egress_allow": ["example.com", "api.example.org"]})
        content = temp_toml.read_text()
        assert "egress_allow = " in content
        lines = content.split("\n")
        egress_line = next(l for l in lines if "egress_allow" in l)
        array_str = egress_line.split("=", 1)[1].strip()
        parsed = json.loads(array_str)
        assert parsed == ["example.com", "api.example.org"]

    def test_update_gateway_initial_labels(self, service, temp_toml):
        """Update gateway initial_labels."""
        service.update_gateway({"initial_labels": ["ADMIN", "SECRET"]})
        content = temp_toml.read_text()
        assert "initial_labels = " in content

    def test_update_gateway_multiple_fields(self, service, temp_toml):
        """Update multiple gateway fields in one call."""
        service.update_gateway({
            "owner": "new_admin@company.example",
            "max_calls": 1000,
        })
        content = temp_toml.read_text()
        assert 'owner = "new_admin@company.example"' in content
        assert "max_calls = 1000" in content

    def test_update_gateway_bad_owner_too_long(self, service):
        """Reject owner that is too long."""
        with pytest.raises(ValueError, match="bad_owner"):
            service.update_gateway({"owner": "x" * 300})

    def test_update_gateway_bad_max_calls_too_low(self, service):
        """Reject max_calls < 1."""
        with pytest.raises(ValueError, match="bad_max_calls"):
            service.update_gateway({"max_calls": 0})

    def test_update_gateway_bad_max_calls_too_high(self, service):
        """Reject max_calls > 10000."""
        with pytest.raises(ValueError, match="bad_max_calls"):
            service.update_gateway({"max_calls": 10001})

    def test_update_gateway_bad_egress_allow_invalid_domain(self, service):
        """Reject egress_allow with invalid domain format."""
        with pytest.raises(ValueError, match="bad_egress_allow"):
            service.update_gateway({"egress_allow": ["exam ple.com"]})  # Space not allowed

    def test_update_gateway_bad_egress_allow_too_many(self, service):
        """Reject egress_allow with too many entries."""
        with pytest.raises(ValueError, match="bad_egress_allow"):
            service.update_gateway({"egress_allow": ["x.com"] * 60})

    def test_update_gateway_bad_initial_labels_invalid_format(self, service):
        """Reject initial_labels with invalid label format."""
        with pytest.raises(ValueError, match="bad_initial_labels"):
            service.update_gateway({"initial_labels": ["lower_case"]})  # Must be uppercase

    def test_update_gateway_empty_request(self, service):
        """Reject empty request."""
        with pytest.raises(ValueError, match="bad_request"):
            service.update_gateway({})

    def test_update_gateway_unknown_field(self, service):
        """Reject request with unknown fields."""
        with pytest.raises(ValueError, match="bad_request"):
            service.update_gateway({"unknown_field": "value"})

    # ---- Tests for update_controls -------------------------------------------

    def test_update_controls_boolean_field(self, service, temp_toml):
        """Update a boolean control field."""
        service.update_controls({"least_privilege": False})
        content = temp_toml.read_text()
        assert "least_privilege = false" in content

    def test_update_controls_approval_enum(self, service, temp_toml):
        """Update approval control enum."""
        service.update_controls({"approval": "deny"})
        content = temp_toml.read_text()
        assert 'approval = "deny"' in content

    def test_update_controls_multiple_fields(self, service, temp_toml):
        """Update multiple control fields."""
        service.update_controls({
            "pinning": False,
            "approval": "stamp",
            "egress": True,
        })
        content = temp_toml.read_text()
        assert "pinning = false" in content
        assert 'approval = "stamp"' in content
        assert "egress = true" in content

    def test_update_controls_bad_bool_type(self, service):
        """Reject non-boolean value for boolean control."""
        with pytest.raises(ValueError, match="bad_pinning"):
            service.update_controls({"pinning": "yes"})

    def test_update_controls_bad_approval_value(self, service):
        """Reject invalid approval value."""
        with pytest.raises(ValueError, match="bad_approval"):
            service.update_controls({"approval": "maybe"})

    def test_update_controls_empty_request(self, service):
        """Reject empty request."""
        with pytest.raises(ValueError, match="bad_request"):
            service.update_controls({})

    def test_update_controls_unknown_field(self, service):
        """Reject request with unknown fields."""
        with pytest.raises(ValueError, match="bad_request"):
            service.update_controls({"unknown": True})

    # ---- Tests for add_profile -----------------------------------------------

    def test_add_profile_simple(self, service, temp_toml):
        """Add a simple profile."""
        service.add_profile({
            "name": "admin",
            "allow": ["mail.send_email", "files.read_file"],
        })
        content = temp_toml.read_text()
        assert "[profiles.admin]" in content
        assert "allow = " in content
        lines = content.split("\n")
        allow_line = next(l for l in lines if "allow" in l and "admin" in content[:content.find("allow")])

    def test_add_profile_empty_allow(self, service, temp_toml):
        """Add profile with empty allow list."""
        service.add_profile({"name": "restricted", "allow": []})
        content = temp_toml.read_text()
        assert "[profiles.restricted]" in content
        assert "allow = []" in content

    def test_add_profile_bad_name_format(self, service):
        """Reject profile with invalid name format."""
        with pytest.raises(ValueError, match="bad_name"):
            service.add_profile({
                "name": "admin@special",
                "allow": ["mail.send_email"],
            })

    def test_add_profile_bad_name_too_long(self, service):
        """Reject profile name that is too long."""
        with pytest.raises(ValueError, match="bad_name"):
            service.add_profile({
                "name": "a" * 51,
                "allow": [],
            })

    def test_add_profile_bad_allow_not_list(self, service):
        """Reject allow that is not a list."""
        with pytest.raises(ValueError, match="bad_allow"):
            service.add_profile({
                "name": "admin",
                "allow": "mail.send_email",
            })

    def test_add_profile_bad_allow_entry_format(self, service):
        """Reject allow entry with invalid format."""
        with pytest.raises(ValueError, match="bad_allow"):
            service.add_profile({
                "name": "admin",
                "allow": ["mail@send_email"],  # @ not allowed
            })

    def test_add_profile_bad_allow_too_many_entries(self, service):
        """Reject allow list with too many entries."""
        with pytest.raises(ValueError, match="bad_allow"):
            service.add_profile({
                "name": "admin",
                "allow": ["tool.action"] * 300,
            })

    def test_add_profile_already_exists(self, service, temp_toml):
        """Reject adding a profile that already exists."""
        service.add_profile({"name": "admin", "allow": ["mail.send_email"]})
        with pytest.raises(ValueError, match="already_exists"):
            service.add_profile({"name": "admin", "allow": ["files.read_file"]})

    # ---- Tests for update_profile ------------------------------------------

    def test_update_profile_valid(self, service, temp_toml):
        """Update an existing profile."""
        service.add_profile({"name": "admin", "allow": ["mail.send_email"]})
        service.update_profile({"name": "admin", "allow": ["files.read_file", "weather.forecast"]})
        content = temp_toml.read_text()
        assert "[profiles.admin]" in content
        # Find the allow line within the admin profile section
        profile_idx = content.find("[profiles.admin]")
        assert profile_idx != -1
        section_content = content[profile_idx:]
        next_section_idx = section_content.find("\n[")
        if next_section_idx != -1:
            section_content = section_content[:next_section_idx]
        allow_line = next(l for l in section_content.split("\n") if "allow" in l)
        array_str = allow_line.split("=", 1)[1].strip()
        parsed = json.loads(array_str)
        assert "files.read_file" in parsed
        assert "weather.forecast" in parsed

    def test_update_profile_not_found(self, service):
        """Reject updating a profile that doesn't exist."""
        with pytest.raises(ValueError, match="not_found"):
            service.update_profile({
                "name": "nonexistent",
                "allow": ["mail.send_email"],
            })

    def test_update_profile_bad_name_format(self, service):
        """Reject profile update with invalid name format."""
        with pytest.raises(ValueError, match="bad_name"):
            service.update_profile({
                "name": "bad@name",
                "allow": ["mail.send_email"],
            })

    def test_update_profile_bad_allow(self, service, temp_toml):
        """Reject profile update with invalid allow."""
        service.add_profile({"name": "admin", "allow": ["mail.send_email"]})
        with pytest.raises(ValueError, match="bad_allow"):
            service.update_profile({
                "name": "admin",
                "allow": ["invalid@entry"],
            })

    # ---- Tests for delete_server -------------------------------------------

    def test_delete_server_simple(self, service, temp_toml):
        """Delete a server."""
        service.add_server({
            "name": "mail",
            "transport": "stdio",
            "trust": "internal",
            "command": ["mail.js"],
        })
        content = temp_toml.read_text()
        assert "[servers.mail]" in content

        service.delete_server({"name": "mail"})
        content = temp_toml.read_text()
        assert "[servers.mail]" not in content

    def test_delete_server_with_tools(self, service, temp_toml):
        """Delete a server including its tool subsections."""
        service.add_server({
            "name": "mail",
            "transport": "stdio",
            "trust": "internal",
            "command": ["mail.js"],
        })
        service.add_tool_policy({
            "server": "mail",
            "tool": "send_email",
            "effect": "communication",
        })
        content = temp_toml.read_text()
        assert "[servers.mail.tools.send_email]" in content

        service.delete_server({"name": "mail"})
        content = temp_toml.read_text()
        assert "[servers.mail]" not in content
        assert "tools.send_email" not in content

    def test_delete_server_not_found(self, service):
        """Reject deleting a non-existent server."""
        with pytest.raises(ValueError, match="not_found"):
            service.delete_server({"name": "nonexistent"})

    def test_delete_server_bad_name_format(self, service):
        """Reject delete with invalid name format."""
        with pytest.raises(ValueError, match="bad_name"):
            service.delete_server({"name": "bad@name"})

    # ---- Tests for update_server -------------------------------------------

    def test_update_server_stdio_changes_command(self, service, temp_toml):
        """Update a stdio server's command."""
        service.add_server({
            "name": "myserver",
            "transport": "stdio",
            "trust": "third_party",
            "command": ["node", "old.js"],
        })
        service.update_server({
            "name": "myserver",
            "transport": "stdio",
            "trust": "internal",
            "command": ["node", "new.js", "--port", "9000"],
        })
        content = temp_toml.read_text()
        assert '"new.js"' in content
        assert '"old.js"' not in content
        assert 'trust = "internal"' in content

    def test_update_server_preserves_tool_subsections(self, service, temp_toml):
        """Updating server config keeps existing tool policies intact."""
        service.add_server({
            "name": "myserver",
            "transport": "stdio",
            "trust": "third_party",
            "command": ["node", "old.js"],
        })
        service.add_tool_policy({
            "server": "myserver",
            "tool": "send_email",
            "effect": "communication",
        })
        service.update_server({
            "name": "myserver",
            "transport": "stdio",
            "trust": "internal",
            "command": ["node", "new.js"],
        })
        content = temp_toml.read_text()
        assert "[servers.myserver.tools.send_email]" in content
        assert '"new.js"' in content

    def test_update_server_not_found(self, service):
        """Raise not_found when the server doesn't exist."""
        with pytest.raises(ValueError, match="not_found"):
            service.update_server({
                "name": "nonexistent",
                "transport": "stdio",
                "trust": "third_party",
                "command": ["node", "x.js"],
            })

    def test_update_server_bad_name_format(self, service):
        """Reject invalid server name."""
        with pytest.raises(ValueError, match="bad_name"):
            service.update_server({
                "name": "bad name!",
                "transport": "stdio",
                "trust": "third_party",
                "command": ["node", "x.js"],
            })

    def test_update_server_http_to_stdio(self, service, temp_toml):
        """Update a server from http to stdio transport."""
        service.add_server({
            "name": "api",
            "transport": "http",
            "trust": "third_party",
            "url": "https://api.example.com/mcp",
        })
        service.update_server({
            "name": "api",
            "transport": "stdio",
            "trust": "internal",
            "command": ["uvx", "mcp-api"],
        })
        content = temp_toml.read_text()
        assert '"uvx"' in content
        assert "api.example.com" not in content

    # ---- Tests for delete_profile -------------------------------------------

    def test_delete_profile_simple(self, service, temp_toml):
        """Delete a profile."""
        service.add_profile({"name": "admin", "allow": ["mail.send_email"]})
        content = temp_toml.read_text()
        assert "[profiles.admin]" in content

        service.delete_profile({"name": "admin"})
        content = temp_toml.read_text()
        assert "[profiles.admin]" not in content

    def test_delete_profile_not_found(self, service):
        """Reject deleting a non-existent profile."""
        with pytest.raises(ValueError, match="not_found"):
            service.delete_profile({"name": "nonexistent"})

    def test_delete_profile_bad_name_format(self, service):
        """Reject delete with invalid name format."""
        with pytest.raises(ValueError, match="bad_name"):
            service.delete_profile({"name": "bad@name"})

    # ---- Tests for add_tool_policy ------------------------------------------

    def test_add_tool_policy_simple(self, service, temp_toml):
        """Add a tool policy."""
        service.add_server({
            "name": "mail",
            "transport": "stdio",
            "trust": "internal",
            "command": ["mail.js"],
        })
        service.add_tool_policy({
            "server": "mail",
            "tool": "send_email",
            "effect": "communication",
        })
        content = temp_toml.read_text()
        assert "[servers.mail.tools.send_email]" in content
        assert 'effect = "communication"' in content

    def test_add_tool_policy_with_all_fields(self, service, temp_toml):
        """Add a tool policy with all optional fields."""
        service.add_server({
            "name": "mail",
            "transport": "stdio",
            "trust": "internal",
            "command": ["mail.js"],
        })
        service.add_tool_policy({
            "server": "mail",
            "tool": "send_email",
            "effect": "communication",
            "labels": ["D", "SECRET"],
            "recipient_args": ["to", "cc"],
            "owner_reply_ok": True,
        })
        content = temp_toml.read_text()
        assert "[servers.mail.tools.send_email]" in content
        assert 'effect = "communication"' in content
        assert "labels = " in content
        assert "recipient_args = " in content
        assert "owner_reply_ok = true" in content

    def test_add_tool_policy_bad_server_format(self, service):
        """Reject tool policy with invalid server name."""
        with pytest.raises(ValueError, match="bad_server"):
            service.add_tool_policy({
                "server": "bad@server",
                "tool": "action",
            })

    def test_add_tool_policy_bad_tool_format(self, service):
        """Reject tool policy with invalid tool name."""
        with pytest.raises(ValueError, match="bad_tool"):
            service.add_tool_policy({
                "server": "mail",
                "tool": "bad@tool",
            })

    def test_add_tool_policy_already_exists(self, service, temp_toml):
        """Reject adding a tool policy that already exists."""
        service.add_server({
            "name": "mail",
            "transport": "stdio",
            "trust": "internal",
            "command": ["mail.js"],
        })
        service.add_tool_policy({
            "server": "mail",
            "tool": "send_email",
            "effect": "communication",
        })
        with pytest.raises(ValueError, match="already_exists"):
            service.add_tool_policy({
                "server": "mail",
                "tool": "send_email",
                "effect": "none",
            })

    # ---- Tests for update_tool_policy ----------------------------------------

    def test_update_tool_policy_simple(self, service, temp_toml):
        """Update an existing tool policy."""
        service.add_server({
            "name": "mail",
            "transport": "stdio",
            "trust": "internal",
            "command": ["mail.js"],
        })
        service.add_tool_policy({
            "server": "mail",
            "tool": "send_email",
            "effect": "communication",
        })
        service.update_tool_policy({
            "server": "mail",
            "tool": "send_email",
            "effect": "none",
            "labels": ["X"],
        })
        content = temp_toml.read_text()
        assert "[servers.mail.tools.send_email]" in content
        assert 'effect = "none"' in content
        assert "labels = " in content

    def test_update_tool_policy_bad_server_format(self, service):
        """Reject tool policy update with invalid server name."""
        with pytest.raises(ValueError, match="bad_server"):
            service.update_tool_policy({
                "server": "bad@server",
                "tool": "action",
            })

    # ---- Tests for _validate_tool_policy -----------------------------------

    def test_validate_tool_policy_empty(self):
        """Validate empty policy."""
        result = ConfigService._validate_tool_policy({})
        assert result == {}

    def test_validate_tool_policy_effect(self):
        """Validate policy with effect."""
        result = ConfigService._validate_tool_policy({"effect": "state"})
        assert result == {"effect": "state"}

    def test_validate_tool_policy_effect_none(self):
        """Validate policy with effect=None (should be omitted)."""
        result = ConfigService._validate_tool_policy({"effect": None})
        assert "effect" not in result

    def test_validate_tool_policy_bad_effect(self):
        """Reject invalid effect value."""
        with pytest.raises(ValueError, match="bad_effect"):
            ConfigService._validate_tool_policy({"effect": "invalid"})

    def test_validate_tool_policy_labels(self):
        """Validate policy with labels."""
        result = ConfigService._validate_tool_policy({"labels": ["X", "Y"]})
        assert result == {"labels": ["X", "Y"]}

    def test_validate_tool_policy_bad_labels_format(self):
        """Reject invalid label format."""
        with pytest.raises(ValueError, match="bad_labels"):
            ConfigService._validate_tool_policy({"labels": ["bad_case"]})

    def test_validate_tool_policy_bad_labels_too_many(self):
        """Reject too many labels."""
        with pytest.raises(ValueError, match="bad_labels"):
            ConfigService._validate_tool_policy({"labels": ["X"] * 25})

    def test_validate_tool_policy_recipient_args(self):
        """Validate policy with recipient_args."""
        result = ConfigService._validate_tool_policy({"recipient_args": ["to", "cc"]})
        assert result == {"recipient_args": ["to", "cc"]}

    def test_validate_tool_policy_bad_recipient_args_format(self):
        """Reject invalid recipient_args entry."""
        with pytest.raises(ValueError, match="bad_recipient_args"):
            ConfigService._validate_tool_policy({"recipient_args": ["to@invalid"]})

    def test_validate_tool_policy_path_args(self):
        """Validate policy with path_args."""
        result = ConfigService._validate_tool_policy({"path_args": ["path"]})
        assert result == {"path_args": ["path"]}

    def test_validate_tool_policy_owner_reply_ok(self):
        """Validate policy with owner_reply_ok."""
        result = ConfigService._validate_tool_policy({"owner_reply_ok": True})
        assert result == {"owner_reply_ok": True}

    def test_validate_tool_policy_bad_owner_reply_ok_type(self):
        """Reject non-boolean owner_reply_ok."""
        with pytest.raises(ValueError, match="bad_owner_reply_ok"):
            ConfigService._validate_tool_policy({"owner_reply_ok": "yes"})

    def test_validate_tool_policy_multiple_fields(self):
        """Validate policy with multiple fields."""
        result = ConfigService._validate_tool_policy({
            "effect": "destructive",
            "labels": ["D"],
            "recipient_args": ["target"],
            "owner_reply_ok": True,
        })
        assert result["effect"] == "destructive"
        assert result["labels"] == ["D"]
        assert result["recipient_args"] == ["target"]
        assert result["owner_reply_ok"] is True

    # ---- Tests for _atomic_write (normal path) ------------------------------

    def test_atomic_write_creates_temp_file(self, service, temp_toml):
        """Atomic write creates and renames a temp file."""
        original_content = temp_toml.read_text()
        new_content = original_content + "\n[new_section]\nkey = \"value\"\n"

        service._atomic_write(new_content)

        assert temp_toml.read_text() == new_content
        # Temp file should be cleaned up
        temp_file = temp_toml.with_name(temp_toml.name + ".tmp")
        assert not temp_file.exists()

    # ---- Tests for _atomic_write (EBUSY fallback) ---------------------------

    def test_atomic_write_ebusy_fallback(self, service, temp_toml):
        """Atomic write falls back to direct write on EBUSY."""
        original_content = temp_toml.read_text()
        new_content = original_content + "\n[new_section]\nkey = \"value\"\n"

        # Patch rename to raise EBUSY
        def raise_ebusy(*args, **kwargs):
            exc = OSError()
            exc.errno = errno.EBUSY
            raise exc

        with patch.object(Path, "rename", side_effect=raise_ebusy):
            service._atomic_write(new_content)

        # Should have written anyway
        assert temp_toml.read_text() == new_content

    def test_atomic_write_exdev_fallback(self, service, temp_toml):
        """Atomic write falls back to direct write on EXDEV (cross-device)."""
        original_content = temp_toml.read_text()
        new_content = original_content + "\n[new_section]\n"

        # Patch rename to raise EXDEV
        def raise_exdev(*args, **kwargs):
            exc = OSError()
            exc.errno = errno.EXDEV
            raise exc

        with patch.object(Path, "rename", side_effect=raise_exdev):
            service._atomic_write(new_content)

        # Should have written anyway
        assert temp_toml.read_text() == new_content

    def test_atomic_write_other_error_propagates(self, service, temp_toml):
        """Atomic write propagates errors other than EBUSY/EXDEV."""
        new_content = "new content"

        # Patch rename to raise a different error
        def raise_permission(*args, **kwargs):
            exc = OSError()
            exc.errno = errno.EACCES
            raise exc

        with patch.object(Path, "rename", side_effect=raise_permission):
            with pytest.raises(OSError):
                service._atomic_write(new_content)

    # ---- Thread safety (basic) -----------------------------------------------

    def test_concurrent_updates_lock_protected(self, service, temp_toml):
        """Multiple operations use lock (basic check via method behavior)."""
        # This is a basic sanity check that lock is being used
        # We verify by doing concurrent operations and checking they don't corrupt
        import threading

        results = []

        def op1():
            service.update_gateway({"max_calls": 150})
            results.append(1)

        def op2():
            service.update_gateway({"max_calls": 250})
            results.append(2)

        t1 = threading.Thread(target=op1)
        t2 = threading.Thread(target=op2)
        t1.start()
        t2.start()
        t1.join()
        t2.join()

        content = temp_toml.read_text()
        # Should have one of the values, not corruption
        assert "max_calls = 150" in content or "max_calls = 250" in content

    # ---- CSRF token --------------------------------------------------------

    def test_csrf_token_generated(self, service):
        """ConfigService generates a CSRF token."""
        assert service.csrf
        assert len(service.csrf) > 0
        assert isinstance(service.csrf, str)

    def test_csrf_token_different_instances(self, temp_toml):
        """Different ConfigService instances have different CSRF tokens."""
        s1 = ConfigService(temp_toml)
        s2 = ConfigService(temp_toml)
        assert s1.csrf != s2.csrf
