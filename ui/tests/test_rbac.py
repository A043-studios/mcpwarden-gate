"""Unit tests for mcpwarden_ui.rbac — parse_token, check_permission, TokenRegistry."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
for p in (str(REPO / "ui" / "src"), str(REPO / "src")):
    if p not in sys.path:
        sys.path.insert(0, p)

from mcpwarden_ui.rbac import TokenRegistry, check_permission, parse_token


# =========================================================================== parse_token
def test_parse_token_viewer():
    assert parse_token("viewer:abc") == ("viewer", "abc")


def test_parse_token_admin():
    assert parse_token("admin:xyz") == ("admin", "xyz")


def test_parse_token_approver():
    assert parse_token("approver:secret123") == ("approver", "secret123")


def test_parse_token_bad_format_raises():
    with pytest.raises(ValueError):
        parse_token("badformat")


def test_parse_token_unknown_role_raises():
    with pytest.raises(ValueError):
        parse_token("unknown_role:abc")


def test_parse_token_empty_role_raises():
    with pytest.raises(ValueError):
        parse_token(":secret")


def test_parse_token_preserves_long_secret():
    secret = "a" * 64
    role, s = parse_token(f"admin:{secret}")
    assert role == "admin" and s == secret


# =========================================================================== check_permission
def test_viewer_can_get_model():
    assert check_permission("viewer", "GET", "/api/v1/model") is True


def test_viewer_can_get_health():
    assert check_permission("viewer", "GET", "/api/v1/health") is True


def test_viewer_can_get_sessions():
    assert check_permission("viewer", "GET", "/api/v1/sessions/0123456789abcdef") is True


def test_viewer_cannot_post_inbox():
    assert check_permission("viewer", "POST", "/api/v1/inbox/decide") is False


def test_viewer_cannot_post_config():
    assert check_permission("viewer", "POST", "/api/v1/config/gateway") is False


def test_approver_can_post_inbox():
    assert check_permission("approver", "POST", "/api/v1/inbox/decide") is True


def test_approver_can_get_model():
    assert check_permission("approver", "GET", "/api/v1/model") is True


def test_approver_cannot_post_config():
    assert check_permission("approver", "POST", "/api/v1/config/gateway") is False


def test_admin_can_post_config():
    assert check_permission("admin", "POST", "/api/v1/config/gateway") is True


def test_admin_can_delete_server():
    assert check_permission("admin", "DELETE", "/api/v1/config/servers/foo") is True


def test_admin_can_get_anything():
    assert check_permission("admin", "GET", "/api/v1/model") is True
    assert check_permission("admin", "GET", "/api/v1/health") is True


def test_unknown_role_is_denied():
    assert check_permission("superuser", "GET", "/api/v1/model") is False


# =========================================================================== TokenRegistry
def test_registry_lookup_returns_role_for_registered_token():
    reg = TokenRegistry()
    reg.add("mytoken", "admin")
    assert reg.lookup("mytoken") == "admin"


def test_registry_lookup_returns_none_for_unknown_token():
    reg = TokenRegistry()
    assert reg.lookup("not_registered") is None


def test_registry_add_multiple_roles():
    reg = TokenRegistry()
    reg.add("tok1", "viewer")
    reg.add("tok2", "approver")
    reg.add("tok3", "admin")
    assert reg.lookup("tok1") == "viewer"
    assert reg.lookup("tok2") == "approver"
    assert reg.lookup("tok3") == "admin"


def test_registry_remove():
    reg = TokenRegistry()
    reg.add("tok", "admin")
    assert reg.lookup("tok") == "admin"
    reg.remove("tok")
    assert reg.lookup("tok") is None


def test_registry_remove_nonexistent_is_harmless():
    reg = TokenRegistry()
    reg.remove("not_there")  # should not raise


def test_registry_overwrite():
    reg = TokenRegistry()
    reg.add("tok", "viewer")
    reg.add("tok", "admin")
    assert reg.lookup("tok") == "admin"
