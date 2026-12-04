"""Tests for the PKCE OAuth flow (PKCEFlow from oauth_client)."""
import pytest

from mcpwarden_gate.oauth_client import PKCEFlow


def test_pkce_flow_state_uniqueness():
    """Two PKCEFlow instances must have different states."""
    flow1 = PKCEFlow()
    flow2 = PKCEFlow()
    assert flow1.state != flow2.state


def test_pkce_flow_auth_url_contains_challenge():
    """auth_url() must include code_challenge and state in the query string."""
    flow = PKCEFlow()
    url = flow.auth_url(
        "https://example.com/oauth/authorize",
        "my-client-id",
        "http://127.0.0.1:8000/api/v1/oauth/callback",
        "read write",
    )
    assert "code_challenge=" in url
    assert "state=" in url


def test_pkce_flow_state_in_auth_url():
    """The state value from PKCEFlow appears verbatim in the auth URL."""
    flow = PKCEFlow()
    url = flow.auth_url(
        "https://example.com/oauth/authorize",
        "my-client-id",
        "http://127.0.0.1:8000/api/v1/oauth/callback",
        "openid",
    )
    assert f"state={flow.state}" in url
