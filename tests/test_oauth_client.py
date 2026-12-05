"""Tests for src/mcpwarden_gate/oauth_client.py.

Covers: TokenData storage, is_expired, _https_get, _https_post_form,
discover_metadata, PKCEFlow (verifier/challenge/state/auth_url/exchange),
refresh_token_data, revoke_token_data.

No network calls; http.client is patched throughout.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import stat
import time
from pathlib import Path
from unittest.mock import MagicMock, patch, call

import pytest

from mcpwarden_gate.oauth_client import (
    OAuthError,
    PKCEFlow,
    TokenData,
    _token_path,
    delete_token,
    discover_metadata,
    get_token,
    is_expired,
    refresh_token_data,
    revoke_token_data,
    save_token,
    _https_get,
    _https_post_form,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_token(**kwargs) -> TokenData:
    defaults = dict(
        access_token="acc-tok",
        token_type="Bearer",
        expires_at=0.0,
        refresh_token=None,
        scope=None,
    )
    defaults.update(kwargs)
    return TokenData(**defaults)


def _fake_response(status: int, body: bytes) -> MagicMock:
    """Return a mock that looks like an http.client.HTTPResponse."""
    resp = MagicMock()
    resp.status = status
    resp.read = MagicMock(return_value=body)
    return resp


def _make_conn_mock(response: MagicMock) -> MagicMock:
    conn = MagicMock()
    conn.getresponse.return_value = response
    return conn


# ---------------------------------------------------------------------------
# 1. TokenData + storage
# ---------------------------------------------------------------------------

class TestTokenPath:
    def test_safe_chars_pass_through(self, tmp_path):
        p = _token_path(tmp_path, "my-server.example_1")
        assert p.name == "oauth_token_my-server.example_1.json"

    def test_special_chars_replaced(self, tmp_path):
        p = _token_path(tmp_path, "server@host:8080/path")
        # @, :, / are all replaced with _
        assert "@" not in p.name
        assert ":" not in p.name
        assert "/" not in p.name
        assert p.name.startswith("oauth_token_")

    def test_dots_hyphens_underscores_preserved(self, tmp_path):
        p = _token_path(tmp_path, "a-b.c_d")
        assert p.name == "oauth_token_a-b.c_d.json"


class TestSaveToken:
    def test_creates_file_with_valid_json(self, tmp_path):
        td = _make_token(access_token="hello", scope="openid")
        save_token(tmp_path, "srv", td)
        p = _token_path(tmp_path, "srv")
        assert p.exists()
        d = json.loads(p.read_bytes())
        assert d["access_token"] == "hello"
        assert d["scope"] == "openid"

    def test_file_mode_is_0600(self, tmp_path):
        td = _make_token()
        save_token(tmp_path, "srv", td)
        p = _token_path(tmp_path, "srv")
        mode = stat.S_IMODE(p.stat().st_mode)
        assert mode == 0o600

    def test_creates_state_dir_if_missing(self, tmp_path):
        subdir = tmp_path / "nested" / "state"
        td = _make_token()
        save_token(subdir, "srv", td)
        assert subdir.is_dir()

    def test_overwrites_existing_file(self, tmp_path):
        td1 = _make_token(access_token="first")
        save_token(tmp_path, "srv", td1)
        td2 = _make_token(access_token="second")
        save_token(tmp_path, "srv", td2)
        d = json.loads(_token_path(tmp_path, "srv").read_bytes())
        assert d["access_token"] == "second"


class TestGetToken:
    def test_round_trip(self, tmp_path):
        td = _make_token(
            access_token="tok123",
            token_type="Bearer",
            expires_at=9999.0,
            refresh_token="rt",
            scope="read write",
        )
        save_token(tmp_path, "srv", td)
        got = get_token(tmp_path, "srv")
        assert got is not None
        assert got.access_token == "tok123"
        assert got.token_type == "Bearer"
        assert got.expires_at == 9999.0
        assert got.refresh_token == "rt"
        assert got.scope == "read write"

    def test_returns_none_for_missing_file(self, tmp_path):
        assert get_token(tmp_path, "nonexistent") is None

    def test_returns_none_for_corrupt_file(self, tmp_path):
        p = _token_path(tmp_path, "srv")
        p.write_bytes(b"not-json{{{{")
        assert get_token(tmp_path, "srv") is None

    def test_returns_none_when_access_token_missing(self, tmp_path):
        p = _token_path(tmp_path, "srv")
        p.write_bytes(json.dumps({"token_type": "Bearer"}).encode())
        assert get_token(tmp_path, "srv") is None

    def test_defaults_applied(self, tmp_path):
        p = _token_path(tmp_path, "srv")
        p.write_bytes(json.dumps({"access_token": "x"}).encode())
        got = get_token(tmp_path, "srv")
        assert got is not None
        assert got.token_type == "Bearer"
        assert got.expires_at == 0.0
        assert got.refresh_token is None
        assert got.scope is None


class TestDeleteToken:
    def test_removes_existing_file(self, tmp_path):
        td = _make_token()
        save_token(tmp_path, "srv", td)
        p = _token_path(tmp_path, "srv")
        assert p.exists()
        delete_token(tmp_path, "srv")
        assert not p.exists()

    def test_noop_when_file_missing(self, tmp_path):
        # Must not raise
        delete_token(tmp_path, "nonexistent")


# ---------------------------------------------------------------------------
# 2. is_expired
# ---------------------------------------------------------------------------

class TestIsExpired:
    def test_zero_expires_at_never_expired(self):
        td = _make_token(expires_at=0.0)
        assert is_expired(td) is False

    def test_future_expires_at_not_expired(self):
        td = _make_token(expires_at=time.time() + 3600)
        assert is_expired(td) is False

    def test_past_expires_at_is_expired(self):
        td = _make_token(expires_at=time.time() - 100)
        assert is_expired(td) is True

    def test_within_margin_is_expired(self):
        # expires in 30 s, default margin 60 s → expired
        td = _make_token(expires_at=time.time() + 30)
        assert is_expired(td, margin=60.0) is True

    def test_outside_margin_not_expired(self):
        # expires in 120 s, margin 60 s → not expired
        td = _make_token(expires_at=time.time() + 120)
        assert is_expired(td, margin=60.0) is False

    def test_zero_margin(self):
        # expires exactly now → expired (time.time() >= expires_at)
        td = _make_token(expires_at=time.time() - 1)
        assert is_expired(td, margin=0.0) is True


# ---------------------------------------------------------------------------
# 3. _https_get + _https_post_form
# ---------------------------------------------------------------------------

class TestHttpsGet:
    def _patch(self, conn_mock, scheme="https"):
        cls = "http.client.HTTPSConnection" if scheme == "https" else "http.client.HTTPConnection"
        return patch(f"mcpwarden_gate.oauth_client.{cls}", return_value=conn_mock)

    def test_success_200_json(self):
        body = json.dumps({"key": "value"}).encode()
        resp = _fake_response(200, body)
        conn = _make_conn_mock(resp)
        with self._patch(conn):
            result = _https_get("https://example.com/meta")
        assert result == {"key": "value"}

    def test_non_200_raises_oauth_error(self):
        resp = _fake_response(404, b"{}")
        conn = _make_conn_mock(resp)
        with self._patch(conn):
            with pytest.raises(OAuthError, match="HTTP 404"):
                _https_get("https://example.com/meta")

    def test_non_json_response_raises_oauth_error(self):
        resp = _fake_response(200, b"not-json")
        conn = _make_conn_mock(resp)
        with self._patch(conn):
            with pytest.raises(OAuthError):
                _https_get("https://example.com/meta")

    def test_connection_exception_raises_oauth_error(self):
        conn = MagicMock()
        conn.request.side_effect = OSError("connection refused")
        with self._patch(conn):
            with pytest.raises(OAuthError, match="GET.*failed"):
                _https_get("https://example.com/meta")

    def test_unsupported_scheme_raises(self):
        with pytest.raises(OAuthError, match="unsupported scheme"):
            _https_get("ftp://example.com/meta")

    def test_http_scheme_uses_plain_connection(self):
        body = json.dumps({"ok": True}).encode()
        resp = _fake_response(200, body)
        conn = _make_conn_mock(resp)
        with self._patch(conn, scheme="http"):
            result = _https_get("http://localhost/meta")
        assert result == {"ok": True}


class TestHttpsPostForm:
    def _patch(self, conn_mock, scheme="https"):
        cls = "http.client.HTTPSConnection" if scheme == "https" else "http.client.HTTPConnection"
        return patch(f"mcpwarden_gate.oauth_client.{cls}", return_value=conn_mock)

    def test_success_200_json(self):
        body = json.dumps({"access_token": "tok"}).encode()
        resp = _fake_response(200, body)
        conn = _make_conn_mock(resp)
        with self._patch(conn):
            result = _https_post_form("https://example.com/token", {"grant_type": "client_credentials"})
        assert result["access_token"] == "tok"

    def test_non_json_response_raises(self):
        resp = _fake_response(200, b"not-json-at-all")
        conn = _make_conn_mock(resp)
        with self._patch(conn):
            with pytest.raises(OAuthError, match="non-JSON"):
                _https_post_form("https://example.com/token", {})

    def test_4xx_with_json_error_raises(self):
        body = json.dumps({"error": "invalid_grant", "error_description": "expired"}).encode()
        resp = _fake_response(400, body)
        conn = _make_conn_mock(resp)
        with self._patch(conn):
            with pytest.raises(OAuthError, match="invalid_grant"):
                _https_post_form("https://example.com/token", {})

    def test_connection_exception_raises(self):
        conn = MagicMock()
        conn.request.side_effect = OSError("network unreachable")
        with self._patch(conn):
            with pytest.raises(OAuthError, match="POST.*failed"):
                _https_post_form("https://example.com/token", {})

    def test_http_plain_scheme(self):
        body = json.dumps({"access_token": "x"}).encode()
        resp = _fake_response(200, body)
        conn = _make_conn_mock(resp)
        with self._patch(conn, scheme="http"):
            result = _https_post_form("http://localhost/token", {})
        assert result["access_token"] == "x"


# ---------------------------------------------------------------------------
# 4. discover_metadata
# ---------------------------------------------------------------------------

class TestDiscoverMetadata:
    def _good_meta(self) -> dict:
        return {
            "issuer": "https://auth.example.com",
            "authorization_endpoint": "https://auth.example.com/authorize",
            "token_endpoint": "https://auth.example.com/token",
        }

    def test_success_from_first_url(self):
        meta = self._good_meta()
        with patch("mcpwarden_gate.oauth_client._https_get", return_value=meta) as mock_get:
            result = discover_metadata("https://auth.example.com")
        assert result["token_endpoint"] == meta["token_endpoint"]
        # Only the first URL tried
        assert mock_get.call_count == 1
        assert "oauth-authorization-server" in mock_get.call_args[0][0]

    def test_fallback_to_openid_configuration(self):
        meta = self._good_meta()

        def side_effect(url, **kwargs):
            if "oauth-authorization-server" in url:
                raise OAuthError("not found")
            return meta

        with patch("mcpwarden_gate.oauth_client._https_get", side_effect=side_effect) as mock_get:
            result = discover_metadata("https://auth.example.com")
        assert result["token_endpoint"] == meta["token_endpoint"]
        assert mock_get.call_count == 2
        assert "openid-configuration" in mock_get.call_args[0][0]

    def test_raises_when_both_fail(self):
        with patch("mcpwarden_gate.oauth_client._https_get", side_effect=OAuthError("fail")):
            with pytest.raises(OAuthError, match="metadata discovery failed"):
                discover_metadata("https://auth.example.com")

    def test_raises_when_response_missing_token_endpoint(self):
        # First URL returns a dict without token_endpoint; second fails
        def side_effect(url, **kwargs):
            if "oauth-authorization-server" in url:
                return {"authorization_endpoint": "https://auth.example.com/auth"}
            raise OAuthError("fail")

        with patch("mcpwarden_gate.oauth_client._https_get", side_effect=side_effect):
            with pytest.raises(OAuthError, match="metadata discovery failed"):
                discover_metadata("https://auth.example.com")

    def test_trailing_slash_stripped_from_issuer(self):
        meta = self._good_meta()
        with patch("mcpwarden_gate.oauth_client._https_get", return_value=meta) as mock_get:
            discover_metadata("https://auth.example.com/")
        called_url = mock_get.call_args[0][0]
        # Should not have double slash
        assert "//.well-known" not in called_url


# ---------------------------------------------------------------------------
# 5. PKCEFlow
# ---------------------------------------------------------------------------

def _b64url_decode_padded(s: str) -> bytes:
    padding = 4 - len(s) % 4
    return base64.urlsafe_b64decode(s + "=" * (padding % 4))


class TestPKCEFlow:
    def test_code_verifier_length(self):
        flow = PKCEFlow()
        # 48 raw bytes → base64url is ceil(48*4/3) = 64 chars (no padding)
        assert len(flow.code_verifier) == 64

    def test_code_verifier_is_base64url(self):
        flow = PKCEFlow()
        # Must decode without error and not contain padding
        assert "=" not in flow.code_verifier
        _b64url_decode_padded(flow.code_verifier)  # no exception

    def test_code_challenge_is_sha256_of_verifier(self):
        flow = PKCEFlow()
        digest = hashlib.sha256(flow.code_verifier.encode("ascii")).digest()
        expected = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
        assert flow.code_challenge == expected

    def test_state_is_non_empty_string(self):
        flow = PKCEFlow()
        assert isinstance(flow.state, str)
        assert len(flow.state) > 0

    def test_two_instances_have_different_verifiers(self):
        f1 = PKCEFlow()
        f2 = PKCEFlow()
        assert f1.code_verifier != f2.code_verifier

    def test_two_instances_have_different_states(self):
        f1 = PKCEFlow()
        f2 = PKCEFlow()
        assert f1.state != f2.state

    def test_auth_url_contains_required_params(self):
        flow = PKCEFlow()
        url = flow.auth_url(
            auth_endpoint="https://auth.example.com/authorize",
            client_id="my-client",
            redirect_uri="http://localhost:9999/callback",
            scope="openid mcp:access",
        )
        assert url.startswith("https://auth.example.com/authorize?")
        assert "response_type=code" in url
        assert "client_id=my-client" in url
        assert "code_challenge_method=S256" in url
        assert f"code_challenge={flow.code_challenge}" in url
        assert f"state={flow.state}" in url
        assert "redirect_uri=" in url
        assert "scope=" in url

    def test_auth_url_code_challenge_method_is_s256(self):
        flow = PKCEFlow()
        url = flow.auth_url("https://auth.example.com/auth", "cid", "http://cb", "openid")
        assert "code_challenge_method=S256" in url


class TestPKCEFlowExchange:
    def _good_token_response(self) -> dict:
        return {
            "access_token": "new-acc",
            "token_type": "Bearer",
            "expires_in": 3600,
            "refresh_token": "new-rt",
            "scope": "openid",
        }

    def test_exchange_returns_token_data(self):
        resp = self._good_token_response()
        flow = PKCEFlow()
        with patch("mcpwarden_gate.oauth_client._https_post_form", return_value=resp):
            td = flow.exchange(
                token_endpoint="https://auth.example.com/token",
                client_id="cid",
                redirect_uri="http://localhost/cb",
                code="authcode123",
            )
        assert td.access_token == "new-acc"
        assert td.token_type == "Bearer"
        assert td.refresh_token == "new-rt"
        assert td.scope == "openid"
        assert td.expires_at > 0

    def test_exchange_passes_code_verifier(self):
        resp = self._good_token_response()
        flow = PKCEFlow()
        with patch("mcpwarden_gate.oauth_client._https_post_form", return_value=resp) as mock_post:
            flow.exchange("https://auth.example.com/token", "cid", "http://cb", "code99")
        params = mock_post.call_args[0][1]
        assert params["code_verifier"] == flow.code_verifier
        assert params["code"] == "code99"
        assert params["grant_type"] == "authorization_code"

    def test_exchange_raises_on_missing_access_token(self):
        flow = PKCEFlow()
        with patch("mcpwarden_gate.oauth_client._https_post_form", return_value={"token_type": "Bearer"}):
            with pytest.raises(OAuthError, match="access_token"):
                flow.exchange("https://auth.example.com/token", "cid", "http://cb", "code")


# ---------------------------------------------------------------------------
# 6. refresh_token_data
# ---------------------------------------------------------------------------

class TestRefreshTokenData:
    def _good_response(self, include_rt: bool = True) -> dict:
        d: dict = {
            "access_token": "refreshed-acc",
            "token_type": "Bearer",
            "expires_in": 1800,
        }
        if include_rt:
            d["refresh_token"] = "new-rt"
        return d

    def test_returns_new_token_data(self):
        td = _make_token(access_token="old", refresh_token="rt-old")
        resp = self._good_response()
        with patch("mcpwarden_gate.oauth_client._https_post_form", return_value=resp):
            new_td = refresh_token_data("https://auth.example.com/token", "cid", td)
        assert new_td.access_token == "refreshed-acc"
        assert new_td.refresh_token == "new-rt"

    def test_preserves_refresh_token_when_not_in_response(self):
        td = _make_token(access_token="old", refresh_token="rt-old")
        resp = self._good_response(include_rt=False)
        with patch("mcpwarden_gate.oauth_client._https_post_form", return_value=resp):
            new_td = refresh_token_data("https://auth.example.com/token", "cid", td)
        assert new_td.refresh_token == "rt-old"

    def test_raises_when_no_refresh_token(self):
        td = _make_token(access_token="x", refresh_token=None)
        with pytest.raises(OAuthError, match="no refresh_token"):
            refresh_token_data("https://auth.example.com/token", "cid", td)

    def test_passes_correct_grant_type(self):
        td = _make_token(access_token="x", refresh_token="rt")
        resp = self._good_response()
        with patch("mcpwarden_gate.oauth_client._https_post_form", return_value=resp) as mock_post:
            refresh_token_data("https://auth.example.com/token", "cid", td)
        params = mock_post.call_args[0][1]
        assert params["grant_type"] == "refresh_token"
        assert params["refresh_token"] == "rt"
        assert params["client_id"] == "cid"


# ---------------------------------------------------------------------------
# 7. revoke_token_data
# ---------------------------------------------------------------------------

class TestRevokeTokenData:
    def test_calls_revocation_for_access_token(self):
        td = _make_token(access_token="acc", refresh_token=None)
        with patch("mcpwarden_gate.oauth_client._https_post_form") as mock_post:
            revoke_token_data("https://auth.example.com/revoke", "cid", td)
        assert mock_post.call_count == 1
        params = mock_post.call_args[0][1]
        assert params["token"] == "acc"

    def test_calls_revocation_for_both_tokens(self):
        td = _make_token(access_token="acc", refresh_token="rt")
        with patch("mcpwarden_gate.oauth_client._https_post_form") as mock_post:
            revoke_token_data("https://auth.example.com/revoke", "cid", td)
        assert mock_post.call_count == 2
        tokens_revoked = [c[0][1]["token"] for c in mock_post.call_args_list]
        assert "acc" in tokens_revoked
        assert "rt" in tokens_revoked

    def test_ignores_errors_on_revocation(self):
        td = _make_token(access_token="acc", refresh_token="rt")
        with patch(
            "mcpwarden_gate.oauth_client._https_post_form",
            side_effect=OAuthError("revocation failed"),
        ):
            # Must not raise
            revoke_token_data("https://auth.example.com/revoke", "cid", td)

    def test_passes_client_id(self):
        td = _make_token(access_token="acc", refresh_token=None)
        with patch("mcpwarden_gate.oauth_client._https_post_form") as mock_post:
            revoke_token_data("https://auth.example.com/revoke", "my-client", td)
        params = mock_post.call_args[0][1]
        assert params["client_id"] == "my-client"
