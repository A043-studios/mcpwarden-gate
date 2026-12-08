"""B4 Cloud Auth tests: AWS STS, GCP OIDC, Azure AD.

Tests the CloudAuthVerifier directly (unit) and the config parser.
AWS STS calls are intercepted via monkeypatching _fetch_sts_identity.
GCP/Azure JWT tests use the same RSA key / mock JWKS server as B3.
"""

from __future__ import annotations

import base64
import contextlib
import http.client
import http.server
import json
import os
import socket
import threading
import time
from pathlib import Path

import pytest

from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.backends import default_backend

PROJECT_ROOT = Path(__file__).resolve().parents[1]


# ---------------------------------------------------------------------------
# RSA key helpers (shared with B3 pattern)
# ---------------------------------------------------------------------------

def _gen_rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048,
                                     backend=default_backend())


def _int_to_b64url(n: int) -> str:
    length = (n.bit_length() + 7) // 8
    return base64.urlsafe_b64encode(n.to_bytes(length, "big")).rstrip(b"=").decode()


def _make_jwk(priv_key, kid: str) -> dict:
    pub = priv_key.public_key()
    nums = pub.public_numbers()
    return {"kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid,
            "n": _int_to_b64url(nums.n), "e": _int_to_b64url(nums.e)}


def _sign_jwt(priv_key, header: dict, claims: dict) -> str:
    def _b64(d):
        return base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
    h, p = _b64(header), _b64(claims)
    msg = f"{h}.{p}".encode("ascii")
    sig = priv_key.sign(msg, padding.PKCS1v15(), hashes.SHA256())
    s = base64.urlsafe_b64encode(sig).rstrip(b"=").decode()
    return f"{h}.{p}.{s}"


# ---------------------------------------------------------------------------
# Mock JWKS HTTP server
# ---------------------------------------------------------------------------

def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@contextlib.contextmanager
def _jwks_server(jwks: dict):
    """Serve a JWKS document over plain HTTP on loopback."""
    body = json.dumps(jwks).encode()

    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def log_message(self, *a): pass

    port = _free_port()
    srv = http.server.HTTPServer(("127.0.0.1", port), _Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        srv.shutdown()


# ---------------------------------------------------------------------------
# Config parser tests
# ---------------------------------------------------------------------------

class TestConfigParser:
    """Tests for _parse_cloud_auth in config.py."""

    def _load(self, toml_extra: str):
        import tempfile, textwrap
        from mcpwarden_gate.config import Policy

        base = textwrap.dedent("""\
            [gateway]
            audit_log = "audit.jsonl"
            egress_allow = []
            {extra}
            [servers.echo]
            command = ["echo"]
        """).replace("[servers]", "[servers]").format(extra=toml_extra)

        with tempfile.NamedTemporaryFile(suffix=".toml", mode="w", delete=False) as f:
            f.write(base)
            fname = f.name
        try:
            return Policy.load(fname)
        finally:
            os.unlink(fname)

    def test_aws_minimal(self):
        p = self._load('cloud_auth_provider = "aws"')
        assert p.cloud_auth is not None
        assert p.cloud_auth.provider == "aws"
        assert p.cloud_auth.aws is not None
        assert p.cloud_auth.aws.region == "us-east-1"  # default
        assert p.cloud_auth.aws.allowed_arns == []

    def test_aws_full(self):
        p = self._load(
            'cloud_auth_provider = "aws"\n'
            'cloud_auth_aws_region = "eu-west-1"\n'
            'cloud_auth_aws_allowed_arns = ["arn:aws:iam::123:role/MyRole"]'
        )
        assert p.cloud_auth.aws.region == "eu-west-1"
        assert p.cloud_auth.aws.allowed_arns == ["arn:aws:iam::123:role/MyRole"]

    def test_gcp_minimal(self):
        p = self._load(
            'cloud_auth_provider = "gcp"\n'
            'cloud_auth_gcp_audience = "https://my-gateway.example.com"'
        )
        assert p.cloud_auth.provider == "gcp"
        assert p.cloud_auth.gcp.audience == "https://my-gateway.example.com"
        assert p.cloud_auth.gcp.allowed_emails == []

    def test_gcp_with_allowlist(self):
        p = self._load(
            'cloud_auth_provider = "gcp"\n'
            'cloud_auth_gcp_audience = "https://gw.example.com"\n'
            'cloud_auth_gcp_allowed_emails = ["sa@proj.iam.gserviceaccount.com"]'
        )
        assert p.cloud_auth.gcp.allowed_emails == ["sa@proj.iam.gserviceaccount.com"]

    def test_azure_minimal(self):
        p = self._load(
            'cloud_auth_provider = "azure"\n'
            'cloud_auth_azure_tenant_id = "tenant-uuid"\n'
            'cloud_auth_azure_client_id = "app-client-id"'
        )
        assert p.cloud_auth.provider == "azure"
        assert p.cloud_auth.azure.tenant_id == "tenant-uuid"
        assert p.cloud_auth.azure.client_id == "app-client-id"
        assert p.cloud_auth.azure.allowed_oids == []

    def test_azure_with_oids(self):
        p = self._load(
            'cloud_auth_provider = "azure"\n'
            'cloud_auth_azure_tenant_id = "tid"\n'
            'cloud_auth_azure_client_id = "cid"\n'
            'cloud_auth_azure_allowed_oids = ["oid-abc", "oid-xyz"]'
        )
        assert p.cloud_auth.azure.allowed_oids == ["oid-abc", "oid-xyz"]

    def test_missing_provider_raises(self):
        # No cloud_auth_provider key → cloud_auth is None (not an error)
        p = self._load("")
        assert p.cloud_auth is None

    def test_invalid_provider_raises(self):
        from mcpwarden_gate.config import Policy
        import tempfile, textwrap
        base = textwrap.dedent("""\
            [gateway]
            audit_log = "audit.jsonl"
            cloud_auth_provider = "bogus"
            [servers.echo]
            command = ["echo"]
        """)
        with tempfile.NamedTemporaryFile(suffix=".toml", mode="w", delete=False) as f:
            f.write(base)
            fname = f.name
        try:
            with pytest.raises(ValueError, match="cloud_auth_provider"):
                Policy.load(fname)
        finally:
            os.unlink(fname)

    def test_gcp_missing_audience_raises(self):
        import tempfile, textwrap
        from mcpwarden_gate.config import Policy
        base = textwrap.dedent("""\
            [gateway]
            audit_log = "audit.jsonl"
            cloud_auth_provider = "gcp"
            [servers.echo]
            command = ["echo"]
        """)
        with tempfile.NamedTemporaryFile(suffix=".toml", mode="w", delete=False) as f:
            f.write(base)
            fname = f.name
        try:
            with pytest.raises(ValueError, match="cloud_auth_gcp_audience"):
                Policy.load(fname)
        finally:
            os.unlink(fname)

    def test_azure_missing_tenant_raises(self):
        import tempfile, textwrap
        from mcpwarden_gate.config import Policy
        base = textwrap.dedent("""\
            [gateway]
            audit_log = "audit.jsonl"
            cloud_auth_provider = "azure"
            cloud_auth_azure_client_id = "cid"
            [servers.echo]
            command = ["echo"]
        """)
        with tempfile.NamedTemporaryFile(suffix=".toml", mode="w", delete=False) as f:
            f.write(base)
            fname = f.name
        try:
            with pytest.raises(ValueError, match="cloud_auth_azure_tenant_id"):
                Policy.load(fname)
        finally:
            os.unlink(fname)

    def test_azure_missing_client_id_raises(self):
        import tempfile, textwrap
        from mcpwarden_gate.config import Policy
        base = textwrap.dedent("""\
            [gateway]
            audit_log = "audit.jsonl"
            cloud_auth_provider = "azure"
            cloud_auth_azure_tenant_id = "tid"
            [servers.echo]
            command = ["echo"]
        """)
        with tempfile.NamedTemporaryFile(suffix=".toml", mode="w", delete=False) as f:
            f.write(base)
            fname = f.name
        try:
            with pytest.raises(ValueError, match="cloud_auth_azure_client_id"):
                Policy.load(fname)
        finally:
            os.unlink(fname)


# ---------------------------------------------------------------------------
# AWS verifier unit tests
# ---------------------------------------------------------------------------

class TestAwsVerifier:
    """Unit tests for _verify_aws using monkeypatched _fetch_sts_identity."""

    def _make_token(self, url: str) -> str:
        return base64.urlsafe_b64encode(url.encode()).rstrip(b"=").decode()

    def test_valid_token_returns_arn(self, monkeypatch):
        from mcpwarden_gate import cloud_auth as ca
        from mcpwarden_gate.cloud_auth import AwsAuthConfig

        expected_arn = "arn:aws:iam::123456789012:assumed-role/MyRole/session"
        monkeypatch.setattr(ca, "_fetch_sts_identity", lambda url: expected_arn)

        cfg = AwsAuthConfig(region="us-east-1")
        fake_url = "https://sts.amazonaws.com/?Action=GetCallerIdentity&X-Amz-Algorithm=AWS4"
        token = self._make_token(fake_url)
        result = ca._verify_aws(token, cfg)
        assert result == expected_arn

    def test_allowed_arns_exact_match(self, monkeypatch):
        from mcpwarden_gate import cloud_auth as ca
        from mcpwarden_gate.cloud_auth import AwsAuthConfig

        arn = "arn:aws:iam::123:role/MyRole"
        monkeypatch.setattr(ca, "_fetch_sts_identity", lambda url: arn)
        cfg = AwsAuthConfig(allowed_arns=["arn:aws:iam::123:role/MyRole"])
        token = self._make_token("https://sts.amazonaws.com/?X=1")
        assert ca._verify_aws(token, cfg) == arn

    def test_allowed_arns_glob(self, monkeypatch):
        from mcpwarden_gate import cloud_auth as ca
        from mcpwarden_gate.cloud_auth import AwsAuthConfig

        arn = "arn:aws:iam::123:assumed-role/MyRole/session-abc"
        monkeypatch.setattr(ca, "_fetch_sts_identity", lambda url: arn)
        cfg = AwsAuthConfig(allowed_arns=["arn:aws:iam::123:assumed-role/MyRole/*"])
        token = self._make_token("https://sts.amazonaws.com/?X=1")
        assert ca._verify_aws(token, cfg) == arn

    def test_allowed_arns_rejected(self, monkeypatch):
        from mcpwarden_gate import cloud_auth as ca
        from mcpwarden_gate.cloud_auth import AwsAuthConfig
        from mcpwarden_gate.oauth import AuthError

        arn = "arn:aws:iam::999:role/OtherRole"
        monkeypatch.setattr(ca, "_fetch_sts_identity", lambda url: arn)
        cfg = AwsAuthConfig(allowed_arns=["arn:aws:iam::123:role/*"])
        token = self._make_token("https://sts.amazonaws.com/?X=1")
        with pytest.raises(AuthError, match="allowed list"):
            ca._verify_aws(token, cfg)

    def test_invalid_base64_raises(self):
        from mcpwarden_gate.cloud_auth import _verify_aws, AwsAuthConfig
        from mcpwarden_gate.oauth import AuthError

        with pytest.raises(AuthError, match="base64url"):
            _verify_aws("!!!not-base64!!!", AwsAuthConfig())

    def test_non_https_url_raises(self):
        from mcpwarden_gate.cloud_auth import _verify_aws, AwsAuthConfig
        from mcpwarden_gate.oauth import AuthError

        token = base64.urlsafe_b64encode(b"http://sts.amazonaws.com/").rstrip(b"=").decode()
        with pytest.raises(AuthError, match="https://"):
            _verify_aws(token, AwsAuthConfig())

    def test_non_amazonaws_host_raises(self):
        from mcpwarden_gate.cloud_auth import _verify_aws, AwsAuthConfig
        from mcpwarden_gate.oauth import AuthError

        token = base64.urlsafe_b64encode(b"https://evil.example.com/?Action=GetCallerIdentity").rstrip(b"=").decode()
        with pytest.raises(AuthError, match="STS endpoint"):
            _verify_aws(token, AwsAuthConfig())


# ---------------------------------------------------------------------------
# AWS STS host validation
# ---------------------------------------------------------------------------

class TestStsHostOk:
    def test_global(self):
        from mcpwarden_gate.cloud_auth import _sts_host_ok
        assert _sts_host_ok("sts.amazonaws.com")

    def test_regional(self):
        from mcpwarden_gate.cloud_auth import _sts_host_ok
        assert _sts_host_ok("sts.eu-west-1.amazonaws.com")
        assert _sts_host_ok("sts.ap-southeast-2.amazonaws.com")
        assert _sts_host_ok("sts.us-gov-east-1.amazonaws.com")

    def test_evil(self):
        from mcpwarden_gate.cloud_auth import _sts_host_ok
        assert not _sts_host_ok("evil.amazonaws.com")
        assert not _sts_host_ok("sts.amazonaws.com.evil.com")
        assert not _sts_host_ok("sts.amazonaws.evil.com")
        assert not _sts_host_ok("")

    def test_case_insensitive(self):
        from mcpwarden_gate.cloud_auth import _sts_host_ok
        assert _sts_host_ok("STS.AMAZONAWS.COM")


# ---------------------------------------------------------------------------
# STS XML parser
# ---------------------------------------------------------------------------

class TestStsXmlParser:
    def test_parses_arn(self):
        from mcpwarden_gate.cloud_auth import _fetch_sts_identity
        import unittest.mock as mock

        xml_body = (
            b'<?xml version="1.0" encoding="UTF-8"?>'
            b'<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">'
            b'<GetCallerIdentityResult>'
            b'<Arn>arn:aws:iam::123456789012:user/Alice</Arn>'
            b'<UserId>AIDAEXAMPLE</UserId>'
            b'<Account>123456789012</Account>'
            b'</GetCallerIdentityResult>'
            b'<ResponseMetadata><RequestId>req-id</RequestId></ResponseMetadata>'
            b'</GetCallerIdentityResponse>'
        )

        mock_resp = mock.MagicMock()
        mock_resp.status = 200
        mock_resp.read.return_value = xml_body
        mock_conn = mock.MagicMock()
        mock_conn.getresponse.return_value = mock_resp

        with mock.patch("http.client.HTTPSConnection", return_value=mock_conn):
            arn = _fetch_sts_identity("https://sts.amazonaws.com/?Action=GetCallerIdentity&X-Amz-Algorithm=AWS4")

        assert arn == "arn:aws:iam::123456789012:user/Alice"

    def test_http_error_raises(self):
        from mcpwarden_gate.cloud_auth import _fetch_sts_identity
        from mcpwarden_gate.oauth import AuthError
        import unittest.mock as mock

        mock_resp = mock.MagicMock()
        mock_resp.status = 403
        mock_resp.read.return_value = b"<Error>Forbidden</Error>"
        mock_conn = mock.MagicMock()
        mock_conn.getresponse.return_value = mock_resp

        with mock.patch("http.client.HTTPSConnection", return_value=mock_conn):
            with pytest.raises(AuthError, match="HTTP 403"):
                _fetch_sts_identity("https://sts.amazonaws.com/?Action=GetCallerIdentity")


# ---------------------------------------------------------------------------
# GCP OIDC verifier (mock JWKS server on loopback)
# ---------------------------------------------------------------------------

GCP_AUDIENCE = "https://test-gateway.example.com"
GCP_SUB = "1234567890"
GCP_EMAIL = "sa@my-project.iam.gserviceaccount.com"


class TestGcpVerifier:
    def _make_token(self, priv_key, kid, claims_extra=None):
        now = int(time.time())
        claims = {
            "iss": "https://accounts.google.com",
            "aud": GCP_AUDIENCE,
            "sub": GCP_SUB,
            "email": GCP_EMAIL,
            "iat": now - 5,
            "exp": now + 3600,
        }
        if claims_extra:
            claims.update(claims_extra)
        return _sign_jwt(priv_key, {"alg": "RS256", "kid": kid}, claims)

    def test_valid_token_returns_email(self):
        priv = _gen_rsa_key()
        kid = "gcp-kid-1"
        jwks = {"keys": [_make_jwk(priv, kid)]}

        with _jwks_server(jwks) as jwks_url:
            from mcpwarden_gate.cloud_auth import GcpAuthConfig, CloudAuthConfig, CloudAuthVerifier
            from mcpwarden_gate import cloud_auth as ca
            import unittest.mock as mock

            gcp_cfg = GcpAuthConfig(audience=GCP_AUDIENCE)
            cfg = CloudAuthConfig(provider="gcp", gcp=gcp_cfg)
            verifier = CloudAuthVerifier(cfg)
            # Patch JWKS URI to our mock server
            verifier._gcp_verifier._cache._uri = jwks_url
            verifier._gcp_verifier._cache._expires = 0  # force refresh

            token = self._make_token(priv, kid)
            identity = verifier.verify(token)
            assert identity == GCP_EMAIL

    def test_allowed_emails_accepted(self):
        priv = _gen_rsa_key()
        kid = "gcp-kid-2"
        jwks = {"keys": [_make_jwk(priv, kid)]}

        with _jwks_server(jwks) as jwks_url:
            from mcpwarden_gate.cloud_auth import GcpAuthConfig, CloudAuthConfig, CloudAuthVerifier

            gcp_cfg = GcpAuthConfig(audience=GCP_AUDIENCE, allowed_emails=[GCP_EMAIL])
            cfg = CloudAuthConfig(provider="gcp", gcp=gcp_cfg)
            verifier = CloudAuthVerifier(cfg)
            verifier._gcp_verifier._cache._uri = jwks_url
            verifier._gcp_verifier._cache._expires = 0

            token = self._make_token(priv, kid)
            assert verifier.verify(token) == GCP_EMAIL

    def test_allowed_emails_glob(self):
        priv = _gen_rsa_key()
        kid = "gcp-kid-3"
        jwks = {"keys": [_make_jwk(priv, kid)]}

        with _jwks_server(jwks) as jwks_url:
            from mcpwarden_gate.cloud_auth import GcpAuthConfig, CloudAuthConfig, CloudAuthVerifier

            gcp_cfg = GcpAuthConfig(audience=GCP_AUDIENCE,
                                    allowed_emails=["*@my-project.iam.gserviceaccount.com"])
            cfg = CloudAuthConfig(provider="gcp", gcp=gcp_cfg)
            verifier = CloudAuthVerifier(cfg)
            verifier._gcp_verifier._cache._uri = jwks_url
            verifier._gcp_verifier._cache._expires = 0

            token = self._make_token(priv, kid)
            assert verifier.verify(token) == GCP_EMAIL

    def test_allowed_emails_rejected(self):
        priv = _gen_rsa_key()
        kid = "gcp-kid-4"
        jwks = {"keys": [_make_jwk(priv, kid)]}

        with _jwks_server(jwks) as jwks_url:
            from mcpwarden_gate.cloud_auth import GcpAuthConfig, CloudAuthConfig, CloudAuthVerifier
            from mcpwarden_gate.oauth import AuthError

            gcp_cfg = GcpAuthConfig(audience=GCP_AUDIENCE,
                                    allowed_emails=["allowed@other-project.iam.gserviceaccount.com"])
            cfg = CloudAuthConfig(provider="gcp", gcp=gcp_cfg)
            verifier = CloudAuthVerifier(cfg)
            verifier._gcp_verifier._cache._uri = jwks_url
            verifier._gcp_verifier._cache._expires = 0

            token = self._make_token(priv, kid)
            with pytest.raises(AuthError, match="allowed list"):
                verifier.verify(token)

    def test_wrong_issuer_rejected(self):
        priv = _gen_rsa_key()
        kid = "gcp-kid-5"
        jwks = {"keys": [_make_jwk(priv, kid)]}

        with _jwks_server(jwks) as jwks_url:
            from mcpwarden_gate.cloud_auth import GcpAuthConfig, CloudAuthConfig, CloudAuthVerifier
            from mcpwarden_gate.oauth import AuthError

            gcp_cfg = GcpAuthConfig(audience=GCP_AUDIENCE)
            cfg = CloudAuthConfig(provider="gcp", gcp=gcp_cfg)
            verifier = CloudAuthVerifier(cfg)
            verifier._gcp_verifier._cache._uri = jwks_url
            verifier._gcp_verifier._cache._expires = 0

            # Token with wrong issuer
            token = self._make_token(priv, kid, {"iss": "https://evil-issuer.example"})
            with pytest.raises(AuthError, match="iss"):
                verifier.verify(token)

    def test_expired_token_rejected(self):
        priv = _gen_rsa_key()
        kid = "gcp-kid-6"
        jwks = {"keys": [_make_jwk(priv, kid)]}

        with _jwks_server(jwks) as jwks_url:
            from mcpwarden_gate.cloud_auth import GcpAuthConfig, CloudAuthConfig, CloudAuthVerifier
            from mcpwarden_gate.oauth import AuthError

            gcp_cfg = GcpAuthConfig(audience=GCP_AUDIENCE)
            cfg = CloudAuthConfig(provider="gcp", gcp=gcp_cfg)
            verifier = CloudAuthVerifier(cfg)
            verifier._gcp_verifier._cache._uri = jwks_url
            verifier._gcp_verifier._cache._expires = 0

            token = self._make_token(priv, kid, {"exp": int(time.time()) - 100})
            with pytest.raises(AuthError, match="expired"):
                verifier.verify(token)


# ---------------------------------------------------------------------------
# Azure AD verifier (mock JWKS server on loopback)
# ---------------------------------------------------------------------------

AZURE_TENANT = "00000000-1111-2222-3333-444444444444"
AZURE_CLIENT_ID = "app-client-id-5678"
AZURE_OID = "object-id-abcdef"
AZURE_SUB = "sub-azure-xyz"


class TestAzureVerifier:
    def _make_token(self, priv_key, kid, claims_extra=None):
        now = int(time.time())
        claims = {
            "iss": f"https://login.microsoftonline.com/{AZURE_TENANT}/v2.0",
            "aud": AZURE_CLIENT_ID,
            "sub": AZURE_SUB,
            "oid": AZURE_OID,
            "iat": now - 5,
            "exp": now + 3600,
        }
        if claims_extra:
            claims.update(claims_extra)
        return _sign_jwt(priv_key, {"alg": "RS256", "kid": kid}, claims)

    def test_valid_token_returns_oid(self):
        priv = _gen_rsa_key()
        kid = "az-kid-1"
        jwks = {"keys": [_make_jwk(priv, kid)]}

        with _jwks_server(jwks) as jwks_url:
            from mcpwarden_gate.cloud_auth import AzureAuthConfig, CloudAuthConfig, CloudAuthVerifier

            azure_cfg = AzureAuthConfig(tenant_id=AZURE_TENANT, client_id=AZURE_CLIENT_ID)
            cfg = CloudAuthConfig(provider="azure", azure=azure_cfg)
            verifier = CloudAuthVerifier(cfg)
            verifier._azure_verifier._cache._uri = jwks_url
            verifier._azure_verifier._cache._expires = 0

            token = self._make_token(priv, kid)
            identity = verifier.verify(token)
            assert identity == AZURE_OID

    def test_allowed_oids_accepted(self):
        priv = _gen_rsa_key()
        kid = "az-kid-2"
        jwks = {"keys": [_make_jwk(priv, kid)]}

        with _jwks_server(jwks) as jwks_url:
            from mcpwarden_gate.cloud_auth import AzureAuthConfig, CloudAuthConfig, CloudAuthVerifier

            azure_cfg = AzureAuthConfig(tenant_id=AZURE_TENANT, client_id=AZURE_CLIENT_ID,
                                        allowed_oids=[AZURE_OID])
            cfg = CloudAuthConfig(provider="azure", azure=azure_cfg)
            verifier = CloudAuthVerifier(cfg)
            verifier._azure_verifier._cache._uri = jwks_url
            verifier._azure_verifier._cache._expires = 0

            token = self._make_token(priv, kid)
            assert verifier.verify(token) == AZURE_OID

    def test_allowed_oids_rejected(self):
        priv = _gen_rsa_key()
        kid = "az-kid-3"
        jwks = {"keys": [_make_jwk(priv, kid)]}

        with _jwks_server(jwks) as jwks_url:
            from mcpwarden_gate.cloud_auth import AzureAuthConfig, CloudAuthConfig, CloudAuthVerifier
            from mcpwarden_gate.oauth import AuthError

            azure_cfg = AzureAuthConfig(tenant_id=AZURE_TENANT, client_id=AZURE_CLIENT_ID,
                                        allowed_oids=["other-oid-not-matching"])
            cfg = CloudAuthConfig(provider="azure", azure=azure_cfg)
            verifier = CloudAuthVerifier(cfg)
            verifier._azure_verifier._cache._uri = jwks_url
            verifier._azure_verifier._cache._expires = 0

            token = self._make_token(priv, kid)
            with pytest.raises(AuthError, match="allowed list"):
                verifier.verify(token)

    def test_wrong_tenant_rejected(self):
        priv = _gen_rsa_key()
        kid = "az-kid-4"
        jwks = {"keys": [_make_jwk(priv, kid)]}

        with _jwks_server(jwks) as jwks_url:
            from mcpwarden_gate.cloud_auth import AzureAuthConfig, CloudAuthConfig, CloudAuthVerifier
            from mcpwarden_gate.oauth import AuthError

            azure_cfg = AzureAuthConfig(tenant_id=AZURE_TENANT, client_id=AZURE_CLIENT_ID)
            cfg = CloudAuthConfig(provider="azure", azure=azure_cfg)
            verifier = CloudAuthVerifier(cfg)
            verifier._azure_verifier._cache._uri = jwks_url
            verifier._azure_verifier._cache._expires = 0

            # Token with issuer from a different tenant
            token = self._make_token(priv, kid, {
                "iss": "https://login.microsoftonline.com/evil-tenant/v2.0"
            })
            with pytest.raises(AuthError, match="iss"):
                verifier.verify(token)

    def test_wrong_audience_rejected(self):
        priv = _gen_rsa_key()
        kid = "az-kid-5"
        jwks = {"keys": [_make_jwk(priv, kid)]}

        with _jwks_server(jwks) as jwks_url:
            from mcpwarden_gate.cloud_auth import AzureAuthConfig, CloudAuthConfig, CloudAuthVerifier
            from mcpwarden_gate.oauth import AuthError

            azure_cfg = AzureAuthConfig(tenant_id=AZURE_TENANT, client_id=AZURE_CLIENT_ID)
            cfg = CloudAuthConfig(provider="azure", azure=azure_cfg)
            verifier = CloudAuthVerifier(cfg)
            verifier._azure_verifier._cache._uri = jwks_url
            verifier._azure_verifier._cache._expires = 0

            token = self._make_token(priv, kid, {"aud": "wrong-client-id"})
            with pytest.raises(AuthError, match="aud"):
                verifier.verify(token)

    def test_fallback_to_sub_when_no_oid(self):
        """When oid claim is absent, sub is used as identity."""
        priv = _gen_rsa_key()
        kid = "az-kid-6"
        jwks = {"keys": [_make_jwk(priv, kid)]}

        with _jwks_server(jwks) as jwks_url:
            from mcpwarden_gate.cloud_auth import AzureAuthConfig, CloudAuthConfig, CloudAuthVerifier

            azure_cfg = AzureAuthConfig(tenant_id=AZURE_TENANT, client_id=AZURE_CLIENT_ID)
            cfg = CloudAuthConfig(provider="azure", azure=azure_cfg)
            verifier = CloudAuthVerifier(cfg)
            verifier._azure_verifier._cache._uri = jwks_url
            verifier._azure_verifier._cache._expires = 0

            # Token without oid claim
            now = int(time.time())
            claims = {
                "iss": f"https://login.microsoftonline.com/{AZURE_TENANT}/v2.0",
                "aud": AZURE_CLIENT_ID,
                "sub": AZURE_SUB,
                # no "oid"
                "iat": now - 5,
                "exp": now + 3600,
            }
            token = _sign_jwt(priv, {"alg": "RS256", "kid": kid}, claims)
            identity = verifier.verify(token)
            assert identity == AZURE_SUB


# ---------------------------------------------------------------------------
# Unknown provider
# ---------------------------------------------------------------------------

class TestUnknownProvider:
    def test_unknown_provider_raises(self):
        from mcpwarden_gate.cloud_auth import CloudAuthConfig, CloudAuthVerifier
        from mcpwarden_gate.oauth import AuthError

        cfg = CloudAuthConfig(provider="bogus")
        verifier = CloudAuthVerifier(cfg)
        with pytest.raises(AuthError, match="unknown provider"):
            verifier.verify("some-token")
