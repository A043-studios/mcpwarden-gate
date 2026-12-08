"""Cloud provider authentication for the gateway HTTP server.

Three providers:
  aws:   STS GetCallerIdentity presigned URL as Bearer token (stdlib only)
  gcp:   Google OIDC ID Token (preset JWKS + issuer, reuses JwtVerifier)
  azure: Azure AD / Entra ID JWT (tenant-specific preset, reuses JwtVerifier)

Security invariants:
  - Fail-closed: any error -> AuthError -> 401.
  - Token values are never logged.
  - AWS: only https:// STS endpoints on amazonaws.com are accepted.
  - GCP: only https://accounts.google.com OIDC tokens are accepted.
  - Azure: only JWTs from the configured tenant are accepted.
  - Allowlists use fnmatch glob patterns; empty list = accept any identity.
"""

from __future__ import annotations

import base64
import fnmatch
import http.client
import json
import re
import ssl
import threading
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from urllib.parse import urlparse, urlencode


from .oauth import AuthError, OAuthConfig, JwtVerifier


# ─── STS region/endpoint constants ────────────────────────────────────────────

# Global STS endpoint (region-independent, us-east-1 effective region)
_STS_GLOBAL = "sts.amazonaws.com"
# Pattern for regional STS endpoints: sts.{region}.amazonaws.com
_STS_REGIONAL_RE = re.compile(r"^sts\.[a-z0-9-]+\.amazonaws\.com$")

# ─── provider configs ─────────────────────────────────────────────────────────


@dataclass
class AwsAuthConfig:
    """AWS STS GetCallerIdentity presigned-URL bearer token."""
    region: str = "us-east-1"
    # Optional: restrict to these ARN glob patterns, e.g. "arn:aws:iam::123:role/*"
    # Empty list = accept any IAM identity from the caller's account.
    allowed_arns: list[str] = field(default_factory=list)


@dataclass
class GcpAuthConfig:
    """GCP OIDC ID Token (Workload Identity / metadata service / gcloud CLI)."""
    # The audience the token was issued for; must match the token's "aud" claim.
    # Typically the gateway's own URL, e.g. "https://my-gateway.example.com".
    audience: str = ""
    # Optional: restrict to these email addresses (service account emails).
    # Empty list = accept any Google identity.
    allowed_emails: list[str] = field(default_factory=list)


@dataclass
class AzureAuthConfig:
    """Azure AD / Entra ID JWT (Managed Identity / Service Principal)."""
    # Required: the Azure AD tenant UUID.
    tenant_id: str = ""
    # Required: the application (client) ID; becomes the expected "aud" claim.
    client_id: str = ""
    # Optional: restrict to these object IDs (oid claim).
    # Empty list = accept any identity from the tenant+application.
    allowed_oids: list[str] = field(default_factory=list)


@dataclass
class CloudAuthConfig:
    provider: str                           # "aws" | "gcp" | "azure"
    aws: AwsAuthConfig | None = None
    gcp: GcpAuthConfig | None = None
    azure: AzureAuthConfig | None = None


# ─── AWS STS verification ─────────────────────────────────────────────────────

_STS_NS = "https://sts.amazonaws.com/doc/2011-06-15/"
_STS_NS_ALT = "https://sts.amazonaws.com/doc/2011-06-15"   # some endpoints omit trailing slash


def _sts_host_ok(host: str) -> bool:
    """Return True if host is a valid AWS STS endpoint."""
    h = host.lower()
    if h == _STS_GLOBAL:
        return True
    return bool(_STS_REGIONAL_RE.match(h))


def _fetch_sts_identity(presigned_url: str) -> str:
    """Call the STS GetCallerIdentity presigned URL and return the caller ARN.

    Raises AuthError on any failure. Never logs the URL value.
    Response is capped at 64 KB. Timeout 10 s.
    """
    parsed = urlparse(presigned_url)
    if parsed.scheme != "https":
        raise AuthError("cloud_auth aws: presigned URL must use https://")
    host = (parsed.hostname or "").lower()
    if not _sts_host_ok(host):
        raise AuthError(
            f"cloud_auth aws: presigned URL host {host!r} is not a recognized "
            "STS endpoint (expected sts.amazonaws.com or sts.REGION.amazonaws.com)"
        )
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query

    try:
        ctx = ssl.create_default_context()
        port = parsed.port or 443
        conn = http.client.HTTPSConnection(host, port, timeout=10, context=ctx)
        conn.request("GET", path, headers={"Host": host, "User-Agent": "mcpwarden-gate/cloud-auth"})
        resp = conn.getresponse()
        body = resp.read(64 * 1024)
        conn.close()
    except AuthError:
        raise
    except Exception as exc:
        raise AuthError(f"cloud_auth aws: STS request failed: {type(exc).__name__}") from None

    if resp.status != 200:
        raise AuthError(f"cloud_auth aws: STS returned HTTP {resp.status}")

    # Parse XML: <GetCallerIdentityResponse>/<GetCallerIdentityResult>/<Arn>
    try:
        root = ET.fromstring(body)
    except ET.ParseError as exc:
        raise AuthError(f"cloud_auth aws: STS response XML parse error: {exc}") from None

    # Try both namespaced and unnamespaced paths
    arn: str | None = None
    for ns in (_STS_NS, _STS_NS_ALT, ""):
        prefix = f"{{{ns}}}" if ns else ""
        node = root.find(f".//{prefix}Arn")
        if node is not None and node.text:
            arn = node.text.strip()
            break

    if not arn:
        raise AuthError("cloud_auth aws: ARN not found in STS GetCallerIdentity response")
    return arn


def _verify_aws(token: str, cfg: AwsAuthConfig) -> str:
    """Verify an AWS STS presigned-URL bearer token. Returns the ARN."""
    # Token is base64url-encoded presigned URL
    try:
        padded = token.replace("-", "+").replace("_", "/")
        pad = (4 - len(padded) % 4) % 4
        presigned_url = base64.b64decode(padded + "=" * pad).decode("utf-8")
    except Exception:
        raise AuthError("cloud_auth aws: bearer token is not a valid base64url-encoded URL") from None

    arn = _fetch_sts_identity(presigned_url)

    if cfg.allowed_arns:
        if not any(fnmatch.fnmatch(arn, pattern) for pattern in cfg.allowed_arns):
            raise AuthError(
                f"cloud_auth aws: ARN is not in the allowed list "
                f"({len(cfg.allowed_arns)} pattern(s) configured)"
            )
    return arn


# ─── GCP OIDC verification ────────────────────────────────────────────────────

_GCP_ISSUER = "https://accounts.google.com"
_GCP_JWKS_URI = "https://www.googleapis.com/oauth2/v3/certs"


def _make_gcp_verifier(cfg: GcpAuthConfig) -> JwtVerifier:
    if not cfg.audience:
        raise AuthError("cloud_auth gcp: audience is not configured")
    return JwtVerifier(OAuthConfig(
        issuer=_GCP_ISSUER,
        jwks_uri=_GCP_JWKS_URI,
        audience=cfg.audience,
        required_scopes=[],
        clock_skew_seconds=0,
        jwks_cache_seconds=300,
    ))


def _verify_gcp(token: str, cfg: GcpAuthConfig, verifier: JwtVerifier) -> str:
    """Verify a GCP OIDC ID Token. Returns email or sub as identity."""
    claims = verifier.verify(token)
    email = claims.get("email", "")
    identity = email or claims.get("sub", "")

    if cfg.allowed_emails:
        if not email:
            raise AuthError("cloud_auth gcp: token has no email claim; allowed_emails requires email")
        if not any(fnmatch.fnmatch(email, pat) for pat in cfg.allowed_emails):
            raise AuthError(
                f"cloud_auth gcp: email is not in the allowed list "
                f"({len(cfg.allowed_emails)} pattern(s) configured)"
            )
    return identity


# ─── Azure AD verification ────────────────────────────────────────────────────

def _azure_jwks_uri(tenant_id: str) -> str:
    return f"https://login.microsoftonline.com/{tenant_id}/discovery/v2.0/keys"


def _azure_issuer(tenant_id: str) -> str:
    return f"https://login.microsoftonline.com/{tenant_id}/v2.0"


def _make_azure_verifier(cfg: AzureAuthConfig) -> JwtVerifier:
    if not cfg.tenant_id:
        raise AuthError("cloud_auth azure: tenant_id is not configured")
    if not cfg.client_id:
        raise AuthError("cloud_auth azure: client_id is not configured")
    return JwtVerifier(OAuthConfig(
        issuer=_azure_issuer(cfg.tenant_id),
        jwks_uri=_azure_jwks_uri(cfg.tenant_id),
        audience=cfg.client_id,
        required_scopes=[],
        clock_skew_seconds=0,
        jwks_cache_seconds=300,
    ))


def _verify_azure(token: str, cfg: AzureAuthConfig, verifier: JwtVerifier) -> str:
    """Verify an Azure AD JWT. Returns the oid (object ID) as identity."""
    claims = verifier.verify(token)
    oid = claims.get("oid", "")
    if not oid:
        # Fall back to sub if oid absent (some service principal tokens)
        oid = claims.get("sub", "")
    if not oid:
        raise AuthError("cloud_auth azure: token has no oid or sub claim")

    if cfg.allowed_oids:
        if not any(fnmatch.fnmatch(oid, pat) for pat in cfg.allowed_oids):
            raise AuthError(
                f"cloud_auth azure: oid is not in the allowed list "
                f"({len(cfg.allowed_oids)} pattern(s) configured)"
            )
    return oid


# ─── verifier ─────────────────────────────────────────────────────────────────

class CloudAuthVerifier:
    """Verify cloud-provider bearer tokens. Raises AuthError on any failure.

    Thread-safe: wraps provider-specific JwtVerifier instances (themselves
    thread-safe via _JwksCache) or stateless STS calls.
    """

    def __init__(self, config: CloudAuthConfig) -> None:
        self._config = config
        self._gcp_verifier: JwtVerifier | None = None
        self._azure_verifier: JwtVerifier | None = None

        if config.provider == "gcp" and config.gcp:
            self._gcp_verifier = _make_gcp_verifier(config.gcp)
        elif config.provider == "azure" and config.azure:
            self._azure_verifier = _make_azure_verifier(config.azure)

    def verify(self, token: str) -> str:
        """Verify the bearer token for the configured provider.

        Returns an identity string (ARN, email/sub, or oid) on success.
        Raises AuthError on any validation failure. Token value is never logged.
        """
        cfg = self._config
        if cfg.provider == "aws":
            if cfg.aws is None:
                raise AuthError("cloud_auth aws: aws config is missing")
            return _verify_aws(token, cfg.aws)
        elif cfg.provider == "gcp":
            if cfg.gcp is None or self._gcp_verifier is None:
                raise AuthError("cloud_auth gcp: gcp config is missing")
            return _verify_gcp(token, cfg.gcp, self._gcp_verifier)
        elif cfg.provider == "azure":
            if cfg.azure is None or self._azure_verifier is None:
                raise AuthError("cloud_auth azure: azure config is missing")
            return _verify_azure(token, cfg.azure, self._azure_verifier)
        else:
            raise AuthError(f"cloud_auth: unknown provider {cfg.provider!r}")

    def warmup(self) -> None:
        """Pre-fetch JWKS for GCP/Azure verifiers. Logs warnings on failure.

        No-op for AWS (STS is called per-request).
        """
        import sys
        verifier = self._gcp_verifier or self._azure_verifier
        if verifier is None:
            return
        try:
            verifier._get_jwks()
            print(f"[mcpwarden-gate serve] cloud_auth {self._config.provider}: JWKS fetched successfully",
                  file=sys.stderr)
        except Exception as exc:
            print(f"[mcpwarden-gate serve] cloud_auth {self._config.provider}: "
                  f"warning: JWKS prefetch failed: {exc} (will retry on first request)",
                  file=sys.stderr)
