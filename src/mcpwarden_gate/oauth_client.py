"""OAuth 2.1 client for remote MCP servers (6.1).

The gateway acts as an OAuth 2.1 public client (Authorization Code + PKCE, RFC 7636).
Tokens are stored in the state directory at mode 0600, one file per server.
No third-party libraries: only stdlib (urllib, http.client, json, hashlib, secrets, base64).

Public API (used by http_upstream.py and the UI backend):
  discover_metadata(issuer_url) -> dict
  PKCEFlow                      -- build auth URL, exchange code for token
  get_token(state_dir, server)  -> TokenData | None
  save_token(state_dir, server, data)
  delete_token(state_dir, server)
  is_expired(td, margin=60.0)   -> bool
  refresh_token_data(token_url, client_id, td) -> TokenData
  revoke_token_data(revocation_url, client_id, td)
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import os
import secrets
import ssl
import time
import urllib.parse
from dataclasses import dataclass, asdict
from pathlib import Path


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------

class OAuthError(Exception):
    """Raised when an OAuth operation fails."""


# ---------------------------------------------------------------------------
# Token storage
# ---------------------------------------------------------------------------

@dataclass
class TokenData:
    access_token: str
    token_type: str = "Bearer"
    expires_at: float = 0.0        # unix timestamp; 0 = unknown (treat as never expires)
    refresh_token: str | None = None
    scope: str | None = None


def _token_path(state_dir: Path, server: str) -> Path:
    """Path of the token file for *server* inside *state_dir*."""
    # sanitise server name: keep only safe chars
    safe = "".join(c if c.isalnum() or c in "-_." else "_" for c in server)
    return state_dir / f"oauth_token_{safe}.json"


def get_token(state_dir: Path, server: str) -> "TokenData | None":
    """Return the stored TokenData for *server*, or None if no token exists."""
    p = _token_path(state_dir, server)
    try:
        raw = p.read_bytes()
    except FileNotFoundError:
        return None
    try:
        d = json.loads(raw)
        return TokenData(
            access_token=d["access_token"],
            token_type=d.get("token_type", "Bearer"),
            expires_at=float(d.get("expires_at", 0)),
            refresh_token=d.get("refresh_token"),
            scope=d.get("scope"),
        )
    except (KeyError, ValueError, TypeError):
        return None


def save_token(state_dir: Path, server: str, data: TokenData) -> None:
    """Write *data* to the token file (mode 0600, atomic)."""
    state_dir.mkdir(parents=True, exist_ok=True)
    p = _token_path(state_dir, server)
    tmp = p.with_suffix(".tmp")
    payload = json.dumps(asdict(data), ensure_ascii=False).encode()
    # write to temp file, set permissions, rename (atomic on POSIX)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, payload)
    finally:
        os.close(fd)
    os.chmod(tmp, 0o600)
    os.replace(tmp, p)


def delete_token(state_dir: Path, server: str) -> None:
    """Remove the stored token for *server* (no-op if not found)."""
    p = _token_path(state_dir, server)
    try:
        p.unlink()
    except FileNotFoundError:
        pass


def is_expired(td: TokenData, margin: float = 60.0) -> bool:
    """True if the access token is expired (or expires within *margin* seconds).

    Returns False when expires_at == 0 (unknown expiry).
    """
    if td.expires_at == 0:
        return False
    return time.time() + margin >= td.expires_at


# ---------------------------------------------------------------------------
# HTTP helpers (stdlib only)
# ---------------------------------------------------------------------------

def _https_get(url: str, timeout: float = 10.0) -> dict:
    """GET *url* over TLS; return parsed JSON.  Max 1 MB response."""
    p = urllib.parse.urlparse(url)
    if p.scheme not in ("https", "http"):
        raise OAuthError(f"unsupported scheme {p.scheme!r}")
    host = p.hostname or ""
    port = p.port
    path = (p.path or "/") + (("?" + p.query) if p.query else "")
    if p.scheme == "https":
        ctx = ssl.create_default_context()
        conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.request("GET", path, headers={"Host": host, "User-Agent": "mcpwarden-gate/oauth"})
        resp = conn.getresponse()
        body = resp.read(1 * 1024 * 1024)
        if resp.status != 200:
            raise OAuthError(f"HTTP {resp.status} from {url}")
        return json.loads(body)
    except OAuthError:
        raise
    except Exception as exc:
        raise OAuthError(f"GET {url} failed: {type(exc).__name__}: {exc}") from None
    finally:
        conn.close()


def _https_post_form(url: str, params: dict[str, str], timeout: float = 15.0) -> dict:
    """POST URL-encoded form to *url* over TLS; return parsed JSON."""
    p = urllib.parse.urlparse(url)
    host = p.hostname or ""
    port = p.port
    path = (p.path or "/") + (("?" + p.query) if p.query else "")
    body = urllib.parse.urlencode(params).encode("ascii")
    if p.scheme == "https":
        ctx = ssl.create_default_context()
        conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.request("POST", path, body=body, headers={
            "Host": host,
            "Content-Type": "application/x-www-form-urlencoded",
            "Content-Length": str(len(body)),
            "User-Agent": "mcpwarden-gate/oauth",
        })
        resp = conn.getresponse()
        raw = resp.read(256 * 1024)
        try:
            d = json.loads(raw)
        except ValueError:
            raise OAuthError(f"non-JSON response from {url}: HTTP {resp.status}") from None
        if resp.status >= 400:
            err = d.get("error", "unknown_error") if isinstance(d, dict) else "unknown_error"
            desc = d.get("error_description", "") if isinstance(d, dict) else ""
            raise OAuthError(f"token endpoint error: {err}" + (f": {desc}" if desc else ""))
        return d
    except OAuthError:
        raise
    except Exception as exc:
        raise OAuthError(f"POST {url} failed: {type(exc).__name__}: {exc}") from None
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Server metadata discovery (RFC 8414)
# ---------------------------------------------------------------------------

def discover_metadata(issuer_url: str) -> dict:
    """Fetch OAuth 2.0 Authorization Server Metadata (RFC 8414).

    Tries /.well-known/oauth-authorization-server first, then
    /.well-known/openid-configuration as a fallback.
    Returns the raw metadata dict (always contains at least authorization_endpoint
    and token_endpoint on success).
    """
    base = issuer_url.rstrip("/")
    urls = [
        base + "/.well-known/oauth-authorization-server",
        base + "/.well-known/openid-configuration",
    ]
    last_exc: Exception | None = None
    for url in urls:
        try:
            meta = _https_get(url)
            if isinstance(meta, dict) and "token_endpoint" in meta:
                return meta
        except OAuthError as e:
            last_exc = e
    raise OAuthError(
        f"OAuth metadata discovery failed for {issuer_url!r}: "
        + (str(last_exc) if last_exc else "no valid metadata found")
    )


# ---------------------------------------------------------------------------
# PKCE flow
# ---------------------------------------------------------------------------

def _b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


class PKCEFlow:
    """One Authorization Code + PKCE flow.  Create once per login attempt."""

    def __init__(self) -> None:
        self.code_verifier: str = _b64url(secrets.token_bytes(48))
        digest = hashlib.sha256(self.code_verifier.encode("ascii")).digest()
        self.code_challenge: str = _b64url(digest)
        self.state: str = _b64url(secrets.token_bytes(16))

    def auth_url(self, auth_endpoint: str, client_id: str,
                 redirect_uri: str, scope: str) -> str:
        """Build the authorization URL to open in the user's browser."""
        params = {
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "scope": scope,
            "state": self.state,
            "code_challenge": self.code_challenge,
            "code_challenge_method": "S256",
        }
        return auth_endpoint + "?" + urllib.parse.urlencode(params)

    def exchange(self, token_endpoint: str, client_id: str,
                 redirect_uri: str, code: str) -> TokenData:
        """Exchange authorization *code* for tokens.  Returns TokenData."""
        params = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
            "client_id": client_id,
            "code_verifier": self.code_verifier,
        }
        return _parse_token_response(_https_post_form(token_endpoint, params))


# ---------------------------------------------------------------------------
# Token operations
# ---------------------------------------------------------------------------

def _parse_token_response(d: dict) -> TokenData:
    if not isinstance(d, dict) or "access_token" not in d:
        raise OAuthError("token response missing access_token")
    at = d["access_token"]
    if not isinstance(at, str) or not at:
        raise OAuthError("access_token is not a non-empty string")
    expires_in = d.get("expires_in")
    expires_at = (time.time() + float(expires_in)) if isinstance(expires_in, (int, float)) else 0.0
    rt = d.get("refresh_token")
    return TokenData(
        access_token=at,
        token_type=d.get("token_type", "Bearer"),
        expires_at=expires_at,
        refresh_token=rt if isinstance(rt, str) else None,
        scope=d.get("scope") if isinstance(d.get("scope"), str) else None,
    )


def refresh_token_data(token_url: str, client_id: str, td: TokenData) -> TokenData:
    """Use the refresh token to obtain a new access token.  Returns updated TokenData.

    Raises OAuthError if td has no refresh_token or if the endpoint returns an error.
    """
    if not td.refresh_token:
        raise OAuthError("no refresh_token available")
    params = {
        "grant_type": "refresh_token",
        "refresh_token": td.refresh_token,
        "client_id": client_id,
    }
    new = _parse_token_response(_https_post_form(token_url, params))
    # Preserve the refresh_token if the new response doesn't include one (some servers omit it)
    if new.refresh_token is None:
        new.refresh_token = td.refresh_token
    return new


def revoke_token_data(revocation_url: str, client_id: str, td: TokenData) -> None:
    """Revoke the access token (and refresh token if present).

    Errors are ignored per RFC 7009 §2.2: the client SHOULD treat revocation
    as best-effort.
    """
    tokens = [td.access_token]
    if td.refresh_token:
        tokens.append(td.refresh_token)
    for tok in tokens:
        try:
            _https_post_form(revocation_url, {"token": tok, "client_id": client_id})
        except OAuthError:
            pass  # revocation is best-effort
