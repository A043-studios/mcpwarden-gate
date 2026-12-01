"""OAuth 2.1 JWT verification for the gateway (B3).

Only stdlib is used by default.  If the ``cryptography`` package is installed it is
used for RSA signature verification; otherwise an ssl/ctypes path is attempted.

Security invariants:
  - Only RS256 supported.  Other algorithms → AuthError (no fallback, no unsigned tokens).
  - Token value is NEVER written to any log.
  - Fail-closed: any error during verification raises AuthError → 401.
  - JWKS is fetched over TLS (or HTTP for loopback in dev/test only).
  - On cache miss for a kid, JWKS is re-fetched immediately (supports key rotation).
  - Cache TTL enforced; refresh is guarded by a lock (one fetch at a time).
"""

from __future__ import annotations

import base64
import http.client
import json
import ssl
import threading
import time
from dataclasses import dataclass, field
from urllib.parse import urlparse


# ─── exceptions ───────────────────────────────────────────────────────────────

class AuthError(Exception):
    """Raised when token validation fails.  Message is safe to log (no token value)."""


# ─── config ───────────────────────────────────────────────────────────────────

@dataclass
class OAuthConfig:
    issuer: str
    jwks_uri: str
    audience: str
    required_scopes: list[str] = field(default_factory=list)
    clock_skew_seconds: int = 0
    jwks_cache_seconds: int = 300


# ─── base64url helpers ────────────────────────────────────────────────────────

def _b64url_decode(s: str) -> bytes:
    """Decode a base64url string (no padding required)."""
    s = s.replace("-", "+").replace("_", "/")
    pad = (4 - len(s) % 4) % 4
    s += "=" * pad
    return base64.b64decode(s)


def _parse_b64url_json(s: str) -> dict:
    try:
        return json.loads(_b64url_decode(s).decode("utf-8"))
    except Exception as exc:
        raise AuthError(f"JWT: cannot parse segment: {type(exc).__name__}") from None


# ─── JWKS fetch ───────────────────────────────────────────────────────────────

def _is_loopback(host: str) -> bool:
    """Return True if host is a loopback address (127.0.0.0/8, ::1, localhost)."""
    h = host.lower()
    if h in ("localhost", "::1", "127.0.0.1"):
        return True
    parts = h.split(".")
    if len(parts) == 4:
        try:
            octets = [int(p) for p in parts]
            if octets[0] == 127 and all(0 <= o <= 255 for o in octets):
                return True
        except ValueError:
            pass
    return False


def _fetch_jwks(jwks_uri: str) -> dict:
    """Fetch the JWKS JSON from jwks_uri.  TLS-verified for https://, plain for http://.
    No redirects. Timeout 10s. Response capped at 1 MB.
    """
    parsed = urlparse(jwks_uri)
    scheme = parsed.scheme
    host = parsed.hostname or ""
    port = parsed.port
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query

    try:
        if scheme == "https":
            port = port or 443
            ctx = ssl.create_default_context()
            conn = http.client.HTTPSConnection(host, port, timeout=10, context=ctx)
        elif scheme == "http":
            port = port or 80
            if not _is_loopback(host):
                raise AuthError(
                    f"JWKS URI uses http:// with non-loopback host {host!r}; "
                    "https:// is required for non-loopback addresses"
                )
            conn = http.client.HTTPConnection(host, port, timeout=10)
        else:
            raise AuthError(f"JWKS URI has unsupported scheme: {scheme!r}")

        conn.request("GET", path, headers={"Host": host, "User-Agent": "mcpwarden-gate/b3"})
        resp = conn.getresponse()
        if resp.status != 200:
            raise AuthError(f"JWKS fetch failed: HTTP {resp.status}")
        body = resp.read(1 * 1024 * 1024)  # 1 MB max
        conn.close()
    except AuthError:
        raise
    except Exception as exc:
        raise AuthError(f"JWKS fetch error: {type(exc).__name__}: {exc}") from None

    try:
        return json.loads(body)
    except Exception:
        raise AuthError("JWKS response is not valid JSON") from None


# ─── RSA signature verification ───────────────────────────────────────────────

def _verify_rs256_cryptography(message: bytes, signature: bytes, jwk: dict) -> None:
    """Verify RS256 signature using the cryptography package."""
    from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicNumbers
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.hazmat.primitives import hashes
    from cryptography.exceptions import InvalidSignature

    def _b64int(s: str) -> int:
        return int.from_bytes(_b64url_decode(s), "big")

    n = _b64int(jwk["n"])
    e = _b64int(jwk["e"])
    pub = RSAPublicNumbers(e, n).public_key()
    try:
        pub.verify(signature, message, padding.PKCS1v15(), hashes.SHA256())
    except InvalidSignature:
        raise AuthError("JWT: RS256 signature invalid") from None


def _verify_rs256_ssl(message: bytes, signature: bytes, jwk: dict) -> None:
    """Verify RS256 signature using stdlib ssl / OpenSSL via ctypes.

    Constructs DER-encoded SubjectPublicKeyInfo from JWKS n/e values and
    uses OpenSSL EVP APIs via ctypes to verify.
    """

    def _b64bytes(s: str) -> bytes:
        return _b64url_decode(s)

    def _encode_int(n: int) -> bytes:
        """Encode integer as DER INTEGER (positive, minimal encoding)."""
        b = n.to_bytes((n.bit_length() + 7) // 8 or 1, "big")
        if b[0] & 0x80:
            b = b"\x00" + b
        return _der_tlv(0x02, b)

    def _der_tlv(tag: int, value: bytes) -> bytes:
        length = len(value)
        if length < 0x80:
            return bytes([tag, length]) + value
        elif length < 0x100:
            return bytes([tag, 0x81, length]) + value
        else:
            lb = length.to_bytes(2, "big")
            return bytes([tag, 0x82]) + lb + value

    n_bytes = _b64bytes(jwk["n"])
    e_bytes = _b64bytes(jwk["e"])
    n_int = int.from_bytes(n_bytes, "big")
    e_int = int.from_bytes(e_bytes, "big")

    rsa_key_der = _der_tlv(0x30, _encode_int(n_int) + _encode_int(e_int))
    rsa_oid = bytes([
        0x30, 0x0d,
        0x06, 0x09,
        0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
        0x05, 0x00,
    ])
    bit_string = _der_tlv(0x03, b"\x00" + rsa_key_der)
    spki = _der_tlv(0x30, rsa_oid + bit_string)

    try:
        import ctypes
        import ctypes.util
        libc_name = ctypes.util.find_library("crypto") or "libcrypto.so"
        libcrypto = ctypes.CDLL(libc_name)

        libcrypto.d2i_PUBKEY.restype = ctypes.c_void_p
        libcrypto.d2i_PUBKEY.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_char_p), ctypes.c_long]
        libcrypto.EVP_PKEY_free.restype = None
        libcrypto.EVP_PKEY_free.argtypes = [ctypes.c_void_p]
        libcrypto.EVP_DigestVerifyInit.restype = ctypes.c_int
        libcrypto.EVP_DigestVerify.restype = ctypes.c_int
        libcrypto.EVP_MD_CTX_new.restype = ctypes.c_void_p
        libcrypto.EVP_MD_CTX_free.restype = None
        libcrypto.EVP_MD_CTX_free.argtypes = [ctypes.c_void_p]
        libcrypto.EVP_sha256.restype = ctypes.c_void_p

        spki_buf = ctypes.c_char_p(spki)
        pkey = libcrypto.d2i_PUBKEY(None, ctypes.byref(spki_buf), len(spki))
        if not pkey:
            raise AuthError("JWT: failed to load RSA public key")

        md_ctx = libcrypto.EVP_MD_CTX_new()
        if not md_ctx:
            libcrypto.EVP_PKEY_free(pkey)
            raise AuthError("JWT: EVP_MD_CTX_new failed")
        try:
            sha256 = libcrypto.EVP_sha256()
            rc = libcrypto.EVP_DigestVerifyInit(md_ctx, None, sha256, None, pkey)
            if rc != 1:
                raise AuthError("JWT: EVP_DigestVerifyInit failed")
            rc = libcrypto.EVP_DigestVerify(
                md_ctx,
                ctypes.c_char_p(signature), ctypes.c_size_t(len(signature)),
                ctypes.c_char_p(message), ctypes.c_size_t(len(message)),
            )
            if rc != 1:
                raise AuthError("JWT: RS256 signature invalid")
        finally:
            libcrypto.EVP_MD_CTX_free(md_ctx)
            libcrypto.EVP_PKEY_free(pkey)
    except AuthError:
        raise
    except Exception as exc:
        raise AuthError(
            f"JWT: RS256 verification unavailable: {type(exc).__name__}: {exc}. "
            "Install the 'cryptography' package for RS256 support."
        ) from None


def _verify_rs256(message: bytes, signature: bytes, jwk: dict) -> None:
    """Try cryptography package first, fall back to ssl/ctypes."""
    try:
        import cryptography  # noqa: F401
        _verify_rs256_cryptography(message, signature, jwk)
        return
    except ImportError:
        pass
    except AuthError:
        raise

    _verify_rs256_ssl(message, signature, jwk)


# ─── JWKS cache ───────────────────────────────────────────────────────────────

class _JwksCache:
    """Thread-safe JWKS cache (kid → JWK dict)."""

    def __init__(self, jwks_uri: str, cache_seconds: int) -> None:
        self._uri = jwks_uri
        self._ttl = cache_seconds
        self._keys: dict[str, dict] = {}
        self._expires: float = 0.0
        self._lock = threading.Lock()

    def _load_raw(self, raw: dict) -> dict[str, dict]:
        keys = {}
        nokid_index = 0
        for k in raw.get("keys", []):
            kid = k.get("kid")
            if kid:
                keys[kid] = k
            else:
                # Use an internal unique key so kid-less entries don't overwrite each other.
                # The _find_key no-kid path iterates all values, so they remain reachable.
                keys[f"__nokid_{nokid_index}__"] = k
                nokid_index += 1
        return keys

    def get(self, force: bool = False) -> dict[str, dict]:
        """Return JWKS map (kid → JWK).  Re-fetches when TTL expired or force=True."""
        with self._lock:
            if not force and self._keys and time.monotonic() < self._expires:
                return dict(self._keys)
            raw = _fetch_jwks(self._uri)
            self._keys = self._load_raw(raw)
            self._expires = time.monotonic() + self._ttl
            return dict(self._keys)

    def get_or_refresh_for_kid(self, kid: str) -> dict[str, dict]:
        """Return JWKS map; if kid is not in cache, do an immediate re-fetch.

        This supports JWKS key rotation: when a JWT uses a key not yet cached,
        the gateway fetches the latest JWKS immediately.

        When multiple threads concurrently see an unknown kid, only one JWKS
        fetch is performed; subsequent threads re-use the refreshed cache.
        """
        jwks = self.get(force=False)
        if not kid or kid in jwks:
            return jwks
        # Kid not found — force exactly one re-fetch under the cache lock so that
        # concurrent threads with the same unknown kid don't each trigger a fetch.
        with self._lock:
            if kid in self._keys:
                # Another thread already refreshed; use its result.
                return dict(self._keys)
            raw = _fetch_jwks(self._uri)
            self._keys = self._load_raw(raw)
            self._expires = time.monotonic() + self._ttl
            return dict(self._keys)


# ─── verifier ─────────────────────────────────────────────────────────────────

class JwtVerifier:
    """Verify RS256 JWT Bearer tokens against an OAuth 2.1 issuer."""

    def __init__(self, config: OAuthConfig) -> None:
        self._config = config
        self._cache = _JwksCache(config.jwks_uri, config.jwks_cache_seconds)

    # For test introspection / warm-up
    def _get_jwks(self) -> dict[str, dict]:
        return self._cache.get(force=True)

    def verify(self, token: str) -> dict:
        """Verify a JWT Bearer token.  Returns the claims dict on success.
        Raises AuthError on any validation failure.  Token value is never logged.
        """
        # 1. Split
        parts = token.split(".")
        if len(parts) != 3:
            raise AuthError("JWT: not a valid three-part token")

        header_b64, payload_b64, sig_b64 = parts
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")

        # 2. Parse header + payload
        header = _parse_b64url_json(header_b64)
        claims = _parse_b64url_json(payload_b64)
        try:
            sig = _b64url_decode(sig_b64)
        except Exception:
            raise AuthError("JWT: cannot decode signature") from None

        # 3. Algorithm check — only RS256 is accepted
        alg = header.get("alg", "")
        if alg != "RS256":
            raise AuthError(f"JWT: unsupported algorithm {alg!r}; only RS256 is supported")

        # 4. Find key — fetch JWKS, re-fetch if kid missing (key rotation)
        kid = header.get("kid", "")
        try:
            jwks = self._cache.get_or_refresh_for_kid(kid)
        except AuthError:
            raise
        except Exception as exc:
            raise AuthError(f"JWT: JWKS unavailable: {type(exc).__name__}") from None

        if not jwks:
            raise AuthError("JWT: JWKS has no keys")

        jwk = self._find_key(jwks, kid, signing_input, sig)

        # 5. Verify signature
        _verify_rs256(signing_input, sig, jwk)

        # 6. Validate claims
        self._validate_claims(claims)

        return claims

    def _find_key(self, jwks: dict, kid: str, signing_input: bytes, sig: bytes) -> dict:
        """Find the right JWK for this token.

        If kid is present and found: use that key directly.
        If kid is present but not found: AuthError.
        If no kid: try all RSA signing keys; first match wins.
        """
        if kid:
            if kid not in jwks:
                raise AuthError(f"JWT: key id {kid!r} not found in JWKS")
            jwk = jwks[kid]
            if jwk.get("kty") != "RSA":
                raise AuthError(f"JWT: key {kid!r} has type {jwk.get('kty')!r}, expected RSA")
            if jwk.get("use", "sig") != "sig":
                raise AuthError(f"JWT: key {kid!r} has use={jwk.get('use')!r}, expected 'sig'")
            return jwk
        else:
            # No kid: try each RSA signing key
            for k in jwks.values():
                if k.get("kty") == "RSA" and k.get("use", "sig") == "sig":
                    try:
                        _verify_rs256(signing_input, sig, k)
                        return k
                    except AuthError:
                        continue
            raise AuthError("JWT: no matching RSA key found in JWKS")

    def _validate_claims(self, claims: dict) -> None:
        cfg = self._config
        now = time.time()
        skew = cfg.clock_skew_seconds

        # iss
        iss = claims.get("iss")
        if iss is None:
            raise AuthError("JWT: missing 'iss' claim")
        if iss != cfg.issuer:
            raise AuthError("JWT: 'iss' claim does not match configured issuer")

        # aud
        aud = claims.get("aud")
        if aud is None:
            raise AuthError("JWT: missing 'aud' claim")
        if isinstance(aud, str):
            if aud != cfg.audience:
                raise AuthError("JWT: 'aud' claim does not match configured audience")
        elif isinstance(aud, list):
            if cfg.audience not in aud:
                raise AuthError("JWT: 'aud' claim list does not contain configured audience")
        else:
            raise AuthError("JWT: 'aud' claim has unexpected type")

        # exp (required)
        exp = claims.get("exp")
        if exp is None:
            raise AuthError("JWT: missing 'exp' claim")
        if not isinstance(exp, (int, float)):
            raise AuthError("JWT: 'exp' claim is not a number")
        if now > exp + skew:
            raise AuthError("JWT: token has expired")

        # nbf (optional — only validated when present)
        nbf = claims.get("nbf")
        if nbf is not None:
            if not isinstance(nbf, (int, float)):
                raise AuthError("JWT: 'nbf' claim is not a number")
            if now < nbf - skew:
                raise AuthError("JWT: token not yet valid (nbf)")

        # scope (only checked when required_scopes is non-empty)
        required = set(cfg.required_scopes)
        if required:
            scope_claim = claims.get("scope")
            if scope_claim is None:
                raise AuthError("JWT: missing 'scope' claim")
            if isinstance(scope_claim, list):
                provided = set(scope_claim)
            elif isinstance(scope_claim, str):
                provided = set(scope_claim.split())
            else:
                raise AuthError("JWT: 'scope' claim is not a string or list")
            missing = required - provided
            if missing:
                raise AuthError(f"JWT: missing required scopes: {', '.join(sorted(missing))}")

        # sub (required; written to audit log as client identity)
        sub = claims.get("sub")
        if sub is None:
            raise AuthError("JWT: missing 'sub' claim")
        if not isinstance(sub, str) or not sub:
            raise AuthError("JWT: 'sub' claim is empty or not a string")
