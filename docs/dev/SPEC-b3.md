# SPEC-B3: OAuth 2.1 JWT Token Verification

## Purpose

B2 introduced a static Bearer-token authentication mode. B3 adds OAuth 2.1 JWT
verification: the gateway can validate signed JWTs from an external identity provider
and write the token's `sub` claim into the audit log as the client identity.

## Configuration

A new optional `[gateway.oauth]` section in the policy TOML:

```toml
[gateway.oauth]
issuer = "https://auth.example.com"
jwks_uri = "https://auth.example.com/.well-known/jwks.json"
audience = "mcpwarden"
required_scopes = ["mcp:read", "mcp:write"]
clock_skew_seconds = 30
jwks_cache_seconds = 300
```

| Field | Type | Required | Default | Description |
|---|---|---|---|---|
| `issuer` | string | yes | — | Expected `iss` claim; must be `https://` URL |
| `jwks_uri` | string | yes | — | JWKS endpoint; must be `https://` URL |
| `audience` | string | yes | — | Expected `aud` claim |
| `required_scopes` | list of strings | no | `[]` | All listed scopes must appear in `scope` claim |
| `clock_skew_seconds` | integer | no | 30 | Allowed `exp`/`nbf` skew in seconds |
| `jwks_cache_seconds` | integer | no | 300 | TTL for the cached JWKS response |

## Mutual exclusivity

`[gateway.oauth]` and `--token` / `MCPWARDEN_TOKEN` are mutually exclusive. The
server refuses to start if both are configured.

## `src/mcpwarden_gate/oauth.py` (new file)

### `OAuthConfig` (dataclass)

Fields match the `[gateway.oauth]` section.

### `AuthError(Exception)`

Raised by `JwtVerifier.verify()` for all token-validation failures. The message
is safe to log (no token values).

### `JwtVerifier`

```
JwtVerifier(config: OAuthConfig)
verify(token: str) -> dict        # returns claims dict or raises AuthError
```

#### JWT parsing

Base64url-decode header and payload (no padding), parse as JSON. No external
JWT library.

#### Signature verification

RS256 only. The gateway tries `cryptography` (PyPI package) first; if not
available, falls back to `ssl.SSLContext` RSA verification. If neither method
succeeds, raises `AuthError` with a clear message — no unsigned fallback.

#### JWKS fetch

HTTP GET to `jwks_uri` with TLS verification. No redirects followed. Response
cached for `jwks_cache_seconds`. Cache is per-`JwtVerifier` instance with a
`threading.Lock`.

#### Claims validation

| Claim | Rule |
|---|---|
| `iss` | must equal `config.issuer` |
| `aud` | must equal `config.audience` (string) or contain it (list) |
| `exp` | must be in the future (allowing `clock_skew_seconds`) |
| `nbf` | if present, must be in the past (allowing `clock_skew_seconds`) |
| `scope` | all `required_scopes` must appear (space-separated string) |
| `sub` | must be present; written to audit log as client identity |

All checks are mandatory. A missing claim is a failure.

#### Security invariants

- Token value is **never** written to any log
- `sub` claim is logged as the client identity
- Fail-closed: any error → `AuthError` → 401

## `src/mcpwarden_gate/http_server.py` changes

- When `policy.oauth` is set: use `JwtVerifier` instead of static HMAC comparison
- Mutual-exclusion check at startup: if both `token` and `policy.oauth` are set, print error and return exit code 2
- On JWT failure: reply `401` with `WWW-Authenticate: Bearer error="invalid_token"`
- After successful JWT validation: set `sub` claim as `client_id` in the session audit log
- JWKS fetch errors at startup: warn to stderr, do not abort (tokens are verified lazily on first request)

## `src/mcpwarden_gate/config.py` changes

- Add `OAuthConfig` dataclass
- Parse `[gateway.oauth]` from policy TOML
- Add `oauth: OAuthConfig | None` field to `Policy` (default `None`)
- Validation: `issuer` must start with `https://`; `jwks_uri` must start with `https://`

## `docs/b3-limits.md`

Honest limitations of the B3 implementation.

## Acceptance criteria

1. All pre-existing tests continue to pass
2. New tests in `tests/test_b3_oauth.py` pass
3. Commit `feat(B3): OAuth 2.1 JWT verification (RS256, JWKS, claims)`
4. Pushed to `origin/b3-builder`
