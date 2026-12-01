# B3 Limits

Honest limits of the B3 OAuth 2.1 JWT implementation.

## Supported algorithms

Only **RS256** (RSA PKCS#1 v1.5 + SHA-256) is supported.

- ES256 (ECDSA) is not supported.
- HS256 (HMAC) is not supported.
- Any token with an `alg` other than `RS256` is rejected with `AuthError`.

Rationale: RS256 is the most widely deployed algorithm for JWKS-based OAuth.
Adding ES256 requires non-trivial DER/ASN.1 handling; it was not included in B3.

## No token revocation

The gateway does not check token revocation.  There is no introspection endpoint
call.  A revoked token that is not yet expired will pass validation until its `exp`
claim lapses.  Deployments that require immediate revocation must use short-lived
tokens (e.g. `exp` ≤ 5 minutes).

## JWKS fetch blocks briefly on first request

If the JWKS cache is empty (first request, or cache expired), the JWKS fetch happens
synchronously on the request thread.  This adds the JWKS fetch latency (typically
< 1 s on a local network, up to several seconds over the internet) to the first
request of each cache interval.

## No PKCE or Authorization Code Flow

The gateway is a **resource server**, not an authorization server.  It verifies
presented tokens but does not issue them.  PKCE, authorization codes, refresh
tokens, and token exchange are out of scope.

## Audience is a single string

The `aud` claim is compared to a single configured string.  Multi-audience tokens
(where `aud` is a list) are supported (the configured audience must appear in the
list), but it is not possible to allow multiple audiences.

## `nbf` is optional

The spec makes `nbf` optional; B3 follows the spec.  Tokens without `nbf` are
accepted.  When `nbf` is present, it is validated (token must not be used before
the not-before time, with clock-skew tolerance applied).

## JWKS over HTTP (loopback only)

When `oauth_jwks_url` uses `http://`, the JWKS is fetched without TLS.  This is
permitted **only** for loopback addresses (`127.x.x.x`, `::1`, `localhost`) and
is intended for local development and testing only.  Any `http://` URL pointing
at a non-loopback host is rejected at fetch time with an error.  Production
deployments must use `https://`.

## Mutual exclusivity with static token

`[gateway.oauth]` and `--token`/`MCPWARDEN_TOKEN` cannot be used together.  The
server refuses to start if both are set.
