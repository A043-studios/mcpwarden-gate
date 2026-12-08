# B3 Adversarial Review: OAuth 2.1 JWT-Verifikation

**Reviewer:** Automated adversarial review (read-only)
**Branch:** `origin/b3-builder`
**Files reviewed:** `docs/SPEC-b3.md`, `src/mcpwarden_gate/oauth.py`,
`src/mcpwarden_gate/http_server.py`, `src/mcpwarden_gate/config.py`,
`docs/b3-limits.md`

**Result:** 0 CRITICAL · 2 IMPORTANT · 5 MINOR

> **Stand main (02.12.2026):** Beide IMPORTANT-Befunde sind behoben — `b3-limits.md`
> dokumentiert `nbf` korrekt als optional; `scope` als JSON-Array wird akzeptiert.

---

## Positive findings

Before the issues: several things are done well.

- **Algorithm confusion** is not possible. `alg` is read from the JWT header and
  compared with strict equality to `"RS256"` (line 307 `oauth.py`) before any
  JWKS lookup or signature attempt. `alg: none` → `AuthError`. `alg: HS256` →
  `AuthError`.
- **Signature verification** is genuine cryptography (`cryptography` / OpenSSL
  `EVP_DigestVerify`), not base64-decode-only.
- **Token value never logged.** `_check_auth()` swallows `AuthError` silently;
  `auth_failed` audit entry records only ip + path. `AuthError` messages contain
  only type names, no token material.
- **JWKS redirects not followed.** `http.client` does not follow redirects; a
  non-200 response raises `AuthError`.
- **TLS enforced for https://.** `ssl.create_default_context()` with default
  verification; no `check_hostname=False`.
- **Clock skew** applied symmetrically: `now > exp + skew` for expiry,
  `now < nbf - skew` for not-before. Both directions correct.
- **Audience** handles both string and list forms per RFC 7519.
- **Race condition on cache TTL** is handled: the entire fetch is inside the
  `threading.Lock`, so two threads with an expired cache serialise; only one
  fetches.
- **Static-token comparison** uses `hmac.compare_digest` on SHA-256 digests —
  timing-safe.

---

## [IMPORTANT] `nbf` dokumentiert als mandatory, Code macht es optional

**Reproduktion:**
Erstelle ein gültiges RS256-JWT ohne `nbf`-Claim und stelle es an den Gateway.

```python
payload = {"iss": cfg.issuer, "aud": cfg.audience,
           "sub": "user1", "exp": time.time() + 60}
# kein nbf-Feld
token = sign_rs256(payload, private_key)
claims = verifier.verify(token)   # → dict, kein Fehler
```

**Problem:**
`b3-limits.md` dokumentiert explizit: *"B3 treats it as mandatory. Tokens without
`nbf` are rejected."* Der Code (oauth.py Zeile 391–397) enthält sogar den
Kommentar `# nbf (optional — only validated when present)` und prüft nur, wenn
`claims.get("nbf") is not None`. Tokens ohne `nbf` werden durchgelassen.

Die Dokumentation lügt über eine Sicherheitseigenschaft. Wenn ein Operator
diese Eigenschaft als Defense-in-Depth-Maßnahme einplant (z. B. um sicherzustellen,
dass alle Tokens einen Ausstellungszeitpunkt tragen), ist der Gateway transparent,
ohne es anzuzeigen.

**Empfehlung:** Entweder `nbf` im Code wirklich als required durchsetzen
(`if nbf is None: raise AuthError("JWT: missing 'nbf' claim")`), oder
`b3-limits.md` korrigieren ("`nbf` is optional; tokens without it are accepted").

---

## [IMPORTANT] Scope-Claim: Array-Format wird fälschlich abgelehnt

**Reproduktion:**
Stelle ein JWT mit einem Array-scope aus — wie es Azure AD, Keycloak und
andere Identity Provider tun:

```json
{ "scope": ["mcp:read", "mcp:write"] }
```

**Problem:**
`_validate_claims()` (oauth.py Zeile 405–406):

```python
if not isinstance(scope_claim, str):
    raise AuthError("JWT: 'scope' claim is not a string")
```

Ein JWT mit `scope` als JSON-Array → `AuthError` → 401. Gültige Tokens werden
abgelehnt. Zwar ist RFC 6749 / RFC 9068 normativ für space-separated strings,
aber zahlreiche produktive IdPs (Azure AD v2, Keycloak mit bestimmten Mapper-
Konfigurationen, Auth0 bei RBAC) liefern `scope` als Array.

Die Interoperabilität bricht ohne Fehlermeldung, die auf das Format hinweist;
Betreiber sehen nur einen 401 und müssen die JWT-Payload dekodieren, um den
Grund zu verstehen.

**Empfehlung:** Array-Format unterstützen:

```python
if isinstance(scope_claim, list):
    provided = set(scope_claim)
elif isinstance(scope_claim, str):
    provided = set(scope_claim.split())
else:
    raise AuthError("JWT: 'scope' claim is not a string or list")
```

Und in `b3-limits.md` dokumentieren, ob Array-Format unterstützt wird oder
explizit nicht.

---

## [MINOR] JWKS-Key-Kollision bei fehlendem `kid`

**Reproduktion:**
Ein JWKS-Endpoint liefert mehrere Schlüssel ohne `kid`-Feld:

```json
{"keys": [{"kty":"RSA","n":"...key1...","e":"AQAB"},
           {"kty":"RSA","n":"...key2...","e":"AQAB"}]}
```

**Problem:**
`_load_raw()` (oauth.py Zeile 243–247):

```python
kid = k.get("kid", "")
keys[kid] = k
```

Beide Schlüssel bekommen `kid = ""`. Der zweite überschreibt den ersten. Das
JWKS enthält danach nur einen der beiden Schlüssel. Ein JWT, das mit dem ersten
Schlüssel signiert wurde, kann nicht mehr verifiziert werden, obwohl der
Schlüssel im JWKS vorhanden war.

**Empfehlung:** Für Schlüssel ohne `kid` als Fallback den Index oder Fingerprint
(`n`-Wert) als internen Schlüssel verwenden, oder alle kid-losen Schlüssel in
einer Liste separat halten.

---

## [MINOR] `_fetch_jwks()` erzwingt Loopback-Check nicht selbst

**Reproduktion:**
`OAuthConfig` direkt instanziieren (z. B. in Tests oder internem Code):

```python
cfg = OAuthConfig(
    issuer="https://auth.example.com",
    jwks_uri="http://attacker.internal/jwks.json",   # nicht Loopback
    audience="mcpwarden",
)
verifier = JwtVerifier(cfg)
verifier.verify(token)   # → fetch über http:// zu beliebigem Host
```

**Problem:**
`_fetch_jwks()` erlaubt jede `http://`-URL ohne Einschränkung (oauth.py Zeile
82–83). Die Loopback-Validierung sitzt nur in `_parse_oauth_flat()` von
`config.py` und greift daher nicht, wenn `OAuthConfig` direkt instantiiert wird.
In Tests ist das Pattern `OAuthConfig(jwks_uri="http://localhost:...", ...)` üblich
— aber der Code erlaubt stillschweigend auch `http://10.0.0.1/...`.

**Empfehlung:** Loopback-Check in `JwtVerifier.__init__()` oder `_fetch_jwks()`
selbst einbauen, unabhängig vom config-Parser.

---

## [MINOR] `use`-Feld des JWK bei kid-Lookup nicht geprüft

**Reproduktion:**
Ein JWKS enthält einen Verschlüsselungsschlüssel mit dem selben `kid` wie im JWT:

```json
{"keys": [{"kty":"RSA","kid":"k1","use":"enc","n":"...","e":"AQAB"}]}
```

**Problem:**
`_find_key()` (oauth.py Zeile 339–344) prüft bei vorhandenem `kid` nur
`kty == "RSA"`, nicht `use == "sig"`:

```python
if jwk.get("kty") != "RSA":
    raise AuthError(...)
return jwk   # use="enc" wird akzeptiert
```

Beim No-kid-Pfad wird korrekt `k.get("use", "sig") == "sig"` geprüft (Zeile 349).
Inkonsistenz: Enc-Schlüssel per kid-Lookup könnten zur Signaturprüfung verwendet
werden. Praktisch ist das kein Angriffspfad — ein Enc-Schlüssel ist ein gültiger
RSA-Public-Key, und die mathematische Verifikation funktioniert; kein Bypass entsteht.
Es verstößt jedoch gegen RFC 7517 §4.3.

**Empfehlung:**
```python
if jwk.get("use", "sig") != "sig":
    raise AuthError(f"JWT: key {kid!r} has use={jwk.get('use')!r}, expected 'sig'")
```

---

## [MINOR] Konkurrente unknown-kid-Anfragen lösen serielle JWKS-Re-Fetches aus

**Reproduktion:**
100 gleichzeitige Requests mit einem `kid`, der nicht im JWKS-Cache steht.

**Problem:**
`get_or_refresh_for_kid()` (oauth.py Zeile 260–268) ist nicht atomar:
Ein Thread ruft `get(force=False)` → kid fehlt → ruft `get(force=True)`.
Laufen N Threads gleichzeitig, löst jeder ein `get(force=True)` aus.
Da der Lock serialisiert, entstehen N sequentielle JWKS-Fetches statt einem.

Ein Angreifer kann mit vielen Requests mit ungültigem `kid` den JWKS-Server des
Operators belasten. Der Lock verhindert Parallelität, aber nicht Serialität.

**Empfehlung:** Nach dem ersten `get(force=True)` den kid erneut prüfen und
bei Cache-Hit abbrechen; oder ein dediziertes „fetch-in-progress"-Flag
verwenden, das weitere Threads warten lässt statt nochmals zu fetchen.

---

## [MINOR] `b3-limits.md` dokumentiert http://-Ausnahme für JWKS nicht

**Problem:**
Das Modul-Docstring von `oauth.py` und `_parse_oauth_flat()` erlauben `http://`
für Loopback-Adressen (dev/test). `b3-limits.md` beschreibt dies nicht. Betreiber,
die die Limits-Datei als vollständige Sicherheitsauflistung lesen, wissen nicht,
dass in bestimmten Konfigurationen unverschlüsselte JWKS-Fetches möglich sind.

**Empfehlung:** Absatz in `b3-limits.md` hinzufügen:

> **JWKS over HTTP:** When `oauth_jwks_url` uses `http://`, the JWKS is fetched
> without TLS. This is permitted only for loopback addresses (127.x, ::1,
> localhost) and is intended for local development and testing only.

---

## Zusammenfassung

| Kategorie | Anzahl |
|---|---|
| CRITICAL | 0 |
| IMPORTANT | 2 |
| MINOR | 5 |

Die kritischen Angriffsvektoren (Algorithm Confusion, `alg: none`, Signature-
Skip, Token-Leakage ins Log, JWKS-Redirect, TOCTOU beim Cache-Lock) sind korrekt
abgesichert. Die beiden IMPORTANT-Findings sind Korrektheitsprobleme: eine falsch
dokumentierte Sicherheitseigenschaft (`nbf`) und ein Interoperabilitätsbruch
(Scope-Array), der gültige Tokens von real existierenden IdPs ablehnt.
