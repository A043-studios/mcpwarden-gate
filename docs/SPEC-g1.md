# G1 Spec: Identität je Client

**Ziel:** Mehrere benannte Clients mit je einem Token-Hash in der Policy. Das Gateway ordnet jeden Aufruf einem Client zu, schreibt `client_id` in jede Audit-Zeile und wählt das Profil daraus. Widerruf wirkt beim nächsten Aufruf.

---

## 1. Policy-Format (gateway.toml)

```toml
[gateway]
# bisherige Felder bleiben; bearer_token bleibt als Fallback für Einzelinstallation

[[client]]
name = "alice"
token_hash = "sha256:abcdef..."   # SHA-256 hex des Bearer-Tokens (64 Zeichen nach "sha256:")
profile = "default"
expires = "2027-01-01"            # optional, ISO-Datum; abgelaufen = wie revoked
status = "active"                 # "active" | "revoked"

[[client]]
name = "ci-bot"
token_hash = "sha256:1234..."
profile = "ci"
status = "active"
```

- `token_hash`: `"sha256:" + hex(sha256(token.encode()))` — der Klartext-Token steht **nirgendwo** in Dateien außer genau einmal beim `client add` auf stdout/stderr
- Mindestens 32 Byte Zufälligkeit im Token (Prüfung nur beim `add`, nicht beim Laden)
- `profile` verweist auf ein Profil in der Policy; fehlt das Profil → Aufruf abgelehnt, kein Fallback
- `expires` fehlt → kein Ablauf
- `status` fehlt → `"active"` (rückwärtskompatibel)

## 2. Auth-Logik in http_server.py

Wenn `[[client]]`-Einträge vorhanden sind:
1. Bearer-Token aus dem `Authorization`-Header extrahieren
2. `sha256:` + hex(sha256(token)) berechnen
3. Ersten aktiven, nicht-abgelaufenen Client mit passendem Hash suchen (timing-safe: alle Hashes immer vergleichen, kein Early-Exit nach erstem Fund)
4. Kein Treffer → 401
5. Treffer → `client_id = client.name`, Profil aus `client.profile`

Wenn **keine** `[[client]]`-Einträge vorhanden (leere Liste):
- Fallback auf bisheriges Verhalten: statischer `token` aus Config/Env, kein `client_id`

Timing-safe-Vergleich: `hmac.compare_digest` für jeden Hash-Vergleich.

## 3. Audit

Jede Audit-Zeile im HTTP-Modus bekommt `client_id` (Name des Clients, leer wenn Fallback-Modus).

`session_start` enthält außerdem `client_name` (= `client_id`).

## 4. CLI: `mcpwarden-gate client`

```
mcpwarden-gate client add   --name NAME [--profile PROFILE] [--expires YYYY-MM-DD] --policy PATH
mcpwarden-gate client list  [--policy PATH]
mcpwarden-gate client revoke NAME [--policy PATH]
```

### `client add`
1. 32 Byte `os.urandom` → URL-safe base64 ohne Padding → Token-String
2. Hash berechnen: `"sha256:" + hashlib.sha256(token.encode()).hexdigest()`
3. Neuen `[[client]]`-Block in die TOML schreiben (atomar: temp + os.replace)
4. Token **einmalig** auf stdout ausgeben mit Hinweis „wird nicht erneut angezeigt"
5. Token wird nicht geloggt, nicht in Audit-Log, nicht in Fehlermeldungen

### `client list`
Tabelle: Name, Profil, Ablauf (oder „–"), Status, Hash (erste 16 Zeichen + „...").

### `client revoke NAME`
Setzt `status = "revoked"` im TOML atomar. Läuft der Gateway gerade, wirkt es beim nächsten Aufruf (Policy-Reload-Signal oder Hot-Reload, falls vorhanden; sonst: nächster Request liest Policy neu — zu prüfen ob Policy cached ist).

## 5. stdio-Modus

Kein Breaking Change. `client_id` aus Env `MCPWARDEN_CLIENT_ID` wenn gesetzt, sonst `"local"`. Klar dokumentiert: das ist kein Auth, nur ein Label.

## 6. Sicherheitsregeln

- Token erscheint **nirgendwo außer einmal auf stdout bei `add`**
- Kein Logging von Tokens, auch nicht in Fehlermeldungen (`auth_failed` loggt nur `client_id=null` oder `reason="bad_token"`)
- Timing-safe: alle `[[client]]`-Hashes immer vergleichen (kein Early-Exit)
- `token_hash`-Werte werden nie in Fehlermeldungen ausgegeben
- Abgelaufene/widerrufene Clients → 401, Audit-Eintrag `auth_failed` mit `reason="revoked"` oder `reason="expired"`

## 7. Rückwärtskompatibilität

- Keine `[[client]]`-Einträge → bisheriges Verhalten (statischer Token, kein `client_id`)
- Bestehende Tests dürfen nicht brechen
- `policydiff` erkennt neue `[[client]]`-Einträge als Erweiterung

## 8. Abnahmekriterien

1. Aufruf mit widerrufenem Token → 401 + `auth_failed`-Eintrag
2. Aufruf mit abgelaufenem Token → 401 + `auth_failed` reason=expired
3. Zwei Clients mit verschiedenen Profilen sehen verschiedene Tools
4. Token erscheint in keiner Datei außer gateway.toml (als Hash), nie im Klartext
5. `client list` zeigt alle Clients mit Status
6. Timing: alle Hashes werden verglichen, kein early exit
7. Fallback: ohne `[[client]]` funktioniert statischer Token wie bisher
8. stdio: `MCPWARDEN_CLIENT_ID` wird in Audit-Zeilen verwendet

## 9. Neue Dateien / Änderungen

- `src/mcpwarden_gate/config.py`: `ClientConfig` dataclass, `[[client]]` parsing
- `src/mcpwarden_gate/http_server.py`: multi-client auth
- `src/mcpwarden_gate/__main__.py`: `client` subcommand
- `src/mcpwarden_gate/cli_help.py`: `client` entry
- `src/mcpwarden_gate/gateway.py`: `client_id` aus Env im stdio-Modus
- `tests/test_g1_client_identity.py`: Spec-Tests
- `docs/SPEC-g1.md`: diese Spec (als Datei)
- `docs/g1-limits.md`: Grenzen
