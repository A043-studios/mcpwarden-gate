# Spec: Stufe B1 — HTTP-Upstream (Streamable HTTP / SSE)

Ziel: Das Gateway kann Upstream-Server nicht nur per stdio (Kindprozess), sondern auch per **Streamable HTTP** und SSE (Server-Sent Events) erreichen. Damit lassen sich entfernte, öffentlich gehostete MCP-Server (Notion, Linear, Atlassian u. a.) hinter dem Gateway betreiben — mit denselben Sicherheitsinvarianten wie bei stdio.

Das ist die **erste Variante ohne Kindprozess**. Sie bringt eine neue Angriffsfläche (SSRF, Redirect-Angriffe, TLS-Probleme) und neue Komplexität im Session-Handling. Darum gilt: fail-closed, Egress-Prüfung der URL selbst, kein self-signed ohne explizite Freigabe, kein HTTP außerhalb des Loopback.

---

## §0 Bedrohungsmodell und Grenzen

### Neue Bedrohungen durch HTTP-Upstream

| Bedrohung | Beispiel | Maßnahme |
|---|---|---|
| SSRF (Server-Side Request Forgery) | Modell nennt einen Tool-Argument-Wert, der die Gateway-URL ändert | Die Upstream-URL kommt **ausschließlich** aus der Policy-Datei; Argument-Werte des Modells beeinflussen sie nie. Die URL selbst (nicht nur Tool-Argumente) durchläuft die Egress-Prüfung beim Start. |
| Redirect auf fremden Host | Server antwortet mit `301 Location: https://evil.example` | Nur Redirects auf exakt denselben Host (Schema + Host + Port) sind erlaubt; alle anderen werden abgebrochen (`upstream_error`, `redirect_blocked`). |
| TLS-Stripping | Server präsentiert ein selbst-signiertes Zertifikat oder keines | TLS-Prüfung ist immer aktiv; `http://` außerhalb des Loopback wird abgelehnt; kein `ssl=False`; self-signed nur mit explizitem `http_tls_insecure = true` (Warnhinweis beim Start, Audit-Eintrag). |
| Token-Leck über Logs | `Authorization: Bearer <token>` im Audit-Log oder auf stderr | Header-Werte (einschließlich substituierter Env-Vars) erscheinen **nie** im Audit-Log, in SARIF-Ausgaben oder auf stderr. Auch nicht verkürzt oder gehashed. |
| Credential-Exfiltration durch Modell | Modell liest eigene Umgebungsvariablen und schickt sie als Tool-Argumente | Die Egress-Prüfung der Tool-Argumente bleibt unverändert aktiv; der Token selbst ist kein Tool-Argument und daher kein Egress-Kanal. |
| DNS-Rebinding | Der Host in `egress_allow` löst nach der Prüfung auf eine private IP auf | Bleibt eine Restlücke; kein `egress_allow`-Eintrag sollte auf private IP-Bereiche weisen (Grenze, `docs/b1-limits.md`). |

### Was bleibt gleich

- **fail-closed:** Jeder Verbindungsfehler, jede unerwartete Antwort, jeder TLS-Fehler → `upstream_error`, laufende Aufrufe scheitern sofort (kein stiller Datenverlust).
- Keine Argument-Werte im Audit-Log (wie bei stdio); Egress-Prüfung auf Tool-Argumente läuft unverändert.
- Policy-Datei ist die einzige Datenquelle für Upstream-Konfiguration; das Modell kann nichts ändern.
- Alle bestehenden Sicherheitsinvarianten aus `HANDOVER.md` §4 gelten.

### Grenzen (ehrlich)

- DNS-Rebinding ist nicht verhindert (Prüfung auf `egress_allow` findet vor der DNS-Auflösung statt).
- Der Inhalt der HTTP-Antworten (z. B. JSON mit Geheimnissen) ist für das Gateway nicht einsehbar, wenn er nicht durch Tool-Argumente fließt.
- Ein kompromittierter Remote-Server kann legitime Tool-Ergebnisse fälschen (wie bei stdio).
- B1 deckt kein OAuth ab (das ist B3); Token-Rotation, kurzlebige Credentials und OAuth-Flows liegen außerhalb dieser Spec.
- Vollständige Grenzen: `docs/b1-limits.md` (wird nach dem Builder-Schritt befüllt).

---

## §1 Konfiguration

### Neues Feld `url` in `[servers.NAME]`

```toml
[servers.notion]
url = "https://mcp.notion.so/v1"          # statt command = [...]
trust = "third_party"                      # wie bei stdio; Default: third_party

# Optionale Felder:
http_headers = { "Authorization" = "Bearer ${NOTION_TOKEN}" }
http_timeout = 30                          # Sekunden; Default 30; muss > 0 sein
http_tls_insecure = false                  # true: self-signed erlaubt; Warnhinweis beim Start
```

### Regeln

- `url` und `command` schließen sich **gegenseitig aus**. Sind beide gesetzt oder keines von beiden: Ladefehler, Exit 2, kein Start.
- `url` muss mit `https://` oder `http://` beginnen. Andere Schemata → Ladefehler.
- `http://` ist nur für Loopback-Adressen (`127.0.0.1`, `::1`, `localhost`) erlaubt. Jede andere `http://`-URL → Ladefehler.
- `http_headers` ist ein TOML-Objekt aus Strings. Werte dürfen `${VARNAME}`-Ausdrücke enthalten; die Substitution erfolgt beim Start (nicht beim Laden der Policy), bevor die Verbindung aufgebaut wird.
- **Env-Var-Substitution:** Nur Variablen, die in `env_passthrough` des Servers stehen, werden substituiert. Eine unbekannte oder nicht in `env_passthrough` gelistete Variable → Ladefehler. Eine Variable, die zur Laufzeit fehlt (nicht gesetzt) → Startfehler, Exit 2 (kein Verbinden). Der substituierte Wert erscheint **nie** im Audit-Log, in Fehlermeldungen oder auf stderr.
- `http_timeout`: ganze Zahl in Sekunden, 1–300; außerhalb dieses Bereichs → Ladefehler. Default: 30.
- `http_tls_insecure = true`: erlaubt self-signed oder abgelaufene Zertifikate; schreibt beim Start eine Warnung auf stderr und erzeugt ein `upstream_connected`-Audit-Ereignis mit `tls_insecure: true`. Ohne dieses Flag ist jeder TLS-Fehler ein Startfehler.
- Alle anderen Felder (z. B. `env`, `tools`, `trust`, `env_passthrough`) sind auch für HTTP-Server gültig und funktionieren wie bei stdio.
- Policy-Dateien werden **strikt** gelesen: unbekannte Schlüssel in `[servers.NAME]` sind auch bei HTTP-Servern ein Ladefehler (kein silentes Ignorieren).

### Beispiel: zwei Server, stdio und HTTP nebeneinander

```toml
[servers.files]
command = ["{python}", "-m", "demo.servers.files"]

[servers.notion]
url = "https://mcp.notion.so/v1"
env_passthrough = ["NOTION_TOKEN"]
http_headers = { "Authorization" = "Bearer ${NOTION_TOKEN}" }
http_timeout = 60
```

---

## §2 Egress-Prüfung der Upstream-URL

Die Upstream-URL selbst (nicht nur Tool-Argumente) wird beim Start geprüft, **bevor** eine Verbindung aufgebaut wird. Eine fehlerhafte URL ist ein Startfehler.

### Prüfschritte (in dieser Reihenfolge)

1. **Schema:** Nur `https://` und (ausnahmsweise, nur Loopback) `http://`; alles andere → Startfehler.
2. **Host in `egress_allow`:** Der Host der URL (ohne Port) muss in der `egress_allow`-Liste des Gateways stehen. Die bestehende Subdomain-Matching-Logik gilt unverändert. Ist der Host nicht erlaubt → Startfehler, Audit `upstream_error` mit `reason: host_not_allowed`.
3. **TLS:** Verbindungen zu HTTPS-Endpoints prüfen das Zertifikat immer vollständig (Kette, Hostname, Ablauf). Ohne `http_tls_insecure = true` ist jede TLS-Abweichung ein sofortiger Verbindungsabbruch.
4. **Redirect-Schutz:** Das Gateway folgt HTTP-Redirects nur auf denselben Host (Schema + normalisierter Host + Port müssen identisch sein). Ein Redirect auf einen anderen Host → Verbindungsabbruch, Audit `upstream_error` mit `reason: redirect_blocked`. Redirects auf denselben Host werden bis zu 5-mal gefolgt; danach → `redirect_loop`.
5. **Private IP-Ranges:** Eine URL, die auf eine private IP-Adresse verweist (10.x, 172.16-31.x, 192.168.x, 169.254.x, fc00::/7, ::1, 127.x), ist nur erlaubt, wenn die IP explizit in `egress_allow` steht (`http_private_allow = true` in `[gateway]` als globaler Schalter; Default: false). Ohne diesen Schalter → Startfehler.

### Redirect-Implementierung

Die HTTP-Client-Bibliothek wird so konfiguriert, dass automatische Redirects abgeschaltet sind. Das Gateway folgt Redirects manuell, prüft nach jedem Schritt den Ziel-Host gegen den Original-Host. Erst wenn der Host übereinstimmt, wird der Redirect ausgeführt.

---

## §3 Session-Handling

### Mapping Gateway-Session ↔ HTTP-Upstream-Session

Jede Gateway-Session (eine Verbindung eines MCP-Clients zum Gateway) erzeugt für jeden konfigurierten HTTP-Upstream-Server **eine eigene HTTP-Upstream-Session**. Diese Session bleibt für die Dauer der Gateway-Session bestehen (entspricht dem Verhalten bei stdio: ein Kindprozess je Gateway-Session).

Für das **Streamable HTTP**-Protokoll (MCP 2025-11-25 und 2026-07-28): Das Gateway sendet beim Start `initialize` und hält die zurückgegebene `Mcp-Session-Id` für alle weiteren Anfragen. Für das ältere SSE-Protokoll (falls der Server nur SSE unterstützt): Das Gateway öffnet beim Start einen SSE-Stream (`GET /sse`) und nutzt die zurückgegebene Endpoint-URL für POST-Anfragen.

| Zustand | Verhalten |
|---|---|
| Verbindungsaufbau schlägt fehl (Timeout, DNS, TLS) | Startfehler, Audit `upstream_error`; Gateway startet nicht (fail-closed) |
| Verbindungsunterbrechung während einer Session | Laufende Aufrufe scheitern sofort mit einem Fehler; Gateway meldet `upstream_disconnected`, beendet die Session, kein stiller Datenverlust |
| `initialize` vom Remote-Server abgelehnt | Startfehler, Audit `upstream_error` mit HTTP-Statuscode |
| Remote-Server sendet unerwartetes SSE-Ereignis | Wird in `MAX_NOTIFICATIONS` aufgenommen (wie bei stdio) oder verworfen, kein Absturz |
| Remote-Server sendet `tools/list_changed`-Notification | Gateway aktualisiert die Tool-Liste (mit dem bestehenden Rate-Limit `REFRESH_MIN_INTERVAL`); geänderte Tools werden wie bei stdio quarantiniert |

### Server-Notifications (SSE)

Ein Remote-Server kann Notifications über den SSE-Strom senden (z. B. `notifications/tools/list_changed`, `notifications/resources/updated`). Das Gateway behandelt sie wie Notifications eines stdio-Servers: sie beeinflussen den Zustand der Session (Tool-Listen-Aktualisierung, Ressourcen-Inventar), lösen aber kein zusätzliches Egress aus.

### Verbindungsunterbrechung

Fällt die HTTP-Verbindung weg (Netzwerkunterbrechung, Timeout, Remote-Server beendet die Session), gilt:
- Alle laufenden Aufrufe, die auf eine Antwort warten, erhalten sofort einen Fehler (kein Hängen bis zum `http_timeout`).
- Das Gateway schreibt `upstream_disconnected` ins Audit-Log.
- Die Gateway-Session wird beendet; der MCP-Client empfängt einen Fehler oder EOF.
- Ein automatischer Reconnect findet **nicht** statt (das ist bewusst: ein Reconnect könnte einen frischen Server treffen, dessen Tool-Definitionen sich geändert haben; dann greift das Pinning).

---

## §4 Transparenz und Audit

### Neue Audit-Ereignisse

Alle Ereignisse folgen dem bestehenden Audit-v2-Schema (session_id, seq, Hash-Kette).

| Ereignis | Felder | Bedeutung |
|---|---|---|
| `upstream_connected` | `server`, `transport: "http"`, `url_fingerprint`, `protocol_version`, `tls_insecure` (nur wenn true) | Server erfolgreich verbunden, `initialize` beendet |
| `upstream_disconnected` | `server`, `transport: "http"`, `reason` | Verbindung unterbrochen oder sauber geschlossen |
| `upstream_error` | `server`, `transport: "http"`, `reason`, `http_status` (falls vorhanden) | Fehler beim Verbindungsaufbau oder während einer Anfrage |

**Was nicht im Audit-Ereignis steht:**
- Kein Stack-Trace, keine HTTP-Header-Werte (auch nicht `Mcp-Session-Id` vollständig, nur ein gekürzter Präfix für Debugging-Zwecke nach Freigabe des Auftraggebers).
- Kein Token, kein `Authorization`-Header, auch nicht verkürzt.
- Die URL selbst steht nicht im Audit-Log; dort steht nur `url_fingerprint` (SHA-256-Hex der URL, 64 Zeichen). Damit lassen sich Lockfile und Audit-Log abgleichen, ohne dass eine URL mit eingebettetem Token sichtbar wird.

### Unterscheidung stdio vs. HTTP im Audit-Log

Jedes upstream-bezogene Ereignis enthält `transport: "stdio"` bzw. `transport: "http"`. Die bestehenden Ereignisse (`server_started`, `tool_called` u. a.) tragen keine `transport`-Information, da sie transport-agnostisch sind.

### Unterscheidung im `upstream_error`-Ereignis

```json
{
  "event": "upstream_error",
  "session_id": "...",
  "seq": 4,
  "server": "notion",
  "transport": "http",
  "reason": "redirect_blocked",
  "http_status": 301
}
```

Mögliche `reason`-Werte: `connection_refused`, `tls_error`, `timeout`, `host_not_allowed`, `redirect_blocked`, `redirect_loop`, `http_error` (Statuscode ≠ 2xx), `protocol_error` (kein gültiger MCP-Response), `initialize_rejected`, `disconnected`.

---

## §5 Rückwärtskompatibilität

- Bestehende Policy-Dateien mit `command = [...]` funktionieren ohne jede Änderung.
- Bestehende Lockfiles mit `command_fingerprint` bleiben gültig; `url_fingerprint` ist ein neues, optionales Feld.
- Policy-Dateien ohne `url`-Felder laden wie bisher und starten wie bisher.
- stdio- und HTTP-Upstream-Server können in **derselben Policy-Datei** nebeneinander stehen und werden gleichzeitig betrieben.
- `diff`, `explain`, `report` und alle anderen Unterbefehle müssen HTTP-Server-Einträge erkennen und sinnvoll anzeigen können (kein Absturz, kein „command missing"-Fehler).

---

## §6 Lockfile und Pinning

### Fingerprinting bei HTTP-Upstream

Das Lockfile (`mcp.lock.json`) speichert für HTTP-Server-Einträge:

```json
{
  "notion": {
    "transport": "http",
    "url_fingerprint": "<sha256-hex der URL-Bytes, 64 Zeichen>",
    "tools": { ... },
    "resources": { ... },
    "prompts": { ... },
    "protocol_version": "2025-11-25"
  }
}
```

- `url_fingerprint`: SHA-256-Hex der URL als UTF-8-Bytes. Die URL selbst ist **nicht** im Lockfile gespeichert (Grund: §8, Entscheidung 2).
- `tools`, `resources`, `prompts` werden wie bei stdio gepinnt: ein geänderter Tool-Name oder eine geänderte Tool-Beschreibung führt zu `status: "changed"` und Quarantäne.
- Hat sich die URL geändert (anderer `url_fingerprint`), wird der Server wie ein neuer Server behandelt: ohne `--start-changed` wird er nicht gestartet.
- `command_fingerprint` und `url_fingerprint` schließen sich gegenseitig aus (je nach Transport-Typ des Eintrags).

### `lock`-Befehl

`mcpwarden-gate lock` funktioniert für HTTP-Server wie für stdio-Server: es baut die Verbindung auf, holt die Tool-/Resource-/Prompt-Listen und schreibt den Fingerprint. Ohne eine bestehende Lock-Datei (erster Lauf) werden die URLs und Kommandos vorher angezeigt. Mit Lock-Datei: eine geänderte URL → kein Verbinden ohne `--start-changed`.

---

## §7 Abnahmekriterien

Ein Builder gilt als fertig, wenn alle folgenden Kriterien erfüllt sind. Die Tests werden aus dieser Spec heraus geschrieben (ohne die Umsetzung zu lesen).

1. **Verbindungsaufbau:** Ein Gateway mit einem `url`-konfigurierten Server und einem HTTP-Test-Server (der gültige MCP-Antworten liefert) startet, verbindet sich, schreibt `upstream_connected` ins Audit-Log und ist für Tool-Calls bereit.

2. **`url` und `command` gleichzeitig:** Eine Policy mit beiden Feldern in einem Server-Eintrag wird beim Laden abgelehnt (Ladefehler, Exit 2 beim Start), bevor eine Verbindung versucht wird.

3. **Keines von beiden:** Ein Server-Eintrag ohne `url` und ohne `command` ist ebenfalls ein Ladefehler.

4. **Host nicht in `egress_allow`:** Das Gateway versucht keine Verbindung und schreibt `upstream_error` mit `reason: host_not_allowed`. Exit 2.

5. **HTTP-Redirect auf fremden Host:** Der Test-Server antwortet auf `initialize` mit `301 Location: https://evil.example/`. Das Gateway bricht ab: Audit `upstream_error`, `reason: redirect_blocked`; keine weitere Anfrage an `evil.example`.

6. **TLS-Fehler:** Der Test-Server präsentiert ein self-signed Zertifikat; `http_tls_insecure` ist nicht gesetzt. Das Gateway startet nicht (Startfehler, TLS-Fehler im Audit-Log); kein Verbinden.

7. **Token in `http_headers` nicht im Audit-Log:** Auch nach einem Verbindungsfehler, einem `upstream_error`-Ereignis oder einem Tool-Call-Fehler enthält das Audit-Log keinen Wert aus `http_headers`. Die gesamte Audit-Log-Datei wird nach dem Wert des substituierten Tokens durchsucht: kein Treffer.

8. **Tool-Call über HTTP-Upstream läuft durch dieselbe Entscheidungslogik:** Ein Tool-Call an einen HTTP-Upstream-Server wird durch Egress-Prüfung, Flow-Regeln, Approvals und Circuit-Breaker genauso behandelt wie ein stdio-Tool-Call. Test: eine `egress`-Verletzung in einem HTTP-Tool-Argument führt zu `call_blocked`, auch wenn die Verbindung selbst korrekt ist.

9. **Verbindungsunterbrechung:** Ein laufender Tool-Call, bei dem die HTTP-Verbindung mitten in der Anfrage unterbrochen wird (simuliert durch Schließen des Test-Servers), scheitert sofort mit einem Fehler (kein Hängen bis `http_timeout`); das Gateway schreibt `upstream_disconnected`.

10. **Lockfile nach `lock` enthält Fingerprint, nicht URL:** Nach `mcpwarden-gate lock` steht im Lockfile `url_fingerprint` (64-Hex-Zeichen), aber nicht die URL selbst. Auch ein `grep` über die gesamte Lockfile-Datei findet die URL nicht.

11. **stdio und HTTP-Upstream in derselben Policy:** Eine Policy mit einem stdio-Server und einem HTTP-Server startet beide, betreibt sie gleichzeitig, und Tool-Calls an beide Server funktionieren.

12. **Kein `http://` außerhalb Loopback:** Eine Policy mit `url = "http://remote.example.com"` wird beim Laden abgelehnt (Ladefehler).

13. **Env-Var-Substitution nur aus `env_passthrough`:** Eine Policy mit `http_headers = { "Authorization" = "Bearer ${SOME_VAR}" }`, wobei `SOME_VAR` nicht in `env_passthrough` steht, wird beim Laden abgelehnt (Ladefehler).

14. **Fehlende Env-Var:** `SOME_VAR` steht in `env_passthrough`, ist aber zur Laufzeit nicht gesetzt → Startfehler, Exit 2; keine Verbindung zum Server.

---

## §8 Entscheidungen

### 1. Warum kein self-signed ohne explizite Freigabe?

TLS ohne Zertifikatsprüfung ist eine Einladung zu Man-in-the-Middle-Angriffen. Ein Angreifer könnte zwischen Gateway und Remote-Server sitzen und alle Tool-Ergebnisse fälschen oder alle Argumente (inkl. Credentials) mitlesen. `http_tls_insecure = true` ist ein Notbehelf für Test-Umgebungen und Lokale Dienste; für jeden Produktiveinsatz ist es falsch. Daher: Default ist immer sicher; der Betreiber muss die unsichere Konfiguration explizit anfordern und bekommt beim Start eine Warnung. Die Warnung erscheint auch im Audit-Log, damit sie in Reports sichtbar ist.

### 2. Warum URL-Fingerprint statt URL im Lockfile?

Eine URL kann einen API-Token oder ein Secret enthalten (`https://api.example.com?key=abc123`). Obwohl das kein empfohlenes Muster ist, würde es bei einer naiven Implementierung im Lockfile (das im Repository landet) erscheinen. Durch den SHA-256-Fingerprint kann das Gateway prüfen, ob die URL geändert wurde, ohne sie im Lockfile zu speichern. Gleiches gilt für das Audit-Log. Nachteil: Ein Fingerprint kann nicht von einem Menschen auf einen Blick geprüft werden; die URL wird beim Start auf stderr ausgegeben (einmal, ohne Token-Substitution, also nur der URL-Template-String), damit ein Administrator sie sieht.

### 3. Warum Env-Var-Substitution nur aus `env_passthrough`?

Die Gateway-Umgebung enthält potenziell viele Geheimnisse (`ANTHROPIC_API_KEY`, SSH-Keys, andere Tokens). Eine beliebige Substitution würde erlauben, jeden Wert aus der Umgebung in einen HTTP-Header zu stecken — was von einer kompromittierten Policy-Datei missbraucht werden könnte. `env_passthrough` ist bereits eine bewusste Allowlist: der Betreiber entscheidet, welche Variablen ein Server sehen darf. Für Header-Werte gilt dieselbe Allowlist. Ein unbekannter Variablenname ist kein Silentignore, sondern ein Ladefehler: ein Tippfehler im Variablennamen würde sonst unbemerkt bleiben (kein Token = keine Authentifizierung = Fehler erst zur Laufzeit).

### 4. Warum Streamable HTTP (MCP 2025-11-25+), nicht nur SSE?

Das SSE-Protokoll (MCP bis 2024) ist inkompatibel mit Reverse-Proxies, die kein HTTP/1.1-Streaming unterstützen, und schwieriger zu debuggen. Das neuere Streamable-HTTP-Protokoll (MCP 2025-11-25 und 2026-07-28) nutzt POST-Anfragen mit optionalem SSE-Response-Stream und einem Session-Handle; es ist breiter deploybar und von der MCP-Spezifikation als primäres HTTP-Transportprotokoll vorgesehen. Das Gateway unterstützt beide Protokollversionen (mit automatischer Aushandlung beim `initialize`-Handshake), bevorzugt aber Streamable HTTP.

### 5. Was ist die Session-Semantik?

Eine Gateway-Session (ein verbundener MCP-Client) entspricht einer HTTP-Upstream-Session (ein `Mcp-Session-Id`-Kontext beim Remote-Server). Damit ist sichergestellt, dass Session-spezifischer Zustand des Remote-Servers (Kontext, Ressourcen-Subscriptions) zur Gateway-Session gehört. Das ist dieselbe Semantik wie bei stdio (ein Prozess = eine Session). Ein Reconnect nach Verbindungsunterbrechung findet nicht statt: ein neuer Remote-Session-Kontext könnte andere Tool-Definitionen haben (Quarantäne-Risiko), und der Client muss über den Fehler informiert werden.

### 6. Warum nur Redirects auf denselben Host?

Ein Redirect-Angriff funktioniert so: Ein in `egress_allow` stehender Server antwortet mit `301 Location: https://evil.example/mcp`. Das Gateway würde dann tatsächlich mit `evil.example` kommunizieren, obwohl dieser Host nicht in `egress_allow` steht. Indem nur Redirects auf denselben Host (Schema + normalisierter Host + Port) erlaubt sind, ist dieser Angriff blockiert. Der einzige legitime Anwendungsfall für Cross-Host-Redirects (z. B. `api.notion.so` → `mcp.notion.so`) muss durch eine direkte `url`-Konfiguration auf das Redirect-Ziel gelöst werden.

---

## §9 Grenzen → `docs/b1-limits.md`

Die vollständige Grenzen-Seite wird nach dem Builder-Schritt als `docs/b1-limits.md` angelegt. Zu dokumentierende Grenzen (Platzhalter, nicht die Datei selbst):

- **Kein OAuth:** Tokens werden statisch aus der Umgebung gelesen. OAuth-Flows (Authorization Code, Device Flow, Token-Rotation) sind B3.
- **Kein HTTP-Server-Modus:** Das Gateway nimmt selbst nur stdio-Verbindungen entgegen. Einen HTTP-Server zu betreiben (z. B. für Remote-Clients) ist B2.
- **Keine WebSocket-Upstream-Verbindungen:** `ws://` und `wss://` als Upstream-Transport sind nicht vorgesehen und werden abgelehnt.
- **DNS-Rebinding:** Der Host in `egress_allow` wird nicht nach DNS-Auflösung erneut geprüft. Ein Betreiber, der einen Domain-Namen in `egress_allow` einträgt, der später auf eine private IP zeigt, umgeht damit den Schutz.
- **Kein Verbindungs-Pooling:** Je Gateway-Session wird genau eine HTTP-Verbindung zum Upstream-Server gehalten. Parallele Tool-Calls an denselben Server laufen sequentiell über diese Verbindung (wie bei stdio: ein Prozess, ein Nachrichtenpuffer).
- **Kein automatischer Reconnect:** Ein Verbindungsabbruch beendet die Gateway-Session. Der Client muss die Session neu aufbauen.
- **Private-IP-Prüfung nach DNS:** Das Gateway prüft die konfigurierte URL auf bekannte private IP-Ranges, aber nicht das Ergebnis der DNS-Auflösung zur Laufzeit.
