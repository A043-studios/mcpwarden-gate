# Spec: B4 – Resources, Prompts und verwandte Methoden

**Stand: 30.11.2026 — Fahrplan-2-Stufe „Nur Tools aufheben"**

Ziel: `resources/read`, `prompts/get` und verwandte Methoden laufen durch dasselbe Gateway wie `tools/call` — mit denselben Kontrollen (Profil-Freigabe, Egress, Bereinigung, Audit) und derselben Sicherheitsgarantie (fail-closed, kein Klartext im Log). Kein stilles -32601 mehr für Methoden, die der Server unterstützt; entweder wird durchgereicht oder mit klarem Grund abgelehnt und im Audit festgehalten.

---

## 0. Bedrohungsmodell und Grenzen

- **Resource-Injection ist Prompt-Injection.** Ein feindlicher Server kann in `resources/read`-Ergebnissen Instruktionen einbetten, die das Modell befolgt. Dasselbe gilt für `prompts/get`. Deshalb gelten für alle Inhalte aus diesen Methoden dieselben Bereinigungsregeln wie für Tool-Ergebnisse mit Label U: `sanitise`, `outbound_filter`, Markierung mit dem Server-Namen.
- **URI-Egress.** Ein Server kann in `resources/read`-Anfragen beliebige URIs fordern (z. B. `file:///etc/passwd`, `http://intern.example.com/secret`). Das Gateway prüft die URI gegen die Egress-Allowlist bevor es den Server kontaktiert; `file://`-URIs werden nur zugelassen, wenn sie explizit in der Allowlist stehen.
- **list_changed.** Notifications über geänderte Listen (Tools, Resources, Prompts) treffen zu jeder Zeit ein. Das Gateway muss sie sicher behandeln: kein sofortiger Neustart des Servers, kein Überschreiben des Lockfiles ohne Bestätigung.
- **Grenzen (ehrlich):** Der Server kann im `resources/read`-Ergebnis beliebige Daten einbetten, die `sanitise` nicht erkennt (Bilder, Binärdaten, sehr kurze Texte ohne Muster). Das Gateway filtert Texte; andere Typen gibt es durch oder lehnt sie ab. Näheres in `docs/b4-limits.md`.

---

## 1. resources/list und resources/templates/list

### 1.1 Verhalten

**Beim Starten des Gateways (neben `tools/list`):**
1. Das Gateway ruft `resources/list` und `resources/templates/list` auf dem Upstream ab.
2. Ergebnisse werden mit dem Lockfile verglichen (s. Abschnitt 7). Drift → Quarantäne wie bei Tools (Resource-Reads für diesen Server werden mit -32603 blockiert und im Audit als `call_blocked` mit `control = "pinning"` und `reason = "resource list changed; re-lock required"` festgehalten), bis der Mensch `mcpwarden-gate lock` oder `mcpwarden-gate add`/`update` ausführt.
3. Unterstützt der Server die Methode nicht (-32601), wird das als leere Liste behandelt (kein Fehler, kein Audit-Ereignis). Schlägt der Aufruf aus einem anderen Grund fehl, wird der Start-Fehler im Audit festgehalten und der Server in Quarantäne gesetzt.

**Zur Laufzeit (Clients fragen an):**
- `resources/list` wird vom Gateway an den Upstream weitergeleitet und das Ergebnis — nach Profil-Prüfung — an den Client zurückgegeben.
- Profil-Prüfung: nur URIs/Namen, die der Client laut Policy lesen darf, werden zurückgegeben. Versteckte Einträge zählen nicht als Fehler; die Liste ist einfach kürzer.
- Der Server-Name wird im Ergebnis nicht hinzugefügt (das Format bleibt unverändert).
- `resources/templates/list` analog.

### 1.2 Profil-Freigabe

Neues Policy-Feld in `[profiles.X]`:
```toml
allow_resources = [
  "myserver.file:///**",        # alle file-URIs von myserver (nur wenn in egress_allow)
  "myserver.memo://**",         # custom scheme
  "myserver.*",                 # alle Resources dieses Servers
  "*.https://docs.example.com/**",  # bestimmter Host, alle Server
]
```
Ohne `allow_resources`-Eintrag für einen Server: `resources/list` gibt die Liste zurück, `resources/read` aber geblockt. (Das ermöglicht es Clients, die Liste zu zeigen, ohne dass das Modell lesen kann.)

Alternativ: `allow_resources = ["myserver.*"]` erlaubt alle Resources des Servers.

Glob-Regeln: `*` matcht alles außer `/`, `**` matcht auch `/` (wie bei `allow`). Groß-/Kleinschreibung wie im Schema (URIs sind case-sensitive).

### 1.3 Fingerprint und Lockfile

Fingerprint eines Resource-Eintrags (`resource_fingerprint`):
```
sha256(json.dumps({"uri": r["uri"], "name": r.get("name",""), "mimeType": r.get("mimeType","")}, sort_keys=True, ensure_ascii=False))
```

Resource-Templates (`resourceTemplates`) analog:
```
sha256(json.dumps({"uriTemplate": t["uriTemplate"], "name": t.get("name",""), "mimeType": t.get("mimeType","")}, sort_keys=True, ensure_ascii=False))
```

---

## 2. resources/read

### 2.1 Ablauf

1. **Profil-Prüfung:** Der Client fragt `resources/read` mit einer URI an. Das Gateway prüft, ob die URI (inklusive Schema und Host) vom aktiven Profil via `allow_resources` erlaubt ist. Nicht erlaubt → `call_blocked` (control `profile`, reason `resource not allowed by profile`) + -32603; kein Aufruf am Upstream.

2. **Egress-Prüfung:** URI-Schema und Host werden gegen `egress_allow` geprüft:
   - `https://` und `wss://`: Host muss in `egress_allow` sein (Subdomain-Matching wie bei Tool-Egress).
   - `http://` außerhalb von Loopback: geblockt (wie bisher bei Tool-Egress, Audit-Ereignis `resource_blocked`).
   - `file://`: nur erlaubt, wenn `"file"` explizit in `egress_allow` steht (Entscheidung 1); sonst geblockt.
   - Andere Schemes (custom URIs wie `memo://`): erlaubt, wenn das Schema (ohne `://`) in `egress_allow` steht oder `"*"` gesetzt ist.
   - Egress-Block → `call_blocked` (control `egress`, reason `uri scheme/host not in egress_allow`).

3. **Upstream-Aufruf:** Das Gateway leitet die Anfrage an den richtigen Upstream weiter (`SERVER.resources/read`).

4. **Ergebnis-Bereinigung:** Das Ergebnis geht durch `_filter_result` mit dem ToolInfo-Ersatz für Resources:
   - Labels: immer `["U"]` (untrusted) für Resource-Inhalte, unabhängig von Policy.
   - `sanitise`, `outbound_filter` gelten wie bei Tools.
   - Markierung: Textinhalte bekommen das Präfix `[resource: SERVER/URI_KURZFORM] ` (wie bei Tool-Ergebnissen `[SERVER.TOOL]`).

5. **Audit:** `resource_read` mit `server`, `uri` (Pfad und Schema, kein Query-String wenn dieser Credentials enthält → `uri_redacted: true`), `mime_type`, `content_length` (Byte-Länge nach Bereinigung).

6. **Größenlimit:** Resource-Inhalte unterliegen denselben Limits wie Tool-Ergebnisse (`MAX_RESULT_CHARS`).

### 2.2 Eingebettete Resources in Tool-Ergebnissen

Tool-Ergebnisse können `embedded resources` enthalten (`content[].type == "resource"`). Diese werden von `_filter_result` wie bisher scrubbed; ihre URIs gehen nicht durch Egress-Prüfung (das hat der Server bereits getan). Das ändert sich in B4 nicht — die URI im eingebetteten Resource wird aber für das Outbound-Filter verwendet.

---

## 3. resources/subscribe und notifications/resources/list_changed

### 3.1 resources/subscribe

Das Gateway antwortet auf `resources/subscribe` vom Client mit -32601 (nicht unterstützt). Der Server kann Subscriptions nicht über das Gateway aufbauen. Grund: Subscriptions binden eine Verbindung an eine URI, was die Session-Isolierung bricht. Näheres in `docs/b4-limits.md`.

### 3.2 notifications/resources/list_changed

Sendet der Upstream eine `notifications/resources/list_changed`-Notification:
1. Das Gateway notiert den Zeitstempel (Rate-Limiting: höchstens einmal pro `REFRESH_MIN_INTERVAL`).
2. Beim nächsten `resources/list`-Aufruf (oder beim nächsten Startup-Check) wird die neue Liste mit dem Lockfile verglichen.
3. Drift → Quarantäne für Resource-Reads dieses Servers (s. 1.1).
4. Audit-Ereignis: `list_changed` mit `kind: "resources"`, `server`.
5. Die Notification wird **nicht** an den Client weitergeleitet (der Client sieht nur den Effekt beim nächsten `resources/list`).

---

## 4. prompts/list

### 4.1 Verhalten

Analog zu `resources/list`:
- Beim Start: `prompts/list` aufrufen, Fingerprints mit Lockfile vergleichen, Drift → Quarantäne.
- Zur Laufzeit: Liste weiterleiten, nach Profil filtern.

### 4.2 Profil-Freigabe

Neues Policy-Feld:
```toml
allow_prompts = [
  "myserver.code-review",   # ein bestimmter Prompt
  "myserver.*",             # alle Prompts des Servers
  "*.*",                    # alle Prompts aller Server (selten sinnvoll)
]
```

Ohne `allow_prompts`: Liste wird zurückgegeben, `prompts/get` geblockt.

### 4.3 Fingerprint

```
sha256(json.dumps({"name": p["name"], "description": p.get("description",""), "arguments": sorted(p.get("arguments",[]), key=lambda a: a.get("name",""))}, sort_keys=True, ensure_ascii=False))
```

---

## 5. prompts/get

### 5.1 Ablauf

1. **Profil-Prüfung:** Prompt-Name gegen `allow_prompts`. Nicht erlaubt → `call_blocked` + -32603.
2. **Upstream-Aufruf:** Das Gateway leitet weiter.
3. **Ergebnis-Bereinigung:** `messages`-Liste des Prompts:
   - Jede `content`-Komponente mit `type == "text"` geht durch `_filter_result`-ähnliche Scrubbing-Logik mit Label U.
   - Markierung: `[prompt: SERVER/PROMPT_NAME] ` wird dem ersten Textinhalt vorangestellt.
   - `sanitise` und `outbound_filter` gelten.
4. **Argument-Werte:** Die Argumente, die der Client übergibt (`arguments`-Feld), gehen nicht in das Audit-Log (wie Tool-Argumente). `args_sha256` wird berechnet und im Audit gespeichert.
5. **Audit:** `prompt_get` mit `server`, `name`, `args_sha256`, `messages_count`.

---

## 6. notifications/prompts/list_changed

Analog zu `notifications/resources/list_changed`:
- Rate-Limiting, Vergleich mit Lockfile, Drift → Quarantäne für `prompts/get`.
- Audit-Ereignis: `list_changed` mit `kind: "prompts"`.
- Nicht an Client weitergeleitet.

---

## 7. completion/complete

Das Gateway antwortet auf `completion/complete` mit -32601 und einem Audit-Ereignis `method_blocked` (`method: "completion/complete"`, `reason: "not supported in B4"`). Grund: Completion-Anfragen können Kontext aus dem Modell enthalten, der nie einen Server erreichen soll. Für eine spätere Stufe vorgemerkt; `docs/b4-limits.md` nennt das.

---

## 8. logging/setLevel und notifications/message

- **`logging/setLevel`:** Das Gateway leitet es an den Upstream weiter (der Server darf seinen Log-Level ändern). Einschränkung: nur Werte aus `["debug","info","notice","warning","error","critical","alert","emergency"]` sind gültig; ungültige Werte → -32602. Audit-Ereignis: `logging_level_set` mit `level`.
- **`notifications/message` (Server → Client):** Das Gateway leitet Server-Log-Notifications an den Client weiter, sofern `forward_server_logs = true` in `[gateway]` gesetzt ist (Standard: `false`). Ist `forward_server_logs = false`, werden sie verworfen (kein Audit-Ereignis). Ist es `true`, werden die Nachrichten gescrubbed (Textinhalte durch `_safe()`) bevor sie weitergeleitet werden. Audit-Ereignis: `server_log_forwarded` mit `level`, `logger` (kein `data`-Feld im Audit).
- **Größenlimit für log-Notifications:** Maximale Größe der `data`-Payload nach JSON-Serialisierung: 10 KB. Größere Nachrichten werden verworfen (Audit: `server_log_dropped`, `reason: "too large"`).

---

## 9. Policy-Erweiterungen

Neue optionale Felder in `[profiles.NAME]`:
```toml
[profiles.default]
allow = ["myserver.*"]           # Tools (unverändert)
allow_resources = ["myserver.*"] # Resources (B4-neu)
allow_prompts = ["myserver.*"]   # Prompts (B4-neu)
```

Neues optionales Feld in `[gateway]`:
```toml
[gateway]
forward_server_logs = false   # Logging-Notifications weiterleiten (default false)
```

Neue optionale Felder in `[servers.NAME]`:
```toml
[servers.myserver]
egress_allow_resources = ["file", "memo"]  # schemata, die für resources/read gelten (zusätzlich zu gateway.egress_allow)
```

Erweiterter `egress_allow`-Wert: `"file"` erlaubt `file://`-URIs global für alle Resource-Reads (muss explizit gesetzt werden).

Rückwärtskompatibilität: Fehlende Felder → kein Fehler. `allow_resources` und `allow_prompts` fehlen → Resource-Reads und Prompt-Gets geblockt (aber die Listen werden zurückgegeben). Das verändert das bestehende Verhalten minimal: bisher bekamen Clients eine leere Liste, jetzt bekommen sie die echte Liste — aber `read`/`get` bleibt geblockt.

---

## 10. Lockfile-Erweiterungen

Das Lockfile (`mcp.lock.json`) bekommt zwei neue Felder je Server:

```json
{
  "version": 1,
  "servers": {
    "myserver": {
      "command": "<fingerprint>",
      "tools": { "do_thing": "<fp>" },
      "resources": { "file:///home/user/notes.md": "<resource_fingerprint>" },
      "resource_templates": { "file:///{path}": "<template_fingerprint>" },
      "prompts": { "code-review": "<prompt_fingerprint>" }
    }
  }
}
```

- `resources`, `resource_templates`, `prompts` sind optional (fehlt ein Feld → als leer behandelt).
- `mcpwarden-gate lock` und `mcpwarden-gate update` befüllen alle vier Felder.
- `mcpwarden-gate add` befüllt alle vier Felder beim ersten Pinnen.
- Drift-Erkennung: neues Feld `resource_list_changed`, `prompt_list_changed` im Quarantäne-Zustand.

---

## 11. Audit-Log-Erweiterungen

Neue Ereignis-Typen (Schema v2 bleibt, neue `type`-Werte):

| Typ | Felder | Bedeutung |
|---|---|---|
| `resource_read` | `server`, `uri`, `mime_type`, `content_length`, `uri_redacted` | Resource erfolgreich gelesen |
| `resource_blocked` | `server`, `uri`, `control`, `reason` | Resource-Read geblockt (Egress, Profil, Quarantäne) |
| `prompt_get` | `server`, `name`, `args_sha256`, `messages_count` | Prompt erfolgreich abgerufen |
| `prompt_blocked` | `server`, `name`, `control`, `reason` | Prompt-Get geblockt |
| `list_changed` | `server`, `kind` (`"resources"`, `"prompts"`, `"tools"`) | Änderungs-Notification empfangen |
| `logging_level_set` | `server`, `level` | Client hat Log-Level gesetzt |
| `server_log_forwarded` | `server`, `level`, `logger` | Log-Notification weitergeleitet |
| `server_log_dropped` | `server`, `reason` | Log-Notification verworfen |
| `method_blocked` | `server`, `method`, `reason` | Methode explizit abgelehnt (completion/complete u.a.) |

Bestehende `call_blocked`-Ereignisse für Resource/Prompt-Methoden werden durch `resource_blocked` / `prompt_blocked` ersetzt.

Dashboard (`logmodel`, `mcpwarden-ui`): neue Ereignistypen werden im Katalog und in der Ereignis-Tabelle angezeigt; `resource_read` und `prompt_get` erscheinen mit URI bzw. Name.

---

## 12. Abnahmekriterien

1. **Rückwärtskompatibilität:** Alle bisherigen Tests (4315+) laufen ohne Änderung.
2. **resources/list Gateway:** Client fragt an, bekommt die echte Liste vom Upstream (nicht mehr leer). Profil filtert korrekt.
3. **resources/read Profil:** Ohne `allow_resources` → `call_blocked` + -32603 (kein Upstream-Aufruf).
4. **resources/read Egress:** `file://`-URI ohne `"file"` in `egress_allow` → geblockt; mit `"file"` → Aufruf; `http://` außerhalb Loopback → geblockt.
5. **resources/read Bereinigung:** Feindlicher Text in Resource-Ergebnis (`<script>`, Bidi, Markdown mit Link auf fremden Host) wird bereinigt und gefiltert; Label U + Markierung vorhanden; Audit `result_cleaned`/`result_filtered`.
6. **resources/read Audit:** URI landet in `resource_read` ohne Query-String bei `uri_redacted: true`; kein Klartext-Argument im Log.
7. **Lockfile Drift:** Nach `mcpwarden-gate lock` mit Resources → Lockfile enthält `resources`-Feld. Manuelles Ändern einer Resource im Lockfile → nächster Gateway-Start → `resource_blocked` mit `control: "pinning"`.
8. **prompts/list / prompts/get** analog: Profil, Bereinigung, Audit, Lockfile.
9. **list_changed Quarantäne:** Fake-Upstream sendet `notifications/resources/list_changed` → nächste `resources/read` → `resource_blocked` mit `control: "pinning"` → `mcpwarden-gate lock` hebt Quarantäne auf.
10. **completion/complete:** Client sendet → -32601 + `method_blocked` im Audit.
11. **logging/setLevel mit ungültigem Level:** → -32602; gültiger Level → `logging_level_set`.
12. **forward_server_logs = true:** Log-Notifications kommen beim Client an (gescrubbt); Audit `server_log_forwarded`; zu große Nachrichten → `server_log_dropped`.
13. **Keine neuen stillen -32601:** Kein bekannter Method-Aufruf endet ohne Audit-Ereignis (entweder Erfolg oder `method_blocked`/`resource_blocked`/`prompt_blocked`/`call_blocked`).

---

## 13. Entscheidungen

| Nr | Entscheidung | Begründung |
|---|---|---|
| 1 | `file://`-URIs brauchen explizites `"file"` in `egress_allow` | File-URIs können beliebige lokale Dateien lesen; ohne explizite Freigabe → kein Lesezugriff |
| 2 | `resources/subscribe` → -32601 | Subscriptions binden Server-State an eine Session; korrekte Handhabung ist B1-Thema (HTTP-Stream) |
| 3 | `completion/complete` → -32601 | Kontext-Daten gehen nie an den Server; zukünftiger Scope |
| 4 | `forward_server_logs` default `false` | Server-Logs können Credentials oder Kontext enthalten; opt-in |
| 5 | Prompt-Argumente: kein Klartext im Audit, nur `args_sha256` | Gleiche Regel wie Tool-Argumente (Spec §0 Sicherheitsinvarianten) |
| 6 | `allow_resources` fehlt → Liste zurückgeben, `read` blocken | Clients können dem Nutzer zeigen was verfügbar ist, ohne dass das Modell liest |
| 7 | `resource_fingerprint` hasht URI + name + mimeType (nicht Inhalt) | Inhalt kann sich jederzeit ändern (dynamische Resources); nur Schema gepinnt |
| 8 | Markierung mit `[resource: SERVER/URI_KURZFORM]` | Gleiche Verteidigung wie bei Tool-Ergebnissen gegen Prompt-Injection |

---

## Grenzen → `docs/b4-limits.md`

- Eingebettete Resources in Tool-Ergebnissen (deren URIs) gehen nicht durch Egress-Prüfung.
- `sanitise` erkennt Textmuster; Bilder, Binärdaten und sehr kurze Texte ohne bekannte Muster bleiben unerkannt.
- Ein Server kann in `prompts/get` oder `resources/read` andere Daten zurückgeben als bei der Probe, z. B. abhängig von Laufzeit-Parametern.
- `resources/subscribe` ist nicht unterstützt; dynamische Resource-Updates sind nur über `list_changed` + erneutes `resources/list` sichtbar.
- Verschachtelte URIs (eine Resource, die auf eine andere verweist) werden nur auf der ersten Ebene geprüft.
- `completion/complete` ist nicht unterstützt.
