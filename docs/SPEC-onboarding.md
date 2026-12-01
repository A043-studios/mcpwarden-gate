# Spec: Onboarding-Befehle (B9)

Ziel: Eine frische Maschine in unter zehn Minuten zu einem laufenden, gepinnten Gateway bringen, ohne dass jemand TOML von Hand schreiben oder die Reihenfolge der Befehle kennen muss. Drei neue Unterbefehle: `init` (Ersteinstieg), `add <Server>` (Server hinzufügen), `update <Server>` (Server nach Änderungen neu pinnen). Alle drei bauen auf bestehenden Befehlen auf und fügen keine neue Laufzeit-Abhängigkeit ein.

Zusammenspiel mit dem vorhandenen Ablauf:

```
init ──→ (scan --suggest-policy, show findings)
add  ──→ (probe, quarantine, show fingerprints, ask → lock one server)
update ─→ (probe, diff since last review, ask → lock one server)

run  ──→ Gateway (unverändert)
```

Jeder neue Befehl gibt am Ende eine Zeile mit dem nächsten Schritt aus.

## 0. Grenzen dieser Stufe

- `init` schreibt eine Start-Policy (wie `scan --suggest-policy`), startet **keinen** Prozess und liest **keine** Server.
- `add` und `update` starten den betreffenden Server **einmalig** in Quarantäne (`approval = "deny"`, `pinning = true`), lesen seine Tool-Liste und beenden ihn sofort; keine weitere Netzverbindung.
- Ein Server wird **nie** still gepinnt. Ohne explizite Bestätigung des Nutzers (interaktiv) oder `--yes` (nicht-interaktiv) schreibt weder `add` noch `update` in die Lockdatei.
- Keine neuen Laufzeit-Abhängigkeiten.
- `--run`-Prüfungen aus `scan` (dynamische Checks) sind auch in `init` nicht umgesetzt.
- Die drei neuen Befehle schreiben nie in das Audit-Log.

## 1. `mcpwarden-gate init`

### 1.1 Zweck

Ersteinstieg: Client-Configs einlesen, Befunde zeigen, eine Start-`gateway.toml` ableiten. Der Nutzer bekommt danach eine Datei, die er mit `add` und `review` befüllen kann.

### 1.2 CLI

```
mcpwarden-gate init [--root DIR] [--home DIR] [--client NAME ...]
                    [--policy-out FILE] [--force]
                    [--format text|json] [--out FILE|-]
```

- `--root`, `--home`, `--client`: wie in `scan` (gleiche Semantik, gleiche Defaults).
- `--policy-out FILE` (Standard: `gateway.toml`): Ziel der erzeugten Policy. Existiert die Datei, schlägt der Befehl mit Exit 2 fehl, außer `--force`. Ein Symlink, eine gelesene Config-Datei oder das `--out`-Ziel werden nie überschrieben, auch nicht mit `--force`.
- `--format text|json`: Ausgabe der Befunde (Standard: `text`).
  `text`: kompakte Textform, wie `scan --format text`.
  `json`: nur die `findings`- und `summary`-Felder aus dem Scan-JSON (Abschnitt 4.3 von SPEC-scan.md), plus ein `policy_out`-Feld (`null`, wenn nichts geschrieben wurde).
- `--out FILE|-` (Standard: `-`, stdout): Ausgabe der Befunde.
- `--force`: überschreibt `--policy-out`, wenn vorhanden und kein Symlink und keine Config-Datei.

### 1.3 Ablauf

1. **Scan:** intern `scan --suggest-policy <policy-out> [--force] --format json --root --home --client ...` aufrufen (kein Unterprozess; Scan-Funktion direkt aufrufen). Gibt es keine Client-Config, Hinweis auf stderr und Exit 0.
2. **Ausgabe der Befunde:** im gewählten Format, nach stdout (oder `--out`).
3. **Policy schreiben:** wie `scan --suggest-policy` (Abschnitt 5 von SPEC-scan.md); schlägt das Schreiben fehl, Fehlermeldung auf stderr, Exit 2.
4. **Nächster Schritt** (immer auf stdout, danach):
   - Wenn Policy geschrieben wurde: `"mcpwarden-gate init: policy written to <datei>\nNext: mcpwarden-gate add <server-name> --policy <datei>"`
   - Wenn kein Ziel angegeben und Datei schon vorhanden: `"mcpwarden-gate init: gateway.toml already exists; use --force to overwrite or --policy-out to choose another path"`, Exit 2.

### 1.4 Exit-Codes

| Code | Bedeutung |
|---|---|
| 0 | Alles OK; falls `--fail-on` greift, trotzdem 1. |
| 1 | Mindestens ein Befund mit `--fail-on`-Schwelle oder höher. |
| 2 | Bedienungsfehler, nicht schreibbares Ziel, kein Scan möglich. |

`--fail-on` ist nicht als Flag vorhanden; `init` wendet intern immer `--fail-on never` an (Befunde werden nur angezeigt, steuern aber nicht den Exit-Code von `init`). Grund: der Nutzer muss die Policy trotzdem bekommen.

### 1.5 Sicherheitsinvarianten

- Keine Prozesse, keine Netzverbindungen.
- Geheimnisse werden wie in `scan` behandelt: nie in Ausgabe, Fehlermeldung oder Policy.
- Policy-Datei wird atomar geschrieben (Mode 0600); kein Schreiben in eine Config-Datei.

## 2. `mcpwarden-gate add`

### 2.1 Zweck

Einen neuen Server zur laufenden Policy hinzufügen: einmalig starten (Quarantäne), Tool-Liste und Fingerprints zeigen, bei Bestätigung zur Lockdatei hinzufügen. Am Ende liegt der Server gepinnt in der Lockdatei und ist sofort nutzbar.

### 2.2 CLI

```
mcpwarden-gate add <server-name> --policy FILE [--yes] [--timeout SECS]
```

- `<server-name>`: Name eines Servers, der in `--policy` unter `[servers.<name>]` steht. Fehlt er, Exit 2 mit Meldung.
- `--policy FILE`: Policy-Datei (Pflicht). Kann nicht aus der Umgebung kommen; muss angegeben sein.
- `--yes`: Nicht-interaktiver Modus. Pinnt nach Anzeige der Tool-Liste **ohne** Nachfrage. Für CI und Skripte.
- `--timeout SECS` (Standard: 15): Sekunden, die der Server höchstens braucht, um `tools/list` zu beantworten.

### 2.3 Ablauf

1. **Policy laden.** Server muss in `[servers.<name>]` stehen; sonst Exit 2.
2. **Quarantäne starten.** Der Server wird mit einem temporären Policy-Overlay gestartet (`approval = "deny"`, `pinning = true`, `least_privilege = false`, leeres Profil); nur `tools/list` und `initialize` werden durchgelassen, alles andere geblockt. Schlägt der Start fehl oder antwortet der Server nicht in `--timeout` Sekunden, Exit 1 mit Meldung.
3. **Tool-Liste und Fingerprints zeigen.** Für jedes Tool: Name, Beschreibung (erste 200 Zeichen), Schema-Fingerprint (SHA-256 der kanonischen JSON-Form, erste 16 Hex-Zeichen). Zusätzlich: der Start-Fingerprint (SHA-256 des normalisierten Start-Befehls, erste 16 Hex-Zeichen) und die Zahl der Tools.
4. **`env_passthrough`-Vorschlag.** Erkennt der Startbefehl des Servers eine Umgebungsvariable, die beim Start des Gateways vorhanden ist und deren Name auf das Geheimnis-Muster (P003 aus SPEC-scan.md) passt, wird vorgeschlagen, sie in `env_passthrough` zu setzen. Die Meldung geht nach stderr; der Wert wird nie gezeigt.
5. **Bestätigung.** Interaktiv: `"Pin these tools? [y/N] "` auf stderr, lesen von `/dev/tty` (nicht stdin, damit Pipes nicht blockieren). `--yes`: sofort pinnen. Jede andere Eingabe: Abbruch (Exit 1, kein Schreiben).
6. **Pinnen.** Bei Bestätigung: `lock`-Funktion für diesen einen Server aufrufen (schreibt/aktualisiert `mcp.lock.json` aus der Policy). Schlägt das Schreiben fehl, Exit 2.
7. **Einbindungs-Snippet.** Nach dem Pinnen zeigt `add` einen Copy-Paste-Schnipsel für die Client-Config (Claude Desktop, Claude Code und Cursor je einen Abschnitt), der `mcpwarden-gate run --policy <datei>` als Befehl verwendet.
8. **Nächster Schritt:** `"mcpwarden-gate add: <name> pinned.\nNext: mcpwarden-gate run --policy <datei>"`

### 2.4 Exit-Codes

| Code | Bedeutung |
|---|---|
| 0 | Server gestartet, Fingerprints gezeigt, gepinnt (oder `--yes` und gepinnt). |
| 1 | Server antwortet nicht, Start fehlgeschlagen, oder Nutzer hat abgebrochen. |
| 2 | Bedienungsfehler, Policy nicht ladbar, Server nicht in Policy, Schreiben fehlgeschlagen. |

### 2.5 Sicherheitsinvarianten

- Der Server läuft während `add` **immer in Quarantäne** (`approval = "deny"`): kein Tool-Aufruf kommt durch.
- Der Server-Prozess wird nach `tools/list` sofort beendet (SIGTERM, dann SIGKILL nach 3 Sekunden).
- Keine Daten aus dem Server erreichen das Audit-Log.
- Fingerprints und Tool-Beschreibungen gelten als untrusted Input: Steuer-, Bidi- und Format-Zeichen werden als `\uXXXX` ausgegeben. Länge je Beschreibung höchstens 200 Zeichen, gekürzt mit „…".
- `--yes` ändert nur die Bestätigung, nicht die Quarantäne.
- Der Einbindungs-Schnipsel enthält nie Geheimniswerte aus `env` oder `args`.

## 3. `mcpwarden-gate update`

### 3.1 Zweck

Einen bereits gepinnten Server nach einer Änderung neu bewerten: Tool-Diff seit dem letzten Pinnen zeigen, bei Bestätigung neu pinnen.

### 3.2 CLI

```
mcpwarden-gate update <server-name> --policy FILE [--yes] [--timeout SECS]
                      [--format text|json]
```

- `<server-name>`, `--policy`, `--yes`, `--timeout`: wie in `add`.
- `--format text|json` (Standard: `text`): Ausgabe des Diffs.

### 3.3 Ablauf

1. **Policy und Lockdatei laden.** Server muss in der Policy und in der Lockdatei stehen; fehlt er in der Lockdatei, Hinweis: „<name> ist nicht gepinnt; benutze `add` statt `update`", Exit 2.
2. **Quarantäne starten.** Wie in `add` Abschnitt 2.3, Schritt 2.
3. **Tool-Liste holen und mit der Lockdatei vergleichen.** Diff wie in `diff`-Befehl (SPEC-diff-explain.md): je Tool: neu, entfernt, Beschreibung geändert, Schema geändert, Name geändert. Start-Fingerprint vergleichen. Keine Änderung: Meldung „<name>: no changes since last pin.", Exit 0.
4. **Diff anzeigen.** Im gewählten Format:
   - `text`: eine Zeile je Änderung (Symbol `+` neu, `-` entfernt, `~` geändert), dann Start-Fingerprint wenn geändert.
   - `json`: `{"server": "<name>", "changes": [{"kind": "added|removed|description_changed|schema_changed|start_changed", "tool": "<name>", "detail": "..."}]}`
5. **Bestätigung.** Wie `add` Schritt 5.
6. **Neu pinnen.** Bei Bestätigung: `lock`-Funktion für diesen Server aufrufen. Schlägt das Schreiben fehl, Exit 2.
7. **Nächster Schritt:** `"mcpwarden-gate update: <name> re-pinned.\nNext: mcpwarden-gate run --policy <datei>"`

### 3.4 Exit-Codes

| Code | Bedeutung |
|---|---|
| 0 | Diff gezeigt und entweder gepinnt oder keine Änderungen. |
| 1 | Server antwortet nicht, Start fehlgeschlagen, oder Nutzer hat abgebrochen. |
| 2 | Bedienungsfehler, Policy nicht ladbar, Server nicht in Policy oder Lockdatei. |

### 3.5 Sicherheitsinvarianten

Wie `add` Abschnitt 2.5. Zusätzlich: ein geänderter Server wird nie still gepinnt; der Nutzer muss die Änderungen gesehen haben, bevor er bestätigt.

## 4. Gemeinsame Regeln

### 4.1 Keine Policy-Änderungen ohne Rückfrage

`init`, `add` und `update` schreiben nie in die Policy-Datei selbst (nur `scan --suggest-policy` oder `init --policy-out` erzeugen eine neue Datei). `add` und `update` schreiben nur in die **Lockdatei**.

### 4.2 `env_passthrough`-Erkennung (init und add)

Wenn ein Server in seiner `command`-Liste Umgebungsvariablen-Referenzen (`${VAR}`, `$VAR`, `${env:VAR}`) hat oder wenn bekannte Muster (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, u. ä. — gleiche Liste wie P003) als Namen in `env` stehen:

- `init`: die erzeugte Policy enthält einen auskommentierten `env_passthrough = ["VAR1", "VAR2"]`-Eintrag mit dem Kommentar „pass these from the shell, never store them in the policy".
- `add`: eine Warnung auf stderr: „<name> may need env_passthrough in gateway.toml for: VAR1, VAR2 (not set now — gateway will start but tools may fail)".

Der Wert der Variablen wird nie gezeigt.

### 4.3 Einbindungs-Snippets (add)

Der Schnipsel enthält `mcpwarden-gate run --policy <datei>` als Befehl; der Pfad zur Policy-Datei ist absolut (damit er aus einem anderen Verzeichnis funktioniert). `env_passthrough`-Variablen werden als leerer Platzhalter mitgeführt (`"env": {"VAR1": ""}` mit Kommentar).

Je Client ein Abschnitt:
- **Claude Desktop** (`~/Library/Application Support/Claude/claude_desktop_config.json`): JSON-Fragment für `mcpServers`.
- **Claude Code** (`.mcp.json` im Projektwurzel): JSON-Fragment für `mcpServers`.
- **Cursor** (`~/.cursor/mcp.json`): JSON-Fragment für `mcpServers`.

Der Schnipsel geht nach stdout (nach dem Bestätigungs-Prompt, der auf stderr war). Damit lässt er sich mit `--yes` und `--out` in eine Datei umleiten.

### 4.4 Interaktivität und Pipes

- Prompts (`[y/N]`) lesen von `/dev/tty`, nicht stdin, damit `add --policy p.toml < /dev/null` mit Exit 1 (abgebrochen) und nicht mit EOF-Fehler endet.
- Mit `--yes` kein Prompt; alle Meldungen gehen trotzdem nach stderr.
- Keine Farben oder ANSI-Escape-Sequenzen im Output (kein `isatty`-Zweig); Terminal-Injection-Schutz wie in `scan` (Steuerzeichen als `\uXXXX`).

### 4.5 Parallelität

`add` und `update` dürfen nicht gleichzeitig auf dieselbe Lockdatei schreiben. Sie verwenden die gleiche Locking-Strategie wie `lock` (Datei-Lock oder atomares Schreiben; Implementierung wie in `probe`/`lock`). Ein Konflikt ergibt Exit 2 mit Meldung.

## 5. Dashboard-Seite „Server" (B9, Teil 2)

> Diese Seite ist eine optionale Erweiterung der Dashboard-Phase P5/P6 (SPEC-ui2.md). Die Spec hier beschreibt nur die Daten; das UI-Backend liefert sie über `/api/v1/servers`.

**Daten je Server** (aus Policy + Lockdatei):
- `name`: Servername aus der Policy.
- `state`: `"pinned"` (in Lockdatei, Start-Fingerprint unverändert) | `"changed"` (in Lockdatei, Start-Fingerprint oder mind. ein Tool geändert) | `"quarantined"` (in der aktuellen Session im Quarantäne-Zustand) | `"unpinned"` (in Policy, aber nicht in Lockdatei).
- `tool_count`: Anzahl der Tools in der Lockdatei (null wenn unpinned).
- `next_command`: der Befehl, den der Nutzer als Nächstes ausführen soll (`"mcpwarden-gate add <name> --policy ..."`, `"mcpwarden-gate update <name> --policy ..."`, usw.).
- `last_pinned`: ISO-8601-Zeitstempel des letzten Pinnens (aus der Lockdatei, wenn vorhanden; sonst null).

**Endpunkt:** `GET /api/v1/servers` — Token-Pflicht wie alle `/api/`-Pfade. Nur mit `--policy`; ohne Policy 404. Antwortschema:
```json
{"servers": [{"name", "state", "tool_count", "next_command", "last_pinned"}]}
```

Keine Schreiboperation über die Dashboard-API; `add`/`update` laufen nur auf der Kommandozeile.

## 6. Abnahme

1. Alle bisherigen Tests laufen.
2. `init`: erzeugt eine valid ladbare `gateway.toml` aus einer Fixture-Client-Config; Befunde erscheinen in `text`- und `json`-Format; Geheimnisse nie in Ausgabe oder Policy; `--force` überschreibt; Schreiben in eine Config-Datei schlägt ab.
3. `add`: Fixture-Server antwortet mit Tool-Liste; Fingerprints sind reproduzierbar; ohne `--yes` wird bei abgelehntem Prompt nichts gepinnt; mit `--yes` wird gepinnt; Quarantäne-Prüfung (kein Tool-Aufruf kommt durch); Beschreibungen mit Steuer- und Bidi-Zeichen werden als `\uXXXX` ausgegeben.
4. `update`: keine Änderung → Exit 0, kein Prompt; Änderungen → Diff korrekt, Neupin nur nach Bestätigung; Server nicht in Lockdatei → Exit 2 mit Hinweis.
5. `env_passthrough`-Erkennung: bekannte Muster lösen Warnung aus; unbekannte Namen nicht; Wert nie in Ausgabe.
6. Einbindungs-Snippets: JSON ist gültig; absoluter Policy-Pfad; Geheimniswerte fehlen.
7. Parallelitäts-Test: zwei gleichzeitige `add`-Aufrufe auf denselben Server und dieselbe Lockdatei; einer gewinnt, einer bekommt Exit 2.
8. Nicht-interaktiver Test (`--yes`, stdin geschlossen, kein TTY): kein Hängen.
9. Grenzen-Datei: `docs/onboarding-limits.md` erklärt, was `add`/`update` **nicht** prüfen (Netzverbindungen des Servers, Authentizität des Server-Prozesses, Verhalten jenseits von `tools/list`).

## 7. Grenzen und ehrliche Einschränkungen

> Diese Punkte kommen nach dem Bauen in `docs/onboarding-limits.md`.

- `add` und `update` starten den Server und fragen `tools/list` ab. Sie sehen nicht, was der Server-Prozess im Hintergrund tut (Netz, Dateisystem). Sandbox-Starter (B5) schränkt das ein.
- Der Server-Fingerprint ist ein Hash der Tool-Namen, -Beschreibungen und -Schemas. Verhalten ändert sich nicht, wenn die Beschreibung gleich bleibt. `review` und `lock` geben dieselbe Garantie.
- Ein Server könnte `tools/list` und `tools/call` unterschiedlich beantworten. Dagegen helfen nur Laufzeit-Tests oder B5.
- `--yes` und Skript-Betrieb deaktivieren den interaktiven Schutz; wer `--yes` benutzt, trägt die Verantwortung für das Ergebnis.
- Quarantäne-Modus setzt `approval = "deny"` für alle Tool-Aufrufe während des `add`-Laufs. Er schützt die **aktuelle Sitzung**, nicht laufende Gateway-Instanzen.
