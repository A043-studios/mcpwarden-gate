# Spec: Stufe M, Einstellungsseite (`mcpwarden-ui --manage`)

Status: **Entwurf zur Prüfung** (01.12.2026). Vor jedem Code muss diese Spec ein Review bestehen (Plan: `docs/PLAN-reichweite.md`, Abschnitt 3). Sie baut auf `docs/SPEC-inbox.md` auf und übernimmt dessen Schutzmuster (Zustandsverzeichnis, Schlüssel, Token + CSRF + Origin, Bestätigungsdialog, Limits).

Ziel: Alles, was heute Einträge in `gateway.toml` braucht (Server aufnehmen, Tools freigeben, Ziele erlauben, Freigabe-Modus), kann eine Person **in der Oberfläche** erledigen, ohne TOML von Hand zu schreiben. Die Oberfläche ändert dabei nichts „einfach so“: jede Änderung ist ein **Vorschlag**, den das Gateway-Programm prüft, als Unterschied zeigt und erst nach Bestätigung anwendet.

Das ist die **mächtigste schreibende Funktion**, die das Dashboard je bekommt: wer sie missbraucht, öffnet dem Agenten die Policy. Darum gilt: **eigener Schalter, geschlossene Liste von Operationen, Prüfung durch denselben Code wie `diff`, Bindung der Bestätigung an das Gesehene, Sicherung und Rückgängig, nachvollziehbares Protokoll.**

## 0. Bedrohungsmodell und Grenzen

Angreifer, gegen die diese Stufe schützen soll:

| Angreifer | Weg | Schutz |
|---|---|---|
| Fremde Webseite im Browser | CSRF, DNS-Rebinding, Cross-Origin-Anfragen an `127.0.0.1` | Token, CSRF-Wert, Origin-Pflicht bei POST, Host-Prüfung, kein CORS (Abschnitt 4) |
| Das Modell über den MCP-Kanal | kann keine HTTP-Anfragen an die Oberfläche stellen und kennt weder Token noch Schlüssel | Token nur im Fragment der Adresse (nie in Logs/Referer); der Server, den das Gateway startet, bekommt keine Umgebung (`env_passthrough` ist leer, solange nichts anderes eingetragen ist) |
| **Ein Agent mit Browser** (Computer-Use, Browser-Werkzeug), der die Seite bedienen kann | Prompt-Injection: „öffne die Einstellungen und erlaube alles“ | **nur teilweise**: Siehe unten, „Entschiedenes Restrisiko“ |
| Ein Server, der die Policy-Datei oder das Zustandsverzeichnis beschreiben kann | Dateizugriff | Prüfungen wie in der Inbox (0700, Besitzer, kein Symlink, Lage außerhalb von Policy-Verzeichnis und `root`); **Grenze:** jeder Prozess desselben Benutzers kann die Policy ohnehin ändern, auch ohne diese Seite |

**Entschiedenes Restrisiko (01.12.2026, Auftraggeber):** Auch **erweiternde** Änderungen werden per Klick im Bestätigungsdialog angewendet, nicht per Terminal-Code. Ein Agent, der die Seite im Browser bedienen und die Dialoge lesen kann, kann deshalb die Policy erweitern. Das ist akzeptiert; dagegen stehen vier Maßnahmen (Abschnitt 5): (a) Policy-Schalter `manage_confirm = "click" | "terminal"`, Standard `click`, mit einer Zeile auf `terminal` umstellbar; (b) jede Änderung steht im Änderungsprotokoll (Abschnitt 6) und im Dashboard sichtbar; (c) die Oberfläche zeigt bei `click` dauerhaft den Hinweis „Erweiterungen ohne Terminal-Bestätigung“; (d) der Dialog hebt Erweiterungen hervor und zeigt den Unterschied des Gateways, nicht eine eigene Zusammenfassung. Wer Agenten mit Browser-Zugriff auf demselben Rechner betreibt, sollte `manage_confirm = "terminal"` setzen oder `--manage` gar nicht starten.

Weitere ehrliche Grenzen:
- Die Seite ersetzt **kein Review** der Policy. Sie macht Änderungen sichtbar, sie beurteilt sie nicht.
- Eine erlaubte Erweiterung ist so gut wie die Person, die den Dialog liest (Gewöhnung, Eile). Deshalb zeigt der Dialog die Unterschiede, nicht „Speichern?“.
- Das Protokoll (Abschnitt 6) ist gekettet, aber nicht verankert: wer die Dateien löschen kann, kann es auch kürzen.
- `--manage` und `--inbox` können zusammen laufen; dann ist das Dashboard doppelt „nicht mehr nur lesend“, und beide Banner erscheinen.

## 1. Start, Zustand, Dateien

- **Ohne `--manage` ändert sich nichts:** keine Schreib-Endpunkte (POST bleibt 405), kein Schlüssel wird gelesen, kein Verzeichnis geöffnet.
- `mcpwarden-ui --manage --policy gateway.toml [--state-dir DIR]` (`--policy` ist Pflicht; Zustandsverzeichnis Standard: `state_dir` der Policy, wie bei der Inbox). Beim Start eine deutliche Zeile auf stderr: `mcpwarden-ui: --manage is on: this dashboard is NOT read-only; it can change <policy path>`.
- Zustandsverzeichnis (wie `inbox.py`: 0700, Besitzer, kein Symlink, Lagepüfung), neue Unterstruktur:
  - `manage.key`: 32 zufällige Bytes, 0600, `O_EXCL`. Bindet Bestätigungen an das Gesehene (Abschnitt 3). **Nie** in Ausgaben.
  - `proposals/<id>.prop.json`: ein offener Vorschlag (0600, atomar geschrieben, höchstens 64 KB, höchstens 50 offene, Lebensdauer 15 Minuten, danach gelöscht).
  - `backups/<UTC-Zeitstempel>-<sha256[:12]>.toml`: die Policy **vor** jeder Änderung (0600). Es bleiben die letzten 50.
  - `manage-log.jsonl`: Änderungsprotokoll (Abschnitt 6).
- **Policy-Datei:** muss eine reguläre Datei sein (kein Symlink), vom selben Benutzer, höchstens 256 KB. Sonst startet `--manage` nicht (Exit 2).
- `manage_confirm` kommt aus der Policy: `[gateway] manage_confirm = "click" | "terminal"` (Standard `click`). **Neuer Schlüssel:** er muss in `_GATEWAY_KEYS` (`config.py`) aufgenommen werden und wird strikt geprüft (unbekannter Wert → Ladefehler). Das Gateway selbst liest ihn nicht; nur `mcpwarden-ui --manage` und `mcpwarden-gate apply`. **Dieser Schlüssel ist über die Oberfläche nicht änderbar** (Abschnitt 2, Verbote).

## 2. Operationen (geschlossene Liste in Version 1)

Die Oberfläche schickt **keine TOML-Texte**, sondern typisierte Operationen. Jede hat ein festes Schema, jeder Wert wird geprüft (Länge, Zeichenmenge, bekannte Server/Tools).

| Operation | Parameter | Wirkung | Einstufung (durch `policydiff`) |
|---|---|---|---|
| `add_server` | `scan_ref` (Verweis auf einen Fund von `scan`/`init`: Client, Servername) | trägt `[servers.<name>]` mit `command` und `trust = "third_party"` ein, **den Befehl nimmt das Programm aus dem Fund, nie aus der Anfrage** | erweiternd (neuer Server) |
| `remove_server` | `server` | entfernt Server samt Tool-Einträgen und seine Erwähnungen in Profilen | verengend |
| `allow_tool` | `profile`, `tool` (`server.tool`, muss im Lock oder in einem Probelauf vorkommen) | `allow` des Profils um das Tool ergänzen | erweiternd |
| `disallow_tool` | `profile`, `tool` | aus `allow` entfernen | verengend |
| `set_tool_policy` | `tool`, optional `effect` (`none`/`communication`/`state`/`destructive`, wie `config.EFFECTS`), `labels`, `recipient_args`, `path_args`, `owner_reply_ok` | `[servers.<s>.tools.<t>]` setzen | je nach Wert (die Einstufung rechnet `policydiff`) |
| `add_egress` / `remove_egress` | `domain` (Hostname oder `*.hostname`, keine IP-Bereiche, keine Pfade) | `egress_allow` des Gateways | erweiternd / verengend |
| `set_approval` | `mode` (`elicit`, `inbox`, `deny`, `stamp`) | `[controls] approval` | `stamp` und `elicit`→`stamp` erweiternd, sonst verengend oder neutral |
| `set_limits` | `max_calls`, `max_calls_per_tool`, `approval_timeout` (Zahlen in Grenzen) | `[gateway]` | je nach Richtung |

**Verbote in Version 1 (Absicht, nicht Versehen):**
- **Kein freier `command`:** Ein Server wird nur aus einem Fund von `scan` aufgenommen. Ein frei tippbarer Startbefehl wäre Codeausführung über die Oberfläche.
- **Keine Schutzmaßnahme abschalten:** `[controls]` (außer `approval`) ist nicht editierbar. Kein Knopf zum Ausschalten von Pinning, Egress, Flow usw.
- **Nicht änderbar über die Seite:** `manage_confirm`, `root`, `state_dir`, `state_dir_unsafe_ok`, `lockfile`, `audit_log`, `hook_policy`, `http_private_allow`, `forward_server_logs`; je Server `command` (außer über `add_server` aus einem Fund), `url`, `trust`, `env`, `env_passthrough`, `egress_allow_resources`, `http_headers`, `http_timeout`, `http_tls_insecure`, `sandbox`, `allow_sampling`, `sampling_*`, `allow_roots`, `roots`; und alles, was Werte von Geheimnissen enthält. (Diese Schalter bekommen eine eigene, spätere Entscheidung: sie erweitern Rechte oder schwächen Schutz, ohne dass `policydiff` sie heute alle als solche einstuft.)
- **Keine Werte von Umgebungsvariablen**, nirgends: die Seite kennt nur Namen und „gesetzt/nicht gesetzt“.

### 2.1 Anwenden auf den Text (Erhalt von Kommentaren)

Python kann TOML lesen, aber nicht schreiben, und `gateway.toml` enthält von Hand geschriebene Kommentare, die Teil der Prüfung sind („Review it like code“). Verfahren:

1. **Textchirurgie:** ein kleiner, eigener Editor ändert nur die Tabellen und Schlüssel, die die Operation nennt, und lässt **alle anderen Bytes unverändert** (Kommentare, Reihenfolge, Leerzeilen).
2. **Selbstprüfung (zwingend):** Das Programm parst Alt und Neu mit `tomllib` und prüft, dass `Neu == Alt` + angewendete Operationen **als Datenmodell**, unabhängig vom Text-Editor berechnet. Weicht etwas ab, oder lädt `Policy.load` die neue Fassung nicht, **wird abgelehnt**, nichts wird geschrieben.
3. Kommentare an einer **entfernten** Tabelle werden mit entfernt; die Vorschau nennt das.
4. Kann der Editor eine Stelle nicht sicher ändern (ungewöhnliche Schreibweise: Inline-Tabellen, Mehrzeiler in Anführungszeichen, Punktschlüssel), antwortet er `cannot_edit_safely` mit der Zeilennummer; die Person ändert dann von Hand. Besser ablehnen als falsch schreiben.

## 3. Ablauf und Protokoll

**Zwei Schritte, gebunden an das Gesehene** (wie die Inbox):

1. **Vorschlag** (`POST /api/v1/manage/proposals`): Body `{"base_sha256": "...", "ops": [...]}` (höchstens 20 Operationen, 16 KB). Das Programm: prüft Bedingungen, rechnet Operationen auf den Text, macht die Selbstprüfung (2.1), vergleicht Alt und Neu mit **`policydiff.compare`** und legt `<id>.prop.json` ab. Antwort: `id`, `diff` (die Änderungen des Gateways mit Einstufung `widening|changed|narrowing`), `widening: true|false`, `base_sha256`, `new_sha256`, `display_sha256`, `confirm: "click"|"terminal"`, `expires_s`.
2. **Anwenden** (`POST /api/v1/manage/proposals/<id>/apply`): Body `{"display_sha256": "...", "confirm_code": "..."}` (`confirm_code` nur bei `terminal`). Das Programm prüft: Vorschlag existiert, nicht abgelaufen, `display_sha256` ist der des Vorschlags (die Person hat **diesen** Unterschied gesehen), die Policy-Datei hat noch genau `base_sha256` (sonst `stale`, nichts wird geschrieben), bei `terminal` der Code (konstantzeitig). Dann: Sperre (`flock`), Sicherung nach `backups/`, Schreiben in eine Temp-Datei **im selben Verzeichnis** mit den Rechten der alten Datei, `fsync`, `os.replace`, Eintrag im Protokoll. Antwort: `{"ok": true, "new_sha256": "..."}`.
3. `display_sha256 = sha256(canonical({base_sha256, new_sha256, diff}))`, mit `manage.key` als HMAC gesichert, damit ein Vorschlag nicht von außen untergeschoben werden kann.

**Modus `terminal`:** Beim Vorschlag schreibt das Programm einen sechsstelligen Einmalcode **nur auf das Terminal des Dashboards** (stderr) und `mcpwarden-gate apply <id>` zeigt denselben Vorschlag im Terminal. Der Code ist 5 Minuten gültig, einmal verwendbar, drei Fehlversuche verwerfen den Vorschlag. Er erscheint **nie** in einer HTTP-Antwort.

**Rückgängig:** `POST /api/v1/manage/undo` erzeugt einen **neuen Vorschlag** (Stand der letzten Sicherung), mit derselben Prüfung, Einstufung und Bestätigung. Kein stilles Zurückkopieren.

**Probelauf eines Servers („Aufnehmen“):** Ein Server wird beim Aufnehmen einmalig in **Quarantäne** gestartet (derselbe Code wie `add`: `initialize` + `tools/list`, keine Tool-Aufrufe), um seine Tools zu zeigen und zu fixieren. Das **führt ein Programm aus**. Darum: Bestätigungsdialog zeigt den **vollständigen Startbefehl** (nicht nur den Namen); der Befehl stammt aus der Policy (also aus einem Fund oder einer früheren Bestätigung), nie aus der Anfrage; Zeitlimit wie `add` (15 s); Ergebnis (Tools, Fingerprints) wird als **Vorschlag zum Fixieren** (`lock`) gezeigt, nicht automatisch geschrieben.

## 4. Endpunkte und Schutz

Alle zusätzlich zu `GET`-Endpunkten der Oberfläche; **nur diese** erlauben `POST`:

| Endpunkt | Zweck |
|---|---|
| `GET /api/v1/manage/state` | Server, Profile, Tool-Matrix, Ziele, Modus, `manage_confirm`, `policy_sha256`, offene Vorschläge (ohne Codes) |
| `GET /api/v1/manage/csrf` | CSRF-Wert (`secrets.token_urlsafe(16)`, an den Prozess gebunden) |
| `POST /api/v1/manage/proposals` | Vorschlag erzeugen (Schritt 1) |
| `POST /api/v1/manage/proposals/<id>/apply` | anwenden (Schritt 2) |
| `DELETE /api/v1/manage/proposals/<id>` | verwerfen |
| `POST /api/v1/manage/probe` | Server in Quarantäne starten und Tools zeigen (3, „Aufnehmen“) |
| `POST /api/v1/manage/undo` | Vorschlag „letzte Sicherung“ |

Pflichten bei jedem POST/DELETE (wie `SPEC-inbox.md` 5, jede einzeln testen): Bearer-Token; `Content-Type: application/json`; Header `X-MWG-CSRF` gleich dem CSRF-Wert; `Origin` gleich der eigenen Origin (fehlend → 403); Host-Prüfung wie bisher; `Sec-Fetch-Site` `cross-site` oder `same-site` → 403 (wie heute für alle Anfragen; fehlt der Header, entscheidet `Origin`); Body ≤ 16 KB; `id` 32 Hex; **kein CORS**; höchstens 5 Schreibanfragen pro Sekunde und Token (429); Antworten ohne Details über Dateipfade, Schlüssel, Rohwerte. Fehlercodes: `bad_request`, `stale`, `expired`, `not_found`, `cannot_edit_safely`, `not_allowed` (verbotene Operation), `bad_code`, `too_many`.

## 5. Oberfläche

- **Neue Ansicht „Einstellungen“** nur mit `--manage` (sonst nicht im Menü). Abschnitte: Server, Tools und Profile, Ziele, Freigaben, Clients, Gesundheit (siehe Plan 3.1). Alle Texte über `textContent`, nichts aus Logs oder Konfigurationen als HTML; die bestehende statische Prüfung gilt weiter.
- **Dauerhaftes Banner** oben: „Dieses Dashboard kann die Policy ändern“; bei `manage_confirm = "click"` zusätzlich: „Erweiterungen werden ohne Bestätigung im Terminal angewendet.“
- **Bestätigungsdialog:** zeigt den **Unterschied des Gateways** (Liste der Änderungen mit Pfad, alt, neu, Einstufung). Erweiterungen sind rot und mit „erlaubt mehr“ markiert, verengende neutral. Der Fokus liegt auf **Abbrechen**; es gibt **keine Tastenkürzel zum Anwenden**; das Frontend sendet **nie** ohne Klick auf „Anwenden“. Bei `terminal` ein Feld für den Code und der Hinweis, wo er steht.
- **Nach dem Anwenden:** Hinweis „Gespeichert. Laufende Gateways lesen die Policy beim nächsten Start“ (ein laufendes Gateway lädt die Policy **nicht** neu; das ist bewusst, siehe Grenzen) und „Rückgängig“ für die letzte Änderung.
- Zustände sichtbar: veraltet (`stale`: „Die Policy wurde inzwischen geändert“, Vorschlag neu berechnen), abgelaufen, nicht sicher editierbar (mit Zeilennummer), getrennt.

## 6. Änderungsprotokoll

`<state_dir>/manage-log.jsonl`: eine Zeile je angewendeter Änderung und je Rückgängig, **Hash-Kette** (jede Zeile enthält den Hash der vorigen; Genesis `mcpwarden-manage-v1`), 0600, nur anhängen, `O_NOFOLLOW`. Felder: `ts`, `event` (`policy_changed`, `policy_undo`), `via` (`ui`), `base_sha256`, `new_sha256`, `ops` (nur Art, Server-/Tool-/Profilnamen und Domains, **keine Werte**), `widening` (bool), `confirm` (`click`/`terminal`), `prev`. `evidence --verify-log` wird um die Prüfung dieser Kette erweitert.

**Korrektur gegenüber dem Plan (`PLAN-reichweite.md` 3.2, Regel 5):** Das Gateway schreibt die Audit-Datei **je Session**, die Oberfläche ist ein anderer Prozess. Die Änderung steht deshalb **nicht** in der Kette der Session-Dateien, sondern in diesem eigenen gekoppelten Protokoll. Die Session-Dateien tragen schon heute `policy_sha256` (Audit v2); `logmodel` zeigt „Policy geändert“, wenn zwei Sessions verschiedene Policy-Hashes haben, und verbindet beides über `new_sha256`.

## 7. Docker

Ohne `--manage` bleibt alles wie in `docker-compose.demo.yml`: Policy und Log `:ro`. **Entschieden (01.12.2026):** `--manage` darf im Container laufen mit **beschreibbarem** Policy- und Zustandsverzeichnis. Regeln: eigener Start (nicht in der Demo-Datei, sondern `docker-compose.manage.yml` oder ein dokumentierter Befehl); nur Policy- und State-Verzeichnis `rw`, das Audit-Log bleibt `:ro`; Port bleibt `127.0.0.1:PORT:PORT`; `--bind-in-container` und `--manage` zusammen sind erlaubt; die Policy-Datei im Mount muss dem Benutzer des Containers (uid 1000) gehören (sonst Fehlermeldung statt `chmod`).

## 8. Abnahme (jede Zeile ein Test, geschrieben vom Spec-Tester ohne Blick in die Umsetzung)

1. **Ohne `--manage`:** POST auf jeden Pfad der Tabelle → 405; kein Schlüssel, kein Verzeichnis angelegt.
2. **Pflichten je POST:** fehlender/falscher Token, CSRF, Origin, Content-Type, Host, `Sec-Fetch-Site: cross-site`, zu großer Body, ungültige `id`, Rate-Limit → 401/403/415/400/421/429; Replay desselben `apply`.
3. **Geschlossene Liste:** jede nicht genannte Operation und jedes verbotene Feld (Abschnitt 2, Verbote) → `not_allowed`; `add_server` mit einem `command` im Body → `bad_request`; kein Pfad, über den ein Startbefehl aus der Anfrage in die Policy gelangt.
4. **Selbstprüfung:** für jede Operation: Ergebnis == Datenmodell; absichtlich fehlerhafter Editor (Test-Double) → abgelehnt, Datei unverändert. Kommentare und Reihenfolge außerhalb der geänderten Tabelle bleiben byte-gleich (Golden-Dateien, auch `gateway.toml` des Repos). Ungewöhnliche Schreibweisen → `cannot_edit_safely`, nichts geschrieben.
5. **Einstufung = `policydiff`:** die Antwort enthält genau die Änderungen von `mcpwarden-gate diff alt neu`; `widening` stimmt mit `diff --fail-on widening` überein.
6. **Bindung:** `apply` mit falschem `display_sha256`, abgelaufenem oder fremdem Vorschlag, bei veränderter Policy (`stale`), mit Vorschlag aus einem anderen Zustandsverzeichnis → nichts geschrieben.
7. **Modus `terminal`:** Code erscheint nur auf stderr, nie in einer Antwort; falscher Code, abgelaufener Code, dritter Fehlversuch verwirft; `manage_confirm` ist über keine Operation änderbar.
8. **Schreiben:** atomar (Abbruch mitten im Schreiben lässt die alte Datei ganz), Rechte bleiben, Symlink als Policy → Start verweigert, zwei gleichzeitige `apply` (eines gewinnt, das andere `stale`), Sicherung vorhanden und nur 0600, nur die letzten 50.
9. **Protokoll:** Kette gültig und prüfbar; Manipulation wird erkannt; keine Werte, Schlüssel, Codes in Zeilen; Rückgängig erzeugt Zeile `policy_undo`.
10. **Geheimnisse:** nirgends Werte von Umgebungsvariablen, Header-Werten oder Tokens (Antworten, Protokoll, Vorschläge, Logs, Fehlermeldungen); Test mit Marker-Werten.
11. **Probe in Quarantäne:** der Startbefehl wird im Dialog vollständig gezeigt; kein Tool-Aufruf; Zeitlimit; ein Server, der nicht startet, liefert eine klare Meldung (Beispiel: Node-Version), keinen Absturz.
12. **Frontend:** statische Prüfung (kein `innerHTML`, kein Senden ohne Klick, keine Tastenkürzel zum Anwenden, Fokus auf Abbrechen); Browsertest unter der strengen CSP; Zustände `stale`, `expired`, `cannot_edit_safely`; Banner immer sichtbar.
13. **Ende zu Ende** mit echtem Fremdserver (`docs/e2e/`): Server aufnehmen, Tool freigeben, Aufruf läuft; Erweiterung wird als rot gezeigt; Rückgängig; Screenshots in `docs/e2e/screenshots/`.
14. **Adversarial-Review** ohne offene „important“-Befunde; Schwerpunkte: Erweiterung per Klick durch einen Agenten mit Browser, Race zwischen Vorschlag und Policy-Änderung, Textchirurgie (eingeschleuste TOML-Syntax über Namen und Domains), Pfadausbruch, Symlink, Rate-Limit-Umgehung.

## 9. Nicht in dieser Stufe

- Schutzmaßnahmen abschalten, freie Startbefehle, Werte von Geheimnissen, `manage_confirm` oder Pfade ändern.
- Neuladen der Policy in einem **laufenden** Gateway (heute lädt es beim Start; ein Neuladen ist ein eigenes Thema mit eigener Prüfung).
- Mehrere Benutzer, Rollen, Fernzugriff, OAuth-Verbindungen (kommen mit B3).
- Katalog-Vorschläge und Lernmodus (Plan 4.2, 5): sie erzeugen später nur **Vorschläge** über dieselben Operationen.

## 10. Offene Punkte für das Spec-Review

1. **Textchirurgie oder Überlagerungsdatei?** Hier gewählt: Textchirurgie mit Selbstprüfung (hält die Policy in einer Datei, die man liest). Alternative: eine zweite Datei `gateway.managed.toml`, die das Gateway zusätzlich lädt (einfacher zu schreiben, aber zwei Dateien für eine Sicherheitsgrenze und ein neues Lade-Verhalten im Kern). Das Review soll entscheiden.
2. **Protokoll außerhalb der Session-Ketten** (Abschnitt 6) statt Eintrag in die Session-Dateien: reicht die Verbindung über `policy_sha256`?
3. **`add_server` nur aus `scan`-Funden:** zu streng für Server, die in keiner Client-Config stehen? Ein späterer, ausdrücklich bestätigter freier Befehl wäre ein eigener Schalter (`--manage-allow-free-command`) und eine eigene Spec.
4. **Standard `click`** (Entscheidung des Auftraggebers) gegen die Empfehlung `terminal`: das Review soll die Wirkung für den Fall „Agent mit Browser“ ausdrücklich bewerten und gegebenenfalls Zusatzmaßnahmen vorschlagen (Beispiel: Sperre von `--manage`, solange ein Browser-Werkzeug im selben Benutzerkonto aktiv ist, ist nicht erkennbar und wird deshalb nur dokumentiert).
5. **Lock-Schritt:** soll „Aufnehmen“ Policy-Eintrag und Lock in **einem** Vorschlag bündeln (eine Bestätigung) oder zwei Schritte bleiben (wie `add`: erst Probe, dann Fixieren)? Hier: zwei Schritte.

## Stufen der Umsetzung (aus dem Plan)

| Stufe | Inhalt |
|---|---|
| M2 | Backend: Operationen, Textchirurgie mit Selbstprüfung, Vorschläge, `apply`, Protokoll, `--manage`-Endpunkte; nur Server-Liste, Aufnehmen, Prüfen, `allow_tool`, `add_egress` |
| M3 | Oberfläche: „Server“ und „Ziele“, Dialog, Banner |
| M4 | `set_tool_policy`, Profile-Matrix, `set_approval`, `set_limits`, Clients |
| M5 | Schalter B5/B8/B10 (nachdem diese gemergt sind), Gesundheit |

Voraussetzung vor M2: Kernlogik aus `__main__.py` herauslösen (`onboarding.py`), damit Oberfläche und CLI denselben Code für Probe, Lock und Snippets nutzen (Plan V4).
