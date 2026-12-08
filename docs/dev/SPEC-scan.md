# Spec: `mcpwarden-gate scan` (C1)

Ziel: Client-Konfigurationen lesen (Claude Desktop, Claude Code, Cursor, VS Code), die darin eingetragenen MCP-Server statisch bewerten und melden, was **vor** dem Gateway liegt: ungepinnte Starts, Klartext-Geheimnisse, Shell-Wrapper, unsichere Orte, Server ohne Gateway. Optional eine Start-`gateway.toml` ableiten. Zusammenspiel: `scan` (was ist installiert und riskant?) → `derive`/`export` → `review`/`lock` → `test`/`probe`.

## 0. Grenzen dieser Stufe (Entscheidungen)
- **Nur statisch.** `scan` startet nie einen Prozess, öffnet nie eine Netzverbindung, importiert nichts aus den gelesenen Dateien. Es liest nur Dateien.
- **`--run` (dynamische Prüfungen D001 ff.) ist in dieser Stufe nicht umgesetzt.** Das Flag existiert, bricht aber mit Exit 2 und der Meldung `--run is not implemented yet` ab, ohne etwas zu starten. Ein Test sichert, dass nie ein Prozess startet.
- Kein Schreiben außer `--out` und `--suggest-policy` (Abschnitt 5).
- Keine neuen Laufzeit-Abhängigkeiten.

## 1. CLI
`mcpwarden-gate scan [--root DIR] [--home DIR] [--path FILE ...] [--client NAME ...] [--format text|json|sarif] [--out FILE|-] [--fail-on LEVEL] [--policy gateway.toml] [--suggest-policy FILE] [--force] [--run]`

- `--root` (Standard: aktuelles Verzeichnis) ist der Projektstart; `--home` (Standard: `Path.home()`) das Benutzerverzeichnis. Beides, damit Tests keine echte Home-Datei lesen.
- `--path` (wiederholbar): nur diese Dateien lesen, keine automatische Suche. Der Client wird am Dateinamen erraten (siehe 2), sonst `generic`; unlesbare oder fehlende explizite Pfade: Exit 2.
- `--client` (wiederholbar, `claude-desktop|claude-code|cursor|vscode|generic`): Suche auf diese Clients beschränken.
- `--format` Standard `text`. `--out` Standard `-` (stdout). Dateiausgabe atomar, Mode 0600. Ein vorhandenes Ziel nur mit `--force` (sonst Exit 2). Nie überschrieben, auch nicht mit `--force` (Exit 2): jede Config, die gelesen wurde, jeder Pfad der Quellen-Tabelle (gelesen oder nicht), die `--policy`-Datei, ein Symlink als Ziel (realpath- und samefile-Vergleich). Gilt gleich für `--suggest-policy`.
- `--fail-on` (`critical|high|medium|low|info|never`, Standard `high`): Exit 1, wenn mindestens ein Befund diese Stufe oder höher hat. Exit 0 sonst. Exit 2 bei Bedienfehlern, explizit angegebenem, aber unlesbarem Pfad, `--run`, `--suggest-policy` ohne Erlaubnis zum Schreiben.
- Findet die automatische Suche keine Config: Hinweis auf stderr, Exit 0, leerer Bericht (gültiges JSON/SARIF mit null Befunden).

## 2. Quellen (automatische Suche)
Je Quelle: Pfad, Client, Schlüssel der Serverliste. Nur reguläre Dateien; Symlinks werden gelesen, der Befund-Pfad nennt den Linkpfad; Dateien über 1 MB oder tiefer als 64 Ebenen verschachtelt werden nicht gelesen (Befund S001, Stufe **high**, damit der Standard `--fail-on high` anschlägt).

| Client | Pfad | Server-Schlüssel |
|---|---|---|
| claude-desktop | `<home>/Library/Application Support/Claude/claude_desktop_config.json`, `<home>/.config/Claude/claude_desktop_config.json`, `<home>/AppData/Roaming/Claude/claude_desktop_config.json` | `mcpServers` |
| claude-code | `<root>/.mcp.json` und `.mcp.json` in allen Elternverzeichnissen bis zum Dateisystem- oder Home-Wurzel; `<home>/.claude.json` | `mcpServers`; in `.claude.json` zusätzlich `projects.<pfad>.mcpServers` |
| cursor | `<home>/.cursor/mcp.json`, `<root>/.cursor/mcp.json` | `mcpServers` |
| vscode | `<root>/.vscode/mcp.json`, `<home>/Library/Application Support/Code/User/mcp.json`, `<home>/.config/Code/User/mcp.json` | `servers` |

Dateien werden als JSON mit Kommentaren (`//`, `/* */`) und Schlusskommas gelesen (VS Code). Kein anderer Dialekt.

Ein Eintrag ist **stdio** (`command`, optional `args`, `env`) oder **remote** (`url` oder `serverUrl`, optional `headers`, `type`). Weder noch: Befund S002 (Eintrag nicht lesbar). Namen kommen aus fremdem Input: nie als Code, nie ungeescaped, und nur in der Form `[A-Za-z0-9._-]` in `--suggest-policy` (Abschnitt 5).

## 3. Prüfungen (statisch)
Normalisierung vor allen Prüfungen: `command` + `args` zu einer Liste; Windows-Endungen (`.cmd`, `.exe`, `.bat`) und Pfadpräfix für den Programmnamen ignorieren (`C:\x\npx.cmd` = `npx`); `env VAR=wert prog ...` und `sudo`/`doas` werden aufgelöst (Programm dahinter wird geprüft, `sudo`/`doas` selbst meldet P011).

| ID | Stufe | Bedeutung |
|---|---|---|
| **P001** | high | Paket-Starter ohne feste Version: `npx`, `bunx`, `pnpm dlx`, `yarn dlx`, `uvx`, `pipx run`, `uv tool run`, `deno run` mit URL: kein Versionsanteil, `@latest`, `@next`, jeder Tag, der keine exakte Version ist, oder ein Bereich (`^`, `~`, `>=`, `*`, `x`). Exakt: npm/bunx `pkg@1.2.3`, uvx/pipx `pkg==1.2.3` oder `pkg@1.2.3`. `docker`/`podman run IMAGE`: ohne Tag, `:latest` oder nur Tag ohne Digest ist **P001 medium** bei Tag mit Version, **high** ohne Tag oder `latest`; `@sha256:` ist fest. |
| **P002** | medium | Auto-Bestätigung: `npx -y`/`--yes`, `pnpm dlx` ohne Rückfrage, `uvx` ohne Version bleibt P001. Meldet auch bei fester Version (Installationsfragen entfallen). |
| **P003** | high | Klartext-Geheimnis in `env`-Werten, `args` oder `headers`: (a) Schlüsselname passt auf `key|token|secret|password|passwd|pwd|credential|auth|bearer` (case-insensitiv) und der Wert ist kein Platzhalter (leer, `${VAR}`, `$VAR`, `${env:VAR}`, `${input:ID}`, `<...>`, `env:...`); (b) Wertmuster unabhängig vom Namen: `sk-...`(≥20 Zeichen), `ghp_`, `gho_`, `github_pat_`, `xox[baprs]-`, `AKIA[0-9A-Z]{16}`, `AIza...`, JWT (`eyJ...\..*\..*`), `-----BEGIN ... PRIVATE KEY-----`, `://user:pass@` in URLs; (c) `--token=X`, `--api-key X`, `--password X`, `-p X` mit Wert im Folgeargument; (d) `Authorization: Bearer <literal>` in `headers`. **Der Wert erscheint nie in Ausgabe, SARIF, JSON, Log oder `--suggest-policy`.** Befund nennt nur Ort und Schlüsselname, `evidence` ist `value redacted (N chars)`. Kein Hash des Werts (kurze Geheimnisse wären so ableitbar). |
| **P004** | high | Shell-Wrapper: Programm ist `sh`, `bash`, `zsh`, `dash`, `fish`, `cmd`, `powershell`, `pwsh` mit `-c`, `/c`, `/k`, `-Command`, `-EncodedCommand`. Auch `curl ... | sh`-Muster in einem `args`-Element: eigener `evidence`-Hinweis. |
| **P005** | high / info | Remote-Server: `url` mit `http://` und nicht Loopback (`localhost`, `127.0.0.0/8`, `::1`) = **high**. `https://` Remote = **info** („umgeht das stdio-Gateway; HTTP-Upstream erst ab B1“). |
| **P006** | medium | Programm aus unsicherem Ort: relativer Pfad mit `/` (`./x`, `../x`), `/tmp/`, `/var/tmp/`, `/dev/shm/`, `%TEMP%`, `~/Downloads/`, ein Pfad in einem für alle beschreibbaren Verzeichnis (World-writable-Bit, wenn die Datei existiert; **nur Metadaten lesen, nie ausführen**). |
| **P007** | high | `docker`/`podman run` mit `--privileged`, `--network host`/`--net=host`, `-v /:...`, `-v /var/run/docker.sock`, `--pid=host`, `--cap-add=ALL`/`SYS_ADMIN`, Montage von `$HOME` oder `~`. |
| **P008** | info | Server läuft nicht über `mcpwarden-gate` (Programm ist weder `mcpwarden-gate` noch `python -m mcpwarden_gate`): „nicht durch das Gateway geschützt“. Je Server genau eine Zeile, nie für Server, die bereits `mcpwarden-gate run` aufrufen. |
| **P009** | medium | Nur mit `--policy`: Server der Client-Config kommt in der Policy nicht vor (Vergleich über den normalisierten Start, nicht über den Namen). |
| **P010** | medium | Nur mit `--policy`: Server steht in der Policy, aber kein Tool davon ist in irgendeinem Profil erlaubt („außerhalb jedes Profils“). |
| **P011** | high | Erhöhte Rechte: Start über `sudo` oder `doas`. |
| **S001** | **high** (Ausnahme: „Liste unter fremdem Schlüssel“, medium) | Config unlesbar, zu groß, zu tief verschachtelt, kein JSON, Serverliste kein Objekt, Analysebudget oder Limit überschritten: der Befund hält fest, dass dieser Pfad **nicht (vollständig) geprüft** wurde; nie still überspringen. Stufe high, weil „ungeprüft“ sonst mit Exit 0 endet. |
| **S002** | medium | Serverintrag weder stdio noch remote oder von falschem Typ (z. B. `args` kein Array). Der Eintrag wird nicht bewertet, aber gemeldet. |

Ein Eintrag kann mehrere Befunde haben. Derselbe Server in mehreren Configs gibt je Config eigene Befunde. Stufen: `critical > high > medium > low > info`; `critical` ist in dieser Stufe unbelegt (reserviert).

Prüfungen sind **konservativ**: lieber ein Befund zu viel mit klarem Text als ein stiller Fehlschlag, aber jede Regel nennt in `evidence` die auslösende Stelle (ohne Geheimniswert).

## 4. Ausgabe
**Text** (Standard): gruppiert nach Config-Pfad (mit `~` für Home), je Server die Befunde `ID  stufe  Text`, am Ende eine Zusammenfassung (Zähler je Stufe, Anzahl Configs und Server, Anzahl ungeprüfter Pfade). Alle Strings aus Fremd-Input werden gegen Terminal-Injection geschützt: Steuer-, Format- und Bidi-Zeichen als `\uXXXX` (Kleinbuchstaben-Hex), Länge je Wert höchstens 200 Zeichen, gekürzt mit „…“.

**JSON** (`--format json`):
```
{"scan_version": 1,
 "configs": [{"path", "client", "status": "ok|unreadable|invalid|too_large|too_deep", "servers": N}],
 "servers": [{"config", "client", "name", "kind": "stdio|remote", "command": [..maskiert..], "url": "..." }],
 "findings": [{"id", "severity", "config", "client", "server", "title", "detail", "evidence"}],
 "summary": {"critical":N,"high":N,"medium":N,"low":N,"info":N,"configs":N,"servers":N,"unchecked":N}}
```
`command`/`url`/`headers` sind **maskiert**: ein als Geheimnis erkannter Teil wird zu `***`. Schlüssel sortiert, Findings sortiert nach (config, server, id, evidence). **Deterministisch:** gleiche Dateien, gleiche Optionen → bitgleiche Ausgabe; kein Zeitstempel, kein Zufall.

**SARIF 2.1.0** (`--format sarif`): ein `run`, `tool.driver.name = "mcpwarden-gate"`, `rules` je vorkommender ID mit `shortDescription`, `defaultConfiguration.level` (`critical`/`high` → `error`, `medium` → `warning`, `low`/`info` → `note`); `results` mit `ruleId`, `level`, `message.text`, `locations[0].physicalLocation.artifactLocation.uri` (Pfad relativ zu `--root`, wenn darunter, sonst absolut mit `file://`; ohne `~`) und `logicalLocations` für den Servernamen. Keine Geheimniswerte.

## 5. `--suggest-policy FILE`
Schreibt eine Start-`gateway.toml` aus allen stdio-Servern der gefundenen Configs (remote-Server werden als Kommentar „remote, not supported until B1“ aufgeführt, nicht als Server):
- `[gateway]`: `owner = ""`, `egress_allow = []`, `lockfile = "mcp.lock.json"`, `audit_log = "audit/"` (Verzeichnismodus), `initial_labels = ["D"]`.
- Je Server `[servers.<name>]` mit `command = [...]` (Programm + Args, unverändert bis auf Geheimnisse, siehe unten) und `trust = "third_party"`; **keine** Tools (die kennt `scan` nicht: die liefert `review`/`derive`); ein Profil `[profiles.default]` mit `allow = []` (deny by default) und einem Kommentar, wie man es füllt.
- **Geheimnisse und `env`:** `env`-Werte werden nie kopiert; die Namen stehen in einem Kommentar „env: NAME1, NAME2 (set from the environment at run time, never check in)“. Ein als Geheimnis erkanntes Argument wird im `command` durch den Platzhalter `__SET_AT_RUNTIME__` ersetzt, mit Kommentar; der Platzhalter ist absichtlich ungültig, damit niemand unbemerkt mit ihm startet.
- **Namen:** auf `[A-Za-z0-9_-]` abgebildet (alles andere → `_`), Kollisionen mit Suffix `_2`, `_3` ... Server mit demselben normalisierten Start in mehreren Configs werden **einmal** geführt.
- Erzeugte Datei wird mit `Policy.load` ohne Fehler wieder gelesen (Round-Trip-Test); der Header sagt „Generated by `mcpwarden-gate scan`. Incomplete: no tools, no profile with rights. Next: `review`/`derive`.“ (die Kommentare der Datei sind Englisch)
- Schreibt atomar mit Mode 0600; verweigert (Exit 2), wenn das Ziel existiert (außer `--force`), ein Symlink ist oder eine gelesene Config ist. Mit `--force` überschreibt es nur eine Datei, die keine gelesene Config ist.
- Enthält `{python}` o. ä. Platzhalter in fremden Argumenten: die geschweiften Klammern werden belassen; Dokument in „Grenzen“: das Gateway ersetzt `{python}`.

## 6. Eigenschaften
- **Read-only und hermetisch:** keine Prozesse, keine Netzverbindungen, kein Import fremder Dateien; Test mit gepatchtem `subprocess`/`socket`/`os.exec*`.
- **Robust gegen feindliche Configs:** riesige Dateien, tiefe Verschachtelung, `NaN`/`Infinity`, doppelte Schlüssel, Nicht-UTF-8, BOM, Surrogate, Steuer- und Bidi-Zeichen in Namen/Argumenten, Zyklen durch Symlinks, FIFO/Device als Config (nie öffnen, S001) → nie ein Traceback, nie ein Hängenbleiben.
- **Begrenzung:** höchstens 2.000 Server je Config und 20.000 Befunde insgesamt; darüber ein Befund S001 „abgeschnitten“ mit Zählern.
- **Geheimnisse:** nirgends im Klartext (Ausgabe, Fehlermeldungen, Tracebacks, SARIF, `--suggest-policy`). Auch kein Fragment (kein Präfix, keine Länge außer bei `evidence`).
- **Deterministisch** wie oben.

## 7. Abnahme
1. Alle bisherigen Tests laufen (367 + 8 xpassed).
2. Je Prüf-ID P001–P011, S001, S002 mindestens ein positiver und ein negativer Fall (Fixture-Configs unter `tests/fixtures/scan/`).
3. Geheimnis-Test: jede Ausgabeform (text, json, sarif, suggest-policy, Fehlermeldungen) mit einer Config voller Geheimnisse; eine Suche nach den Werten (auch Teilstrings ≥ 4 Zeichen) findet nichts.
4. Terminal-Injection-Test: Namen/Args mit ESC-Sequenzen und Bidi → in der Textausgabe nur als `\uXXXX`.
5. Hermetik-Test (kein Prozess, kein Socket) und `--run` startet nichts.
6. Determinismus: zweimal scannen → bitgleich, in allen drei Formaten.
7. Round-Trip: `--suggest-policy` → `Policy.load` ok; Server-`command` gleich dem Original (außer Geheimnis-Platzhalter).
8. SARIF validiert gegen das Mindestschema (Schlüssel, Typen); `--fail-on` und Exit-Codes wie oben.

## 8. Entscheidungen (Builder)
Unklarheiten der Spec, wie sie in `src/mcpwarden_gate/scan.py` und `__main__.py` umgesetzt sind. Der Reviewer kann jede einzelne widersprechen.

**CLI**
1. `--client` mit `--path`: genau ein `--client` setzt den Client für alle `--path`-Dateien (statt Raten am Dateinamen); mehrere oder keine: Raten. Ohne `--path` beschränkt `--client` die Suche; `generic` hat keine Suchpfade.
2. Ein fehlendes oder unlesbares `--path` (nicht vorhanden, kein reguläres File, kein Zugriff) ist Exit 2 ohne Bericht. Zu groß, zu tief, kein JSON bleiben S001 (Exit nach `--fail-on`).
3. Meldungen über erfolgreich geschriebene Dateien (`--out`, `--suggest-policy`) gehen nach stderr, damit stdout bei `--out -` reines JSON/SARIF bleibt. Ohne gefundene Config in der automatischen Suche: Hinweis „no client configuration found“ auf stderr.
4. `--fail-on` zählt auch S001 (high; ungeprüft heißt nicht „in Ordnung“) und S002 (medium); ungeprüfte Pfade haben keinen eigenen Exit-Code, nur `summary.unchecked`.
5. (Review: ersetzt, siehe 9.9.) `--out` und `--suggest-policy` überschreiben eine vorhandene Datei nur mit `--force`; eine Client-Config, ein Pfad der Quellen-Tabelle, die `--policy`-Datei, ein Symlink oder `--out` gleich `--suggest-policy` werden nie überschrieben. Wird ein Ziel abgelehnt, wird weder Bericht noch Policy geschrieben.
6. `--policy` aktiviert P009/P010 nur, wenn es angegeben wurde; ein nicht ladbare Policy ist Exit 2.

**Lesen**
7. `NaN`/`Infinity`/`-Infinity` werden als `null` gelesen (die Config bleibt prüfbar), rohe Steuerzeichen in Strings werden toleriert. Ein offener Block-Kommentar ist `invalid`.
8. Doppelte Schlüssel: in Serverlisten (`mcpServers` mit zwei gleichen Namen) wird jedes Vorkommen als eigener Server bewertet; in einem Eintrag werden die Lesart „letzter gewinnt“ und, wenn sie sich unterscheidet, „erster gewinnt“ bewertet (Befunde dedupliziert, ein Eintrag in `servers`). In `env`/`headers` zählen alle Vorkommen.
9. Symlink auf eine Datei: gelesen, Pfad = Linkpfad. Defekter Link oder Zyklus: S001 `unreadable`. Nicht vorhandene Pfade der automatischen Suche: still übersprungen (kein Befund).
10. `.claude.json`: alle `projects.<pfad>.mcpServers` werden gelesen, der Projektpfad steht im `detail` der Befunde. Auch `claude-code`- und `generic`-Dateien werden so gelesen. Ein Serverlisten-Schlüssel mit falschem Typ ist S001 und setzt den Status `invalid`; die anderen Listen derselben Datei werden trotzdem bewertet.
11. Zählung: `configs[].servers` und `summary.servers` zählen bewertete Einträge (S002-Einträge nicht, die stehen nur als Befund da); das Limit von 2.000 gilt je Config für alle Listen zusammen.

**Prüfungen**
12. `command` muss ein String sein, `args` ein Array von Strings (Zahlen werden als Text gelesen), `env`/`headers` Objekte mit String- oder Zahlenwerten; sonst S002. Ein Eintrag mit `command` und `url` wird als stdio geführt, bekommt aber auch die URL-Prüfungen. Unbekanntes URL-Schema (nicht `http`, `https`, `ws`, `wss`): S002.
13. P005: `ws://` wie `http://`, `wss://` wie `https://`. `http://` an Loopback gibt **keinen** Befund (wörtliche Lesart der Spec), auch kein P008, weil P008 ein Programm voraussetzt.
14. P002: `npx`/`npm exec` mit `-y`/`--yes`; `pnpm dlx` immer (es gibt dort keine Rückfrage). `bunx`, `uvx`, `yarn dlx` nie.
15. P003 zusätzlich zur Spec: Abfrageparameter einer URL, deren Name auf das Namensmuster passt und deren Wert kein Platzhalter ist (`?api_key=…`); Argumente der Form `NAME=wert` (`-e API_KEY=…`, `env TOKEN=… prog`); Platzhalter auch `${{ … }}` und `%VAR%`. Flaggen, deren Name auf `file|path|dir|name|id|url|uri|type|mode|format|endpoint|host` endet (`--key-file`), zählen nicht als Geheimnis-Flagge. `-p WERT` gilt nur, wenn das Programm kein `docker/podman/npx/npm/pnpm/yarn/bunx/bun/uvx/uv/pipx` ist und der Wert kein Port ist. Evidence nennt den Schlüssel- oder Flaggennamen oder den Argumentindex, nie den Wert.
16. P003-Werteformen: `sk-` mit mindestens 20 Zeichen insgesamt (am Wortanfang), `ghp_|gho_|ghu_|ghs_|ghr_` und `github_pat_` ab 8 Zeichen dahinter, `xox[baprs]-` ab 8, `AKIA`+16, `AIza` ab 16 dahinter, JWT als drei Teile, PEM-Block, `://user:pass@` (nicht bei Platzhalter als Passwort).
17. P004: Kurzformen wie `-lc` zählen für sh-Shells; PowerShell-Abkürzungen (`-c`, `-co`, `-enc`) zählen. Das Muster „Download | Shell“ löst P004 in jedem Argument aus, auch wenn das Programm keine Shell ist (eigener Evidence-Text).
18. P006: zusätzlich zu den Pfaden der Spec gelten `/private/tmp/`, `/private/var/tmp/` und jeder Pfad mit einer Komponente `Downloads`. Für Interpreter (`node`, `python`, `bash`, …) wird auch das erste Pfad-Argument auf diese Orte und World-writable geprüft, aber nicht auf „relativ“ (sonst meldet jedes `node ./dist/index.js`). World-writable wird für Datei und Ordner geprüft (nur `stat`).
19. P007: nur Optionen vor dem Image werden bewertet. Der Mount-Quellpfad `$HOME`/`~` gilt auch, wenn er genau dem Wert von `--home` entspricht.
20. P001 für Container: „Tag mit Version“ ist jeder Tag außer `latest` (medium); Digest jeden Algorithmus (`@sha256:`). `uvx pkg@latest` ist P001; lokale Pfade (`./x`, `file:`) und Git-URLs mit voller Commit-ID gelten als fest bzw. nicht anwendbar.
21. P009 wird für Remote-Server und für Server, die bereits über `mcpwarden-gate` laufen, nicht gemeldet. Der Platzhalter `__SET_AT_RUNTIME__` einer Policy passt auf jedes Argument (so gibt `scan` → `--suggest-policy` → `scan --policy` kein P009).
22. P010 wird an dem Server der Client-Config gemeldet, dessen Start zu einem Policy-Server passt, der in keinem Profil vorkommt (Profilwerte als `server.tool`, exakt). Policy-Server ohne Gegenstück in den Configs bleiben ohne Befund (kein Ort).
23. P008: auch `sudo`/`env`-Wrapper werden aufgelöst; `python -m mcpwarden_gate` und `mcpwarden-gate` sind ausgenommen. Remote-Server und Einträge ohne Programm bekommen kein P008.

**Ausgabe**
24. Alle Strings aus Fremd-Input werden schon beim Erzeugen escaped und gekürzt (nicht nur im Text-Format); JSON und SARIF enthalten also ebenfalls `\uXXXX` als Text. Pfade der Configs werden nur escaped, nicht gekürzt.
25. JSON: `servers[].command` ist immer eine Liste (leer bei Remote), `url` ein String oder `null`; es gibt kein `headers`-Feld. `findings[].server` ist `""` für Befunde der Config selbst (S001) und für das globale „truncated“-S001 ist auch `config` `""`. Pfade stehen absolut (ohne `~`), nur das Text-Format kürzt das Home zu `~`.
26. SARIF: `defaultConfiguration.level` je Regel aus einer festen Tabelle (P005 error, P001 error, …), `level` je Ergebnis aus dem tatsächlichen Befund; Ergebnisse ohne Config (globales S001) haben kein `locations`.
27. `--suggest-policy`: Kommentare stehen über dem jeweiligen Server; Zeichenketten im TOML werden mit `\uXXXX` für alle nicht druckbaren Zeichen geschrieben (der Rückweg über `Policy.load` ergibt exakt das Original); lone Surrogates werden zu U+FFFD. Vor dem Schreiben wird das Ergebnis mit `tomllib` gelesen, ein Fehler dort ist Exit 2 ohne Datei. Die Datei hat keinen `[controls]`-Block (Standardwerte).


## 9. Entscheidungen (Review)
Ergebnis des Reviews der Stufe „scan“ (Befunde 1 bis 15). Jede Entscheidung hat einen Test in `tests/test_scan_review.py`; neue Grenzen stehen in `docs/scan-limits.md`.

1. **Laufzeit (Befund 1).** Keine Regel läuft quadratisch. `protect_argv` führt „Zielwort schon gesehen“ inkrementell. Die Muster `curl ... | sh` und „Query-Geheimnis“ sind durch lineare Zerlegung ersetzt (Aufteilung an `|`, Parsen von URL und Query mit Zeichenoperationen, kein Rückwärtssuchen). Strings über **4096 Zeichen** laufen nie als Ganzes durch ein Muster: sie werden in überlappenden Fenstern geprüft, nur gekürzt angezeigt (oder ganz `***`, wenn ein Treffer da war) und in einer vorgeschlagenen Policy durch den Platzhalter ersetzt. Pro Datei höchstens **100.000** Argumente, Variablen und Header; darüber S001 high „analysis budget“, Status `too_large`, die restlichen Server bleiben ungeprüft. Die Zeitgrenze der Tests ist 3 s bei Dateien bis 1 MB.
2. **Geheimnisse (Befund 2).** Alle Fremdstrings (Servername, `env`- und Header-Schlüssel, Flaggennamen, `command`-Zeile, URLs, Evidence) laufen vor jeder Ausgabe durch **dieselbe** Maskierung (`fsafe` = `protect_free` + `esc`). Sie ersetzt: Userinfo einer URL bis zum **letzten** `@` vor dem Host (auch ohne Passwort, auch mit `/ # ? Leerzeichen` im Passwort; `git@` und Userinfo bei ssh-Schemata ohne Passwort bleiben), Pfadsegmente mit Tokenform (ab 20 Zeichen aus `[A-Za-z0-9_-]` mit Ziffer und Buchstabe, keine UUID), Query- und Fragment-Parameter mit Geheimnisnamen (zusätzlich `code`), `Name: Wert` und `Name=Wert` in beliebigem Text (`Authorization: Bearer x`, `Password=x;`, `AccountKey=x`, `--env=API_KEY=x`, `-H "X-Api-Key: x"`), `-pGEHEIMNIS`, `--flag:wert`, die Wertformen `sk_live_`/`sk_test_`, `glpat-`, `npm_`, `hf_` und den Slack-Webhook-Pfad. Ein `command` mit Leerraum, das nicht wie ein Pfad beginnt, ist eine Befehlszeile und wird per Whitespace-Zerlegung (shlex) geprüft; ein Pfad mit Leerzeichen bleibt ein Programm, ein ` -x` darin trennt die Argumente ab. Evidence nennt einen Flaggen- oder Schlüsselnamen nur, wenn er ein sauberer Bezeichner ist und selbst kein Geheimnismuster, sonst „name“. Für `--suggest-policy` gilt zusätzlich: verdächtige Teile werden durch `__SET_AT_RUNTIME__` ersetzt, und ein Argument, das wie ein bloßes Token aussieht (ab 24 Zeichen aus `[A-Za-z0-9_+=-]`, ohne `/`, mit Ziffer und Buchstabe, gemischte Schreibung oder ab 32 Zeichen), wird ganz ersetzt. Die JSON-Ausgabe zeigt solche bloßen Tokens weiterhin (Grenze).
3. **Namenserkennung (Befunde 2 und 9).** Namen werden in Wörter zerlegt (an `_`, `-`, Punkt, Ziffern, camelCase). Geheimniswörter: `key`, `token`, `secret`, `password`, `passwd`, `pwd`, `pass`, `passphrase`, `pw`, `pat`, `credential(s)`, `cred(s)`, `auth`, `bearer`, `cookie`, `session`, `jwt`, `sig`, `signature`, `salt`, `apikey`, `authorization` (nur in URLs zusätzlich `code`); zusammengeschriebene Formen mit `token`, `secret`, `password`, `apikey` am Ende (`accesstoken`) zählen. Keine Treffer: Namen, deren **letztes** Wort `file`, `path`, `dir`, `name`, `id`, `url`, `uri`, `type`, `mode`, `format`, `endpoint`, `host`, `sock`, `limit`, `stdin`, `enabled`, `disabled`, `port`, `count`, `size`, `ttl`, `timeout` ... ist (bei Flaggen auch `header`), oder die ein Mengenwort enthalten (`max`, `min`, `limit`, `count`, `num`, `ttl` ...). `MAX_TOKENS`, `TOKENIZERS_PARALLELISM`, `--keyboard`, `?monkey=`, `GIT_AUTHOR_NAME`, `SSH_AUTH_SOCK`, `OAUTH_CLIENT_ID`, `KEYCLOAK_URL`, `--token-limit`, `--api-key-header` sind damit frei (`AUTH_HEADER` als `env`-Schlüssel bleibt ein Treffer: der Wert ist der Header). Werte, die offensichtlich harmlos sind (`true`, `false`, `none`, `default`, `0`, `1`, ein Pfad mit mindestens zwei Komponenten oder Dateiendung), werden bei namensbasierten Treffern nicht gemeldet (`GOOGLE_APPLICATION_CREDENTIALS=/pfad`); zusätzliche Platzhalter: `{{VAR}}`, `$(...)`, `op://...`, `keychain:...`, `__SET_AT_RUNTIME__`. `-p WERT` hinter dem Zielwort eines **Interpreters** (python, node, ruby, bash, java ...) zählt nur, wenn der Wert wie ein Geheimnis aussieht (ab 8 Zeichen mit Ziffer und Buchstabe oder gemischter Schreibung); damit bleibt `node server.js -p SECRET` ein Treffer, `python -m server -p myproj` keiner. (Der Reviewer wollte `-p` nach dem Zielwort bei Interpretern ganz ausnehmen; das widerspricht dem bestehenden Test `test_p003_args_positive[-p]`, deshalb die Wertprüfung.)
4. **S001 high und Serverlisten (Befund 3, verbindlich).** S001 für `too_large`, `too_deep`, `invalid`, `unreadable` (und Limit, Budget, abgeschnitten) hat Stufe **high**. Liegt in einer Datei keine Liste unter dem Schlüssel des Clients, wohl aber ein Objekt unter dem Schlüssel eines anderen (`servers` statt `mcpServers` oder umgekehrt), gibt es S001 **medium** „server list not found under X, found under Y“ und den Status `invalid`; die Server dort werden **nicht** bewertet (so verlangt es der bestehende Test `test_search_wrong_server_key_ignored`). Ein Lauf mit `--fail-on medium` schlägt dann an, der Standard nicht. Ohne jeden Listenschlüssel (`{}`, nur Einstellungen): kein Befund, Status `ok`, 0 Server.
5. **Docker/Podman (Befunde 4, 11).** Unbekannte `--option` ohne `=`: folgt ein Zahlen-, Größen- oder Dauerwert (`100`, `512m`, `30s`, `-500`) oder ein `-`-Token, ist es Wert bzw. Schalter; folgt ein anderes Wort, ist die Lage **unklar**: das Wort gilt als Wert (das Image ist das nächste Wort; gibt es keines, ist es das Wort selbst), und die Optionen **hinter** dem Image werden zusätzlich für P007 ausgewertet. P007 geht so nie verloren; der Preis ist ein möglicher Fehlalarm bei einem Container-Argument, das wie `--privileged` aussieht, nur in der unklaren Lage. Bekannte Optionen mit Wert: die Docker- und Podman-Liste im Code. Kurzoptionen gebündelt (`-iv/:/h`, `-itv /:/h`). `--mount` per `csv`. Quellpfade werden normalisiert (`//`, `/./`, `/usr/..`). P007 meldet zusätzlich: `--ipc|--uts|--userns|--cgroupns=host`, `--cap-add` `SYS_MODULE`, `SYS_PTRACE`, `DAC_READ_SEARCH`, `NET_ADMIN` (neben `ALL`, `SYS_ADMIN`), Mounts genau von `/`, `/etc`, `/root`, `/Users`, `/home`, `/proc`, `/sys`, `/dev`, `/var` und das Home-Verzeichnis `/Users/<x>`, `/home/<x>` (unabhängig von `--home`; Unterordner wie `/Users/x/projekt` und `/etc/ssl` bleiben frei). Der Docker-Socket zählt nur, wenn der Quellpfad auf `docker.sock` (auch `podman.sock`) **endet**.
6. **P005 (Befund 5).** Die URL wird nach WHATWG-Regeln gelesen (führende Steuerzeichen und Leerraum, Tab/CR/LF entfernt, ein Backslash wird `/` bei http, https, ws, wss). Loopback gilt nur, wenn **beide** Lesarten (Python und WHATWG) Loopback sind; sonst P005 high.
7. **Wrapper (Befund 6).** Aufgelöst werden `sudo`, `doas`, `pkexec`, `gsudo` (Optionen mit Wert, gebündelte Kurzoptionen, `--option=wert`, `--`), `su -c`, `runas` (alle sechs melden P011), und ohne eigenes Finding `env` (mit `-S`/`--split-string` per shlex, `-P`, `-C`, `-u`), `nice`, `nohup`, `timeout`, `time`, `exec`, `command` (nicht bei `-v`/`-V`), `stdbuf`, `setsid`, `xargs`, `ionice`; höchstens 64 Stufen. Das Programm dahinter wird voll bewertet.
8. **P008/P009 (Befund 7).** Gateway ist nur `mcpwarden-gate run ...` oder `python -m mcpwarden_gate run ...` (nach Interpreteroptionen ohne Wert wie `-u`, `-B`). `mcpwarden-gate --version`, `python evil.py -m mcpwarden_gate`, `python -m mcpwarden_gate review` sind es nicht. Der Platzhalter `__SET_AT_RUNTIME__` passt nur auf der Seite der Policy; schreibt ihn eine Client-Config selbst, passt er auf nichts.
9. **`--out` (Befund 8).** Siehe Abschnitt 1: `--force` für jedes vorhandene Ziel; Quellen-Tabelle und `--policy`-Datei sind immer geschützt, auch mit `--force`.
10. **Fehlalarme in P004 (Befund 9).** Die Shell-Option zählt nur vor dem ersten Operanden (`bash start.sh -c cfg` meldet nichts); Optionen mit Wert (`-o pipefail`, `-O`, `--rcfile`) werden übersprungen; bei `cmd` genügt `/c` vor dem ersten Operanden; bei PowerShell werden Optionen mit Wert (`-ExecutionPolicy Bypass`) übersprungen und `-File` beendet die Suche.
11. **P006 (Befund 10).** Pfade werden normalisiert (`//tmp`, `/usr/../tmp`, `/./tmp`), dazu `/var/folders/*/*/T/` und Windows-Temp (`C:\Temp`, `...\AppData\Local\Temp`, `%LOCALAPPDATA%\Temp`). Für alle Interpreter und Starter (auch `npx`, `uvx`, `pipx`, `uv`, `pnpm`, `yarn`, `npm`, `java`, `dotnet`) wird das **erste Argument ohne `-`** auf diese Orte geprüft (nicht auf „relativ“); ist es ein Wort ohne Pfad (`python -m server /tmp/x`), ist das das Ziel und es gibt nichts.
12. **P001 (Befund 12).** Eine Git-Revision gilt nur mit voller Commit-ID (40 oder 64 Hex-Zeichen). Bei `deno run` zählt eine Version nur im **Pfad** der URL, nicht in Query, Fragment oder Userinfo. Alle Versionsmuster arbeiten mit `re.ASCII` (arabisch-indische Ziffern sind keine Version).
13. **BrokenPipe (Befund 13).** Schließt der Leser die Pipe, beendet `scan` still mit Exit 2 (stdout danach auf `/dev/null`), ohne Traceback.
14. **Terminal-Escape (Befund 14).** Ein echter Backslash im Fremdtext wird als doppelter Backslash ausgegeben, damit ein wörtliches `\u001b` von einem escapten ESC unterscheidbar ist. Variation Selectors und Enclosing Marks stehen immer als `\uXXXX`, kombinierende Zeichen ohne sichtbares Basiszeichen ebenso.
15. **SARIF (Befund 15).** `physicalLocation.region = {"startLine": 1}` in jedem Ergebnis mit Ort. **Entscheidung 13 (Builder) bleibt:** `http://localhost` ohne Befund, als Grenze dokumentiert.

## Umbenennung (mcpgate → mcpwarden-gate)
P008/P009 erkennen das Gateway unter dem neuen Namen (`mcpwarden-gate run`, `python -m mcpwarden_gate run`) und zusätzlich unter dem alten (`mcpgate run`, `python -m mcpgate run`), weil bestehende Nutzer-Configs den alten Namen tragen können. Alles andere (Interpreteroptionen, Unterbefehl `run` Pflicht) gilt für beide Namen gleich.
