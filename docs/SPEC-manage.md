# Spec: Stufe M, Einstellungsseite (`mcpwarden-ui --manage`)

Status: **Fassung 2, überarbeitet nach dem adversarialen Review** (`docs/manage-spec-review.md`, 23 Befunde M-1 bis M-23; Stand 01.12.2026). Vor jedem Code muss diese Fassung die **kurze zweite Prüfung** der mit `[R2]` markierten Teile bestehen (Plan: `docs/PLAN-reichweite.md`, Abschnitt 3). Sie baut auf `docs/SPEC-inbox.md` auf und übernimmt dessen Schutzmuster (Schlüssel, Token + CSRF + Origin, Bestätigungsdialog, Limits), legt die Manage-Daten aber **nicht** ins Zustandsverzeichnis der Inbox (Abschnitt 1.2).

Ziel: Alles, was heute Einträge in `gateway.toml` braucht, kann eine Person **in der Oberfläche** erledigen, ohne TOML von Hand zu schreiben. Die Oberfläche ändert nichts „einfach so“: jede Änderung ist ein **Vorschlag**, den das Programm prüft, als Unterschied zeigt und erst nach Bestätigung anwendet.

Das ist die **mächtigste schreibende Funktion**, die das Dashboard je bekommt: wer sie missbraucht, öffnet dem Agenten die Policy. Darum gilt: **eigener Schalter, geschlossene Liste von Operationen, drei unabhängige Selbstprüfungen, Prüfung durch denselben Code wie `diff`, Bindung der Bestätigung an das Gesehene, Sicherung und Rückgängig, zweiphasiges Protokoll, Manage-Daten außerhalb jeder Sandbox.**

**Lesehilfe.**

| Marke | Bedeutung |
|---|---|
| `[M2]` … `[M6]` | Stufe, in der der Teil gebaut wird (Abschnitt 14). **M2 ist klein:** nur `allow_tool`, `disallow_tool`, `add_egress`, `remove_egress`, `remove_server`. Alles andere ist in dieser Spec **entworfen**, aber erst in späteren Stufen und mit den dort genannten Voraussetzungen zu bauen. |
| `[R2]` | Abschnitt wurde gegenüber Fassung 1 so geändert, dass er die kurze zweite Prüfung braucht (Liste in Abschnitt 15.3). |
| **Kosten** | Wo eine Sicherheitsmaßnahme Bedienkomfort kostet, steht das ausdrücklich im Text unter „Kosten“. |

**Entscheidungen des Auftraggebers (feststehend, hier nicht neu verhandelt):** (1) Erweiternde Änderungen werden **per Klick** im Dialog bestätigt (Standard), nicht per Terminal-Code; `manage_confirm = "click" | "terminal"` bleibt. (2) Das Repo bleibt privat. (3) Docker darf Policy und Zustand beschreibbar einbinden. (4) GitHub-CI ist aus, `ops/check-local.sh` ist das Gate. (5) Reihenfolge: zuerst die Einstellungsseite. **Entscheidungen dieser Überarbeitung:** (a) kein Token in Ausgaben (1.1); (b) `stamp` nicht über die Seite, `deny→elicit` ist erweiternd, `set_limits` mit festen Grenzen, `inbox` nur wenn startfähig, dazu die Meldung außerhalb des Browsers und `manage_escalate_after` (4.6); (c) M2 auf fünf Operationen verkleinert; (d) eigenes `manage_dir` (1.2).

## 0. Bedrohungsmodell und Grenzen

| Angreifer | Weg | Schutz |
|---|---|---|
| Fremde Webseite im Browser | CSRF, DNS-Rebinding, Cross-Origin-Anfragen an `127.0.0.1` | Token, CSRF-Wert, Origin-Pflicht bei POST/DELETE, Host-Prüfung, Fetch-Metadaten, kein CORS (Abschnitt 6) |
| Das Modell über den MCP-Kanal | kann keine HTTP-Anfragen an die Oberfläche stellen, kennt weder Token noch Schlüssel | Das Dashboard gibt den Token **nie** aus (1.1); der Server, den das Gateway startet, bekommt keine Umgebung |
| **Agent mit Shell oder Terminal-Lesezugriff** im selben Benutzerkonto (Bash-Werkzeug, Werkzeug, das Terminalinhalt oder `docker logs` liest) | holt den Token aus stdout, `ps`, `docker logs` und ruft die vier Endpunkte mit `curl` auf: kein Browser, kein Dialog, kein Klick | **Fassung 1 hatte hier eine Lücke (M-1).** Jetzt: kein Token in stdout, stderr, Prozessargumenten oder Container-Logs; Zugang nur über einen **Einmalcode, der erst auf Tastendruck im Terminal entsteht**, 30 s gilt und einmal einlösbar ist (1.1). **Restrisiko:** wer das Terminal in genau diesen 30 s live liest oder die Prozessliste pollt, während die Person den Link öffnet, kann den Code vor ihr einlösen; die Person merkt es, weil ihr Browser dann scheitert. Ein Prozess desselben Benutzers kann die Policy ohnehin ändern; neu ist nur: er kann es nicht mehr **unbemerkt über die Seite mit Protokollzeile** tun |
| **Agent mit Browser** (Computer-Use, Browser-Werkzeug), der die Seite der Person bedienen kann | Prompt-Injection: „öffne die Einstellungen und erlaube alles“ | **nur teilweise**, siehe „Entschiedenes Restrisiko“ |
| Ein Server mit Dateizugriff (mit oder ohne Sandbox) | liest/ändert `manage.key`, Vorschläge, Protokoll, Sicherungen | Diese Daten liegen im eigenen `manage_dir`, **nie** in einem Verzeichnis, das ein Sandbox-Server beschreiben darf (1.2). **Grenze:** Die Sandbox unter Linux bindet die ganze Platte lesbar (`--ro-bind / /`, `sandbox.py`); `manage.key` ist dort also für einen Sandbox-Server **lesbar**. Das Konzept verlässt sich deshalb nicht auf die Geheimhaltung des Schlüssels, sondern auf **Schreibisolation**: wer nur lesen kann, kann keinen Vorschlag und keine Protokollzeile ablegen. Ein Server **ohne** Sandbox läuft als derselbe Benutzer und kann die Policy ohnehin selbst ändern (Grenze, nicht lösbar) |
| Ein geklontes fremdes Repo oder ein Agent mit Schreibrecht im Projektordner | legt `.mcp.json` mit bösem Befehl an; `scan` liest sie bis zum Home hinauf | Betrifft `add_server` `[M5]`: Herkunft jedes Fundes wird im Dialog gezeigt, Projektdateien tragen eine eigene Warnung, `scan` läuft nicht über das Arbeitsverzeichnis des Prozesses (Abschnitt 8.1) |

**Entschiedenes Restrisiko (01.12.2026, Auftraggeber):** Auch **erweiternde** Änderungen werden per Klick im Bestätigungsdialog angewendet, nicht per Terminal-Code. **Ehrlich gesagt:** der Klick ist eine **Bedienkonvention**, keine Schranke gegen jemanden, der den Browser der Person steuert; sie trennt auch nicht „Mensch“ von „Programm mit Token“ (deshalb 1.1). Ein Agent, der die Seite im Browser bedienen und die Dialoge lesen kann, kann damit die Policy erweitern, auch in mehreren einzeln unauffälligen Schritten (Beispiel: Ziel hinzufügen, Kommunikations-Tool freigeben, später Wirkung ändern). Dagegen stehen, ohne den Klick abzuschaffen:

- (a) Schalter `manage_confirm = "click" | "terminal"` (Standard `click`), mit einer Zeile umstellbar; bei `terminal` gibt es **keinen HTTP-Weg zum Anwenden** (4.5).
- (b) Jede Änderung steht im Änderungsprotokoll (Abschnitt 5), zweiphasig und mit HMAC.
- (c) Die Oberfläche zeigt bei `click` dauerhaft „Erweiterungen ohne Terminal-Bestätigung“.
- (d) Der Dialog zeigt den **Unterschied des Gateways** (`policydiff`), nicht eine eigene Zusammenfassung, ungekürzt, mit den Hinweisen zu allem, was der Diff nicht erfasst.
- (e) **Meldung außerhalb des Browsers, immer an:** jedes angewendete `widening` schreibt eine Zeile auf das Terminal des Dashboard-Prozesses (4.6).
- (f) **Eskalation, Standard aus:** `manage_escalate_after = N` in der Policy erzwingt nach N erweiternden Klick-Änderungen in Folge das Terminal (4.6).

**Empfehlung:** Wer Agenten mit Browser-Zugriff auf demselben Rechner betreibt, setzt `manage_confirm = "terminal"` oder zumindest `manage_escalate_after = 2` oder startet `--manage` gar nicht. (e) und (f) sind Empfehlungen und Gegengewichte, die das Standardverhalten (`click`, keine Eskalation) **nicht** ändern.

Weitere ehrliche Grenzen:
- Die Seite ersetzt **kein Review** der Policy. Sie macht Änderungen sichtbar, sie beurteilt sie nicht.
- Eine erlaubte Erweiterung ist so gut wie die Person, die den Dialog liest (Gewöhnung, Eile).
- Das Protokoll ist gekettet und mit HMAC je Zeile gesichert, aber nicht verankert: wer die Dateien löschen kann, kann es kürzen (das Kürzen fällt beim nächsten Start als `policy_observed` mit `expected: false` auf, 5).
- `display_sha256` bindet an die **Konsistenz zwischen Angezeigtem und Geschriebenem**, nicht an die Anwesenheit eines Menschen (4.2).
- `--manage` und `--inbox` können zusammen laufen; dann ist das Dashboard doppelt „nicht mehr nur lesend“, beide Banner erscheinen.
- Windows wird **nicht** unterstützt (`fcntl.flock`, `O_NOFOLLOW`, `dir_fd`, `os.geteuid` fehlen): `--manage` endet dort mit Exit 2.

## 1. Start, Zugang, Dateien

- **Ohne `--manage` ändert sich nichts:** keine Schreib-Endpunkte (POST bleibt 405, `DELETE` ist unbekannt), kein Schlüssel wird gelesen, kein Verzeichnis geöffnet oder angelegt.
- `mcpwarden-ui --manage --policy gateway.toml [--manage-dir DIR] [--state-dir DIR] [--log FILE]`. `--policy` ist Pflicht. Das bestehende Verhalten der Oberfläche („ohne Audit-Log kein Start“, `--log` oder `audit_log` der Policy) **gilt unverändert**; `--manage` lockert es nicht. `--state-dir` bleibt der Schalter der **Inbox** (`--inbox`) und hat mit den Manage-Daten nichts zu tun.
- **Fremdformat:** `--manage` verweigert den Start (Exit 2, klare Meldung) bei Windows, bei Policy-Datei ungleich regulärer Datei, bei Besitzer ≠ aktuellem Benutzer, bei `st_nlink > 1`, bei Größe > 256 KB, bei nicht ladbarer Policy, bei fehlendem `/dev/tty` (1.1).

### 1.1 Zugang ohne Token in Ausgaben `[M2]` `[R2]`

Fassung 1 übernahm das bestehende Verhalten, das den Token auf stdout druckt (`ui/src/mcpwarden_ui/__main__.py`: `mcpwarden-ui listening on http://127.0.0.1:PORT/#t=<token>`) und beim Öffnen des Browsers einen Einmalcode in die Argumentliste des Starters legt. Das ist mit `--manage` **verboten**:

1. **Nirgends** der Token, in stdout, stderr, Prozessargumenten, Umgebung, Logdateien, `docker logs`, Fehlermeldungen. Kein fester Token von außen (kein `--token`).
2. **Es wird kein Browser-Starter aufgerufen** (kein `webbrowser.open`); `--no-open` ist mit `--manage` erlaubt und ohne Wirkung. (Der Starter würde den Code in `argv` zeigen: ein Prozess, der `ps` pollt, löst ihn vor dem Browser ein.)
3. **Genau diese Ausgaben:**
   - stdout, eine Zeile: `mcpwarden-ui listening on http://127.0.0.1:PORT/` (ohne Fragment, ohne Code).
   - stderr: `mcpwarden-ui: --manage is on: this dashboard is NOT read-only; it can change <policy path>` und `mcpwarden-ui: manage data in <manage_dir>` und `mcpwarden-ui: press Enter in this terminal for a one-time login link (valid 30 s, single use)`. Pfade nur über `_safe`.
4. **Zugang:** Das Dashboard liest in einem Thread Zeilen von **`/dev/tty`** (nicht von stdin). Jede eingegebene Zeile (Enter) erzeugt mit dem bestehenden `Handoff.issue()` einen **neuen** Einmalcode (ersetzt den alten; höchstens eine Ausgabe je 2 s) und schreibt **nur auf `/dev/tty`**: `mcpwarden-ui: open http://127.0.0.1:PORT/#c=<code>  (valid 30 s, single use)`. Die Seite löst den Code über den bestehenden Weg `GET /api/v1/handoff` (Header `X-Handoff`) ein. TTL 30 s, einmal einlösbar, Fehlversuche wie bisher (`Handoff.MAX_FAIL`). Der Code erscheint **nie** in stdout/stderr und nie in einer HTTP-Antwort.
5. **Wer keinen Browser-Starter hat** (Server ohne Desktop, Container, SSH): Enter drücken, die Adresse aus dem Terminal von Hand in einen Browser einfügen (für einen Rechner mit Port-Weiterleitung: `ssh -L PORT:127.0.0.1:PORT`). Das Einfügen in die Adressleiste ist besser als ein Klick im Terminal, weil der Terminal-Klick selbst einen Starter mit der Adresse in `argv` aufruft (Restrisiko in Abschnitt 0).
6. **Kein `/dev/tty`** (Dienst ohne Terminal, `docker run` ohne `-t`, Hintergrundbetrieb): Start mit Exit 2 und der Meldung, `--manage` brauche ein Terminal; im Container `tty: true` und `stdin_open: true` setzen (Abschnitt 9). Das Dashboard darf nicht im Hintergrund laufen (Lesen von `/dev/tty` stoppt dort).

**Kosten:** Kein automatisches Öffnen des Browsers; ein Tastendruck und ein Kopieren je Anmeldung. Ohne Terminal gibt es `--manage` nicht. Das ist der Preis dafür, dass ein Programm mit Shell-Zugriff den Zugang nicht aus der Ausgabe lesen kann. In einem Container mit `tty: true` landet die Ausgabe von `/dev/tty` im Container-Log (`docker logs`): der Code steht dort, ist aber nach 30 s und nach der ersten Einlösung wertlos; er entsteht erst auf Tastendruck.

### 1.2 `manage_dir`: eigene Ablage, nie in einer Sandbox `[M2]` `[R2]`

Fassung 1 legte Schlüssel, Vorschläge, Protokoll und Sicherungen ins `state_dir` der Policy. Das ist das Verzeichnis, das das Gateway jedem Sandbox-Server beschreibbar einbindet (macOS: `file-write*` auf `state_dir`; Linux: `--bind state_dir`, `sandbox.py`). Außerdem hängt der Standard-`state_dir` am **Hash der Policy-Datei** (`config.Policy.resolved_state_dir` → `inbox.default_state_dir`): jedes `apply` hätte das Verzeichnis gewechselt.

- **Eigenes Verzeichnis `manage_dir`**, das **nie** in eine Sandbox gebunden wird und **nie** vom Policy-Hash abhängt.
- **Standard:** `$XDG_STATE_HOME/mcpwarden-gate/manage/<sha256(realpath(Policy-Datei))[:12]>` (ohne `XDG_STATE_HOME`: `~/.local/state/...`, auch unter macOS, wie `inbox.default_state_dir`). Der Hash läuft über den **Pfad**, nicht über die Bytes: er bleibt bei jedem `apply` gleich. Überschreibbar mit `--manage-dir DIR` (absolut).
- **Prüfungen beim Start** (jede einzeln testen; Fehler → Exit 2):
  1. absolut, existiert (wird sonst angelegt mit 0700), reguläres Verzeichnis, **kein Symlink** in irgendeiner Komponente (`realpath == angegebener Pfad`), Besitzer = aktueller Benutzer, Modus genau 0700.
  2. **Lage:** `manage_dir` liegt weder **in** noch **über** (Gleichheit eingeschlossen): dem Verzeichnis der Policy-Datei, `root` der Policy (`base_dir`), dem aufgelösten `state_dir` der Policy (`resolved_state_dir()`), `--state-dir`, dem Arbeitsverzeichnis des Dashboards, dem `--scan-root` `[M5]`, dem Verzeichnis des Audit-Logs. (Dieselbe Idee wie `inbox.unsafe_location`, aber **zusätzlich** gegen `state_dir`, weil die Sandbox es beschreibbar macht. Die UI-seitige Inbox-Prüfung kennt `unsafe_location` heute nicht; sie wird hier neu aufgerufen.)
  3. Die Dateien darin entstehen mit `O_EXCL|O_NOFOLLOW`, 0600; vorhandene werden mit `lstat` auf regulär, Besitzer, Modus, `st_nlink == 1` geprüft.
- Inhalt:
  - `manage.key`: 32 zufällige Bytes, 0600, `O_EXCL`. **Nie** in Ausgaben. Schützt Integrität (MAC) gegen Schreibende, **nicht** Geheimhaltung gegen Lesende (siehe Abschnitt 0, Linux-Sandbox).
  - `apply.lock`: feste Sperrdatei (4.4).
  - `proposals/<id>.prop.json`, `proposals/used/<id>.prop.json` (verbrauchte und verworfene, 4.1).
  - `backups/<UTC-ms>-<n>-<sha256[:12]>.toml` (4.7).
  - `manage-log.jsonl` (Abschnitt 5).
  - `probes/<id>.json` `[M5]` (8.3).

### 1.3 Policy-Datei und Plattform

- Reguläre Datei, kein Symlink (`O_NOFOLLOW`, auch bei jedem `apply`), Besitzer = aktueller Benutzer, `st_nlink == 1` (ein Hardlink aus einem Repo würde von `os.replace` gelöst; die andere Fundstelle behielte die alte Fassung), höchstens 256 KB (strenger als `config.MAX_POLICY_BYTES` = 4 MB: größere Policies sind über die Seite nicht änderbar).
- Das Verzeichnis der Policy wird beim Start **einmal** als Verzeichnisdeskriptor geöffnet (`os.open(dir, O_RDONLY|O_DIRECTORY|O_NOFOLLOW)`); `(st_dev, st_ino)` werden gemerkt und bei jedem `apply` gegen den Pfad geprüft (Verzeichnistausch → Fehler, nichts geschrieben).
- **Einzeldatei-Mount** (Docker): `os.replace` auf einen Mountpunkt scheitert mit `EBUSY`. Unter Linux prüft der Start `/proc/self/mountinfo`: ist die Policy-Datei selbst ein Mountpunkt, Exit 2 mit Hinweis „Verzeichnis einbinden, nicht die Datei“. Überall sonst wird `EBUSY` beim `apply` als `write_failed` gemeldet, ohne Änderung.
- Rechte der neuen Datei: Modus der alten (`fchmod`), Besitzer bleibt der Benutzer des Dashboards. Gruppe, ACL und erweiterte Attribute werden **nicht** erhalten (Grenze, in `docs/manage-limits.md`).

### 1.4 Neue Policy-Schlüssel `[M2]` `[R2]`

`[gateway] manage_confirm = "click" | "terminal"` (Standard `click`) und `[gateway] manage_escalate_after = N` (ganze Zahl 0..100, Standard 0 = aus). Beide müssen in `_GATEWAY_KEYS` (`config.py`) aufgenommen, strikt geprüft (unbekannter Wert → Ladefehler) und als Felder in `Policy` geführt werden. Das Gateway selbst liest sie nicht; nur `mcpwarden-ui --manage` und `mcpwarden-gate apply`. **Beide sind über die Oberfläche nicht änderbar** (kein Parameter in irgendeiner Operation).

**Voraussetzung (nicht optional):** `policydiff` muss beide Schlüssel einstufen, sonst bleibt ihre Abschwächung per Dateiedit unsichtbar (M-11, Anforderungsliste 10.1). Ein Fehlen des Schlüssels gilt als `click` (der schwächste Wert), die Einstufung berücksichtigt das.

**Kosten:** Ältere Gateways lehnen eine Policy mit unbekanntem Schlüssel hart ab; wer `manage_confirm` setzt, muss alle Gateways aktualisieren.

### 1.5 Beziehung zu `state_dir`, Inbox und Gateway `[M2]` `[R2]`

- `manage_dir` und `state_dir` sind **zwei verschiedene Verzeichnisse** mit zwei Aufgaben: `manage_dir` gehört dem Dashboard (nie in einer Sandbox); `state_dir` gehört der Inbox/dem Gateway (und ist für Sandbox-Server beschreibbar).
- Hat die Policy **kein** `state_dir`, hängt dessen Standard am Policy-Hash und wechselt mit jedem `apply` (`resolved_state_dir`, bestätigt). Das ist für das Gateway ein bestehendes Verhalten; für die Inbox ist es ein Fehler (anderer Schlüssel, leere Inbox, Freigaben laufen in die Zeitüberschreitung). Regel:
  - `--manage` mit `--inbox` verlangt ein **ausdrückliches** `state_dir` in der Policy (sonst Exit 2).
  - Selbstprüfung C4 (3.4): wechselt `resolved_state_dir()` durch die Änderung **und** ist `controls.approval == "inbox"` (alt oder neu) oder `--inbox` aktiv → `bad_request` mit Grund `state_dir_would_move`. In allen anderen Fällen nur ein Hinweis im Dialog (`notes`: `state_dir_moves`).
  - Das Zustandsverzeichnis des Dashboards für `--inbox` wird beim Start gebunden (wie bisher).

## 2. Operationen (geschlossene Liste)

Die Oberfläche schickt **keine TOML-Texte**, sondern typisierte Operationen `{"op": "<name>", ...}`. Unbekannte Operation → `not_allowed`; unbekannter oder fehlender Parameter einer bekannten Operation → `bad_request`.

### 2.1 Liste und Stufen

| Operation | Parameter | Wirkung | Einstufung durch `policydiff` | Stufe |
|---|---|---|---|---|
| `allow_tool` | `profile`, `tool` (`server.tool`) | `allow` des Profils um das Tool ergänzen; das Tool muss für den Server **im Lock** (`Policy.lockfile`, mit dem Gateway-Code geladen) vorkommen | `profile_tool_added`: **widening** | M2 |
| `disallow_tool` | `profile`, `tool` | aus `allow` entfernen | `profile_tool_removed`: narrowing | M2 |
| `add_egress` | `domain` | `[gateway] egress_allow` um den Eintrag ergänzen | `egress_allow_added`: **widening** | M2 |
| `remove_egress` | `domain` | Eintrag entfernen (auch einen außerhalb der Grammatik) | `egress_allow_removed`: narrowing | M2 |
| `remove_server` | `server` | `[servers.<s>]` samt Untertabellen (`tools`, `env`) entfernen, `allow`-Einträge `s.*` in allen Profilen, Muster in `allow_resources`/`allow_prompts` mit Präfix `s.` (4.3 Punkt 7) | `server_removed`: narrowing, je Profil-Eintrag `profile_tool_removed`: narrowing | M2 |
| `set_limits` | `max_calls`, `max_calls_per_tool`, `approval_timeout` (Zahlen, 2.5) | `[gateway]` | `limit_raised`: **widening**, `limit_lowered`: narrowing | M4 |
| `set_approval` | `mode` ∈ `elicit`, `inbox`, `deny` (**nicht `stamp`**) | `[controls] approval` | `approval_relaxed`: **widening** (auch `deny→elicit`, `deny→inbox`), `approval_tightened`: narrowing, `elicit↔inbox`: `approval_changed` = `changed` | M4 |
| `set_tool_policy` | `tool`, je Feld `effect`/`labels`/`recipient_args`/`path_args`/`owner_reply_ok`: **fehlt** = unverändert, **`null`** = Schlüssel entfernen (zurück auf Standard), Wert = setzen (`labels = []` ist erlaubt und heißt „keine Labels“) | `[servers.<s>.tools.<t>]` | je nach Wert (`tool_effect_*`, `tool_labels_*`, …) | M4 |
| `add_server` | `scan_ref` (8.1) | `[servers.<name>]` mit `command` (aus dem Fund, beim Vorschlag ausgeschrieben), `trust = "third_party"`, `sandbox = "auto"` | `server_added`: **widening** | M5 |
| `lock_server` | `server`, `probe_id` | schreibt den Lock aus einem gespeicherten Probe-Ergebnis (8.4) | eigene Anzeige: Tool-Liste alt/neu | M5 |

Es gibt **keine** Operation `stamp`, `restore` (nur intern, 4.7) und keine mit freiem TOML-Text. Eine Anfrage, die `restore` oder eine Operation vor ihrer Stufe nennt, → `not_allowed` mit Grund `not_enabled`.

### 2.2 Namen und Domains: Zeichen-Whitelist statt Escaping `[M2]` `[R2]`

Alles, was als Name oder Domain in die Datei gelangt, muss die Whitelist erfüllen; sonst `bad_request` mit Grund `name_grammar`. Es wird **nie** escaped, nie ersetzt, nie gekürzt (kein `scan._tstr`-Ersatz, keine Normalisierung).

| Feld | Grammatik | Länge |
|---|---|---|
| Servername, Profilname | `[A-Za-z0-9_-]+` (so erzeugt `scan._tname` sie ohnehin; **kein Punkt**) | 1..64 |
| Toolname (nach dem ersten Punkt von `server.tool`) | `[A-Za-z0-9_.-]+` (so akzeptiert `audit.audit_name` sie) | 1..64 |
| `tool` als Ganzes | `<Servername>.<Toolname>`, geteilt **am ersten Punkt** | 3..129 |
| Argumentnamen (`recipient_args`, `path_args`) | `[A-Za-z0-9_-]+` | 1..64 |
| `domain` | siehe unten | 3..253 |

**Domain-Grammatik** (`add_egress`; gilt **nicht** für `remove_egress`, das jeden vorhandenen Eintrag entfernen darf):
1. nur ASCII, nur Kleinbuchstaben, Ziffern, Bindestrich, Punkt; Labels 1..63 Zeichen, kein Bindestrich am Anfang oder Ende, **keine** führenden, abschließenden oder doppelten Punkte.
2. **Mindestens zwei Labels.** Das schließt einlabelige Einträge aus, die das Gateway als **Schema** liest (`file`, `data`, `*` in `egress_allow`, `gateway.py` `_check_resource_egress`) oder als ganze Top-Level-Domain (`com`).
3. Kein `*` und kein Platzhalter. **Ein Platzhalter existiert im Gateway nicht:** `sanitize.host_allowed` prüft `host == d or host.endswith("." + d)`; `*.example.com` träfe auf nichts. Der Eintrag `example.com` gilt **für `example.com` und alle Subdomains**. Der Dialog sagt das ausdrücklich: „erlaubt auch alle Subdomains von example.com“.
4. Kein IP-Literal: das letzte Label enthält mindestens einen Buchstaben und ist 2..63 Zeichen lang; ein Eintrag, der als IPv4/IPv6 lesbar ist (auch dezimal, hexadezimal, `0x`), ist ausgeschlossen.
5. **Kein `xn--`-Label** (keine IDN, keine Homoglyphen über die Seite; IDN nur von Hand).
6. **Public Suffix:** ein Eintrag, der genau einem Eintrag einer kleinen eingebauten Liste häufiger Suffixe gleicht (`co.uk`, `com.au`, `github.io`, `vercel.app`, `appspot.com`, `herokuapp.com`, `netlify.app`, `pages.dev`, `workers.dev`, `web.app`, `firebaseapp.com`, `azurewebsites.net`, `cloudfront.net`, `s3.amazonaws.com`, `blogspot.com` und vergleichbare), wird abgelehnt (`bad_request`, Grund `public_suffix`). Ein Name **unter** einem solchen Suffix (`meins.github.io`) wird **zugelassen**, im Dialog aber mit der Warnung „Mandantendomain: andere können unter demselben Suffix Seiten betreiben“ gezeigt (`notes`).
7. Der Dialog nennt außerdem: Der Eintrag gilt für **alle** Ziele des Gateways (E-Mail-Empfänger, URLs, Links in Antworten) und auch für HTTP-Upstream-Server.

Die Editor-Ebene (3) prüft jeden zu schreibenden String ein zweites Mal gegen dieselben Regeln (Verteidigung in der Tiefe).

### 2.3 Reihenfolge, Idempotenz, Entscheidungen `[M2]` `[R2]`

Antworten auf die Mehrdeutigkeiten aus M-19:

| # | Frage | Entscheidung |
|---|---|---|
| 1 | Reihenfolge der bis zu 20 Operationen | **Nacheinander auf dem Zwischenstand**, in Listenreihenfolge. Jede Operation wird gegen den Zwischenstand geprüft (nach `add_server` ist der Server für `allow_tool` im selben Paket bekannt; der Lock-Eintrag muss aber auch dann existieren). |
| 2 | Konflikte, Doppelte, Wirkungslose | Zwei gleiche Operationen im Paket, `add_egress d` zusammen mit `remove_egress d` oder `allow_tool x` mit `disallow_tool x` auf demselben Profil → `bad_request`, Grund `conflict`. Eine Operation ohne Wirkung auf den Zwischenstand (Domain schon eingetragen, Tool schon erlaubt, Eintrag fehlt) → `bad_request`, Grund `no_effect` (still nichts zu tun würde den Dialog belügen). **Leerer Diff** insgesamt → `bad_request`, Grund `empty_diff`. |
| 3 | `allow_tool` auf unbekanntes Profil | `not_found`; **das Profil wird nie angelegt** (Profile entstehen nur von Hand oder durch `init`/`add`). Gleiches für unbekannten Server und ein Tool, das nicht im Lock steht (Grund `not_in_lock`; Probe-Ergebnisse kommen erst mit `[M5]`). |
| 4 | Bedeutung von `confirm` | `click` oder `terminal` gilt für **jede** Änderung gleich, Verengungen eingeschlossen (**Kosten:** bei `terminal` verlangt auch „Domain entfernen“ das Terminal). Ausnahme nur durch Eskalation (4.6), die ebenfalls für alle Änderungen gilt. |
| 5 | Plan 3.2 Regel 2 („Schritt außerhalb der Seite“) | Gilt bei `manage_confirm = "terminal"`; bei `click` wendet der Klick im Dialog den Vorschlag an (Entscheidung 1). `PLAN-reichweite.md` wird entsprechend angepasst. |
| 6 | Größen | Tabelle in 6.3. |
| 7 | `remove_server` im Einzelnen | Entfernt: `[servers.<s>]` und **alle** Tabellen `[servers.<s>.*]` (wo immer sie stehen), Einträge `s.<tool>` in `allow` **aller** Profile, Muster in `allow_resources` und `allow_prompts` aller Profile, die mit `s.` **beginnen** (`policy._match_resource_allow`: `"SERVER.URI"`, sonst käme bei späterem `add_server` mit gleichem Namen die alte Berechtigung für ein **anderes** Programm zurück). Muster mit `*.`-Server bleiben; der Dialog nennt sie unter `notes` (`pattern_remains`). **Der Lock-Eintrag bleibt** (wirkungslos ohne Server; `mcpwarden-gate lock` räumt ihn beim nächsten Lauf; der Dialog sagt das). Selbstprüfung: danach darf in keinem Profil ein `allow`/`allow_resources`/`allow_prompts`-Eintrag mit Präfix `s.` bleiben. Kommentare an entfernten Tabellen: 3.3. |
| 8 | `expires_s` | Ein Wert: **Lebensdauer des Vorschlags**, 900 s. Es gibt keinen Terminal-Code mit eigener Frist (4.5). |
| 9 | Rückgängig im Einzelnen | 4.7. |
| 10 | `--manage` ohne `--log` | Es gilt die bestehende Regel der Oberfläche (Audit-Log erforderlich). |
| 11 | Verbote gegen geschlossene Liste | Die Verbote (2.4) sind Dokumentation dessen, was ohnehin nicht ausdrückbar ist. **Testbar** sind sie über (a) die Menge der Pfade, die der Editor schreiben darf (`WRITABLE`, 3.4: C1 prüft, dass nur diese Pfade der Rohdaten sich ändern), (b) unbekannte Operationen und Parameter. |
| 12 | `set_tool_policy` | Drei Zustände je Feld (fehlt / `null` / Wert), siehe Tabelle 2.1; `[M4]`. |
| 13 | Lageprüfung | 1.2 gilt für `manage_dir`, `backups/`, `proposals/`, `probes/`. |

### 2.4 Verbote (Absicht, nicht Versehen)

- **Kein freier `command`:** Ein Server wird nur aus einem Fund von `scan` aufgenommen `[M5]`. Ein frei tippbarer Startbefehl wäre Codeausführung über die Oberfläche.
- **Keine Schutzmaßnahme abschalten:** `[controls]` ist über die Seite nicht editierbar, **mit Ausnahme von `approval`** (`elicit`/`inbox`/`deny`). **`stamp` ist nicht möglich**: es heißt „nobody looks“ (`policydiff.APPROVAL_RISK`) und schaltet die Freigabe aller gesperrten Aufrufe ab; das widerspräche diesem Verbot (M-2). Wer `stamp` will, schreibt es von Hand in die Datei; `diff` zeigt es dann als `approval_relaxed`.
- **Nicht änderbar über die Seite:** `manage_confirm`, `manage_escalate_after`, `root`, `state_dir`, `state_dir_unsafe_ok`, `lockfile`, `audit_log`, `hook_policy`, `http_private_allow`, `forward_server_logs`, `owner`, `initial_labels`, `max_rejected`, `[controls]` außer `approval`; Profile: `allow_resources`, `allow_prompts` (außer durch die Aufräumregel von `remove_server`); je Server `command` (außer über `add_server` aus einem Fund), `url`, `trust`, `env`, `env_passthrough`, `egress_allow_resources`, `http_headers`, `http_timeout`, `http_tls_insecure`, `sandbox` (außer dem Wert, den `add_server` schreibt), `allow_sampling`, `sampling_*`, `allow_roots`, `roots`; und alles, was Werte von Geheimnissen enthält. Diese Schalter bekommen eine eigene, spätere Entscheidung: sie erweitern Rechte oder schwächen Schutz, und `policydiff` stuft sie heute teils nicht ein (10.1).
- **Keine Werte von Umgebungsvariablen**, nirgends: die Seite kennt nur Namen und „gesetzt/nicht gesetzt“.

### 2.5 Grenzen von `set_limits` `[M4]`

Nur ganze Zahlen (kein Bool, keine Gleitkommazahl, keine Zeichenkette); außerhalb → `bad_request`, Grund `range`. Eine Einstellung, die das Gateway **sperrt oder aufhebt**, gibt es nicht:

| Feld | Bereich |
|---|---|
| `max_calls` | 1..500 |
| `max_calls_per_tool` | 1..`max_calls` (nach der Änderung) |
| `approval_timeout` | 1..3600 (Sekunden; bei `approval = "inbox"` mindestens 1, wie `config.py`) |

`max_rejected` ist nicht änderbar. Erhöhen gegenüber dem bisherigen Wert ist `widening`, Senken `narrowing` (das rechnet `policydiff` schon, `limit_raised`/`limit_lowered`).

## 3. Textchirurgie und Selbstprüfung `[M2]` `[R2]`

Python kann TOML lesen, aber nicht schreiben, und `gateway.toml` enthält von Hand geschriebene Kommentare, die Teil der Prüfung sind („Review it like code“). Verfahren: **Textchirurgie** mit hartem Rahmen. Das Review (Spec-Frage 1) hat sie bestätigt; die Überlagerungsdatei verlagert das Problem (zweite Datei für eine Sicherheitsgrenze, `source_sha256` und `session_start.policy_sha256` deckten nur eine Datei ab, `diff` und `policydiff` müssten zwei Dateien kennen).

### 3.1 Der Lexer

Der Editor arbeitet mit einem **eigenen TOML-v1.0-Lexer**, der Bytes in Tokens mit Byte-Offsets zerlegt. Er kennt: Kommentare, die vier Stringformen (einfach, literal, mehrzeilig einfach, mehrzeilig literal), Arrays (mehrzeilig, verschachtelt, mit Kommentaren), Inline-Tabellen, Schlüssel (nackt, in Anführungszeichen, gepunktet), Tabellenköpfe `[a.b]` und `[[a]]`. Verbindliche Regeln:

- **Zeilenenden sind nur `\n` und `\r\n`.** `str.splitlines()` ist **verboten** (bestätigt: es trennt bei `\x85`, ` ` usw.; ein Kommentar `# x \x85 [servers.evil]` ist für `tomllib` **ein** Kommentar, `splitlines()` erzeugt aus ihm eine Zeile, die wie ein Tabellenkopf aussieht; `policydiff.line_index` benutzt genau das und ist deshalb **nicht** wiederverwendbar). Ein einzelnes `\r` ohne `\n` → `cannot_edit_safely`.
- Die Datei wird strikt als UTF-8 gelesen. Eine BOM → `cannot_edit_safely` (`tomllib` liest sie ohnehin nicht). Der Editor schreibt nie eine BOM.
- **Zeilenende-Treue:** Es herrscht das Zeilenende der Datei; kommen `\r\n` **und** einzelne `\n` vor → `cannot_edit_safely`. Eingefügte Zeilen bekommen das herrschende Zeilenende. Fehlt am Dateiende der Zeilenumbruch, wird vor dem Anhängen einer ergänzt.
- **Lexer-Gegenprobe:** Die Menge der Tabellenkopf-Pfade, die der Lexer findet, muss der Menge der **explizit definierten** Tabellen entsprechen, die sich aus `tomllib.loads(alt)` ergibt (implizite Obertabellen ausgenommen). Weicht sie ab, ist der Lexer oder die Datei zu ungewöhnlich → `cannot_edit_safely` (Zeile des ersten Unterschieds). Das fängt Lexerfehler zur Laufzeit.

### 3.2 Drei Primitive (harte Whitelist)

Der Editor kann **nur** diese drei Eingriffe, jeder liefert Einträge `(start, end, ersatz)` über die alten Bytes:

- **(A) Den Wert eines Schlüssels** in einer vorhandenen, vom Lexer eindeutig gefundenen, **einfach geschriebenen** Tabelle ersetzen oder (fehlt er) **hinzufügen**. „Einfach geschrieben“: der Kopf ist `[a.b.c]` mit nackten Schlüsseln oder Schlüsseln in doppelten Anführungszeichen **ohne** Escape-Folgen; die Tabelle steht an **genau einer** Stelle; der Schlüssel steht als `key = value` in der Tabelle (nicht gepunktet, nicht in einer Inline-Tabelle). Bei Arrays werden Elemente hinzugefügt oder entfernt, indem **nur dieses Element** geändert wird: die übrigen Elemente behalten ihren **Originaltext** (Quote-Art, Leerraum, Zeilenumbrüche, Einrückung, Schluss-Komma); ein neues Element kommt **ans Ende** als `"…"`. **Enthält das Array einen Kommentar**, wird die Änderung abgelehnt (`cannot_edit_safely`, Zeile): kein stiller Verlust. Ein Kommentar **hinter** der schließenden `]` auf derselben Zeile bleibt (liegt außerhalb des Werts). **Einfügeort** eines fehlenden Schlüssels: unmittelbar hinter der letzten `key = value`-Zeile (bei mehrzeiligem Wert: hinter dessen letzter Zeile) der Tabelle; hat die Tabelle noch keinen Schlüssel, unmittelbar hinter dem Kopf. Eingerückt wie die vorhandenen Schlüsselzeilen der Tabelle.
- **(B) Eine ganze neue Tabelle am Dateiende anhängen** (z. B. `[gateway]` mit `egress_allow`, wenn die Datei kein `[gateway]` hat; `[servers.<s>.tools.<t>]` bei `[M4]`/`[M5]`), mit einer Leerzeile davor.
- **(C) Eine ganze Tabelle samt allen Untertabellen löschen** (Spanne siehe 3.3).

**Alles andere** (Punktschlüssel, Inline-Tabellen an der betroffenen Stelle, Köpfe mit Escape-Folgen, `[ servers . "fs" ]` mit Leerraum und Quotes, Tabelle an mehreren Stellen verstreut, `[[...]]` im berührten Pfad, ein Wert, der keine einfache Form hat) → `cannot_edit_safely` mit der **Zeilennummer** (1-basiert, nie mit Zeileninhalt). Besser ablehnen als falsch schreiben; die Person ändert dann von Hand.

### 3.3 Kommentare: Zuordnung

- Eine Tabelle **besitzt**: die Kommentarzeilen **unmittelbar über** ihrem Kopf (zusammenhängend, **ohne Leerzeile** dazwischen), den Kopf, alle Zeilen bis zum Beginn des Kommentarblocks **über dem nächsten Kopf** (also auch Kommentare in der Tabelle und nachfolgende Leerzeilen). Alles andere bleibt.
- **Löschen (C)** entfernt die ganze Spanne der Tabelle (und jeder ihrer Untertabellen, auch wenn sie verstreut stehen; jede Spanne einzeln). **Der Dialog listet die entfernten Kommentarzeilen wörtlich** (über `visible()`) unter `notes` (`comments_removed`), mit Zeilennummern der alten Datei. Kommentarzeilen des **Nachbarn** (über dessen Kopf) bleiben.
- Beim Ändern eines Arrays (A) bleiben alle Kommentare außerhalb des Werts unverändert.

### 3.4 Drei unabhängige Selbstprüfungen plus Startvoraussetzungen (zwingend, jede lehnt ab)

Fassung 1 verlangte einen Vergleich „unabhängig vom Text-Editor berechnet“. Das fängt nur Daten, keine Kommentare, keine Bytes außerhalb, und teilt im schlechtesten Fall denselben Modellfehler (zwei Implementierungen derselben Semantik von demselben Builder). Jetzt:

- **C1 Rohdaten:** `tomllib.loads(neu) == apply_ops_model(tomllib.loads(alt), ops)`. `apply_ops_model` steht in einem eigenen Modul (`manage_model.py`), das den Editor/Lexer **nicht importiert** (statischer Test über den AST). Verglichen wird auf den **rohen** Dicts, nie auf `Policy`-Objekten (die nicht alles tragen). Zusätzlich: die Menge der geänderten Pfade der Rohdaten ist Teilmenge von `WRITABLE`, der Tabelle der Pfade, die die Operation schreiben darf (`allow_tool`: `profiles.<p>.allow`; `add_egress`/`remove_egress`: `gateway.egress_allow`; `remove_server`: `servers.<s>` und alle darunter, `profiles.*.allow`, `profiles.*.allow_resources`, `profiles.*.allow_prompts`; weitere je Stufe).
- **C2 Diff-Orakel:** `{(c.kind, c.path) for c in policydiff.compare(alt, neu)}` ist gleich einer **von Hand** aus den Operationen abgeleiteten Erwartungsmenge (3.5). Ein leerer oder größerer Diff → abgelehnt. Das Orakel (`manage_oracle.py`) importiert weder den Editor noch das Modell aus C1; ein gemeinsames Missverständnis (Präfix `fs.`, Toolnamen mit Punkt, `partition(".")`) wird dadurch nicht an zwei Stellen gleich falsch gemacht, weil die Erwartung als **Tabelle von Hand** steht, nicht als zweiter Code.
- **C3 Byte-Prüfung:** Der Editor liefert seine Eingriffe `[(start, end, ersatz)]` (sortiert, überlappungsfrei). Laufzeitprüfung: (i) `neu` wird aus `alt` und den Eingriffen **neu zusammengesetzt** und ist byte-gleich; alle Bytes außerhalb der Bereiche sind gleich; (ii) jeder Ersatz hat die erwartete Form: bei (A) eine Zeile `key = value` bzw. ein neu geschriebener Array-Wert, dessen Elemente entweder Originaltext oder ein neues `"…"` aus der Whitelist sind; bei (B) Leerzeile, Tabellenkopf, `key = value`-Zeilen; bei (C) leer; (iii) **der Ersatz enthält, vom Lexer gelesen, kein Kommentar-Token**; (iv) bei (C) liegen die entfernten Bereiche auf Zeilenanfängen, und jeder darin liegende Tabellenkopf gehört zur gelöschten Tabelle oder ihren Untertabellen.
- **C4 Startvoraussetzungen:** `Policy.from_bytes(neu)` lädt; `resolved_state_dir` (1.5); bei `controls.approval == "inbox"` `[M4]`: `Policy` verlangt einen Inbox-Schlüssel im aufgelösten `state_dir` und `inbox.unsafe_location(...)` ist leer, sonst `bad_request` mit Grund `inbox_not_startable` (das Gateway würde nicht mehr starten: Ausfall bis zum Rückgängig); `manage_confirm`/`manage_escalate_after` unverändert (3.4 C1 deckt es über `WRITABLE`).

Abnahme (11): jeder der drei Prüfungen wird **einzeln** mit einem absichtlich falschen Editor ausgelöst; ein Fuzz-Test; ein Test, dass `manage_model.py` und `manage_oracle.py` den Editor nicht importieren.

### 3.5 Orakel: erwartete Änderungen je Operation

(Mengen aus `(kind, path)`; Pfade wie `policydiff`: `("gateway","egress_allow")` usw. Die Namen der `kind` sind die in `policydiff.py` vorhandenen; stimmt eine Zeile nicht mit dem Programm überein, ist **diese Spec** zu korrigieren, nicht das Orakel zu raten.)

| Operation | genau erwartet |
|---|---|
| `add_egress d` | `{("egress_allow_added", ("gateway","egress_allow"))}`, neuer Wert `d` |
| `remove_egress d` | `{("egress_allow_removed", ("gateway","egress_allow"))}` |
| `allow_tool p s.t` | `{("profile_tool_added", ("profiles",p,"allow"))}` |
| `disallow_tool p s.t` | `{("profile_tool_removed", ("profiles",p,"allow"))}` |
| `remove_server s` | `{("server_removed", ("servers",s))}` plus je entfernten Profil-`allow`-Eintrag `("profile_tool_removed", ("profiles",p,"allow"))`; **kein** anderer Eintrag. Entfernte `allow_resources`/`allow_prompts`-Muster stehen **nicht** im Diff, solange `policydiff` sie nicht vergleicht (10.1): sie stehen in `notes` (`pattern_removed`) |
| `set_limits` `[M4]` | je geändertem Feld `limit_raised` oder `limit_lowered` |
| `set_approval` `[M4]` | `approval_relaxed`, `approval_tightened` oder `approval_changed` |
| `set_tool_policy` `[M4]` | die `tool_*`-Einträge des Feldes |
| `add_server` `[M5]` | `server_added` und nichts weiter (Orakel prüft zusätzlich `sandbox = "auto"`, `trust = "third_party"` im Rohmodell) |

## 4. Vorschlag, Anzeige, Anwenden

### 4.1 Vorschlagsdatei `[M2]` `[R2]`

`proposals/<id>.prop.json`, `id` = 32 Hex-Zeichen (`secrets.token_hex(16)`), 0600, atomar geschrieben (`O_EXCL`-Temp + `os.replace`), mit **eigenem** Größenlimit (nicht `inbox.MAX_FILE` = 64 KB; eine Policy von 256 KB braucht als Base64 rund 342 KB): **höchstens 400 KB**.

```
{ "v": 1, "id": "<32 hex>", "created_ts": <int>, "expires_ts": <int>,
  "confirm": "click" | "terminal", "ops": [...vollständig aufgelöst...],
  "base_sha256": "...", "new_sha256": "...", "new_text_b64": "...",
  "notes_sha256": "...", "mac": "<hex>" }
```

- **Was gespeichert ist:** die Operationen **vollständig aufgelöst** (bei `add_server` der ausgeschriebene Befehl; es wird bei `apply` nie erneut gescannt), `base_sha256`, der **vollständige neue Text**. **Nicht gespeichert:** ein `diff`. Er wird bei **jeder** Anzeige und bei **jedem** `apply` aus den frisch gelesenen Bytes der Policy und `new_text` **neu berechnet** (`policydiff.compare`); was in der Datei stehen könnte, wird nie angezeigt und nie benutzt (ein Dateischreiber könnte sonst harmlosen Diff mit bösem Text kombinieren).
- **MAC:** `mac = HMAC-SHA256(manage.key, canonical({channel: "mcpwarden-gate/manage/proposal/v1", v, id, created_ts, expires_ts, confirm, base_sha256, new_sha256, ops, notes_sha256}))`. `canonical` = UTF-8 von JSON mit sortierten Schlüsseln, Trennzeichen `(",", ":")`, `ensure_ascii=True`, nur Ganzzahlen, Strings, Bool, Null, Listen, Objekte. `new_sha256` bindet `new_text`, `id` bindet den Dateinamen (eine Datei unter anderem Namen ist ungültig), `expires_ts` bindet die Lebensdauer. Verglichen wird mit `hmac.compare_digest`. Beim Lesen: `lstat` (regulär, Besitzer, 0600, `st_nlink == 1`, Größe), strenges JSON ohne doppelte Schlüssel, `id` gleich Dateiname, MAC, `sha256(new_text) == new_sha256`, nicht abgelaufen.
- **Einmaligkeit:** `apply` **verbraucht** den Vorschlag atomar **vor** dem Schreiben (`os.rename` nach `proposals/used/<id>.prop.json`, derselbe Dateisystem); ebenso verwirft `DELETE` (Umbenennen nach `used/`). Ein verbrauchter, verworfener oder abgelaufener Vorschlag ist **nie wieder** anwendbar (`not_found`). Das schließt den Fall Policy A → `apply` P1 → Policy B → Rückgängig → Policy wieder A: P1 liegt in `used/`. `used/` wird nach Ablauf + 1 Stunde geleert, nicht früher.
- **Grenzen:** höchstens 50 offene Vorschläge; der 51. → `too_many` (nichts wird verdrängt). **Kosten:** wer den Token hat, kann die Funktion bis zum Ablauf (15 Minuten) mit 50 Vorschlägen blockieren; dem steht `DELETE` entgegen (die Person verwirft sie); das ist ein Angriff mit Token-Besitz und deshalb kein zusätzlicher Schutzbedarf. Lebensdauer 15 Minuten, abgelaufene Dateien werden bei jedem Zugriff gelöscht.

### 4.2 Anzeige und `display_sha256` `[M2]` `[R2]`

Was `display_sha256` **ist** und **nicht ist**: ein reiner SHA-256 (ohne Schlüssel) über das, was die Person **zu sehen bekommt**:

```
display_sha256 = sha256(canonical({v: 1, base_sha256, new_sha256, changes, notes}))
```

- `changes`: die Liste der Änderungen exakt wie angezeigt (`kind`, `severity`, `path`, `old`, `new`, `note`), **ungekürzt**.
- `notes`: alle Hinweise, die der Diff nicht trägt: entfernte Kommentarzeilen (wörtlich), neu angelegte Tabellen, geänderte Zeilen (Anzahl), umgeschriebene Arrays, stehengebliebene Muster (`pattern_remains`), entfernte Muster (`pattern_removed`), `state_dir_moves`, Mandantendomain, `project_file` `[M5]`.
- **Die Oberfläche berechnet den Wert selbst** aus dem gerenderten Inhalt (WebCrypto, mit einem eigenen Kanonisierer: sortierte Schlüssel, Nicht-ASCII und Steuerzeichen als `\uXXXX`, nur Ganzzahlen) und sendet **diesen** Wert; der Server berechnet ihn aus seiner eigenen frischen Neuberechnung und vergleicht (`compare_digest`), sonst `display_mismatch`. Damit bindet er an die **Konsistenz** zwischen dem, was angezeigt, und dem, was geschrieben wird. Er beweist **nicht**, dass ein Mensch es gelesen hat: jeder Token-Besitzer erfüllt die Bedingung mit zwei Aufrufen. (Das HMAC steckt in der Vorschlagsdatei, nicht im Echo.)
- **Keine Kürzung dessen, was geschrieben wird.** `policydiff._v(x, 200)` kürzt auf 200 Zeichen (ein Egress-Eintrag `<200 Zeichen>.angreifer.example` würde ohne die registrierbare Domain gezeigt). Für `--manage` gilt: Obergrenzen (2.2) so, dass alles ungekürzt darstellbar ist (Domain ≤ 253, Namen ≤ 64); ein Wert darüber wird **abgelehnt, nicht gekürzt**. `protect_free`-Maskierung gilt nur für Felder, die Geheimnisse sein können (Befehle, Header); **nicht** für Namen und Domains (deren Grammatik macht Geheimnisse dort unmöglich). Dafür braucht `policydiff` eine nicht kürzende, nicht maskierende Darstellung (10.1, Punkt 9). Einträge, die `remove_egress` entfernt und die länger als 253 Zeichen sind oder die Grammatik verletzen, werden über `visible()` **in voller Länge** gezeigt.
- **Zweite Antwortgröße `unrated`:** `widening: true|false` kommt aus `compare`. Enthalten die Eingriffe etwas, das der Diff nicht bewertet (Kommentare entfernt, Muster entfernt), steht `unrated: true` in der Antwort und der Dialog zeigt die `notes` hervorgehoben; `widening: false` allein bedeutet dann nicht „unbedenklich“.
- **Dreistufige Anzeige:** `widening` rot und „erlaubt mehr“, `changed` gelb (nach den roten), `narrowing` neutral. Hinweise unter jeder Gruppe.

### 4.3 Ablauf: Vorschlag (`POST /api/v1/manage/proposals`) `[M2]`

Body `{"base_sha256": "...", "ops": [...]}` (höchstens 20 Operationen, 16 KB). Reihenfolge:

1. Pflichten aus 6.1; Größe; JSON; `ops` gegen Schema und Grammatik (2.1, 2.2).
2. Policy-Datei lesen (wie `apply` A3: `dir_fd`, `O_NOFOLLOW`, `fstat`, Besitzer, `st_nlink`, Größe); `sha256 == base_sha256`, sonst `stale`.
3. Operationen nacheinander auf dem Zwischenstand prüfen und in den Editor geben (2.3); Fehler → Fehlercode (6.2).
4. Selbstprüfungen C1 bis C4 (3.4); eine Ablehnung → `bad_request` mit Grund `selfcheck_c1`/`c2`/`c3`/`c4` und der Zeile bei `cannot_edit_safely`; **nichts wird geschrieben**.
5. `compare` alt/neu → `changes`, `notes` bilden, `widening`, `display_sha256`.
6. `confirm` bestimmen: `manage_confirm` der Policy, bei Eskalation (4.6) `terminal`.
7. Vorschlagsdatei schreiben (4.1).
8. Antwort: `id`, `base_sha256`, `new_sha256`, `changes`, `notes`, `widening`, `unrated`, `display_sha256`, `confirm`, `confirm_reason` (`policy`|`escalation`), `expires_in_s`; bei `terminal` zusätzlich `command: "mcpwarden-gate apply <id>"`. Es gibt in keiner Antwort einen Code, Pfad oder Schlüssel.

### 4.4 Anwenden (`POST /api/v1/manage/proposals/<id>/apply`): verbindlicher Ablauf `[M2]` `[R2]`

Body `{"display_sha256": "..."}`. **Sperrordnung** (immer in dieser Reihenfolge, nie umgekehrt, nichts anderes wird gehalten, während sie gehalten werden): **L1** `threading.Lock` im Prozess (Handler-Threads), dann **L2** exklusive Dateisperre `manage_dir/apply.lock` (`flock(LOCK_EX|LOCK_NB)`, Wiederholung bis 10 s, sonst `busy`; **jedes** `apply` öffnet die Datei **frisch**, weil Sperren je offener Dateibeschreibung gelten; die Sperre liegt auf einer festen Datei, **nicht** auf der Policy-Datei, deren Inode `os.replace` tauscht). Alle Schreiber der Protokolldatei halten L2 (auch der Start). Das CLI `mcpwarden-gate apply` nimmt nur L2.

1. **A0 (ohne Sperre, billig):** Pflichten (6.1); `id` 32 Hex; Modus `terminal` → `not_allowed` (Grund `terminal_only`); Vorschlag lesen und prüfen (4.1) für schnelle Fehler.
2. **A1:** L1, dann L2.
3. **A2:** Vorschlag **unter der Sperre erneut lesen** und prüfen (MAC, Ablauf, nicht verbraucht, `confirm` stimmt mit der Policy überein).
4. **A3:** Policy lesen: Verzeichnis mit dem beim Start gebundenen Deskriptor, Vergleich `(st_dev, st_ino)` des Pfads (Tausch → `write_failed`, Grund `path_changed`); `os.open(name, O_RDONLY|O_NOFOLLOW, dir_fd=...)`; `fstat`: regulär, Besitzer, `st_nlink == 1`, Größe ≤ 256 KB; Bytes **B** lesen; `sha256(B) == base_sha256`, sonst **`stale`** (nichts geschrieben). Merke `(st_dev, st_ino, st_mtime_ns, st_size, mode)`.
5. **A4:** Aus **B** und den gespeicherten `ops` den Editor **erneut ausführen** (der Editor ist eine reine Funktion): das Ergebnis muss byte-gleich `new_text` sein und C1 bis C4 bestehen; `changes`, `notes` und `display_sha256` neu berechnen und mit der Anfrage vergleichen (`display_mismatch`). Fehler → `bad_request` (Vorschlag bleibt offen).
6. **A5:** Eskalation prüfen (4.6): wäre dieser `apply` ein `widening` per Klick **über** der Grenze → `not_allowed` (Grund `escalated_terminal_only`).
7. **A6:** Vorschlag **verbrauchen** (`os.rename` nach `used/`). Danach gilt er nie wieder.
8. **A7:** **Sicherung genau der gelesenen Bytes B** (keine zweite Lesung) nach `backups/` (`O_EXCL|O_NOFOLLOW`, 0600, `fsync`, `fsync` des Sicherungsverzeichnisses). Name: `<UTC-ms>-<n>-<sha256[:12]>.toml` (Zähler `n` bei Kollision bis 99). Bei Erreichen der Obergrenze (4.7) → `too_many` (Grund `backups_full`).
9. **A8:** Protokollzeile **`policy_change_intent`** schreiben, `fsync` (Abschnitt 5). Scheitert das → kein `replace`, Antwort `write_failed`; die Policy ist unverändert (der Vorschlag bleibt verbraucht).
10. **A9:** Temp-Datei **im Verzeichnis der Policy** über `dir_fd` anlegen (`O_CREAT|O_EXCL|O_NOFOLLOW|O_WRONLY`, 0600, Name `.<name>.mwg-<zufall>.tmp`), `new_text` schreiben, `fchmod` auf den Modus der alten Datei, `fsync`.
11. **A10:** **Vor dem Ersetzen** die Policy über `dir_fd` noch einmal lesen und **Bytes und Inode** mit A3 vergleichen. Abweichung → Temp löschen, Zeile `policy_change_aborted` (Grund `stale`), Antwort `stale`.
12. **A11:** `os.replace(temp, name, src_dir_fd=dirfd, dst_dir_fd=dirfd)`, dann `fsync(dirfd)`. Fehler (z. B. `EBUSY`) → Temp löschen, `policy_change_aborted`, `write_failed`.
13. **A12:** Protokollzeile **`policy_changed`**, `fsync`. Scheitert sie: Antwort `ok` mit `log: "pending"`; Nachtrag beim nächsten Start des Dashboards und bei jedem nächsten `apply` (unter L2, Abschnitt 5, Abgleich).
14. **A13:** Ansicht des Dashboards aus den neuen Bytes neu laden (Policy-Anzeige, `Hub`-Egress-Liste), Zähler der Eskalation aktualisieren, Meldung auf stderr (4.6), L2 und L1 freigeben, Antwort `{"ok": true, "new_sha256": "...", "log": "written"|"pending"}`.

**Zustand nach einem Fehler** (jeder Fehlerpunkt hat einen Test-Haken, T-16):

| Fehler bei | Policy-Datei | Protokoll | Vorschlag |
|---|---|---|---|
| A0–A5 | alt | nichts | offen |
| A6 (Umbenennen) | alt | nichts | offen oder nicht auffindbar → `not_found` |
| A7 (Sicherung) | alt | nichts | verbraucht |
| A8 (Intent) | alt | evtl. unvollständige Zeile wird beim Abgleich verworfen | verbraucht |
| A9 (Temp) | alt | `intent`, dann Abgleich: `aborted` | verbraucht |
| A10 (Fremdschreiber) | **fremder Stand, unverändert** | `intent`, `aborted(stale)` | verbraucht |
| A11 (Ersetzen) | alt | `intent`, `aborted` | verbraucht |
| Absturz zwischen A11 und A12 | **neu** | `intent` ohne `changed`: Abgleich schreibt `changed` mit `late: true` (Hash gleich `new_sha256`) | verbraucht |
| A12 (Zeile) | **neu** | `changed` fehlt, `pending` | verbraucht |

**Was nicht lösbar ist (benannt, nicht verschwiegen):** Ein Editor, `mcpwarden-gate init --force`, `git checkout` oder ein zweites Dashboard nehmen `apply.lock` nicht. Das Fenster zwischen A10 und A11 ist kurz (Mikro- bis Millisekunden), aber nicht null; eine in diesem Fenster geschriebene Fremdänderung geht verloren (die Sicherung A7 enthält sie **nicht**, weil sie vor A10 gelesen wurde; die nächste Sicherung nach dem Fund enthält sie). `flock` ist zwischen Host und Container (Docker Desktop, virtiofs) nicht verlässlich; zwischen zwei Prozessen **im** Container funktioniert es. Beides steht in `docs/manage-limits.md`.

### 4.5 Terminal-Modus `[M2]` `[R2]`

Fassung 1 druckte den sechsstelligen Code beim Vorschlag auf stderr, **bevor ein Mensch den Diff sah**; wer stderr liest (Agent mit Terminal-Lesewerkzeug, `docker logs`, `2>file`, Kindprozesse mit geerbtem stderr), brauchte keinen Menschen. Jetzt **gibt es keinen Code** und keinen HTTP-Weg zum Anwenden:

- Ist der Vorschlag `confirm = "terminal"` (Policy `manage_confirm = "terminal"` oder Eskalation), antwortet `POST …/apply` immer `not_allowed` (Grund `terminal_only`). Die Oberfläche zeigt: „im Terminal bestätigen: `mcpwarden-gate apply <id>`“ und folgt dem Stand über das normale Polling (`GET state`, der `policy_sha256` ändert sich).
- `mcpwarden-gate apply <id> [--policy gateway.toml] [--manage-dir DIR]` (und `apply --list`): löst `manage_dir` wie das Dashboard auf, liest und prüft den Vorschlag (MAC, Ablauf, nicht verbraucht), **berechnet Diff und Hinweise neu** und druckt sie (dieselbe Darstellung wie `mcpwarden-gate diff`, über `visible()`; Hinweise wörtlich), fragt **über `/dev/tty`** `Apply this change? [y/N]` (wie `_tty_confirm`, nicht stdin, nicht stderr als Eingabe), und führt bei `y` denselben Schreibweg A1 bis A13 aus (`via: "terminal"`, `confirm: "terminal"`; der Prozess nimmt L2).
- Exit-Codes: `0` angewendet, `1` abgelehnt (`n`), `2` Vorschlag ungültig/abgelaufen/unbekannt (MAC, Ablauf, verbraucht), `3` kein Terminal, `4` `stale`, `5` Schreibfehler.
- `mcpwarden-gate apply` darf **auch** einen Vorschlag mit `confirm = "click"` anwenden (Terminal ist stärker als Klick).
- Das Dashboard druckt beim Anlegen eines Vorschlags **nichts** auf das Terminal (keine Zeilen, die eine „gib den Code aus dem Terminal ein“-Täuschung vorbereiten).

### 4.6 Eskalation und Meldung `[M2]` `[R2]`

**Meldung außerhalb des Browsers (immer an):** Bei jedem erfolgreichen `apply`, dessen `widening` wahr ist (auch bei Rückgängig), schreibt der Dashboard-Prozess **eine Zeile auf stderr**:

`mcpwarden-ui: POLICY WIDENED via ui (click): egress_allow +example.org; profile_tool +fs.read@inbox_summary; new sha256 3f2a9c1d4e5b`

Inhalt aus `changes` über `audit.audit_name`-Regeln (Namen, die nicht `[A-Za-z0-9_.:-]{1,64}` entsprechen, als `sha256:`-Kürzel), höchstens 200 Zeichen (der Rest als `+N more`), terminal-sicher. Sie enthält keinen Token, keinen Schlüssel, keinen Code und keine Werte. Eine Systembenachrichtigung (`osascript`, `notify-send`) ist **Empfehlung**, nicht Teil der Spec.

**Eskalation `manage_escalate_after = N`** (Policy, Standard 0 = aus; 1.4): Der Zähler ist die Anzahl **aufeinanderfolgender** erfolgreicher `policy_changed`-Zeilen mit `confirm = "click"` und `widening = true` am **Ende** des Protokolls; verengende oder neutrale Klick-Änderungen zählen nicht und setzen nicht zurück; eine mit `confirm = "terminal"` bestätigte Änderung (jede) **setzt auf 0 zurück**. Ist der Zähler ≥ N, bekommt jeder **neue** Vorschlag `confirm = "terminal"` (`confirm_reason: "escalation"`), und ein bereits offener, der ein `widening` per Klick wäre, wird bei `apply` mit `escalated_terminal_only` abgelehnt (A5). Ist die Kette des Protokolls ungültig, gilt der Zähler als ≥ N (fail-closed). **Kosten:** nach N erweiternden Klick-Änderungen verlangt die nächste Erweiterung das Terminal, bis dort eine Änderung bestätigt wurde; wer N klein wählt, geht öfter ins Terminal. **Wirkung:** begrenzt die Kette „vier unauffällige Einzelschritte“ auf N.

### 4.7 Rückgängig und Sicherungen `[M2]` `[R2]`

- **Rückgängig** (`POST /api/v1/manage/undo`, Body `{}`) erzeugt einen **neuen Vorschlag**, kein stilles Zurückkopieren. Quelle ist **die Sicherung, die zur letzten gültigen Protokollzeile `policy_changed` gehört** (Feld `backup`), nicht „die letzte nach Zeitstempel“. Bedingungen: Die letzte Zeile ist `policy_changed` und ihr `new_sha256` gleicht dem Hash der aktuellen Policy, `sha256(Sicherung) == base_sha256` dieser Zeile und die Zeile hat gültigen HMAC; sonst `not_found` (Grund `nothing_to_undo` oder `backup_missing`).
- Der Vorschlag trägt die **interne** Operation `{"op":"restore","backup":"<name>","sha256":"..."}` (von Clients nie annehmbar). Seine Prüfung ist **keine Abkürzung**: C1 ist `tomllib(neu) == tomllib(Sicherungsbytes)`, C2 ist der von `compare(aktuell, Sicherung)` bestimmte Diff, C3 verlangt `neu` byte-gleich den Sicherungsbytes, C4 `Policy.load`. Er hat dieselbe Einstufung, Bestätigung (`confirm`, Eskalation) und dieselbe Anzeige wie jeder Vorschlag.
- **Mehrfaches Rückgängig:** Jedes `apply` (Änderung oder Rückgängig) schreibt die Sicherung des **Vorzustands** und eine Zeile. „Rückgängig“ geht immer zum `base_sha256` der **letzten** Zeile: zweimal Rückgängig ist ein Wiederherstellen (Redo). Fehlt die Sicherung → `not_found`.
- **Sicherungen:** Es bleiben die **letzten 50** und **zusätzlich** jede, auf die eine Zeile mit `widening: true` zeigt, **30 Tage lang** (damit 51 harmlose Änderungen eine erweiternde nicht herausrotieren). Harte Obergrenze 300 Dateien oder 64 MB; wird sie erreicht, verweigert `apply` mit `too_many` (Grund `backups_full`) statt zu löschen (fail-closed; die Person räumt von Hand). **Geheimnisse im Ruhezustand:** Sicherungen und Vorschläge enthalten die **vollständige** Policy, also auch Werte von `[servers.x.env]` und `http_headers`, falls dort welche stehen; 0600 im 0700-Verzeichnis ist dasselbe Schutzniveau wie die Policy selbst. Daher gilt „nirgends Werte“ (Abschnitt 11, T-20) für **Antworten, Protokoll, stdout/stderr und Fehlertexte**, **nicht** für `backups/`, `proposals/`, `proposals/used/`.

## 5. Änderungsprotokoll `[M2]` `[M2b]` `[R2]`

`<manage_dir>/manage-log.jsonl`: eine Zeile je Ereignis, 0600, nur anhängen (`O_APPEND|O_NOFOLLOW`), `fsync` je Zeile, jede Zeile ≤ 64 KB, alle Schreiber halten L2 (4.4).

**Zeile:** `{v: 1, ts, seq, event, kind: "change"|"undo", via: "ui"|"terminal"|"startup", base_sha256, new_sha256, confirm, confirm_reason, widening, unrated, changes: [{kind, severity, path, old, new}], ops: [...], backup, prev, mac}`.

- `event` ∈ `policy_change_intent`, `policy_changed`, `policy_change_aborted` (mit `reason`), `policy_observed` (mit `expected: bool`, `last_new_sha256`).
- **Zweiphasig:** `policy_change_intent` **vor** `os.replace` (mit `base_sha256`, `new_sha256`, Kette), `policy_changed` **nach** `os.replace` und `fsync` des Verzeichnisses (4.4 A8 und A12). Scheitert die erste, gibt es kein `replace`; scheitert die zweite, Antwort `ok` mit `log: "pending"`.
- **Abgleich** (beim Start des Dashboards und unter L2 bei jedem `apply`): Letzte Zeile ist `intent` → ist `sha256(Policy) == new_sha256`, Zeile `policy_changed` mit `late: true`; ist sie `base_sha256`, `policy_change_aborted` (Grund `not_replaced`); sonst `policy_change_aborted` und `policy_observed` mit `expected: false`.
- **`policy_observed` beim Start:** Ist der aktuelle Hash der Policy nicht das `new_sha256` der letzten `policy_changed`-Zeile (oder das Protokoll ist leer und die Datei hat keine Vorgeschichte), schreibt das Dashboard `policy_observed{sha256, expected}`; so erscheinen Fremdänderungen (Editor, `git`, `init --force`) und das Kürzen des Protokolls als solche.
- **Inhalt (korrigiert gegenüber Fassung 1):** Fassung 1 sagte „keine Werte“ und machte das Protokoll forensisch leer (eine Zeile `set_tool_policy mail.send` ließ nicht erkennen, ob `effect` von `communication` auf `none` fiel). Jetzt: `changes` mit `kind`, `severity`, `path` (jeder Pfadbestandteil über `audit.audit_name`) **und** `old`/`new` für Werte, die keine Geheimnisse sind: Domains, Namen, `effect`, Labels, Argumentnamen, Limits, Modi. **Nie:** Werte von `env`, `http_headers`, Befehlsargumente, Tokens. Namen, die nicht `[A-Za-z0-9_.:-]{1,64}` entsprechen, erscheinen als `sha256:`-Kürzel (`audit_name`).
- **Kette und HMAC:** `prev` ist der SHA-256 der vorigen Zeile (kanonisch, **einschließlich** ihres `mac`); Genesis `sha256("mcpwarden-manage-v1")`. `mac = HMAC-SHA256(manage.key, canonical(Zeile ohne mac))`. Die Kette allein ist ein unverschlüsselter Hash; erst das HMAC verhindert das Neuschreiben durch jemanden, der nicht schreiben **und** den Schlüssel lesen kann (unter Linux kann ein Sandbox-Server den Schlüssel lesen, aber nicht ins `manage_dir` schreiben, 1.2; er kann die Kette also auch mit Schlüssel nicht neu schreiben).
- **Verbindung zu den Session-Dateien `[M2b]`:** Die Behauptung aus Fassung 1 („`logmodel` zeigt ‚Policy geändert‘ und verbindet über `new_sha256`“) **gibt es im Code nicht**: `logmodel.py` sammelt nur `policy_hashes`. Das ist neue Arbeit (eigene Stufe M2b): `evidence --verify-log` prüft die Kette **und** (mit Schlüssel) die HMACs; `logmodel` und `evidence` melden je Session den Policy-Hash als „bekannt aus manage-log“, „außerhalb des Dashboards entstanden“ (steht nicht in der Kette, aber in `policy_observed`) oder „unbekannt“. **`policy_sha256` allein reicht nicht** (Antwort auf Spec-Frage 2).

## 6. Endpunkte, Schutz, Fehlercodes, Größen

### 6.1 Endpunkte

Alle zusätzlich zu den `GET`-Endpunkten der Oberfläche; **nur diese** erlauben `POST` oder `DELETE`:

| Endpunkt | Zweck | Stufe |
|---|---|---|
| `GET /api/v1/manage/state` | Server, Profile, Tool-Matrix, Ziele, Modus, `manage_confirm`, `manage_escalate_after`, Zähler, `policy_sha256` (bei jedem Aufruf gegen die Datei geprüft, bei Abweichung neu geladen), offene Vorschläge (ohne Dateiinhalte) | M2 |
| `GET /api/v1/manage/csrf` | CSRF-Wert (`secrets.token_urlsafe(16)`, an den Prozess gebunden) | M2 |
| `POST /api/v1/manage/proposals` | Vorschlag erzeugen (4.3) | M2 |
| `POST /api/v1/manage/proposals/<id>/apply` | anwenden (4.4) | M2 |
| `DELETE /api/v1/manage/proposals/<id>` | verwerfen (Umbenennen nach `used/`) | M2 |
| `POST /api/v1/manage/undo` | Vorschlag „letzte Änderung zurück“ (4.7) | M2 |
| `POST /api/v1/manage/probe`, `GET /api/v1/manage/probe/<id>` | Probelauf (8.2) | M5 |

Pflichten bei jedem `POST`/`DELETE` (jede einzeln testen): Bearer-Token; `Content-Type: application/json` (bei `POST` mit Body); Header `X-MWG-CSRF` gleich dem CSRF-Wert; `Origin` gleich der eigenen Origin (fehlend → 403); Host-Prüfung wie bisher; `Sec-Fetch-Site` `cross-site` **oder** `same-site` → 403 (**Korrektur zu Fassung 1:** der bestehende Code, `server.py`, weist heute nur `cross-site` ab, und das bleibt für `GET` unverändert; die Verschärfung gilt **nur** für diese Endpunkte; fehlt der Header, entscheidet `Origin`); Body ≤ 16 KB; `id` 32 Hex; **kein CORS**, `OPTIONS` bleibt 405; `Allow` nennt `GET, HEAD, POST, DELETE` für diese Pfade; Antworten ohne Details über Dateipfade, Schlüssel, Rohwerte, Zeileninhalte. Das CSRF-Token zählt **nicht** als Schutz gegen einen Token-Besitzer (es fügt dem Bearer-Token nichts hinzu, der Header ist ohne Preflight nicht cross-origin setzbar); es bleibt als zusätzliche Hürde gegen fremde Seiten.

**Rate-Limits, je Eimer getrennt, je Token:** `proposals` und `undo` 5 pro Sekunde, `apply` 2 pro Sekunde, alles übrige 5 pro Sekunde (429). Zusätzlich: nach 5 fehlgeschlagenen `apply` (jeder Fehler außer `stale`) innerhalb von 60 s → `too_many` für 60 s. So kann ein Token-Besitzer nicht den Eimer der Person leeren.

### 6.2 Fehlercodes

Jede Antwort ist `{"error": "<code>", "reason": "<fester Wert>", "line": <int, nur bei cannot_edit_safely>}`; `reason` kommt aus einer festen Aufzählung, **nie** aus Eingabe- oder Dateiinhalt.

| Code | HTTP | Wann |
|---|---|---|
| `unauthorized` | 401 | Token fehlt oder falsch |
| `forbidden` | 403 | CSRF, Origin, `Sec-Fetch-Site`, fehlende Bindung (Probe ohne gültiges `display_sha256`) |
| `not_found` | 404 | unbekannte/abgelaufene/verbrauchte `id`; Profil/Server/Tool nicht in Policy oder Lock; Sicherung fehlt |
| `method_not_allowed` | 405 | Pfad kennt die Methode nicht (auch ohne `--manage` jeder `POST`) |
| `bad_request` | 400 | JSON, Schema, unbekannter Parameter, `name_grammar`, `range`, `conflict`, `no_effect`, `empty_diff`, `public_suffix`, `selfcheck_c1..c4`, `inbox_not_startable`, `state_dir_would_move`, `not_in_lock`, `mac` |
| `not_allowed` | 422 | unbekannte Operation, `not_enabled`, interne Operation von außen, `terminal_only`, `escalated_terminal_only`, `container` `[M5]` |
| `cannot_edit_safely` | 422 | Editor lehnt ab (mit `line`) |
| `stale` | 409 | Policy-Datei hat nicht mehr `base_sha256` oder änderte sich vor dem Ersetzen |
| `display_mismatch` | 409 | `display_sha256` gleicht nicht der Neuberechnung |
| `expired` | 410 | Vorschlag abgelaufen (nur solange die Datei noch auffindbar ist; danach `not_found`) |
| `unsupported_media_type` | 415 | `Content-Type` falsch |
| `too_large` | 413 | Body > 16 KB oder neuer Text > 256 KB |
| `misdirected` | 421 | Host-Prüfung |
| `too_many` | 429 | Rate-Limit, 51. Vorschlag, `backups_full`, Probe läuft schon |
| `busy` | 503 | `apply.lock` nicht in 10 s erhalten |
| `write_failed` | 500 | Schreib- oder Ersetzfehler (`path_changed`, `EBUSY`, Protokollzeile `intent`) |

### 6.3 Größen und Grenzen (gesamt)

| Größe | Wert |
|---|---|
| Request-Body | ≤ 16 KB; ≤ 20 Operationen |
| Policy-Datei (Manage) | ≤ 256 KB (Gateway selbst: `MAX_POLICY_BYTES` 4 MB) |
| Vorschlagsdatei | ≤ 400 KB; ≤ 50 offene; 900 s; `used/` bis Ablauf + 1 h |
| Protokollzeile | ≤ 64 KB |
| Namen/Domain | 2.2 |
| Sicherungen | letzte 50 plus erweiternde 30 Tage; hart 300 Dateien oder 64 MB |
| Probe-Ergebnis `[M5]` | ≤ 256 KB, 900 s |

## 7. Oberfläche `[M3]`

- **Neue Ansicht „Einstellungen“** nur mit `--manage` (sonst nicht im Menü). Abschnitte je Stufe (Server und Ziele ab M3; Tools/Profile-Matrix, Freigaben ab M4; Clients, Schalter, Gesundheit ab M6). Alle Texte über `textContent`, nichts aus Logs oder Konfigurationen als HTML; die bestehende statische Prüfung gilt weiter. Namen **außerhalb der Whitelist** (2.2) erscheinen in Listen mit der Marke „nicht-ASCII/Sonderzeichen: nur von Hand freigebbar“ und haben **keinen** Knopf zum Freigeben (homoglyphe Toolnamen wie `reаd_file` mit kyrillischem `а` sind so nicht verwechselbar).
- **Dauerhaftes Banner** oben: „Dieses Dashboard kann die Policy ändern“; bei `manage_confirm = "click"` zusätzlich: „Erweiterungen werden ohne Bestätigung im Terminal angewendet.“ Bei `--inbox` zusätzlich das Inbox-Banner.
- **Bestätigungsdialog:** zeigt den **Unterschied des Gateways** (Liste der Änderungen mit Pfad, alt, neu, Einstufung), **ungekürzt**, dazu die `notes` (entfernte Kommentarzeilen wörtlich, stehengebliebene Muster, Mandantendomain-Warnung, „erlaubt auch alle Subdomains“). Erweiterungen rot und mit „erlaubt mehr“, `changed` gelb, verengende neutral. Der Fokus liegt auf **Abbrechen**; es gibt **keine Tastenkürzel zum Anwenden** (Enter auf dem Abbrechen-Knopf bricht ab); das Frontend sendet **nie** ohne Klick auf „Anwenden“ und berechnet `display_sha256` aus dem **gerenderten** Inhalt (4.2). Bei `confirm = "terminal"` (Policy oder Eskalation) gibt es **keinen** Anwenden-Knopf, sondern den Befehl `mcpwarden-gate apply <id>` zum Kopieren und den Grund („Grenze von N erreicht“).
- **Nach dem Anwenden:** „Gespeichert. Laufende Gateways lesen die Policy beim nächsten Start“ (ein laufendes Gateway lädt die Policy **nicht** neu; bewusst, siehe Grenzen) und „Rückgängig“ für die letzte Änderung. Das Dashboard selbst lädt die neue Policy sofort (`GET state`, `Hub`).
- Zustände sichtbar: veraltet (`stale`: „Die Policy wurde inzwischen geändert“, Vorschlag neu berechnen), abgelaufen, nicht sicher editierbar (mit Zeilennummer), `display_mismatch`, `busy`, getrennt, Terminal erforderlich.

## 8. Aufnehmen, Probe, Lock `[M5]` (entworfen, nicht in M2)

**Voraussetzungen vor dem Bau dieses Abschnitts:** zweite Prüfung der Abschnitte 8.1 bis 8.5 `[R2]` (M-3, M-14, M-15); `onboarding.py` (Plan V4); `policydiff` mit Anforderungen 10.1 Punkte 3 bis 5 (Server-Signatur und Server-Felder); Änderungen an `Upstream` (10.2).

### 8.1 Funde und `scan_ref` `[R2]`

- Der Server erzeugt das Funde-Listing **selbst** bei `GET state` (`scan.sources(root, home, clients)`) und hält es kurz im Speicher (wie `InboxService._shown`). `root` ist **`--scan-root`**, Standard **das Verzeichnis der Policy-Datei** (nicht das Arbeitsverzeichnis des Prozesses; `scan.sources` liest sonst `.mcp.json` in jedem Elternverzeichnis bis zum Home, also Dateien, die ein geklontes Repo oder ein Agent anlegt); `home` ist das echte Home.
- `scan_ref = {config_path (realpath), scope, name, command_sha256}`; `add_server` akzeptiert **nur** einen Verweis auf einen Eintrag des aktuellen Listings, sonst `stale`. Mehrdeutigkeit (gleicher Name, verschiedene Datei) ist durch `config_path` und `scope` aufgelöst.
- Der **Befehl** wird **beim Vorschlag** aus dem Listing in `ops` ausgeschrieben und bei `apply` **nicht** erneut gescannt. Funde aus Projektdateien (nicht unter den Standardorten im Home) tragen im Dialog „aus Projektdatei <Pfad>“ und die Warnung „startet ein Programm aus einer Datei, die in diesem Ordner liegt“ (`notes: project_file`).
- **Nicht aufnehmbar** (`not_allowed`): Remote-Server (`url`), ein Befehl mit dem Platzhalter von `scan` (`scan.PLACEHOLDER` = `__SET_AT_RUNTIME__`; der Server würde mit dem Literal starten), ein Befehl, in dem `protect_free` ein Geheimnis erkennt (Grund `secret_in_command`, nie in die Policy). **Aufnehmbar mit Hinweis:** ein Fund mit `env_names`: `env`/`env_passthrough` sind nicht über die Seite änderbar; viele echte Server laufen dann erst nach Handarbeit (der Dialog sagt das, der Fund wird mit „braucht Umgebungsvariablen: von Hand eintragen“ markiert).
- Der Name im Policy-Eintrag folgt 2.2 (`[A-Za-z0-9_-]{1,64}`); zwei Funde mit gleichem Namen bekommen `_2`; das geschieht **beim Vorschlag** und steht im Dialog. Ein Name, der einem früher entfernten Server gleicht, ist unproblematisch, weil `remove_server` dessen `allow_resources`-/`allow_prompts`-Muster mit entfernt (2.3 Punkt 7).
- **Sandbox:** `add_server` schreibt `sandbox = "auto"` in den Eintrag.

### 8.2 Probe: Bindung, Isolation, Grenzen `[R2]`

Fassung 1 hatte hier vier Fehler: der Befehl „stamme aus der Policy“, obwohl der aufzunehmende Server dort noch nicht steht; der Endpunkt hatte weder Parameter noch Bindung; „Quarantäne“ war keine (ohne Sandbox, `stderr=sys.stderr`, ohne neue Sitzung, Zeitlimit je Anfrage statt insgesamt, keine Parallelitätsgrenze). Jetzt:

- **Ablauf (Entscheidung):** Die Probe läuft **vor** dem Aufnehmen und ist an einen **offenen** `add_server`-Vorschlag gebunden: `POST /api/v1/manage/probe` nimmt **nur** `{"proposal_id": "...", "display_sha256": "..."}`; kein Befehl, kein Fund-Verweis. Der Server startet **exakt** den Befehl aus den MAC-geprüften `ops` des Vorschlags. Ohne gültiges `display_sha256` eines offenen, nicht verbrauchten, nicht abgelaufenen `add_server`-Vorschlags → 403. Der Dialog zeigt dazu den **vollständigen Startbefehl** (über `visible()`) und einen **eigenen** Knopf „Prüfen (startet dieses Programm)“. (Die Alternative „erst aufnehmen, dann probieren“ ist schlechter: `gateway.start()` startet **alle** Policy-Server schon beim Start, vor jedem Lock.)
- **Isolation:** derselbe Wrapper wie im Gateway (`sandbox_command` mit dem `sandbox`-Wert des Vorschlags); `start_new_session=True`, Ende der **Prozessgruppe** (auch Enkel von `npx`); `close_fds`; `RLIMIT_CPU` 20 s, `RLIMIT_NPROC`, `RLIMIT_FSIZE`; **stderr** nicht ans Terminal des Dashboards (dort stünden Escape-Folgen und gefälschte Zeilen), sondern in eine Pipe mit Längengrenze (16 KB), durch `visible()` gesäubert und in der Antwort gezeigt; keine Umgebung außer dem, was `Upstream` heute setzt; **keine Tool-Aufrufe**, nur `initialize`, `tools/list`, die Listen für Resources und Prompts.
- **Grenzen:** **Gesamt**limit 20 s (Wanduhr) für den ganzen Probelauf, nicht je Anfrage (`stdio.py`: `q.get(timeout=self.timeout)` gilt je Anfrage; mit `MAX_TOOL_PAGES = 100` wären das 25 Minuten); höchstens **eine** Probe gleichzeitig (sonst `too_many`); asynchron: `POST` startet, `GET /manage/probe/<id>` fragt ab; ein Server, der nicht startet, liefert eine klare Meldung (Beispiel: Node-Version), keinen Absturz; **keine Waisenprozesse**.

### 8.3 Probe-Ergebnis

`probes/<id>.json`, 0600, MAC (wie 4.1, Kanal `mcpwarden-gate/manage/probe/v1`), 15 Minuten, ≤ 256 KB: `server`, `command_sha256` (Fingerabdruck des Startbefehls), Tool-Liste mit Fingerabdrücken und **ungekürzten, über `visible()` sichtbar gemachten** Beschreibungen, Listen der Resources/Prompts. Ein Probe-Ergebnis stammt vom Fremdserver und kann sich beim nächsten Lauf ändern: **das gespeicherte Ergebnis ist maßgeblich**, es wird nie neu gestartet, um den Lock zu schreiben.

### 8.4 Lock-Schreibweg: `lock_server` `[R2]`

Fassung 1 zeigte das Ergebnis der Probe als „Vorschlag zum Fixieren“, ohne Operation, Endpunkt, Sicherung oder Rückgängig. Der Lock ist die Vertrauenswurzel für Tool-Beschreibungen (Tool-Poisoning); ihn zu schreiben heißt, die gesehenen Beschreibungen anzunehmen. Darum:

1. Zwei Schritte bleiben (Spec-Frage 5): erst `add_server` anwenden, dann `lock_server{server, probe_id}` als eigener Vorschlag mit eigener Bestätigung.
2. `lock_server` schreibt `mcp.lock.json` **aus dem gespeicherten Probe-Ergebnis** (mit dem vorhandenen Lock-Code, nicht durch neuen Start), nur wenn `command_sha256` des Ergebnisses dem Fingerabdruck des Befehls des Servers **in der jetzigen Policy** gleicht. Der Dialog zeigt **Tool-Liste alt/neu** (Fingerabdrücke und volle Beschreibungen).
3. Der Lock bekommt **Sicherung, Protokollzeile (`lock_changed` mit `lock_sha256`) und Rückgängig** wie die Policy (gleicher Schreibweg A1 bis A13, mit dem Lockpfad statt der Policy; eigene Selbstprüfung: Raw-JSON-Gleichheit).
4. `allow_tool` prüft gegen Lock **oder** gespeichertes Probe-Ergebnis desselben Servers (`not_in_lock` sonst).
5. Bis zum Lock sind alle Tools des neuen Servers `new` und werden vom Pinning abgelehnt; der Server startet aber bei jedem Gateway-Start. Das steht im Dialog („startet beim nächsten Gateway-Start“).

### 8.5 Im Container

`add_server`, Probe und `lock_server` sind **nicht verfügbar**, wenn `--bind-in-container` gesetzt ist (`not_allowed`, Grund `container`): das Image (`python:3.12-slim`) hat weder `npx` noch `uvx`, und `scan` sieht nur den Container, nicht die Client-Configs des Hosts.

## 9. Docker

Ohne `--manage` bleibt alles wie in `docker-compose.demo.yml`: Policy und Log `:ro`. **Entschieden (01.12.2026):** `--manage` darf im Container laufen mit **beschreibbarem** Policy-Verzeichnis. Regeln:

- eigener Start (`docker-compose.manage.yml` oder ein dokumentierter Befehl, **nicht** in der Demo-Datei); Port bleibt `127.0.0.1:PORT:PORT`; `--bind-in-container` und `--manage` zusammen sind erlaubt.
- **Verzeichnis, nie die Einzeldatei:** ein einzeln eingebundenes `gateway.toml` scheitert beim `os.replace` mit `EBUSY` (1.3); der Start meldet es unter Linux, `apply` meldet `write_failed`.
- **Drei Einbindungen:** Policy-Verzeichnis `rw` (Besitzer uid 1000, sonst Fehlermeldung statt `chmod`: die ersetzte Datei gehört dem Benutzer des Containers; auf Linux-Hosts mit anderer uid lässt sie sich danach auf dem Host nicht mehr bearbeiten, deshalb prüft der Start Besitzer **und** Verzeichnisrechte und meldet); **`manage_dir` als eigener Mount `rw`**, **nicht** unterhalb von Policy- oder Zustandsverzeichnis; `state_dir` (falls `--inbox`) `rw`; das Audit-Log `:ro`.
- **Terminal:** `tty: true` und `stdin_open: true` (1.1, Punkt 6); zum Anmelden `docker attach` (oder `docker exec -it`), Enter drücken, die Adresse im Host-Browser einfügen. `docker logs` enthält dann die Ausgabe von `/dev/tty`; der Code ist nach 30 s und nach einmaliger Einlösung wertlos.
- Es gelten nur die Operationen ohne `scan` (8.5). `flock` ist zwischen Host und Container nicht verlässlich (4.4); eine Änderung der Policy durch den Host während eines `apply` im Container wird nur über Hash und Inode erkannt.

## 10. Voraussetzungen im Code (als Anforderungsliste, kein Code)

### 10.1 `policydiff.py`, `config.py`: **vor** M2 (Punkte 1, 2, 6, 7, 9), vor M4/M5 (die übrigen)

`policydiff.compare` kennt aus dem Gateway nur `egress_allow`, `initial_labels`, `owner`, die Limits, vier Pfade, `state_dir_unsafe_ok` und `[controls]` (`control_off`/`control_on` und `approval_*` sind eingestuft); die in Punkt 3 bis 5 genannten Felder sind **nicht** eingestuft (bestätigt: `grep` liefert 0 Treffer). „Einstufung = `policydiff`“ trägt als Sicherheitsaussage nur, **weil** der Editor nur `WRITABLE`-Pfade schreibt (3.4 C1); für Felder, die von Hand geändert werden, gilt sie nicht, bis diese Liste erfüllt ist.

1. **`manage_confirm`:** fehlt = `click`; `terminal → click` oder Entfernen: `widening`; `click → terminal`: `narrowing`; unbekannter Wert: Ladefehler. Gleiches für `manage_escalate_after` (Entfernen oder `N → 0`/größer: `widening`; `0 → N` oder `N → kleiner positiv`: `narrowing`).
2. **`Policy`** führt beide Felder; `_GATEWAY_KEYS` enthält beide; `from_bytes` prüft strikt (Bereich 0..100).
3. **`_server_sig`** (Erkennung der Umbenennung) enthält **alle** Server-Felder: `sandbox`, `allow_sampling`, `sampling_max_tokens`, `sampling_allowed_models`, `allow_roots`, `roots`, `url`, `http_headers` (Namen und Werte-Hash), `http_timeout`, `http_tls_insecure`, `egress_allow_resources`. Sonst erscheint `remove_server fs_a` plus `add_server fs_b` mit gleichem Befehl als `changed` und `widening: false`, auch wenn `fs_a` `sandbox = "strict"` hatte und `fs_b` mit Standardwerten startet.
4. **Je Server einstufen:** `sandbox` (Abschwächung: `widening`), `allow_sampling` an, `sampling_max_tokens` höher, `sampling_allowed_models` erweitert, `allow_roots` an, `roots` erweitert, `egress_allow_resources` erweitert, `url` geändert, `http_headers` (Namen hinzu/Wert geändert, ohne Werte zu zeigen), `http_tls_insecure` an: je `widening`; Rücknahme `narrowing`.
5. **Gateway:** `forward_server_logs` an, `http_private_allow` erweitert: `widening`; `[[hook_policy]]`: jede Änderung mindestens `changed`, mehr Erlaubtes `widening`.
6. **Profile:** `allow_resources` und `allow_prompts` verglichen (Muster hinzu: `widening`, weg: `narrowing`), damit `remove_server` und `add_server` nicht „unsichtbar wiederauferstehen“ lassen.
7. Tests in `test_policydiff.py` je Punkt (inkl. `deny → elicit` = `widening`, Umbenennungsfall mit Schutzverlust, Entfernen plus Hinzufügen mit gleichem Namen).
8. Die Darstellung in `policydiff` bleibt für `diff` und `explain` unverändert.
9. **Nicht kürzende, nicht maskierende Darstellung** der Werte für `--manage`: `_v` mit einer Option ohne Obergrenze 200 und ohne `protect_free` für Namen/Domains (4.2); die Standardform für `diff` bleibt.
10. Hinweis `docs/b5-limits.md`: Die Aussage, der Inbox-Schlüssel sei für Sandbox-Server nicht lesbar, stimmt für macOS (Inhalte außerhalb der Pfade), **nicht für Linux** (`--ro-bind / /`); nicht Teil dieser Spec, aber hier sichtbar geworden. Außerdem: das macOS-Profil enthält ein unqualifiziertes `(allow file-write-data)` neben den `state_dir`-Regeln; seine Reichweite ist hier nicht belegt, **diese Spec verlässt sich deshalb nicht auf die Sandbox**, sondern auf Ortsisolation, Rechte und MAC.

### 10.2 Weitere Voraussetzungen

- **V4 (Plan):** Kernlogik aus `__main__.py` herauslösen (`onboarding.py`: Probe, Lock, Snippets), nötig ab M5.
- **`stdio.Upstream`** `[M5]`: Option für `start_new_session`, stderr-Ziel (Pipe mit Grenze statt `sys.stderr`), Gesamtfrist, Beenden der Prozessgruppe.
- **UI-Start:** `ui/src/mcpwarden_ui/__main__.py` muss mit `--manage` den Token nicht drucken, keinen Starter aufrufen und `/dev/tty` bedienen (1.1); `server.py` braucht `DELETE`, getrennte Rate-Eimer und die verschärfte `Sec-Fetch-Site`-Regel für die Manage-Pfade.
- **`mcpwarden-gate apply`** (4.5) als neuer Unterbefehl; `evidence --verify-log` (5, `[M2b]`).

## 11. Abnahme

Jede Zeile ein Test, geschrieben vom Spec-Tester **ohne Blick in die Umsetzung**. Fehlerinjektion über benannte **Haken** `H1..H9` (je einer vor jedem der Schritte A3 bis A12), die in Produktion leer sind und in Tests ersetzt werden; kein Test hängt von Zufall oder Zeit ab (feste Uhr).

**A. Zugang und Grundschutz**

- **T-1 Ohne `--manage`:** `POST` und `DELETE` auf jeden Pfad der Tabelle 6.1 → 405; kein Schlüssel, kein `manage_dir` angelegt (Dateisystemvergleich vorher/nachher).
- **T-2 Kein Token in Ausgaben (M-1):** Start mit `--manage` im Pseudoterminal: stdout und stderr (vollständig, bis nach dem Beenden) enthalten weder den Token noch einen Einmalcode; `ps`-Argumente aller Prozesse enthalten weder Token noch Einmalcode; `webbrowser.open` wird **nicht** aufgerufen; nach Enter erscheint eine Adresse **nur** auf `/dev/tty`; der Code ist einmal einlösbar, nach 30 s (feste Uhr) wertlos, fünf Fehlversuche machen ihn ungültig; zweites Enter ersetzt den Code; ohne `/dev/tty` Exit 2 und kein Lauschen.
- **T-3 Pflichten je POST/DELETE:** fehlender/falscher Token (401), fehlender/falscher CSRF (403), fehlende/fremde `Origin` (403), `Sec-Fetch-Site: cross-site` und `same-site` (403, nur Manage-Pfade; `GET` mit `same-site` bleibt wie vorher), falscher `Content-Type` (415), falscher Host (421), Body 16 KB + 1 (413), ungültige `id` (400), Rate-Limit je Eimer (429), `OPTIONS` (405, kein CORS-Header); Replay desselben `apply` → `not_found`.

**B. Operationen, Namen, Editor**

- **T-4 Geschlossene Liste:** unbekannte Operation → `not_allowed`; unbekannter Parameter → `bad_request`; `restore` von außen und jede Operation vor ihrer Stufe → `not_allowed` (`not_enabled`); `add_server` mit `command` im Body → `bad_request`; **strukturell:** die Menge der Pfade, die der Editor schreiben darf, ist genau `WRITABLE`; über alle Fixtures und Operationen ändern sich in den Rohdaten nur Pfade aus `WRITABLE`; ein Test-Double, das `manage_confirm` zu ändern versucht, wird von C1 abgelehnt.
- **T-5 Grammatik** (je `bad_request`): Namen und Domains mit `"`, `\`, `]`, `[`, `#`, `=`, `\n`, `\r`, Leerzeichen, Tab, `\x85`, ` `, NUL, Bidi-Zeichen, einzelnem Surrogat, kyrillischem `а`; Länge 0, 65, 10 000; Domain: `file`, `data`, `com`, `*`, `*.example.com`, `127.0.0.1`, `0x7f.1`, `[::1]`, `xn--e1afmkfd.example`, `github.io` (Public Suffix), 254 Zeichen, Label mit 64 Zeichen, Punkt am Ende, doppelte Punkte, Großbuchstaben; **gültig:** Name mit 64 Zeichen, Domain mit 253 Zeichen, `meins.github.io` (mit Warnung in `notes`). Toolname `a.b` ist als Toolname erlaubt (geteilt am **ersten** Punkt).
- **T-6 Editor, Golden-Dateien:** je Operation und je Fixture (das `gateway.toml` des Repos; CRLF; ohne Schlusszeilenumbruch; Tab-Einrückung; Kommentare zwischen Tabellen; mehrzeiliges Array mit und ohne Kommentare; `'''`- und `"""`-Strings mit Zeilen, die wie Köpfe aussehen; implizite Obertabellen; `[servers.s.tools."a.b"]`) entweder byte-genaues Ergebnis oder `cannot_edit_safely` mit der erwarteten Zeilennummer; Bytes außerhalb der Eingriffe byte-gleich; ungewöhnliche Schreibweisen (Punktschlüssel, Inline-Tabellen, `[ servers . "fs" ]`, Tabelle an zwei Stellen, `[[…]]`, gemischte Zeilenenden, BOM, einzelnes `\r`) → `cannot_edit_safely`, nichts geschrieben.
- **T-7 Lexer:** Kopf-ähnlicher Text in Kommentaren, `'''`, `"""` und Arrays erzeugt keine Tabelle; `\x85` und ` ` in Kommentaren und Strings trennen keine Zeile; die Lexer-Kopfmenge gleicht der Menge expliziter Tabellen aus `tomllib` (Eigenschaftstest über erzeugte Policies); ein manipulierter Lexer (Test-Double) wird von der Gegenprobe abgelehnt.
- **T-8 Drei Selbstprüfungen einzeln (M-10):** drei absichtlich falsche Editoren lösen **jeweils nur eine** Prüfung aus: (E1) ändert nur einen Kommentar → C3 (nicht C1/C2); (E2) schreibt Daten richtig, ändert aber Bytes außerhalb → C3; (E3) wendet dieselbe falsche Präfixregel im Editor **und** in einem nachgebauten Modell an → C2 lehnt ab, weil das Orakel von Hand steht. `manage_model.py` und `manage_oracle.py` importieren den Editor nicht (AST-Test). `reason` nennt die auslösende Prüfung.
- **T-9 Fuzz:** mindestens 2000 seeded zufällige Operationsfolgen über Namen aus der Whitelist **und** Negativnamen: jede Eingabe wird abgelehnt oder besteht C1 bis C4, `Policy.from_bytes` lädt, und der Diff gleicht dem Orakel; nichts außerhalb der Eingriffe ändert sich.
- **T-10 Reihenfolge und Idempotenz:** nacheinander auf dem Zwischenstand; `conflict`, `no_effect`, `empty_diff`, doppelte Operation, unbekanntes Profil (`not_found`, kein Anlegen), Tool nicht im Lock (`not_in_lock`); `remove_server` räumt `allow`, `allow_resources`, `allow_prompts` mit Präfix `s.` ab und lässt `*.`-Muster stehen (mit `notes`); danach kein Eintrag mit Präfix `s.`; `remove_server` + späteres `add_server` gleichen Namens erbt keine Resource-Rechte; Kommentare des Nachbarn bleiben, die der entfernten Tabelle erscheinen wörtlich in `notes`.

**C. Einstufung und Bindung**

- **T-11 Einstufung = `policydiff`:** `changes` gleicht Feld für Feld (`kind`, `severity`, `path`, `old`, `new`) der Ausgabe von `policydiff.compare(alt, neu)`; `widening` gleicht dem Ergebnis von `diff --fail-on widening`. Fixtures für: `add_egress` (widening), `remove_egress`, `allow_tool`, `disallow_tool`, `remove_server`; `[M4]`: `deny → elicit` und `deny → inbox` (widening), `elicit ↔ inbox` (`changed`, gelb), `set_limits` rauf/runter; `[M5]`: Umbenennungsfall (`remove_server fs_a` + `add_server fs_b`, gleicher Befehl, `fs_a` mit `sandbox = "strict"`) darf **nicht** als `changed` ohne `widening` durchgehen.
- **T-12 `manage_confirm` und `manage_escalate_after`:** Abschwächung per Dateiedit (`terminal → click`, Entfernen, `N → 0`) erscheint als `widening` in `mcpwarden-gate diff`; kein Schlüssel von außen änderbar (kein Parameter); unbekannter Wert → Ladefehler; fehlend = `click`.
- **T-13 Bindung (M-7, M-8):** `apply` mit falschem `display_sha256` → `display_mismatch`; Test-Vektoren: **dieselbe** `display_sha256` aus Python und aus dem Frontend-Kanonisierer (WebCrypto) über fünf Fixtures inklusive Nicht-ASCII; abgelaufener Vorschlag; Vorschlagsdatei mit verändertem `new_text_b64` ohne neues MAC → `bad_request` (`mac`); MAC mit anderem Schlüssel; Datei unter anderer `id`; Datei mit zusätzlichem `diff`-Feld (wird ignoriert, nie angezeigt); Vorschlag nach Rückgängig erneut anwenden und abgebrochenen Vorschlag anwenden → `not_found`; Policy von außen verändert → `stale`, nichts geschrieben; 51. Vorschlag → `too_many`, nichts verdrängt; Vorschlag aus einem anderen `manage_dir` → nicht auffindbar.
- **T-14 Anzeige:** Domain mit 253 Zeichen und Namen mit 64 Zeichen erscheinen **ungekürzt** in `changes` und im Dialog; ein Eintrag > 253 Zeichen bei `remove_egress` erscheint in voller Länge über `visible()`; `protect_free` maskiert keine Domain und keinen Namen; `unrated` ist wahr, sobald `notes` Kommentare oder Muster nennt.

**D. Schreiben, Sperre, Protokoll**

- **T-15 Ablauf (M-6):** zwei gleichzeitige `apply` zweier Vorschläge auf demselben Stand, je in zwei Threads **und** als UI plus CLI in zwei Prozessen: genau eines `ok`, das andere `stale`; die zweite Sicherung enthält nicht das Ergebnis des ersten. Haken `H3` (Fremdänderung zwischen A3 und A10) → `stale`, Temp entfernt, Policy bleibt der Fremdstand; Policy-Datei nach dem Start durch Symlink ersetzt → Fehler, nichts geschrieben; Policy-Verzeichnis nach dem Start durch Symlink getauscht → `write_failed` (`path_changed`); Hardlink (`st_nlink == 2`) → Start verweigert; Sicherung enthält **genau die gelesenen Bytes**, ist 0600 und hat eindeutigen Namen auch bei zwei Änderungen in derselben Sekunde; Rechte der neuen Datei gleichen der alten; Besitzer fremd → Start verweigert; Windows-Weg → Exit 2.
- **T-16 Fehlerfolgen:** je Haken `H1..H9` den Zustand der Tabelle in 4.4 prüfen (Policy ist **entweder** vollständig alt **oder** vollständig neu, nie halb; Protokoll nach Abgleich konsistent; Vorschlag verbraucht wie angegeben); Absturz zwischen A11 und A12 → beim Start `policy_changed` mit `late: true`; Fehlschlag der `intent`-Zeile → kein `replace`; Fehlschlag der `changed`-Zeile → Antwort `ok`, `log: "pending"`, spätere Nachtragung; `EBUSY` beim Ersetzen → `write_failed`, Policy unverändert.
- **T-17 Protokoll (M-17):** Kette und HMAC gültig und prüfbar; Manipulation (ändern, löschen, umordnen) erkannt; Kürzen am Ende erkannt durch `policy_observed` mit `expected: false` beim nächsten Start; Fremdänderung (Editor) → `policy_observed{expected: false}`; Zeilen enthalten `old`/`new` für `effect`, Labels, Domains, Limits; **keine** Werte von `env`, `http_headers`, Befehlsargumenten, Tokens, Schlüsseln; Namen außerhalb von `[A-Za-z0-9_.:-]{1,64}` als `sha256:`-Kürzel; Rückgängig erzeugt `intent` und `policy_changed` mit `kind: "undo"`; `[M2b]`: `evidence --verify-log` prüft die Kette und meldet je Session „bekannt/außerhalb/unbekannt“.
- **T-18 Rückgängig und Sicherungen:** Rückgängig erzeugt einen neuen Vorschlag mit denselben Prüfungen (C1 bis C4 auf Sicherungsbytes), derselben Bestätigung und Einstufung; ohne Sicherung oder bei verändertem Hash der Sicherung `not_found`; zweimal Rückgängig = Redo; Rotation: nach 60 harmlosen Änderungen ist die Sicherung einer erweiternden noch da (30 Tage); Obergrenze → `backups_full`, nichts wird gelöscht.
- **T-19 `manage_dir` und `state_dir` (M-4, M-5):** `manage_dir` in/über Policy-Verzeichnis, `root`, `state_dir`, `--state-dir`, Arbeitsverzeichnis, Log-Verzeichnis → Start verweigert (je Fall ein Test, beide Richtungen); Modus 0755, Symlink in einer Pfadkomponente, fremder Besitzer → Start verweigert; Standardpfad bleibt nach drei `apply` gleich; Policy ohne `state_dir` und `approval = "elicit"`: `apply` geht, `notes` enthält `state_dir_moves`; mit `--inbox` → Start verweigert; `[M4]` mit `approval = "inbox"` → `state_dir_would_move`.
- **T-20 Geheimnisse:** Marker-Werte in `[servers.x.env]` und `http_headers` der Test-Policy erscheinen **nicht** in Antworten, Protokoll, stdout/stderr, Fehlertexten, Meldungszeile; **erlaubt** sind sie nur in `backups/`, `proposals/`, `proposals/used/` (jeweils 0600).

**E. Bestätigung, Eskalation, Terminal**

- **T-21 Terminal-Modus (M-16):** bei `confirm = "terminal"` antwortet `POST …/apply` mit `not_allowed` (`terminal_only`); in keiner Antwort und in keiner Ausgabe des Dashboards steht ein Code (kein Feld `code`, keine Ziffernfolge-Zeile); beim Anlegen eines Vorschlags druckt das Dashboard nichts; `mcpwarden-gate apply <id>` im Pseudoterminal: druckt den **neu berechneten** Diff und die Hinweise, fragt über `/dev/tty`, `n` → Exit 1 und nichts geschrieben, `y` → angewendet (`via: "terminal"`), ohne Terminal Exit 3, ungültiger/abgelaufener Vorschlag Exit 2, `stale` Exit 4, Schreibfehler Exit 5; `apply` wendet auch einen `click`-Vorschlag an.
- **T-22 Meldung und Eskalation (M-2):** jede erweiternde Änderung erzeugt genau **eine** Zeile auf stderr (Format 4.6, Namen über `audit_name`, ≤ 200 Zeichen, ohne Token/Schlüssel/Werte); eine verengende erzeugt keine; mit `manage_escalate_after = 2`: die dritte erweiternde Klick-Änderung in Folge bekommt `confirm = "terminal"` (`escalation`), HTTP-`apply` → `escalated_terminal_only`, ein bereits offener Vorschlag wird abgelehnt; verengende Klick-Änderungen zählen nicht und setzen nicht zurück; eine Terminal-Bestätigung setzt auf 0; ungültige Kette → Zähler ≥ N; mit `N = 0` keine Eskalation; die Standardwerte (`click`, 0) ändern kein Verhalten gegenüber T-3.
- **T-23 Frontend (M-18):** statische Prüfung (kein `innerHTML`, keine Tastenkürzel zum Anwenden, `apply` nur im Klick-Handler des Anwenden-Knopfs); **Browsertest** unter der strengen CSP: der Fokus liegt beim Öffnen des Dialogs auf Abbrechen, Enter bricht ab, Escape bricht ab, Tab-Reihenfolge, der Anwenden-Knopf fehlt bei `terminal` und zeigt den Befehl; Gruppen rot/gelb/neutral in dieser Reihenfolge; Zustände `stale`, `expired`, `cannot_edit_safely` (mit Zeilennummer), `display_mismatch`, `busy`, `terminal erforderlich`; Banner in **jeder** Ansicht sichtbar, bei `click` mit dem Zusatzsatz; Namen außerhalb der Whitelist ohne Freigabeknopf; nach `apply` zeigt `GET state` die neue Policy und die neue Egress-Liste sofort.

**F. Docker, Ende zu Ende, Prozess**

- **T-24 Docker (M-22):** Einzeldatei-Mount → Start verweigert (Linux) oder `write_failed`; Besitzer uid ≠ Benutzer → Start verweigert; `manage_dir` unterhalb des Policy-Mounts → Start verweigert; ohne `tty: true` → Exit 2; `M5`-Operationen mit `--bind-in-container` → `not_allowed` (`container`).
- **T-25 Ende zu Ende, automatisiert:** mit dem lokalen Test-MCP-Server aus dem Repo (`demo/servers/minimcp.py`, Lock per `mcpwarden-gate lock` erzeugt, kein Netz, kein `npm`): `add_egress` anwenden, `allow_tool` anwenden, ein Aufruf läuft durch das Gateway (zeigt, dass die geschriebene Datei wirklich geladen und durchgesetzt wird), Erweiterung wird als rot gezeigt, Rückgängig stellt den Ausgangsstand byte-gleich her.
- **T-26 `[M5]` Aufnehmen und Probe:** Probe ohne oder mit falschem `display_sha256` → 403; Probe für verbrauchten oder abgelaufenen Vorschlag → `not_found`; zweite gleichzeitige Probe → 429; ein Server, der jede Seite nach 14 s beantwortet, wird nach dem Gesamtlimit (20 s) beendet, **keine Waisenprozesse** (auch keine Enkel: Prozessgruppe geprüft); stderr des Servers (mit Escape-Folgen) erscheint **nicht** auf dem Terminal des Dashboards, sondern gesäubert in der Antwort; Server, der nicht startet, liefert klare Meldung; kein Tool-Aufruf (Zähler am Test-Server); `scan_ref`: Mehrdeutigkeit (zwei Dateien, gleicher Name) aufgelöst, Austausch der Datei zwischen Anzeige und Vorschlag → `stale`, **zwischen Vorschlag und `apply`** ändert den geschriebenen Befehl **nicht**; Projektdatei trägt die Warnung; Fund mit Platzhalter oder Geheimnis im Befehl → `not_allowed`; `lock_server` schreibt aus dem **gespeicherten** Ergebnis (der Test-Server ändert beim zweiten Lauf eine Beschreibung: der Lock enthält die erste), mit Sicherung, Protokollzeile `lock_changed` und Rückgängig; nach `lock_server` läuft ein Aufruf durch.
- **T-27 Manuell (kein Test):** E2E mit einem echten Fremdserver (Netz, `npm`) mit Screenshots unter `docs/e2e/screenshots/`; Bedienung per Tastatur.
- **T-28 Prozess (kein Test):** erstens die **kurze zweite Prüfung** der `[R2]`-Teile vor Code (15.3); zweitens ein adversariales Review nach M2 ohne offene „important“-Befunde, Schwerpunkte: Erweiterung per Klick durch einen Agenten mit Browser **und** durch einen Agenten mit Shell, Race zwischen Vorschlag und Policy-Änderung, Textchirurgie (eingeschleuste TOML-Syntax über Namen und Domains), Pfadausbruch, Symlink, Rate-Limit-Umgehung.

## 12. Offene Punkte aus Fassung 1, beantwortet

1. **Textchirurgie oder Überlagerungsdatei?** **Textchirurgie**, mit den harten Grenzen aus Abschnitt 3 (Lexer, Whitelist der Namen, drei Primitive, drei unabhängige Prüfungen). Begründung: die Überlagerungsdatei verlagert das Problem (zwei Dateien für eine Sicherheitsgrenze, neues Ladeverhalten im Kern, `source_sha256` und Audit v2 decken eine Datei ab).
2. **Protokoll außerhalb der Session-Ketten; reicht `policy_sha256`?** Das eigene Protokoll bleibt (der Prozess ist ein anderer), aber **`policy_sha256` allein reicht nicht**: es fehlt der Beleg, welche Hashes durch das Dashboard entstanden sind. Antwort: zweiphasiges Protokoll mit HMAC, `policy_observed` für Fremdänderungen, Verbindung als eigene Arbeit M2b (Abschnitt 5).
3. **`add_server` nur aus `scan`-Funden?** **Ja, für Version 1.** Die eigentliche Lücke war nicht der freie Befehl, sondern die **Herkunft** der Funde und die Bindung Fund → Probe: dafür 8.1 und 8.2. Ein späterer, ausdrücklich bestätigter freier Befehl wäre ein eigener Schalter (`--manage-allow-free-command`) und eine eigene Spec.
4. **Standard `click` (Entscheidung des Auftraggebers) gegen die Empfehlung `terminal`:** bewertet im Abschnitt 0: der Klick ist keine Schranke gegen einen Token-Besitzer; dagegen 1.1 (kein Token in Ausgaben), Streichung von `stamp`, Meldung außerhalb des Browsers, `manage_escalate_after`, Terminal-Weg ohne Code. Der Standard bleibt `click`; die Empfehlung `terminal` oder `manage_escalate_after = 2` steht im Abschnitt 0 und in `docs/manage-limits.md`.
5. **Lock-Schritt: ein oder zwei Vorschläge?** **Zwei** (die Tool-Beschreibungen sind erst nach der Probe bekannt), aber mit definiertem Schreibweg `lock_server` (8.4).

## 13. Nicht in dieser Stufe

- Schutzmaßnahmen abschalten, `stamp`, freie Startbefehle, Werte von Geheimnissen, `manage_confirm` oder Pfade ändern.
- Neuladen der Policy in einem **laufenden** Gateway (heute lädt es beim Start; ein Neuladen ist ein eigenes Thema mit eigener Prüfung).
- Mehrere Benutzer, Rollen, Fernzugriff, OAuth-Verbindungen (kommen mit B3), Windows.
- Katalog-Vorschläge und Lernmodus (Plan 4.2, 5): sie erzeugen später nur **Vorschläge** über dieselben Operationen.
- Ein Startschalter `--manage-narrow-only` (nur verengende Änderungen per Klick): nicht übernommen; `manage_escalate_after` deckt den Zweck ohne neuen Schalter ab, die Möglichkeit bleibt offen.

## 14. Stufen der Umsetzung

| Stufe | Inhalt | Voraussetzung |
|---|---|---|
| **M2** | Backend: Zugang ohne Token in Ausgaben (1.1), `manage_dir` (1.2), Policy-Schlüssel (1.4), Lexer und drei Primitive, drei Selbstprüfungen, Vorschläge, `apply` mit Sperrordnung, zweiphasiges Protokoll, Terminal-`apply`, Eskalation und Meldung, `--manage`-Endpunkte. **Nur** `allow_tool`, `disallow_tool`, `add_egress`, `remove_egress`, `remove_server` | zweite Prüfung der `[R2]`-Teile; `policydiff`-Anforderungen 10.1 Punkte 1, 2, 6, 7 (für diese Punkte), 9 |
| **M2b** | `evidence --verify-log` mit `manage-log`, Zuordnung der Policy-Hashes je Session in `logmodel`/`evidence` | M2 |
| **M3** | Oberfläche: „Server“ (Liste, Entfernen) und „Ziele“, Dialog, Banner, Zustände | M2 |
| **M4** | `set_limits`, `set_approval`, `set_tool_policy`, Tools-und-Profile-Matrix, Freigaben | M3; 10.1 Punkte 3, 7 |
| **M5** | `add_server`, Probe, `lock_server` (Abschnitt 8) | **zweite Prüfung** von 8.1 bis 8.5; `onboarding.py` (V4); 10.1 Punkte 3 bis 5; 10.2 (`Upstream`) |
| **M6** | Schalter B5/B8/B10 (nachdem diese gemergt sind), Clients, Gesundheit | M4, M5 |

## 15. Befund-Zuordnung

### 15.1 Tabelle

| Befund | Behandlung |
|---|---|
| **M-1** Token auf stdout, Einmalcode in `argv` | **aufgelöst:** 1.1 (nichts in stdout/stderr/`argv`/Container-Log; Code nur auf Tastendruck über `/dev/tty`, 30 s, einmal; kein Starter), Abschnitt 0 (neue Zeile „Agent mit Shell“, Restrisiko benannt), T-2 |
| **M-2** `stamp`, `set_limits`, Gegenmaßnahmen außerhalb des Browsers | **aufgelöst:** 2.4 (`stamp` gestrichen), 2.1 (`deny→elicit` widening), 2.5 (Bereiche), 3.4 C4 (`inbox_not_startable`), 4.6 (Meldung immer an, `manage_escalate_after` Standard 0), T-11, T-22. Von den drei Vorschlägen des Reviews: (i) Meldung als Terminalzeile übernommen, Systembenachrichtigung nur Empfehlung; (ii) **geändert:** nicht „2 je 10 Minuten“, sondern N in Folge (Entscheidung des Auftraggebers); (iii) `--manage-narrow-only` **nicht übernommen** (13) |
| **M-3** Probe/„Aufnehmen“ | **aufgelöst, in `[M5]` verschoben:** 8.2 (Bindung an offenen `add_server`-Vorschlag, Isolation, Gesamtlimit, eine Probe, Prozessgruppe), 8.1 (Platzhalter), T-26; **braucht die kurze zweite Prüfung** |
| **M-4** Manage-Daten im sandbox-beschreibbaren `state_dir` | **aufgelöst:** 1.2 (`manage_dir`, Lagepüfungen, nie in einer Sandbox), Abschnitt 0 (Linux liest den Schlüssel: kein Verlass auf Geheimhaltung, sondern auf Schreibisolation), T-19; **braucht die kurze zweite Prüfung** |
| **M-5** Standard-`state_dir` hängt am Policy-Hash | **aufgelöst:** 1.2 (`manage_dir` nie am Policy-Hash), 1.5 und 3.4 C4 (`state_dir_would_move`), T-19. Bestätigt in `config.py:159` und `inbox.py:254` |
| **M-6** `apply`: Prüfung vor Sperre, Sperrdatei, Fremdschreiber, Pfadtausch | **aufgelöst:** 4.4 (verbindlicher Ablauf, Sperrordnung L1→L2, feste Sperrdatei, `dir_fd`, `O_NOFOLLOW`, Vorher-Nachher-Vergleich, Fehlerfolgen-Tabelle, benannte Grenzen), 1.3, T-15, T-16; **braucht die kurze zweite Prüfung** |
| **M-7** Vorschlagsdatei | **aufgelöst:** 4.1 (Inhalt, nur `ops` + `new_text`, kein gespeicherter Diff, MAC-Umfang, Einmaligkeit, Limit 400 KB, 51. Vorschlag → `too_many`), T-13. **Abweichung:** das Review nannte 300 KB; bei 256 KB Policy ergibt Base64 rund 342 KB, daher 400 KB; **braucht die kurze zweite Prüfung** |
| **M-8** `display_sha256` | **aufgelöst:** 4.2 (reiner SHA-256 über `changes` + `notes`, vom Frontend aus dem Gerenderten berechnet, bindet an Konsistenz, nicht an einen Menschen; keine Kürzung, keine Maskierung von Namen/Domains; `unrated`), 10.1 Punkt 9, T-13, T-14 |
| **M-9** Textchirurgie | **aufgelöst:** Abschnitt 3 (Lexer verlangt, `splitlines()` verboten, **bestätigt** mit `\x85`; Zeichen-Whitelist 2.2; drei Primitive; Kommentar-Zuordnung 3.3; Zeilenenden/BOM), T-5, T-6, T-7; **braucht die kurze zweite Prüfung** |
| **M-10** Selbstprüfung | **aufgelöst:** 3.4 (C1 Rohdaten, C2 Diff-Orakel von Hand, C3 Byte-Prüfung, C4 Startvoraussetzungen; Unabhängigkeit der Module), 3.5, T-8, T-9; **braucht die kurze zweite Prüfung** |
| **M-11** `manage_confirm` nicht eingestuft | **aufgelöst:** 1.4, 10.1 Punkte 1 und 2 als Voraussetzung **vor M2**, T-12 |
| **M-12** Einstufung, Tabelle falsch, Lücken, Wiederauferstehung | **aufgelöst, mit einer Einschränkung des Befunds:** Tabelle korrigiert (2.1: `deny→elicit/inbox` widening, `elicit↔inbox` = `changed`), `changed` als dritte Anzeigeklasse (4.2), `remove_server` räumt `allow_resources`/`allow_prompts` mit ab (2.3 Punkt 7), Anforderungsliste 10.1 (Punkte 3 bis 7), T-10, T-11. **Teilweise abgelehnt:** die Übersichtszeile des Reviews, `policydiff` lasse „Schutzschalter“ unklassifiziert, stimmt für die Felder aus Punkt 4 des Befunds (bestätigt, 0 Treffer), **nicht** für die Schalter in `[controls]` (`control_off`/`control_on` und `approval_*` sind eingestuft, `policydiff.py`). Die Closed-List macht die offenen Felder über die Seite ohnehin nicht änderbar (3.4 C1) |
| **M-13** `add_egress`-Grammatik | **aufgelöst:** 2.2 (kein Platzhalter, `host_allowed` bestätigt, mindestens zwei Labels wegen Schemata `file`/`data`/`*` und TLD, kein IP-Literal, keine IDN, Public-Suffix-Liste, Länge, Dialogtext „alle Subdomains“), T-5 |
| **M-14** `scan_ref` und angreiferbeeinflusste Funde | **aufgelöst, in `[M5]`:** 8.1 (Listing vom Server, `scan_ref` mit `config_path`/`scope`/`command_sha256`, Befehl beim Vorschlag ausgeschrieben, `--scan-root` Standard Policy-Verzeichnis, Projektdatei-Warnung, nicht aufnehmbare Funde, `env`-Hinweis), T-26. Bestätigt: `scan.sources` liest `.mcp.json` bis zum Home; **braucht die kurze zweite Prüfung** nur gemeinsam mit M-3/M-15 vor M5 |
| **M-15** Schreibweg für den Lock | **aufgelöst, in `[M5]`:** 8.3, 8.4 (`lock_server` aus gespeichertem Probe-Ergebnis, Sicherung, `lock_changed`, Rückgängig), T-26 (`lock_server` aus gespeichertem Ergebnis); T-25 läuft ohne Lock-Schreibweg der Seite (Lock per CLI); **braucht die kurze zweite Prüfung** |
| **M-16** Terminal-Modus | **aufgelöst:** 4.5 (kein Code, kein HTTP-Weg, `mcpwarden-gate apply` über `/dev/tty`, Exit-Codes), 4.6, T-21; die „Wer unbedingt einen Code will“-Variante des Reviews ist **nicht übernommen** (kein Code in Version 1); **braucht die kurze zweite Prüfung** |
| **M-17** Protokoll | **aufgelöst:** Abschnitt 5 (zweiphasig, Abgleich, `policy_observed`, `old`/`new` für Nicht-Geheimnisse, HMAC je Zeile, `audit_name`, Verbindung zu `logmodel` als M2b; bestätigt, dass „Policy geändert“ im Code nicht existiert), 4.4 A8/A12, T-16, T-17; **braucht die kurze zweite Prüfung** |
| **M-18** Abnahme | **aufgelöst:** Abschnitt 11 (jeder Negativfall des Reviews hat einen Test, Haken `H1..H9`, Zeile 13 geteilt in T-25 automatisiert und T-27 manuell, Screenshots/Review als Nicht-Tests T-27/T-28, Marker-Regel T-20) |
| **M-19** Mehrdeutigkeiten | **aufgelöst:** 2.3 (alle 13 Punkte als Tabelle), 6.2 (Fehlercodes mit HTTP), 6.3 (Größen) |
| **M-20** Endpunkte (nit) | **übernommen:** `Sec-Fetch-Site` (6.1: Code weist heute nur `cross-site` ab, bestätigt in `server.py`; Verschärfung nur für Manage-Pfade), CSRF zählt nicht als Schutz gegen Token-Besitzer, getrennte Rate-Eimer, Anzeige nach `apply` neu laden (4.4 A13, 7), `DELETE` und `Allow` (6.1) |
| **M-21** Sicherungen/Rückgängig (nit) | **übernommen:** 4.7 (Quelle = Sicherung der letzten Protokollzeile mit Hash-Prüfung, Redo, Rotation mit 30-Tage-Ausnahme, Obergrenze, eindeutige Namen, Geheimnisse im Ruhezustand entschieden), 1.3 (`st_nlink`) |
| **M-22** Docker/macOS/Windows (nit) | **übernommen:** 9 (Einzeldatei-Mount, `flock` über Host und Container als Grenze, kein `scan`/Probe im Container, uid, `tty`), 0 und 1 (Windows nicht unterstützt) |
| **M-23** verwechselbare Namen (nit) | **übernommen:** Whitelist 2.2 löst `allow_tool`; Listen markieren Namen außerhalb der Whitelist (7), kein Freigabeknopf |

### 15.2 Wo ich vom Review abweiche oder etwas nicht bestätigen konnte

- **M-12, Übersichtszeile:** Schutzschalter in `[controls]` sind eingestuft (siehe oben); nur die in Punkt 4 genannten Felder fehlen.
- **M-7, Größe:** 300 KB reicht für die Obergrenze der Policy (256 KB) nicht; 400 KB.
- **M-2 (ii):** Eskalation als „N in Folge“ (Auftraggeber), nicht als Zeitfenster.
- **M-2 (iii), M-16 (Code-Variante):** nicht übernommen, begründet oben.
- **M-4, Linux:** der Vorschlag des Reviews, `manage_dir` nie in eine Sandbox zu binden, löst Schreibangriffe, **nicht** das Lesen des Schlüssels unter Linux (`--ro-bind / /`). Die Spec behauptet keine Geheimhaltung, sondern stützt sich auf Schreibisolation (Abschnitt 0, 1.2, 5). Offen bleibt, ob das macOS-Profil (`(allow file-write-data)` unqualifiziert) mehr zulässt; **nicht belegt**, deshalb kein Verlass auf die Sandbox (10.1 Punkt 10).
- **M-1:** Das Review nannte als eine Möglichkeit „`--no-open` mit `--manage` verbieten“. Gewählt wurde die zweite: Code auf Tastendruck über `/dev/tty`, kein Starter. Ohne Terminal startet `--manage` nicht (Kosten, 1.1).
- **Nicht nachgestellt:** die Aussagen zu `flock` über virtiofs (M-22) und die genaue Reichweite von `file-write-data` unter macOS sind **plausibel, nicht vorgeführt**; sie stehen als Grenzen, nicht als Zusagen.

### 15.3 Teile, die die kurze zweite Prüfung brauchen (`[R2]`)

Das Review nennt M-3, M-4, M-6, M-7, M-9, M-10, M-15, M-16, M-17; dazu kommen, weil sie neu sind, M-1 (1.1, neuer Zugangsweg) und die Eskalation. Zuordnung:

| Befund | Abschnitt |
|---|---|
| M-1 | 1.1 |
| M-3, M-14, M-15 | 8.1 bis 8.4 (vor M5, nicht vor M2) |
| M-4 | 1.2, 1.5 |
| M-6 | 4.4, 4.7 |
| M-7 | 4.1 |
| M-9 | 2.2, 3.1 bis 3.3 |
| M-10 | 3.4, 3.5 |
| M-16 | 4.5 |
| M-17 | 5 |
| Eskalation, Meldung | 4.6 |

**Vor Code für M2** sind die Abschnitte 1.1, 1.2, 1.5, 2.2, 3, 4.1, 4.4, 4.5, 4.6, 5 zu prüfen; die Abschnitte 8.1 bis 8.4 erst vor M5.
