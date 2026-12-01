# Zweites Review der Spec `docs/SPEC-manage.md` (Fassung 2)

Stand: 01.12.2026. Rolle: unabhängiger adversarialer Spec-Reviewer (nur Bericht; weder Spec noch Code geändert). Gegenstand: Fassung 2 von `docs/SPEC-manage.md` (642 Zeilen, `origin/main` @ `a11e954`). Gelesen: die ganze Spec, `docs/manage-spec-review.md` (23 Befunde), `docs/PLAN-reichweite.md`, `docs/SPEC-inbox.md`, `AGENTS.md`. Gegen den Code geprüft: `policydiff.py`, `config.py`, `policy.py`, `pinning.py`, `inbox.py`, `sandbox.py`, `stdio.py`, `gateway.py` (`start`, `_start_stdio_upstream`, `_check_resource_egress`), `scan.py` (`sources`, `_tname`, `protect_free`), `__main__.py` (`_tty_confirm`, `_lock_one`, `add`/`update`), `audit.py` (`audit_name`), `ui/src/mcpwarden_ui/server.py` und `__main__.py`, `inbox.py` der UI.

Nicht neu verhandelt (entschieden): Bestätigung erweiternder Änderungen per Klick (`manage_confirm = click|terminal`), Repo privat, Docker darf Policy/State beschreibbar mounten, GitHub-CI aus, Einstellungsseite zuerst. Bewertet werden nur die Folgen.

Legende: **CONFIRMED** = im Spec-Text oder im Code gesehen oder vorgeführt (Fundstelle genannt); **PLAUSIBLE** = abgeleitet, nicht vorgeführt. **important** = vor dem ersten Code in der Spec zu klären; **nit** = klein. Zusatz **[nur M5]**: wichtig, aber erst vor Stufe M5 zu lösen.

Vorgeführt habe ich (Skripte lagen im Scratchpad, nicht im Repo): (1) `tomllib` kann Kopf-definierte, Punktschlüssel-definierte und Inline-Tabellen nicht unterscheiden (R2-7); (2) unter macOS erlaubt das Profil aus `sandbox.py` einem Sandbox-Prozess, **bestehende** Dateien außerhalb des `state_dir` zu überschreiben (R2-3); (3) `re.match(r"^…$")` akzeptiert ein angehängtes `\n`, `fullmatch` nicht; `urlparse("example.com://x").scheme == "example.com"`.

## Übersicht

| ID | Schwere | Status | Kurzfassung |
|---|---|---|---|
| R2-1 | important | PLAUSIBLE | „Enter“ im Terminal ist keine Menschenprüfung: wer ins Terminal tippen **und** es lesen kann, löst den Login selbst aus; der Restrisiko-Satz in Abschnitt 0 beschreibt nur ein Rennen |
| R2-2 | important | CONFIRMED | Jeder Einmalcode liefert denselben Dauer-Token; ein abgefangener Login bleibt gültig, auch wenn die Person „es merkt“; 5 falsche Codes machen jeden Login unmöglich |
| R2-3 | important | CONFIRMED (vorgeführt) | macOS-Profil `(allow file-write-data)` ohne Filter: ein Sandbox-Server überschreibt bestehende Dateien überall (Policy, `manage.key`, Log, Sicherungen); die „Schreibisolation“ in Abschnitt 0, 1.2 und 5 gilt dort nicht |
| R2-4 | important | CONFIRMED | Eskalation zählt Anwendungen, nicht Erweiterungen: ein Paket mit 20 Operationen ist ein Zähler-Schritt; Zählregel für Zeilen anderer Art undefiniert; die Ablehnung von `--manage-narrow-only` ist falsch begründet |
| R2-5 | important | CONFIRMED | Protokoll: abgebrochene Schlusszeile, ungültige Kette, verlorener Schlüssel haben keinen Reparaturweg; Verhalten von `apply` bei ungültiger Kette undefiniert |
| R2-6 | important | CONFIRMED | A11: Fehler beim `fsync` des Verzeichnisses **nach** erfolgreichem `os.replace` wird als „aborted“ protokolliert; Absturzfolgen (Temp-Dateien mit der ganzen Policy, Sicherungswaisen, SIGTERM bei `daemon_threads`) fehlen in der Tabelle |
| R2-7 | important | CONFIRMED (vorgeführt) | Lexer-Gegenprobe („explizit definierte Tabellen aus `tomllib`“) ist nicht berechenbar; T-7 ist so nicht testbar |
| R2-8 | important | CONFIRMED | Array-Eingriffe (Trennzeichen, Zeilenumbruch, Einrückung) nicht byte-genau definiert; T-6 (blinde Golden-Dateien) nicht schreibbar |
| R2-9 | important | CONFIRMED | Orakel C2 und Paketregeln: Operationen im selben Paket, die sich aufheben (`allow_tool` + `remove_server`), erzeugen falsche C2-Ablehnungen; Widerspruch 3.5 gegen 10.1 Punkt 6 |
| R2-10 | important | CONFIRMED | Protokollzeile trägt `old`/`new` von `server_removed`: `policydiff._server_summary` enthält den (nur heuristisch maskierten) Startbefehl; widerspricht „Nie: Befehlsargumente“ |
| R2-11 | important | CONFIRMED | Terminal-Modus beweist „kein HTTP“, nicht „Mensch am Terminal“; Zähler-Reset und Anzeige beim CLI-`apply` sind unscharf; 4.5/T-21 versprechen mehr als sie halten |
| R2-12 | important | CONFIRMED | Abnahme: Tests ohne Stufenmarke, `H1..H9` gegen 10 Schritte, Absturztests nur als Ausnahme, T-2 und T-9 teils tautologisch, T-8/T-15 falsch formuliert |
| R2-13 | important | CONFIRMED | Eigenschaften ohne Test (Token-Rotation, Hintergrundbetrieb, abgebrochene Protokollzeile, `used/`-Wachstum, Temp-Waisen, Batch-Eskalation, Signal bei `apply`, `manage_dir` per Pfad statt `dir_fd`) |
| R2-14 | important | CONFIRMED | M2 ist nicht „klein“; Voraussetzungen und Reihenfolge (PLAN V2/V4, `__main__.py`, `docs/manage-limits.md`) unvollständig; Zerlegung in M2a/M2c empfohlen |
| R2-15 | nit | CONFIRMED | Login-Thread: Hintergrund-Prozessgruppe, `EIO`/SIGHUP, SIGTSTP nicht behandelt |
| R2-16 | nit | CONFIRMED | `manage.key`: `O_EXCL` allein lässt den Zweitstarter einen halben Schlüssel lesen (die Inbox löst das mit Temp + `link`) |
| R2-17 | nit | CONFIRMED | `L1` ohne Zeitlimit, `used/` ohne Obergrenze, Rate-Limit-Sperre trifft die Person |
| R2-18 | nit | CONFIRMED | `add_egress`: Domain ist zugleich URI-Schema für Resources; „vergleichbare“ Public Suffixe unbestimmt |
| R2-19 | nit | PLAUSIBLE | `manage_dir`-Lageregeln: Standardstart aus `~` scheitert, Symlink-Komponenten (stow/Nix), Docker-Desktop-Modusbits |
| R2-20 | nit | CONFIRMED | `display_sha256`-Kanonisierung: was wird gehasht (DOM oder Antwort), Randfälle, WebCrypto nur im sicheren Kontext |
| R2-21 | nit | PLAUSIBLE | Hardening: schreibgeschützte Policy (`chmod 444`) als Notaus respektieren |
| R2-22 | nit | CONFIRMED | Kleine Mehrdeutigkeiten (`expired`/`not_found`, `busy` ohne Exit-Code, `notes_sha256`, Bindung an den Policy-Pfad, Groß-/Kleinschreibung und Duplikate bei `remove_egress`) |
| R2-23 | nit | CONFIRMED | Widersprüche zum PLAN (drittes beschreibbares Verzeichnis, M3-Inhalt, V2/V4-Reihenfolge) |
| R2-24 | nit | PLAUSIBLE | `state_dir_moves` nur als Hinweis: unter Linux bricht `bwrap --bind` bei fehlendem Zielverzeichnis |
| R2-25 | nit | PLAUSIBLE | Hostile `gateway.toml`: Lexer muss linear laufen und gegen das `toml-test`-Korpus geprüft werden |
| R2-26 | important | CONFIRMED | Befund-Zuordnung: M-1-Zeile widerspricht 1.1; M-2/M-3/M-6/M-17 „aufgelöst“ ist zu stark; Ablehnung von `--manage-narrow-only` falsch begründet |
| R2-27 | important [nur M5] | CONFIRMED | Probe: `sandbox = "auto"` fällt still auf „ohne Sandbox“ zurück; `npx` braucht Netz; `RLIMIT_NPROC` ist je Benutzer; 20 s zu kurz für den Normalfall |
| R2-28 | important [nur M5] | CONFIRMED | `lock_server`: der bestehende Lock-Schreiber nimmt eine **dritte** Sperre (`mcp.lock.json.lock`); „nichts anderes wird gehalten“ stimmt nicht mehr |
| R2-29 | important [nur M5] | CONFIRMED | `scan_ref`/Funde: Elternverzeichnis-Wanderung ab dem Policy-Ordner, Geheimniserkennung nur heuristisch, `command_sha256` bindet nicht an den späteren Start |

---

## A. Wichtige Befunde zu den `[R2]`-Teilen

### R2-1 (important, PLAUSIBLE): „Enter im Terminal“ ist kein Nachweis, dass die Person da ist

**Stelle:** Abschnitt 0, Zeile „Agent mit Shell oder Terminal-Lesezugriff“: „Zugang nur über einen **Einmalcode, der erst auf Tastendruck im Terminal entsteht** … **Restrisiko:** wer das Terminal in genau diesen 30 s live liest oder die Prozessliste pollt, während die Person den Link öffnet, kann den Code vor ihr einlösen; die Person merkt es, weil ihr Browser dann scheitert.“ Dazu 1.1 Punkt 4: „Jede eingegebene Zeile (Enter) erzeugt … einen neuen Einmalcode“.

**Szenario:** Das Restrisiko ist als **Rennen gegen die Person** beschrieben. Es gibt eine Klasse von Werkzeugen, die das Rennen nicht braucht: alles, was Tasten **in** dieses Terminal schicken und dessen Inhalt lesen kann (`tmux send-keys` plus `capture-pane`, ein IDE-/Agentenwerkzeug „im Terminal ausführen/Terminal lesen“, AppleScript für Terminal.app und iTerm, `docker attach`/`docker exec` bei `tty: true`). Solche Werkzeuge gibt es in der Arbeitsumgebung dieses Projekts selbst. Der Agent sendet `\n`, liest die Zeile `open http://…/#c=<code>`, löst den Code über `GET /api/v1/handoff` ein und hat den Token, ohne dass die Person etwas getan hat und ohne dass ihr Browser scheitert. Die Spec behauptet für die Zeile „Agent mit Shell“ eine Schranke, die für „Terminal-Schreiber“ nicht existiert. Was 1.1 tatsächlich leistet, ist enger (und trotzdem wertvoll): Es schützt gegen Angreifer **ohne** Eingabe- und Lesezugriff auf genau dieses Terminal (Shell mit Lese- aber ohne Schreibrechten, Shell in einer Sandbox mit Loopback, die den Port erreicht, fremde Webseiten, `curl` ohne Token, `ps`/`docker logs`-Leser).

**Vorschlag (Spec):**
1. Abschnitt 0, Zeile umformulieren: „Verteidigt wird gegen Prozesse, die den Port erreichen, aber **weder in das Terminal des Dashboards tippen noch dessen Ausgabe lesen** können. Ein Werkzeug mit Eingabe **und** Lesezugriff auf dieses Terminal löst den Login selbst aus (Enter ist keine Menschenprüfung). `manage_confirm = "terminal"` hilft dagegen nicht (R2-11).“
2. Empfehlung ergänzen: `--manage` in einem Terminalfenster starten, das kein Agentenwerkzeug steuert (kein IDE-integriertes Terminal, kein tmux-Server, den der Agent erreicht).
3. Gegenmaßnahme, die den Fall wenigstens **sichtbar** macht: R2-2 (jede Einlösung wird gemeldet, Token wechselt).
4. In `docs/manage-limits.md` an erster Stelle, in M2 als Lieferung führen (R2-14).

### R2-2 (important, CONFIRMED): Ein Token für alle Logins, kein Widerruf, Login-DoS durch fünf Fehlversuche

**Stelle:** 1.1 Punkt 4: „Die Seite löst den Code über den bestehenden Weg `GET /api/v1/handoff` (Header `X-Handoff`) ein. TTL 30 s, einmal einlösbar, Fehlversuche wie bisher (`Handoff.MAX_FAIL`).“ Abschnitt 0: „die Person merkt es, weil ihr Browser dann scheitert“.

**Beleg:** `server.py`: `_handoff` antwortet mit `srv.token`, einer Konstante des Prozesses; `Handoff.redeem` zählt jeden falschen Versuch (`self._fails += 1`) und verwirft den Code bei `MAX_FAIL = 5`.

**Szenarien:**
1. **Der Token ist für jeden Login derselbe.** Löst ein Angreifer den Code vor der Person ein, scheitert deren Browser; die Person drückt Enter, löst einen neuen Code ein und arbeitet weiter. Der Angreifer hält denselben Token und behält ihn bis zum Prozessende. „Die Person merkt es“ ist also kein Schutz, sondern ein Hinweis ohne Folge. Einlösungen werden nirgends gemeldet.
2. **Login-DoS:** Jeder lokale Prozess, der den Port erreicht (auch die Shell in einer Sandbox mit Loopback), sendet in einer Schleife falsche Codes. Sobald ein Code existiert, sind fünf Fehlversuche schnell erreicht; der Code ist verbraucht, bevor die Person ihn einfügt. Mit `--manage` ist das der **einzige** Zugang, vorher gab es zusätzlich die gedruckte `#t=`-Adresse.
3. Der Token hat keine Leerlauf- oder Gesamtlaufzeit.

**Vorschlag (Spec 1.1, zusätzlicher Punkt 7):** Mit `--manage` (a) erzeugt jede erfolgreiche Einlösung einen **neuen** Sitzungs-Token (`secrets.token_urlsafe(32)`) und macht den vorigen ungültig (höchstens eine aktive Sitzung); (b) jede Einlösung schreibt eine Zeile auf stderr **und** `/dev/tty`: `mcpwarden-ui: browser login HH:MM:SS (previous session ended)`; (c) Fehlversuche verwerfen den Code **nicht**, sondern werden begrenzt (z. B. global 1 Versuch/s) und gezählt, die Zahl steht auf `/dev/tty`; 128 Bit Entropie machen Raten ohnehin aussichtslos; (d) der Token verfällt nach 30 Minuten ohne Anfrage (nur Manage-Endpunkte; **Kosten:** neuer Enter nach Pause). Test: T-2 um Rotation, Meldung und Fehlversuch-Grenze erweitern.

### R2-3 (important, CONFIRMED, vorgeführt): macOS-Profil erlaubt das Überschreiben bestehender Dateien; „Schreibisolation“ ist dort falsch

**Stelle:** Abschnitt 0, Zeile „Ein Server mit Dateizugriff“: „… sondern auf **Schreibisolation**: wer nur lesen kann, kann keinen Vorschlag und keine Protokollzeile ablegen.“ Abschnitt 5: „er kann die Kette also auch mit Schlüssel nicht neu schreiben“. 10.1 Punkt 10: das macOS-Profil enthält „ein unqualifiziertes `(allow file-write-data)` … seine Reichweite ist hier nicht belegt, **diese Spec verlässt sich deshalb nicht auf die Sandbox**“.

**Beleg:** `sandbox.py`, `_MACOS_PROFILE_TEMPLATE`: `(allow file-write-data)` ohne Filter. Vorführung unter macOS 15 mit `sandbox-exec -p`, Profil wie das der Vorlage (nur `file-read*` offen, weil Lesen hier nicht die Frage ist), Aufruf `/bin/sh -c 'echo OVERWRITE > <bestehende Datei>'`: **erlaubt** (Datei wurde überschrieben), ebenso `>>` (Anhängen); neue Dateien anlegen: verweigert; Kontrolle ohne die Zeile: alles verweigert. Der erste Versuch mit dem unveränderten Profil brach ab, weil der Prozess mit den engen Leserechten nicht startete; die Schreibsemantik hängt davon nicht ab.

**Szenarien (macOS, `sandbox = "auto"|"strict"`):**
1. Ein Sandbox-Server überschreibt `gateway.toml` direkt (Besitzer = derselbe Benutzer). Das ist ein bestehendes Loch der Sandbox, aber es entwertet alles, was die Spec über „Policy ändert sich nur über den bestätigten Weg“ sagt.
2. Er überschreibt `manage.key` mit 32 selbst gewählten Bytes (Schlüssel unlesbar, aber blind überschreibbar) und danach `manage-log.jsonl` mit einer neuen, zum neuen Schlüssel passenden Kette. Das ist genau der Neuschreib-Angriff, den Abschnitt 5 für ausgeschlossen erklärt.
3. Er zerstört `backups/*.toml` (Rückgängig fällt aus), hängt Müll an das Protokoll (Kette ungültig, R2-5), beschädigt offene Vorschläge.
Für Linux gilt das nicht (`--ro-bind / /`), dort ist der Schlüssel dagegen lesbar. Je Plattform hält also nur **eine** Hälfte der Isolation; die Spec stellt es in der Zeile für „Server mit Dateizugriff“ als gelöst dar. Für Server mit `sandbox = "none"` (Standard) gibt es keinerlei Isolation, das steht dort richtig.

**Vorschlag:**
1. Vor M2 ein Zeilen-Fix und ein Test in `sandbox.py`: `(allow file-write-data (literal "/dev/null") (literal "/dev/dtracehelper") (literal "/dev/tty"))` o. ä. (an echten Servern prüfen), dazu ein macOS-Test „Sandbox-Prozess kann eine bestehende Datei außerhalb des `state_dir` nicht verändern“.
2. Bis dahin Abschnitt 0 (Zeile 5), 1.2 und 5 ehrlich: „Linux: Schlüssel lesbar, nicht schreibbar. macOS (aktuelles Profil): Dateien in-place überschreibbar, Schlüssel nicht lesbar. `sandbox = "none"`: weder noch.“ Satz in 5 über „nicht neu schreiben“ streichen oder auf Linux einschränken.
3. T-17 erhält den Fall „Protokoll vom Sandbox-Prozess verändert“ nur dort, wo der Test die Plattform tatsächlich nachstellen kann.

### R2-4 (important, CONFIRMED): Eskalation zählt Anwendungen statt Erweiterungen und lässt Zeilenarten offen

**Stelle:** 4.6: „Der Zähler ist die Anzahl **aufeinanderfolgender** erfolgreicher `policy_changed`-Zeilen mit `confirm = "click"` und `widening = true` am **Ende** des Protokolls … **Wirkung:** begrenzt die Kette „vier unauffällige Einzelschritte“ auf N.“ Abschnitt 0: „auch in mehreren einzeln unauffälligen Schritten (Beispiel: Ziel hinzufügen, Kommunikations-Tool freigeben, später Wirkung ändern)“.

**Szenario:** Ein Vorschlag darf bis zu 20 Operationen tragen (6.3) und zählt als **eine** `policy_changed`-Zeile. Ein Agent, der selbst klickt, legt **ein** Paket an: `add_egress attacker.example` plus `allow_tool` in drei Profilen für `mail.send_email`. Das ist ein Zähler-Schritt; mit `manage_escalate_after = 2` bleibt Platz für einen zweiten solchen Paket-Schritt. Die „Wirkung“ in 4.6 gilt also für die Anzahl der Anwendungen, nicht der erweiterten Rechte; die Kette „Ziel, Tool, Wirkung“ passt in einen Klick. Der Dialog zeigt alles, aber gegen einen Agenten, der den Dialog selbst bestätigt, ist die Anzeige gleichgültig.

Zweitens ist die Zählregel für andere Zeilenarten offen: `policy_change_intent`, `policy_change_aborted`, `policy_observed` (auch `expected: false`), Zeilen mit `kind: "undo"`, `via: "startup"`. „Am Ende des Protokolls“ und „aufeinanderfolgend“ lassen sich so lesen, dass eine eingestreute `aborted`- oder `observed`-Zeile den Zähler zurücksetzt (oder nicht). Ein Builder muss raten; ein Angreifer, der solche Zeilen provozieren kann, hat dann einen Reset.

**Vorschlag (4.6):**
1. Zähler = **Summe der `widening`-Einträge** in den `changes` aller `policy_changed`-Zeilen mit `confirm = "click"`, rückwärts gelesen bis zur ersten `policy_changed`-Zeile mit `confirm = "terminal"`. Ein Vorschlag, dessen Einträge den Zähler über `N` heben würden, bekommt schon beim Anlegen `confirm = "terminal"` (`confirm_reason: "escalation"`).
2. Regel für Zeilenarten ausdrücklich: gelesen werden **nur** `policy_changed`-Zeilen; alle anderen Ereignisarten werden übersprungen und setzen nichts zurück.
3. Option für den Auftraggeber (kein Neuverhandeln des Klicks, nur Eskalationsverhalten): unter Eskalation bleiben Vorschläge **ohne** `widening`-Eintrag per Klick anwendbar (sie können nur verengen; sonst blockiert die Eskalation das schnelle Zurücknehmen im Browser).
4. Test T-22 erweitern: Paket mit 20 erweiternden Operationen bei `N = 2` wird `terminal`; eingestreute `aborted`/`observed`-Zeilen ändern den Zähler nicht.

### R2-5 (important, CONFIRMED): Protokoll ohne Reparaturweg und ohne Verhalten bei ungültiger Kette

**Stelle:** Abschnitt 4.4, Fehlertabelle, Zeile A8: „evtl. unvollständige Zeile wird beim Abgleich verworfen“. 4.6: „Ist die Kette des Protokolls ungültig, gilt der Zähler als ≥ N (fail-closed).“ 4.7: Rückgängig nur, wenn „die letzte Zeile `policy_changed` ist … und die Zeile gültigen HMAC hat“.

**Szenario:** (a) Kill oder volle Platte mitten im `write` der `intent`-Zeile hinterlässt eine Schlusszeile ohne `\n`. „Verworfen“ ist bei einer Datei, die nur mit `O_APPEND` geöffnet wird, nicht ausführbar; wird sie nur ignoriert, hängt die nächste Zeile an den Rest an und die Kette ist **dauerhaft** ungültig. (b) Mit `N > 0` bekommt dann jeder neue Vorschlag, auch Rückgängig, `confirm = "terminal"`, und niemand kann die Kette reparieren. (c) Was `apply` bei ungültiger Kette tut (weiterschreiben? verweigern?), steht nirgends; ebenso bei fehlendem oder ersetztem `manage.key` (alle HMACs ungültig). (d) Ein Sandbox-Prozess unter macOS kann Müll anhängen (R2-3), ein einziger Byte genügt, um die Funktion dauerhaft auf Terminal zu zwingen.

**Vorschlag (Abschnitt 5):**
1. Jede Zeile mit **einem** `os.write` (Zeile plus `\n`); bei Kurzschreibung oder `ENOSPC`: unter L2 mit `ftruncate` auf die vorige Länge zurück, sonst `write_failed`.
2. Beim Öffnen unter L2: endet die Datei nicht auf `\n`, wird der Rest nach `manage-log.torn-<UTC-ms>` kopiert und die Datei auf das letzte `\n` gekürzt (dafür `O_RDWR`, nicht nur `O_APPEND`), danach Zeile `log_repaired` mit der Länge des Rests.
3. Ungültige Kette in der Mitte: `apply` über HTTP verweigert (`write_failed`, Grund `log_broken`); `mcpwarden-gate manage-log --repair` (nur Terminal, `/dev/tty`-Rückfrage) archiviert das Protokoll als `manage-log.broken-<UTC-ms>`, schreibt eine neue Genesis mit `log_reset` (Hash der letzten gültigen Zeile des Archivs) und setzt den Zähler auf „≥ N“, bis eine Terminal-Anwendung erfolgt ist. Gleicher Weg bei Schlüsselverlust (neuer Schlüssel, alte Sicherungen und Vorschläge bleiben lesbar, Vorschläge verfallen).
4. T-16/T-17: abgebrochene Schlusszeile, ungültige Mitte, fehlender Schlüssel, je mit Reparatur.

### R2-6 (important, CONFIRMED): A11 und die Fehlertabelle

**Stelle 4.4 A11:** „`os.replace(temp, name, src_dir_fd=dirfd, dst_dir_fd=dirfd)`, dann `fsync(dirfd)`. Fehler (z. B. `EBUSY`) → Temp löschen, `policy_change_aborted`, `write_failed`.“ Dazu die Fehlertabelle und 4.4 „Zustand nach einem Fehler“.

**Befunde:**
1. **Logikfehler:** Scheitert `fsync(dirfd)` **nach** erfolgreichem `os.replace` (auf FUSE/virtiofs/Docker Desktop kann `fsync` eines Verzeichnisses `EINVAL`/`ENOTSUP` liefern; auch `EIO`), steht die neue Policy bereits an ihrem Platz, die Spec protokolliert aber `aborted` und meldet `write_failed`. Folge: Protokoll sagt „nicht geändert“, Policy ist geändert; beim nächsten Start erscheint die eigene Änderung als Fremdänderung (`policy_observed expected:false`), die Person wiederholt und bekommt `stale`. Auf Docker Desktop wäre **jedes** `apply` betroffen.
2. **Absturzzeilen fehlen:** Die Tabelle nennt Fehler, nicht Abstürze. Offen: Abbruch nach A7 (Sicherung ohne Protokollzeile: Sicherungswaise, zählt gegen die Obergrenze 300), nach A9/A10 (Temp-Datei `.gateway.toml.mwg-*.tmp` im Policy-Ordner, mit der **ganzen** Policy samt `env`/`http_headers`-Werten, 0600, in einem Repo-Ordner, der vielleicht ins Git geht). Nichts räumt sie auf; nur der eigene Fehlerpfad löscht sie.
3. **SIGTERM/SIGINT:** `UIServer` ist `daemon_threads = True`, `block_on_close = False` (`server.py`); `stop` startet `shutdown_all` in einem Thread. Ein Beenden während `apply` tötet den Handler-Thread an beliebiger Stelle zwischen A6 und A12.

**Vorschlag:**
1. A11 zerlegen: nach **erfolgreichem** `os.replace` ist nichts mehr „aborted“. Scheitert danach `fsync(dirfd)`, wird `policy_changed` mit `dir_fsync: false` geschrieben und die Antwort ist `ok` mit Hinweis.
2. Beim Start und unter L2 bei jedem `apply`: eigene Temp-Dateien (`^\.<name>\.mwg-[0-9a-f]+\.tmp$`, regulär, Besitzer, älter als 10 Minuten) über `dir_fd` löschen; Sicherungen ohne Protokollzeile (`intent`) älter als 1 Stunde löschen oder als `orphan` zählen.
3. Signalbehandlung: Handler setzt ein Flag und wartet bis zu 10 s auf L1, ein laufendes `apply` wird nicht abgebrochen.
4. Tabelle um Zeilen für Prozessende nach A6, A7, A8, A9, A10 ergänzen; T-16 verlangt dafür echtes Prozessende (R2-12).

### R2-7 (important, CONFIRMED, vorgeführt): Die Lexer-Gegenprobe ist so nicht berechenbar

**Stelle:** 3.1: „Die Menge der Tabellenkopf-Pfade, die der Lexer findet, muss der Menge der **explizit definierten** Tabellen entsprechen, die sich aus `tomllib.loads(alt)` ergibt (implizite Obertabellen ausgenommen).“ T-7: „die Lexer-Kopfmenge gleicht der Menge expliziter Tabellen aus `tomllib` (Eigenschaftstest …)“.

**Beleg:** `tomllib.loads` liefert nur Dicts. `[servers.fs]\ncommand=["x"]`, `[servers]\nfs.command=["x"]` und `[servers]\nfs={command=["x"]}` ergeben **dasselbe** Dict; „explizit definiert“ ist daraus nicht ablesbar. Die Gegenprobe ist als geschrieben nicht umsetzbar, der Builder muss sie neu erfinden; T-7 ist nicht schreibbar.

**Vorschlag (3.1):** Definition ersetzen durch: Sei `T` die Menge der Pfade aller Dict-Knoten in `tomllib.loads(alt)`, `H` die Menge der vom Lexer gefundenen Kopfpfade (`[a.b]`; `[[a]]` als Listenknoten), `P(H)` ihre echten Präfixe. Verlangt: (1) jeder Pfad aus `H` ist ein Knoten in `T` (fängt „Kopf“ in Kommentar/String); (2) jeder Dict-Knoten aus `T` liegt in `H ∪ P(H)` (fängt Tabellen, die durch Punktschlüssel oder Inline-Tabellen entstanden); (3) der Lexer meldet Punktschlüssel und Inline-Tabellen als eigene Token, und ein Treffer unter einem Pfad, den eine Operation berührt, ist `cannot_edit_safely` mit Zeile. Sonst `cannot_edit_safely`. T-7 dann gegen das `toml-test`-Korpus (valide Dateien: Lexer muss `H` konsistent liefern oder ablehnen; ungültige: `tomllib` lehnt zuerst ab), siehe R2-25.

### R2-8 (important, CONFIRMED): Array-Eingriffe nicht byte-genau, T-6 nicht blind schreibbar

**Stelle:** 3.2 (A): „… die übrigen Elemente behalten ihren **Originaltext** (Quote-Art, Leerraum, Zeilenumbrüche, Einrückung, Schluss-Komma); ein neues Element kommt **ans Ende** als `"…"`.“ AGENTS.md: Der Spec-Tester schreibt Tests nur aus der Spec.

**Befund:** Nirgends steht, welcher Leerraum und welches Komma beim Entfernen eines Elements mit verschwindet, wo ein neues Element in einer einzeiligen Liste steht (`["a", "b"]`, `[ "a","b" ]`, `["a",\n "b"]`), wie es in einer mehrzeiligen Liste ohne/mit Schluss-Komma eingerückt wird, was aus einem leer werdenden Array wird. Die Policy des Repos hat sie alle (`egress_allow = ["yourcompany.example"]     # …`, `allow = [ … ]` auf einer Zeile, mehrzeilige Listen in den E2E-Vorlagen). Zwei korrekte Implementierungen liefern verschiedene Bytes; die Golden-Tests aus T-6 sind damit weder blind schreibbar noch prüfbar.

**Vorschlag (3.2, neuer Absatz „Arrays im Einzelnen“):** (a) einzeilig, Element anhängen: `, "x"` unmittelbar nach dem letzten Elementtoken (vor Leerraum und `]`); leeres `[]` wird `["x"]`. (b) einzeilig, Element entfernen: Elementtoken plus **folgendes** Komma und Leerraum bis zum nächsten Token; ist es das letzte, das **vorausgehende** Komma samt Leerraum; wird das Array leer, bleibt `[]`. (c) mehrzeilig, Element auf eigener Zeile: ganze Zeile (samt Zeilenende) entfernen bzw. neue Zeile hinter der letzten Elementzeile mit deren Einrückung, Schluss-Komma nur wenn die letzte Elementzeile eines hatte (dann bekommt auch die alte letzte Zeile ihr Komma). (d) mehrere Elemente auf einer Zeile im mehrzeiligen Array: `cannot_edit_safely`. (e) **mindestens acht Golden-Beispiele (Eingabe, Operation, Ausgabe) in die Spec schreiben**, die T-6 dann übernimmt.

### R2-9 (important, CONFIRMED): C2-Orakel: Paketregeln, Zusammensetzung, Widerspruch zu 10.1

**Stelle:** 3.4 C2: „… ist gleich einer **von Hand** aus den Operationen abgeleiteten Erwartungsmenge (3.5).“ 2.3 Nr. 2 (`conflict`). 3.5, Zeile `remove_server s`: „… Entfernte `allow_resources`/`allow_prompts`-Muster stehen **nicht** im Diff, solange `policydiff` sie nicht vergleicht (10.1)“; 10.1 verlangt Punkt 6 (Vergleich dieser Muster) **vor M2**; 14 (M2) wiederholt das.

**Befunde:**
1. **Pakete, die sich aufheben:** `allow_tool p s.t` gefolgt von `remove_server s` in einem Paket ist nach 2.3 Nr. 2 kein `conflict`. Der Nettodiff enthält den `profile_tool_added` nicht mehr, die Orakelsumme (je Operation) erwartet ihn: C2 lehnt ein legitimes Paket mit `selfcheck_c2` ab, der Dialog sagt dem Menschen nichts Verständliches.
2. Das Orakel für `remove_server` braucht den **alten Zustand** (welche Profile enthalten `s.*`); „nur aus den Operationen“ stimmt nicht. Das ist machbar, die Spec muss es sagen, sonst baut jemand das Orakel aus `policydiff` oder dem Modell nach (und verliert die Unabhängigkeit).
3. Das `(kind, path)`-Set verliert Vielfachheit; für `remove_server` mit zehn Einträgen im selben Profil ist das ein Element, richtig, aber nicht gesagt.
4. **Widerspruch:** Ist 10.1 Punkt 6 vor M2 umgesetzt, **vergleicht** `policydiff` die Muster; dann stehen neue `kind`-Werte im Diff, die 3.5 („kein anderer Eintrag“) ausschließt, und die Namen der Arten (`profile_resource_added/removed`, …) sind nirgends festgelegt.

**Vorschlag:** (a) Operationen in einem Paket müssen **disjunkte Schlüssel** haben: `("egress", d)`, `("allow", p, tool)`, `("server", s)`; `remove_server s` belegt `("server", s)` und alle `("allow", *, s.*)`; Überlappung ist `conflict`. (b) In 3.5 festhalten: „Orakel = Funktion (alter Rohzustand, Operationen)“ und die Vielfachheitsregel. (c) In 10.1 Punkt 6 die neuen Namen festlegen (`profile_resource_added/_removed`, `profile_prompt_added/_removed`, Pfade `("profiles", p, "allow_resources")` bzw. `"allow_prompts"`, Einstufung wie `profile_tool_*`) und die 3.5-Zeile sowie `notes: pattern_removed` entsprechend anpassen (die Muster stehen dann im Diff **und** als Hinweis).

### R2-10 (important, CONFIRMED): Das Protokoll würde Befehlsargumente tragen

**Stelle:** Abschnitt 5: „`changes` mit `kind`, `severity`, `path` … **und** `old`/`new` für Werte, die keine Geheimnisse sind … **Nie:** Werte von `env`, `http_headers`, Befehlsargumente, Tokens.“ Zeilenformat: `changes: [{kind, severity, path, old, new}]`. 4.2: `changes` „exakt wie angezeigt“.

**Beleg:** `policydiff._server_summary` liefert für `server_removed`/`server_added` `old`/`new` mit `"command": _mask_cmd(s.command)` (Startbefehl, nur durch die Heuristik `protect_argv` maskiert) sowie `env`- und `env_passthrough`-Namen. `remove_server` ist M2. Wird `changes` unverändert ins Protokoll kopiert, stehen Befehlsargumente (mit Pfaden, Hostnamen, nicht erkannten Geheimnissen) in `manage-log.jsonl`; das ist das, was 5 und T-17/T-20 ausschließen. T-20 prüft Marker nur in `env` und `http_headers`.

**Vorschlag:** Für die Protokollzeile gilt je `kind` eine feste Liste erlaubter Felder; `server_removed`/`server_added`: `old`/`new` = `{"trust", "tools": <Anzahl>, "env_names": <Anzahl>, "command_sha256"}` ohne Befehl; der Dialog darf den Befehl über `visible()` zeigen, das Protokoll nicht. T-17 und T-20 um einen Marker in einem **Befehlsargument** (nicht als `--token`-Flag) erweitern.

### R2-11 (important, CONFIRMED): Was der Terminal-Modus beweist, und was nicht

**Stelle:** 4.5: „Jetzt **gibt es keinen Code** und keinen HTTP-Weg zum Anwenden“; „fragt **über `/dev/tty`** `Apply this change? [y/N]`“; „`mcpwarden-gate apply` darf **auch** einen Vorschlag mit `confirm = "click"` anwenden (Terminal ist stärker als Klick)“. 4.6: „eine mit `confirm = "terminal"` bestätigte Änderung (jede) **setzt auf 0 zurück**“; die Meldungszeile schreibt „der Dashboard-Prozess“. T-21 prüft das mit einem Pseudoterminal.

**Befunde:**
1. `/dev/tty` ist das steuernde Terminal des Prozesses. **Jeder** Prozess desselben Benutzers kann sich ein Pseudoterminal besorgen (`python -c "import pty"`, `script`, `expect`), `mcpwarden-gate apply <id>` darin starten und `y` schreiben; T-21 tut genau das. Er braucht dafür den `manage.key` (lesbar) und eine Vorschlagsdatei (er kann sie selbst mit dem Schlüssel schreiben). Der Terminal-Modus schließt also **HTTP-Angreifer** aus, nicht „jemanden mit Code im Benutzerkonto“. Das ist im Plan (3.2 Regel 8) gesagt, in der Spec und in T-21 nicht.
2. Dieser Weg **setzt den Eskalationszähler zurück** (4.6); wer `apply` per Pseudoterminal bedienen kann, hebt die Eskalation auf, auch mit einem harmlosen verengenden Vorschlag.
3. Die Meldungszeile (4.6) entsteht nur im Dashboard-Prozess; ein Terminal-`apply` meldet nichts außer seiner eigenen Ausgabe. Das ist richtig für die Person, verdeckt aber den Pseudoterminal-Fall im Dashboard-Terminal.
4. In A4 wird `display_sha256` „mit der Anfrage“ verglichen; das CLI hat keine Anfrage. In A5 ist offen, ob das CLI die Eskalationsprüfung überspringt (sonst kann es bei Eskalation `click`-Vorschläge nicht anwenden; 4.5 sagt aber, es dürfe).

**Vorschlag:** (a) 4.5 und Abschnitt 0: „Der Terminal-Modus schließt Angreifer aus, die nur HTTP sprechen. Er beweist nicht, dass ein Mensch zugestimmt hat; jeder Prozess des Benutzers mit eigenem Pseudoterminal kann ihn erfüllen.“ (b) CLI verlangt `isatty(0)` und `isatty(1)` (Exit 3 sonst); das hebt die Hürde gegen `subprocess`-Aufrufe mit abgefangener Ausgabe, nicht gegen Pseudoterminals; so benennen. (c) CLI berechnet `display_sha256` aus dem gedruckten Inhalt und prüft in A4 gegen die Neuberechnung; A5 gilt für das CLI nicht (Terminal ist stärker). (d) Beim CLI-`apply` mit `widening` ebenfalls eine Zeile auf stderr des CLI, `via: "terminal"` im Protokoll.

### R2-12 (important, CONFIRMED): Fehler in der Abnahme

1. **Keine Stufenmarken.** T-13 (Frontend-Kanonisierer), T-23 (Browsertest) sind M3; T-26 ist M5; T-24 hat M5-Anteile; T-17 hat M2b-Anteile; T-27/T-28 sind keine Tests. Ohne Marke weiß der Builder von M2 nicht, was zur Abnahme gehört. **Vorschlag:** jede T-Zeile mit `[M2]`/`[M2b]`/`[M3]`/`[M5]` kennzeichnen; für M2 ersetzt ein Python-Client mit demselben Kanonisierer das Frontend.
2. **Haken:** „`H1..H9` (je einer vor jedem der Schritte A3 bis A12)“: A3 bis A12 sind **zehn** Schritte, die Abbildung Haken→Schritt fehlt; T-15 nennt „Haken `H3` (Fremdänderung zwischen A3 und A10)“, was zu keiner Zuordnung passt. **Vorschlag:** Tabelle `H<n> → vor A<m>` in 4.4, zehn Haken.
3. **Absturz ist kein Fehler.** Der Zustand nach dem Prozessende (R2-6) lässt sich mit einem Haken, der eine Ausnahme wirft, nicht prüfen: Aufräumcode läuft dort, den ein `kill -9` nie ausführt. **Vorschlag:** pro Haken zusätzlich ein Lauf in einem Unterprozess, dessen Haken `os._exit(1)` ruft, danach Start und Abgleich.
4. **T-2 ist mit einem einzigen Pseudoterminal tautologisch:** wenn stdout, stderr und `/dev/tty` dasselbe Pty sind, lässt sich „nur auf `/dev/tty`“ nicht von „auf stdout“ unterscheiden. **Vorschlag:** stdout und stderr als Pipes, das Pty nur als steuerndes Terminal (`setsid`, `TIOCSCTTY`); der Test liest die Adresse vom Pty-Master und prüft beide Pipes bis zum Prozessende.
5. **T-9 (Fuzz) fuzzt Operationen und Namen, nicht die Datei.** Der Lexer-Risikobereich (Kommentare, Strings, Köpfe in Strings, Unicode-Trenner) steht nur in festen Fixtures (T-6/T-7). Zudem prüft T-9 mit den Produktionsprüfungen C1 bis C4 und dem Produktionsorakel („besteht C1 bis C4 … Diff gleicht dem Orakel“): wo C1 bis C4 blind sind, ist der Test es auch. **Vorschlag:** Generator für feindliche TOML-Dateien (Köpfe in Kommentaren/Strings, `'''`/`"""` mit Randfällen, `\x85`, ` `, `\r`, Tabs, mehrzeilige Arrays mit Kommentaren) **und** ein vom Test selbst geschriebener, kleiner Referenzprüfer (Rohdaten nach `tomllib`, Byte-Diff gegen die erwartete Stelle), der **nicht** die Produktionsprüfungen aufruft.
6. **T-8, E1:** „ändert nur einen Kommentar → C3 (nicht C1/C2)“. Ein Editor, der **nur** einen Kommentar ändert, setzt die verlangte Operation nicht um; C1 (`tomllib(neu) == Modell(alt, ops)`) lehnt zuerst ab. E1 muss die Operation **richtig** umsetzen **und** zusätzlich einen Kommentar ändern.
7. **T-15:** „genau eines `ok`, das andere `stale`; die zweite Sicherung enthält nicht das Ergebnis des ersten“. Der Verlierer wird in A3 `stale` und schreibt keine Sicherung (A7 folgt später). Gemeint ist vermutlich: die Sicherung des Gewinners enthält die Bytes vor seiner Änderung.
8. **T-5** soll ausdrücklich ein **angehängtes** `\n` und `\r` testen (Regex-Falle `$`, vorgeführt) und verlangt in der Spec `re.fullmatch`/`\Z`.
9. **T-24** ist auf macOS nicht ausführbar (`/proc/self/mountinfo`); als `skipif` markieren und die mountinfo-Auswertung gegen eine mitgelieferte Beispieldatei testen.

### R2-13 (important, CONFIRMED): Wichtige Eigenschaften ohne Test

- Login: Token-Rotation, Meldung bei Einlösung, Fehlversuch-Grenze (R2-2).
- Login-Thread: Start im Hintergrund (Prozessgruppe), `EIO` bei Terminalschluss, SIGTSTP (R2-15).
- Protokoll: abgebrochene Schlusszeile, Reparatur, fremd angehängter Müll (R2-5).
- Eskalation: Paket mit vielen Erweiterungen; Zeilenarten; Rückgängig einer Erweiterung (R2-4).
- Aufräumen: `used/`-Wachstum und Obergrenze, Temp-Waisen, Sicherungswaisen (R2-6, R2-17).
- Signal während `apply` (R2-6).
- `manage_dir`: Austausch **nach** dem Start durch Symlink/anderes Verzeichnis (Pfad statt `dir_fd`, R2-22).
- `remove_egress`: Groß-/Kleinschreibung und doppelte Einträge (R2-22).
- `Handoff` unter Zeitsprung der Wanduhr (Ablauf der Vorschläge nutzt `expires_ts`; Test mit rückwärts gestellter Uhr).
- Zwei Dashboards auf derselben Policy (gemeinsames `manage_dir`): Schlüsselerzeugung, Zähler aus dem Protokoll unter L2.

### R2-14 (important, CONFIRMED): M2-Umfang und Voraussetzungen

**Stelle:** „**M2 ist klein:** nur `allow_tool`, `disallow_tool`, `add_egress`, `remove_egress`, `remove_server`.“ Stufe M2 in 14.

**Befund:** Klein ist die Zahl der Operationen. M2 enthält aber die gesamte Infrastruktur: neuer Zugangsweg mit `/dev/tty`-Thread und Server-Umbau (`UIServer` hat `policy_json` und `token` als feste Werte, `Handoff` ohne Rotation, kein `DELETE`, getrennte Rate-Eimer), `manage_dir` mit sieben Prüfungen, Lexer und drei Primitive, drei unabhängige Module (Modell, Orakel, Editor) mit AST-Test, Vorschlagsdateien mit MAC, `apply` mit zwei Sperren und dreizehn Schritten, zweiphasiges Protokoll mit Abgleich und HMAC, Eskalation, `policydiff`-Erweiterungen (10.1 Punkte 1, 2, 6, 7, 9), `config.py`-Schlüssel, neuer Unterbefehl `apply`. Das ist die größere Hälfte des Gesamtvorhabens.

**Vorschlag:** (1) Zerlegung: **M2a** Bibliothek ohne HTTP: `config`/`policydiff`-Voraussetzungen, `manage_dir`, Lexer/Editor/C1 bis C4, Modell und Orakel, Vorschlagsdatei, `apply` mit Sperre und Protokoll, `mcpwarden-gate apply`; **M2c** HTTP und Login (1.1, Endpunkte, Eskalation im Server). Abnahme je Teil. (2) Voraussetzungen in 14 ergänzen: R2-3 (Profil-Fix) für die Aussagen zu Schreibisolation, Feststellung, dass B5/B8/B10 gemergt sind (der Code liegt auf `main`; PLAN 2/V2 verlangt die Prüfung vorher), Platz für den neuen Unterbefehl außerhalb der 1400-Zeilen-Datei `__main__.py` (PLAN: V4 kollidiert mit Branches). (3) `docs/manage-limits.md` als **Lieferung von M2** führen (die Spec verweist fünfmal darauf, sie existiert nicht).

### R2-26 (important, CONFIRMED): Befund-Zuordnung (15.1)

1. **M-1:** „aufgelöst: 1.1 (nichts in stdout/stderr/`argv`/Container-Log; …)“. Abschnitt 1.1 Kosten und Abschnitt 9 sagen selbst, dass der Code mit `tty: true` im Container-Log steht. Richtig: der **Token** steht nirgends, der **Einmalcode** steht im Container-Log. Außerdem fehlt die Einschränkung aus R2-1/R2-2 (Terminal-Schreiber, Dauer-Token).
2. **M-2:** „aufgelöst“. Der Befund (Gegenmaßnahmen außerhalb des Browsers) ist umgesetzt, aber ohne Wirkung im Standard: (e) ist an, (f) ist aus; (f) hat Lücken (R2-4). Ehrlich wäre „teilweise aufgelöst, Restrisiko vom Auftraggeber angenommen“.
3. **M-2 (iii), Abschnitt 13:** „`--manage-narrow-only` nicht übernommen; `manage_escalate_after` deckt den Zweck ohne neuen Schalter ab“. **Falsch begründet:** `narrow-only` erlaubt **keine** Erweiterung per Klick, `manage_escalate_after = N` erlaubt N (und wegen R2-4 mit Paketen beliebig viele Rechte). Nur `manage_confirm = "terminal"` deckt den Zweck. Die Ablehnung kann bestehen bleiben (Aufwand, Auftraggeberentscheidung), aber nicht mit dieser Begründung.
4. **M-3, M-14, M-15** stehen als „aufgelöst, in `[M5]`“: die Spec **entwirft** die Lösung; ob sie trägt, ist offen (R2-27 bis R2-29). „entworfen, geprüft vor M5“.
5. **M-4:** „aufgelöst“ trotz R2-3 (macOS). **M-6, M-17:** „aufgelöst“ trotz R2-5, R2-6.
6. **M-5, M-12, M-13, M-20, M-21:** die genannten Fundstellen stimmen (`config.py:159`, `inbox.py:254`, `host_allowed`, `Sec-Fetch-Site` nur `cross-site` in `server.py`, `controls` in `policydiff` eingestuft). Die Teilablehnung bei M-12 ist **richtig**.
7. **M-7:** Die Abweichung 300 KB → 400 KB ist richtig (256 KB · 4/3 ≈ 342 KB).

---

## B. Weitere Mehrdeutigkeiten und kleinere Befunde

### R2-15 (nit, CONFIRMED): Login-Thread und Terminalzustände

**Stelle:** 1.1 Punkt 6: „Das Dashboard darf nicht im Hintergrund laufen (Lesen von `/dev/tty` stoppt dort).“ Gemeint ist SIGTTIN: der **ganze Prozess** wird angehalten, der HTTP-Server steht. Nichts erkennt es.
**Vorschlag:** Beim Start `os.tcgetpgrp(fd) == os.getpgrp()` prüfen, sonst Exit 2. Im Thread: `EIO`/Dateiende (Terminal geschlossen) beenden das Lauschen mit einer Meldung auf stderr, der Server läuft weiter (bestehende Sitzung). SIGTSTP hält den Prozess an, das ist erwartbar.

### R2-16 (nit, CONFIRMED): `manage.key` und der Zweitstart

**Stelle:** 1.2: „`manage.key`: 32 zufällige Bytes, 0600, `O_EXCL`.“ **Beleg:** `inbox.create_key` schreibt in eine Temp-Datei und veröffentlicht mit `os.link`, damit ein zweiter Start nie einen halben Schlüssel sieht.
**Szenario:** Zwei Dashboards auf derselben Policy (der Standardpfad hängt am Policy-Pfad, also teilen sie das `manage_dir`) starten gleichzeitig; der Verlierer liest die Datei, die der Gewinner noch schreibt. Prüft er die Größe nicht, MACt er mit einem kurzen Schlüssel.
**Vorschlag:** Temp + `link` wie in der Inbox, und beim Lesen `st_size == 32` verlangen (1.2 Punkt 3 listet die Größe nicht).

### R2-17 (nit, CONFIRMED): Zeitlimits und Obergrenzen

- 4.4: L1 wird ohne Zeitlimit genommen; ein Handler, der L2 bis zu 10 s abwartet, hält L1; weitere `apply` stauen sich an L1 und belegen je eine der 64 Verbindungen (Rate 2/s). **Vorschlag:** `L1.acquire(timeout=10)`, sonst `busy`.
- 4.1: `used/` wird „nach Ablauf + 1 Stunde geleert“, ohne Obergrenze. Ein Token-Besitzer erzeugt mit 5/s und `DELETE` bis zu 300 Vorschläge/Minute zu je 400 KB; in 75 Minuten Gigabytes. **Vorschlag:** Obergrenze für `used/` (Anzahl und Bytes), darüber `too_many`.
- 6.1: nach 5 fehlgeschlagenen `apply` ist **die Person** 60 s gesperrt; ein Token-Besitzer löst das mit fünf falschen Hashes aus. Das ist als „Angriff mit Token“ abgetan, es sperrt aber auch das **Terminal-nahe** Rückgängig im Browser. **Vorschlag:** Sperre nur für `apply` mit falschem `display_sha256` je Vorschlag, nicht global.

### R2-18 (nit, CONFIRMED): `add_egress`

1. **Domain ist zugleich Schema:** `gateway._check_resource_egress` erlaubt ein Schema, wenn `scheme in egress`; `urlparse("example.com://x").scheme == "example.com"`. Ein Eintrag wie `com.apple` oder `example.org` schaltet damit **auch** Resource-URIs dieses Schemas frei. Gering, aber der Dialog (2.2 Punkt 7) nennt es nicht. **Vorschlag:** `notes: scheme_also` im Dialog.
2. Regel 6: „Public Suffix … kleine eingebaute Liste häufiger Suffixe (… und vergleichbare)“: „vergleichbare“ ist nicht testbar (`co.jp`, `com.br`, `org.uk`, `ngrok.io`, `trycloudflare.com`, `r2.dev` fehlen im Beispiel). **Vorschlag:** die Liste als Datei im Repo festlegen (Snapshot der Public Suffix List, nur Einträge mit ≥ 2 Labels) und in T-5 aus dieser Datei testen.

### R2-19 (nit, PLAUSIBLE): `manage_dir`-Lageregeln als Stolperfallen

- 1.2 Punkt 2: kein `manage_dir` „in“ dem Arbeitsverzeichnis des Dashboards. Wer das Dashboard aus `~` startet, bekommt mit dem Standardpfad (`~/.local/state/…`) Exit 2. Gleiches gilt für eine Policy direkt in `~`. (Die Inbox verhält sich genauso, `unsafe_location`, daher konsequent; die Fehlermeldung muss aber den Grund und das Heilmittel nennen: „Verzeichnis wechseln oder `--manage-dir`“.)
- Punkt 1: „kein Symlink in irgendeiner Komponente (`realpath == angegebener Pfad`)“. Wer `~/.local/state` per stow/Nix/chezmoi verlinkt hat oder `XDG_STATE_HOME` auf einen Link setzt, kann den Standardpfad nie benutzen. **Vorschlag:** Komponenten oberhalb des Benutzerverzeichnisses/`XDG_STATE_HOME` zulassen, verlangen, dass `manage_dir` selbst und seine Unterverzeichnisse echte Verzeichnisse sind.
- Docker Desktop (virtiofs): Modusbits von Bind-Mounts sind oft nicht änderbar, „Modus genau 0700“ scheitert. **Vorschlag:** in 9 einen benannten Docker-Volume für `manage_dir` empfehlen.
- Die Lageprüfung gilt nur gegen die **eigene** Policy. Ein anderes Gateway, dessen `state_dir` ein Elternverzeichnis von `manage_dir` ist (explizit gesetzt), bindet es beschreibbar in seine Sandbox. Eine Zeile in `manage-limits.md` genügt.

### R2-20 (nit, CONFIRMED): `display_sha256`: Kanonisierung

**Stelle:** 4.2: „(WebCrypto, mit einem eigenen Kanonisierer: sortierte Schlüssel, Nicht-ASCII und Steuerzeichen als `\uXXXX`, nur Ganzzahlen)“; „aus dem gerenderten Inhalt“.
- Python (`json.dumps(…, ensure_ascii=True, sort_keys=True, separators=(",", ":"))`, vorgeführt) schreibt `\b`, `\f`, `\n`, `\r`, `\t` in Kurzform, alle anderen Zeichen außerhalb von Leerzeichen bis `~` (auch U+007F) als `\u00xx` in Kleinbuchstaben, Zeichen außerhalb der BMP als Surrogatpaar, und escaped `/` nicht. `JSON.stringify` tut vieles davon anders. **Vorschlag:** „identisch mit `json.dumps(obj, ensure_ascii=True, sort_keys=True, separators=(",", ":"))`“ und Testvektoren mit U+007F, U+2028, `\b`, `/`, einem Zeichen außerhalb der BMP.
- „aus dem **gerenderten** Inhalt“ ist doppeldeutig (DOM-Text oder die empfangene Antwort). Gemeint ist die empfangene Struktur, gerendert wird sie vollständig. **Vorschlag:** so sagen.
- `crypto.subtle` gibt es nur in sicheren Kontexten; `http://127.0.0.1` und `http://localhost` zählen dazu (Chromium/Firefox), bei Safari-Versionen und bei Zugriff über eine Weiterleitung nicht immer. **Vorschlag:** reine JS-SHA-256-Rückfalllösung festlegen oder die Browsermatrix nennen.

### R2-21 (nit, PLAUSIBLE): Schreibschutz als Notaus

`os.replace` ignoriert den Modus der **Zieldatei**. Wer `gateway.toml` mit `chmod 444` schützt, schützt sie nicht vor dem Dashboard. **Vorschlag:** Start und `apply` verweigern bei `st_mode & 0o200 == 0` (`policy_read_only`); damit ist `chmod 444` der einfachste Notaus, den kein Klick (und kein Agent über HTTP) aufheben kann. (Für `chflags uchg`/`chattr +i` gilt es ohnehin: `rename` scheitert.)

### R2-22 (nit, CONFIRMED): Kleine Mehrdeutigkeiten

- 6.2: `expired` (410) gilt „nur solange die Datei noch auffindbar ist“, 4.1 löscht abgelaufene Dateien „bei jedem Zugriff“; T-13 nennt „abgelaufener Vorschlag“ ohne Code. Festlegen: immer `not_found`, oder `expired` bis `used/`-Ablauf.
- `busy` (503) hat keinen Exit-Code im CLI (Liste 0 bis 5).
- 4.1: `notes_sha256` steht in der Datei und im MAC, aber 4.4 A4 sagt nicht, ob die Neuberechnung dagegen geprüft wird.
- Das MAC bindet weder Policy-Pfad noch `manage_dir`. Zwei Policies mit **gleichen Bytes** (Vorlagen) und gemeinsamem `--manage-dir` tauschen Vorschläge aus. **Vorschlag:** `sha256(realpath(Policy))` ins MAC.
- `remove_egress`/`disallow_tool`: gleicht der Eintrag in der Datei **wörtlich** oder wie `Policy` kleingeschrieben (`egress_allow` wird beim Laden mit `.lower()` normalisiert)? Doppelte Einträge in der Datei: alle oder einer? Ein verbleibender Duplikat macht den Diff leer (`empty_diff`) und die Person versteht es nicht. **Vorschlag:** gleiche Kleinschreibung, **alle** Treffer entfernen.
- Der Abgleich beim Start schreibt `policy_observed`, wenn „das Protokoll leer ist und die Datei keine Vorgeschichte hat“: woran erkennt das Dashboard „keine Vorgeschichte“? Erststart und gelöschtes Protokoll sehen gleich aus. **Vorschlag:** Erststart schreibt `policy_observed` mit `first_run: true`; ein vorhandener `manage.key` älter als das (fehlende) Protokoll ist `expected: false`.
- Eine Protokollzeile > 64 KB (`remove_server` mit sehr vielen Profileinträgen bei 256-KB-Policy) lässt A8 scheitern, `apply` nie gelingen. **Vorschlag:** `changes` im Protokoll auf 100 Einträge begrenzen (`changes_truncated: n`); die Anzeige bleibt ungekürzt.
- `manage_dir` wird nach dem Start **per Pfad** geöffnet (nur die Policy hat einen `dir_fd`); ein Austausch durch einen anderen Benutzerprozess lenkt Protokoll und Sicherungen um. **Vorschlag:** `manage_dir` einmal mit `O_DIRECTORY|O_NOFOLLOW` öffnen und alle Zugriffe über `dir_fd`.
- Der Unterbefehl `apply` (Policy ändern) und der bestehende `approve` (Aufrufe freigeben) unterscheiden sich in einem Buchstaben und im Vertrauensgewicht; ein anderer Name (`apply-change`) vermeidet Verwechslung in Anleitungen.

### R2-23 (nit, CONFIRMED): Widersprüche zum PLAN

- PLAN 3.2 Regel 7 und PLAN 9 Nr. 4: „Beschreibbar wird nur das Verzeichnis von Policy und State“. Spec 9 verlangt **drei** beschreibbare Einbindungen (Policy-Ordner, **`manage_dir`**, `state_dir`). Entweder PLAN anpassen oder die Auftraggeberentscheidung für das dritte Verzeichnis bestätigen lassen.
- PLAN 3.3, M3: „Seite ‚Server‘ und ‚Ziele‘ (Vorschläge aus Log)“; Spec M3 enthält keine Vorschläge aus dem Log.
- PLAN 3.2 Regel 3 (b) („im Dashboard als ‚Policy geändert (UI)‘ sichtbar“): in der Spec erst mit M2b/M3; nach M2 allein nur die stderr-Zeile.
- PLAN 7: „V4 zuerst“; Spec 14: M2 braucht V4 nicht, fasst aber `__main__.py` (neuer Unterbefehl) an. Siehe R2-14.

### R2-24 (nit, PLAUSIBLE): `state_dir_moves` für Sandbox-Server

1.5: bei implizitem `state_dir` nur ein Hinweis, außer bei Inbox. Für Server mit `sandbox != "none"` ist `state_dir` das **beschreibbare** Verzeichnis (`gateway._start_stdio_upstream`): `bwrap --bind` mit nicht vorhandenem Quellverzeichnis scheitert, nichts legt das neue Hash-Verzeichnis an (unter macOS legt `_write_macos_profile` es an). Nach jedem `apply` starten dann unter Linux Sandbox-Server nicht mehr. **Vorschlag:** C4 behandelt „Sandbox-Server vorhanden und `state_dir` implizit“ wie die Inbox (`bad_request`, `state_dir_would_move`).

### R2-25 (nit, PLAUSIBLE): Feindliche TOML-Dateien als Eingabe

Die Policy kann aus einem geklonten Repo stammen. Der Lexer ist neuer, handgeschriebener Code, der **diese** Datei liest, bevor C1 bis C4 greifen. **Vorschlag:** verlangen, dass der Lexer linear läuft (Scanner ohne rückverfolgende Regex) mit Zeit- und Tokenbudget (256-KB-Grenze steht schon), und T-7 gegen das öffentliche `toml-test`-Korpus (valide und ungültige Dateien) laufen lassen, besonders `"""a"""""`-Randfälle (vorgeführt: `tomllib` liest `a = """x"""""` als `x""`).

---

## C. Nur vor Stufe M5

### R2-27 (important [nur M5], CONFIRMED): Probe-Isolation

**Stelle:** 8.2: „derselbe Wrapper wie im Gateway (`sandbox_command` mit dem `sandbox`-Wert des Vorschlags)“; 8.1: `add_server` schreibt `sandbox = "auto"`; „`RLIMIT_CPU` 20 s, `RLIMIT_NPROC`“; „Gesamtlimit 20 s“.
1. **`auto` fällt still auf „ohne Sandbox“ zurück** (`sandbox_command`: `except _UnsupportedPlatform … print(warning); return list(cmd)`; ebenso bei jeder Ausnahme beim Bauen). Die Probe startet dann den fremden Befehl ungesperrt, mit Warnung nur auf stderr; der Dialog verspricht Isolation. **Vorschlag:** Probe verlangt `strict` (Fehler statt Rückfall) oder verlangt eine **zweite, benannte** Bestätigung „läuft ohne Sandbox“; die Antwort nennt `sandbox_type`.
2. **Der Normalfall scheitert:** Das Profil sperrt das Netz (`(deny network*)`, `--unshare-net`), `npx -y paket` braucht es zum ersten Herunterladen, und das macOS-Profil erlaubt Lesen nur unter wenigen Pfaden (Node-Module unter `~/.npm`, `~/.nvm` sind unlesbar). Die Probe eines typischen `npx`-Servers startet also unter Sandbox nicht. Ohne Sandbox läuft dagegen das `postinstall` des Pakets.
3. `RLIMIT_NPROC` zählt die Prozesse des **Benutzers**, nicht des Kindes: klein gesetzt, kann das Kind nicht forken, groß gesetzt, begrenzt es nichts.
4. 20 s Wanduhr reichen für einen ersten `npx`-Lauf oft nicht.
**Vorschlag:** M5-Probe als eigener Entwurf mit diesen vier Punkten neu prüfen; Test T-26 um „`auto` ohne verfügbare Sandbox“ ergänzen.

### R2-28 (important [nur M5], CONFIRMED): `lock_server` und die dritte Sperre

**Stelle:** 4.4: „… nichts anderes wird gehalten, während sie gehalten werden“; 8.4 Nr. 3: „gleicher Schreibweg A1 bis A13, mit dem Lockpfad statt der Policy“. **Beleg:** `pinning._save_locked` nimmt `flock` auf `<lockfile>.lock` (eigene Datei), und `mcpwarden-gate lock`/`add`/`update` schreiben den Lock mit dieser Sperre. Das Dashboard muss sie ebenfalls nehmen, sonst verlieren sich Schreibvorgänge von CLI und Dashboard. Damit gibt es **L3**; Sperrordnung und Aussage in 4.4 stimmen nicht mehr. Zusätzlich: `_lock_one` räumt Lock-Einträge nicht vorhandener Server ab (`ordered = {n: data[n] for n in policy.servers …}`), ein `lock_server` aus dem Dashboard muss das gleiche tun oder bewusst nicht.
**Vorschlag:** Ordnung L1 → L2 → L3 festlegen, L3 nur über `_save_locked`; C1 für den Lock als Raw-JSON-Gleichheit **plus** „andere Server-Einträge unverändert“.

### R2-29 (important [nur M5], CONFIRMED): Funde, `scan_ref`, Geheimniserkennung

1. **Wanderung nach oben:** 8.1 setzt `root` auf das Policy-Verzeichnis. `scan.sources` liest von dort `.mcp.json` in **jedem** Elternverzeichnis bis zum Home (bis `/`, wenn die Policy nicht unter dem Home liegt) sowie `.cursor/mcp.json` und `.vscode/mcp.json` im Wurzelordner. Liegt die Policy in einem geklonten Repo, liegt dessen `.mcp.json` genau dort. Die Warnung „aus Projektdatei“ ist da; der Satz „`scan` läuft nicht über das Arbeitsverzeichnis des Prozesses“ löst die Wanderung nicht. **Vorschlag:** `--scan-root` begrenzt die Wanderung nach oben (nicht über den Wurzelordner hinaus), Standard: nur der Policy-Ordner und die Standardorte im Home.
2. **Geheimnisse im Befehl:** „ein Befehl, in dem `protect_free` ein Geheimnis erkennt (Grund `secret_in_command`)“; `protect_free` ist Heuristik (Flags wie `--token`, bekannte Muster). Ein Token als Positionsargument oder Teil einer URL kann durchgehen und stünde danach in der (oft ins Git eingecheckten) Policy. **Vorschlag:** Befehle mit Argumenten, die nicht in einer kleinen Whitelist (Paketname, Pfad, bekannte Schalter) liegen, zeigen im Dialog jedes Argument einzeln und verlangen eine zweite Bestätigung; Policy-Datei-Hinweis auf `.gitignore`.
3. **`command_sha256` bindet den Fund, nicht den Start:** `npx -y paket` ohne Version lädt beim Gateway-Start eine **andere** Version als bei der Probe; die Beschreibungen werden vom Pinning abgefangen, der Code dahinter nicht. Das ist im Entwurf nicht ausgeschlossen (Grenze), sollte aber als Warnung im Dialog stehen („nicht auf eine Version festgelegt“).

---

## D. Teil B und C im Überblick (Antworten auf die Prüfaufträge)

**(B) Abnahme T-1..T-28.** Tests mit Aussagekraft: T-1, T-3, T-4, T-5 (mit R2-12 Nr. 8), T-10, T-11, T-12, T-13, T-14, T-18, T-19, T-20 (mit R2-10), T-21 (mit R2-11), T-22 (mit R2-4), T-25. Tautologisch oder falsch formuliert: T-2 (R2-12 Nr. 4), T-8 E1 (Nr. 6), T-9 (Nr. 5), T-15 (Nr. 7). Nicht schreibbar ohne Spezifikationslücke: T-6 (R2-8), T-7 (R2-7), T-16 (Nr. 2, 3). Keine Tests: T-27, T-28 (korrekt als solche geführt). Fehlende Eigenschaften: R2-13.

**(C) Befund-Zuordnung.** Siehe R2-26. Keine fälschlich „abgelehnten“ Befunde außer dem Grund bei `--manage-narrow-only`; zu starke „aufgelöst“-Marken bei M-1, M-2, M-3, M-4, M-6, M-14, M-15, M-17.

**(D) Widersprüche und Mehrdeutigkeiten.** R2-1/R2-26 (Behauptung gegen Eigenaussage), R2-9 (3.5 gegen 10.1), R2-12 (H1..H9), R2-22, R2-23.

**(E) M2-Umfang.** Fünf Operationen sind ohne spätere Stufen umsetzbar: `allow_tool` braucht nur den bestehenden Lock-Leser (`pinning.LockFile`, `read_lock_bytes`), kein `scan`, keine Probe, kein `onboarding.py`; C4 trägt `inbox_not_startable` als `[M4]` richtig getrennt. Voraussetzungen, die M2 **doch** hat: `config.py` (zwei Schlüssel), `policydiff` Punkte 1, 2, 6, 7, 9 (R2-9), die Eingriffe am Server (feste `policy_json`, Token, Handoff), der neue Unterbefehl. Nicht abhängig von M3 bis M6. Die UI-Tests (T-13 Frontend-Teil, T-23) gehören nicht zu M2 (R2-12 Nr. 1).

---

## Was solide ist

- **Token nirgends in Ausgaben, Einmalcode erst auf Tastendruck** (1.1): gegen Angreifer ohne Terminal-Eingabe (Shell in Sandbox mit Loopback, `ps`, `docker logs`, fremde Seiten) wirksam; keine Starter-Argumente; der bestehende `Handoff` (TTL, einmalig, konstante Zeit) wird weiterverwendet.
- **`manage_dir` getrennt vom Policy-Hash** (1.2, 1.5): löst M-4/M-5 tatsächlich (bestätigt: `resolved_state_dir` hängt am Policy-Hash, `default_state_dir`); die ehrliche Aussage, dass unter Linux der Schlüssel lesbar ist.
- **Lexer-Pflicht, Zeichen-Whitelist statt Escaping, drei Primitive, Kommentar-Zuordnung** (3.1 bis 3.3): richtige Richtung; `splitlines()`-Verbot ist belegt (`policydiff.line_index` benutzt es; `\x85` in Kommentaren ist für `tomllib` ein Kommentar, vorgeführt).
- **Drei unabhängige Prüfungen mit getrennten Modulen und AST-Test** (3.4); C3 (Byte-Neuzusammensetzung, Ersatzform, kein Kommentar-Token) schließt die Lücke „Daten gleich, Bytes anders“ aus Fassung 1 wirklich.
- **Vorschlagsdatei** (4.1): gespeicherter `new_text` mit Neuberechnung des Diffs bei jeder Anzeige, MAC über `id`, `expires_ts`, `confirm`, `ops`, Kanalbezeichner; Verbrauchen **vor** dem Schreiben; Größenlimit passend (342 KB für 256 KB Policy).
- **`apply`-Ablauf** (4.4): Sperre vor Hash-Prüfung, feste Sperrdatei mit frischem Deskriptor, `dir_fd`/`O_NOFOLLOW`, Sicherung der **gelesenen** Bytes, zweiphasiges Protokoll, Wiederlesen vor dem Ersetzen, ehrlich benanntes Restfenster; die Zustandstabelle ist der richtige Mechanismus (nur um Abstürze zu ergänzen).
- **Domain-Grammatik** (2.2): `host_allowed` bestätigt (kein Platzhalter), einlabelige Schemata ausgeschlossen, IP/IDN ausgeschlossen, ungekürzte Anzeige.
- **Einstufung durch `policydiff`**, `deny → elicit` als `widening`, Punkte 1, 2 als Vorbedingung vor M2; die Teilablehnung bei M-12 stimmt.
- **Abnahme als Haken-basierte Fehlerinjektion** mit festen Uhren; T-27/T-28 ehrlich als Nicht-Tests geführt.
- **Ehrlichkeit der Grenzen** (Abschnitt 0): „Klick ist Bedienkonvention“, `display_sha256` bindet Konsistenz statt Menschen, Protokoll nicht verankert, `flock` über Host/Container, Windows nicht unterstützt.

---

## Urteil

**Darf der Builder M2 jetzt starten? Nein, noch nicht; ja nach einer Fassung 3, die nur Spec-Text ändert.** Es ist kein neues Konzept nötig: die Lücken sind überwiegend Definitionen (Lexer-Gegenprobe, Array-Bytes, Zählregel, Reparaturweg) und ehrliche Aussagen (Terminal-Schreiber, macOS-Profil). Die Architektur trägt.

**Blockierend für M2** (vor dem ersten Code in der Spec zu beheben):
- **R2-1**, **R2-2** (Login: ehrliche Aussage, Token-Rotation, Meldung, Fehlversuchsgrenze)
- **R2-3** (macOS-Aussagen korrigieren; der Zeilen-Fix in `sandbox.py` gehört als Voraussetzung dazu)
- **R2-4** (Zählregel der Eskalation), **R2-5** (Protokoll-Reparatur und Verhalten bei ungültiger Kette), **R2-6** (A11-Logik, Absturzzeilen, Aufräumen, Signal)
- **R2-7**, **R2-8**, **R2-9** (Lexer-Gegenprobe, Array-Bytes, Paket-Konflikte und Widerspruch 3.5/10.1)
- **R2-10** (Protokollinhalt bei `server_removed`), **R2-11** (Aussage und CLI-Verhalten des Terminal-Modus)
- **R2-12**, **R2-13** (Abnahme: Stufenmarken, Haken, Absturztests, fehlende Tests), **R2-14** (Zerlegung und Voraussetzungen), **R2-26** (Zuordnungstabelle)

**Nicht blockierend für M2, parallel zu beheben:** R2-15 bis R2-25 (nits; R2-16, R2-17, R2-22 sind billig und gehören in dieselbe Fassung).

**Nur vor M5:** R2-27, R2-28, R2-29 (zusammen mit der ohnehin vorgesehenen zweiten Prüfung von 8.1 bis 8.5; M-14 bleibt wie in der Spec an M-3/M-15 gekoppelt).
