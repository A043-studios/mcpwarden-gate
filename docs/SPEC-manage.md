# Spec: Stufe M, Einstellungsseite (`mcpwarden-ui --manage`)

Status: **Fassung 4.1, 2026-12-02** (Integration von M2a, Änderungsliste unten); Fassung 4, 2026-12-01, überarbeitet nach dem dritten Review (`docs/manage-spec-review3.md`, Befunde R3-1 bis R3-18) auf Grundlage von Fassung 3 (nach `docs/manage-spec-review2.md`, R2-1 bis R2-29, und `docs/manage-spec-review.md`, M-1 bis M-23). **Nur Spec-Text geändert, kein neues Konzept.** Nach dieser Fassung beginnt der Bau von M2a **ohne weitere Spec-Prüfung** (15.4); die mit `[R4]` markierten Teile sind in Fassung 4 neu definiert oder wesentlich geändert (die Marke `[R3]` der Fassung 3 ist darin aufgegangen). Plan: `docs/PLAN-reichweite.md`, Abschnitt 3. Die Spec baut auf `docs/SPEC-inbox.md` auf und übernimmt dessen Schutzmuster (Schlüssel, Token + CSRF + Origin, Bestätigungsdialog, Limits), legt die Manage-Daten aber **nicht** ins Zustandsverzeichnis der Inbox (Abschnitt 1.2).

**Änderungen Fassung 4 → 4.1 (Integration von M2a, 02.12.2026; jede Zeile bezieht sich auf einen roten Test oder eine Frage aus `docs/m2a-spec-fragen.md` und `docs/m2a-test-fragen.md`; nichts hier ist neues Konzept, es sind Klärungen und die Auflösung von Widersprüchen):**

- **4.4 A9/A11:** die Temp-Datei bleibt **0600**, bis `fchmod` auf den Modus der alten Datei **unmittelbar vor dem `os.replace`** (A11) läuft; Fassung 4 sagte in A9 „`fchmod` auf den Modus der alten Datei“ und in der Absturztabelle „0600“ (Widerspruch; eine Policy mit Geheimnissen läge sonst im Absturzfenster mit 0644 im Policy-Ordner). T-16 `H8`/`H9`.
- **4.4 Aufräumen:** das Alter von Temp-Dateien und Sicherungswaisen ist die **Änderungszeit der Datei** (nicht die Zeit im Namen); das Schutzfeld „Sicherung vor dem Protokoll“ gilt nur nach `log_reset` (Reparatur). T-35.
- **4.4 / 6.2 Sperre je Vorschlag:** die Sperre nach fünf falschen `display_sha256` (60 s, nur dieser Vorschlag, auch `undo` und andere Vorschläge frei) gilt **schon in der Bibliothek** (`apply` in A0, Grund `display_locked`, `too_many`, 429), nicht erst im HTTP-Rate-Limit `[M2c]`; das Rate-Limit je Token bleibt davon unberührt. T-35.
- **4.1 `used/` (Entscheidung zu T-18/T-46):** die Obergrenze 200 Dateien gilt **wörtlich** für unabgelaufene Dateien, auch verbrauchte; 250 erweiternde Änderungen sind darum nur möglich, wenn die Zeit zwischen ihnen die Lebensdauer älterer Vorschläge abgelaufen lässt (der Test stellt die Uhr je Änderung um 1000 s vor). Der Bau hatte eine Sonderregel („von `apply` verbrauchte Dateien zuerst“, Marke Modus 0400); sie ist **gestrichen** (Modus 0400 widerspricht „0600“ in T-20, und die Regel höhlt die Drosselung durch `used_full` aus). Der Satz in 4.7 über „250 erweiternde Änderungen bei 2/s“ ist entsprechend berichtigt: wegen `used_full` füllt ein Token-Besitzer `backups/` nicht in 2,5 Minuten, sondern in höchstens 200 Änderungen je 15 Minuten.
- **4.1 Zusatzfelder:** Felder in der Vorschlagsdatei, die nicht zur Liste gehören (zum Beispiel `diff`, `changes`), sind **unbeglaubigt** und werden **ignoriert**: nie angezeigt, nie benutzt (Fassung 4 sagte das nur für `diff`; der Bau lehnte jedes andere Feld mit `mac` ab).
- **4.7 / T-46 „Rückgängig nacheinander“:** gestrichen. Rückgängig nimmt immer **nur die letzte** Änderung zurück; ein zweites Rückgängig ist Redo (4.7 war eindeutig, T-46 widersprach). T-46 prüft: nach 250 erweiternden Änderungen geht das Rückgängig der **letzten**, ihre Sicherung bleibt bis zum Ende.
- **4.5 Terminalprüfung (R3-16 neu gefasst):** `st_rdev` von `/dev/tty` taugt nicht (gemessen auf macOS 24.6: `/dev/tty` hat 2,0, die Pty 16,0; die Formel ist nie wahr). Verlangt ist stattdessen: `/dev/tty` öffnet, `isatty(0)`, `isatty(1)`, `tcgetpgrp` von stdin, stdout und `/dev/tty` gleich der eigenen Prozessgruppe, `ttyname(0) == ttyname(1)`. Belegt (macOS, Python 3.11): `tcgetpgrp` auf dem Slave einer **fremden** Pty liefert `ENOTTY`; unter Linux ist das aus dem Kernelcode abgeleitet, **nicht gemessen**. `TIOCSTI` selbst ist **nicht ausgeführt**: der Test T-21 schreibt das `y` über den Master in das steuernde Terminal (die Wirkung von `TIOCSTI`), nicht per `ioctl`; die Aussage über `dev.tty.legacy_tiocsti` unter Linux ist aus der Kernel-Dokumentation abgeleitet.
- **4.5 / T-21 stdout als Pipe:** 4.5 gilt (stdout muss das Terminal sein, sonst Exit 3); T-21 verlangt nur, dass **stderr** (Pipe) weder Diff noch Frage enthält. Diff, Hinweise und Frage stehen **nur** auf `/dev/tty`.
- **4.5 Darstellung:** das CLI druckt `policydiff.render_text` der Neuberechnung (jede Zeile durch `visible()`), danach die `notes` wörtlich; öffentlich dafür `Manager.diff_text(id)` (10.3).
- **4.5 Exit 5 beim Start des CLI:** ein Start des CLI an einer schreibgeschützten Policy (`policy_read_only`) ist ein **Schreibfehler** (Exit 5), nicht „Vorschlag ungültig“ (Exit 2); andere Startfehler bleiben Exit 2. `manage-log --verify` mit nicht vorhandener `--policy` ist Exit 2.
- **2.3 Nr. 3:** `not_in_lock` ist `bad_request` (6.2 gilt); `not_found` bleibt für unbekanntes Profil und unbekannten Server.
- **2.3 Nr. 2 / 3.4 C2:** die Paketregel gilt für **Wildcard-Schlüssel**: `remove_server s` belegt `("allow", *, "s.*")`, also kollidiert **auch** `allow_tool p s.t` für ein Tool, das noch nicht in `allow` steht (der Bau prüfte nur vorhandene Einträge; Folge war `selfcheck_c2` statt `conflict`).
- **3.1 Regel (3):** ein **Inline-Tabellen-Wert** (`key = {…}`) innerhalb der Spanne einer Tabelle, die **ganz gelöscht** wird (C), verbietet das Löschen nicht (ein Server mit `http_headers = {…}` wäre sonst nie entfernbar, T-17 verlangt es); **Punktschlüssel**, von außerhalb der Spanne definierte Tabellen, und die Tabelle selbst oder darüber verbieten es weiter.
- **3.2 / 3.1 BOM, einzelnes CR:** ist die Datei nicht ladbar **wegen** BOM, einzelnem CR oder ungültigem UTF-8, meldet jeder Vorschlag `cannot_edit_safely` (mit Zeile), nicht `bad_request`/`policy_load`.
- **3.2 Arrays, Laufzeit:** das Entfernen **aller** Treffer ist **linear** (ein Durchlauf, byte-gleich dem schrittweisen Entfernen von hinten); Fassung 4 forderte Linearität des Lexers, der Bau entfernte aber quadratisch (bei 3000 Treffern über 2 s Zeitbudget).
- **5 Inhalt:** `old`/`new` der Positivliste (Domains, Toolnamen, Muster) sind `audit_name` des **unveränderten** Eintrags, nicht der für die Anzeige maskierten Darstellung (`visible()` ergäbe für denselben Namen einen anderen Hash).
- **5 Punkt 2 / 4.7:** offene **Rückgängig**-Vorschläge bleiben bei gebrochener Kette **lesbar** (`get_proposal`, `list_proposals`, `diff_text`); nur `apply` verweigert (A2).
- **10.3:** `Manager.diff_text`; `reason` `display_locked`.
- **Offen für die Person (nicht entschieden):** Public-Suffix-Liste ist ein Handauszug (277 Zeilen, `docs/m2a-spec-fragen.md` Nr. 17); die Fragen Nr. 12 bis 14, 21 und 24 sind nur als Annahme bestätigt.

**Änderungen gegenüber Fassung 3 (Kurzliste):**

1. **M2a blockierend (R3-1 bis R3-6, R3-15):** `E` (C2) ist berechenbar festgelegt: Pfade sind **Punkt-Strings aus den Rohteilen ohne Maskierung** (3.4, 3.5, 10.1 Punkt 9), mit den echten Aufrufschnittstellen (`compare(Side, Side)`, `Policy.from_bytes(path, data)`, neue Hilfsfunktion `side_from_bytes`). T-16 nutzt die richtigen Haken, samt Tabelle Haken ↔ Absturzzeile (4.4). Protokoll-Semantik festgelegt (5, 4.6, 4.7): Rückgängig prüft die **letzte `policy_changed`-Zeile**, `policy_observed` vergleicht gegen den **zuletzt bekannten** Hash, `late`-Zeilen übernehmen ihre Werte aus der `intent`-Zeile, `log_missing` wie `log_reset`. **Widerspruch 4.6/A2 aufgelöst:** gebrochene Kette heißt **kein** `apply`, auch kein verengendes; `Z = ∞` nur nach `log_reset`/`log_missing`. **Neuer Abschnitt 10.3:** öffentliche Schnittstelle von M2a (Funktionen, Signaturen, Fehlertypen, Haken-Mechanismus, Uhr, Editor), die der blinde Spec-Tester braucht. T-8, T-21, T-34 korrigiert. Der **Sandbox-Fix für macOS ist seit PR 16 in `main`**: Abschnitte 0, 5, 10.1 Punkt 10, 14, T-41, 15.5 Nr. 6 entsprechend.
2. **M2c blockierend (R3-7 bis R3-14):** Login: Fehlversuche werden **gezählt, nicht begrenzt** (1.1 Punkt 7c); SIGHUP/Terminalverlust **beendet** den Server (1.1 Punkt 6 gegen 4.4 aufgelöst); offene Event-Streams gehören zu einem Token und enden mit Rotation/Frist; Docker: `docker logs`-Leser gehören in die Zeile „Eingabe und Lesezugriff“, `docker attach` statt `exec` zum Anmelden, `logging: driver: none`, `working_dir`, Besitzer und Modus des Volumes, Lock und Log als `:ro`-Einzeldatei-Mounts, angezeigter Befehl mit den Startargumenten; Schreiber des Protokolls über die **eigenen `seq`-Nummern** statt `via`; `backups_full` und `used_full` blockieren **weder Verengungen noch Rückgängig**.
3. **Nits (R3-16 bis R3-18):** `apply-change` nutzt nur `/dev/tty` und prüft Geräte-Gleichheit; Trenner-Kommentare gehören zum nächsten Kopf (3.3); Sammelposten aus R3-18 (Abschnitt 15.6).
4. **Abschnitt 15:** Zuordnung um R3 erweitert (15.6); 15.4 und 15.5 neu gefasst.

**Änderungen von Fassung 3 gegenüber Fassung 2 (Kurzliste, unverändert zur Erinnerung):**

1. **Login (1.1, 0):** ehrliche Aussage, was „Enter im Terminal“ leistet und was nicht; jede Einlösung erzeugt einen **neuen** Sitzungs-Token (Rotation, höchstens eine Sitzung), Meldung auf `/dev/tty` und stderr, Fehlversuche verwerfen den Code nicht (Rate-Limit statt Löschen), Leerlauf- und Gesamtfrist; Prüfung der Prozessgruppe, Verhalten bei `EIO`.
2. **Sandbox-Aussagen (0, 1.2, 5, 10.1, 14):** je Plattform getrennt; unter macOS gilt die Schreibisolation **erst nach dem Fix von `sandbox.py`** (eigener PR, **Vorbedingung** in 14). *Überholt: der Fix steht seit PR 16 in `main`, Fassung 4.*
3. **Eskalation (4.6):** Zählung nach **Erweiterungen** statt Anwendungen; Zeilenarten ausdrücklich; verengende Vorschläge bleiben unter Eskalation per Klick möglich (Option, Entscheidung offen, Abschnitt 15.5).
4. **Protokoll (5):** ein `write` je Zeile, Reparatur einer abgerissenen Schlusszeile, Reparaturweg für gebrochene Kette und verlorenen Schlüssel (`mcpwarden-gate manage-log --repair`), Erststart gegen gelöschtes Protokoll, **kein Startbefehl** in `old`/`new` (Positivliste je `kind`), `changes` im Protokoll höchstens 100.
5. **Anwenden (4.4):** vollständige **Absturztabelle** samt Aufräumen von Temp-Dateien und Sicherungswaisen, Fehler beim `fsync` des Verzeichnisses **nach** `os.replace` ist kein Abbruch, Signalbehandlung, zehn Haken `H1..H10` mit Zuordnung, `L1` mit Zeitlimit, Schreibschutz (`chmod 444`) als Notaus.
6. **Textchirurgie (3):** berechenbare Lexer-Gegenprobe (`T`, `H`, `D`), **byte-genaue Regeln für Array-Elemente** mit 16 Golden-Beispielen, Paketregel mit disjunkten Schlüsseln, **C2 als berechenbare Prüfung** (Funktion aus altem Rohzustand und Operationen, samt Schweregrad) statt „von Hand“-Orakel, neue `kind`-Namen für Resource-/Prompt-Muster.
7. **Terminal-Modus (4.5):** ehrliche Aussage (schließt HTTP-Angreifer aus, beweist keinen Menschen); das CLI heißt jetzt `mcpwarden-gate apply-change` und verlangt `isatty(0)` und `isatty(1)`; das Dashboard meldet fremde erweiternde Terminal-Änderungen aus dem Protokoll.
8. **Stufen (14):** **M2 geteilt** in M2a (Bibliothek ohne HTTP: Operationen, Textchirurgie, Anwenden, Protokoll, CLI) und M2c (HTTP-Endpunkte und Login); `docs/manage-limits.md` ist Lieferung von M2; Vorbedingungen für M5 (R2-27 bis R2-29) stehen als klar markierter Kasten in Abschnitt 8.
9. **Abnahme (11):** jede Zeile mit Stufenmarke, Haken-Tabelle, Absturztests mit echtem Prozessende, T-2/T-8/T-9/T-15 korrigiert, **T-29 bis T-41 neu** (Token-Rotation, Login-Thread, Reparatur Protokoll, Signal beim Anwenden, zwei Dashboards auf einer Policy, Eskalation mit Paketen, Aufräumen u. a.).
10. **Kleinigkeiten:** `manage.key` per Temp + `link` mit Größenprüfung, `manage_dir` über `dir_fd`, Symlink-Regel für Standardpfade, `used/` mit Obergrenze, Sperre bei falschem `display_sha256` je Vorschlag, `expired` entfällt (immer `not_found`), `policy_path_sha256` im MAC, `notes_sha256` geprüft, Exit-Code 6 für `busy`, Kleinschreibung und Dubletten bei `remove_egress`, Public-Suffix-Liste als Datei, `scheme_also`-Hinweis, `display_sha256`-Kanonisierung festgelegt.
11. **Abschnitt 15** neu geschrieben: ehrliche Zuordnung zu R1 **und** R2; nichts gilt als „aufgelöst“, was nur umformuliert ist; die falsche Begründung zur Ablehnung von `--manage-narrow-only` ist korrigiert (13).

Ziel: Alles, was heute Einträge in `gateway.toml` braucht, kann eine Person **in der Oberfläche** erledigen, ohne TOML von Hand zu schreiben. Die Oberfläche ändert nichts „einfach so“: jede Änderung ist ein **Vorschlag**, den das Programm prüft, als Unterschied zeigt und erst nach Bestätigung anwendet.

Das ist die **mächtigste schreibende Funktion**, die das Dashboard je bekommt: wer sie missbraucht, öffnet dem Agenten die Policy. Darum gilt: **eigener Schalter, geschlossene Liste von Operationen, drei unabhängige Selbstprüfungen, Prüfung durch denselben Code wie `diff`, Bindung der Bestätigung an das Gesehene, Sicherung und Rückgängig, zweiphasiges Protokoll, Manage-Daten außerhalb jeder Sandbox.**

**Lesehilfe.**

| Marke | Bedeutung |
|---|---|
| `[M2a]`, `[M2b]`, `[M2c]`, `[M3]` … `[M6]` | Stufe, in der der Teil gebaut wird (Abschnitt 14). **M2a** = Bibliothek ohne HTTP (Operationen, Textchirurgie, Anwenden, Protokoll, CLI `apply-change` und `manage-log`); **M2b** = Anbindung an die Session-Dateien (`evidence`, `logmodel`); **M2c** = HTTP-Endpunkte und Login. `[M2]` steht für „M2a und M2c“. Die **Zahl der Operationen** in M2 ist klein (`allow_tool`, `disallow_tool`, `add_egress`, `remove_egress`, `remove_server`), **die Infrastruktur ist es nicht** (R2-14). Alles andere ist in dieser Spec **entworfen**, aber erst in späteren Stufen zu bauen. |
| `[R4]` | Abschnitt wurde in Fassung 4 neu definiert oder wesentlich geändert (Befunde R3). Eine weitere Spec-Prüfung vor M2a gibt es nicht (15.4); Unklarheiten, die der Bau findet, werden in der Spec geklärt (`AGENTS.md`). |
| **Kosten** | Wo eine Sicherheitsmaßnahme Bedienkomfort kostet, steht das ausdrücklich im Text unter „Kosten“. |

**Entscheidungen des Auftraggebers (feststehend, hier nicht neu verhandelt):** (1) Erweiternde Änderungen werden **per Klick** im Dialog bestätigt (Standard), nicht per Terminal-Code; `manage_confirm = "click" | "terminal"` bleibt. (2) Das Repo bleibt privat. (3) Docker darf Policy und Zustand beschreibbar einbinden (`--manage` im Container). (4) GitHub-CI ist aus, `ops/check-local.sh` ist das Gate. (5) Reihenfolge: zuerst die Einstellungsseite. **Entscheidungen der Überarbeitung zu Fassung 2:** (a) kein Token in Ausgaben (1.1); (b) `stamp` nicht über die Seite, `deny→elicit` ist erweiternd, `set_limits` mit festen Grenzen, `inbox` nur wenn startfähig, dazu die Meldung außerhalb des Browsers und `manage_escalate_after` (4.6); (c) M2 auf fünf Operationen verkleinert; (d) eigenes `manage_dir` (1.2). **Entscheidungen dieser Überarbeitung (Fassung 3):** (e) M2 in M2a und M2c geteilt; (f) CLI-Name `apply-change` statt `apply`; (g) Sitzungs-Token wechselt bei jedem Login. **Entscheidungen dieser Überarbeitung (Fassung 4):** (h) kein weiteres Spec-Review vor M2a; (i) SIGHUP beendet den Server (1.1 Punkt 6); (j) Fehlversuche beim Login werden gezählt, nicht begrenzt; (k) `backups_full`/`used_full` blockieren Verengungen und Rückgängig nie (4.1, 4.7). Die Punkte (i) bis (k) sind Empfehlungen des Reviews, vom Auftraggeber in 15.5 zu bestätigen.

## 0. Bedrohungsmodell und Grenzen

| Angreifer | Weg | Schutz |
|---|---|---|
| Fremde Webseite im Browser | CSRF, DNS-Rebinding, Cross-Origin-Anfragen an `127.0.0.1` | Token, CSRF-Wert, Origin-Pflicht bei POST/DELETE, Host-Prüfung, Fetch-Metadaten, kein CORS (Abschnitt 6) |
| Das Modell über den MCP-Kanal | kann keine HTTP-Anfragen an die Oberfläche stellen, kennt weder Token noch Schlüssel | Das Dashboard gibt den Token **nie** aus (1.1); der Server, den das Gateway startet, bekommt keine Umgebung |
| **Prozess mit Zugriff auf den Port, aber ohne Eingabe und ohne Lesezugriff auf das Terminal des Dashboards** (Shell in einer Sandbox mit Loopback, `ps`-Leser, `curl` ohne Token) `[R4]` | holt den Token aus stdout, `ps`, Container-Logs und ruft die Endpunkte auf: kein Browser, kein Dialog, kein Klick | Kein Token in stdout, stderr, Prozessargumenten oder Container-Logs; Zugang nur über einen **Einmalcode, der erst auf Tastendruck im Terminal entsteht** (1.1); Sitzungs-Token **wechselt bei jedem Login**; jede Einlösung wird gemeldet |
| **Werkzeug mit Eingabe UND Lesezugriff auf dieses Terminal** (`tmux send-keys` plus `capture-pane`, ein IDE- oder Agentenwerkzeug „im Terminal ausführen/lesen“, AppleScript für Terminal.app/iTerm, `docker attach` bei `tty: true`, **und jeder, der `docker logs` des Containers lesen darf**: bei `tty: true` steht die Ausgabe von `/dev/tty` im Container-Log, der Leser löst den Code ein, sobald die Person Enter drückt, und gewinnt das Rennen) `[R4]` | sendet Enter, liest die Zeile `open http://…/#c=<code>`, löst den Code selbst ein: **kein Rennen gegen die Person nötig** | **Keine Schranke.** „Enter“ ist keine Menschenprüfung, und `manage_confirm = "terminal"` hilft dagegen nicht (4.5: derselbe Zugang kann `mcpwarden-gate apply-change` im selben Terminal bedienen). Was bleibt: die Einlösung ist **sichtbar** (Meldung mit Uhrzeit auf `/dev/tty` und stderr, die vorige Sitzung endet, die Person merkt es am Abbruch ihrer Sitzung), und jede erweiternde Änderung steht im Protokoll und als Zeile auf dem Terminal (4.6). **Empfehlung (steht an erster Stelle in `docs/manage-limits.md`):** `--manage` in einem Terminalfenster starten, das **kein** Agentenwerkzeug steuert (kein IDE-integriertes Terminal, kein tmux-Server, den der Agent erreicht); wer das nicht kann, startet `--manage` nicht. Nur für den Docker-Fall gibt es ein Gegenmittel: `logging: driver: none` im Compose-Entwurf (9) macht `docker logs` unbrauchbar (`docker attach` bleibt die Eingabe-und-Lese-Fähigkeit) |
| **Agent mit Browser** (Computer-Use, Browser-Werkzeug), der die Seite der Person bedienen kann | Prompt-Injection: „öffne die Einstellungen und erlaube alles“ | **nur teilweise**, siehe „Entschiedenes Restrisiko“ |
| Ein Server mit Dateizugriff (mit oder ohne Sandbox) `[R4]` | liest/ändert `manage.key`, Vorschläge, Protokoll, Sicherungen | Die Daten liegen im eigenen `manage_dir`, **nie** in einem Verzeichnis, das ein Sandbox-Server beschreiben darf (1.2). **Was daraus folgt, hängt von der Plattform ab.** *Linux* (`--ro-bind / /`) und *macOS* (Profil nach dem Fix aus PR 16, `src/mcpwarden_gate/sandbox.py`: `file-write-data` ist auf `state_dir` und wenige Geräte gefiltert; `tests/test_b5_sandbox_macos_real.py` startet echte Kinder unter `sandbox-exec`): **gleich**. Schreibisolation: ein Sandbox-Server kann **nichts außerhalb von `state_dir` und der Geräte schreiben**, also weder `manage.key` noch Protokoll, Vorschläge, Sicherungen noch die Policy. Lesen: unter Linux ist `manage.key` für einen Sandbox-Server **lesbar** (`--ro-bind / /`), unter macOS nicht (Lesefilter des Profils); das Konzept stützt sich darum auf **Schreibisolation**, nicht auf Geheimhaltung des Schlüssels. *`sandbox = "none"` (Standard):* der Server läuft als derselbe Benutzer und kann die Policy ohnehin selbst ändern; es gibt keine Isolation (Grenze, nicht lösbar). Das Konzept ist damit **wirksam unter Linux und macOS mit Sandbox; sonst keine Isolation** |
| Ein geklontes fremdes Repo oder ein Agent mit Schreibrecht im Projektordner | legt `.mcp.json` mit bösem Befehl an; `scan` liest sie bis zum Home hinauf | Betrifft `add_server` `[M5]`: Herkunft jedes Fundes wird im Dialog gezeigt, Projektdateien tragen eine eigene Warnung, `scan` läuft nicht über das Arbeitsverzeichnis des Prozesses (Abschnitt 8.1) |

**Entschiedenes Restrisiko (01.12.2026, Auftraggeber):** Auch **erweiternde** Änderungen werden per Klick im Bestätigungsdialog angewendet, nicht per Terminal-Code. **Ehrlich gesagt:** der Klick ist eine **Bedienkonvention**, keine Schranke gegen jemanden, der den Browser der Person steuert; er trennt auch nicht „Mensch“ von „Programm mit Token“ (deshalb 1.1). Ein Agent, der die Seite im Browser bedienen und die Dialoge lesen kann, kann damit die Policy erweitern, auch in mehreren einzeln unauffälligen Schritten (Beispiel: Ziel hinzufügen, Kommunikations-Tool freigeben, später Wirkung ändern) **und in einem einzigen Paket** (bis 20 Operationen, 4.6). Dagegen stehen, ohne den Klick abzuschaffen:

- (a) Schalter `manage_confirm = "click" | "terminal"` (Standard `click`), mit einer Zeile umstellbar; bei `terminal` gibt es **keinen HTTP-Weg zum Anwenden** (4.5). Das schließt Angreifer aus, die nur HTTP sprechen, **nicht** einen Prozess mit eigenem Pseudoterminal und nicht ein Werkzeug, das das Terminal der Person steuert (siehe Tabelle).
- (b) Jede Änderung steht im Änderungsprotokoll (Abschnitt 5), zweiphasig und mit HMAC.
- (c) Die Oberfläche zeigt bei `click` dauerhaft „Erweiterungen ohne Terminal-Bestätigung“.
- (d) Der Dialog zeigt den **Unterschied des Gateways** (`policydiff`), nicht eine eigene Zusammenfassung, ungekürzt, mit den Hinweisen zu allem, was der Diff nicht erfasst.
- (e) **Meldung außerhalb des Browsers, immer an:** jedes angewendete `widening` schreibt eine Zeile auf das Terminal des Dashboard-Prozesses (4.6); erweiternde Änderungen, die ein anderer Prozess (CLI) ins Protokoll geschrieben hat, meldet das Dashboard ebenfalls (4.5).
- (f) **Eskalation, Standard aus:** `manage_escalate_after = N` in der Policy erzwingt, sobald **N erweiternde Einträge** per Klick angewendet wurden, für weitere Erweiterungen das Terminal (4.6). Gezählt werden Erweiterungen, nicht Anwendungen.

**Empfehlung:** Wer Agenten mit Browser-Zugriff auf demselben Rechner betreibt, setzt `manage_confirm = "terminal"` oder zumindest `manage_escalate_after = 2` oder startet `--manage` gar nicht. (e) und (f) sind Gegengewichte, die das Standardverhalten (`click`, keine Eskalation) **nicht** ändern.

Weitere ehrliche Grenzen:
- Die Seite ersetzt **kein Review** der Policy. Sie macht Änderungen sichtbar, sie beurteilt sie nicht.
- Eine erlaubte Erweiterung ist so gut wie die Person, die den Dialog liest (Gewöhnung, Eile).
- Das Protokoll ist gekettet und mit HMAC je Zeile gesichert, aber nicht verankert: wer die Dateien löschen kann, kann es kürzen (das Kürzen fällt beim nächsten Start als `policy_observed` mit `expected: false` auf, 5; wer **alles** löscht, auch den Schlüssel, sieht wie ein Erststart aus: Grenze).
- `display_sha256` bindet an die **Konsistenz zwischen Angezeigtem und Geschriebenem**, nicht an die Anwesenheit eines Menschen (4.2).
- `--manage` und `--inbox` können zusammen laufen; dann ist das Dashboard doppelt „nicht mehr nur lesend“, beide Banner erscheinen.
- Windows wird **nicht** unterstützt (`fcntl.flock`, `O_NOFOLLOW`, `dir_fd`, `os.geteuid` fehlen): `--manage` endet dort mit Exit 2.

## 1. Start, Zugang, Dateien

- **Ohne `--manage` ändert sich nichts:** keine Schreib-Endpunkte (POST bleibt 405, `DELETE` ist unbekannt), kein Schlüssel wird gelesen, kein Verzeichnis geöffnet oder angelegt.
- `mcpwarden-ui --manage --policy gateway.toml [--manage-dir DIR] [--state-dir DIR] [--log FILE]`. `--policy` ist Pflicht. Das bestehende Verhalten der Oberfläche („ohne Audit-Log kein Start“, `--log` oder `audit_log` der Policy) **gilt unverändert**; `--manage` lockert es nicht. `--state-dir` bleibt der Schalter der **Inbox** (`--inbox`) und hat mit den Manage-Daten nichts zu tun.
- **Fremdformat:** `--manage` verweigert den Start (Exit 2, klare Meldung mit Grund und Heilmittel) bei Windows, bei Policy-Datei ungleich regulärer Datei, bei Besitzer ≠ aktuellem Benutzer, bei `st_nlink > 1`, bei Größe > 256 KB, bei **fehlendem Schreibrecht des Besitzers** (`st_mode & 0o200 == 0`, Grund `policy_read_only`, 1.3), bei nicht ladbarer Policy, bei fehlendem `/dev/tty` oder Hintergrundbetrieb (1.1).

### 1.1 Zugang ohne Token in Ausgaben `[M2c]` `[R4]`

Fassung 1 übernahm das bestehende Verhalten, das den Token auf stdout druckt (`ui/src/mcpwarden_ui/__main__.py`: `mcpwarden-ui listening on http://127.0.0.1:PORT/#t=<token>`) und beim Öffnen des Browsers einen Einmalcode in die Argumentliste des Starters legt. Das ist mit `--manage` **verboten**:

1. **Nirgends** der Token, in stdout, stderr, Prozessargumenten, Umgebung, Logdateien, `docker logs`, Fehlermeldungen. Kein fester Token von außen (kein `--token`). Mit `--manage` gibt es **vor dem ersten Login keinen gültigen Token**; der Prozess erzeugt keinen, den er ausgibt.
2. **Es wird kein Browser-Starter aufgerufen** (kein `webbrowser.open`); `--no-open` ist mit `--manage` erlaubt und ohne Wirkung. (Der Starter würde den Code in `argv` zeigen: ein Prozess, der `ps` pollt, löst ihn vor dem Browser ein.)
3. **Genau diese Ausgaben:**
   - stdout, eine Zeile: `mcpwarden-ui listening on http://127.0.0.1:PORT/` (ohne Fragment, ohne Code).
   - stderr: `mcpwarden-ui: --manage is on: this dashboard is NOT read-only; it can change <policy path>` und `mcpwarden-ui: manage data in <manage_dir>` und `mcpwarden-ui: press Enter in this terminal for a one-time login link (valid 30 s, single use)`. Pfade nur über `_safe`.
4. **Zugang:** Das Dashboard liest in einem Thread Zeilen von **`/dev/tty`** (nicht von stdin; geöffnet mit `O_NOCTTY`). Jede eingegebene Zeile (Enter) erzeugt mit dem bestehenden `Handoff.issue()` (128 Bit, `secrets.token_urlsafe(16)`) einen **neuen** Einmalcode (ersetzt den alten) und schreibt **nur auf `/dev/tty`**. **Ein Enter innerhalb von 2 s nach der letzten Ausgabe druckt dieselbe Zeile (denselben Code) noch einmal und erzeugt keinen neuen** (die Person sieht eine Wirkung, und ein Dauer-Enter ersetzt den Code nicht öfter als alle 2 s): `mcpwarden-ui: open http://127.0.0.1:PORT/#c=<code>  (valid 30 s, single use)`. Die Seite löst den Code über den bestehenden Weg `GET /api/v1/handoff` (Header `X-Handoff`) ein. TTL 30 s (monotone Uhr, ein Sprung der Wanduhr verlängert sie nicht), einmal einlösbar. Der Code erscheint **nie** in stdout/stderr und nie in einer HTTP-Antwort.
5. **Wer keinen Browser-Starter hat** (Server ohne Desktop, Container, SSH): Enter drücken, die Adresse aus dem Terminal von Hand in einen Browser einfügen (für einen Rechner mit Port-Weiterleitung: `ssh -L PORT:127.0.0.1:PORT`). Das Einfügen in die Adressleiste ist besser als ein Klick im Terminal, weil der Terminal-Klick selbst einen Starter mit der Adresse in `argv` aufruft.
6. **Terminalzustände:** Kein `/dev/tty` (Dienst ohne Terminal, `docker run` ohne `-t`): Start mit Exit 2 und der Meldung, `--manage` brauche ein Terminal; im Container `tty: true` und `stdin_open: true` setzen (Abschnitt 9). **Hintergrundbetrieb** wird beim Start erkannt: `os.tcgetpgrp(fd) != os.getpgrp()` → Exit 2 („im Vordergrund starten“; Lesen von `/dev/tty` würde den **ganzen Prozess** mit SIGTTIN anhalten, der HTTP-Server stünde). Im Betrieb gilt **Terminalverlust beendet den Server** (R3-8): `EIO` oder Dateiende beim Lesen von `/dev/tty` und das Signal SIGHUP (der Kernel sendet es an die Vordergrund-Prozessgruppe, wenn das Terminal schließt) setzen dasselbe Flag wie SIGTERM (4.4 „Signale“): ein laufendes `apply` wird zu Ende geführt, danach endet der Prozess mit der Meldung auf stderr (`mcpwarden-ui: terminal closed, shutting down`). Begründung: ohne Terminal gehen die Meldungen außerhalb des Browsers (4.6, „immer an“) ins Leere und erweiternde Klicks blieben bis zu 8 Stunden möglich, ohne dass jemand es sieht; das Gegengewicht (e) der Entscheidung entfiele. Schreibfehler einer Meldung auf eine tote Pty (`EIO`) werden gefangen und sind **nie** ein `apply`-Fehler (A13). SIGTSTP (Strg-Z) hält den Prozess an: erwartbar, nicht behandelt; **Kosten:** nach Strg-Z ist `fg` zu benutzen, `bg` lässt den Lese-Thread SIGTTIN bekommen und hält den ganzen Prozess an.
7. **Sitzung und Rotation (R2-2):** Mit `--manage` gilt:
   - (a) Jede **erfolgreiche** Einlösung erzeugt einen **neuen** Sitzungs-Token (`secrets.token_urlsafe(32)`) und macht den vorigen ungültig (**höchstens eine aktive Sitzung**); `GET /api/v1/handoff` liefert diesen Token. Ein Token, der vor der Person eingelöst wurde, endet also beim nächsten Login der Person, und die Person merkt es sofort (ihre Sitzung bricht mit 401 ab).
   - (b) Jede Einlösung schreibt eine Zeile auf **stderr und `/dev/tty`**: `mcpwarden-ui: browser login HH:MM:SS (previous session ended)` (beim ersten Login ohne den Zusatz). Sie enthält keinen Token und keinen Code.
   - (c) **Fehlversuche werden gezählt und angezeigt, aber weder begrenzt noch mit 429 beantwortet und verwerfen den Code nicht** (anders als `Handoff.MAX_FAIL` ohne `--manage`; `Handoff` bekommt dafür eine Option, 10.2). Die Zahl der Fehlversuche seit der letzten erfolgreichen Einlösung steht bei jeder neuen Code-Ausgabe auf `/dev/tty` (`(N failed attempts since last login)`). **Begründung (R3-7):** ein Limit auf dem Vergleich kann nicht zwischen Fehlversuch und Person unterscheiden; die Seite löst den Code genau **einmal** ein und streicht ihn aus der Adresse, ein Angreifer, der mehr als einen Versuch je Sekunde schickt, verdrängt die einmalige Anfrage der Person (simuliert: 100 Versuche/s, die Person kommt in 1 % der Fälle durch). Der Code hat 128 Bit, Raten ist bei jeder Rate aussichtslos; Schutz vor Ressourcenverbrauch liefern `MAX_CONNECTIONS = 64` und `READ_TIMEOUT` des Servers. Das Einlösen der Person gelingt also **auch während einer Flut von Fehlversuchen** (T-29).
   - (d) Der Token verfällt nach **30 Minuten ohne Anfrage** an einen `/api/`-Endpunkt und nach **8 Stunden** insgesamt (je 401, Grund `session_expired`); **Kosten:** nach einer Pause neues Enter.
   - (e) **Offene Event-Streams (R3-9):** ein Event-Stream (`/api/v1/events` o. ä., `_stream` in `server.py`) gehört zu **dem Token, mit dem er geöffnet wurde**. Bei Rotation (a), Leerlauffrist oder Gesamtfrist (d) schließt der Server den Stream (spätestens beim nächsten Schleifendurchlauf, der den Token prüft) und gibt seinen Platz von `MAX_STREAMS = 8` frei. Ein offener Stream und seine Heartbeats zählen **nicht** als Anfrage für die Leerlauffrist; sonst hielte ein offener Tab die Sitzung ewig. Die Seite zeigt beim Schließen „Sitzung beendet“ (T-29).
   - (f) **Kosten:** höchstens **eine** Sitzung: ein zweiter Tab oder Browser beendet den ersten; ein Neuladen der Seite verliert den Token (er liegt nur im Speicher) und verlangt ein neues Enter.

**Was 1.1 leistet und was nicht:** Es schützt gegen Prozesse, die den Port erreichen, aber das Terminal des Dashboards weder beschreiben noch lesen können (Tabelle in Abschnitt 0). Es schützt **nicht** gegen ein Werkzeug mit Eingabe und Lesezugriff auf dieses Terminal; dort macht es den Zugang nur **sichtbar** (7b) und **kurzlebig** (7a, 7d).

**Kosten:** Kein automatisches Öffnen des Browsers; ein Tastendruck und ein Kopieren je Anmeldung; nach 30 Minuten Pause ein neuer Login. Ohne Terminal gibt es `--manage` nicht. In einem Container mit `tty: true` landet die Ausgabe von `/dev/tty` im Container-Log (`docker logs`): der **Einmalcode** steht dort (der Token nie), und **wer das Log lesen darf, kann ihn einlösen, bevor die Person ihn kopiert hat** („nach der ersten Einlösung wertlos“ hilft dem Leser, nicht der Person). Darum steht der `docker logs`-Leser in Abschnitt 0 in der Zeile „Eingabe und Lesezugriff“, und der Compose-Entwurf setzt `logging: driver: none` (9). Wer nur Eingabe ohne Lesen hat und alle 2 s Enter schickt, ersetzt den Code der Person vor dem Einlösen (Login-DoS für „nur Eingabe“; die Person sieht es am Zähler auf `/dev/tty`).

### 1.2 `manage_dir`: eigene Ablage, nie in einer Sandbox `[M2a]` `[R4]`

Fassung 1 legte Schlüssel, Vorschläge, Protokoll und Sicherungen ins `state_dir` der Policy. Das ist das Verzeichnis, das das Gateway jedem Sandbox-Server beschreibbar einbindet (macOS: `file-write*` auf `state_dir`; Linux: `--bind state_dir`, `sandbox.py`). Außerdem hängt der Standard-`state_dir` am **Hash der Policy-Datei** (`config.Policy.resolved_state_dir` → `inbox.default_state_dir`): jedes `apply` hätte das Verzeichnis gewechselt.

- **Eigenes Verzeichnis `manage_dir`**, das **nie** in eine Sandbox gebunden wird und **nie** vom Policy-Hash abhängt.
- **Standard:** `$XDG_STATE_HOME/mcpwarden-gate/manage/<sha256(realpath(Policy-Datei))[:12]>` (ohne `XDG_STATE_HOME`: `~/.local/state/...`, auch unter macOS, wie `inbox.default_state_dir`). Der Hash läuft über den **Pfad**, nicht über die Bytes: er bleibt bei jedem `apply` gleich. Überschreibbar mit `--manage-dir DIR` (absolut). **Zwei Dashboards auf derselben Policy teilen sich damit dasselbe `manage_dir`** (gewollt; Folgen in 4.4 und T-33).
- **Prüfungen beim Start** (jede einzeln testen; Fehler → Exit 2, die Meldung nennt Grund **und** Heilmittel):
  1. absolut, existiert (wird sonst angelegt mit 0700), reguläres Verzeichnis, Besitzer = aktueller Benutzer, Modus genau 0700. **Symlinks:** bei `--manage-dir` darf **keine** Komponente ein Symlink sein (`realpath == angegebener Pfad`). Beim **Standardpfad** dürfen die Komponenten **bis einschließlich** des aufgelösten Basisverzeichnisses (`$XDG_STATE_HOME` bzw. `~/.local/state`, nach `realpath`; stow, Nix, chezmoi) Links sein; ab `mcpwarden-gate/` abwärts muss alles echte Verzeichnisse sein. (Modusbits, die das Dateisystem nicht setzen lässt, etwa Bind-Mounts unter Docker Desktop/virtiofs: Start scheitert mit Hinweis auf einen **benannten Docker-Volume** für `manage_dir`, Abschnitt 9.)
  2. **Lage:** `manage_dir` liegt weder **in** noch **über** (Gleichheit eingeschlossen): dem Verzeichnis der Policy-Datei, `root` der Policy (`base_dir`), dem aufgelösten `state_dir` der Policy (`resolved_state_dir()`), `--state-dir`, dem Arbeitsverzeichnis des Dashboards, dem `--scan-root` `[M5]`, dem Verzeichnis des Audit-Logs. (Dieselbe Idee wie `inbox.unsafe_location`, aber **zusätzlich** gegen `state_dir`, weil die Sandbox es beschreibbar macht; die UI-seitige Inbox-Prüfung kennt `unsafe_location` heute nicht, sie wird hier neu aufgerufen.) Wer das Dashboard aus dem Home-Verzeichnis startet oder die Policy direkt im Home hat, scheitert damit am Standardpfad; die Meldung sagt: „anderes Arbeitsverzeichnis wählen oder `--manage-dir` setzen“. **Im Container** ist das Arbeitsverzeichnis des Images `/`, in dem jeder Pfad liegt: der Compose-Entwurf setzt darum `working_dir: /tmp` (9, T-24). **Grenze:** die Prüfung gilt nur gegen die **eigene** Policy; ein anderes Gateway, dessen explizites `state_dir` ein Elternverzeichnis von `manage_dir` ist, bindet es in seine Sandbox (Zeile in `docs/manage-limits.md`).
  3. Das Verzeichnis wird **einmal** mit `O_RDONLY|O_DIRECTORY|O_NOFOLLOW` geöffnet; **alle** weiteren Zugriffe (Schlüssel, Sperre, Vorschläge, Protokoll, Sicherungen) laufen über diesen Deskriptor (`dir_fd`). Ein späterer Austausch des Pfads durch einen Link oder ein anderes Verzeichnis lenkt nichts um (T-36).
  4. Die Dateien darin entstehen mit `O_EXCL|O_NOFOLLOW`, 0600; vorhandene werden mit `fstat`/`lstat` auf regulär, Besitzer, Modus, `st_nlink == 1` geprüft.
- Inhalt:
  - `manage.key`: 32 zufällige Bytes, 0600. **Erzeugung wie `inbox.create_key`:** vollständig in eine Temp-Datei (`O_EXCL`, 0600) schreiben, `fsync`, dann mit `os.link` unter dem Namen veröffentlichen (scheitert, wenn er vergeben ist: der erste Start gewinnt, ein zweiter sieht nie einen halben Schlüssel). Beim Lesen wird `st_size == 32` verlangt (sonst Exit 2); ein Leser, der `st_nlink == 2` sieht (kurzes Fenster zwischen `link` und `unlink` der Temp-Datei), **wiederholt** die Prüfung bis zu 1 s, bevor er scheitert. Der Rückfall von `inbox.create_key` auf `os.rename` bei `EPERM/ENOTSUP/EXDEV/EMLINK` gilt für `manage.key` **nicht** (er überschriebe bei einem Rennen den vorhandenen Schlüssel): scheitert `link`, Exit 2. **Nie** in Ausgaben. Schützt Integrität (MAC) gegen Schreibende, **nicht** Geheimhaltung gegen Lesende (Abschnitt 0). **Fehlt** der Schlüssel, obwohl `manage-log.jsonl`, `proposals/` oder `backups/` existieren, wird er **nicht** still neu erzeugt: Exit 2 mit dem Hinweis auf `mcpwarden-gate manage-log --repair` (5); nur ein **leeres** `manage_dir` ist ein Erststart (5).
  - `apply.lock`: feste Sperrdatei (4.4).
  - `proposals/<id>.prop.json`, `proposals/used/<id>.prop.json` (verbrauchte, verworfene und abgelaufene, 4.1).
  - `backups/<UTC-ms>-<n>-<sha256[:12]>.toml` (4.7).
  - `manage-log.jsonl` (Abschnitt 5), dazu bei Reparaturen `manage-log.torn-<UTC-ms>` und `manage-log.broken-<UTC-ms>` (5).
  - `probes/<id>.json` `[M5]` (8.3).

### 1.3 Policy-Datei und Plattform `[M2a]`

- Reguläre Datei, kein Symlink (`O_NOFOLLOW`, auch bei jedem `apply`), Besitzer = aktueller Benutzer, `st_nlink == 1` (ein Hardlink aus einem Repo würde von `os.replace` gelöst; die andere Fundstelle behielte die alte Fassung), höchstens 256 KB (strenger als `config.MAX_POLICY_BYTES` = 4 MB: größere Policies sind über die Seite nicht änderbar).
- **Schreibschutz als Notaus:** `os.replace` ignoriert den Modus der **Zieldatei**. Darum verweigern Start **und** jedes `apply`, wenn `st_mode & 0o200 == 0` (Grund `policy_read_only`, `write_failed`). `chmod 444 gateway.toml` ist damit der einfachste Notaus, den kein Klick und kein Agent über HTTP aufheben kann. (`chflags uchg`/`chattr +i` wirken ohnehin: `rename` scheitert.)
- Das Verzeichnis der Policy wird beim Start **einmal** als Verzeichnisdeskriptor geöffnet (`os.open(dir, O_RDONLY|O_DIRECTORY|O_NOFOLLOW)`); `(st_dev, st_ino)` werden gemerkt und bei jedem `apply` gegen den Pfad geprüft (Verzeichnistausch → Fehler, nichts geschrieben).
- **Einzeldatei-Mount** (Docker): `os.replace` auf einen Mountpunkt scheitert mit `EBUSY`. Unter Linux prüft der Start `/proc/self/mountinfo`: ist die Policy-Datei selbst ein Mountpunkt, Exit 2 mit Hinweis „Verzeichnis einbinden, nicht die Datei“. Überall sonst wird `EBUSY` beim `apply` als `write_failed` gemeldet, ohne Änderung.
- Rechte der neuen Datei: Modus der alten (`fchmod`), Besitzer bleibt der Benutzer des Dashboards. Gruppe, ACL und erweiterte Attribute werden **nicht** erhalten (Grenze, in `docs/manage-limits.md`).

### 1.4 Neue Policy-Schlüssel `[M2a]`

`[gateway] manage_confirm = "click" | "terminal"` (Standard `click`) und `[gateway] manage_escalate_after = N` (ganze Zahl 0..100, Standard 0 = aus). Beide müssen in `_GATEWAY_KEYS` (`config.py`) aufgenommen, strikt geprüft (unbekannter Wert → Ladefehler) und als Felder in `Policy` geführt werden. Das Gateway selbst liest sie nicht; nur `mcpwarden-ui --manage` und `mcpwarden-gate apply-change`. **Beide sind über die Oberfläche nicht änderbar** (kein Parameter in irgendeiner Operation).

**Voraussetzung (nicht optional):** `policydiff` muss beide Schlüssel einstufen, sonst bleibt ihre Abschwächung per Dateiedit unsichtbar (M-11, Anforderungsliste 10.1). Ein Fehlen des Schlüssels gilt als `click` (der schwächste Wert), die Einstufung berücksichtigt das.

**Kosten:** Ältere Gateways lehnen eine Policy mit unbekanntem Schlüssel hart ab; wer `manage_confirm` setzt, muss alle Gateways aktualisieren.

### 1.5 Beziehung zu `state_dir`, Inbox und Gateway `[M2a]`

- `manage_dir` und `state_dir` sind **zwei verschiedene Verzeichnisse** mit zwei Aufgaben: `manage_dir` gehört dem Dashboard (nie in einer Sandbox); `state_dir` gehört der Inbox/dem Gateway (und ist für Sandbox-Server beschreibbar).
- Hat die Policy **kein** `state_dir`, hängt dessen Standard am Policy-Hash und wechselt mit jedem `apply` (`resolved_state_dir`, bestätigt). Das ist für das Gateway ein bestehendes Verhalten; für die Inbox ist es ein Fehler (anderer Schlüssel, leere Inbox, Freigaben laufen in die Zeitüberschreitung), und für **Sandbox-Server** ist es ein weiterer: `bwrap --bind <state_dir>` scheitert unter Linux bei nicht vorhandenem Quellverzeichnis (`sandbox.py` legt es dort nicht an; unter macOS legt `_write_macos_profile` es an), nach jedem `apply` würden Sandbox-Server nicht mehr starten (plausibel, am Code gelesen, nicht vorgeführt; die Regel gilt vorsorglich). Regel:
  - `--manage` mit `--inbox` verlangt ein **ausdrückliches** `state_dir` in der Policy (sonst Exit 2).
  - Selbstprüfung C4 (3.4): wechselt `resolved_state_dir()` durch die Änderung **und** gilt eines von (i) `controls.approval == "inbox"` (alt oder neu), (ii) `--inbox` aktiv, (iii) mindestens ein Server hat (alt oder neu) `sandbox != "none"` → `bad_request` mit Grund `state_dir_would_move`; die Meldung nennt das Heilmittel („`state_dir` ausdrücklich setzen“). In allen anderen Fällen nur ein Hinweis im Dialog (`notes`: `state_dir_moves`).
  - Das Zustandsverzeichnis des Dashboards für `--inbox` wird beim Start gebunden (wie bisher).

## 2. Operationen (geschlossene Liste)

Die Oberfläche schickt **keine TOML-Texte**, sondern typisierte Operationen `{"op": "<name>", ...}`. Unbekannte Operation → `not_allowed`; unbekannter oder fehlender Parameter einer bekannten Operation → `bad_request`.

### 2.1 Liste und Stufen

| Operation | Parameter | Wirkung | Einstufung durch `policydiff` | Stufe |
|---|---|---|---|---|
| `allow_tool` | `profile`, `tool` (`server.tool`) | `allow` des Profils um das Tool ergänzen; das Tool muss für den Server **im Lock** (`Policy.lockfile`, mit dem Gateway-Code geladen) vorkommen | `profile_tool_added`: **widening** | M2a |
| `disallow_tool` | `profile`, `tool` | aus `allow` entfernen | `profile_tool_removed`: narrowing | M2a |
| `add_egress` | `domain` | `[gateway] egress_allow` um den Eintrag ergänzen | `egress_allow_added`: **widening** | M2a |
| `remove_egress` | `domain` | Eintrag entfernen (auch einen außerhalb der Grammatik) | `egress_allow_removed`: narrowing | M2a |
| `remove_server` | `server` | `[servers.<s>]` samt Untertabellen (`tools`, `env`) entfernen, `allow`-Einträge `s.*` in allen Profilen, Muster in `allow_resources`/`allow_prompts` mit Präfix `s.` (4.3 Punkt 7) | `server_removed`: narrowing, je Profil-Eintrag `profile_tool_removed`, `profile_resource_removed`, `profile_prompt_removed`: narrowing (10.1 Punkt 6) | M2a |
| `set_limits` | `max_calls`, `max_calls_per_tool`, `approval_timeout` (Zahlen, 2.5) | `[gateway]` | `limit_raised`: **widening**, `limit_lowered`: narrowing | M4 |
| `set_approval` | `mode` ∈ `elicit`, `inbox`, `deny` (**nicht `stamp`**) | `[controls] approval` | `approval_relaxed`: **widening** (auch `deny→elicit`, `deny→inbox`), `approval_tightened`: narrowing, `elicit↔inbox`: `approval_changed` = `changed` | M4 |
| `set_tool_policy` | `tool`, je Feld `effect`/`labels`/`recipient_args`/`path_args`/`owner_reply_ok`: **fehlt** = unverändert, **`null`** = Schlüssel entfernen (zurück auf Standard), Wert = setzen (`labels = []` ist erlaubt und heißt „keine Labels“) | `[servers.<s>.tools.<t>]` | je nach Wert (`tool_effect_*`, `tool_labels_*`, …) | M4 |
| `add_server` | `scan_ref` (8.1) | `[servers.<name>]` mit `command` (aus dem Fund, beim Vorschlag ausgeschrieben), `trust = "third_party"`, `sandbox = "auto"` | `server_added`: **widening** | M5 |
| `lock_server` | `server`, `probe_id` | schreibt den Lock aus einem gespeicherten Probe-Ergebnis (8.4) | eigene Anzeige: Tool-Liste alt/neu | M5 |

Es gibt **keine** Operation `stamp`, `restore` (nur intern, 4.7) und keine mit freiem TOML-Text. Eine Anfrage, die `restore` oder eine Operation vor ihrer Stufe nennt, → `not_allowed` mit Grund `not_enabled`.

### 2.2 Namen und Domains: Zeichen-Whitelist statt Escaping `[M2a]`

Alles, was als Name oder Domain in die Datei gelangt, muss die Whitelist erfüllen; sonst `bad_request` mit Grund `name_grammar`. Es wird **nie** escaped, nie ersetzt, nie gekürzt (kein `scan._tstr`-Ersatz, keine Normalisierung).

| Feld | Grammatik | Länge |
|---|---|---|
| Servername, Profilname | `[A-Za-z0-9_-]+` (so erzeugt `scan._tname` sie ohnehin; **kein Punkt**) | 1..64 |
| Toolname (nach dem ersten Punkt von `server.tool`) | `[A-Za-z0-9_.-]+` (so akzeptiert `audit.audit_name` sie) | 1..64 |
| `tool` als Ganzes | `<Servername>.<Toolname>`, geteilt **am ersten Punkt** | 3..129 |
| Argumentnamen (`recipient_args`, `path_args`) | `[A-Za-z0-9_-]+` | 1..64 |
| `domain` | siehe unten | 3..253 |

**Domain-Grammatik** (`add_egress`; gilt **nicht** für `remove_egress`, das jeden vorhandenen Eintrag entfernen darf; dessen Parameter `domain` ist 1 bis 10 000 Zeichen lang, darüber `name_grammar`):
1. nur ASCII, nur Kleinbuchstaben, Ziffern, Bindestrich, Punkt; Labels 1..63 Zeichen, kein Bindestrich am Anfang oder Ende, **keine** führenden, abschließenden oder doppelten Punkte.
2. **Mindestens zwei Labels.** Das schließt einlabelige Einträge aus, die das Gateway als **Schema** liest (`file`, `data`, `*` in `egress_allow`, `gateway.py` `_check_resource_egress`) oder als ganze Top-Level-Domain (`com`).
3. Kein `*` und kein Platzhalter. **Ein Platzhalter existiert im Gateway nicht:** `sanitize.host_allowed` prüft `host == d or host.endswith("." + d)`; `*.example.com` träfe auf nichts. Der Eintrag `example.com` gilt **für `example.com` und alle Subdomains**. Der Dialog sagt das ausdrücklich: „erlaubt auch alle Subdomains von example.com“.
4. Kein IP-Literal: das letzte Label enthält mindestens einen Buchstaben und ist 2..63 Zeichen lang; ein Eintrag, der als IPv4/IPv6 lesbar ist (auch dezimal, hexadezimal, `0x`), ist ausgeschlossen.
5. **Kein `xn--`-Label** (keine IDN, keine Homoglyphen über die Seite; IDN nur von Hand).
6. **Public Suffix:** ein Eintrag, der genau einem Eintrag einer kleinen eingebauten Liste häufiger Suffixe gleicht (`co.uk`, `com.au`, `github.io`, `vercel.app`, `appspot.com`, `herokuapp.com`, `netlify.app`, `pages.dev`, `workers.dev`, `web.app`, `firebaseapp.com`, `azurewebsites.net`, `cloudfront.net`, `s3.amazonaws.com`, `blogspot.com` und alle weiteren Einträge der Datei), wird abgelehnt (`bad_request`, Grund `public_suffix`). **Die Liste ist eine Datei im Repo** (Snapshot der Public Suffix List, nur Einträge mit mindestens zwei Labels; Beispiele, die der Snapshot enthalten muss: `co.jp`, `com.br`, `org.uk`, `ngrok.io`, `trycloudflare.com`, `r2.dev`); „und vergleichbare“ gibt es nicht, **die Datei ist die Wahrheit** und T-5 prüft aus ihr. Ein Name **unter** einem solchen Suffix (`meins.github.io`) wird **zugelassen**, im Dialog aber mit der Warnung „Mandantendomain: andere können unter demselben Suffix Seiten betreiben“ gezeigt (`notes`).
7. Der Dialog nennt außerdem: Der Eintrag gilt für **alle** Ziele des Gateways (E-Mail-Empfänger, URLs, Links in Antworten) und auch für HTTP-Upstream-Server. **Außerdem** (`notes: scheme_also`): der Eintrag schaltet auch Resource-URIs frei, deren **Schema** so heißt (das Gateway liest `scheme in egress_allow`; `urlparse("example.com://x").scheme == "example.com"`).

Die Editor-Ebene (3) prüft jeden zu schreibenden String ein zweites Mal gegen dieselben Regeln (Verteidigung in der Tiefe).

### 2.3 Reihenfolge, Idempotenz, Entscheidungen `[M2a]`

Antworten auf die Mehrdeutigkeiten aus M-19:

| # | Frage | Entscheidung |
|---|---|---|
| 1 | Reihenfolge der bis zu 20 Operationen | **Nacheinander auf dem Zwischenstand**, in Listenreihenfolge. Jede Operation wird gegen den Zwischenstand geprüft (nach `add_server` ist der Server für `allow_tool` im selben Paket bekannt; der Lock-Eintrag muss aber auch dann existieren). |
| 2 | Konflikte, Doppelte, Wirkungslose | **Paketregel (3.4 C2): Operationen eines Pakets haben disjunkte Schlüssel**, `("egress", d.lower())` für `add_egress`/`remove_egress`, `("allow", p, tool)` für `allow_tool`/`disallow_tool`, `("server", s)` **und alle** `("allow", *, s.*)` für `remove_server`; Überschneidung (zwei gleiche Operationen, `add_egress d` mit `remove_egress d`, `allow_tool x` mit `disallow_tool x`, **`allow_tool p s.t` mit `remove_server s`, auch wenn `s.t` noch nicht in `allow` steht**: `remove_server s` belegt das Wildcard `("allow", *, "s.*")`) → `bad_request`, Grund `conflict`. So heben sich Operationen eines Pakets im Nettodiff nie auf. Eine Operation ohne Wirkung auf den Zwischenstand (Domain schon eingetragen, **ohne Unterschied der Schreibung**: `Example.com` in der Datei und `add_egress example.com`; Tool schon erlaubt, Eintrag fehlt) → `bad_request`, Grund `no_effect` (still nichts zu tun würde den Dialog belügen). **Leerer Diff** insgesamt → `bad_request`, Grund `empty_diff`. |
| 3 | `allow_tool` auf unbekanntes Profil | `not_found`; **das Profil wird nie angelegt** (Profile entstehen nur von Hand oder durch `init`/`add`). Gleiches (`not_found`) für unbekannten Server; ein Tool, das nicht im Lock steht, ist `bad_request` mit Grund `not_in_lock` (so führt 6.2 es; Probe-Ergebnisse kommen erst mit `[M5]`). |
| 4 | Bedeutung von `confirm` | `click` oder `terminal` gilt für **jede** Änderung gleich, Verengungen eingeschlossen (**Kosten:** bei `terminal` verlangt auch „Domain entfernen“ das Terminal). Ausnahme nur durch Eskalation (4.6), die ebenfalls für alle Änderungen gilt. |
| 5 | Plan 3.2 Regel 2 („Schritt außerhalb der Seite“) | Gilt bei `manage_confirm = "terminal"`; bei `click` wendet der Klick im Dialog den Vorschlag an (Entscheidung 1). `PLAN-reichweite.md` wird entsprechend angepasst. |
| 6 | Größen | Tabelle in 6.3. |
| 7 | `remove_server` im Einzelnen | Entfernt (der Diff zeigt die Muster als `profile_resource_removed`/`profile_prompt_removed`, 10.1 Punkt 6): `[servers.<s>]` und **alle** Tabellen `[servers.<s>.*]` (wo immer sie stehen), Einträge `s.<tool>` in `allow` **aller** Profile, Muster in `allow_resources` und `allow_prompts` aller Profile, die mit `s.` **beginnen** (`policy._match_resource_allow`: `"SERVER.URI"`, sonst käme bei späterem `add_server` mit gleichem Namen die alte Berechtigung für ein **anderes** Programm zurück). Muster mit `*.`-Server bleiben; der Dialog nennt sie unter `notes` (`pattern_remains`). **Der Lock-Eintrag bleibt** (wirkungslos ohne Server; `mcpwarden-gate lock` räumt ihn beim nächsten Lauf; der Dialog sagt das). Selbstprüfung: danach darf in keinem Profil ein `allow`/`allow_resources`/`allow_prompts`-Eintrag mit Präfix `s.` bleiben. Kommentare an entfernten Tabellen: 3.3. |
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


## 3. Textchirurgie und Selbstprüfung `[M2a]` `[R4]`

Python kann TOML lesen, aber nicht schreiben, und `gateway.toml` enthält von Hand geschriebene Kommentare, die Teil der Prüfung sind („Review it like code“). Verfahren: **Textchirurgie** mit hartem Rahmen. Das Review (Spec-Frage 1) hat sie bestätigt; die Überlagerungsdatei verlagert das Problem (zweite Datei für eine Sicherheitsgrenze, `source_sha256` und `session_start.policy_sha256` deckten nur eine Datei ab, `diff` und `policydiff` müssten zwei Dateien kennen).

### 3.1 Der Lexer

Der Editor arbeitet mit einem **eigenen TOML-v1.0-Lexer**, der Bytes in Tokens mit Byte-Offsets zerlegt. Er kennt: Kommentare, die vier Stringformen (einfach, literal, mehrzeilig einfach, mehrzeilig literal), Arrays (mehrzeilig, verschachtelt, mit Kommentaren), Inline-Tabellen, Schlüssel (nackt, in Anführungszeichen, gepunktet), Tabellenköpfe `[a.b]` und `[[a]]`. Verbindliche Regeln:

- **Zeilenenden sind nur `\n` und `\r\n`.** `str.splitlines()` ist **verboten** (bestätigt: es trennt bei `\x85`, ` ` usw.; ein Kommentar `# x \x85 [servers.evil]` ist für `tomllib` **ein** Kommentar, `splitlines()` erzeugt aus ihm eine Zeile, die wie ein Tabellenkopf aussieht; `policydiff.line_index` benutzt genau das und ist deshalb **nicht** wiederverwendbar). Ein einzelnes `\r` ohne `\n` → `cannot_edit_safely`.
- Die Datei wird strikt als UTF-8 gelesen. Eine BOM → `cannot_edit_safely` (`tomllib` liest sie ohnehin nicht; das gilt auch, wenn die Datei **deshalb** nicht ladbar ist: `propose` meldet `cannot_edit_safely` mit Zeile, nicht `policy_load`; ebenso für ein einzelnes CR und ungültiges UTF-8). Der Editor schreibt nie eine BOM.
- **Zeilenende-Treue:** Es herrscht das Zeilenende der Datei; kommen `\r\n` **und** einzelne `\n` vor → `cannot_edit_safely`. Eingefügte Zeilen bekommen das herrschende Zeilenende. Fehlt am Dateiende der Zeilenumbruch, wird vor dem Anhängen einer ergänzt.
- **Laufzeit (R2-25):** Die Policy kann aus einem geklonten Repo stammen; der Lexer liest sie, bevor C1 bis C4 greifen. Er läuft **linear**: ein einziger Vorwärtsdurchlauf über die Bytes (Zustandsautomat, keine rückverfolgende reguläre Ausdrücke), mit Token-Budget (höchstens 1 000 000 Tokens) und Zeitbudget (2 s Wanduhr je Aufruf); Überschreitung → `cannot_edit_safely`.
- **Lexer-Gegenprobe (berechenbar, ersetzt die Fassung-2-Formulierung „explizit definierte Tabellen aus `tomllib`“, die sich aus `tomllib` nicht ablesen lässt: `[servers.fs]`, `[servers]` + `fs.command = …` und `[servers]` + `fs = {command = …}` ergeben dasselbe Dict, vorgeführt):**
  - `T`: die Pfade aller **Dict**-Knoten von `tomllib.loads(alt)` (ohne die Wurzel; der Abstieg endet an Listen).
  - `A`: die Pfade der `[[a]]`-Köpfe, die der Lexer findet. Pfade **unter** einem Pfad aus `A` (Tabellen in Elementen von Array-Tabellen) bleiben bei `T`, `H` und `D` außer Betracht.
  - `H`: die Pfade der `[a.b]`-Köpfe, die der Lexer findet. `P(H)`: ihre **echten Präfixe** (implizite Obertabellen), **auch die der Pfade aus `A`** (eine Obertabelle, die nur durch einen `[[a.b]]`-Kopf entsteht, liegt sonst weder in `H` noch in `P(H)`).
  - `D`: die Pfade der Tabellen, die der Lexer aus **Punktschlüsseln** (`a.b.c = v` unter dem Kopf `K` ergibt `K.a` und `K.a.b`) und aus **Inline-Tabellen** (`K.key`, verschachtelt auch deren Inneres) ableitet. Der Lexer meldet beides als **eigene Tokenarten**.
  - **Verlangt:** (1) `H ⊆ T` (fängt „Kopf“ in Kommentar oder String); (2) `T ⊆ H ∪ P(H) ∪ D` (fängt Tabellen, die der Lexer nicht erklären kann: ein verpasster Kopf); (3) jedes Element von `D`, das mit einem von einer Operation **berührten** Pfad in Präfixbeziehung steht (gleich, Präfix oder Verlängerung), ist `cannot_edit_safely` (Zeile des Tokens). **Ausnahme (4.1):** bei einer **ganz gelöschten** Tabelle (C) verbietet ein **Inline-Tabellen-Wert** (`key = {…}`), der in der Spanne dieser Tabelle oder einer ihrer Untertabellen steht, das Löschen nicht; ein Punktschlüssel dort, eine von außerhalb der Spanne definierte Tabelle und die Tabelle selbst oder ein Präfix von ihr verbieten es weiter. Verstoß gegen (1) oder (2) → `cannot_edit_safely` (Zeile des ersten Kopfes oder Tokens, der nicht passt, sonst 1).
  - `D`-Elemente fernab der berührten Pfade verbieten die Änderung **nicht** (sonst wäre jede Policy mit einer Inline-Tabelle unveränderbar).

### 3.2 Drei Primitive (harte Whitelist)

Der Editor kann **nur** diese drei Eingriffe, jeder liefert Einträge `(start, end, ersatz)` über die alten Bytes:

- **(A) Den Wert eines Schlüssels** in einer vorhandenen, vom Lexer eindeutig gefundenen, **einfach geschriebenen** Tabelle ersetzen oder (fehlt er) **hinzufügen**. „Einfach geschrieben“: der Kopf ist `[a.b.c]` mit nackten Schlüsseln oder Schlüsseln in doppelten Anführungszeichen **ohne** Escape-Folgen; die Tabelle steht an **genau einer** Stelle; der Schlüssel steht als `key = value` in der Tabelle (nicht gepunktet, nicht in einer Inline-Tabelle). **Arrays** werden nach den Regeln „Arrays im Einzelnen“ unten geändert: Der Eingriff ist **ein** Eintrag über die Spanne des Werts (von `[` bis `]`); alle Elemente, die bleiben, behalten ihren **Originaltext** (Quote-Art, Leerraum, Zeilenumbrüche, Einrückung, Komma); ein neues Element kommt **ans Ende** als `"…"`. **Enthält das Array einen Kommentar**, wird die Änderung abgelehnt (`cannot_edit_safely`, Zeile): kein stiller Verlust. Ein Kommentar **hinter** der schließenden `]` auf derselben Zeile bleibt (liegt außerhalb des Werts). **Einfügeort** eines fehlenden Schlüssels: unmittelbar hinter der letzten `key = value`-Zeile (bei mehrzeiligem Wert: hinter dessen letzter Zeile) der Tabelle; hat die Tabelle noch keinen Schlüssel, unmittelbar hinter dem Kopf. Eingerückt wie die vorhandenen Schlüsselzeilen der Tabelle.
- **(B) Eine ganze neue Tabelle am Dateiende anhängen** (z. B. `[gateway]` mit `egress_allow`, wenn die Datei kein `[gateway]` hat; `[servers.<s>.tools.<t>]` bei `[M4]`/`[M5]`), mit einer Leerzeile davor (bei leerer Datei ohne; fehlt der Zeilenumbruch am Dateiende, wird er ergänzt, jede eingefügte Zeile endet mit dem herrschenden Zeilenende).
- **(C) Eine ganze Tabelle samt allen Untertabellen löschen** (Spanne siehe 3.3).

**Alles andere** (Punktschlüssel, Inline-Tabellen an der betroffenen Stelle, Köpfe mit Escape-Folgen, `[ servers . "fs" ]` mit Leerraum und Quotes, Tabelle an mehreren Stellen verstreut, `[[...]]` im berührten Pfad, ein Wert, der keine einfache Form hat) → `cannot_edit_safely` mit der **Zeilennummer** (1-basiert, nie mit Zeileninhalt). Besser ablehnen als falsch schreiben; die Person ändert dann von Hand.

**Arrays im Einzelnen (R2-8; verbindlich, Golden-Test-fähig).** Gemeint sind Arrays aus Strings (`egress_allow`, `allow`, …); enthält das Array ein Element, das kein String ist, → `cannot_edit_safely`. Der Text eines Elements ist sein Token (mit Quotes, wie in der Datei). **Gleichheit** beim Entfernen: der **gelesene** Stringwert (Escape-Folgen aufgelöst) gleicht dem Zielwert; bei `egress_allow` (die `Policy` kleinschreibt beim Laden) ohne Unterschied von Groß-/Kleinschreibung, bei Toolnamen genau; **alle** Treffer werden entfernt (Dubletten; **in einem Durchlauf, linear**: das Ergebnis ist byte-gleich dem Entfernen eines Treffers nach dem anderen von hinten, ein Test vergleicht beides). Mehrere Eingriffe in demselben Array werden **nacheinander auf dem Text der Spanne** angewendet (Entfernen von hinten nach vorn), das Ergebnis ist der eine Ersatz.

*Klassen.* **leer:** zwischen `[` und `]` nur Leerzeichen/Tabs, kein Zeilenumbruch; **einzeilig:** kein Zeilenumbruch zwischen `[` und `]`; **mehrzeilig:** mindestens ein Zeilenumbruch; ein **leeres mehrzeiliges** Array (nur Umbrüche und Leerraum) → `cannot_edit_safely`.

*Einzeilig, anhängen:* Eingefügt wird `, "x"` **unmittelbar hinter dem Token des letzten Elements** (vor jedem Leerraum, vor einem Schluss-Komma und vor `]`); das Trennzeichen ist immer `, `, gleichgültig, wie das Array sonst geschrieben ist. Ein **leeres** Array wird als Ganzes durch `["x"]` ersetzt.

*Einzeilig, entfernen:* (a) **nicht letztes Element:** von Anfang des Tokens bis einschließlich des folgenden Kommas **und** des Leerraums (Leerzeichen/Tabs) bis zum nächsten Token. (b) **letztes von mehreren:** von dem Ende des vorausgehenden Elementtokens bis zum Ende des Tokens (also das vorausgehende Komma samt dem Leerraum auf beiden Seiten); ein Schluss-Komma **hinter** dem Element bleibt. (c) **einziges Element:** die ganze Spanne wird durch `[]` ersetzt (Leerraum und Schluss-Komma verschwinden).

*Mehrzeilig* (jede Elementzeile hat **genau ein** Element, `[` und `]` stehen ohne Element in ihren Zeilen; sonst → `cannot_edit_safely`, Zeile der ersten Abweichung; Leerzeilen zwischen den Elementen sind erlaubt und bleiben):
- **Anhängen:** hinter der Zeile des letzten Elements (nach deren Zeilenende) eine neue Zeile mit der **Einrückung der letzten Elementzeile**: `<Einrückung>"x"`. Hatte die letzte Elementzeile ein Schluss-Komma, bekommt die neue Zeile auch eines (`"x",`), die alte bleibt unverändert; hatte sie **keines**, bekommt die **alte** Zeile unmittelbar hinter ihrem Elementtoken ein Komma, die neue Zeile keines.
- **Entfernen:** die **ganze** Elementzeile samt Zeilenende. War es die letzte Elementzeile **ohne** Schluss-Komma, verliert die vorige Elementzeile das Komma unmittelbar hinter ihrem Token (der Rest der Zeile bleibt); hatte die gelöschte Zeile ein Schluss-Komma, bleibt die vorige unverändert. Bleibt kein Element übrig, wird die ganze Spanne durch `[]` ersetzt.

*Golden-Beispiele* (`⏎` steht für das Zeilenende `\n`; bei `\r\n`-Dateien gilt das herrschende Zeilenende; **Eingabe → Operation → Ausgabe**; diese Beispiele sind die Grundlage von T-6):

```
G1  egress_allow = ["a.example"]     # where⏎
    add_egress b.example
    egress_allow = ["a.example", "b.example"]     # where⏎
G2  egress_allow = [ "a.example","b.example" ]⏎
    add_egress c.example
    egress_allow = [ "a.example","b.example", "c.example" ]⏎
G3  egress_allow = []⏎
    add_egress a.example
    egress_allow = ["a.example"]⏎
G4  allow = ["x.a", "x.b",]⏎
    allow_tool x.c
    allow = ["x.a", "x.b", "x.c",]⏎
G5  allow = ["x.a", "x.b", "x.c"]⏎
    disallow_tool x.b
    allow = ["x.a", "x.c"]⏎
G6  allow = ["x.a","x.b"]⏎
    disallow_tool x.a
    allow = ["x.b"]⏎
G7  allow = ["x.a", "x.b"]⏎
    disallow_tool x.b
    allow = ["x.a"]⏎
G8  allow = ["x.a", "x.b",]⏎
    disallow_tool x.b
    allow = ["x.a",]⏎
G9  allow = [ "x.a" ]⏎
    disallow_tool x.a
    allow = []⏎
G10 allow = ['x.a']⏎
    allow_tool x.b
    allow = ['x.a', "x.b"]⏎
```

Mehrzeilig (jedes Beispiel: Operation, dann das Array vorher und nachher, **Zeile für Zeile so, wie es in der Datei steht**; davor und danach stehen unveränderte Zeilen; jede Zeile endet mit dem Zeilenende):

**G11** `allow_tool x.c`, Elemente mit 4 Leerzeichen eingerückt, Schluss-Komma vorhanden. Vorher:

```
allow = [
    "x.a",
    "x.b",
]
```

Nachher:

```
allow = [
    "x.a",
    "x.b",
    "x.c",
]
```

**G12** `allow_tool x.c`, 2 Leerzeichen, **kein** Schluss-Komma (die alte letzte Zeile bekommt das Komma, die neue keines). Vorher:

```
allow = [
  "x.a",
  "x.b"
]
```

Nachher:

```
allow = [
  "x.a",
  "x.b",
  "x.c"
]
```

**G13** `disallow_tool x.b`, mittleres Element. Vorher:

```
allow = [
  "x.a",
  "x.b",
  "x.c"
]
```

Nachher:

```
allow = [
  "x.a",
  "x.c"
]
```

**G14** `disallow_tool x.b`, letztes Element **ohne** Schluss-Komma (die vorige Zeile verliert das Komma). Vorher:

```
allow = [
  "x.a",
  "x.b"
]
```

Nachher:

```
allow = [
  "x.a"
]
```

**G15** `disallow_tool x.b`, letztes Element **mit** Schluss-Komma (die vorige Zeile bleibt). Vorher:

```
allow = [
  "x.a",
  "x.b",
]
```

Nachher:

```
allow = [
  "x.a",
]
```

**G16** `disallow_tool x.a`, einziges Element. Vorher:

```
allow = [
  "x.a",
]
```

Nachher (die ganze Spanne wird durch `[]` ersetzt):

```
allow = []
```

*Ablehnungen (`cannot_edit_safely`, mit Zeile; benannt `X1` bis `X5`, damit sie nicht mit den Befund-IDs `R2-n`/`R3-n` und der Marke `[R4]` kollidieren):* **X1** `allow = ["x.a", # c⏎ "x.b"]` (Kommentar im Array); **X2** `allow = ["x.a",⏎ "x.b"]` (Element in der Zeile von `[`); **X3** mehrzeilig mit zwei Elementen in einer Zeile (`  "x.a", "x.b",⏎`); **X4** `allow = [1, 2]` (kein String); **X5** mehrzeiliges leeres Array `allow = [⏎]`.

### 3.3 Kommentare: Zuordnung

- Eine Tabelle **besitzt**: die Kommentarzeilen **unmittelbar über** ihrem Kopf (zusammenhängend, **ohne Leerzeile** dazwischen), den Kopf, alle Zeilen bis zum Beginn des Kommentarblocks **über dem nächsten Kopf** (also auch Kommentare in der Tabelle und nachfolgende Leerzeilen). Alles andere bleibt. **Trenner (R3-17):** eine Kommentarzeile, die mit `#` und danach (nach Leerraum) mindestens drei `-` beginnt (`# ---------- profiles ----------`), bildet zusammen mit **allen** folgenden Leerzeilen und Kommentarzeilen bis zum nächsten Tabellenkopf den Block **dieses nächsten Kopfes** (auch mit Leerzeile zwischen Trenner und Kopf); steht zwischen Trenner und nächstem Kopf etwas anderes (eine `key = value`-Zeile), ist die Zeile ein gewöhnlicher Kommentar der Tabelle davor. So löscht `remove_server weather` am Repo-`gateway.toml` die Zeilen 53 bis 57 (Kopf, Schlüssel, Leerzeile), **nicht** den Trenner in Zeile 58, und `unrated` bleibt wahr nur, wo wirklich Kommentare des Servers entfallen (T-10).
- **Löschen (C)** entfernt die ganze Spanne der Tabelle (und jeder ihrer Untertabellen, auch wenn sie verstreut stehen; jede Spanne einzeln). **Der Dialog listet die entfernten Kommentarzeilen wörtlich** (über `visible()`) unter `notes` (`comments_removed`), mit Zeilennummern der alten Datei. Kommentarzeilen des **Nachbarn** (über dessen Kopf) bleiben.
- Beim Ändern eines Arrays (A) bleiben alle Kommentare außerhalb des Werts unverändert.

### 3.4 Drei unabhängige Selbstprüfungen plus Startvoraussetzungen (zwingend, jede lehnt ab)

Fassung 1 verlangte einen Vergleich „unabhängig vom Text-Editor berechnet“. Das fängt nur Daten, keine Kommentare, keine Bytes außerhalb, und teilt im schlechtesten Fall denselben Modellfehler (zwei Implementierungen derselben Semantik von demselben Builder). Jetzt:

- **C1 Rohdaten:** `tomllib.loads(neu) == apply_ops_model(tomllib.loads(alt), ops)`. `apply_ops_model` steht in einem eigenen Modul (`manage_model.py`), das den Editor/Lexer **nicht importiert** (statischer Test über den AST). Verglichen wird auf den **rohen** Dicts, nie auf `Policy`-Objekten (die nicht alles tragen). Zusätzlich: die Menge der geänderten Pfade der Rohdaten ist Teilmenge von `WRITABLE`, der Tabelle der Pfade, die die Operation schreiben darf (`allow_tool`/`disallow_tool`: `profiles.<p>.allow`; `add_egress`/`remove_egress`: `gateway.egress_allow`; `remove_server`: `servers.<s>` und alle darunter, `profiles.*.allow`, `profiles.*.allow_resources`, `profiles.*.allow_prompts`; weitere je Stufe).
- **C2 Diff-Prüfung, berechenbar `[R4]`:** Aufruf (festgelegt, R3-1): `side_alt = policydiff.side_from_bytes(policy_path, alt)`, `side_neu = policydiff.side_from_bytes(policy_path, neu)` (**neue** Funktion in `policydiff.py`: der Kern von `load_side` ohne Lesen der Datei, also `Policy.from_bytes(path, data)`, `tomllib.loads`, SHA-256; `load_side` ruft sie auf; Signatur `side_from_bytes(path: Path, data: bytes) -> Side`), `changes = policydiff.compare(side_alt, side_neu, manage=True)`. Der Schlüsselwort-Parameter `manage` (Standard `False`) schaltet die nicht kürzende, nicht maskierende Pfad- und Wertbildung ein (10.1 Punkt 9). Die Menge `{(c.kind, c.path, c.severity) for c in changes}` ist **gleich** `E(alt_roh, ops)`, wobei `c.path` der **Punkt-String** der Rohteile ist (`".".join(str(x) for x in parts)`, ohne `_v`, ohne Kürzung, ohne Maskierung: `gateway.egress_allow`, `profiles.inbox_summary.allow`, `servers.s`); Servername und Profilname sind nach 2.2 punktfrei, Tool- und Domainnamen stehen nie im Pfad, nur in `old`/`new`. Ein Profilname wie `sk-A1b2…` bleibt dadurch im Pfad lesbar (ohne `manage` würde `protect_free` ihn zu `***` maskieren). **Grenze:** C2 prüft **keinen Wert** (nur `kind`, `path`, `severity`); ein Editor, der `b.example` statt `a.example` schreibt, besteht C2 und fällt bei C1 (T-8, E0). `E` ist eine **Funktion des alten Rohzustands und der Operationen** (nicht „nur der Operationen“: `remove_server` braucht den alten Zustand, um zu wissen, welche Profile `s.*`-Einträge enthalten); sie steht in `manage_oracle.py`, das weder den Editor noch das Modell aus C1 importiert und `policydiff` nicht für `E` benutzt (3.5). Ein leerer oder größerer Diff → abgelehnt (`selfcheck_c2`). Damit lässt sich ein gemeinsames Missverständnis (Präfix `fs.`, Toolnamen mit Punkt, `partition(".")`) nicht an zwei Stellen gleich falsch machen, weil `E` aus der **Tabelle 3.5** folgt und nicht aus dem Code des Editors oder des Modells. **Paketregel (macht `E` zu einer Vereinigung ohne Aufhebung):** Operationen eines Pakets haben **disjunkte Schlüssel**; sonst `bad_request` mit Grund `conflict` (2.3 Nr. 2). Schlüssel: `("egress", d.lower())` für `add_egress`/`remove_egress`; `("allow", p, tool)` für `allow_tool`/`disallow_tool`; `("server", s)` **und alle** `("allow", p, t)` mit `t` im Server `s` für `remove_server`. Damit kann kein Paket Operationen enthalten, die einander im Nettodiff aufheben (Beispiel Fassung 2: `allow_tool p s.t` plus `remove_server s` ist jetzt `conflict`).
- **C3 Byte-Prüfung:** Der Editor liefert seine Eingriffe `[(start, end, ersatz)]` (sortiert, überlappungsfrei). Laufzeitprüfung: (i) `neu` wird aus `alt` und den Eingriffen **neu zusammengesetzt** und ist byte-gleich; alle Bytes außerhalb der Bereiche sind gleich; (ii) jeder Ersatz hat die erwartete Form: bei (A) eine Zeile `key = value` bzw. ein neu geschriebener Array-Wert, dessen Elemente entweder Originaltext oder ein neues `"…"` aus der Whitelist sind; bei (B) Leerzeile, Tabellenkopf, `key = value`-Zeilen; bei (C) leer; (iii) **der Ersatz enthält, vom Lexer gelesen, kein Kommentar-Token**; (iv) bei (C) liegen die entfernten Bereiche auf Zeilenanfängen, und jeder darin liegende Tabellenkopf gehört zur gelöschten Tabelle oder ihren Untertabellen.
- **C4 Startvoraussetzungen:** `Policy.from_bytes(policy_path, neu)` lädt (Signatur `from_bytes(path: Path, data: bytes)`, `config.py`); `resolved_state_dir` (1.5); bei `controls.approval == "inbox"` `[M4]`: `Policy` verlangt einen Inbox-Schlüssel im aufgelösten `state_dir` und `inbox.unsafe_location(...)` ist leer, sonst `bad_request` mit Grund `inbox_not_startable` (das Gateway würde nicht mehr starten: Ausfall bis zum Rückgängig); `manage_confirm`/`manage_escalate_after` unverändert (C1 deckt es über `WRITABLE`).

Abnahme (11): jede der Prüfungen C1, C2, C3 wird **einzeln** mit einem absichtlich falschen Editor ausgelöst (Einhängepunkte `editor=` und `model=`, 10.3; T-8 nennt je Prüfung den Editor, der **nur** sie auslöst); ein Fuzz-Test mit feindlichen Dateien und einem **vom Test selbst geschriebenen** Referenzprüfer (T-9); ein Test, dass `manage_model.py` und `manage_oracle.py` den Editor nicht importieren.

### 3.5 Erwartung `E(alt_roh, ops)` je Operation

(Mengen aus `(kind, path, severity)`; **`path` ist der Punkt-String** (3.4 C2); die Tabelle schreibt die Rohteile als Tupel nur zur Lesbarkeit: `E` bildet daraus `".".join(...)`, also `("gateway","egress_allow")` heißt `"gateway.egress_allow"` Die Namen der `kind` sind die in `policydiff.py` vorhandenen, **plus die vier neuen aus 10.1 Punkt 6**; stimmt eine Zeile nicht mit dem Programm überein, ist **diese Spec** zu korrigieren, nicht `E` zu raten. **Vielfachheit:** `E` ist eine Menge; zehn entfernte Einträge im selben Profil sind **ein** Element `(kind, path, severity)` (`compare` liefert je Element ein `Change`, die Mengenbildung fasst sie zusammen). `E(alt_roh, ops)` ist die **Vereinigung** der Mengen je Operation, ausgewertet auf dem **alten** Rohzustand; das ist wegen der Paketregel (disjunkte Schlüssel) richtig.)

| Operation | genau erwartet |
|---|---|
| `add_egress d` | `{("egress_allow_added", ("gateway","egress_allow"), widening)}`, neuer Wert `d` (Schreibung gleich bei `Example.com`/`example.com`: `no_effect`, 2.3) |
| `remove_egress d` | `{("egress_allow_removed", ("gateway","egress_allow"), narrowing)}` (auch bei mehreren Treffern: alle Dubletten, Kleinschreibung gleich, 3.2) |
| `allow_tool p s.t` | `{("profile_tool_added", ("profiles",p,"allow"), widening)}` |
| `disallow_tool p s.t` | `{("profile_tool_removed", ("profiles",p,"allow"), narrowing)}` |
| `remove_server s` | `{("server_removed", ("servers",s), narrowing)}` **plus** je Profil `p` des **alten** Rohzustands: `("profile_tool_removed", ("profiles",p,"allow"), narrowing)`, wenn `allow` mindestens einen Eintrag mit Präfix `s.` hat; `("profile_resource_removed", ("profiles",p,"allow_resources"), narrowing)` und `("profile_prompt_removed", ("profiles",p,"allow_prompts"), narrowing)` entsprechend; **kein** anderer Eintrag. Die Muster erscheinen **zusätzlich** als Hinweis (`notes: pattern_removed`), weil `unrated` sie nicht mehr verschweigen soll |
| `set_limits` `[M4]` | je geändertem Feld `limit_raised` (widening) oder `limit_lowered` (narrowing) |
| `set_approval` `[M4]` | `approval_relaxed` (widening), `approval_tightened` (narrowing) oder `approval_changed` (`changed`) |
| `set_tool_policy` `[M4]` | die `tool_*`-Einträge des Feldes mit ihrer Einstufung |
| `add_server` `[M5]` | `server_added` (widening) und nichts weiter (die Prüfung stellt zusätzlich `sandbox = "auto"`, `trust = "third_party"` im Rohmodell fest) |

## 4. Vorschlag, Anzeige, Anwenden

### 4.1 Vorschlagsdatei `[M2a]` `[R4]`

`proposals/<id>.prop.json`, `id` = 32 Hex-Zeichen (`secrets.token_hex(16)`), 0600, atomar geschrieben (`O_EXCL`-Temp + `os.replace`, über `dir_fd`), mit **eigenem** Größenlimit (nicht `inbox.MAX_FILE` = 64 KB; eine Policy von 256 KB braucht als Base64 rund 342 KB): **höchstens 400 KB**.

```
{ "v": 1, "id": "<32 hex>", "created_ts": <int>, "expires_ts": <int>,
  "confirm": "click" | "terminal", "ops": [...vollständig aufgelöst...],
  "policy_path_sha256": "...", "base_sha256": "...", "new_sha256": "...",
  "new_text_b64": "...", "notes_sha256": "...", "mac": "<hex>" }
```

- **Was gespeichert ist:** die Operationen **vollständig aufgelöst** (bei `add_server` der ausgeschriebene Befehl; es wird bei `apply` nie erneut gescannt), `base_sha256`, der **vollständige neue Text**. **Nicht gespeichert:** ein `diff`. Er wird bei **jeder** Anzeige und bei **jedem** `apply` aus den frisch gelesenen Bytes der Policy und `new_text` **neu berechnet** (`policydiff.compare`); was in der Datei stehen könnte, wird nie angezeigt und nie benutzt (ein Dateischreiber könnte sonst harmlosen Diff mit bösem Text kombinieren).
- **MAC:** `mac = HMAC-SHA256(manage.key, canonical({channel: "mcpwarden-gate/manage/proposal/v1", v, id, created_ts, expires_ts, confirm, policy_path_sha256, base_sha256, new_sha256, ops, notes_sha256}))`. `canonical` = UTF-8 von `json.dumps(obj, ensure_ascii=True, sort_keys=True, separators=(",", ":"))`, nur Ganzzahlen, Strings, Bool, Null, Listen, Objekte. `new_sha256` bindet `new_text`, `id` bindet den Dateinamen, `expires_ts` bindet die Lebensdauer, **`policy_path_sha256 = sha256(realpath(Policy-Datei))`** bindet den Vorschlag an **diese** Policy (zwei Policies mit gleichen Bytes, etwa Vorlagen, und gemeinsamem `--manage-dir` tauschen so keine Vorschläge aus). Verglichen wird mit `hmac.compare_digest`. Beim Lesen: `fstat` über `dir_fd` (regulär, Besitzer, 0600, `st_nlink == 1`, Größe), strenges JSON ohne doppelte Schlüssel, `id` gleich Dateiname, MAC (Felder außerhalb der Liste oben, etwa `diff` oder `changes`, sind unbeglaubigt und werden **ignoriert**, nie angezeigt, nie benutzt), `sha256(new_text) == new_sha256`, `expires_ts - created_ts == 900`, `created_ts <= jetzt + 60 s` (eine rückwärts gestellte Uhr verlängert keinen Vorschlag), nicht abgelaufen.
- **Einmaligkeit:** `apply` **verbraucht** den Vorschlag atomar **vor** dem Schreiben (`os.rename` nach `proposals/used/<id>.prop.json`, dasselbe Dateisystem); ebenso verwirft `DELETE` (Umbenennen nach `used/`), und jede **abgelaufene** Datei wird bei jedem Zugriff nach `used/` verschoben. Ein verbrauchter, verworfener oder abgelaufener Vorschlag ist **nie wieder** anwendbar und liefert **immer `not_found`** (einen Code `expired` gibt es nicht mehr; die Oberfläche leitet „abgelaufen“ aus `expires_in_s` der offenen Vorschläge ab). Das schließt den Fall Policy A → `apply` P1 → Policy B → Rückgängig → Policy wieder A: P1 liegt in `used/`.
- **Aufräumen und Obergrenzen (R2-17):** `used/` wird nach Ablauf + 1 Stunde geleert und hat eine **Obergrenze von 200 Dateien oder 40 MB**: darüber werden zuerst die **abgelaufenen** ältesten gelöscht; bleibt `used/` auch dann darüber (alles unabgelaufen, **verbrauchte und verworfene gleich behandelt, alle 0600**), verweigert ein neuer **erweiternder** Vorschlag (auch einer mit `unrated`, wie in 4.7 und 4.6) mit `too_many` (Grund `used_full`). **Vorschläge ohne erweiternde Einträge und Rückgängig-Vorschläge werden nie so verweigert** (R3-14): für sie wird die älteste Datei in `used/` gelöscht, auch eine unabgelaufene (`used/` ist nur Aufräumbestand; die Einmaligkeit steht in `not_found` für fehlende Dateien). **Kosten:** wer den Token hat, kann so erweiternde Vorschläge bis zu 15 Minuten blockieren, ebenso mit 50 offenen Vorschlägen (die Person verwirft sie mit `DELETE`, das nie blockiert); das ist ein Angriff mit Token-Besitz und deshalb kein zusätzlicher Schutzbedarf.
- **Grenzen:** höchstens 50 offene Vorschläge; der 51. → `too_many` (nichts wird verdrängt). Lebensdauer 15 Minuten (feste 900 s), `DELETE` verwirft.

### 4.2 Anzeige und `display_sha256` `[M2a]`

Was `display_sha256` **ist** und **nicht ist**: ein reiner SHA-256 (ohne Schlüssel) über das, was die Person **zu sehen bekommt**:

```
display_sha256 = sha256(canonical({v: 1, base_sha256, new_sha256, changes, notes}))
```

- `changes`: die Liste der Änderungen exakt wie angezeigt (`kind`, `severity`, `path`, `old`, `new`, `note`), **ungekürzt**.
- `notes` (Namen in Fassung 4.1 festgelegt: `comments_removed` = `{"kind", "lines": [{"line", "text"}]}` nur die Kommentar-Token, `tables_created` (Liste), `tenant_domain` (`domain`, `suffix`), `lock_entry_remains` (`server`), dazu `scheme_also`, `pattern_remains`, `pattern_removed`, `state_dir_moves`; „geänderte Zeilen (Anzahl)“ und „umgeschriebene Arrays“ werden **nicht** ausgegeben, der Diff trägt die Arrays): alle Hinweise, die der Diff nicht trägt: entfernte Kommentarzeilen (wörtlich), neu angelegte Tabellen, geänderte Zeilen (Anzahl), umgeschriebene Arrays, stehengebliebene Muster (`pattern_remains`), entfernte Muster (`pattern_removed`), `state_dir_moves`, Mandantendomain, **`scheme_also`** (bei `add_egress`: der Eintrag schaltet auch Resource-URIs mit dem Schema gleichen Namens frei, `urlparse("example.com://x").scheme == "example.com"`, von `gateway._check_resource_egress` so gelesen), `project_file` `[M5]`.
- **Kanonisierung (festgelegt):** `canonical` ist **identisch** mit `json.dumps(obj, ensure_ascii=True, sort_keys=True, separators=(",", ":"))`: `\b \f \n \r \t` und `\" \\` in Kurzform, alle anderen Zeichen außerhalb von U+0020 bis U+007E (auch U+007F) als `\u00xx` in Kleinbuchstaben, Zeichen außerhalb der BMP als Surrogatpaar, `/` nicht escaped, nur Ganzzahlen. Testvektoren (T-13) enthalten U+007F, U+2028, `\b`, `/` und ein Zeichen außerhalb der BMP; `JSON.stringify` weicht davon ab und darf **nicht** benutzt werden.
- **Die Oberfläche berechnet den Wert selbst** aus der **empfangenen Antwortstruktur** (nicht aus dem DOM-Text; die Struktur wird vollständig dargestellt) mit einem eigenen Kanonisierer (WebCrypto, **Rückfall auf ein mitgeliefertes reines JS-SHA-256**, wenn `crypto.subtle` fehlt, denn es gibt es nur in sicheren Kontexten) `[M3]`; ein Python-Client mit demselben Kanonisierer ersetzt das Frontend in M2. Er sendet **diesen** Wert; der Server berechnet ihn aus seiner eigenen frischen Neuberechnung und vergleicht (`compare_digest`), sonst `display_mismatch`. Damit bindet er an die **Konsistenz** zwischen dem, was angezeigt, und dem, was geschrieben wird. Er beweist **nicht**, dass ein Mensch es gelesen hat: jeder Token-Besitzer erfüllt die Bedingung mit zwei Aufrufen. (Das HMAC steckt in der Vorschlagsdatei, nicht im Echo.)
- **Keine Kürzung dessen, was geschrieben wird.** `policydiff._v(x, 200)` kürzt auf 200 Zeichen (ein Egress-Eintrag `<200 Zeichen>.angreifer.example` würde ohne die registrierbare Domain gezeigt). Für `--manage` gilt: Obergrenzen (2.2) so, dass alles ungekürzt darstellbar ist (Domain ≤ 253, Namen ≤ 64); ein Wert darüber wird **abgelehnt, nicht gekürzt**. `protect_free`-Maskierung gilt nur für Felder, die Geheimnisse sein können (Befehle, Header); **nicht** für Namen und Domains. Dafür braucht `policydiff` eine nicht kürzende, nicht maskierende Darstellung (10.1, Punkt 9). Einträge, die `remove_egress` entfernt und die länger als 253 Zeichen sind oder die Grammatik verletzen, werden über `visible()` **in voller Länge** gezeigt.
- **Zweite Antwortgröße `unrated`:** `widening: true|false` kommt aus `compare`. Enthalten die Eingriffe etwas, das der Diff nicht bewertet (Kommentare entfernt), steht `unrated: true` in der Antwort und der Dialog zeigt die `notes` hervorgehoben; `widening: false` allein bedeutet dann nicht „unbedenklich“.
- **Dreistufige Anzeige:** `widening` rot und „erlaubt mehr“, `changed` gelb (nach den roten), `narrowing` neutral. Hinweise unter jeder Gruppe.

### 4.3 Ablauf: Vorschlag (`POST /api/v1/manage/proposals`) `[M2a]` `[M2c]`

Body `{"base_sha256": "...", "ops": [...]}` (höchstens 20 Operationen, 16 KB). In M2a ist das die Bibliotheksfunktion `propose(base_sha256, ops)`, in M2c der Endpunkt. Reihenfolge:

1. Pflichten aus 6.1 (nur M2c); Größe; JSON; `ops` gegen Schema und Grammatik (2.1, 2.2).
2. Policy-Datei lesen (wie `apply` A3: `dir_fd`, `O_NOFOLLOW`, `fstat`, Besitzer, `st_nlink`, Größe, Schreibschutz); `sha256 == base_sha256`, sonst `stale`.
3. Operationen auf **disjunkte Schlüssel** prüfen (3.4 C2, sonst `conflict`), dann nacheinander auf dem Zwischenstand prüfen und in den Editor geben (2.3); Fehler → Fehlercode (6.2).
4. Selbstprüfungen C1 bis C4 (3.4); eine Ablehnung → `bad_request` mit Grund `selfcheck_c1`/`c2`/`c3`/`c4` und der Zeile bei `cannot_edit_safely`; **nichts wird geschrieben**.
5. `compare` alt/neu → `changes`, `notes` bilden, `widening`, `unrated`, `display_sha256`.
6. `confirm` bestimmen: `manage_confirm` der Policy, bei Eskalation (4.6) `terminal`. Ist die Kette des Protokolls gebrochen (5), endet der Vorschlag mit `write_failed` (Grund `log_broken`): `Z` ist dann nicht berechenbar und nichts würde angewendet (A2).
7. Vorschlagsdatei schreiben (4.1).
8. Antwort: (Hat sich die Policy seit dem Vorschlag geändert, liefert `get_proposal` `stale`, `list_proposals` lässt den Vorschlag aus, `apply` meldet `stale` (A3) und lässt ihn offen.) `id`, `base_sha256`, `new_sha256`, `changes`, `notes`, `widening`, `unrated`, `display_sha256`, `confirm`, `confirm_reason` (`policy`|`escalation`), `expires_in_s`; bei `terminal` zusätzlich `command` (R3-12): `mcpwarden-gate apply-change <id>`, ergänzt um `--policy <P>` und `--manage-dir <D>` **genau dann, wenn** das Dashboard mit nicht-Standardwerten gestartet wurde (die Argumente so, wie sie beim Start gegeben wurden, als `visible()`-gesäuberter Text: der Token-Besitzer sieht sie ohnehin in `ps`); mit `--bind-in-container` zusätzlich der Rahmen `docker exec -it <container> …` (mit dem Platzhalter `<container>`, den das Dashboard nicht kennt, 9). Es gibt in keiner Antwort einen Code, **einen anderen Pfad** oder einen Schlüssel.

### 4.4 Anwenden (`POST /api/v1/manage/proposals/<id>/apply`): verbindlicher Ablauf `[M2a]` `[M2c]` `[R4]`

Body `{"display_sha256": "..."}`. **Sperrordnung** (immer in dieser Reihenfolge, nie umgekehrt): **L1** `threading.Lock` im Prozess (Handler-Threads; Erwerb mit **Zeitlimit 10 s**, sonst `busy`), dann **L2** exklusive Dateisperre `manage_dir/apply.lock` (`flock(LOCK_EX|LOCK_NB)`, Wiederholung bis 10 s, sonst `busy`; **jedes** `apply` öffnet die Datei **frisch**, weil Sperren je offener Dateibeschreibung gelten; die Sperre liegt auf einer festen Datei, **nicht** auf der Policy-Datei, deren Inode `os.replace` tauscht). Alle Schreiber der Protokolldatei halten L2 (auch der Start und `manage-log --repair`). Das CLI `mcpwarden-gate apply-change` nimmt nur L2 (die Sperre ist die der **Policy**, nicht des Dashboard-Prozesses: Dashboard und CLI schließen sich gegenseitig aus). Für **Schreibwege der Policy** wird sonst keine Sperre gehalten; mit `[M5]` kommt für den Lock eine **dritte** Sperre L3 hinzu (8.4).

**Haken** (in Produktion leer, in Tests über das Modul-Wörterbuch `HOOKS` ersetzt, 10.3): zehn Haken, je einer **vor** jedem der Schritte A3 bis A12:

| Haken | H1 | H2 | H3 | H4 | H5 | H6 | H7 | H8 | H9 | H10 |
|---|---|---|---|---|---|---|---|---|---|---|
| vor Schritt | A3 | A4 | A5 | A6 | A7 | A8 | A9 | A10 | A11 | A12 |

**Zuordnung Haken ↔ Zeile der Absturztabelle (R3-2).** Ein Prozessende „nach Ax“ ist ein Prozessende **im Haken vor dem nächsten Schritt**; Prozessenden mitten im Schreiben einer Protokollzeile liefert der Haken `HOOKS["write"]` (10.3), der nach einem Teil der Bytes `os._exit(1)` ruft:

| Zeile der Absturztabelle | Haken |
|---|---|
| nach A6 | `H5` |
| nach A7 | `H6` |
| während A8 (Zeile `intent` halb geschrieben) | `write` |
| nach A8 | `H7` |
| nach A9 (Temp-Datei da) | `H8` |
| nach A10 (Temp-Datei da) | `H9` |
| nach A11, vor A12 | `H10` |
| während A12 (Zeile `policy_changed` halb geschrieben) | `write` |
| nach A12 | keiner (kein Zustand zu prüfen) |

1. **A0 (ohne Sperre, billig):** Pflichten (6.1); `id` 32 Hex; Modus `terminal` → `not_allowed` (Grund `terminal_only`); Sperre je Vorschlag nach fünf falschen `display_sha256` innerhalb von 60 s (Zähler im Speicher des `Manager`, Uhr `clock`; Sperre 60 s ab dem fünften) → `too_many` (Grund `display_locked`); Vorschlag lesen und prüfen (4.1) für schnelle Fehler.
2. **A1:** L1, dann L2. Ab hier bis A13 sind SIGINT/SIGTERM/SIGHUP **aufgeschoben**: der Handler setzt ein Flag, das Beenden folgt nach A13 (neue `apply` bekommen `busy`).
3. **A2:** Vorschlag **unter der Sperre erneut lesen** und prüfen (MAC, Ablauf, nicht verbraucht, `confirm` **mindestens so stark wie gefordert**: `terminal` genügt, wo die Policy `click` verlangt; ein `click`-Vorschlag bei `manage_confirm = "terminal"` ist ungültig). **Protokoll abgleichen** (5: abgerissene Schlusszeile reparieren, offene `intent`-Zeilen abgleichen) und die **Kette prüfen** (ab der zuletzt geprüften Stelle, vollständig bei geänderter Datei); ist sie gebrochen → `write_failed` (Grund `log_broken`), Vorschlag bleibt offen. **Das gilt für jedes `apply`, auch ein verengendes und das Rückgängig, bis `mcpwarden-gate manage-log --repair` gelaufen ist** (R3-4; Kosten und Notaus in 5 Punkt 2). Eigene Temp-Dateien und Sicherungswaisen **aufräumen** (siehe unten).
4. **A3:** Policy lesen: Verzeichnis mit dem beim Start gebundenen Deskriptor, Vergleich `(st_dev, st_ino)` des Pfads (Tausch → `write_failed`, Grund `path_changed`); `os.open(name, O_RDONLY|O_NOFOLLOW, dir_fd=...)`; `fstat`: regulär, Besitzer, `st_nlink == 1`, Größe ≤ 256 KB, `st_mode & 0o200 != 0` (sonst `write_failed`, Grund `policy_read_only`); Bytes **B** lesen; `sha256(B) == base_sha256`, sonst **`stale`** (nichts geschrieben). Merke `(st_dev, st_ino, st_mtime_ns, st_size, mode)`.
5. **A4:** Aus **B** und den gespeicherten `ops` den Editor **erneut ausführen** (reine Funktion): das Ergebnis muss byte-gleich `new_text` sein und C1 bis C4 bestehen; `changes`, `notes` und `display_sha256` neu berechnen; `notes` gegen `notes_sha256` der Datei prüfen (Abweichung → `bad_request`, Grund `notes_mismatch`) und `display_sha256` mit der Anfrage vergleichen (`display_mismatch`). Fehler → Vorschlag bleibt offen.
6. **A5:** Eskalation prüfen (4.6): `Z` unter L2 neu rechnen; wäre dieser `apply` per Klick ein `widening` oder `unrated` (aus dem in A4 neu berechneten Diff, nicht aus der Datei) **über** der Grenze → `not_allowed` (Grund `escalated_terminal_only`). Entfällt für das CLI (Terminal ist stärker).
7. **A6:** Vorschlag **verbrauchen** (`os.rename` nach `used/`). Danach gilt er nie wieder.
8. **A7:** **Sicherung genau der gelesenen Bytes B** (keine zweite Lesung) nach `backups/` (`O_EXCL|O_NOFOLLOW`, 0600, `fsync`, `fsync` des Sicherungsverzeichnisses). Name: `<UTC-ms>-<n>-<sha256[:12]>.toml` (Zähler `n` bei Kollision bis 99). Bei Erreichen der Obergrenze: Regel in 4.7 (erweiternde Vorschläge → `too_many`, Grund `backups_full`; Verengungen und Rückgängig räumen die älteste Sicherung ab).
9. **A8:** Protokollzeile **`policy_change_intent`** (mit `backup` und **allen** Feldern, die die spätere `policy_changed`-Zeile braucht: `kind`, `confirm`, `confirm_reason`, `widening`, `unrated`, `changes`, `changes_truncated`, `ops`, `via`; 5) schreiben, `fsync` (Abschnitt 5). Scheitert das → kein `replace`, Antwort `write_failed`; die Policy ist unverändert (der Vorschlag bleibt verbraucht).
10. **A9:** Temp-Datei **im Verzeichnis der Policy** über `dir_fd` anlegen (`O_CREAT|O_EXCL|O_NOFOLLOW|O_WRONLY`, 0600, Name `.<name>.mwg-<16 Hex>.tmp`), `new_text` schreiben, `fsync`. Die Datei bleibt **0600**; der Modus der alten Datei folgt erst in A11.
11. **A10:** **Vor dem Ersetzen** die Policy über `dir_fd` noch einmal lesen und **Bytes und Inode** mit A3 vergleichen. Abweichung → Temp löschen, Zeile `policy_change_aborted` (Grund `stale`), Antwort `stale`.
12. **A11:** `fchmod` der Temp-Datei auf den Modus der alten Datei (aus A3), `fsync`, dann `os.replace(temp, name, src_dir_fd=dirfd, dst_dir_fd=dirfd)`. **Scheitert er** (z. B. `EBUSY`) → Temp löschen, `policy_change_aborted`, `write_failed`. **Gelingt er**, ist **nichts mehr „aborted“**: danach `fsync(dirfd)`; scheitert **dieser** (`EINVAL`/`ENOTSUP`/`EIO`, auf virtiofs/Docker Desktop möglich), wird das nur vermerkt (`dir_fsync: false` in der folgenden Zeile) und die Antwort ist `ok` mit Hinweis.
13. **A12:** Protokollzeile **`policy_changed`** (mit `backup`, `dir_fsync`), `fsync`. Scheitert sie: Antwort `ok` mit `log: "pending"`; Nachtrag beim nächsten Start des Dashboards und bei jedem nächsten `apply` (unter L2, Abschnitt 5, Abgleich).
14. **A13:** Ansicht des Dashboards aus den neuen Bytes neu laden (Policy-Anzeige, `Hub`-Egress-Liste), Zähler der Eskalation aktualisieren, Meldung auf stderr (4.6; ein Schreibfehler der Meldung, etwa `EIO` auf einer toten Pty, wird gefangen und ist **nie** ein `apply`-Fehler), L2 und L1 freigeben, aufgeschobene Signale auswerten, Antwort `{"ok": true, "new_sha256": "...", "log": "written"|"pending"}`.

**Zustand nach einem Fehler** (jeder Fehlerpunkt hat einen Test-Haken, T-16):

| Fehler bei | Policy-Datei | Protokoll | Vorschlag |
|---|---|---|---|
| A0–A5 | alt | nichts | offen |
| A6 (Umbenennen) | alt | nichts | offen oder nicht auffindbar → `not_found` |
| A7 (Sicherung) | alt | nichts | verbraucht |
| A8 (Intent) | alt | evtl. abgerissene Zeile, beim nächsten Öffnen repariert (5) | verbraucht |
| A9 (Temp) | alt | `intent`, sofort `policy_change_aborted` (Grund `temp_failed`; scheitert auch das, Abgleich beim nächsten Öffnen) | verbraucht |
| A10 (Fremdschreiber) | **fremder Stand, unverändert** | `intent`, `aborted(stale)` | verbraucht |
| A11 (Ersetzen) | alt | `intent`, `aborted` | verbraucht |
| A11, `fsync(dirfd)` scheitert nach `replace` | **neu** | `changed` mit `dir_fsync: false` | verbraucht, Antwort `ok` |
| A12 (Zeile) | **neu** | `changed` fehlt, `pending` | verbraucht |

**Ausnahme in einem Haken (4.4, Fassung 4.1):** eine `OSError` in `H8` oder beim Lesen von A10 löscht die Temp-Datei, schreibt `policy_change_aborted` (Grund `stale`) und antwortet `write_failed` (`read_failed`), bei geänderten Bytes oder anderem Inode `stale`; eine `OSError` in `H10` ergibt Antwort `ok` mit `log: "pending"`. **Signale in M2a:** `Manager.apply` setzt im Hauptthread selbst Handler für SIGINT/SIGTERM/SIGHUP bis A13, sendet das Signal danach erneut (Standardverhalten) und antwortet ein weiteres `apply` in der Zwischenzeit mit `busy`; M2c ersetzt das durch die Handler des Servers.

**Absturz (Prozessende ohne Aufräumen: `kill -9`, Stromausfall, Speicher) `[R4]`.** Die Tabelle nennt den Zustand **nach** dem Prozessende und was Start beziehungsweise nächstes `apply` (unter L2) daraus macht:

| Prozessende | Policy | Protokoll | Vorschlag | Reste auf der Platte | Aufräumen und Abgleich |
|---|---|---|---|---|---|
| nach A6 (`H5`) | alt | nichts | in `used/` | – | keiner nötig; die Person legt neu an |
| nach A7 (`H6`) | alt | nichts | in `used/` | Sicherung ohne `intent` (**Waise**) | Sicherung ohne Zeile, deren **Änderungszeit** über 1 Stunde zurückliegt, wird unter L2 gelöscht (auch unter den neuesten 50); bis dahin zählt sie gegen die Obergrenze 300 |
| während A8 | alt | evtl. abgerissene Schlusszeile ohne `\n` | in `used/` | Waise wie oben | Reparatur der Schlusszeile (5); Waise wie oben |
| nach A8 (`H7`) | alt | `intent` ohne `changed` | in `used/` | Sicherung mit Zeile | Abgleich (5): `sha256(Policy) == base_sha256` → `aborted` (`not_replaced`) |
| nach A9, A10 (`H8`, `H9`) | alt | `intent` | in `used/` | **Temp-Datei `.<name>.mwg-<16 Hex>.tmp` im Policy-Ordner mit der ganzen Policy** (0600; kann in ein Repo geraten) | Abgleich wie oben; Temp-Dateien der Form `^\.<name>\.mwg-[0-9a-f]{16}\.tmp$` (regulär, Besitzer, älter als 10 Minuten) werden beim Start und unter L2 bei jedem `apply` über `dir_fd` gelöscht |
| während/nach A11 vor A12 (`H10`) | **alt oder neu** (`rename` ist atomar; ohne `fsync(dirfd)` kann nach Stromausfall auch noch der alte Stand sichtbar sein) | `intent` | in `used/` | evtl. Temp | Abgleich: Hash `== new_sha256` → `policy_changed` mit `late: true`; `== base_sha256` → `aborted`; sonst `aborted` und `policy_observed` mit `expected: false` |
| während A12 | neu | abgerissene `policy_changed`-Zeile ohne `\n` (letzte vollständige Zeile: `intent`) | in `used/` | – | Reparatur der Schlusszeile (5), danach Abgleich: `intent` und `sha256(Policy) == new_sha256` → `policy_changed` mit `late: true` |
| nach A12 | neu | vollständig | in `used/` | – | keiner nötig |

**Signale (R2-6).** Der Dashboard-Prozess hat `daemon_threads = True`; ein Beenden mitten im Schreiben träfe einen Handler-Thread an beliebiger Stelle. Darum: Handler für SIGINT/SIGTERM/SIGHUP setzen ein Flag (A1 bis A13, siehe oben; der Verlust des Terminals wirkt wie SIGHUP, 1.1 Punkt 6); das Beenden wartet bis zu **10 s** auf L1, ein laufendes `apply` wird **nicht** abgebrochen; läuft die Frist ab, endet der Prozess trotzdem und die Absturztabelle gilt. Das CLI `apply-change` verhält sich gleich. SIGKILL ist nicht abfangbar (Absturztabelle).

**Was nicht lösbar ist (benannt, nicht verschwiegen):** Ein Editor, `mcpwarden-gate init --force`, `git checkout` oder ein Dashboard anderer Version nehmen `apply.lock` nicht. Das Fenster zwischen A10 und A11 ist kurz (Mikro- bis Millisekunden), aber nicht null; eine in diesem Fenster geschriebene Fremdänderung geht verloren (die Sicherung A7 enthält sie **nicht**, weil sie vor A10 gelesen wurde; die nächste Sicherung nach dem Fund enthält sie). `flock` ist zwischen Host und Container (Docker Desktop, virtiofs) nicht verlässlich; zwischen zwei Prozessen **im** Container (und zwischen zwei Dashboards auf demselben Host mit demselben `manage_dir`) funktioniert es. **Folge ohne Sperre (R3-12):** zwei Schreiber hängen gleichzeitig Zeilen an, beide mit `prev` der **vorigen** Zeile; die Kette ist **dauerhaft** gebrochen (`log_broken`, bis `--repair`), nicht nur geht ein Fremdschreiber im Fenster A10/A11 verloren. Das ist die Folge der Anordnung „Dashboard im Container, `apply-change` auf dem Host mit demselben `manage_dir`“; darum gilt im Docker-Betrieb: `manage_dir` ist ein **benannter Volume** (der Host erreicht ihn nicht) und `apply-change` läuft **im** Container (`docker exec`, 9). Beides steht in `docs/manage-limits.md`.

### 4.5 Terminal-Modus `[M2a]` `[R4]`

Fassung 1 druckte den sechsstelligen Code beim Vorschlag auf stderr, **bevor ein Mensch den Diff sah**; wer stderr liest, brauchte keinen Menschen. Jetzt **gibt es keinen Code** und keinen HTTP-Weg zum Anwenden:

- Ist der Vorschlag `confirm = "terminal"` (Policy `manage_confirm = "terminal"` oder Eskalation), antwortet `POST …/apply` immer `not_allowed` (Grund `terminal_only`). Die Oberfläche zeigt: „im Terminal bestätigen: `mcpwarden-gate apply-change <id>`“ und folgt dem Stand über das normale Polling (`GET state`, der `policy_sha256` ändert sich).
- `mcpwarden-gate apply-change <id> [--policy gateway.toml] [--manage-dir DIR]` (und `apply-change --list`): löst `manage_dir` wie das Dashboard auf, liest und prüft den Vorschlag (MAC, Ablauf, nicht verbraucht), **berechnet Diff und Hinweise neu** und druckt sie **ausschließlich auf `/dev/tty`** (dieselbe Darstellung wie `mcpwarden-gate diff`, nämlich `policydiff.render_text` der Neuberechnung, jede Zeile über `visible()`; Hinweise wörtlich; `Manager.diff_text`, 10.3), fragt **ebenfalls über `/dev/tty`** (öffnen, ausgeben, lesen) `Apply this change? [y/N]` (nicht stdin, nicht stdout, nicht stderr). Das CLI hat **keine Anfrage**, die ein `display_sha256` mitbrächte: A4 berechnet es neu und vergleicht es mit der eigenen Neuberechnung (tautologisch, kein eigener Schutz); die Eigenschaft des CLI ist „Diff und Hinweise werden neu berechnet und gedruckt“ (T-21), und führt bei `y` denselben Schreibweg A1 bis A13 aus (ohne A5; `via: "terminal"`, `confirm: "terminal"`; der Prozess nimmt L2). Der Name `apply-change` (statt `apply`) vermeidet die Verwechslung mit dem bestehenden `approve` (Aufrufe freigeben), das sich in einem Buchstaben und im Vertrauensgewicht unterscheidet (R2-22).
- Das CLI verlangt (R3-16, in Fassung 4.1 neu gefasst), sonst Exit 3: `/dev/tty` lässt sich öffnen; `isatty(0)` und `isatty(1)`; `tcgetpgrp` von stdin, stdout **und** dem `/dev/tty`-Deskriptor ist gleich `getpgrp()` (Vordergrund); `ttyname(0) == ttyname(1)`. **Warum nicht `st_rdev`:** ein Deskriptor auf `/dev/tty` meldet die Gerätenummer des Alias, stdin die der Pty (macOS, 02.12.2026: 2,0 gegen 16,0, `ttyname(ttyfd) == "/dev/tty"`), die Gleichheit der früheren Fassung war nie wahr. **Was die Prüfung trägt:** `tcgetpgrp(fd)` gelingt nur für das **steuernde** Terminal des Prozesses, für den Slave einer fremden Pty liefert es `ENOTTY` (**belegt auf macOS 24.6 mit Python 3.11**, ein Kindprozess mit eigener Pty; **unter Linux aus POSIX und Kernelcode abgeleitet, nicht gemessen**). Damit sind stdin und stdout das steuernde Terminal; ein Kindprozess mit **eigener** Pty als stdin/stdout besteht die Prüfung nicht. **Nicht belegt:** `TIOCSTI` selbst (der Test T-21 simuliert nur dessen Wirkung durch Eingabe am Master; ob `TIOCSTI` unter Linux ohne `dev.tty.legacy_tiocsti` scheitert, ist aus der Kernel-Dokumentation abgeleitet) und das Verhalten unter Windows (Exit 2). Das hebt die Hürde gegen `subprocess`-Aufrufe mit abgefangener Ausgabe und gegen eine fremde Pty als stdin/stdout; **es hebt nicht** die Hürde gegen ein Pseudoterminal als **steuerndes** Terminal (siehe unten) und nicht gegen einen Agenten, der im **selben** Terminal läuft (Claude Code startet seine Werkzeuge in derselben Sitzung): dort genügt Eingabe (unter Linux ist `TIOCSTI` seit Kernel 6.2 hinter `dev.tty.legacy_tiocsti`, Standard je nach Distribution aus). Das steht so in `docs/manage-limits.md` („Terminal des Prozesses“ statt „isatty“).
- Exit-Codes `apply-change` (R3-18 Nr. 6): `0` angewendet, `1` abgelehnt (`n`), `2` Vorschlag ungültig/abgelaufen/unbekannt (MAC, Ablauf, verbraucht) **und** Windows, `3` kein Terminal (oder Gerätegleichheit verletzt), `4` `stale`, `5` Schreibfehler (`write_failed`: auch `log_broken`, `policy_read_only`, `path_changed`; auch der **Start** an einer schreibgeschützten Policy), `6` `busy`, `7` Selbstprüfung oder Bindung abgelehnt (`selfcheck_c1..c4`, `notes_mismatch`, `display_mismatch`, `cannot_edit_safely`), `8` `too_many` (`backups_full`). `manage-log --repair`: `0` repariert, `1` abgelehnt (`n`), `2` Fehler und Windows, `3` kein Terminal, `5` Schreibfehler, `6` `busy`; `manage-log --verify`: `0` Kette gültig (auch bei abgerissener Schlusszeile: Hinweis auf stderr, sie wird beim nächsten `apply` repariert), `1` gebrochen, `2` Fehler (auch: `--policy` nennt keine Datei).
- `mcpwarden-gate apply-change` darf **auch** einen Vorschlag mit `confirm = "click"` anwenden (Terminal ist stärker als Klick).
- Das Dashboard druckt beim Anlegen eines Vorschlags **nichts** auf das Terminal (keine Zeilen, die eine „gib den Code aus dem Terminal ein“-Täuschung vorbereiten).
- Hat ein `apply-change` mit `widening` Erfolg, schreibt das CLI **eine Zeile auf sein stderr** (`mcpwarden-gate: POLICY WIDENED via terminal; …`, Format wie 4.6). Das Dashboard liest bei jedem `GET state` und jedem `apply` die neuen Zeilen des Protokolls und meldet **jede** erweiternde `policy_changed`-Zeile, deren `seq` es **nicht selbst geschrieben** hat, auf seinem Terminal (R3-13: es merkt sich im Speicher die `seq`-Nummern seiner eigenen Zeilen; beim Start gilt alles bisher Vorhandene als gesehen; das Zeilenformat braucht dafür kein Schreiber-Feld; gemeldet werden also die Zeilen des CLI **und** die anderer Dashboards auf demselben `manage_dir`): `mcpwarden-ui: POLICY WIDENED via terminal (seen in log): …`.

**Was der Terminal-Modus beweist und was nicht (R2-11):** Er **schließt Angreifer aus, die nur HTTP sprechen** (kein Token reicht). Er beweist **nicht**, dass ein Mensch zugestimmt hat: `/dev/tty` ist das steuernde Terminal des Prozesses, und **jeder Prozess desselben Benutzers** kann sich ein Pseudoterminal besorgen (`pty`, `script`, `expect`), `mcpwarden-gate apply-change <id>` darin starten und `y` schreiben; er braucht dafür den `manage.key` (lesbar) und kann den Vorschlag selbst mit dem Schlüssel schreiben. T-21 tut genau das und weist damit nach, dass **ein Pseudoterminal nötig ist**, nicht dass ein Mensch da ist. Das steht in `docs/manage-limits.md` und in `PLAN-reichweite.md` 3.2 Regel 8.

### 4.6 Eskalation und Meldung `[M2a]` `[R4]`

**Meldung außerhalb des Browsers (immer an):** Bei jedem erfolgreichen `apply`, dessen `widening` wahr ist (auch bei Rückgängig), schreibt der Dashboard-Prozess **eine Zeile auf stderr**:

`mcpwarden-ui: POLICY WIDENED via ui (click): egress_allow +example.org; profile_tool +fs.read@inbox_summary; new sha256 3f2a9c1d4e5b`

Inhalt aus `changes` über `audit.audit_name`-Regeln (Namen, die nicht `[A-Za-z0-9_.:-]{1,64}` entsprechen, als `sha256:`-Kürzel; **Domains über 64 Zeichen** zeigen die **letzten** 64 Zeichen mit `…` davor, damit die registrierbare Domain am Ende lesbar bleibt), höchstens 200 Zeichen **für die ganze Zeile** einschließlich Präfix, Kopf und Hash (der Rest als `+N more`; strenger als „nur der Inhalt“, der Test T-22 prüft den Inhalt), terminal-sicher. Sie enthält keinen Token, keinen Schlüssel, keinen Code und keine Werte. Eine Systembenachrichtigung (`osascript`, `notify-send`) ist **Empfehlung**, nicht Teil der Spec.

**Eskalation `manage_escalate_after = N`** (Policy, Standard 0 = aus; 1.4) `[R4]`. Gezählt werden **Erweiterungen**, nicht Anwendungen (ein Paket mit 20 Operationen ist 20 Schritte, nicht einer):

- **Zähler `Z`** = Summe der Einträge mit `severity == "widening"` in `changes` aller `policy_changed`-Zeilen mit `confirm = "click"`, **rückwärts** gelesen bis zur ersten `policy_changed`-Zeile mit `confirm = "terminal"` (diese und alles davor zählt nicht). Verengende und neutrale Einträge zählen nicht und setzen nicht zurück.
- **Gelesen werden nur `policy_changed`-Zeilen** (jeder `kind`, auch `undo`, jedes `via`). **Alle anderen Ereignisarten** (`policy_change_intent`, `policy_change_aborted`, `policy_observed`, `log_repaired`, `log_reset` und `policy_observed{log_missing}` außer wie unten) werden **übersprungen und setzen nichts zurück**; eine eingestreute Zeile verändert den Zähler also nie.
- **Wirkung:** Ein Vorschlag mit `W` erweiternden Einträgen (`W > 0`) oder mit `unrated: true` bekommt schon beim Anlegen `confirm = "terminal"` (`confirm_reason: "escalation"`), wenn `Z + W > N`. Ein Vorschlag **ohne** erweiternde Einträge und ohne `unrated` bleibt unter Eskalation per Klick möglich (er kann nur verengen; sonst blockierte die Eskalation das schnelle Zurücknehmen im Browser). **Option, Entscheidung des Auftraggebers offen (15.5):** Fassung 2 verlangte das Terminal für **jeden** neuen Vorschlag; wer das beibehalten will, streicht diesen Satz.
- A5 (4.4) rechnet `Z` unter L2 **neu** und lehnt einen offenen Klick-Vorschlag mit `W > 0` bei `Z + W > N` mit `escalated_terminal_only` ab.
- **`Z = ∞`** (nur bei `N > 0`; fail-closed) gilt, wenn beim Rückwärtslesen **vor** einer `policy_changed`-Zeile mit `confirm = "terminal"` ein `log_reset` oder ein `policy_observed{log_missing: true}` steht (R3-3 d: wer das Protokoll löscht, setzt den Zähler nicht zurück). Verengende Vorschläge ohne `unrated` bleiben dann per Klick möglich, damit die Person zurücknehmen kann. **Gebrochene Kette ist ein anderer Fall (R3-4):** `Z` ist dann bedeutungslos, **kein** `apply` ist möglich (A2, `write_failed`/`log_broken`), auch kein verengendes, bis `manage-log --repair` gelaufen ist; die Reparatur schreibt `log_reset` und damit beginnt `Z = ∞`. **Kosten (ehrlich):** ein Dateischreiber im `manage_dir`, der eine Zeile anhängt, friert die Seite ein; der Notaus bleibt `chmod 444 gateway.toml` und Handedit (1.3). Reparatur: 5.
- **`changes_truncated` ist sicher (R3-18 Nr. 12):** `Z` liest die im Protokoll auf 100 gekürzten `changes`. Das ist richtig, weil `compare` nach Schweregrad sortiert (erweiternd zuerst) und `N ≤ 100`: stehen mehr als 100 erweiternde Einträge in einer Zeile, ist `Z ≥ 100 ≥ N` schon in der gekürzten Liste. Eine Änderung der Sortierung in `compare` bricht das unbemerkt; darum prüft T-34 es.
- **Kosten:** nach N erweiternden Klick-Einträgen verlangt die nächste Erweiterung das Terminal, bis dort eine Änderung bestätigt wurde; wer N klein wählt, geht öfter ins Terminal. **Wirkung:** begrenzt die Kette „vier unauffällige Einzelschritte“ **und das Paket** auf N Erweiterungen. **Grenze:** die Rücksetzung durch eine Terminal-Bestätigung ist so stark wie der Terminal-Modus (4.5).

### 4.7 Rückgängig und Sicherungen `[M2a]` `[R4]`

- **Rückgängig** (`POST /api/v1/manage/undo`, Body `{}`; in M2a Bibliotheksfunktion) erzeugt einen **neuen Vorschlag**, kein stilles Zurückkopieren. Quelle ist **die Sicherung, die zur letzten gültigen Protokollzeile `policy_changed` gehört** (Feld `backup`), nicht „die letzte nach Zeitstempel“. Bedingungen: **die letzte `policy_changed`-Zeile** (R3-3 a: alle anderen Ereignisse, `policy_change_intent`, `policy_change_aborted`, `policy_observed`, `log_repaired`, werden übersprungen wie in 4.6; nach einem erfolgreichen `apply` und einem gescheiterten weiteren bleibt das Rückgängig der erfolgreichen Änderung möglich) hat gültigen HMAC, ihr `new_sha256` gleicht dem Hash der aktuellen Policy, `sha256(Sicherung) == base_sha256` dieser Zeile; sonst `not_found` (Grund `nothing_to_undo` oder `backup_missing`).
- Der Vorschlag trägt die **interne** Operation `{"op":"restore","backup":"<name>","sha256":"..."}` (von Clients nie annehmbar). C1 ist `tomllib(neu) == tomllib(Sicherungsbytes)`, C2 ist der von `compare(aktuell, Sicherung, manage=True)` bestimmte Diff (die Paketregel gilt nicht, es gibt nur diese eine Operation), C3 verlangt `neu` byte-gleich den Sicherungsbytes, C4 `Policy.from_bytes`. **Ehrlich (R3-18 Nr. 8):** für `restore` sind C1, C2 und C3 praktisch dieselbe Rechnung, **kein unabhängiger Prüfer**. Der eigentliche Schutz ist das **Tor**: aktueller Hash `== new_sha256` der letzten `policy_changed`-Zeile **und** `sha256(Sicherung) == base_sha256` dieser Zeile; es beschränkt das Rückgängig auf die **Umkehr der letzten Änderung**, also auf `WRITABLE`-Pfade. Er hat dieselbe Einstufung, Bestätigung (`confirm`, Eskalation) und dieselbe Anzeige wie jeder Vorschlag; das Rückgängig einer Erweiterung ist verengend und bleibt unter Eskalation per Klick möglich (4.6).
- **Hinweise beim Rückgängig:** keine `comments_removed`-Hinweise, `unrated: false` (die ganze Datei wird ersetzt); nur `state_dir_moves` kann auftreten. `used_full`/`backups_full` gelten für Vorschläge mit `unrated` wie für erweiternde, nie für reine Verengungen und Rückgängig.
- **Mehrfaches Rückgängig:** Jedes `apply` (Änderung oder Rückgängig) schreibt die Sicherung des **Vorzustands** und eine Zeile. „Rückgängig“ geht immer zum `base_sha256` der **letzten** Zeile: zweimal Rückgängig ist ein Wiederherstellen (Redo). Fehlt die Sicherung → `not_found`.
- **Sicherungen:** Es bleiben die **letzten 50** und **zusätzlich** jede, auf die eine Zeile mit `widening: true` zeigt, **30 Tage lang** (damit 51 harmlose Änderungen eine erweiternde nicht herausrotieren). Harte Obergrenze 300 Dateien oder 64 MB (Sicherungswaisen zählen mit, bis sie gelöscht sind, 4.4). **Bei Erreichen (R3-14):** ein **erweiternder** Vorschlag wird beim Anlegen und in A7 mit `too_many` (Grund `backups_full`) verweigert (fail-closed). **Verengende Vorschläge ohne `unrated` und jedes Rückgängig werden nie verweigert:** A7 räumt für ihre Sicherung die **älteste nicht erweiternde** Sicherung ab, gibt es keine, die **älteste erweiternde**; **nie** gelöscht wird die Sicherung, die das gerade ausgeführte Rückgängig als Quelle braucht (die der letzten `policy_changed`-Zeile). Die Zeile (`intent` und `policy_changed`) trägt dazu das Feld `evicted` (Anzahl der abgeräumten Sicherungen). Grund: ein Token-Besitzer füllt 300 Sicherungen in zwei Fenstern zu 15 Minuten (250 erweiternde Änderungen; wegen `used_full` (4.1) höchstens 200 je 15 Minuten, nicht 2/s); ohne diese Regel könnte die Person seine Erweiterungen weder über die Seite noch über das CLI zurücknehmen. **Geheimnisse im Ruhezustand:** Sicherungen und Vorschläge enthalten die **vollständige** Policy, also auch Werte von `[servers.x.env]` und `http_headers`, falls dort welche stehen; 0600 im 0700-Verzeichnis ist dasselbe Schutzniveau wie die Policy selbst. Daher gilt „nirgends Werte“ (Abschnitt 11, T-20) für **Antworten, Protokoll, stdout/stderr und Fehlertexte**, **nicht** für `backups/`, `proposals/`, `proposals/used/` und die Temp-Datei im Policy-Ordner (4.4, Absturztabelle).

## 5. Änderungsprotokoll `[M2a]` `[M2b]` `[R4]`

`<manage_dir>/manage-log.jsonl`: eine Zeile je Ereignis, 0600, nur anhängen (`O_RDWR|O_APPEND|O_NOFOLLOW` über `dir_fd`; `O_RDWR` nur für die Reparatur), `fsync` je Zeile, jede Zeile ≤ 64 KB, alle Schreiber halten L2 (4.4). **Jede Zeile wird mit genau einem `os.write` geschrieben** (Zeile plus `\n`). Kurzschreibung oder `ENOSPC`: unter L2 `ftruncate` auf die vorige Länge zurück, sonst `write_failed`.

**Zeile:** `{v: 1, ts, seq, event, kind: "change"|"undo", via: "ui"|"terminal"|"startup", base_sha256, new_sha256, confirm, confirm_reason, widening, unrated, changes: [{kind, severity, path, old, new}], changes_truncated, ops: [...], backup, evicted, dir_fsync, late, prev, mac}`. Es gibt **kein Schreiber-Feld**: wer eine Zeile geschrieben hat, erkennt das Dashboard an den `seq`-Nummern, die es selbst vergeben hat (4.5).

- `event` ∈ `policy_change_intent`, `policy_changed`, `policy_change_aborted` (mit `reason`), `policy_observed` (mit `expected: bool`, `last_new_sha256`, optional `first_run`, `log_missing`), `log_repaired` (mit `torn_bytes`, `torn_file`), `log_reset` (mit `archive`, `archive_sha256`, `last_valid_seq`, `last_valid_line_sha256`, `reason`).
- **Zweiphasig:** `policy_change_intent` **vor** `os.replace` (mit `base_sha256`, `new_sha256`, `backup`, Kette), `policy_changed` **nach** `os.replace` (4.4 A8 und A12). Scheitert die erste, gibt es kein `replace`; scheitert die zweite, Antwort `ok` mit `log: "pending"`.
- **Abgleich** (beim Start des Dashboards und unter L2 bei jedem `apply`): Letzte Zeile ist `intent` → ist `sha256(Policy) == new_sha256`, Zeile `policy_changed` mit `late: true`; ist sie `base_sha256`, `policy_change_aborted` (Grund `not_replaced`, mit `intent_seq`); sonst `policy_change_aborted` und `policy_observed` mit `expected: false`. **Werte der `late`-Zeile (R3-3 c):** `via: "startup"`, `late: true`, `dir_fsync: null` (nicht beobachtet); **alle übrigen Felder** (`kind`, `confirm`, `confirm_reason`, `widening`, `unrated`, `changes`, `changes_truncated`, `ops`, `backup`, `evicted`, `base_sha256`, `new_sha256`) werden **unverändert aus der zugehörigen `intent`-Zeile** übernommen (darum trägt sie alle, 4.4 A8). So liest `Z` (4.6) eine `late`-Zeile wie jede andere, und das Rückgängig (4.7) findet ihr `backup`.
- **`policy_observed` beim Start (idempotent, R3-3 b):** Ist der aktuelle Hash der Policy nicht der **zuletzt bekannte Hash** (das `new_sha256` der letzten `policy_changed`-Zeile **oder** das `sha256` der letzten `policy_observed`-Zeile, je nachdem, was später steht), schreibt das Dashboard `policy_observed{sha256, expected: false}`. Nach **einer** Handänderung gibt es so genau **eine** Zeile; jeder weitere Start und jedes zweite Dashboard findet den Hash bekannt und schreibt nichts. So erscheinen Fremdänderungen (Editor, `git`, `init --force`) und das Kürzen des Protokolls als solche. **Erststart und gelöschtes Protokoll unterscheiden sich so (R2-22):** ist das `manage_dir` **leer** (und wird `manage.key` in diesem Start erzeugt), schreibt der Start `policy_observed{first_run: true, expected: true}`; existiert `manage.key`, aber das Protokoll fehlt, schreibt er `policy_observed{expected: false, log_missing: true}` **und `Z` gilt wie nach `log_reset` als `∞`** (4.6; R3-3 d: wer das Protokoll löscht, setzt den Eskalationszähler nicht zurück); fehlt der Schlüssel bei vorhandenem übrigen Inhalt, startet das Dashboard nicht (1.2). **Grenze:** wer **alles** samt Schlüssel löscht, sieht wie ein Erststart aus.
- **Inhalt (korrigiert gegenüber Fassung 1 und 2):** Fassung 1 sagte „keine Werte“ und machte das Protokoll forensisch leer. Jetzt: `changes` mit `kind`, `severity`, `path` (jeder Pfadbestandteil über `audit.audit_name`) **und** `old`/`new` für Werte, die keine Geheimnisse sind, **nach einer festen Positivliste je `kind`** `[R4]`: `egress_allow_*`, `profile_tool_*`, `profile_resource_*`, `profile_prompt_*`: `old`/`new` = der betroffene Eintrag (Domain, Toolname, Muster) über `audit_name` **des unveränderten Eintrags** (nicht der für die Anzeige über `visible()` aufbereiteten Form); `server_removed`/`server_added`: `old`/`new` = `{"trust", "tools": <Anzahl>, "env_names": <Anzahl>, "command_sha256"}`, **ohne Startbefehl** (`policydiff._server_summary` enthält ihn, nur heuristisch maskiert; er gehört nicht ins Protokoll; der Dialog darf ihn über `visible()` zeigen); `limit_*`: Zahlen; `approval_*`: Modi; `tool_*`: `effect`, Labels, Argumentnamen `[M4]`. **Ein `kind`, der nicht in dieser Liste steht, wird ohne `old`/`new` protokolliert** (fail-closed). **Nie:** Werte von `env`, `http_headers`, Befehlsargumente, Tokens. Namen, die nicht `[A-Za-z0-9_.:-]{1,64}` entsprechen, erscheinen als `sha256:`-Kürzel (`audit_name`). `changes` ist im Protokoll auf **100 Einträge** begrenzt (`changes_truncated: n` = **Anzahl der weggelassenen** Einträge), damit eine Zeile 64 KB nicht überschreitet; die Anzeige bleibt ungekürzt.
- **`seq` und `policy_observed`:** nach `log_reset` setzt `seq` **fort** (`last_valid_seq + 1`; das Dashboard merkt sich seine eigenen `seq`); die `policy_observed`-Zeile nach `--repair` trägt `reset: true`; jede `policy_observed`-Zeile trägt `sha256` (der beobachtete Hash, nur er dient dem Vergleich beim nächsten Start). Eine `late`-Zeile hat `via: "startup"` und `kind` aus der `intent`-Zeile (beim Rückgängig `undo`). Beim gleichzeitigen Erststart zweier Dashboards wartet der Verlierer des Schlüsselrennens bis zu 2 s auf die erste Zeile des Gewinners (nur wenn der Schlüssel jünger als 5 s ist und sonst nichts im `manage_dir` liegt), schreibt sonst `log_missing`. Bei gebrochener Kette schreibt der Start nichts; `verify_log` zeigt den Bruch.
- **Kette und HMAC:** `prev` ist der SHA-256 der vorigen Zeile (kanonisch, **einschließlich** ihres `mac`), `prev` und `mac` stehen als **Hex-Strings** (Kleinbuchstaben) in der Zeile, ebenso das `mac` der Vorschlagsdatei (4.1); Genesis `sha256("mcpwarden-manage-v1")`. `mac = HMAC-SHA256(manage.key, canonical(Zeile ohne mac))`. Die Kette allein ist ein unverschlüsselter Hash; erst das HMAC verhindert das Neuschreiben durch jemanden, der nicht schreiben **und** den Schlüssel lesen kann. **Je Plattform (siehe Abschnitt 0):** *Linux und macOS mit Sandbox:* ein Sandbox-Server kann nicht ins `manage_dir` schreiben, die Kette also nicht neu schreiben (unter Linux kann er den Schlüssel lesen, unter macOS nicht; es kommt auf die Schreibisolation an). *`sandbox = "none"`:* keine Isolation.
- **Reparatur (R2-5) `[R4]`:**
  1. **Abgerissene Schlusszeile.** Endet die Datei beim Öffnen unter L2 nicht auf `\n` (Kill oder volle Platte mitten im `write`; oder fremd angehängte Bytes ohne Umbruch), wird der Rest nach dem letzten `\n` nach `manage-log.torn-<UTC-ms>` kopiert (0600, `O_EXCL`), die Datei auf das letzte `\n` gekürzt (`ftruncate`) und eine Zeile `log_repaired` geschrieben. Eine abgerissene Zeile ist nie in der Kette; da eine `intent`-Zeile, die nicht vollständig geschrieben ist, **kein** `replace` auslöst (A8), ist die Policy in diesem Fall unverändert.
  2. **Gebrochene Kette** (Zeile mit ungültigem HMAC oder `prev`, vollständige Zeile, fremd angehängt oder verändert) oder **verlorener/ersetzter Schlüssel** (alle HMACs ungültig): **jedes** `apply` (HTTP und `apply-change`, auch ein verengendes und das Rückgängig) wird verweigert (`write_failed`, Grund `log_broken`), das Dashboard zeigt es; offene Vorschläge bleiben lesbar (auch ein Rückgängig-Vorschlag: `get_proposal`, `list_proposals` und `diff_text` lesen die gültigen Zeilen vor dem Bruch, nur `apply` verweigert). Der **Reparaturweg** ist `mcpwarden-gate manage-log --repair [--new-key] [--policy …] [--manage-dir …]` (`--new-key` ist **Pflicht**, wenn **keine** Zeile mehr einen gültigen HMAC hat: der Schlüssel ist dann verdächtig, und eine Reparatur mit ihm signierte die neue Kette mit dem, den ein Angreifer gesetzt haben kann; R3-18 Nr. 7): nur mit Terminal (`isatty(0)`, `isatty(1)`, Rückfrage über `/dev/tty`), unter L2; er archiviert das Protokoll als `manage-log.broken-<UTC-ms>`, schreibt eine **neue Genesis** und als erste Zeile `log_reset` (mit Hash der letzten gültigen Zeile des Archivs), und lässt bei `--new-key` einen neuen Schlüssel erzeugen (alte Sicherungen bleiben lesbar; offene Vorschläge werden ungültig und nach `used/` verschoben). Danach folgt ein `policy_observed{expected: false}` für die unbekannte Zwischenzeit, und es gilt `Z = ∞` (4.6, bei `N > 0`), bis eine `policy_changed`-Zeile mit `confirm = "terminal"` folgt. Ohne `--repair` prüft `mcpwarden-gate manage-log --verify` nur die Kette (Exit-Codes in 4.5; eine abgerissene Schlusszeile ist Exit 0 mit Hinweis) `[M2a]`.
  3. **Fehlender Schlüssel bei vorhandenem Inhalt:** Start verweigert (1.2); derselbe Reparaturweg mit `--new-key`.
- **Verbindung zu den Session-Dateien `[M2b]`:** Die Behauptung aus Fassung 1 („`logmodel` zeigt ‚Policy geändert‘ und verbindet über `new_sha256`“) **gibt es im Code nicht**: `logmodel.py` sammelt nur `policy_hashes`. Das ist neue Arbeit (eigene Stufe M2b): `evidence --verify-log` prüft die Kette **und** (mit Schlüssel) die HMACs; `logmodel` und `evidence` melden je Session den Policy-Hash als „bekannt aus manage-log“, „außerhalb des Dashboards entstanden“ (steht nicht in der Kette, aber in `policy_observed`) oder „unbekannt“. **`policy_sha256` allein reicht nicht** (Antwort auf Spec-Frage 2).

## 6. Endpunkte, Schutz, Fehlercodes, Größen

### 6.1 Endpunkte

Alle zusätzlich zu den `GET`-Endpunkten der Oberfläche; **nur diese** erlauben `POST` oder `DELETE`:

| Endpunkt | Zweck | Stufe (Bibliothek in M2a, Endpunkt in M2c) |
|---|---|---|
| `GET /api/v1/manage/state` | Server, Profile, Tool-Matrix, Ziele, Modus, `manage_confirm`, `manage_escalate_after`, Zähler, `policy_sha256` (bei jedem Aufruf gegen die Datei geprüft, bei Abweichung neu geladen), offene Vorschläge (ohne Dateiinhalte) | M2c |
| `GET /api/v1/manage/csrf` | CSRF-Wert (`secrets.token_urlsafe(16)`, an den Prozess gebunden) | M2c |
| `POST /api/v1/manage/proposals` | Vorschlag erzeugen (4.3) | M2c |
| `POST /api/v1/manage/proposals/<id>/apply` | anwenden (4.4) | M2c |
| `DELETE /api/v1/manage/proposals/<id>` | verwerfen (Umbenennen nach `used/`) | M2c |
| `POST /api/v1/manage/undo` | Vorschlag „letzte Änderung zurück“ (4.7) | M2c |
| `POST /api/v1/manage/probe`, `GET /api/v1/manage/probe/<id>` | Probelauf (8.2) | M5 |

Pflichten bei jedem `POST`/`DELETE` (jede einzeln testen): Bearer-Token (der **Sitzungs-Token** aus 1.1, der bei jedem Login wechselt); `Content-Type: application/json` (bei `POST` mit Body); Header `X-MWG-CSRF` gleich dem CSRF-Wert; `Origin` gleich der eigenen Origin (fehlend → 403); Host-Prüfung wie bisher; `Sec-Fetch-Site` `cross-site` **oder** `same-site` → 403 (**Korrektur zu Fassung 1:** der bestehende Code, `server.py`, weist heute nur `cross-site` ab, und das bleibt für `GET` unverändert; die Verschärfung gilt **nur** für diese Endpunkte; fehlt der Header, entscheidet `Origin`); Body ≤ 16 KB; `id` 32 Hex; **kein CORS**, `OPTIONS` bleibt 405; `Allow` nennt `GET, HEAD, POST, DELETE` für diese Pfade; Antworten ohne Details über Dateipfade, Schlüssel, Rohwerte, Zeileninhalte. Das CSRF-Token zählt **nicht** als Schutz gegen einen Token-Besitzer (es fügt dem Bearer-Token nichts hinzu, der Header ist ohne Preflight nicht cross-origin setzbar); es bleibt als zusätzliche Hürde gegen fremde Seiten.

**Rate-Limits, je Eimer getrennt, je Token:** `proposals` und `undo` 5 pro Sekunde, `apply` 2 pro Sekunde, alles übrige 5 pro Sekunde (429). Zusätzlich: nach 5 `apply` mit falschem `display_sha256` **auf denselben Vorschlag** innerhalb von 60 s → `too_many` für **diesen Vorschlag** 60 s (keine globale Sperre: ein Token-Besitzer kann sonst mit fünf falschen Hashes das Rückgängig der Person blockieren, R2-17). Der Login-Weg hat sein eigenes Limit (1.1 Punkt 7c).

### 6.2 Fehlercodes

Jede Antwort ist `{"error": "<code>", "reason": "<fester Wert>", "line": <int, nur bei cannot_edit_safely>}`; `reason` kommt aus einer festen Aufzählung, **nie** aus Eingabe- oder Dateiinhalt.

| Code | HTTP | Wann |
|---|---|---|
| `unauthorized` | 401 | Token fehlt oder falsch; Grund `session_expired` bei Leerlauf-/Gesamtfrist oder beendeter Sitzung (1.1) |
| `forbidden` | 403 | CSRF, Origin, `Sec-Fetch-Site`, fehlende Bindung (Probe ohne gültiges `display_sha256`) |
| `not_found` | 404 | unbekannte/**abgelaufene**/verbrauchte `id` (immer `not_found`, es gibt keinen Code `expired`); Profil/Server/Tool nicht in Policy oder Lock; Sicherung fehlt |
| `method_not_allowed` | 405 | Pfad kennt die Methode nicht (auch ohne `--manage` jeder `POST`) |
| `bad_request` | 400 | JSON, Schema, unbekannter Parameter, `name_grammar`, `range`, `conflict`, `no_effect`, `empty_diff`, `public_suffix`, `selfcheck_c1..c4`, `notes_mismatch`, `inbox_not_startable`, `state_dir_would_move`, `not_in_lock`, `mac` |
| `not_allowed` | 422 | unbekannte Operation, `not_enabled`, interne Operation von außen, `terminal_only`, `escalated_terminal_only`, `container` `[M5]` |
| `cannot_edit_safely` | 422 | Editor lehnt ab (mit `line`) |
| `stale` | 409 | Policy-Datei hat nicht mehr `base_sha256` oder änderte sich vor dem Ersetzen |
| `display_mismatch` | 409 | `display_sha256` gleicht nicht der Neuberechnung |
| `unsupported_media_type` | 415 | `Content-Type` falsch |
| `too_large` | 413 | Body > 16 KB oder neuer Text > 256 KB |
| `misdirected` | 421 | Host-Prüfung |
| `too_many` | 429 | Rate-Limit, 51. Vorschlag, `backups_full`, `used_full`, `display_locked` (fünf falsche `display_sha256`, 60 s, nur dieser Vorschlag), Probe läuft schon |
| `busy` | 503 | `apply.lock` nicht in 10 s erhalten |
| `write_failed` | 500 | Schreib- oder Ersetzfehler (`path_changed`, `EBUSY`, `policy_read_only`, `log_broken`, Protokollzeile `intent`) |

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
- **Bestätigungsdialog:** zeigt den **Unterschied des Gateways** (Liste der Änderungen mit Pfad, alt, neu, Einstufung), **ungekürzt**, dazu die `notes` (entfernte Kommentarzeilen wörtlich, stehengebliebene Muster, Mandantendomain-Warnung, „erlaubt auch alle Subdomains“). Erweiterungen rot und mit „erlaubt mehr“, `changed` gelb, verengende neutral. Der Fokus liegt auf **Abbrechen**; es gibt **keine Tastenkürzel zum Anwenden** (Enter auf dem Abbrechen-Knopf bricht ab); das Frontend sendet **nie** ohne Klick auf „Anwenden“ und berechnet `display_sha256` aus der **empfangenen Antwortstruktur**, die vollständig dargestellt wird (4.2). Bei `confirm = "terminal"` (Policy oder Eskalation) gibt es **keinen** Anwenden-Knopf, sondern den Befehl `mcpwarden-gate apply-change <id>` zum Kopieren und den Grund („Grenze von N erreicht“).
- **Nach dem Anwenden:** „Gespeichert. Laufende Gateways lesen die Policy beim nächsten Start“ (ein laufendes Gateway lädt die Policy **nicht** neu; bewusst, siehe Grenzen) und „Rückgängig“ für die letzte Änderung. Das Dashboard selbst lädt die neue Policy sofort (`GET state`, `Hub`).
- Zustände sichtbar: Sitzung beendet („neuer Login im Terminal“), veraltet (`stale`: „Die Policy wurde inzwischen geändert“, Vorschlag neu berechnen), abgelaufen, nicht sicher editierbar (mit Zeilennummer), `display_mismatch`, `busy`, getrennt, Terminal erforderlich.

## 8. Aufnehmen, Probe, Lock `[M5]` (entworfen, nicht in M2)

> **VORBEDINGUNGEN FÜR M5 (R2-27 bis R2-29): nicht ausgearbeitet, vor dem Bau von Abschnitt 8 zu klären.** (1) **Probe-Isolation (R2-27):** `sandbox = "auto"` fällt in `sandbox_command` still auf „ohne Sandbox“ zurück (Warnung nur auf stderr): die Probe verlangt `strict` oder eine eigene, benannte Bestätigung „läuft ohne Sandbox“ und meldet `sandbox_type`; ein `npx`-Server braucht Netz und lesbare Node-Pfade, die das Profil sperrt (Normalfall scheitert); `RLIMIT_NPROC` zählt je Benutzer, nicht je Kind; 20 s Gesamtfrist reichen für einen ersten `npx`-Lauf oft nicht. (2) **Dritte Sperre (R2-28):** `pinning._save_locked` nimmt `flock` auf `<lockfile>.lock`; das Dashboard muss sie als **L3** (Ordnung L1 → L2 → L3) über genau diesen Weg nehmen; `_lock_one` räumt Lock-Einträge nicht vorhandener Server ab, `lock_server` muss das gleiche tun oder bewusst nicht; C1 für den Lock = Raw-JSON-Gleichheit **plus** „andere Server-Einträge unverändert“. (3) **Funde (R2-29):** `scan.sources` wandert von `root` aufwärts bis zum Home (bis `/`, wenn die Policy nicht unter dem Home liegt): `--scan-root` begrenzt die Wanderung nach oben, Standard nur Policy-Ordner und Standardorte im Home; `protect_free` ist Heuristik, Befehle mit Argumenten außerhalb einer kleinen Whitelist zeigen jedes Argument einzeln und verlangen eine zweite Bestätigung, Hinweis auf `.gitignore`; `command_sha256` bindet den Fund, nicht den späteren Start (`npx -y paket` ohne Version: Warnung „nicht auf eine Version festgelegt“).

**Voraussetzungen vor dem Bau dieses Abschnitts:** zweite Prüfung der Abschnitte 8.1 bis 8.5 (M-3, M-14, M-15) **und die drei Vorbedingungen oben**; `onboarding.py` (Plan V4); `policydiff` mit Anforderungen 10.1 Punkte 3 bis 5 (Server-Signatur und Server-Felder); Änderungen an `Upstream` (10.2).

### 8.1 Funde und `scan_ref` (zweite Prüfung vor M5)

- Der Server erzeugt das Funde-Listing **selbst** bei `GET state` (`scan.sources(root, home, clients)`) und hält es kurz im Speicher (wie `InboxService._shown`). `root` ist **`--scan-root`**, Standard **das Verzeichnis der Policy-Datei** (nicht das Arbeitsverzeichnis des Prozesses; `scan.sources` liest sonst `.mcp.json` in jedem Elternverzeichnis bis zum Home, also Dateien, die ein geklontes Repo oder ein Agent anlegt); `home` ist das echte Home.
- `scan_ref = {config_path (realpath), scope, name, command_sha256}`; `add_server` akzeptiert **nur** einen Verweis auf einen Eintrag des aktuellen Listings, sonst `stale`. Mehrdeutigkeit (gleicher Name, verschiedene Datei) ist durch `config_path` und `scope` aufgelöst.
- Der **Befehl** wird **beim Vorschlag** aus dem Listing in `ops` ausgeschrieben und bei `apply` **nicht** erneut gescannt. Funde aus Projektdateien (nicht unter den Standardorten im Home) tragen im Dialog „aus Projektdatei <Pfad>“ und die Warnung „startet ein Programm aus einer Datei, die in diesem Ordner liegt“ (`notes: project_file`).
- **Nicht aufnehmbar** (`not_allowed`): Remote-Server (`url`), ein Befehl mit dem Platzhalter von `scan` (`scan.PLACEHOLDER` = `__SET_AT_RUNTIME__`; der Server würde mit dem Literal starten), ein Befehl, in dem `protect_free` ein Geheimnis erkennt (Grund `secret_in_command`, nie in die Policy). **Aufnehmbar mit Hinweis:** ein Fund mit `env_names`: `env`/`env_passthrough` sind nicht über die Seite änderbar; viele echte Server laufen dann erst nach Handarbeit (der Dialog sagt das, der Fund wird mit „braucht Umgebungsvariablen: von Hand eintragen“ markiert).
- Der Name im Policy-Eintrag folgt 2.2 (`[A-Za-z0-9_-]{1,64}`); zwei Funde mit gleichem Namen bekommen `_2`; das geschieht **beim Vorschlag** und steht im Dialog. Ein Name, der einem früher entfernten Server gleicht, ist unproblematisch, weil `remove_server` dessen `allow_resources`-/`allow_prompts`-Muster mit entfernt (2.3 Punkt 7).
- **Sandbox:** `add_server` schreibt `sandbox = "auto"` in den Eintrag.

### 8.2 Probe: Bindung, Isolation, Grenzen (zweite Prüfung vor M5)

Fassung 1 hatte hier vier Fehler: der Befehl „stamme aus der Policy“, obwohl der aufzunehmende Server dort noch nicht steht; der Endpunkt hatte weder Parameter noch Bindung; „Quarantäne“ war keine (ohne Sandbox, `stderr=sys.stderr`, ohne neue Sitzung, Zeitlimit je Anfrage statt insgesamt, keine Parallelitätsgrenze). Jetzt:

- **Ablauf (Entscheidung):** Die Probe läuft **vor** dem Aufnehmen und ist an einen **offenen** `add_server`-Vorschlag gebunden: `POST /api/v1/manage/probe` nimmt **nur** `{"proposal_id": "...", "display_sha256": "..."}`; kein Befehl, kein Fund-Verweis. Der Server startet **exakt** den Befehl aus den MAC-geprüften `ops` des Vorschlags. Ohne gültiges `display_sha256` eines offenen, nicht verbrauchten, nicht abgelaufenen `add_server`-Vorschlags → 403. Der Dialog zeigt dazu den **vollständigen Startbefehl** (über `visible()`) und einen **eigenen** Knopf „Prüfen (startet dieses Programm)“. (Die Alternative „erst aufnehmen, dann probieren“ ist schlechter: `gateway.start()` startet **alle** Policy-Server schon beim Start, vor jedem Lock.)
- **Isolation:** derselbe Wrapper wie im Gateway (`sandbox_command` mit dem `sandbox`-Wert des Vorschlags); `start_new_session=True`, Ende der **Prozessgruppe** (auch Enkel von `npx`); `close_fds`; `RLIMIT_CPU` 20 s, `RLIMIT_NPROC`, `RLIMIT_FSIZE`; **stderr** nicht ans Terminal des Dashboards (dort stünden Escape-Folgen und gefälschte Zeilen), sondern in eine Pipe mit Längengrenze (16 KB), durch `visible()` gesäubert und in der Antwort gezeigt; keine Umgebung außer dem, was `Upstream` heute setzt; **keine Tool-Aufrufe**, nur `initialize`, `tools/list`, die Listen für Resources und Prompts.
- **Grenzen:** **Gesamt**limit 20 s (Wanduhr) für den ganzen Probelauf, nicht je Anfrage (`stdio.py`: `q.get(timeout=self.timeout)` gilt je Anfrage; mit `MAX_TOOL_PAGES = 100` wären das 25 Minuten); höchstens **eine** Probe gleichzeitig (sonst `too_many`); asynchron: `POST` startet, `GET /manage/probe/<id>` fragt ab; ein Server, der nicht startet, liefert eine klare Meldung (Beispiel: Node-Version), keinen Absturz; **keine Waisenprozesse**.

### 8.3 Probe-Ergebnis

`probes/<id>.json`, 0600, MAC (wie 4.1, Kanal `mcpwarden-gate/manage/probe/v1`), 15 Minuten, ≤ 256 KB: `server`, `command_sha256` (Fingerabdruck des Startbefehls), Tool-Liste mit Fingerabdrücken und **ungekürzten, über `visible()` sichtbar gemachten** Beschreibungen, Listen der Resources/Prompts. Ein Probe-Ergebnis stammt vom Fremdserver und kann sich beim nächsten Lauf ändern: **das gespeicherte Ergebnis ist maßgeblich**, es wird nie neu gestartet, um den Lock zu schreiben.

### 8.4 Lock-Schreibweg: `lock_server` (zweite Prüfung vor M5)

Fassung 1 zeigte das Ergebnis der Probe als „Vorschlag zum Fixieren“, ohne Operation, Endpunkt, Sicherung oder Rückgängig. Der Lock ist die Vertrauenswurzel für Tool-Beschreibungen (Tool-Poisoning); ihn zu schreiben heißt, die gesehenen Beschreibungen anzunehmen. Darum:

1. Zwei Schritte bleiben (Spec-Frage 5): erst `add_server` anwenden, dann `lock_server{server, probe_id}` als eigener Vorschlag mit eigener Bestätigung.
2. `lock_server` schreibt `mcp.lock.json` **aus dem gespeicherten Probe-Ergebnis** (mit dem vorhandenen Lock-Code, nicht durch neuen Start), nur wenn `command_sha256` des Ergebnisses dem Fingerabdruck des Befehls des Servers **in der jetzigen Policy** gleicht. Der Dialog zeigt **Tool-Liste alt/neu** (Fingerabdrücke und volle Beschreibungen).
3. Der Lock bekommt **Sicherung, Protokollzeile (`lock_changed` mit `lock_sha256`) und Rückgängig** wie die Policy (gleicher Schreibweg A1 bis A13, mit dem Lockpfad statt der Policy, **zusätzlich unter L3**; eigene Selbstprüfung: Raw-JSON-Gleichheit).
4. `allow_tool` prüft gegen Lock **oder** gespeichertes Probe-Ergebnis desselben Servers (`not_in_lock` sonst).
5. Bis zum Lock sind alle Tools des neuen Servers `new` und werden vom Pinning abgelehnt; der Server startet aber bei jedem Gateway-Start. Das steht im Dialog („startet beim nächsten Gateway-Start“).

### 8.5 Im Container

`add_server`, Probe und `lock_server` sind **nicht verfügbar**, wenn `--bind-in-container` gesetzt ist (`not_allowed`, Grund `container`): das Image (`python:3.12-slim`) hat weder `npx` noch `uvx`, und `scan` sieht nur den Container, nicht die Client-Configs des Hosts.

## 9. Docker

Ohne `--manage` bleibt alles wie in `docker-compose.demo.yml`: Policy und Log `:ro`. **Entschieden (01.12.2026):** `--manage` darf im Container laufen mit **beschreibbarem** Policy-Verzeichnis. Regeln:

- eigener Start (`docker-compose.manage.yml` oder ein dokumentierter Befehl, **nicht** in der Demo-Datei); Port bleibt `127.0.0.1:PORT:PORT`; `--bind-in-container` und `--manage` zusammen sind erlaubt.
- **Verzeichnis, nie die Einzeldatei:** ein einzeln eingebundenes `gateway.toml` scheitert beim `os.replace` mit `EBUSY` (1.3); der Start meldet es unter Linux, `apply` meldet `write_failed`.
- **Einbindungen** (Folge der Entscheidung, `PLAN-reichweite.md` 3.2 Regel 7 nennt nur zwei: der Plan ist angepasst, 15.5) `[R4]`: (a) Policy-Verzeichnis `rw` (Besitzer uid 1000, sonst Fehlermeldung statt `chmod`: die ersetzte Datei gehört dem Benutzer des Containers; auf Linux-Hosts mit anderer uid lässt sie sich danach auf dem Host nicht mehr bearbeiten, deshalb prüft der Start Besitzer **und** Verzeichnisrechte und meldet); (b) **`manage_dir` als eigener Mount `rw`**, **nicht** unterhalb von Policy- oder Zustandsverzeichnis, **als benannter Docker-Volume** (unter Docker Desktop/virtiofs lassen sich die Modusbits von Bind-Mounts oft nicht auf genau 0700 setzen, 1.2). **Ein benannter Volume auf einen Pfad, den das Image nicht kennt, gehört root (0755): der Start scheiterte an 1.2 Punkt 1.** Darum liefert M2c eine Änderung an `Dockerfile.ui` (Endstufe): `RUN mkdir -m 0700 /manage && chown mcpwarden:mcpwarden /manage` (Docker kopiert beim ersten Einbinden Besitzer und Modus des Image-Verzeichnisses; heute tut das Image das nur für `/data`); (c) `state_dir` (falls `--inbox`) `rw`; (d) **Audit-Log und Lock `:ro`** (R3-11 c): `audit_log` und `lockfile` stehen in der Standardpolicy **neben** `gateway.toml` (Repo-`gateway.toml`: `audit.jsonl`, `mcp.lock.json`), also im `rw`-Ordner; der beschreibbare Ordner machte sonst auch die gepinnten Tool-Definitionen und das Audit-Log für den Container beschreibbar. Sie werden als **einzelne `:ro`-Dateimounts über den `rw`-Ordner** gelegt (Docker erlaubt das) oder die Policy liegt in einem eigenen Unterordner; die Aussage „Audit-Log `:ro`“ gilt nur so.
- **Arbeitsverzeichnis** (R3-11 a): `Dockerfile.ui` hat in der Endstufe kein `WORKDIR` (nur `WORKDIR /build` in der Bau-Stufe), das Arbeitsverzeichnis ist `/`, und **jeder** Pfad liegt „in“ `/` (1.2 Punkt 2): der Compose-Entwurf setzt **`working_dir: /tmp`** (tmpfs). Ohne `working_dir` scheitert der Start mit der Meldung aus 1.2 (T-24).
- **Terminal:** `tty: true` und `stdin_open: true` (1.1, Punkt 6). **Zum Anmelden `docker attach <container>`** (R3-10): `docker exec -it` startet einen **neuen** Prozess mit **neuer** Pty, das Enter dort erreicht den Login-Thread von PID 1 nicht (dessen `/dev/tty` ist die Konsole des Containers); Enter drücken, die Adresse im Host-Browser einfügen. **`logging: driver: none`** im Compose-Entwurf: sonst steht die Ausgabe von `/dev/tty` samt Einmalcode im `docker logs`, und wer das Log lesen darf, löst den Code vor der Person ein (Abschnitt 0, Zeile „Eingabe und Lesezugriff“; „nach der ersten Einlösung wertlos“ hilft nur dem Leser). Mit `driver: none` ist `docker logs` unbrauchbar, `docker attach` bleibt. Wer `docker attach` kann, hat Eingabe **und** Lesezugriff auf dieses Terminal. **`apply-change`** (für `confirm = "terminal"`) läuft **im** Container: `docker exec -it <container> mcpwarden-gate apply-change <id> --policy <Pfad im Container> --manage-dir /manage`; das ist die Form, die das Dashboard mit `--bind-in-container` anzeigt (4.3 Schritt 8; der Platzhalter `<container>` bleibt stehen).
- Auf Docker Desktop kann `fsync` eines Verzeichnisses scheitern; das gilt nach erfolgreichem `os.replace` nicht als Fehler (4.4 A11, `dir_fsync: false`).
- Es gelten nur die Operationen ohne `scan` (8.5). `flock` ist zwischen Host und Container nicht verlässlich (4.4): darum ist `manage_dir` ein benannter Volume, den der Host nicht erreicht, und `apply-change` läuft im Container; ein Host-CLI auf demselben `manage_dir` (Bind-Mount) kann die Kette **dauerhaft** brechen (4.4, R3-12 b). Eine Änderung der Policy durch den Host während eines `apply` im Container wird nur über Hash und Inode erkannt.

## 10. Voraussetzungen im Code (als Anforderungsliste, kein Code)

### 10.1 `policydiff.py`, `config.py`: **vor** M2a (Punkte 1, 2, 6, 7, 9), vor M4/M5 (die übrigen)

`policydiff.compare` kennt aus dem Gateway nur `egress_allow`, `initial_labels`, `owner`, die Limits, vier Pfade, `state_dir_unsafe_ok` und `[controls]` (`control_off`/`control_on` und `approval_*` sind eingestuft); die in Punkt 3 bis 5 genannten Felder sind **nicht** eingestuft (bestätigt: `grep` liefert 0 Treffer; ebenso 0 Treffer für `allow_resources`/`allow_prompts`). „Einstufung = `policydiff`“ trägt als Sicherheitsaussage nur, **weil** der Editor nur `WRITABLE`-Pfade schreibt (3.4 C1); für Felder, die von Hand geändert werden, gilt sie nicht, bis diese Liste erfüllt ist.

1. **`manage_confirm`:** fehlt = `click`; `terminal → click` oder Entfernen: `widening`; `click → terminal`: `narrowing`; unbekannter Wert: Ladefehler. Gleiches für `manage_escalate_after` (Entfernen oder `N → 0`/größer: `widening`; `0 → N` oder `N → kleiner positiv`: `narrowing`).
2. **`Policy`** führt beide Felder; `_GATEWAY_KEYS` enthält beide; `from_bytes` prüft strikt (Bereich 0..100).
3. **`_server_sig`** (Erkennung der Umbenennung) enthält **alle** Server-Felder: `sandbox`, `allow_sampling`, `sampling_max_tokens`, `sampling_allowed_models`, `allow_roots`, `roots`, `url`, `http_headers` (Namen und Werte-Hash), `http_timeout`, `http_tls_insecure`, `egress_allow_resources`. Sonst erscheint `remove_server fs_a` plus `add_server fs_b` mit gleichem Befehl als `changed` und `widening: false`, auch wenn `fs_a` `sandbox = "strict"` hatte und `fs_b` mit Standardwerten startet.
4. **Je Server einstufen:** `sandbox` (Abschwächung: `widening`), `allow_sampling` an, `sampling_max_tokens` höher, `sampling_allowed_models` erweitert, `allow_roots` an, `roots` erweitert, `egress_allow_resources` erweitert, `url` geändert, `http_headers` (Namen hinzu/Wert geändert, ohne Werte zu zeigen), `http_tls_insecure` an: je `widening`; Rücknahme `narrowing`.
5. **Gateway:** `forward_server_logs` an, `http_private_allow` erweitert: `widening`; `[[hook_policy]]`: jede Änderung mindestens `changed`, mehr Erlaubtes `widening`.
6. **Profile, mit festgelegten Namen `[R4]`:** `allow_resources` und `allow_prompts` werden verglichen. Neue `kind`-Werte: `profile_resource_added`, `profile_resource_removed` (Pfad `("profiles", p, "allow_resources")`), `profile_prompt_added`, `profile_prompt_removed` (Pfad `("profiles", p, "allow_prompts")`); Einstufung wie `profile_tool_*` (hinzu: `widening`, weg: `narrowing`). Damit stehen entfernte Muster **im Diff** (3.5, `remove_server`) und zusätzlich als Hinweis `pattern_removed` (4.2); `unrated` meldet sie nicht mehr als „unbewertet“. Die Spec-Zeilen 2.3 Nr. 7 und 3.5 sind darauf abgestimmt.
7. Tests in `test_policydiff.py` je Punkt (inkl. `deny → elicit` = `widening`, Umbenennungsfall mit Schutzverlust, Entfernen plus Hinzufügen mit gleichem Namen, die vier neuen `kind`).
8. Die Darstellung in `policydiff` bleibt für `diff` und `explain` unverändert.
9. **`compare(old, new, *, manage=False)` und `side_from_bytes`** `[R4]`: mit `manage=True` bildet `_Collector.add` den **Pfad** als `".".join(str(x) for x in parts)` (kein `_v`, keine Kürzung, **keine Maskierung**: sonst wird ein nach 2.2 gültiger Profilname wie `sk-…` oder `ghp_…` im Pfad zu `***`, vorgeführt am 01.12.2026) und die **Werte** `old`/`new` für Namen und Domains werden nicht gekürzt und nicht mit `protect_free` maskiert (4.2); geheimnisfähige Felder (Befehle, Header) bleiben maskiert. Ohne `manage` bleibt die Standardform für `diff`/`explain` (Punkt 8). Dazu die neue Funktion `side_from_bytes(path: Path, data: bytes) -> Side` (der Kern von `load_side`, ohne die Datei zu lesen; `load_side` ruft sie auf), die C2 und die Anzeige brauchen (3.4).
10. **Sandbox-Fix macOS: erledigt `[R4]`.** Das macOS-Profil in `sandbox.py` enthielt ein unqualifiziertes `(allow file-write-data)` (R2-3). Der Fix ist in `main` (PR 16, `51e72c3`: `file-write-data` nur auf `state_dir` und wenige Geräte; `tests/test_b5_sandbox_macos_real.py` startet echte Kinder unter `sandbox-exec`, am 01.12.2026 auf macOS 15: 13 passed). Es bleibt der **Hinweis** für `docs/b5-limits.md`: die Aussage, der Inbox-Schlüssel sei für Sandbox-Server nicht lesbar, stimmt für macOS (Lesefilter), **nicht für Linux** (`--ro-bind / /`).

### 10.2 Weitere Voraussetzungen

- **V4 (Plan):** Kernlogik aus `__main__.py` herauslösen (`onboarding.py`: Probe, Lock, Snippets), nötig ab M5. **Für M2 nicht nötig:** die neuen Unterbefehle `apply-change` und `manage-log` liegen in einem **eigenen Modul** (`manage_cli.py`), `__main__.py` (heute rund 1450 Zeilen, Branch-Kollisionen laut Plan) bekommt nur die Zeilen für den Aufruf.
- **`stdio.Upstream`** `[M5]`: Option für `start_new_session`, stderr-Ziel (Pipe mit Grenze statt `sys.stderr`), Gesamtfrist, Beenden der Prozessgruppe.
- **UI-Start und Server `[M2c]`:** `ui/src/mcpwarden_ui/__main__.py` muss mit `--manage` den Token nicht drucken, keinen Starter aufrufen und `/dev/tty` bedienen (1.1); es installiert heute nur SIGINT/SIGTERM und bekommt **SIGHUP** und den Terminalverlust als Beenden (1.1 Punkt 6); `server.py` braucht: einen **wechselnden** Sitzungs-Token (heute `srv.token` eine Konstante) mit Leerlauf- und Gesamtfrist, **Event-Streams, die an den Token gebunden sind und bei Rotation/Frist schließen** (heute prüft `_stream` den Token nur beim Öffnen, 1.1 Punkt 7e), `Handoff` mit Option „Fehlversuche **zählen**, nicht verwerfen, nicht begrenzen“ (heute `MAX_FAIL`), „gleicher Code bei Enter innerhalb 2 s“ und Meldungen, `DELETE`, getrennte Rate-Eimer (für die Manage-Endpunkte, **nicht** für den Login), die verschärfte `Sec-Fetch-Site`-Regel für die Manage-Pfade, Signalbehandlung (4.4). `Dockerfile.ui`: Verzeichnis `/manage` (9).
- **`mcpwarden-gate apply-change` und `manage-log`** (4.5, 5) als neue Unterbefehle `[M2a]`; `evidence --verify-log` (5, `[M2b]`).
- **Vorgeschlagene Module (nicht bindend, außer der Importregel in 3.4 und den öffentlichen Namen in 10.3):** `manage_dir.py`, `manage_lexer.py`, `manage_edit.py`, `manage_model.py`, `manage_oracle.py`, `manage_proposal.py`, `manage_apply.py`, `manage_log.py`, `manage_cli.py`.
- **Stand der Voraussetzungen aus dem Plan (V2):** B5, B8 und B10 sind in `main` gemergt (Merge-Commits `d5ddf1a`, `d1abe76`, `da0af06`); `onboarding.py` (V4) gibt es nicht.

### 10.3 Öffentliche Schnittstelle von M2a `[M2a]` `[R4]`

M2a hat keinen HTTP-Weg; der Spec-Tester (`AGENTS.md`: liest nur Spec und öffentliche Signaturen) schreibt T-4 bis T-20, T-31 bis T-40 und T-42 bis T-44 gegen **diese** Namen. Sie sind **bindend**. **Verfahren:** der Builder liefert sie als **ersten Commit ohne Logik** (Stubs, die `NotImplementedError` werfen, mit den Signaturen und Typen unten); erst danach beginnen Builder und Tester getrennt. T-47 prüft die Signaturen.

Modul `mcpwarden_gate.manage` (Python 3.11):

```python
class ManageStartError(Exception):      # Start verweigert (1.1, 1.2, 1.3), CLI: Exit 2
    reason: str                         # fester Wert: not_absolute, mode, owner, symlink, location, key_size,
                                        # key_missing (auch: `link` scheitert), symlink (auch: Schlüssel mit st_nlink != 1), policy_not_regular, policy_owner, policy_nlink, policy_size,
                                        # policy_read_only, policy_load, mountpoint, state_dir_required, windows
    message: str                        # Grund und Heilmittel, ohne Eingabe-/Dateiinhalt

class ManageError(Exception):           # Fehler eines Vorschlags/apply (6.2)
    code: str                           # Spalte "Code" aus 6.2: bad_request, not_allowed, not_found, stale,
                                        # display_mismatch, cannot_edit_safely, too_many, busy, write_failed, too_large
    reason: str | None                  # fester Wert aus 6.2 (name_grammar, conflict, selfcheck_c1, log_broken, ...)
    line: int | None                    # nur bei cannot_edit_safely
    http: int                           # Status aus 6.2 (für M2c)

@dataclass(frozen=True)
class Proposal:
    id: str; base_sha256: str; new_sha256: str
    changes: list[dict]                 # je {"kind","severity","path","old","new","note"}, ungekürzt
    notes: list[dict]                   # je {"kind": <fester Wert>, ...} (4.2)
    widening: bool; unrated: bool; display_sha256: str
    confirm: str                        # "click" | "terminal"
    confirm_reason: str                 # "policy" | "escalation"
    expires_in_s: int; command: str | None

@dataclass(frozen=True)
class ApplyResult:                      # Fehler sind Ausnahmen; ein Ergebnis heißt: Policy ist neu
    new_sha256: str; log: str           # "written" | "pending"
    dir_fsync: bool

@dataclass(frozen=True)
class Escalation:
    n: int                              # manage_escalate_after
    z: int | None                       # Zähler Z; None heißt ∞ (4.6)

@dataclass(frozen=True)
class LogStatus:
    valid: bool; lines: int; torn_tail: bool
    reason: str | None                  # None | "bad_mac" | "bad_prev" | "parse" | "no_key"

def resolve_manage_dir(policy_path, manage_dir=None, *, state_dir=None, scan_root=None,
                       cwd=None, environ=None) -> Path        # 1.2 Punkte 1 bis 4, legt ein leeres Verzeichnis (0700) an
def open_manage(policy_path, *, manage_dir=None, state_dir=None, inbox: bool = False,
                via: str = "ui",        # "ui" | "terminal" (das CLI)
                clock: Callable[[], float] = time.time,
                editor: Editor | None = None, model: Model | None = None,
                stderr: TextIO | None = None) -> "Manager"    # Start: Schlüssel, Abgleich, policy_observed, Aufräumen (4.4, 5)
def display_sha256(base_sha256: str, new_sha256: str, changes: list[dict], notes: list[dict]) -> str   # 4.2
def canonical(obj) -> bytes                                     # 4.2

class Manager:
    manage_dir: Path; policy_sha256: str                        # Letzterer: frisch aus der Datei
    def propose(self, base_sha256: str, ops: list[dict]) -> Proposal            # 4.3
    def get_proposal(self, proposal_id: str) -> Proposal                          # neu berechnet; ManageError not_found
    def diff_text(self, proposal_id: str) -> str                                  # 4.5: render_text der Neuberechnung + Hinweise, jede Zeile über visible()
    def list_proposals(self) -> list[Proposal]
    def apply(self, proposal_id: str, display_sha256: str) -> ApplyResult        # 4.4
    def discard(self, proposal_id: str) -> None                                   # DELETE
    def undo(self) -> Proposal                                                    # 4.7
    def escalation_state(self) -> Escalation                                      # 4.6
    def verify_log(self) -> LogStatus                                             # 5
    def repair_log(self, *, new_key: bool = False, confirm: Callable[[], bool]) -> None   # 5 Punkt 2
    def close(self) -> None

Editor = Callable[[bytes, list[dict], Path], "EditResult"]      # (alte Bytes, ops, policy_path)
@dataclass(frozen=True)
class EditResult: text: bytes; edits: list[tuple[int, int, bytes]]    # (start, end, ersatz), 3.4 C3
Model = Callable[[dict, list[dict]], dict]                      # (alte Rohdaten, ops) -> neue Rohdaten (C1)

HOOKS: dict[str, Callable]              # in Produktion leer
```

Weitere öffentliche Namen: `mcpwarden_gate.manage_edit.edit` (Standard-`Editor`), `mcpwarden_gate.manage_model.apply_ops_model` (Standard-`Model`), `mcpwarden_gate.manage_oracle.expected(old_raw: dict, ops: list[dict]) -> set[tuple[str, str, str]]` (`E`, 3.4/3.5; das Ergebnis enthält `(kind, path, severity)` mit Punkt-String-Pfad), `mcpwarden_gate.policydiff.side_from_bytes` und `compare(..., manage=True)` (10.1 Punkt 9), `mcpwarden_gate.manage_cli.main(argv: list[str]) -> int` (liefert den Exit-Code, 4.5; die Unterbefehle `apply-change` und `manage-log` des Programms `mcpwarden-gate` rufen es auf).

**Regeln:**

- **Haken (4.4, 11).** `HOOKS` ist ein Modul-Wörterbuch; an jeder benannten Stelle prüft der Code `HOOKS.get(name)` und ruft eine vorhandene Funktion **ohne Argumente** auf (`H1` bis `H10`: vor den Schritten A3 bis A12, innerhalb von L1/L2). Weitere Namen: `K1` (Schlüsselerzeugung: nach dem Schreiben der Temp-Datei, vor `os.link`, T-33) und `write` (**ersetzt** `os.write` im Protokollschreiber: `Callable[[int, bytes], int]`, liefert die Zahl geschriebener Bytes; es darf weniger zurückgeben, `OSError(ENOSPC)` werfen oder nach einem Teil `os._exit(1)` rufen). Ein Haken, der eine **Ausnahme** wirft, wirkt wie ein Fehler genau dieses Schritts (`OSError` → Zeile der Fehlertabelle in 4.4); ein Haken, der `os._exit(1)` ruft, ist ein Prozessende (Absturztabelle). Tests setzen `HOOKS[name]` und räumen mit `HOOKS.clear()` auf; ein Test mit Prozessende läuft in einem Unterprozess (`python -I -c`), der `HOOKS` selbst setzt und `manage_cli.main` oder `Manager.apply` aufruft.
- **Uhr.** `clock` liefert Sekunden (Wanduhr, `float`); sie bestimmt `created_ts`, `expires_ts`, das Alter von Temp-Dateien (10 Minuten), Sicherungswaisen (1 Stunde), `used/` und `ts` der Zeilen. Es gibt keine andere Zeitquelle in M2a (die monotone Uhr der Login-Frist gehört zu M2c).
- **Editor und Modell.** `editor=` und `model=` ersetzen den Editor und das Modell aus C1 bis C3; `manage_oracle.expected` ist **nicht** ersetzbar (es ist der unabhängige Prüfer). So löst T-8 jede Prüfung einzeln aus.
- **Meldungen** (4.6) gehen auf `stderr=`; Standard ist `sys.stderr`. Ein Schreibfehler dorthin ist nie ein `apply`-Fehler.
- **Fehler.** Jede Ablehnung ist eine `ManageError` mit `code`/`reason` aus 6.2; die Bibliothek wirft **nie** eine andere Ausnahme für einen erwarteten Fehlerfall (Ausnahme: `ManageStartError` beim Öffnen). `repair_log` ohne Zustimmung (`confirm()` liefert `False`) wirft `ManageError(code="not_allowed", reason="declined")`.
- **CLI.** `manage_cli.main(["apply-change", id, "--policy", p, "--manage-dir", d])` und `main(["manage-log", "--verify" | "--repair", ...])`; stdout/stderr gehen an `sys.stdout`/`sys.stderr` des Prozesses, Diff, Hinweise und Frage ausschließlich an `/dev/tty` (4.5).

## 11. Abnahme `[R4]`

Jede Zeile ein Test, geschrieben vom Spec-Tester **ohne Blick in die Umsetzung**. **Jede Zeile trägt eine Stufenmarke** (`[M2a]`, `[M2b]`, `[M2c]`, `[M3]`, `[M5]`, `[Vorb.]`); die Abnahme einer Stufe sind genau ihre Zeilen. Für M2 ersetzt ein Python-Client mit demselben Kanonisierer das Frontend. Fehlerinjektion über benannte **Haken** `H1..H10` (Tabelle in 4.4: je einer vor jedem der Schritte A3 bis A12) und `K1`, `write`, die in Produktion leer sind und in Tests über `HOOKS` ersetzt werden (10.3); kein Test hängt von Zufall oder Zeit ab (`clock=`). **Absturzfälle werden mit echtem Prozessende geprüft:** je Haken zusätzlich ein Lauf in einem **Unterprozess**, dessen Haken `os._exit(1)` ruft, danach Start und Abgleich (ein Haken, der eine Ausnahme wirft, führt Aufräumcode aus, den ein `kill -9` nie ausführt). Die Nummern der Fassung 2 bleiben stabil (Verweise in den Reviews); **neue Tests beginnen bei T-29** (Fassung 4 ergänzt T-42 bis T-47).

**A. Zugang und Grundschutz**

- **T-1 `[M2c]` Ohne `--manage`:** `POST` und `DELETE` auf jeden Pfad der Tabelle 6.1 → 405; kein Schlüssel, kein `manage_dir` angelegt (Dateisystemvergleich vorher/nachher).
- **T-2 `[M2c]` Kein Token in Ausgaben (M-1):** Start mit `--manage` mit **stdout und stderr als Pipes** und einem Pseudoterminal **nur als steuerndem Terminal** (`setsid`, `TIOCSCTTY`; sonst ließe sich „nur auf `/dev/tty`“ nicht von „auf stdout“ unterscheiden). Der Test liest die Adresse vom Pty-Master und prüft beide Pipes **bis zum Prozessende**: weder Token noch Einmalcode; `ps`-Argumente aller Prozesse enthalten weder Token noch Einmalcode; `webbrowser.open` wird **nicht** aufgerufen; nach Enter erscheint eine Adresse **nur** auf `/dev/tty`; der Code ist einmal einlösbar, nach 30 s (feste monotone Uhr) wertlos; zweites Enter ersetzt den Code; ohne `/dev/tty` Exit 2 und kein Lauschen. (Fehlversuche, Rotation, Meldungen: T-29.)
- **T-3 `[M2c]` Pflichten je POST/DELETE:** fehlender/falscher Token (401), fehlender/falscher CSRF (403), fehlende/fremde `Origin` (403), `Sec-Fetch-Site: cross-site` und `same-site` (403, nur Manage-Pfade; `GET` mit `same-site` bleibt wie vorher), falscher `Content-Type` (415), falscher Host (421), Body 16 KB + 1 (413), ungültige `id` (400), Rate-Limit je Eimer (429), `OPTIONS` (405, kein CORS-Header); Replay desselben `apply` → `not_found`.
- **T-29 `[M2c]` Token-Rotation und Fehlversuche (R2-2, R3-7, R3-9):** zweiter Login (Code nach zweitem Enter einlösen) macht den **ersten** Token ungültig (401, Grund `session_expired`); jede Einlösung erzeugt je **eine** Zeile `browser login HH:MM:SS` auf stderr **und** `/dev/tty`, ohne Token/Code (erste ohne den Zusatz „previous session ended“); vor dem ersten Login ist **jeder** Token ungültig; **eine Flut falscher Codes (Threads, über 100 je Sekunde, kein 429) verwirft den gültigen Code nicht, und die einmalige Einlösung der Person, die während der Flut erfolgt, gelingt** (so wird „kein Login-DoS“ geprüft, nicht mit einer sequenziellen Schleife); die Zahl der Fehlversuche steht bei der nächsten Code-Ausgabe auf `/dev/tty`; Enter innerhalb 2 s druckt denselben Code erneut (kein neuer); Leerlauf 30 Minuten (feste Uhr) → 401, Gesamtlaufzeit 8 Stunden → 401; ein `GET` auf eine Nicht-`/api/`-Datei verlängert die Sitzung nicht; **Event-Streams:** ein vor der Rotation geöffneter Stream endet bei der Rotation und bei Ablauf von Leerlauf- und Gesamtfrist, sein Platz von `MAX_STREAMS` ist frei (neun Logins nacheinander ergeben nie `503 too_many_streams`), und Heartbeats verlängern die Leerlauffrist nicht.
- **T-30 `[M2c]` Login-Thread und Terminalverlust (R2-15, R3-8):** Start im Hintergrund (nicht in der Vordergrund-Prozessgruppe des Pty) → Exit 2; **Schließen des Pty-Masters** (`EIO`/Dateiende und SIGHUP) → Meldung auf stderr und **der Server endet** (ein laufendes `apply` wird vorher zu Ende geführt, T-32); eine Meldung, die auf die tote Pty nicht mehr geschrieben werden kann (`EIO`), macht das `apply` nicht zum Fehler; zweites Enter innerhalb 2 s erzeugt keinen zweiten Code.

**B. Operationen, Namen, Editor**

- **T-4 `[M2a]` Geschlossene Liste:** unbekannte Operation → `not_allowed`; unbekannter Parameter → `bad_request`; `restore` von außen und jede Operation vor ihrer Stufe → `not_allowed` (`not_enabled`); `add_server` mit `command` im Body → `bad_request`; **strukturell:** die Menge der Pfade, die der Editor schreiben darf, ist genau `WRITABLE`; über alle Fixtures und Operationen ändern sich in den Rohdaten nur Pfade aus `WRITABLE`; ein Test-Double, das `manage_confirm` zu ändern versucht, wird von C1 abgelehnt.
- **T-5 `[M2a]` Grammatik** (je `bad_request`; Prüfung mit `re.fullmatch` oder `\Z`, **nie** `re.match(r"^…$")`, das ein angehängtes `\n` akzeptiert, vorgeführt): Namen und Domains mit `"`, `\`, `]`, `[`, `#`, `=`, **angehängtem `\n` und `\r`**, eingebettetem `\n`, Leerzeichen, Tab, `\x85`, ` `, NUL, Bidi-Zeichen, einzelnem Surrogat, kyrillischem `а`; Länge 0, 65, 10 000; Domain: `file`, `data`, `com`, `*`, `*.example.com`, `127.0.0.1`, `0x7f.1`, `[::1]`, `xn--e1afmkfd.example`, 254 Zeichen, Label mit 64 Zeichen, Punkt am Ende, doppelte Punkte, Großbuchstaben; **Public-Suffix-Liste als Datei im Repo** (Snapshot der Public Suffix List, nur Einträge mit mindestens zwei Labels; die Datei ist die Wahrheit, „vergleichbare“ gibt es nicht): jeder Eintrag der Datei wird abgelehnt (Stichprobe `github.io`, `co.uk`, `co.jp`, `com.br`, `org.uk`, `ngrok.io`, `trycloudflare.com`, `r2.dev`); **gültig:** Name mit 64 Zeichen, Domain mit 253 Zeichen, `meins.github.io` (mit Warnung in `notes`); `add_egress example.com` trägt `notes: scheme_also`. Toolname `a.b` ist als Toolname erlaubt (geteilt am **ersten** Punkt).
- **T-6 `[M2a]` Editor, Golden-Dateien:** (a) die **sechzehn Golden-Beispiele G1 bis G16 und die Ablehnungen X1 bis X5** aus 3.2 byte-genau (Eingabe, Operation, Ausgabe; auch in einer `\r\n`-Fassung); (b) je Operation und je Fixture (das `gateway.toml` des Repos; CRLF; ohne Schlusszeilenumbruch; Tab-Einrückung; Kommentare zwischen Tabellen; mehrzeiliges Array mit und ohne Kommentare; `'''`- und `"""`-Strings mit Zeilen, die wie Köpfe aussehen; implizite Obertabellen; `[servers.s.tools."a.b"]`) entweder byte-genaues Ergebnis oder `cannot_edit_safely` mit der erwarteten Zeilennummer; Bytes außerhalb der Eingriffe byte-gleich; ungewöhnliche Schreibweisen (Punktschlüssel, Inline-Tabellen, `[ servers . "fs" ]`, Tabelle an zwei Stellen, `[[…]]`, gemischte Zeilenenden, BOM, einzelnes `\r`) → `cannot_edit_safely`, nichts geschrieben.
- **T-7 `[M2a]` Lexer:** Kopf-ähnlicher Text in Kommentaren, `'''`, `"""` und Arrays erzeugt keine Tabelle; `\x85` und ` ` in Kommentaren und Strings trennen keine Zeile; die Gegenprobe aus 3.1 (`H ⊆ T`, `T ⊆ H ∪ P(H) ∪ D`, Treffer in `D` unter berührtem Pfad) wird gegen das **öffentliche `toml-test`-Korpus** (als Testdaten im Repo abgelegt, Lizenz vor dem Einchecken prüfen) geprüft: für jede **gültige** Datei liefert der Lexer konsistente Mengen oder lehnt ab (nie „konsistent“ bei verletzter Bedingung), jede **ungültige** wird schon von `tomllib` abgelehnt (`cannot_edit_safely`); Randfall `a = """x"""""` (`tomllib` liest `x""`); ein manipulierter Lexer (Test-Double) wird von der Gegenprobe abgelehnt; **Laufzeit:** eine feindliche 256-KB-Datei (tief verschachtelte Arrays, lange Strings, 100 000 Köpfe) bleibt unter dem Zeit- und Token-Budget oder wird abgelehnt.
- **T-8 `[M2a]` Selbstprüfungen einzeln (M-10, R3-6):** fünf absichtlich falsche Editoren/Modelle (über `editor=` und `model=`, 10.3) lösen **jeweils nur eine** Prüfung aus; `reason` nennt sie: (E0) schreibt die richtige Form an der richtigen Stelle mit **falschem Wert** (`b.example` statt `a.example`) → **nur C1** (C2 vergleicht keine Werte, C3 sieht eine gültige Form); (E1) setzt die verlangte Operation **richtig** um und ändert **zusätzlich einen Kommentar** (der Ersatz enthält ein Kommentar-Token) → C3 (iii), nicht C1/C2; (E2a) schreibt die Daten richtig, ändert aber Bytes **außerhalb** der gemeldeten Eingriffe → C3 (i); (E2b) ändert Bytes **innerhalb** eines Eingriffs außerhalb der erwarteten Form, ohne Daten zu ändern (etwa eine zusätzliche Leerzeile im Ersatz) → C3 (ii); (E3) wendet dieselbe falsche Präfixregel im Editor **und** in einem nachgebauten Modell an → **nur C2**, weil `E` aus der Tabelle 3.5 folgt. `manage_model.py` und `manage_oracle.py` importieren den Editor nicht (AST-Test). Damit ist die Aussage „jede der Prüfungen einzeln“ (3.4) erfüllt: C1 durch E0, C2 durch E3, C3 durch E1/E2a/E2b.
- **T-9 `[M2a]` Fuzz:** mindestens 2000 seeded zufällige Operationsfolgen über Namen aus der Whitelist **und** Negativnamen, **auf einem Generator für feindliche TOML-Dateien** (Köpfe in Kommentaren und Strings, `'''`/`"""` mit Randfällen, `\x85`, ` `, `\r`, Tabs, mehrzeilige Arrays mit Kommentaren, Punktschlüssel, Inline-Tabellen): jede Eingabe wird abgelehnt oder das Ergebnis besteht einen **vom Test selbst geschriebenen, kleinen Referenzprüfer** (Rohdaten nach `tomllib` gegen ein im Test geführtes Modell, Byte-Diff gegen die erwartete Stelle), der **nicht** die Produktionsprüfungen C1 bis C4 aufruft; `Policy.from_bytes` lädt; nichts außerhalb der Eingriffe ändert sich.
- **T-10 `[M2a]` Reihenfolge und Idempotenz:** nacheinander auf dem Zwischenstand; `conflict`, `no_effect`, `empty_diff`, doppelte Operation, unbekanntes Profil (`not_found`, kein Anlegen), Tool nicht im Lock (`not_in_lock`); `remove_server` räumt `allow`, `allow_resources`, `allow_prompts` mit Präfix `s.` ab und lässt `*.`-Muster stehen (mit `notes`); danach kein Eintrag mit Präfix `s.`; `remove_server` + späteres `add_server` gleichen Namens erbt keine Resource-Rechte; Kommentare des Nachbarn bleiben, die der entfernten Tabelle erscheinen wörtlich in `notes`; **mit dem Repo-`gateway.toml` als Fixture:** `remove_server weather` löscht die Zeilen 53 bis 57 und **nicht** den Trenner `# ---------- profiles: one per task ----------` (3.3), `unrated` ist wahr nur wegen des Kommentars der Tabelle (`# installed from a marketplace` ist ein Zeilenende-Kommentar des Kopfes: er steht in `notes`); `E` für `add_egress` prüft die Schreibung (`Example.com` vorhanden, `add_egress example.com` → `no_effect`).
- **T-39 `[M2a]` Paketregel und `E` (R2-9):** `allow_tool p s.t` plus `remove_server s` in einem Paket → `conflict` (kein `selfcheck_c2` mit unverständlicher Meldung); Pakete mit disjunkten Schlüsseln bestehen; `E` für `remove_server` hängt vom **alten** Rohzustand ab (Test mit zwei Profilen, nur eines mit `s.*`): genau das eine Profil erscheint; zehn entfernte Einträge im selben Profil ergeben **ein** Element; entfernte Resource-/Prompt-Muster erscheinen als `profile_resource_removed`/`profile_prompt_removed` mit Pfad und Einstufung; `E` prüft den Schweregrad.
- **T-37 `[M2a]` `remove_egress`, `disallow_tool` (R2-22):** `remove_egress Example.COM` entfernt `example.com` (Kleinschreibung gleich); doppelte Einträge werden **alle** entfernt (sonst bliebe ein leerer Diff); `disallow_tool` vergleicht genau; ein Eintrag mit Escape-Folge im Element wird über den gelesenen Wert gefunden.

**C. Einstufung und Bindung**

- **T-11 `[M2a]` Einstufung = `policydiff`:** `changes` gleicht Feld für Feld (`kind`, `severity`, `path`, `old`, `new`) der Ausgabe von `policydiff.compare(alt, neu)`; `widening` gleicht dem Ergebnis von `diff --fail-on widening`. Fixtures für: `add_egress` (widening), `remove_egress`, `allow_tool`, `disallow_tool`, `remove_server`; `[M4]`: `deny → elicit` und `deny → inbox` (widening), `elicit ↔ inbox` (`changed`, gelb), `set_limits` rauf/runter; `[M5]`: Umbenennungsfall (`remove_server fs_a` + `add_server fs_b`, gleicher Befehl, `fs_a` mit `sandbox = "strict"`) darf **nicht** als `changed` ohne `widening` durchgehen.
- **T-12 `[M2a]` `manage_confirm` und `manage_escalate_after`:** Abschwächung per Dateiedit (`terminal → click`, Entfernen, `N → 0`) erscheint als `widening` in `mcpwarden-gate diff`; kein Schlüssel von außen änderbar (kein Parameter); unbekannter Wert → Ladefehler; fehlend = `click`.
- **T-13 `[M2a]` Bindung (M-7, M-8), Frontend-Teil `[M3]`:** `apply` mit falschem `display_sha256` → `display_mismatch`; Testvektoren: **dieselbe** `display_sha256` aus Python und aus dem Kanonisierer des Clients (in M2 ein Python-Client mit gleicher Funktion, in `[M3]` das Frontend mit WebCrypto **und** der JS-Rückfall) über fünf Fixtures inklusive Nicht-ASCII, U+007F, U+2028, `\b`, `/` und einem Zeichen außerhalb der BMP; abgelaufener Vorschlag → `not_found`; Vorschlagsdatei mit verändertem `new_text_b64` ohne neues MAC → `bad_request` (`mac`); verändertes `notes_sha256` → `notes_mismatch`; MAC mit anderem Schlüssel; Datei unter anderer `id`; Datei mit zusätzlichem `diff`-Feld (wird ignoriert, nie angezeigt); Vorschlag nach Rückgängig erneut anwenden und abgebrochenen Vorschlag anwenden → `not_found`; Policy von außen verändert → `stale`, nichts geschrieben; 51. Vorschlag → `too_many`, nichts verdrängt; Vorschlag aus einem anderen `manage_dir` nicht auffindbar; Vorschlag **einer anderen Policy mit gleichen Bytes** im selben `manage_dir` → ungültig (`policy_path_sha256`).
- **T-14 `[M2a]` Anzeige:** Domain mit 253 Zeichen und Namen mit 64 Zeichen erscheinen **ungekürzt** in `changes` und im Dialog `[M3]`; ein Eintrag > 253 Zeichen bei `remove_egress` erscheint in voller Länge über `visible()`; `protect_free` maskiert keine Domain und keinen Namen; `unrated` ist wahr, sobald `notes` Kommentare nennt.

**D. Schreiben, Sperre, Protokoll**

- **T-15 `[M2a]` Ablauf (M-6):** zwei gleichzeitige `apply` zweier Vorschläge auf demselben Stand, je in zwei Threads **und** als Dashboard-Bibliothek plus CLI in zwei Prozessen: genau eines `ok`, das andere `stale` (der Verlierer scheitert in A3 und schreibt **keine** Sicherung; die Sicherung des Gewinners enthält die **Bytes vor seiner Änderung**). Haken `H8` (Fremdänderung zwischen A3 und A10, also vor A10) → `stale`, Temp entfernt, Policy bleibt der Fremdstand; Policy-Datei nach dem Start durch Symlink ersetzt → Fehler, nichts geschrieben; Policy-Verzeichnis nach dem Start durch Symlink getauscht → `write_failed` (`path_changed`); Hardlink (`st_nlink == 2`) → Start verweigert; Sicherung enthält **genau die gelesenen Bytes**, ist 0600 und hat eindeutigen Namen auch bei zwei Änderungen in derselben Sekunde; Rechte der neuen Datei gleichen der alten; Besitzer fremd → Start verweigert; Windows-Weg → Exit 2.
- **T-16 `[M2a]` Fehlerfolgen und Abstürze:** je Haken `H1..H10` den Zustand der Tabelle „Zustand nach einem Fehler“ **und** der **Absturztabelle** in 4.4 prüfen (Policy ist **entweder** vollständig alt **oder** vollständig neu, nie halb; Protokoll nach Abgleich konsistent; Vorschlag verbraucht wie angegeben), die Absturzfälle mit echtem Prozessende (`os._exit(1)` im Unterprozess) **nach der Zuordnungstabelle Haken ↔ Absturzzeile in 4.4** (nach A6 `H5`, nach A7 `H6`, nach A8 `H7`, nach A9 `H8`, nach A10 `H9`, nach A11 `H10`; Prozessende mitten in der Zeile `intent` oder `policy_changed` über `HOOKS["write"]`); nach Absturz bei **`H8` oder `H9`**: die Temp-Datei bleibt liegen und wird beim nächsten Start (älter als 10 Minuten, `clock=`) gelöscht, eine jüngere nicht; nach **`H6`**: die Sicherungswaise (Sicherung ohne `intent`) wird nach 1 Stunde gelöscht; Absturz bei `H10` (zwischen A11 und A12) → beim Start `policy_changed` mit `late: true` und **den Werten der `intent`-Zeile** (5); Absturz während A12 → Reparatur der Schlusszeile, dann `late`-Zeile; Fehlschlag der `intent`-Zeile → kein `replace`; Fehlschlag der `changed`-Zeile → Antwort `ok`, `log: "pending"`, spätere Nachtragung; Fehler bei A9 → sofort `policy_change_aborted` (`temp_failed`); `EBUSY` beim Ersetzen → `write_failed`, Policy unverändert; **`fsync(dirfd)` scheitert nach erfolgreichem `replace`** → Antwort `ok`, Zeile `policy_changed` mit `dir_fsync: false`, **kein** `aborted`.
- **T-17 `[M2a]`, `[M2b]` Protokoll (M-17):** Kette und HMAC gültig und prüfbar; Manipulation (ändern, löschen, umordnen) erkannt; Kürzen am Ende erkannt durch `policy_observed` mit `expected: false` beim nächsten Start; Fremdänderung (Editor) → `policy_observed{expected: false}`; Zeilen enthalten `old`/`new` für `effect`, Labels, Domains, Limits; **keine** Werte von `env`, `http_headers`, **Befehlsargumenten (Marker als Positionsargument, nicht als `--token`-Flag, in einem `server_removed`)**, Tokens, Schlüsseln; `server_removed` trägt nur `{trust, tools, env_names, command_sha256}`; ein `kind` außerhalb der Positivliste wird ohne `old`/`new` protokolliert; Namen außerhalb von `[A-Za-z0-9_.:-]{1,64}` als `sha256:`-Kürzel; `remove_server` mit sehr vielen Profileinträgen ergibt eine Zeile ≤ 64 KB (`changes_truncated`); Rückgängig erzeugt `intent` und `policy_changed` mit `kind: "undo"`; „Fremd angehängter Müll“-Fälle: T-31; `[M2b]`: `evidence --verify-log` prüft die Kette und meldet je Session „bekannt/außerhalb/unbekannt“. Der Fall „Protokoll von einem Sandbox-Prozess verändert“ wird **nur** dort geprüft, wo der Test die Plattform tatsächlich nachstellen kann (Linux mit `bwrap`; macOS mit `sandbox-exec`, T-41).
- **T-31 `[M2a]` Reparatur des Protokolls (R2-5, R3-3, R3-4):** Datei endet ohne `\n` (abgerissene Zeile; auch mit `os._exit` mitten im `write`) → beim nächsten Öffnen Rest in `manage-log.torn-*`, Datei auf das letzte `\n` gekürzt, `log_repaired`, die Kette ist danach gültig; Kurzschreibung/`ENOSPC` (Haken) → `ftruncate` auf die vorige Länge; fremd angehängter Müll **mit** `\n` → Kette gebrochen, **jedes** `apply` (auch ein verengendes und das Rückgängig) und `propose` verweigert (`log_broken`), offene Vorschläge lesbar; `--repair` ohne `--new-key`, wenn keine Zeile mehr einen gültigen HMAC hat → abgelehnt; `mcpwarden-gate manage-log --repair` im Pseudoterminal: Rückfrage über `/dev/tty`, ohne Terminal Exit 3, Archiv `manage-log.broken-*`, neue Genesis mit `log_reset`, danach `apply` wieder möglich, `Z = ∞` (bei `N > 0`) bis zu einer Terminal-Anwendung; fehlender `manage.key` bei vorhandenem Protokoll → Start Exit 2, `--repair --new-key` stellt her (offene Vorschläge werden ungültig); Erststart → `policy_observed{first_run: true}`; Schlüssel vorhanden, Protokoll gelöscht → `policy_observed{expected: false, log_missing: true}`; `manage-log --verify` Exit 0/1/2 (abgerissene Schlusszeile: Exit 0 mit Hinweis).
- **T-18 `[M2a]` Rückgängig und Sicherungen (R3-3 a, R3-14):** Rückgängig erzeugt einen neuen Vorschlag mit denselben Prüfungen (C1 bis C4 auf Sicherungsbytes), derselben Bestätigung und Einstufung; ohne Sicherung oder bei verändertem Hash der Sicherung `not_found`; zweimal Rückgängig = Redo; **nach einem erfolgreichen `apply` und einem gescheiterten weiteren (`EBUSY` bei A11, `stale`; die letzten Zeilen sind `intent` und `aborted`) und nach `log_repaired` bleibt das Rückgängig der erfolgreichen Änderung möglich**; Rotation: nach 60 harmlosen Änderungen ist die Sicherung einer erweiternden noch da (30 Tage); **Obergrenze erreicht (300 Dateien, durch erweiternde Änderungen gefüllt): ein erweiternder Vorschlag → `backups_full`; eine Verengung und das Rückgängig gehen durch und räumen die älteste nicht erweiternde, danach die älteste erweiternde Sicherung ab (Feld `evicted`), die Quelle des laufenden Rückgängig bleibt; `used_full` verweigert weder Verengung noch Rückgängig (4.1).**
- **T-19 `[M2a]` `manage_dir` und `state_dir` (M-4, M-5):** `manage_dir` in/über Policy-Verzeichnis, `root`, `state_dir`, `--state-dir`, Arbeitsverzeichnis, Log-Verzeichnis → Start verweigert (je Fall ein Test, beide Richtungen; die Meldung nennt Grund und Heilmittel); Modus 0755, Symlink in einer Pfadkomponente bei `--manage-dir`, fremder Besitzer → Start verweigert; Standardpfad mit einem Symlink **oberhalb** von `~/.local/state` wird akzeptiert, mit einem Symlink ab `mcpwarden-gate/` verweigert; Standardpfad bleibt nach drei `apply` gleich; Policy ohne `state_dir`, `approval = "elicit"` und **ohne Sandbox-Server**: `apply` geht, `notes` enthält `state_dir_moves`; **mit Sandbox-Server** und implizitem `state_dir` → `state_dir_would_move` (R2-24); mit `--inbox` → Start verweigert; `[M4]` mit `approval = "inbox"` → `state_dir_would_move`.
- **T-20 `[M2a]` Geheimnisse:** Marker-Werte in `[servers.x.env]` und `http_headers` der Test-Policy erscheinen **nicht** in Antworten, Protokoll, stdout/stderr, Fehlertexten, Meldungszeile; **erlaubt** sind sie nur in `backups/`, `proposals/`, `proposals/used/` und der Temp-Datei im Policy-Ordner (jeweils 0600); ein Marker in einem **Befehlsargument** (Positionsargument) erscheint nirgends im Protokoll (T-17).
- **T-32 `[M2a]` Signal beim Anwenden (R2-6):** SIGTERM (und SIGINT) während `apply` (ausgelöst im Haken `H8`) → der `apply` läuft zu Ende (neue Policy, `policy_changed`, Antwort `ok`), der Prozess endet danach; ein zweites `apply` in der Zwischenzeit → `busy`; Dasselbe für das CLI `apply-change`; SIGKILL ist T-16.
- **T-33 `[M2a]`, `[M2c]` Zwei Dashboards auf einer Policy (R2-13, R2-16, R3-13):** beide lösen dasselbe `manage_dir` auf; gleichzeitiger Erststart (der Schlüssel entsteht genau einmal mit 32 Bytes, der Verlierer liest nie eine kürzere Datei: Haken `K1`, der den Gewinner nach dem Teilschreiben anhält; ein Leser, der kurz `st_nlink == 2` sieht, wiederholt statt zu scheitern); `st_size != 32` → Start Exit 2; der Zähler `Z` wird unter L2 **aus dem Protokoll** gelesen, ein von Dashboard B geschriebener Eintrag zählt bei A sofort; beide `apply` serialisiert (eines `ok`, eines `stale`); Dashboard A meldet jede erweiternde Zeile **mit fremder `seq`** (von B **und** vom CLI) als „seen in log“, **nie** eine eigene Zeile und **nie** eine, die schon beim Start vorhanden war.
- **T-35 `[M2a]` Aufräumen (R2-17):** `used/` über 200 Dateien/40 MB → zuerst abgelaufene älteste gelöscht, sonst `too_many` (`used_full`); Temp-Waisen im Policy-Ordner (Muster, regulär, Besitzer, älter als 10 Minuten) werden gelöscht, fremde Dateien ähnlichen Namens (falsches Muster, Symlink, fremder Besitzer, jünger) **nicht**; Sicherungswaisen älter als 1 Stunde gelöscht, jüngere zählen gegen die Obergrenze; `L1` mit Zeitlimit → `busy` nach 10 s; Sperre bei falschem `display_sha256` gilt je Vorschlag (5 Fehlversuche sperren **diesen** Vorschlag 60 s, andere Vorschläge und `undo` bleiben bedienbar).
- **T-36 `[M2a]` `manage_dir` über `dir_fd`:** nach dem Start wird `manage_dir` umbenannt und an seiner Stelle ein Symlink auf ein anderes Verzeichnis angelegt: Schreibzugriffe (Protokoll, Sicherungen, Vorschläge) landen im **ursprünglich geöffneten** Verzeichnis, nichts im Linkziel.
- **T-38 `[M2a]` Zeit:** Vorschlag mit `created_ts` in der Zukunft (> jetzt + 60 s) oder `expires_ts - created_ts != 900` → ungültig; Wanduhr rückwärts gestellt verlängert keinen Vorschlag; `Handoff` benutzt eine monotone Uhr (Sprung der Wanduhr ändert die 30 s nicht).
- **T-40 `[M2a]` Schreibschutz (R2-21):** Policy mit `chmod 444` → Start verweigert (`policy_read_only`); wird sie nach dem Start schreibgeschützt, verweigert `apply` mit `write_failed` (`policy_read_only`), nichts geschrieben.

**E. Bestätigung, Eskalation, Terminal**

- **T-21 `[M2a]` Terminal-Modus (M-16, R3-6, R3-16):** bei `confirm = "terminal"` antwortet `POST …/apply` mit `not_allowed` (`terminal_only`) `[M2c]`; in keiner Antwort und in keiner Ausgabe des Dashboards steht ein Code (kein Feld `code`, keine Ziffernfolge-Zeile); beim Anlegen eines Vorschlags druckt das Dashboard nichts; `mcpwarden-gate apply-change <id>` im Pseudoterminal als steuerndem Terminal (der Test **weist damit nur nach, dass ein Pty nötig ist, nicht dass ein Mensch da ist**, 4.5): druckt den **neu berechneten** Diff und die Hinweise **nur auf `/dev/tty`** (stderr des Prozesses, als Pipe, enthält weder Diff noch Frage, bis auf die eine Zeile bei `widening`; stdout ist das Terminal, sonst Exit 3 (4.5); die auf `/dev/tty` gelesenen Bytes gleichen der `visible()`-Darstellung der Neuberechnung), fragt über `/dev/tty`, `n` → Exit 1 und nichts geschrieben, `y` → angewendet (`via: "terminal"`), ohne Terminal oder mit abgefangenem stdout Exit 3, **mit einer fremden Pty Q als stdin/stdout, während das steuernde Terminal T ist, und `y\n` per `TIOCSTI` in T (Linux: nur wenn `dev.tty.legacy_tiocsti` an ist, sonst `skip`) → Exit 3, nichts geschrieben**, ungültiger/abgelaufener Vorschlag Exit 2, `stale` Exit 4, Schreibfehler Exit 5, `busy` Exit 6, Selbstprüfung/Bindung Exit 7, `backups_full` Exit 8, Windows Exit 2; `apply-change --list` listet die offenen Vorschläge (id, Alter, `widening`, `confirm`) ohne Dateiinhalte; `apply-change` wendet auch einen `click`-Vorschlag an und übergeht A5 (Eskalation); bei `widening` schreibt es eine Zeile auf stderr; das Dashboard meldet die Zeile aus dem Protokoll (T-33). (Die Eigenschaft „berechnet `display_sha256` aus dem Gedruckten“ der Fassung 3 ist gestrichen: das CLI hat keine Anfrage, der Vergleich wäre tautologisch.)
- **T-22 `[M2a]` Meldung und Eskalation (M-2):** jede erweiternde Änderung erzeugt genau **eine** Zeile auf stderr (Format 4.6, Namen über `audit_name`, ≤ 200 Zeichen, ohne Token/Schlüssel/Werte); eine verengende erzeugt keine; mit `manage_escalate_after = 2`: die dritte erweiternde Klick-Änderung in Folge bekommt `confirm = "terminal"` (`escalation`), HTTP-`apply` → `escalated_terminal_only` `[M2c]`, ein bereits offener Vorschlag wird abgelehnt; verengende Klick-Änderungen zählen nicht und setzen nicht zurück; eine Terminal-Bestätigung setzt auf 0; gebrochene Kette → `apply` und `propose` scheitern mit `log_broken`; nach `log_reset` und bei `log_missing` ist `Z = ∞`; mit `N = 0` keine Eskalation; die Standardwerte (`click`, 0) ändern kein Verhalten gegenüber T-3.
- **T-34 `[M2a]` Eskalation: Pakete und Zeilenarten (R2-4, R3-4):** bei `N = 2` wird ein Paket mit 20 erweiternden Operationen schon beim Anlegen `terminal` (`escalation`); ein Paket mit 2 erweiternden Operationen ist per Klick möglich, ein weiteres Einzelpaket danach nicht; **eingestreute** `policy_change_aborted`-, `policy_observed`- (auch `expected: false`), `log_repaired`-Zeilen ändern `Z` nie; `kind: "undo"` zählt über seine Einträge (das Rückgängig einer Erweiterung ist verengend und zählt nicht, das einer Verengung zählt); ein Vorschlag **ohne** erweiternde Einträge und ohne `unrated` bleibt unter Eskalation per Klick möglich, **auch bei `Z = ∞`, das durch `log_reset` oder `log_missing` entstand** (nicht über eine gebrochene Kette herzustellen: dort ist jedes `apply`, auch verengend, `write_failed`/`log_broken`, T-31); die Summenbildung läuft rückwärts bis zur ersten Zeile mit `confirm = "terminal"`; eine Zeile mit mehr als 100 erweiternden Einträgen liefert `Z ≥ 100` auch aus den gekürzten `changes` (`changes_truncated`, 4.6).
- **T-23 `[M3]` Frontend (M-18):** statische Prüfung (kein `innerHTML`, keine Tastenkürzel zum Anwenden, `apply` nur im Klick-Handler des Anwenden-Knopfs); **Browsertest** unter der strengen CSP: der Fokus liegt beim Öffnen des Dialogs auf Abbrechen, Enter bricht ab, Escape bricht ab, Tab-Reihenfolge, der Anwenden-Knopf fehlt bei `terminal` und zeigt den Befehl; Gruppen rot/gelb/neutral in dieser Reihenfolge; Zustände `stale`, „abgelaufen“ (aus `expires_in_s`), `cannot_edit_safely` (mit Zeilennummer), `display_mismatch`, `busy`, `terminal erforderlich`, „Sitzung beendet (neuer Login)“; Banner in **jeder** Ansicht sichtbar, bei `click` mit dem Zusatzsatz; Namen außerhalb der Whitelist ohne Freigabeknopf; nach `apply` zeigt `GET state` die neue Policy und die neue Egress-Liste sofort.

**F. Docker, Ende zu Ende, Prozess**

- **T-24 `[M2a]`, `[M2c]` Docker (M-22, R3-11):** **`skipif` unter macOS** (kein `/proc/self/mountinfo`); die `mountinfo`-Auswertung wird zusätzlich gegen eine **mitgelieferte Beispieldatei** getestet (läuft überall). Einzeldatei-Mount → Start verweigert (Linux) oder `write_failed`; Besitzer uid ≠ Benutzer → Start verweigert; `manage_dir` unterhalb des Policy-Mounts → Start verweigert; ohne `tty: true` → Exit 2 `[M2c]`; **Start mit Arbeitsverzeichnis `/` (Image ohne `working_dir`) scheitert mit der Meldung aus 1.2, mit `working_dir: /tmp` startet er** `[M2c]`; ein `manage_dir`-Volume, das root gehört oder 0755 hat, scheitert mit Grund und Heilmittel (`Dockerfile.ui` legt `/manage` mit 0700 und dem Benutzer an) `[M2c]`; `[M5]`: `add_server` mit `--bind-in-container` → `not_allowed` (`container`).
- **T-25 `[M2c]` Ende zu Ende, automatisiert:** mit dem lokalen Test-MCP-Server aus dem Repo (`demo/servers/minimcp.py`, Lock per `mcpwarden-gate lock` erzeugt, kein Netz, kein `npm`): `add_egress` anwenden, `allow_tool` anwenden, ein Aufruf läuft durch das Gateway (zeigt, dass die geschriebene Datei wirklich geladen und durchgesetzt wird), Erweiterung wird als rot gezeigt, Rückgängig stellt den Ausgangsstand byte-gleich her.
- **T-26 `[M5]` Aufnehmen und Probe:** Probe ohne oder mit falschem `display_sha256` → 403; Probe für verbrauchten oder abgelaufenen Vorschlag → `not_found`; zweite gleichzeitige Probe → 429; ein Server, der jede Seite nach 14 s beantwortet, wird nach dem Gesamtlimit beendet, **keine Waisenprozesse** (auch keine Enkel: Prozessgruppe geprüft); stderr des Servers (mit Escape-Folgen) erscheint **nicht** auf dem Terminal des Dashboards, sondern gesäubert in der Antwort; Server, der nicht startet, liefert klare Meldung; kein Tool-Aufruf (Zähler am Test-Server); **`sandbox = "auto"` ohne verfügbare Sandbox** wird nicht still ohne Sandbox gestartet (R2-27); `scan_ref`: Mehrdeutigkeit (zwei Dateien, gleicher Name) aufgelöst, Austausch der Datei zwischen Anzeige und Vorschlag → `stale`, **zwischen Vorschlag und `apply`** ändert den geschriebenen Befehl **nicht**; Projektdatei trägt die Warnung; Fund mit Platzhalter oder Geheimnis im Befehl → `not_allowed`; `lock_server` schreibt aus dem **gespeicherten** Ergebnis (der Test-Server ändert beim zweiten Lauf eine Beschreibung: der Lock enthält die erste), mit Sicherung, Protokollzeile `lock_changed`, Sperre L3 und Rückgängig; nach `lock_server` läuft ein Aufruf durch.
- **T-41 `[Vorb.]` Sandbox unter macOS (erledigt, R3-15):** der Fix steht seit PR 16 in `main`; die Abnahme ist `tests/test_b5_sandbox_macos_real.py` (startet echte Kinder unter `sandbox-exec`: eine **bestehende** Datei außerhalb des `state_dir` lässt sich weder überschreiben noch anhängen, ein neuer Server startet weiterhin; `skipif` nicht-macOS; 13 bestanden am 01.12.2026). Kein Bau in dieser Spec.
- **T-27 (kein Test) Manuell:** E2E mit einem echten Fremdserver (Netz, `npm`) mit Screenshots unter `docs/e2e/screenshots/`; Bedienung per Tastatur `[M3]`/`[M5]`.
- **T-28 (kein Test) Prozess:** erstens (entfällt in Fassung 4: **keine** weitere Spec-Prüfung vor M2a, 15.4); zweitens ein adversariales Review nach M2 ohne offene „important“-Befunde, Schwerpunkte: Erweiterung per Klick durch einen Agenten mit Browser **und** durch einen Agenten mit Shell **und** mit Terminal-Schreibzugriff, Race zwischen Vorschlag und Policy-Änderung, Textchirurgie (eingeschleuste TOML-Syntax über Namen und Domains, feindliche Dateien), Pfadausbruch, Symlink, Rate-Limit-Umgehung, Absturzfolgen.

**G. Nachträge aus dem dritten Review (Fassung 4)**

- **T-42 `[M2a]` Protokoll-Semantik (R3-3):** nach **einer** Handänderung der Policy schreiben fünf Starts nacheinander (und ein zweites Dashboard) **genau eine** Zeile `policy_observed{expected: false}`; eine `late`-Zeile trägt `kind`, `confirm`, `confirm_reason`, `widening`, `unrated`, `changes`, `ops`, `backup` der `intent`-Zeile (Test: Eskalationszähler `Z` und Rückgängig verhalten sich nach einem Absturz bei `H10` wie nach einem normalen `apply`); Schlüssel vorhanden, Protokoll gelöscht, `N > 0` → `Z = ∞` (die nächste Erweiterung per Klick wird `terminal`), bis eine Terminal-Zeile folgt; `--repair` schreibt danach `policy_observed{expected: false}`.
- **T-43 `[M2a]` Dateiprüfungen (R3-6 Nit):** `manage.key` mit falschem Modus, `st_nlink == 2` (dauerhaft), als Symlink, mit fremdem Besitzer → Start Exit 2 (je ein Fall; ein nur **kurzes** `st_nlink == 2` wird wiederholt); `link` scheitert (Haken) → Exit 2, kein Überschreiben eines vorhandenen Schlüssels.
- **T-44 `[M2a]` Öffentliche Schnittstelle (R3-5):** `inspect.signature` und `typing.get_type_hints` der Namen aus 10.3 gleichen der Spec (Funktionen, Parameter, Rückgabetypen, `ManageError`-Felder, `HOOKS` ist ein `dict`, in Produktion leer); `manage_cli.main` liefert die Exit-Codes aus 4.5. Läuft **gegen die Stubs des ersten Commits** (sie müssen die Namen tragen).
- **T-45 `[M2c]` Docker-Dateien (R3-10, R3-11):** statisch: `docker-compose.manage.yml` enthält `tty: true`, `stdin_open: true`, `logging: driver: none`, `working_dir: /tmp`, `127.0.0.1` im Port, `manage_dir` als benannten Volume, Audit-Log und Lock als `:ro`; `Dockerfile.ui` legt `/manage` mit 0700 und dem Benutzer des Containers an; die Meldung mit `--bind-in-container` zeigt `docker exec -it <container> mcpwarden-gate apply-change …` (4.3 Schritt 8).
- **T-46 `[M2a]` Sicherungen und `used/` unter Druck (R3-14):** siehe T-18 und T-35; zusätzlich: 250 erweiternde Änderungen (je eine neue Domain, ohne Ratenbegrenzung der Bibliothek; **die Uhr `clock=` rückt je Änderung um 1000 s vor**, sonst verweigert `used_full` (4.1) nach 200) füllen `backups/`, danach lässt sich die **letzte** zurücknehmen (Rückgängig der letzten Änderung; ein zweites Rückgängig ist Redo, 4.7); die Sicherung der gerade zurückgenommenen Änderung bleibt bis zum Ende des Rückgängig.
- **T-47 `[M2a]` Pfade von `E` (R3-1):** `compare(side_from_bytes(p, alt), side_from_bytes(p, neu), manage=True)` liefert `path` als Punkt-String ohne Maskierung: für eine Policy mit den Profilen `sk-A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0U1v2W3x4Y5z6` und `ghp_` + 30 mal `x1` (beide nach 2.2 gültig) und `remove_server s` erscheinen die Pfade `profiles.<voller Name>.allow` unverändert; ohne `manage=True` bleibt die Maskierung (`***`) wie für `diff`; `manage_oracle.expected` liefert für dieselben Eingaben dieselbe Menge; `E` für `remove_server s` ist (bei Profil `PROF` mit einem Eintrag `s.a` in `allow`, sonst keinem Muster) `{("server_removed", "servers.s", "narrowing"), ("profile_tool_removed", "profiles.PROF.allow", "narrowing")}`; hat ein zweites der beiden langen Profile ebenfalls einen `s.*`-Eintrag, kommt sein Pfad mit dem **vollen** Namen hinzu.

## 12. Offene Punkte aus Fassung 1, beantwortet

1. **Textchirurgie oder Überlagerungsdatei?** **Textchirurgie**, mit den harten Grenzen aus Abschnitt 3 (Lexer, Whitelist der Namen, drei Primitive, drei unabhängige Prüfungen). Begründung: die Überlagerungsdatei verlagert das Problem (zwei Dateien für eine Sicherheitsgrenze, neues Ladeverhalten im Kern, `source_sha256` und Audit v2 decken eine Datei ab).
2. **Protokoll außerhalb der Session-Ketten; reicht `policy_sha256`?** Das eigene Protokoll bleibt (der Prozess ist ein anderer), aber **`policy_sha256` allein reicht nicht**: es fehlt der Beleg, welche Hashes durch das Dashboard entstanden sind. Antwort: zweiphasiges Protokoll mit HMAC, `policy_observed` für Fremdänderungen, Verbindung als eigene Arbeit M2b (Abschnitt 5).
3. **`add_server` nur aus `scan`-Funden?** **Ja, für Version 1.** Die eigentliche Lücke war nicht der freie Befehl, sondern die **Herkunft** der Funde und die Bindung Fund → Probe: dafür 8.1 und 8.2. Ein späterer, ausdrücklich bestätigter freier Befehl wäre ein eigener Schalter (`--manage-allow-free-command`) und eine eigene Spec.
4. **Standard `click` (Entscheidung des Auftraggebers) gegen die Empfehlung `terminal`:** bewertet im Abschnitt 0: der Klick ist keine Schranke gegen einen Token-Besitzer; dagegen 1.1 (kein Token in Ausgaben), Streichung von `stamp`, Meldung außerhalb des Browsers, `manage_escalate_after`, Terminal-Weg ohne Code. Der Standard bleibt `click`; die Empfehlung `terminal` oder `manage_escalate_after = 2` steht im Abschnitt 0 und in `docs/manage-limits.md` (dort an erster Stelle zusammen mit der Terminal-Schreiber-Aussage).
5. **Lock-Schritt: ein oder zwei Vorschläge?** **Zwei** (die Tool-Beschreibungen sind erst nach der Probe bekannt), aber mit definiertem Schreibweg `lock_server` (8.4).

## 13. Nicht in dieser Stufe

- Schutzmaßnahmen abschalten, `stamp`, freie Startbefehle, Werte von Geheimnissen, `manage_confirm` oder Pfade ändern.
- Neuladen der Policy in einem **laufenden** Gateway (heute lädt es beim Start; ein Neuladen ist ein eigenes Thema mit eigener Prüfung).
- Mehrere Benutzer, Rollen, Fernzugriff, OAuth-Verbindungen (kommen mit B3), Windows.
- Katalog-Vorschläge und Lernmodus (Plan 4.2, 5): sie erzeugen später nur **Vorschläge** über dieselben Operationen.
- Ein Startschalter `--manage-narrow-only` (nur verengende Änderungen per Klick): **nicht übernommen** (Aufwand, Entscheidung des Auftraggebers; die Möglichkeit bleibt offen). **Korrigierte Begründung (R2-26):** `manage_escalate_after` deckt den Zweck **nicht** ab: `--manage-narrow-only` erlaubt **keine** Erweiterung per Klick, `manage_escalate_after = N` erlaubt bis zu N erweiternde Einträge per Klick (gezählt nach Erweiterungen, 4.6). Nur `manage_confirm = "terminal"` deckt den Zweck, und es kostet auch bei Verengungen den Weg ins Terminal.

## 14. Stufen der Umsetzung `[R4]`

| Stufe | Inhalt | Voraussetzung |
|---|---|---|
| **M2a** | **Bibliothek ohne HTTP:** `manage_dir` (1.2), Policy-Schlüssel (1.4), Lexer, drei Primitive und Array-Regeln, Modell, `E` (C2) und Selbstprüfungen C1 bis C4, Vorschlagsdateien (`propose` als Funktion), `apply` als Funktion mit Sperrordnung und Absturztabelle, zweiphasiges Protokoll mit Reparatur, Rückgängig, Eskalation und Meldung, **CLI `mcpwarden-gate apply-change` und `manage-log`**; **nur** `allow_tool`, `disallow_tool`, `add_egress`, `remove_egress`, `remove_server`. **Lieferung: `docs/manage-limits.md`** (Grenzen-Seite der Stufe, angelegt in M2a, ergänzt in M2c; **an erster Stelle** die Terminal-Schreiber-Aussage aus Abschnitt 0, dann Plattformtabelle, Terminal-Modus, `flock`, ACL, Lage der Verzeichnisse, andere Gateways) | Fassung 4 dieser Spec (**keine** weitere Spec-Prüfung, 15.4); erster Commit mit den Stubs aus 10.3; `policydiff`-/`config.py`-Anforderungen 10.1 Punkte 1, 2, 6, 7, 9 (mit `side_from_bytes` und `compare(..., manage=True)`); Sandbox-Fix ist **erfüllt** (PR 16, T-41); Stand V2 (B5/B8/B10 in `main`) ist erfüllt |
| **M2b** | `evidence --verify-log` mit `manage-log`, Zuordnung der Policy-Hashes je Session in `logmodel`/`evidence` | M2a |
| **M2c** | **HTTP und Login:** `--manage`-Start ohne Token in Ausgaben, `/dev/tty`-Thread, Sitzungs-Token mit Rotation, Leerlauf- und Gesamtfrist, Meldungen (1.1), Endpunkte und Schutz (6), Fehlercodes, Rate-Limits, Signalbehandlung des Servers (SIGHUP/Terminalverlust beendet), `Handoff`- und `server.py`-Umbau (10.2, auch Bindung der Event-Streams an den Token), Docker-Einstieg (9) mit `docker-compose.manage.yml` und der Änderung an `Dockerfile.ui`; Ergänzung von `docs/manage-limits.md` | M2a |
| **M3** | Oberfläche: „Server“ (Liste, Entfernen) und „Ziele“, Dialog, Banner, Zustände; Frontend-Kanonisierer mit JS-Rückfall; Browsertest (T-23) | M2c |
| **M4** | `set_limits`, `set_approval`, `set_tool_policy`, Tools-und-Profile-Matrix, Freigaben | M3; 10.1 Punkte 3, 7 |
| **M5** | `add_server`, Probe, `lock_server` (Abschnitt 8) | **zweite Prüfung** von 8.1 bis 8.5 **und die Vorbedingungen in Abschnitt 8 (R2-27 bis R2-29)**; `onboarding.py` (V4); 10.1 Punkte 3 bis 5; 10.2 (`Upstream`) |
| **M6** | Schalter B5/B8/B10 (nachdem diese gemergt sind: erfüllt), Clients, Gesundheit | M4, M5 |

Reihenfolge: M2a → (M2b, M2c) → M3 → M4 → M5 → M6. **Warum die Teilung (R2-14):** M2 war nicht „klein“; es enthielt neuen Zugangsweg, Server-Umbau, `manage_dir`, Lexer, drei unabhängige Module, Vorschlagsdateien, `apply` mit zwei Sperren, zweiphasiges Protokoll, Eskalation, `policydiff`-Erweiterungen, `config.py`-Schlüssel und einen neuen Unterbefehl, also die größere Hälfte des Gesamtvorhabens. M2a hat keinen HTTP-Weg und ist ohne Browser vollständig testbar; M2c setzt die abgenommene Bibliothek voraus.

## 15. Befund-Zuordnung (ehrlich) `[R4]`

**Lesehilfe zu den Statuswörtern.** Es ist noch **nichts gebaut**. Darum steht nirgends „aufgelöst“: eine Spec kann einen Befund nur **festlegen** (der Text ist eindeutig und ein Test benannt), ihn **teilweise** behandeln, ein **Restrisiko** ausdrücklich bestehen lassen, den Teil **entwerfen** (ungeprüft, vor dem Bau zu prüfen), **vertagen** oder **ablehnen**. „Festgelegt“ heißt nicht „bewiesen“; der Beweis ist die Abnahme (11).

### 15.1 Erstes Review (`docs/manage-spec-review.md`, M-1 bis M-23)

| Befund | Status | Behandlung in Fassung 3 (Stand vor Fassung 4; wo Fassung 4 etwas ändert, steht es in 15.6) |
|---|---|---|
| **M-1** Token auf stdout, Einmalcode in `argv` | **teilweise** (in Fassung 4 korrigiert: der `docker logs`-Leser ist ein Leser mit Lesezugriff, R3-10) | **Token** in keiner Ausgabe, kein Starter, Code erst auf Tastendruck (1.1). **Aber:** der **Einmalcode** steht im Container-Log, wenn `tty: true` gesetzt ist (1.1 Kosten, 9); und ein Werkzeug mit **Eingabe und Lesezugriff auf das Terminal** löst den Login selbst aus (R2-1); dagegen nur Sichtbarkeit, Rotation und Fristen (1.1 Punkt 7). T-2, T-29 |
| **M-2** `stamp`, `set_limits`, Gegenmaßnahmen außerhalb des Browsers | **teilweise, Restrisiko angenommen (Auftraggeber)** | `stamp` gestrichen, `deny→elicit` widening, Bereiche, `inbox_not_startable` (festgelegt). Meldung (e) ist an, **Eskalation (f) ist im Standard aus**; (f) zählt jetzt Erweiterungen (R2-4, 4.6). Von den drei Vorschlägen des Reviews: (i) Meldung als Terminalzeile übernommen; (ii) geändert zu „N Erweiterungen“ statt Zeitfenster (Auftraggeber); (iii) `--manage-narrow-only` **nicht übernommen**, **richtige Begründung in 13** |
| **M-3** Probe/„Aufnehmen“ | **entworfen, vertagt (M5)** | 8.2 entwirft die Bindung und Isolation; ob sie trägt, ist offen (R2-27). Vorbedingungen in Abschnitt 8 |
| **M-4** Manage-Daten im sandbox-beschreibbaren `state_dir` | **teilweise** | Ortsisolation festgelegt (1.2). Schreibisolation wirksam unter **Linux mit Sandbox**; unter **macOS** seit dem Fix von `sandbox.py` (PR 16, R2-3, in Fassung 4 als erledigt geführt: R3-15); der Schlüssel ist unter Linux lesbar (kein Verlass auf Geheimhaltung); `sandbox = "none"` ohne Isolation. T-19, T-41 |
| **M-5** Standard-`state_dir` hängt am Policy-Hash | **festgelegt** | 1.2, 1.5, C4, ergänzt um Sandbox-Server (R2-24). Bestätigt in `config.py:159`, `inbox.py:254`. T-19 |
| **M-6** `apply`: Prüfung vor Sperre, Sperrdatei, Fremdschreiber, Pfadtausch | **festgelegt, in Fassung 3 überarbeitet** | 4.4 mit Haken-Tabelle, A11 korrigiert, Absturztabelle, Aufräumen, Signale (R2-6); T-15, T-16, T-32, T-35. Bleibt benannte Grenze (Fenster A10/A11, `flock` über Host/Container) |
| **M-7** Vorschlagsdatei | **festgelegt** | 4.1; **Abweichung:** 400 KB statt 300 KB (256 KB · 4/3 ≈ 342 KB), vom Review R2 bestätigt; ergänzt um `policy_path_sha256`, `notes_sha256`-Prüfung, `created_ts`-Grenze, `used/`-Obergrenze. T-13, T-35, T-38 |
| **M-8** `display_sha256` | **festgelegt** | 4.2 mit festgelegter Kanonisierung (R2-20), Empfangsstruktur statt DOM, JS-Rückfall `[M3]`; Grenze bleibt: Konsistenz, kein Mensch. T-13, T-14 |
| **M-9** Textchirurgie | **festgelegt, in Fassung 3 überarbeitet** | 3.1 (berechenbare Gegenprobe, R2-7), 3.2 (Array-Bytes, R2-8, 16 Golden-Beispiele), 3.3; `splitlines()` verboten (bestätigt). T-5, T-6, T-7, T-9 |
| **M-10** Selbstprüfung | **festgelegt, in Fassung 3 überarbeitet** | 3.4 (C2 als berechnete Funktion `E`, Paketregel, R2-9), 3.5. T-8, T-39 |
| **M-11** `manage_confirm` nicht eingestuft | **festgelegt; Code ist Vorbedingung** | 1.4, 10.1 Punkte 1, 2 vor M2a; T-12 |
| **M-12** Einstufung, Tabelle falsch, Lücken, Wiederauferstehung | **teilweise festgelegt, mit Einschränkung des Befunds** | Tabelle korrigiert (2.1), `changed` als dritte Klasse, `remove_server` räumt Muster ab, jetzt mit festgelegten `kind`-Namen (10.1 Punkt 6). **Teilweise abgelehnt:** die Übersichtszeile „Schutzschalter in `[controls]` unklassifiziert“ stimmt nicht (`control_off`/`control_on`, `approval_*` sind eingestuft); für die Felder aus Punkt 4 des Befunds stimmt sie (0 Treffer). T-10, T-11 |
| **M-13** `add_egress`-Grammatik | **festgelegt** | 2.2; ergänzt um Public-Suffix-Datei und `scheme_also` (R2-18). T-5 |
| **M-14** `scan_ref` und angreiferbeeinflusste Funde | **entworfen, vertagt (M5)** | 8.1; Vorbedingung R2-29 |
| **M-15** Schreibweg für den Lock | **entworfen, vertagt (M5)** | 8.3, 8.4; Vorbedingung R2-28 (dritte Sperre) |
| **M-16** Terminal-Modus | **festgelegt, Grenze ehrlich benannt** | 4.5 (kein Code, kein HTTP-Weg; beweist keinen Menschen, R2-11); die „Wer unbedingt einen Code will“-Variante nicht übernommen. T-21 |
| **M-17** Protokoll | **festgelegt, in Fassung 3 überarbeitet** | Abschnitt 5 mit Reparaturweg (R2-5), Positivliste ohne Startbefehl (R2-10), Erststart (R2-22); Verbindung zu `logmodel` ist M2b. T-17, T-31 |
| **M-18** Abnahme | **festgelegt, in Fassung 3 überarbeitet** | Abschnitt 11 mit Stufenmarken, Haken-Tabelle, Absturztests (R2-12), neue Tests T-29 bis T-41 (R2-13) |
| **M-19** Mehrdeutigkeiten | **festgelegt** | 2.3 (mit Paketregel), 6.2, 6.3 |
| **M-20** Endpunkte (nit) | **übernommen** | 6.1 |
| **M-21** Sicherungen/Rückgängig (nit) | **übernommen** | 4.7, 1.3 |
| **M-22** Docker/macOS/Windows (nit) | **übernommen** | 9, 0, 1; `flock` und `virtiofs` bleiben **plausibel, nicht vorgeführt** |
| **M-23** verwechselbare Namen (nit) | **übernommen** | 2.2, 7 |

### 15.2 Zweites Review (`docs/manage-spec-review2.md`, R2-1 bis R2-29)

| Befund | Status | Behandlung |
|---|---|---|
| **R2-1** „Enter“ ist keine Menschenprüfung | **eingearbeitet (Aussage), Risiko bleibt** | Abschnitt 0 (eigene Zeile), 1.1 (Was 1.1 leistet), 4.5; Empfehlung Terminalfenster ohne Agentenwerkzeug; Sichtbarkeit durch R2-2. **Kein** technischer Schutz gegen Terminal-Schreiber |
| **R2-2** ein Token, kein Widerruf, Login-DoS | **eingearbeitet** | 1.1 Punkt 7 (Rotation, Meldung, 30 Minuten Leerlauf, 8 Stunden gesamt; **die Begrenzung der Fehlversuche war falsch und ist in Fassung 4 durch Zählen ersetzt, R3-7**); T-29 |
| **R2-3** macOS erlaubt Überschreiben | **eingearbeitet (Aussagen); Fix in `main` (PR 16), Fassung 4: erledigt** | Abschnitt 0, 1.2, 5, 10.1 Punkt 10, 14; **von mir nachgestellt** (Profil mit `(allow file-write-data)`: Überschreiben erlaubt, neue Datei verweigert); T-41 im Fix-PR |
| **R2-4** Eskalation zählt Anwendungen | **eingearbeitet** | 4.6 (Summe der `widening`-Einträge, nur `policy_changed`, Paket); Option „ohne Erweiterung per Klick“ als Entscheidung offen (15.5); T-34. Ablehnung von `--manage-narrow-only` neu begründet (13) |
| **R2-5** Protokoll ohne Reparaturweg | **eingearbeitet** | Abschnitt 5 (ein `write`, Torn-Reparatur, `manage-log --repair`, Schlüsselverlust), 4.4 A2; T-31 |
| **R2-6** A11, Absturzfolgen, Signale | **eingearbeitet** | 4.4 (A11 zerlegt, Absturztabelle, Aufräumen, Signale); T-16, T-32, T-35 |
| **R2-7** Lexer-Gegenprobe nicht berechenbar | **eingearbeitet** | 3.1 (`T`, `A`, `H`, `P(H)`, `D`); **vorgeführt** (dasselbe Dict aus drei Schreibweisen); T-7 |
| **R2-8** Array-Bytes | **eingearbeitet** | 3.2 „Arrays im Einzelnen“, G1 bis G16, X1 bis X5 (in Fassung 4 umbenannt); T-6 |
| **R2-9** C2-Orakel, Pakete, Widerspruch 3.5/10.1 | **eingearbeitet** | 3.4 C2 (Funktion aus altem Rohzustand und Operationen, Schweregrad), Paketregel, neue `kind`-Namen (10.1 Punkt 6); T-39 |
| **R2-10** Startbefehl im Protokoll | **eingearbeitet** | Abschnitt 5 (Positivliste, `command_sha256`); T-17, T-20 |
| **R2-11** Terminal-Modus beweist keinen Menschen | **eingearbeitet (Aussage und CLI)** | 4.5 (`isatty(0)`/`isatty(1)`, `display_sha256` im CLI, A5 entfällt, stderr-Zeile, Dashboard meldet fremde Terminal-Erweiterungen); T-21 |
| **R2-12** Fehler in der Abnahme | **eingearbeitet** | Abschnitt 11 (Marken, `H1..H10`, Absturzläufe, T-2/T-8/T-9/T-15 korrigiert, T-5 `fullmatch`, T-24 `skipif`) |
| **R2-13** fehlende Tests | **eingearbeitet** | T-29 bis T-41 |
| **R2-14** M2-Umfang, Voraussetzungen | **eingearbeitet** | 14 (M2a/M2b/M2c, `manage-limits.md` als Lieferung, Voraussetzungen), 10.2 (`manage_cli.py` statt `__main__.py`) |
| **R2-15** Login-Thread | **eingearbeitet** | 1.1 Punkt 6; T-30 |
| **R2-16** `manage.key` | **eingearbeitet** | 1.2 (Temp + `link`, `st_size == 32`); T-33 |
| **R2-17** Zeitlimits, Obergrenzen | **eingearbeitet, mit Abweichung** | `L1` mit Zeitlimit, `used/`-Obergrenze, Sperre **je Vorschlag** statt global (6.1); T-35. Abweichung: die Obergrenze löscht zuerst abgelaufene (ein Angriff mit Token bleibt möglich, benannt) |
| **R2-18** `add_egress` | **eingearbeitet** | `scheme_also`, Public-Suffix-Datei; T-5 |
| **R2-19** `manage_dir`-Lageregeln | **eingearbeitet** | 1.2 (Meldung mit Heilmittel, Symlink-Regel, benannter Volume, Grenze andere Gateways); T-19 |
| **R2-20** `display_sha256` | **eingearbeitet** | 4.2 (Kanonisierung, Empfangsstruktur, JS-Rückfall); T-13 |
| **R2-21** Schreibschutz als Notaus | **eingearbeitet** | 1.3; T-40 |
| **R2-22** kleine Mehrdeutigkeiten | **eingearbeitet** | `expired` entfällt, Exit 6, `notes_sha256`, `policy_path_sha256`, Kleinschreibung/Dubletten, Erststart, `changes` ≤ 100, `manage_dir` über `dir_fd`, `apply-change` (PLAN angepasst) |
| **R2-23** Widersprüche zum PLAN | **teilweise** | Spec-Seite angepasst (9, 14); PLAN-Anpassung (CLI-Name, drei Einbindungen, M3-Inhalt) in diesem PR; Entscheidung zu drei Einbindungen: 15.5 |
| **R2-24** `state_dir_moves` und Sandbox-Server | **eingearbeitet** | 1.5 C4; T-19. Am Code gelesen (`--bind` ohne Anlegen), **nicht vorgeführt** |
| **R2-25** feindliche Dateien | **eingearbeitet** | 3.1 (linear, Budget), T-7 (Korpus), T-9 |
| **R2-26** Befund-Zuordnung | **eingearbeitet** | dieser Abschnitt neu, 13 korrigiert |
| **R2-27** Probe-Isolation | **vertagt (nur M5), als Vorbedingung markiert** | Kasten in Abschnitt 8; T-26 um `auto` ohne Sandbox ergänzt |
| **R2-28** dritte Sperre beim Lock | **vertagt (nur M5), als Vorbedingung markiert** | Kasten in Abschnitt 8, 4.4 nennt L3 |
| **R2-29** `scan_ref`, Wanderung, Geheimnisse | **vertagt (nur M5), als Vorbedingung markiert** | Kasten in Abschnitt 8 |

### 15.3 Wo ich vom Review abweiche oder ihm nicht folgen konnte

- **R2-8, Belegsatz falsch:** „mehrzeilige Listen in den E2E-Vorlagen“ stimmt nicht: in `gateway.toml` und in `docs/e2e/*.toml` stehen **alle** Arrays einzeilig (`egress_allow = ["yourcompany.example"]     # …`, `allow = [ … ]` auf einer Zeile). Der Befund bleibt richtig (eine von Hand geschriebene Policy darf mehrzeilig sein), die Golden-Beispiele decken beide Formen ab.
- **R2-3 nachgestellt:** Überschreiben einer bestehenden Datei unter `sandbox-exec` mit `(allow file-write-data)` ohne Filter: erlaubt; neue Datei: „Operation not permitted“. Der Befund stimmt; die Aussage zur Reichweite des **vollständigen** Profils (mit den Leseeinschränkungen) habe ich nicht wiederholt.
- **R2-7 nachgestellt:** `tomllib` liefert für `[servers.fs]`, `[servers]`+`fs.command` und `[servers]`+`fs={…}` dasselbe Dict. **R2-18** (`urlparse("example.com://x").scheme == "example.com"`) und **R2-12 Nr. 8** (`re.match(r"^a$", "a\n")` passt, `fullmatch` nicht) ebenfalls bestätigt; `a = """x"""""` liest `tomllib` als `x""`.
- **R2-2 am Code geprüft:** `Handoff.redeem` zählt jeden Fehlversuch und verwirft bei `MAX_FAIL = 5`; `srv.token` ist eine Konstante des Prozesses. **R2-6 Nr. 3:** `daemon_threads = True`, `stop` startet `shutdown_all` in einem Thread (`__main__.py:139`). **R2-9, R2-10:** `policydiff._server_summary` trägt `_mask_cmd(s.command)` (Startbefehl). **R2-16:** `inbox.create_key` nimmt Temp + `os.link`. **R2-28:** `pinning._save_locked` nimmt `flock` auf `<lockfile>.lock`. **R2-14:** B5/B8/B10 sind **bereits in `main`** gemergt (V2 erfüllt), `onboarding.py` gibt es nicht (nur M5).
- **R2-5 Nr. d (Nuance):** „ein einziges Byte genügt“ gilt nur für eine **vollständige** Zeile mit `\n`; Anhängen ohne `\n` repariert 5 (Torn-Reparatur).
- **R2-4 Option 3** ist als Option übernommen, nicht als gesetzt (15.5).
- **Nicht nachgestellt (plausibel, nicht vorgeführt):** `flock` über virtiofs, `fsync` auf Verzeichnissen unter Docker Desktop, `bwrap` bei fehlendem Bind-Quellverzeichnis, die Unterschiede von `JSON.stringify` (die Testvektoren in T-13 entscheiden), die „64 Verbindungen“ in R2-17.

### 15.4 Prüfung vor dem Bau `[R4]`

Fassung 4 braucht **keine weitere Spec-Prüfung** vor M2a (Entscheidung des Auftraggebers, Kopf). Die Verlässlichkeit des Textes tragen stattdessen: erstens der **blinde Spec-Tester**, der T-4 bis T-20, T-31 bis T-40 und T-42 bis T-47 gegen 10.3 schreibt (jede Unklarheit, die er findet, wird in der Spec geklärt, nicht im Code, `AGENTS.md`); zweitens das adversariale Review nach M2a (T-28). Die Abschnitte 8.1 bis 8.5 bleiben bei der zweiten Prüfung **vor M5** (zusammen mit den Vorbedingungen aus Abschnitt 8).

### 15.5 Entscheidungen, die beim Auftraggeber liegen

Nr. 1 bis 4 und 7 stehen seit Fassung 3 offen; neu in Fassung 4 sind 8 bis 11. Zu jeder steht die Empfehlung.

1. **Eskalation und verengende Vorschläge (4.6):** Option „Vorschläge ohne Erweiterung bleiben unter Eskalation per Klick möglich“ (in der Spec so festgelegt, damit Zurücknehmen im Browser nicht blockiert wird) oder Fassung 2 („jeder neue Vorschlag per Terminal“). *Empfehlung: wie festgelegt.*
2. **CLI-Name `apply-change`** und die dazugehörigen Textänderungen in `PLAN-reichweite.md`. *Empfehlung: ja.*
3. **Drei beschreibbare Einbindungen im Docker (9):** Policy-Ordner, `manage_dir`, `state_dir`; der Plan nennt zwei. *Empfehlung: ja (Folge der Entscheidung 3).*
4. **Sitzungsfristen** (30 Minuten Leerlauf, 8 Stunden gesamt): Zahlen sind Vorschläge. *Empfehlung: so lassen.*
5. ~~Eine dritte kurze Prüfung vor M2a~~ **entschieden:** keine weitere Spec-Prüfung (Kopf, 15.4).
6. ~~Zeitpunkt des `sandbox.py`-Fixes~~ **erledigt:** PR 16 (`51e72c3`) steht in `main`, T-41 ist `tests/test_b5_sandbox_macos_real.py` (R3-15).
7. **Lizenz des `toml-test`-Korpus** (T-7) vor dem Einchecken prüfen. *Empfehlung: vor Beginn von M2a klären (MIT-lizenziert nach Wissen des Autors, nicht geprüft).*
8. **SIGHUP beendet den Server (1.1 Punkt 6, R3-8).** Alternative: SIGHUP ignorieren und ohne Terminal weiterlaufen (dann ohne Meldung außerhalb des Browsers: Gegengewicht (e) entfällt). *Empfehlung: Beenden (so festgelegt).*
9. **Fehlversuche beim Login werden gezählt, nicht begrenzt (1.1 Punkt 7c, R3-7).** *Empfehlung: so (festgelegt); ein Limit auf dem Vergleich ist ein Login-DoS.*
10. **Docker: `logging: driver: none` und `docker attach` zum Anmelden (9, R3-10).** Kosten: `docker logs` ist für diesen Container nutzlos. *Empfehlung: ja; sonst gilt jeder `docker logs`-Leser als Terminal-Leser (Abschnitt 0).*
11. **`backups_full`/`used_full` blockieren Verengungen und Rückgängig nie; dafür räumt A7 erweiternde Sicherungen ab (4.7, R3-14).** Kosten: ein Token-Besitzer kann ältere erweiternde Sicherungen verdrängen (mindestens die Rückgängig-Quelle bleibt). *Empfehlung: ja; die Alternative (Blockade) nimmt der Person den schnellen Rückweg.*

### 15.6 Drittes Review (`docs/manage-spec-review3.md`, R3-1 bis R3-18)

Wieder **nichts „aufgelöst“, was nur umformuliert ist**: „festgelegt“ heißt, der Text ist eindeutig und ein Test benannt (der Beweis ist die Abnahme). Alle Befunde wurden am Code gegengeprüft, wo sie sich auf Code beziehen; die Ergebnisse stehen in der Spalte „Prüfung“.

| Befund | Status | Behandlung in Fassung 4 | Prüfung am Code |
|---|---|---|---|
| **R3-1** E/C2 nicht berechenbar | **festgelegt** | 3.4 (Aufruf, Punkt-String-Pfad, `manage=True`, `side_from_bytes`, Grenze „C2 prüft keinen Wert“), 3.5, 10.1 Punkt 9; T-47 | `Change.path` ist `str` (`_Collector.add`: `".".join(_v(...))`), `compare(Side, Side)`, `Policy.from_bytes(path, data)`: bestätigt; `_v(<59 Zeichen sk-…>)` ergibt `***`: **vorgeführt** |
| **R3-2** Haken verschoben | **festgelegt** | T-16 korrigiert (`H6`, `H8`/`H9`), Zuordnungstabelle in 4.4 | am Spec-Text (A7 vor `H6`, A9 vor `H8`): bestätigt |
| **R3-3** Protokoll-Semantik (a bis d) | **festgelegt** | 4.7 (letzte `policy_changed`-Zeile), 5 (`policy_observed` idempotent, `late`-Werte, `log_missing`), 4.6 (`Z = ∞`); T-18, T-42 | am Spec-Text |
| **R3-4** 4.6 gegen A2 | **festgelegt, Kosten benannt** | 4.6, 4.4 A2, 5 Punkt 2, T-22, T-34; gebrochene Kette: kein `apply` | am Spec-Text; Kosten (ein Dateischreiber friert die Seite ein) in 4.6 |
| **R3-5** Schnittstelle | **festgelegt** | neuer Abschnitt 10.3 (Funktionen, Typen, Fehler, `HOOKS`, `clock`, `editor`, `model`), erster Commit mit Stubs, T-44 | `AGENTS.md`: Spec-Tester liest nur Signaturen |
| **R3-6** Tests | **festgelegt** | T-8 (E0, E1, E2a, E2b, E3), T-21 (nur `/dev/tty`, Pty-Q-Fall, kein tautologischer Hash), T-34; M2c: T-29 (Flut während der Einlösung), T-30, T-33; Nit: T-43 (`manage.key`), `apply-change --list` in T-21, `--verify` bei abgerissener Schlusszeile in 4.5/T-31 | am Spec-Text |
| **R3-7** Login-Limit | **festgelegt (Empfehlung des Reviews übernommen)** | 1.1 Punkt 7c; 15.5 Nr. 9 | `Handoff` (`MAX_FAIL`, 128 Bit `token_urlsafe(16)`), `takeCredential` in `api.ts` bestätigt; die Simulation des Reviews nicht wiederholt |
| **R3-8** SIGHUP | **festgelegt** | 1.1 Punkt 6, 4.4 A13 (Meldung nie `apply`-Fehler), T-30; 15.5 Nr. 8 | `__main__.py` installiert nur SIGINT/SIGTERM (`signal.signal`-Schleife): bestätigt; das Kernelverhalten (ohne Handler stirbt der Prozess) ist Wissen des Reviews, nicht wiederholt |
| **R3-9** offene Streams | **festgelegt** | 1.1 Punkt 7e, 10.2, T-29 | `server.py`: `_stream` prüft den Token beim Öffnen, `while not hub.closed`, `MAX_STREAMS = 8`: bestätigt |
| **R3-10** Docker, Zugang | **festgelegt, abgeleitet (kein Docker im Prüfumfeld)** | 0 (Zeile „Eingabe und Lesezugriff“), 1.1 Kosten, 9 (`docker attach`, `logging: driver: none`), T-45; 15.5 Nr. 10 | nicht vorgeführt |
| **R3-11** Docker, Start | **festgelegt** | 9 (`working_dir: /tmp`, `Dockerfile.ui`: `/manage` mit 0700, `:ro` über `rw`), 1.2, T-24, T-45 | `Dockerfile.ui`: nur `WORKDIR /build` (Bau-Stufe), `mkdir -p /data && chown` nur für `/data`: bestätigt; Repo-`gateway.toml`: `audit_log`/`lockfile` neben der Policy |
| **R3-12** Befehl, flock | **a festgelegt, b teilweise (Restrisiko benannt)** | 4.3 Schritt 8 (Startargumente, `docker exec`), 4.4 „Was nicht lösbar ist“ (dauerhafter Kettenbruch), 9; die Anordnung Host-CLI auf Bind-Mount bleibt Grenze | am Spec-Text |
| **R3-13** „von ihm selbst“ | **festgelegt (Option des Reviews)** | 4.5 (eigene `seq` im Speicher, Start: alles gesehen), 5 (kein Schreiber-Feld), T-33. **Grenze:** Zeilen anderer Schreiber, die zwischen Absturz und Neustart des Dashboards entstehen, meldet es nicht | am Spec-Text |
| **R3-14** `backups_full` | **festgelegt, mit Erweiterung** | 4.7 (Abräumen der ältesten nicht erweiternden, danach erweiternden Sicherung, Quelle des Rückgängig bleibt, Feld `evicted`), 4.1 (`used_full` gilt nicht für Verengung/Rückgängig); T-18, T-46; 15.5 Nr. 11. **Abweichung/Erweiterung:** auch Vorschläge mit `unrated` gelten wie erweiternde (sie zählen in 4.6 so); die Grenze von 50 offenen Vorschlägen bleibt (die Person verwirft mit `DELETE`) | abgeleitet |
| **R3-15** Sandbox-Fix in `main` | **eingearbeitet** | Abschnitte 0, 5, 10.1 Punkt 10, 14, T-41, 15.1 (M-4, R2-3), 15.5 Nr. 6 | `sandbox.py` Kommentar „file-write-data MUST stay filtered“; `tests/test_b5_sandbox_macos_real.py`: **13 passed am 01.12.2026, selbst ausgeführt** |
| **R3-16** `isatty` gegen `/dev/tty` | **eingearbeitet** | 4.5 (nur `/dev/tty`, Geräte-Gleichheit, `tcgetpgrp`), T-21; Aussage in `manage-limits.md`: „Terminal des Prozesses“. **Grenze bleibt:** ein Agent im **selben** Terminal | `_tty_confirm`-Verhalten laut Review; `TIOCSTI` nicht wiederholt |
| **R3-17** Trenner-Kommentar | **eingearbeitet (Option 1 des Reviews)** | 3.3 (Trenner gehört zum nächsten Kopf), T-10 mit dem Repo-`gateway.toml` | `gateway.toml` Zeilen 53 bis 60: bestätigt (Trenner Zeile 58, Leerzeile 59, Kopf Zeile 60) |
| **R3-18** Sammelposten | **eingearbeitet** | Nr. 1: 1.2 (Wiederholung bei `st_nlink == 2`, kein `rename`-Rückfall); 2: 4.6 (letzte 64 Zeichen der Domain); 3: 2.3 Nr. 2 und 3.5 (Schreibung bei `no_effect`); 4: 4.4 (Zeile „während A12“, A9 sofort `aborted`); 5: A2 „mindestens so stark“, A5 prüft `unrated`; 6: 4.5 (Exit-Codes 0 bis 8, Windows 2, `manage-log`); 7: 5 Punkt 2 (`--new-key` Pflicht, `policy_observed` nach Reparatur); 8: 4.7 (Tor statt „keine Abkürzung“); 9: 1.1 Punkt 4 (dasselbe Enter innerhalb 2 s), Kosten; 10: Ablehnungen heißen `X1` bis `X5`; 11: 1.1 Punkt 7f; 12: 4.6 (Begründung `changes_truncated`, T-34); 13: 4.5 (`--verify` bei abgerissener Schlusszeile: Exit 0 mit Hinweis); 14: 10.1 Punkt 9 | je am Spec-Text; Nr. 1 `inbox.create_key` (`os.link`, danach `unlink`) laut Review |

**Wo ich dem Review nicht gefolgt bin oder es anders gelöst habe:** (1) R3-5: das Review lässt „Wörterbuch `HOOKS`“ und „Parameter `clock`/`editor`“ als Beispiel offen; die Spec legt sie **verbindlich** fest und ergänzt `model=`, `K1` und `write`, weil T-8 (E3), T-33 und T-31 sie brauchen. (2) R3-14: das Review nennt nur `backups_full`; `used_full` ist dieselbe Natur und gleich behandelt, die Grenze von 50 offenen Vorschlägen nicht (sie ist mit `DELETE` aufzulösen). (3) R3-18 Nr. 13: Entscheidung für Exit 0 bei abgerissener Schlusszeile (die Kette ist gültig, die Zeile gehört nicht dazu). (4) R3-12 b: nur benannt, nicht gelöst (kein Code kann `flock` über Host/Container erzwingen); die Spec legt den Betrieb fest, der es vermeidet. (5) R3-6 T-8: ein eigener Editor für C3 (iv) wäre nicht ohne Datenänderung möglich; (iii), (i), (ii) werden einzeln ausgelöst, (iv) bleibt in T-6/T-9. Das Review selbst habe ich in keinem Punkt als falsch befunden; Nr. 1 bis 9 in der Spalte „Prüfung“ sind am Code bestätigt, die Linux-/Docker-Verhaltensaussagen sind nicht nachgestellt.
