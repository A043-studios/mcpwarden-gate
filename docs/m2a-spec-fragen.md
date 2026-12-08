# Offene Spec-Fragen aus dem Bau von M2a

Stand: 01.12.2026, Rolle Builder. Jede Zeile: Abschnitt der Spec, Frage, vorläufige Annahme im Code. Nichts davon wurde still entschieden, ohne hier zu stehen; der Spec-Autor entscheidet, ob die Spec oder der Code angepasst wird.

| # | Abschnitt | Frage | Vorläufige Annahme im Code |
|---|---|---|---|
| 1 | 3.1 (Gegenprobe) | `T ⊆ H ∪ P(H) ∪ D`: eine Obertabelle, die nur durch einen `[[a.b]]`-Kopf (Array-Tabelle) entsteht (`a` ist dann ein Dict in `T`), liegt weder in `H` noch in `P(H)`. | `P` enthält die echten Präfixe der Pfade aus `H` **und** aus `A`. |
| 2 | 3.2 (B), 3.2 (A) | Endet die Datei ohne Zeilenumbruch: wird der Umbruch ergänzt und bleibt die **neue** Zeile mit Umbruch? Wird beim Anhängen einer Tabelle **immer** eine Leerzeile eingefügt, auch wenn die Datei schon mit Leerzeile endet? | Der fehlende Umbruch wird ergänzt, jede eingefügte Zeile endet mit dem herrschenden Zeilenende; eine Leerzeile vor dem neuen Kopf immer (außer bei leerer Datei). |
| 3 | 4.2 (`notes`) | Außer `comments_removed`, `pattern_remains`, `pattern_removed`, `state_dir_moves`, `scheme_also` nennt die Spec keine festen `kind`-Namen; „geänderte Zeilen (Anzahl)“ und „umgeschriebene Arrays“ haben keine. | Zusätzlich `tables_created` (Liste), `tenant_domain` (`domain`, `suffix`), `lock_entry_remains` (`server`). `lines_changed` und `arrays_rewritten` werden **nicht** ausgegeben (der Diff trägt die Arrays). Die Form von `comments_removed`: `{"kind", "lines": [{"line", "text"}]}`, nur Kommentar-Token, nicht die ganze Zeile. |
| 4 | 6.2, 10.3 | `reason` ist „fest“, aber die Liste ist unvollständig. Für Fälle ohne Namen: Schema/unbekannter Parameter, unbekannte Operation, Profil/Server nicht gefunden, kaputte `id`, Integritätsfehler einer Vorschlagsdatei, leere Operationsliste, nichts zu reparieren. | `bad_request`/`schema`, `not_allowed`/`unknown_op`, `not_found`/`profile` und `server`, `bad_request`/`id`, `bad_request`/`mac` (auch für: falsches JSON, `created_ts` in der Zukunft, `expires - created != 900`, fremde `policy_path_sha256`), `bad_request`/`empty_diff` (leere Liste), `bad_request`/`nothing_to_repair`, `new_key_required`, `write_failed`/`io_error`, `too_many`/`open_proposals`. `ManageStartError.reason`: Schlüsseldatei mit `st_nlink != 1` oder Symlink → `symlink`, `link` scheitert → `key_missing`. |
| 5 | 2.3 Nr. 3, 6.2 | `not_in_lock`: Nr. 3 sagt „Gleiches (not_found)“, 6.2 führt `not_in_lock` unter `bad_request`. | `bad_request`/`not_in_lock`; unbekannter Server oder Profil `not_found`. |
| 6 | 4.5, T-21 | 4.5 verlangt, dass stdin **und stdout** das steuernde Terminal sind (sonst Exit 3); T-21 beschreibt zugleich einen Lauf mit stdout/stderr „als Pipes“, der trotzdem funktionieren soll. | 4.5 gilt: stdout als Pipe → Exit 3. stderr ist frei. |
| 7 | 4.5 (R3-16) | „`st_rdev` von stdin gleich `st_rdev` von `/dev/tty`“ ist nie wahr (`/dev/tty` hat die Nummer 5,0, die Pty eine andere). | Geprüft wird: `/dev/tty` öffnet, `isatty(0)` und `isatty(1)`, `tcgetpgrp` von stdin, stdout und `/dev/tty` gleich der eigenen Prozessgruppe, `ttyname(0) == ttyname(1)`. Eine fremde Pty als stdin ist unter Linux damit durch `ENOTTY` bei `tcgetpgrp` ausgeschlossen; unter macOS ist das nicht vorgeführt. |
| 8 | 4.4 (Haken) | Wirkung einer **Ausnahme** in `H8` (vor A10): die Fehlertabelle kennt für A10 nur „Fremdschreiber → `aborted(stale)`“. | `OSError` in `H8` oder beim Lesen: Temp gelöscht, `policy_change_aborted` (Grund `stale`), Antwort `write_failed`/`read_failed`; geänderte Bytes oder anderer Inode: `stale`. `OSError` in `H10` → Antwort `ok`, `log: "pending"`. |
| 9 | 4.3, 4.4 | Was liefert `get_proposal`/`list_proposals`, wenn die Policy sich seit dem Vorschlag geändert hat? Der Diff ist „neu aus den Bytes“ zu berechnen, aber `base_sha256` passt nicht mehr. | `get_proposal` wirft `stale`; `list_proposals` lässt solche Vorschläge aus. `apply` meldet `stale` (A3) und lässt den Vorschlag offen. |
| 10 | 4.1 / 4.7 | `used_full`/`backups_full`: gelten sie für Vorschläge mit `unrated` ohne erweiternde Einträge? | Verengende Vorschläge **mit** `unrated` können verweigert werden (wie erweiternde); reine Verengungen und jedes Rückgängig nie. |
| 11 | 4.7 | Hinweise und `unrated` beim Rückgängig (die ganze Datei wird ersetzt). | Keine `comments_removed`-Hinweise, `unrated: false`; nur `state_dir_moves` kann auftreten. |
| 12 | 5 | `seq` nach `log_reset`: neue Zählung oder Fortsetzung? | Fortsetzung ab `last_valid_seq + 1` (das Dashboard merkt sich seine eigenen `seq`). Zusätzlich trägt die `policy_observed`-Zeile nach `--repair` das Feld `reset: true`. |
| 13 | 5 (`policy_observed`) | Felder der Zeilen `policy_observed`: nur `expected`, `last_new_sha256`, `first_run`, `log_missing` sind genannt. | Zusätzlich `sha256` (der beobachtete Hash); nur dieses Feld dient dem Vergleich beim nächsten Start. |
| 14 | 4.4 (Signale) | Wer installiert die Handler: in M2a gibt es nur die Bibliothek und das CLI, M2c bringt den Server. | `Manager.apply` setzt im Hauptthread selbst Handler für SIGINT/SIGTERM/SIGHUP, bis A13 fertig ist, und sendet das Signal danach erneut (Standardverhalten: der Prozess endet). Ein weiteres `apply` während dieser Zeit: `busy`. M2c ersetzt das durch die Handler des Servers. |
| 15 | 4.4 A0 | Reihenfolge der Fehler: `terminal_only` kommt vor der Kettenprüfung (A2). | So gebaut. |
| 16 | T-24 | „`mountinfo`-Auswertung gegen eine mitgelieferte Beispieldatei“: die Funktion ist nicht Teil von 10.3, der Tester kann sie nicht blind aufrufen. | Intern `manage._is_mountpoint(path, text)`; keine öffentliche Schnittstelle. |
| 17 | 2.2 Nr. 6 | Die Public Suffix List kann hier nicht heruntergeladen werden (kein Netz, keine Erlaubnis zum Herunterladen). | `src/mcpwarden_gate/public_suffixes.txt` ist ein von Hand geschriebener Auszug (277 Zeilen), nicht der amtliche Snapshot. Bei der nächsten Gelegenheit aus der amtlichen Liste ersetzen (die Tests lesen die Datei, die Liste „ist die Wahrheit“). |
| 18 | 10.1 | Nur die Punkte 1, 2, 6, 7, 9 sind vor M2a verlangt. | Punkte 3 bis 5 (`_server_sig`, Server-Felder, Gateway-Felder einstufen) sind **nicht** umgesetzt (M4/M5). Namen der neuen `kind`: `manage_confirm_changed`, `manage_escalate_after_changed`. |
| 19 | 4.6 | Meldungszeile „höchstens 200 Zeichen“: gilt das für die ganze Zeile oder nur den Inhalt? | Für die ganze Zeile (strenger). |
| 20 | 5 | `late`-Zeile: `kind` und `confirm` kommen aus der `intent`-Zeile; `via` ist `startup`. Für ein Rückgängig-Intent ist `kind` `undo`. | So gebaut. |
| 21 | 4.4 | `log_missing` beim gleichzeitigen Erststart zweier Dashboards: der Verlierer des Schlüsselrennens sieht den Schlüssel, aber (noch) kein Protokoll. | Wartet bis zu 2 s auf die erste Zeile des Gewinners (nur wenn der Schlüssel jünger als 5 s ist und sonst nichts im `manage_dir` liegt), schreibt sonst `log_missing`. |
| 22 | 3.4 C2 | Eine leere Operationsliste und `empty_diff` bei nicht leerer Liste können nicht unterschieden werden: bei geprüften Einzeloperationen ist der Diff nie leer. | Leere Liste → `bad_request`/`empty_diff`; ein leerer Diff trotz geprüfter Operationen (nur bei fehlerhaftem Editor) → `selfcheck_c2` bzw. `empty_diff`. |
| 23 | 4.1 gegen T-18, T-46 | `used_full` (200 Dateien in `used/`, alle unabgelaufen) verweigert erweiternde Vorschläge; T-18 und T-46 verlangen aber 250 bis 300 aufeinanderfolgende erweiternde Änderungen mit fester Uhr, die 4.1 nach 200 abwürde. | `used/` ist nur Aufräumbestand (eine fehlende Datei ist ebenfalls `not_found`). Über der Grenze fallen zuerst abgelaufene, dann die von `apply` verbrauchten Dateien (Modus 0400, dadurch markiert) weg; `used_full` kommt nur, wenn verworfene, unabgelaufene Dateien allein die Grenze füllen. |
| 24 | 4.4 / 5 | `apply.lock` und Start: Start-Routine (Abgleich, `policy_observed`, Aufräumen) bei gebrochener Kette. | Der Start schreibt dann nichts; `verify_log` zeigt den Bruch, jedes `apply` und `propose` scheitert mit `log_broken`. |

---

# Auflösung bei der Integration (Fassung 4.1, 02.12.2026, Rolle Fixer)

Zu jeder Frage aus dieser Liste (Builder, Nr. 1 bis 24) und aus `docs/m2a-test-fragen.md` (Tester, Nr. T1 bis T29 nach deren Gliederung A bis C) das Ergebnis. **Spec angepasst** = der Text steht jetzt in `docs/SPEC-manage.md` Fassung 4.1 (Änderungsliste am Anfang). **Annahme bestätigt** = Spec und Bau stimmen mit der Annahme überein, der Spec-Text nennt sie jetzt (wo nötig) oder sie ist ohnehin durch grüne Tests gedeckt. **Offen** = braucht eine Entscheidung der Person oder fehlt ein Test.

## Builder (Nr. 1 bis 24)

| # | Ergebnis | Wo / Begründung |
|---|---|---|
| 1 | Spec angepasst | 3.1: `P(H)` enthält auch die Präfixe der Pfade aus `A`. |
| 2 | Annahme bestätigt, Spec angepasst | 3.2 (B): Zeilenumbruch am Dateiende wird ergänzt, Leerzeile vor dem Kopf außer bei leerer Datei. |
| 3 | Spec angepasst | 4.2: Namen und Form der `notes` festgelegt (`tables_created`, `tenant_domain`, `lock_entry_remains`; `lines_changed`/`arrays_rewritten` entfallen). |
| 4 | Annahme bestätigt | Die gebauten `reason`-Werte sind die Liste; 6.2 und 10.3 nennen `display_locked`, `symlink`/`key_missing` für Schlüsseldateien. Vollständige Aufzählung bleibt im Code (`manage_types.py`); ein Test, der Spec und Code vergleicht, fehlt (offen, klein). |
| 5 | Spec angepasst | 2.3 Nr. 3: `not_in_lock` ist `bad_request` (6.2), unbekannt ist `not_found`. |
| 6 | Spec angepasst | 4.5 gilt (stdout als Pipe: Exit 3); T-21 stellt nur noch stderr als Pipe. |
| 7 | Spec angepasst | 4.5: Prüfung ohne `st_rdev`; auf macOS gemessen (`tcgetpgrp` auf fremder Pty: `ENOTTY`); Linux und `TIOCSTI` nicht belegt (im Text benannt). |
| 8 | Annahme bestätigt, Spec angepasst | 4.4: Ausnahme in `H8`, `H10`. |
| 9 | Spec angepasst | 4.3: `get_proposal` wirft `stale`, `list_proposals` lässt den Vorschlag aus. |
| 10 | Spec angepasst | 4.1/4.7: `used_full`/`backups_full` auch für `unrated`, nie für reine Verengungen und Rückgängig. |
| 11 | Spec angepasst | 4.7: keine `comments_removed`-Hinweise beim Rückgängig. |
| 12 | Spec angepasst | 5: `seq` setzt nach `log_reset` fort, `reset: true`. |
| 13 | Spec angepasst | 5: `policy_observed.sha256`. |
| 14 | Spec angepasst | 4.4: Signale in M2a durch `Manager.apply`. |
| 15 | Annahme bestätigt | A0: `terminal_only` vor der Kettenprüfung (A2); T-21 grün. |
| 16 | **Offen** | `_is_mountpoint(path, text)` ist intern; der `mountinfo`-Teil von T-24 hat keinen Test. Entscheidung: öffentlicher Name in 10.3 oder Test im Bau-Repo (in M2c nachholen). |
| 17 | **Offen für die Person** | `public_suffixes.txt` ist ein Handauszug (277 Zeilen). Die amtliche Liste braucht Netz und eine Freigabe zum Herunterladen. |
| 18 | Annahme bestätigt | 10.1 verlangt vor M2a nur die Punkte 1, 2, 6, 7, 9; 3 bis 5 kommen mit M4/M5. |
| 19 | Spec angepasst | 4.6: 200 Zeichen gelten für die ganze Zeile (strenger als der Test). |
| 20 | Spec angepasst | 5: `late`-Zeile (`via: "startup"`, `kind` aus `intent`, beim Rückgängig `undo`). |
| 21 | Spec angepasst, **ungetestet** | 5: der Verlierer des Schlüsselrennens wartet bis zu 2 s. Ein Test mit zwei gleichzeitigen Erststarts fehlt (gehört zu T-33 in M2c). |
| 22 | Annahme bestätigt | Leere Liste: `bad_request`/`empty_diff`; bei geprüften Operationen kommt ein leerer Diff nur bei fehlerhaftem Editor vor (`selfcheck_c2`). |
| 23 | Spec angepasst (Bau geändert) | 4.1: die Sonderregel „verbrauchte Dateien zuerst, Modus 0400“ ist gestrichen; T-46 stellt die Uhr vor. |
| 24 | Spec angepasst | 5: bei gebrochener Kette schreibt der Start nichts. |

## Tester (Gliederung A bis C, in Klammern die Nummer der Liste)

| Nr. | Ergebnis | Wo / Begründung |
|---|---|---|
| A1 (1) | Spec angepasst | siehe Builder 7. |
| A2 (2) | Spec angepasst | siehe Builder 6. |
| A3 (3) | Spec angepasst | T-46: die Uhr rückt je Änderung um 1000 s vor (4.1, wörtliche Lesart). |
| A4 (4) | Spec angepasst | T-46: Rückgängig nimmt nur die **letzte** Änderung zurück (4.7). |
| A5 (5) | Spec angepasst | siehe Builder 5; der Test akzeptiert beide Codes, der Bau liefert `bad_request`. |
| A6 (6) | Annahme bestätigt | unbekannter Parameter einer bekannten Operation (`bad_request`) kommt vor `not_enabled`. Nicht in der Spec nachgetragen (Kandidat für Fassung 5). |
| A7 (7) | Annahme bestätigt | Reihenfolge der Selbstprüfungen offen gelassen, T-8 deckt die Einzelauslösung. |
| A8 (8) | **Offen** | Kein öffentlicher Einhängepunkt für `mountinfo` und Lexer (`lexer=`). Entscheidung der Person: 10.3 um `lexer=` ergänzen oder die zwei Abnahmen streichen. |
| B9 (9) | Spec angepasst | 5: `prev`, `mac` als Hex-Strings. |
| B10 (10) | Spec angepasst | 4.1: MAC als Hex; `test_T13_mac_matches_the_spec_formula` ist grün. |
| B11 (11) | Spec angepasst | 5: `changes_truncated` = Anzahl der weggelassenen Einträge. |
| B12 (12) | Annahme bestätigt | `Policy.manage_confirm`, `Policy.manage_escalate_after`. |
| B13 (13) | Spec angepasst | 4.2: Namen der `notes`. |
| B14 (14) | Annahme bestätigt | 3.2 (B), siehe Builder 2. |
| B15 (15) | Annahme bestätigt | Zeilennummern wie 3.1. |
| B16 (16) | Spec angepasst | 10.3: `reason`-Werte der Schlüsseldatei (`symlink`, `key_missing`). |
| B17 (17) | Annahme bestätigt | `K1` und `link`-Fehler wie getestet. |
| C18 (18) | Annahme bestätigt | `propose` verhält sich bei `policy_read_only` wie `apply` A3. |
| C19 (19) | Annahme bestätigt, **Rest offen** | irgendeine `ManageError`; der Text der Rückfrage bei `manage-log --repair` steht nicht in der Spec (Kleinigkeit). |
| C20 (20) | Annahme bestätigt | Rückgängig-Vorschlag bei gebrochener Kette ist lesbar (4.7), `apply` verweigert. |
| C21 (21) | Spec angepasst | siehe Builder 14. |
| C22 (22) | Annahme bestätigt | siehe Builder 8. |
| C23 (23) | Annahme bestätigt | Grenzen: „über 200“ bei `used/`, „Erreichen von 300“ bei Sicherungen; die 40-MB-Grenze von `used/` ist **ungetestet**. |
| C24 (24) | Annahme bestätigt | fremder Vorschlag: `bad_request`/`mac` oder `not_found`. |
| C25 (25) | Annahme bestätigt | Meldung „seen in log“ bei jedem `apply` und `GET state`. |
| C26 (26) | Spec angepasst | siehe Builder 19. |
| C27 (27) | Spec angepasst | 2.2: `remove_egress`-Parameter 1 bis 10 000 Zeichen. |
| C28 (28) | Annahme bestätigt | Hinweis auf `--manage-dir` nur beim Arbeitsverzeichnis (und `/` im Container). |
| C29 (29) | Spec angepasst | 4.4: Alter nach Änderungszeit der Datei. |
| D | **Offen** | Nicht ausgeführt (kein Root, kein Windows): fremder Besitzer von Policy, Schlüssel, `manage_dir` (drei Tests übersprungen), Windows-Exit 2; `[M2b]`/`[M2c]`-Anteile erst mit den Stufen. |
