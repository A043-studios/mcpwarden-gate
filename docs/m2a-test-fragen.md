# M2a: Fragen des blinden Spec-Testers an die Spec (Fassung 4)

Geschrieben beim Verfassen der Tests T-4 bis T-47 (Stufe M2a) aus `docs/SPEC-manage.md` allein, ohne die Umsetzung zu lesen
(`AGENTS.md`, Rolle Spec-Tester). Gliederung je Eintrag: **Abschnitt**, **Frage / Befund**, **Annahme im Test**. Wo die Spec
einen Widerspruch enthält, ist der Test nach der wörtlichen Fassung geschrieben, die Annahme steht dabei; die Klärung gehört
nach `AGENTS.md` in die Spec, nicht in den Code.

## A. Widersprüche und nicht umsetzbare Stellen (vor dem Bau klären)

1. **4.5 (R3-16), T-21: Gerätegleichheit mit `/dev/tty`.** Verlangt ist `os.fstat(0).st_rdev == os.fstat(ttyfd).st_rdev`, wobei
   `ttyfd` von `/dev/tty` geöffnet wurde. Das ist **nie wahr**: ein Deskriptor auf `/dev/tty` meldet die Gerätenummer des
   Alias (macOS vorgeführt: `st_rdev` 2,0 und `os.ttyname(ttyfd) == "/dev/tty"`), stdin und stdout melden die der Pty (`/dev/ttys011`).
   Wörtlich umgesetzt endet `apply-change` immer mit Exit 3. **Annahme:** der Bau vergleicht mit dem *wirklichen* Gerät des
   steuernden Terminals (etwa über `ttyname` von stdin und die Prozessgruppe), nicht mit dem Alias. Die Tests prüfen nur die
   Exit-Codes (`y` angewendet, fremde Pty, abgefangenes stdout, kein Terminal). Die Spec-Formel ist zu korrigieren.
2. **4.5 gegen T-21: stdout als Pipe.** T-21 sagt „stdout und stderr des Prozesses, als Pipes, enthalten weder Diff noch Frage“,
   4.5 verlangt, dass stdin **und stdout** dasselbe Gerät wie das steuernde Terminal sind (sonst Exit 3). Beides zugleich geht
   nicht. **Annahme:** 4.5 gilt; die Tests lassen stdin und stdout auf der Pty und beobachten stderr als Pipe; „nur auf `/dev/tty`“
   ist damit nicht von „auf stdout“ unterscheidbar (die Eigenschaft prüft der Test über den Exit 3 bei abgefangenem stdout).
3. **T-46: `clock=` fest.** Bei fester Uhr sind nach 200 Änderungen 200 **unabgelaufene** Dateien in `used/`; 4.1 verweigert dann
   jeden erweiternden Vorschlag mit `used_full`. 250 erweiternde Änderungen sind so nicht möglich. **Annahme:** die Uhr schreitet
   je Änderung um 1000 s fort (`managekit.fill_widening`), damit ältere Einträge abgelaufen und löschbar sind.
4. **T-46 und 4.7: „jede einzeln zurücknehmen (Rückgängig nacheinander)“.** 4.7 sagt: „Rückgängig“ geht immer zum `base_sha256`
   der **letzten** Zeile, zweimal Rückgängig ist Redo. Eine Kette von 250 Rückgängig ist damit nicht möglich. **Annahme:** testbar
   ist nur das Rückgängig der **letzten** Änderung, ihre Sicherung bleibt bis zum Ende, und ein zweites Rückgängig stellt wieder her.
5. **2.3 Nr. 3 gegen 6.2: `not_in_lock`.** 2.3 nennt `not_found` (Grund `not_in_lock`), 6.2 führt `not_in_lock` unter `bad_request`.
   **Annahme:** der Test verlangt den Grund `not_in_lock` und akzeptiert beide Codes.
6. **T-4: `add_server` mit `command` im Body.** T-4 verlangt `bad_request`; 2.1 verlangt für jede Operation vor ihrer Stufe `not_allowed`
   (`not_enabled`). **Annahme:** der unbekannte Parameter einer bekannten Operation wird zuerst geprüft (2: „unbekannter Parameter
   → `bad_request`“), der Test verlangt `bad_request`.
7. **T-4: Reihenfolge der Selbstprüfungen.** Ein Test-Editor, der zusätzlich `manage_confirm` schreibt, fällt bei C1 **und** C2 (und
   C3 (ii)). Die Spec nennt keine Reihenfolge. **Annahme:** der Test akzeptiert `selfcheck_c1`, `_c2` oder `_c3` (T-8 prüft die
   Einzelauslösung mit Doubles, die genau eine Prüfung treffen).
8. **T-24 (M2a-Teil) und T-7 (manipulierter Lexer): kein öffentlicher Einhängepunkt.** 10.3 benennt keine Funktion für die
   `mountinfo`-Auswertung, keine Beispieldatei und keine Möglichkeit, den Lexer zu ersetzen (`editor=`/`model=` ersetzen Editor und
   Modell, nicht den Lexer). **Nicht getestet:** Einzeldatei-Mount, `mountinfo`-Beispieldatei, „manipulierter Lexer wird von der
   Gegenprobe abgelehnt“. Vorschlag: `manage_edit.edit` bekommt einen Parameter `lexer=` oder 10.3 nennt die Funktion.

## B. Formate, die der Test aus der Spec ableitet (bei Abweichung des Baus die Spec präzisieren)

9. **5: Kodierung von `prev`, `mac`, Genesis.** Die Spec sagt „SHA-256 der vorigen Zeile (kanonisch, einschließlich `mac`)“ und
   „HMAC-SHA256“, nicht ob hexadezimal. **Annahme:** Hex-Strings; `managekit.chain_check` (unabhängiger Prüfer) und
   `last_valid_line_sha256` (`sha256(canonical(letzte gültige Zeile))`) folgen dem. Die meisten Tests benutzen `verify_log()`; nur
   T-17 prüft zusätzlich mit dem eigenen Prüfer.
10. **4.1: MAC der Vorschlagsdatei.** Die Tests fälschen Dateien (T-13, T-38) mit `HMAC-SHA256(key, canonical({channel, v, id,
    created_ts, expires_ts, confirm, policy_path_sha256, base_sha256, new_sha256, ops, notes_sha256}))`, Hex. Die Kontrolle
    `test_T13_mac_matches_the_spec_formula` zeigt, ob diese Lesart stimmt, bevor die Fälschungstests etwas aussagen.
11. **5: `changes_truncated`.** Anzahl der weggelassenen oder Gesamtzahl? **Annahme:** der Test verlangt genau 100 Einträge in der
    Zeile, `changes_truncated > 0` und eine Zeile ≤ 64 KB.
12. **10.1 Punkt 2: Feldnamen.** Die Tests lesen `Policy.manage_confirm` und `Policy.manage_escalate_after`; die Spec nennt die
    Attributnamen nicht ausdrücklich.
13. **4.2: Aufbau von `notes`.** Fest ist nur `notes[i]["kind"]` (`scheme_also`, `comments_removed`, `pattern_removed`,
    `pattern_remains`, `state_dir_moves`). Der Kind-Name der „Mandantendomain“-Warnung steht nicht in der Spec: der Test verlangt für
    `meins.github.io` einen Eintrag mit `kind != "scheme_also"`. Der Aufbau von `comments_removed` ist offen: der Test sucht den
    Kommentartext im JSON-Dump der Hinweise.
14. **3.2 (B): Form der angehängten Tabelle.** Annahme: bei fehlendem Zeilenende `\n` ergänzen, eine Leerzeile, dann
    `[gateway]\negress_allow = ["b.example"]\n` (Zeilenende der Datei, am Ende ein Zeilenende).
15. **3.2, Zeilennummern.** Bei X1..X5 prüft der Test nur, dass die Zeile in den Zeilen des Arrays liegt; bei Punktschlüsseln,
    Inline-Tabellen und Köpfen die genaue Zeile des Tokens beziehungsweise des Kopfes (3.1 „Zeile des Tokens“).
16. **1.2 / T-43: `ManageStartError.reason`.** Die Liste in 10.3 hat keinen Wert für „Schlüssel: Modus“, „st_nlink“, „Symlink“,
    „Besitzer“ des Schlüssels. Der Test prüft dort nur die Ausnahme; `key_size` und `key_missing` sind in der Liste.
17. **T-43: `K1`.** Ein Haken `K1`, der den Schlüssel (anderer Start gewinnt) anlegt, ist kein „Link scheitert“ nach 1.2 (bei `EEXIST`
    liest der Verlierer den Schlüssel des Gewinners, T-33). Getestet: (a) `os.link` scheitert mit `EPERM`: Exit 2, kein Rückfall auf
    `rename`, keine Datei; (b) `K1` legt den Gewinner an: der Schlüssel des Gewinners bleibt unverändert.

## C. Verhalten, das die Spec nicht festlegt (der Test lässt beides zu oder prüft nur das Sichere)

18. **4.3 Schritt 2 und T-40.** T-40 nennt nur `apply` bei schreibgeschützter Policy. **Annahme:** `propose` verhält sich wie `apply` A3
    (`write_failed`, `policy_read_only`).
19. **T-31: `repair_log` ohne `--new-key`, wenn kein HMAC mehr gilt.** Fehlercode der Bibliothek nicht festgelegt (Test: irgendeine
    `ManageError`, nichts archiviert). **Frage der CLI:** der Text der Rückfrage steht nicht in der Spec; der Test-Harness antwortet
    beim Erscheinen von `[y/N]` oder nach einer Ruhephase der Pty.
20. **T-31: `undo()` bei gebrochener Kette.** 4.3 Schritt 6 nennt `propose`, A2 das `apply` des Rückgängig. Der Test macht das
    Rückgängig-Vorschlag vor dem Bruch und verlangt `log_broken` beim `apply`; das Anlegen eines Rückgängig-Vorschlags bei
    gebrochener Kette ist nicht getestet.
21. **T-32: Signale in M2a.** Wer installiert die Handler (4.4 A1 bis A13)? **Annahme:** `Manager.apply` im Hauptthread. Wie der
    Prozess nach A13 endet (Exit-Code, `KeyboardInterrupt`, erneutes Signal), ist nicht festgelegt: der Test prüft nur den vollständigen
    `apply` (Policy neu, `policy_changed`-Zeile, Kette gültig) und `busy` für das zweite `apply` in der Zwischenzeit.
22. **T-16: Fehlercode bei Ausnahme-Haken H1..H8.** Die Spec sagt „wirkt wie ein Fehler genau dieses Schritts“, die Tabelle nennt
    nur Zustände. Der Test prüft Zustände und verlangt irgendeine `ManageError`; H9 (`EBUSY`) `write_failed`, H10 `ok`/`pending`.
    H4 (A6): „offen oder nicht auffindbar“ – beides erlaubt.
23. **4.1: Grenzen bei Gleichheit.** „darüber“ (200 Dateien in `used/`) und „bei Erreichen“ (300 Sicherungen). **Annahme:** der Test
    füllt `used/` auf 210 (deutlich darüber) und verlangt `used_full`; bei 300 vorhandenen Sicherungen wird ein erweiternder Vorschlag
    verweigert, bei 299 plus einer Waise ebenfalls (A7). Die 40-MB-Grenze von `used/` ist nicht getestet.
24. **T-13: Vorschlag einer anderen Policy mit gleichen Bytes.** „ungültig“: der Test akzeptiert `bad_request` und `not_found`. Ebenso
    ein Vorschlag mit `created_ts` in der Zukunft, falscher Lebensdauer, rückwärts gestellter Uhr, unter anderer `id`.
25. **T-33: Meldung „seen in log“.** Die Spec nennt das Format nur für `via terminal`. **Annahme:** jede fremde erweiternde Zeile gibt
    eine Zeile mit `POLICY WIDENED`, `egress_allow +…` und `seen in log`; wann gelesen wird („bei jedem `GET state` und `apply`“):
    der Test löst es mit einem eigenen `apply` des Dashboards aus.
26. **T-22: Länge von 200 Zeichen.** Gilt für den Inhalt zwischen `): ` und `; new sha256` (ohne Präfix und Hash).
27. **2.2: Grammatik von `remove_egress`.** „jeden vorhandenen Eintrag“: der Test entfernt Einträge mit Bidi- und Steuerzeichen und
    solche über 253 Zeichen; Länge und Zeichen des Parameters werden dort nicht geprüft.
28. **T-19: ManageStartError bei `location`.** Der Hinweis auf `--manage-dir` steht in der Spec nur für den Fall des Arbeitsverzeichnisses
    (und für `/` im Container); der Test prüft ihn dort.
29. **Zeit.** Das Alter von Temp-Dateien und Sicherungswaisen wird mit `clock` gegen die echte Änderungszeit der Datei verglichen; die
    Tests setzen `clock` relativ zur Echtzeit (Beginn der Zeit = Testbeginn) und verlassen sich nicht auf die Uhrzeit.

## D. Bewusst nicht getestet (Grund)

- Fremder Besitzer von Policy, Schlüssel, `manage_dir` (T-15, T-19, T-43): nur als `root` mit `chown` herstellbar; die Tests sind
  dann `skipif`.
- Windows-Zeilen (Exit 2 unter Windows): nicht prüfbar.
- T-17 `[M2b]` (`evidence --verify-log`), „`kind` außerhalb der Positivliste“: in M2a erzeugt keine Operation einen solchen `kind`.
- T-19 `[M4]` (`approval = "inbox"` mit implizitem `state_dir`), T-11 `[M4]`/`[M5]`, T-13 Frontend-Teil `[M3]`, T-21 HTTP-Teile `[M2c]`.
- T-38 `Handoff` mit monotoner Uhr (`[M2c]`).
- T-21 Exit 7 über echte `selfcheck_c*`: im CLI-Prozess nicht auslösbar; getestet wird die Bindung `notes_mismatch` (Exit 7).
