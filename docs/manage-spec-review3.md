# Drittes Review der Spec `docs/SPEC-manage.md` (Fassung 3), nur die `[R3]`-Teile

Stand: 01.12.2026. Rolle: Reviewer des Multi-Agent-Protokolls (schreibgeschützt: weder Spec noch Code geändert, nur dieser Bericht). Gegenstand: Fassung 3 auf `origin/main` @ `6d51a0a`. Umfang bewusst klein (Auftrag): die mit `[R3]` markierten Teile, ihre Stimmigkeit untereinander und mit dem echten Code. Gelesen: die ganze Spec, `docs/manage-spec-review.md` und `docs/manage-spec-review2.md` (Kopf und Übersicht, soweit für die Abgrenzung nötig), `docs/PLAN-reichweite.md`, `AGENTS.md`. Nicht neu verhandelt: alles, was Review 1/2 behandelt und Abschnitt 15 richtig einordnet; Abschnitt 8 (M5).

Legende: **vorgeführt** = ich habe es ausgeführt (Skript im Scratchpad, nicht im Repo, Pfade am Ende); **am Code** = Datei und Stelle gelesen; **abgeleitet** = aus Spec-Text und Code geschlossen, nicht ausgeführt. Schweregrade wie beauftragt: *blockierend M2a*, *blockierend M2c*, *vor M5*, *Nit*.

## Verdikt

**Darf der Builder mit M2a starten? Nein, noch nicht.** Es gibt keinen Architekturfehler: die Textchirurgie, die drei Prüfungen, das zweiphasige Protokoll und die Absturztabelle tragen (Abschnitt „Was hält“). Aber sechs Stellen in M2a sind so definiert, dass ein Builder, der den Text wörtlich umsetzt, etwas Falsches baut oder der Spec-Tester etwas nicht blind schreiben kann (R3-1 bis R3-6). Alle sechs sind reiner Spec-Text, jede ist in wenigen Zeilen zu beheben. Danach: **ja**. Zusätzlich gibt es acht Befunde, die erst M2c blockieren (HTTP, Login, Docker), und vier kleinere Stellen. **Vor M5** habe ich keine neuen Befunde (Abschnitt 8 war nicht Gegenstand).

Wichtigster Einzelbefund außerhalb von M2a: **Das Fehlversuch-Limit des Logins (1.1 Punkt 7c) bringt den Login-DoS zurück, den es beseitigen soll** (R3-7, simuliert: bei 100 Fehlversuchen/s kommt die Person in 1 % der Fälle durch). Wichtigster überhaupt: **Die in Abschnitt 0, 5, 10.1 Punkt 10, 14 und T-41 als offene Vorbedingung geführte macOS-Sandbox-Lücke ist in `main` schon behoben** (R3-15), die Spec beschreibt einen Stand, den es seit 5 Sekunden vor ihrem eigenen Merge nicht mehr gibt.

| ID | Schwere | Status | Kurz |
|---|---|---|---|
| R3-1 | blockierend M2a | vorgeführt | C2/`E` ist wörtlich nicht berechenbar: `Change.path` ist ein String, `E` nennt Tupel; Namen wie `sk-…`/`ghp_…` werden im Pfad zu `***`; `compare` und `Policy.from_bytes` haben andere Signaturen |
| R3-2 | blockierend M2a | am Spec-Text | T-16: Haken-Nummern um eins verschoben (`H5`, `H7`): der Test erzeugt die behauptete Waise nicht |
| R3-3 | blockierend M2a | am Spec-Text | Protokoll-Semantik offen: Rückgängig („letzte Zeile“), `policy_observed` nicht idempotent, `late`-Zeilen ohne `confirm`, `log_missing` ohne `Z` |
| R3-4 | blockierend M2a | am Spec-Text | 4.6: „ungültige Kette: `Z = ∞`, verengende Vorschläge bleiben möglich“ widerspricht A2/5 (`apply` wird dann verweigert) |
| R3-5 | blockierend M2a | am Spec-Text | Keine Bibliotheksschnittstelle, kein Haken-Mechanismus: T-4..T-20, T-32..T-40 sind für den blinden Spec-Tester nicht schreibbar |
| R3-6 | blockierend M2a (T-8, T-21, T-34); M2c (T-29, T-30, T-33) | am Spec-Text | Tests, die ihre Eigenschaft nicht prüfen: T-8 löst C1 nie allein aus, T-21 „aus dem Gedruckten“ unbeobachtbar u. a. |
| R3-7 | blockierend M2c | simuliert | Login-Limit 1/s global = Login-DoS für jeden Prozess mit Portzugriff |
| R3-8 | blockierend M2c | vorgeführt | SIGHUP: 1.1 Punkt 6 („Server läuft weiter“) widerspricht 4.4 (Signal beendet) und dem Kernel (ohne Handler stirbt der Prozess); nach Terminalverlust fehlt die Meldung außerhalb des Browsers |
| R3-9 | blockierend M2c | am Code | Rotation/Fristen gelten nicht für offene Event-Streams (`_stream` prüft den Token nie wieder), `MAX_STREAMS = 8` |
| R3-10 | blockierend M2c | abgeleitet | Docker: `docker logs`-Leser lösen den Login vor der Person ein (Tabelle in 0 falsch), `docker exec -it` kann nicht anmelden |
| R3-11 | blockierend M2c | am Code | Docker-Start: Arbeitsverzeichnis `/` macht die Lageprüfung 1.2 unerfüllbar; benannter Volume gehört root; rw-Policy-Ordner schließt Lock und Log ein |
| R3-12 | blockierend M2c | am Spec-Text | Der angezeigte Terminal-Befehl kann nicht laufen (kein `--policy`/`--manage-dir`), „keine Pfade in Antworten“ schließt es aus; flock-lose Mounts brechen die Kette |
| R3-13 | blockierend M2c | am Spec-Text | 4.5/T-33: „nicht von ihm selbst stammt“ ist aus dem Zeilenformat nicht berechenbar |
| R3-14 | blockierend M2c | abgeleitet | `backups_full` blockiert Rückgängig und jede Verengung; ein Token-Besitzer füllt 300 Sicherungen in rund 2,5 Minuten |
| R3-15 | Nit (vor M2a-Abnahme erledigen) | vorgeführt | Sandbox-Fix steht in `main`; Abschnitte 0, 5, 10.1, 14, T-41, 15.5 beschreiben ihn als offen |
| R3-16 | Nit | vorgeführt | `apply-change`: `isatty(0/1)` gleicht nicht `/dev/tty`; Diff geht nach stdout, Frage nach `/dev/tty`; `TIOCSTI` beantwortet sie |
| R3-17 | Nit | am Code | `remove_server weather` löscht am Repo-`gateway.toml` die Abschnittsüberschrift der Profile; `unrated` erzwingt dann unter Eskalation das Terminal |
| R3-18 | Nit | gemischt | Kleinigkeiten (Sammelposten, 14 Punkte) |

---

## A. Blockierend M2a

### R3-1 (blockierend M2a, vorgeführt): C2/`E` ist wörtlich nicht berechenbar

**Beleg.** 3.4 C2: `{(c.kind, c.path, c.severity) for c in policydiff.compare(alt, neu)}` gleich `E(alt_roh, ops)`; 3.5: „Pfade wie `policydiff`: `("gateway","egress_allow")` usw.“ (Tupel). Code: `Change.path: str` („visible dotted path“, `policydiff.py` `Change`), gebaut in `_Collector.add` als `".".join(_v(x, 80) for x in parts)`; `_v` ist `visible(protect_free(str(x)), limit)`. Das Tupel steht nur in `Change.section`/`key`. `compare(old: Side, new: Side)` nimmt `Side`-Objekte (Datei-Lader `load_side`), und `Policy.from_bytes(path, data)` hat zwei Argumente (Spec 3.4 C4: `Policy.from_bytes(neu)`).

Vorgeführt (`e2.py`): `remove_server s` auf einer Test-Policy ergibt drei `Change`: zweimal `('profile_tool_removed', 'profiles.PROF.allow', 'narrowing')` (je Element eine, mit `old = 's.a'`/`'s.b'`) und `('server_removed', 'servers.s', 'narrowing')`. Ein nach 2.2 gültiger Profilname `sk-A1b2C3d4…` (59 Zeichen) und `ghp_x1x1…` (64 Zeichen) liefert den Pfad `profiles.***.allow`: `protect_free` maskiert ihn.

**Fehlerfälle.** (a) Wer `E` wie in 3.5 als Tupel baut, bekommt für **jede** Operation `selfcheck_c2`. (b) Bei maskierten Namen sind zwei verschiedene Profile im Pfad nicht unterscheidbar, der Dialog zeigt `***` statt des Namens, und `display_sha256` bindet diese maskierte Darstellung (4.2 verspricht „keine Maskierung für Namen“). 10.1 Punkt 9 nennt nur „Werte“, nicht die Pfadbildung in `_Collector.add`. (c) 3.5 sagt selbst: „stimmt eine Zeile nicht mit dem Programm überein, ist diese Spec zu korrigieren, nicht `E` zu raten“; genau das ist hier der Fall (Pfadtyp, Maskierung, Signaturen).

**Korrektur.** In 3.4/3.5 festlegen: `E` ist eine Menge von `(kind, path, severity)` mit `path` = Punkt-String aus den Rohteilen **ohne** Maskierung (nicht kürzend, nicht maskierend: 10.1 Punkt 9 ausdrücklich auch auf `_Collector.add` erweitern, damit `compare` einen Modus „manage“ bekommt); Signaturen nennen (`compare(Side, Side)`, `Side` aus Bytes bauen, `Policy.from_bytes(path, data)`). Die Mengen-Eigenschaft („zehn Einträge = ein Element“) stimmt: `compare` liefert je Element ein `Change`, die Menge fällt sie zusammen. Merken sollte die Spec dabei, dass C2 damit **keinen Wert** prüft (nur `kind/path/severity`); ein Editor, der `b.example` statt `a.example` schreibt, besteht C2 und fällt nur bei C1 (siehe R3-6).

### R3-2 (blockierend M2a, am Spec-Text): T-16 verwendet die Haken um eins verschoben

**Beleg.** 4.4: „zehn Haken, je einer **vor** jedem der Schritte A3 bis A12“, Tabelle `H1|A3, H2|A4, H3|A5, H4|A6, H5|A7, H6|A8, H7|A9, H8|A10, H9|A11, H10|A12`. T-16: „nach Absturz bei `H7`/`H8`: Temp-Datei bleibt liegen … nach `H5`: Sicherungswaise wird nach 1 Stunde gelöscht“.

**Fehlerfall.** Die Temp-Datei entsteht in **A9**; bei einem Absturz in `H7` (vor A9) gibt es keine. Die Sicherung entsteht in **A7**; bei einem Absturz in `H5` (vor A7) gibt es keine Sicherungswaise. Der Spec-Tester schreibt blind genau das: der Test findet nichts zum Aufräumen (grün ohne Aussage) oder rot gegen eine richtige Umsetzung. Richtig: Waise `H6` (nach A7, vor A8), Temp-Datei `H8`/`H9`. T-15 (`H8` = Fremdänderung vor A10) und T-32 (`H8`) sind richtig. Die Zeilen der Absturztabelle ordnen sich so: nach A6 = `H5`, nach A7 = `H6`, nach A8 = `H7`, nach A9/A10 = `H8`/`H9`, vor A12 = `H10`; „nach A12“ hat keinen Haken (kein Zustand zu prüfen).

**Korrektur.** T-16 auf `H6` und `H8`/`H9` ändern und die Zuordnung Haken ↔ Zeile der Absturztabelle als kleine Tabelle in 4.4 aufnehmen (die Spec verlangt für jede Tabellenzeile einen Test, T-16).

### R3-3 (blockierend M2a, am Spec-Text): Protokoll-Semantik, die M2a festlegen muss

(a) **Rückgängig.** 4.7: Quelle ist „die Sicherung, die zur letzten gültigen Protokollzeile `policy_changed` gehört“, aber die Bedingung lautet „**Die letzte Zeile** ist `policy_changed`“. Die Eskalationszählung überspringt andere Ereignisarten ausdrücklich (4.6), das Rückgängig nicht. Fehlerfall: nach einem erfolgreichen `apply` scheitert ein weiteres (`EBUSY`, `stale`): die letzten Zeilen sind `policy_change_intent` und `policy_change_aborted`; ebenso nach `log_repaired`. Das Rückgängig der erfolgreichen Änderung wäre `nothing_to_undo`. Korrektur: „die letzte `policy_changed`-Zeile, alle anderen Ereignisse werden übersprungen“, T-18 um den Fall ergänzen.

(b) **`policy_observed` beim Start** (5) vergleicht mit dem `new_sha256` der letzten `policy_changed`-Zeile. Nach **einer** Handänderung der Policy schreibt damit **jeder** weitere Start (und jedes zweite Dashboard) eine neue Zeile `policy_observed{expected: false}`, bis die nächste Änderung über die Seite kommt; das Protokoll wächst ohne Grenze, und `expected: false` verliert seine Aussage. Korrektur: gegen den **zuletzt bekannten** Hash (`policy_changed` oder `policy_observed`) vergleichen.

(c) **`late`-Zeilen** (`via: "startup"`, Absturztabelle, Abgleich): welche Werte `confirm`, `widening`, `changes`, `kind` sie tragen, steht nirgends; `Z` liest `confirm` und `changes`. Ein falscher Wert verändert die Eskalation. Korrektur: aus der zugehörigen `intent`-Zeile übernehmen (sie trägt `new_sha256`, `backup`; `changes`/`confirm` müssen dort mit hinein).

(d) **`log_missing`** (Schlüssel da, Protokoll gelöscht): `Z` liest keine Zeilen und ist 0; bei `log_reset` ist es `∞`. Wer das Protokoll löscht, setzt den Eskalationszähler also zurück. Der Angreifer braucht Schreibrecht im `manage_dir` (dann kann er die Policy ohnehin selbst ändern), aber die Regel ist inkonsistent mit „fail-closed“. Korrektur: `log_missing` wie `log_reset` behandeln (`Z = ∞` bei `N > 0`).

### R3-4 (blockierend M2a, am Spec-Text): „ungültige Kette → `Z = ∞`, verengende Vorschläge bleiben per Klick möglich“

**Beleg.** 4.6 letzter Aufzählungspunkt: „**Ungültige Kette** oder ein `log_reset` … `Z = ∞` …; verengende Vorschläge bleiben per Klick möglich, damit die Person zurücknehmen kann.“ 4.4 A2 und 5 Punkt 2: bei gebrochener Kette wird **jedes** `apply` über HTTP verweigert (`write_failed`, `log_broken`), das CLI läuft durch dasselbe A2.

**Fehlerfall.** Bei gebrochener Kette ist `Z` bedeutungslos (nichts wird angewendet), und der Satz verspricht ein Zurücknehmen, das A2 verbietet. T-34 verlangt „auch bei `Z = ∞`“ und kann das nur für den `log_reset`-Fall prüfen; ein Tester, der `Z = ∞` über eine gebrochene Kette herstellt, erwartet eine Anwendung und bekommt `log_broken`. **Korrektur:** `Z = ∞` nur nach `log_reset` (und nach R3-3 d `log_missing`); bei gebrochener Kette steht „kein `apply`, auch kein verengendes, bis `manage-log --repair`“ (ehrlich als Kosten: ein Dateischreiber, der eine Zeile anhängt, friert die Seite ein; Notaus bleibt `chmod 444` und Handedit).

### R3-5 (blockierend M2a, am Spec-Text): keine Schnittstelle für den blinden Spec-Tester

**Beleg.** `AGENTS.md`: Spec-Tester liest „nur Spec + öffentliche CLI/API-Signaturen“. M2a hat **keinen HTTP-Weg**; die einzigen öffentlichen Einstiege sind die Bibliothek und die CLI `apply-change`/`manage-log` (kein `propose`-Unterbefehl). Die Spec nennt `propose(base_sha256, ops)` und sonst nur „Funktion“; die Module in 10.2 sind „nicht bindend“; die Haken `H1..H10` sind „in Tests ersetzt“, ohne zu sagen, **wie**. T-8 braucht „absichtlich falsche Editoren“ (Einhängepunkt?), T-9 „einen vom Test geschriebenen Referenzprüfer“, T-15/16/32/36 die Haken, T-33 einen Haken im Schlüssel-Start, T-38 eine feste Uhr.

**Fehlerfall.** Ohne feste Schnittstelle sind T-4 bis T-20 und T-32 bis T-40 (der Großteil der Abnahme von M2a) nur mit Blick in die Umsetzung schreibbar: der Verstoß gegen die Rollentrennung, die die Abnahme tragen soll.

**Korrektur.** Ein kurzer Abschnitt „10.3 Öffentliche Schnittstelle von M2a“: Funktionsnamen und Signaturen (`resolve_manage_dir`, `propose`, `apply`, `undo`, `escalation_state`, `verify_log`, `repair_log`), Rückgabe-/Fehlertypen mit den Codes aus 6.2, Einhängepunkte für Haken (z. B. ein Modul-Wörterbuch `HOOKS: dict[str, Callable]`, Name `H1..H10`), Uhr (Parameter `clock`), Editor (Parameter `editor`). Alternativ: die Spec legt fest, dass der Builder diese Signaturen **als ersten Commit ohne Logik** liefert und der Tester erst danach beginnt (das deckt `AGENTS.md`).

### R3-6 (Abnahme): Tests, die ihre Eigenschaft nicht prüfen

*blockierend M2a:*
- **T-8** (drei Selbstprüfungen **einzeln**, M-10): (E1) richtige Operation plus geänderter Kommentar → C3; (E2) richtige Daten, geänderte Bytes außerhalb → C3; (E3) falsche Präfixregel in Editor **und** Modell → C2. **C1 wird nie allein ausgelöst, C3 doppelt.** Beispiel für den fehlenden vierten Editor: schreibt `b.example` statt `a.example` (richtige Form, richtige Stelle): C1 lehnt ab, C2 nicht (gleiche `kind/path/severity`, siehe R3-1), C3 nicht. Der Satz „jede der drei Prüfungen wird einzeln mit einem absichtlich falschen Editor ausgelöst“ (3.4) ist damit nicht erfüllt. Korrektur: E0 (falscher Wert) → nur C1; E2 durch einen Editor ersetzen, der Bytes **innerhalb** erlaubter Bereiche außerhalb der erwarteten Form schreibt (C3 ii/iii/iv einzeln).
- **T-21**: „berechnet `display_sha256` aus dem Gedruckten“ ist nicht beobachtbar: das CLI hat keine Anfrage, es vergleicht sein eigenes Ergebnis mit seiner eigenen Neuberechnung (A4): tautologisch. Entweder streichen (die Eigenschaft ist „Diff und Hinweise werden neu berechnet und gedruckt“) oder ein Test, der die gedruckten Bytes mit `visible()` der Neuberechnung vergleicht.
- **T-34** „auch bei `Z = ∞`“: siehe R3-4.

*blockierend M2c:*
- **T-29**: „100 falsche Codes in Folge … der gültige Code ist danach noch einlösbar“ ist sequenziell und prüft nicht, was R2-2 meinte („kein Login-DoS“): ein **gleichzeitiger** Angreifer gegen eine **einmalige** Einlösung der Person (R3-7).
- **T-30**: „Schließen des Pty-Masters → Server läuft weiter“ scheitert gegen 4.4 (R3-8).
- **T-33**: „A meldet eine erweiternde Zeile von B als ‚seen in log‘“ widerspricht 4.5 („`via: "terminal"`“) und ist aus dem Zeilenformat nicht berechenbar (R3-13).

*Nit:* kein Test für die Dateiprüfungen von `manage.key` (1.2 Punkt 4: Modus, `st_nlink`, Symlink, Besitzer; T-19 deckt nur das Verzeichnis, T-33 nur die Größe), keiner für `apply-change --list`, keiner für `manage-log --verify` bei abgerissener Schlusszeile (Exit?).

---

## B. Blockierend M2c

### R3-7 (blockierend M2c, simuliert): das Fehlversuch-Limit ist ein Login-DoS

**Beleg.** 1.1 Punkt 7c: Fehlversuche verwerfen den Code nicht, werden „begrenzt (global höchstens 1 Versuch je Sekunde, weitere → 429)“; „ein lokaler Prozess, der Fehlversuche schickt, kann so den Login der Person nicht mehr verbrauchen (kein Login-DoS)“. Die Seite löst den Code **genau einmal** ein und streicht ihn sofort aus der Adresse (`ui/frontend/src/lib/api.ts` `takeCredential`; `hooks/use-dashboard.ts` Zeilen 96/111: bei `false` ein endgültiger Fehlerzustand `badCode`, kein Wiederholen).

**Fehlerfall.** Das Limit kann nicht zwischen Fehlversuch und Person unterscheiden (das weiß erst der Vergleich). Ein Prozess mit Portzugriff, aber ohne Terminal, schickt Müll mit mehr als 1/s; die einmalige Anfrage der Person trifft ein belegtes Fenster und bekommt 429; die Seite zeigt „falscher Code“. Der Code ist zwar noch gültig, aber nicht mehr erreichbar (die Adresse ist leer, die Person muss neu Enter drücken, und der Angreifer macht es wieder). Simuliert (`ratelimit.py`, Person: eine Anfrage zu zufälligem Zeitpunkt):

| Angreifer | Person kommt durch (Fenster zählt nur erlaubte Versuche) | (Fenster startet bei jedem Versuch neu) |
|---|---|---|
| 1/s | 49 % | 36 % |
| 10/s | 10 % | 0 % |
| 100/s | 1 % | 0 % |

**Korrektur.** Kein Limit auf dem Vergleich: der Code hat 128 Bit, Raten ist bei jeder Rate aussichtslos. Fehlversuche **zählen und anzeigen** (der Zähler in 7c bleibt), aber nicht mit 429 beantworten; Schutz vor Ressourcenverbrauch liefern ohnehin `MAX_CONNECTIONS = 64` und `READ_TIMEOUT`. T-29 um den Fall „Flut von Fehlversuchen **während** die Person einlöst“ ergänzen.

### R3-8 (blockierend M2c, vorgeführt): SIGHUP und Terminalverlust

**Beleg.** 1.1 Punkt 6: bei `EIO`/Dateiende („Terminal geschlossen, SIGHUP“) beenden **nur das Lauschen**; der Server läuft weiter und „endet mit [der Sitzung]“. 4.4 „Signale“: Handler für SIGINT/SIGTERM/**SIGHUP** setzen ein Flag, **das Beenden folgt**. T-30: „Schließen des Pty-Masters … der HTTP-Server läuft mit der bestehenden Sitzung weiter“. Code: `ui/src/mcpwarden_ui/__main__.py` installiert nur SIGINT/SIGTERM.

Vorgeführt (`hup.py`, pty, Master schließen): ohne Handler stirbt der Prozess (kein Marker geschrieben); mit `SIG_IGN` läuft er weiter und der Leser-Thread bekommt Dateiende. Der Hintergrund-Test aus 1.1 (`tcgetpgrp != getpgrp`) funktioniert wie beschrieben (`bg.py`: Hintergrundjob `False`, Vordergrund `True`).

**Fehlerfall.** (a) Zwei Abschnitte verlangen Gegensätzliches (Weiterlaufen gegen Beenden); der Kernel erzwingt das Beenden, solange SIGHUP nicht ignoriert wird, und T-30 ist so nicht erfüllbar. (b) Wird SIGHUP ignoriert, damit der Server weiterläuft, hat er kein Terminal mehr: die Meldung „POLICY WIDENED“ (4.6, „immer an“) geht ins Leere (Schreiben auf eine tote Pty gibt `EIO`; A13 ist als Schritt nach dem Ersetzen nicht gegen eine Ausnahme geschützt), und erweiternde Klicks bleiben bis zu 8 Stunden möglich, **ohne** dass irgendjemand es sieht: genau das Gegengewicht (e) der Entscheidung fällt weg. **Korrektur:** SIGHUP/Terminalverlust beendet den Server (nach einem laufenden `apply`, wie 4.4); 1.1 Punkt 6 entsprechend ändern, T-30 auf „Server endet“ und die Prüfung „Schreibfehler der Meldung ist nie ein `apply`-Fehler“. Nebenpunkt: `bg` nach Strg-Z lässt den Lese-Thread SIGTTIN bekommen und hält den ganzen Prozess an (nur SIGTSTP ist als „nicht behandelt“ genannt).

### R3-9 (blockierend M2c, am Code): offene Event-Streams überleben Rotation und Fristen

**Beleg.** `server.py` `_stream`: der Token wird nur beim Öffnen geprüft (Zeile ~449 bis 458), die Schleife (`while not hub.closed`) prüft nie wieder; `acquire_stream` hält einen von `MAX_STREAMS = 8` Plätzen bis zum Ende der Verbindung. 1.1 Punkt 7 spricht nur von Anfragen („ohne Anfrage an einen `/api/`-Endpunkt“).

**Fehlerfall.** Nach Rotation (7a) oder Ablauf (7d) liefert ein alter Stream weiter Updates, die Person merkt den Abbruch nicht am Stream; ein früherer Login hält seinen Platz bis zum Tab-Schließen, nach acht Logins (oder einem Angreifer, der Logins im Wechsel einlöst) bekommt die neue Sitzung `503 too_many_streams`. Der Leerlauf-Zähler kennt einen offenen Stream nicht (zählt er als Aktivität oder nicht?). **Korrektur:** Stream gehört zu einem Token; bei Rotation/Ablauf schließt der Server ihn; festlegen, ob offene Streams die Leerlauffrist verlängern (empfohlen: nein, Heartbeats nicht).

### R3-10 (blockierend M2c, abgeleitet): Docker, Zugang

**Beleg.** Abschnitt 0, Zeile 3 führt den „`docker logs`-Leser“ als geschützt („Kein Token in … Container-Logs; Zugang nur über einen Einmalcode, der erst auf Tastendruck entsteht“). 1.1 „Kosten“ und 9 sagen selbst: bei `tty: true` steht die Ausgabe von `/dev/tty` **im Container-Log**, „der Einmalcode steht dort … nach 30 s und nach der ersten Einlösung wertlos“. 9: „zum Anmelden `docker attach` (oder `docker exec -it`)“.

**Fehlerfälle.** (a) Wer `docker logs --follow` lesen darf, braucht **weder** Eingabe **noch** Terminalzugriff: sobald die Person Enter drückt, steht der Code im Log, der Leser löst ihn in Millisekunden ein, die Person (Kopieren, Einfügen: Sekunden) verliert das Rennen. „Nach der ersten Einlösung wertlos“ hilft gerade dem Angreifer. Der `docker logs`-Leser gehört in die Zeile 4 der Tabelle (Lesezugriff), nicht in Zeile 3. (b) `docker exec -it` startet einen **neuen** Prozess mit **neuer** Pty; das Enter dort erreicht den Login-Thread von PID 1 nicht (dessen `/dev/tty` ist die Konsole des Containers). Anmelden geht nur mit `docker attach`; `exec` taugt für `apply-change`. **Korrektur:** Tabelle in 0 und 1.1 „Kosten“ berichtigen; in `docker-compose.manage.yml` `logging: driver: none` (dann ist `docker logs` unbrauchbar) als Empfehlung und als Test `[M2c]` aufnehmen; „oder `docker exec -it`“ streichen. (Nicht vorgeführt: kein Docker im Prüfumfeld; das Verhalten von Docker mit `tty: true` und `docker logs` ist bekannt, die Folgerung ist abgeleitet.)

### R3-11 (blockierend M2c, am Code): Docker, Start und Einbindungen

**Beleg und Fehlerfälle.**
(a) **Arbeitsverzeichnis.** 1.2 Punkt 2: `manage_dir` darf weder in noch über „dem Arbeitsverzeichnis des Dashboards“ liegen (Gleichheit eingeschlossen). `Dockerfile.ui` hat in der Endstufe kein `WORKDIR` (nur `WORKDIR /build` in der Bau-Stufe), das Arbeitsverzeichnis des Containers ist `/`: **jeder** Pfad liegt „in“ `/`, der Start scheitert für jedes `manage_dir`. Die Spec zählt als Heilmittel nur „anderes Arbeitsverzeichnis wählen“; im Compose-Entwurf (9) steht kein `working_dir`. Korrektur: in 9 `working_dir: /tmp` (tmpfs) vorschreiben, T-24 ergänzen („Start im Image ohne `working_dir` scheitert mit klarer Meldung; mit `working_dir` startet er“).
(b) **Besitzer und Modus des Volumes.** 1.2 Punkt 1 verlangt Besitzer = Benutzer, Modus genau `0700`. Ein benannter Volume auf einen Pfad, den das Image nicht kennt, gehört root (0755): Start scheitert. Das Image muss `mkdir -m 0700 /manage && chown 1000:1000 /manage` tun (Docker kopiert beim ersten Einbinden Besitzer und Modus des Image-Verzeichnisses). `Dockerfile.ui` tut das nur für `/data`. 9 nennt keine Dockerfile-Änderung; sie gehört in die Lieferung von M2c.
(c) **rw-Policy-Ordner.** `audit_log` und `lockfile` stehen in der Standardpolicy **neben** `gateway.toml` (Repo-`gateway.toml`: `audit_log = "audit.jsonl"`, `lockfile = "mcp.lock.json"`). Der beschreibbare Ordner macht auch den Lock (die gepinnten Tool-Definitionen und Startbefehle) und das Audit-Log für den Container beschreibbar; 9 sagt „das Audit-Log `:ro`“, ohne dass das bei dieser Anordnung geht. Korrektur: Lock und Log als einzelne `:ro`-Mounts über den rw-Ordner legen (Docker erlaubt das) oder die Policy in einen eigenen Unterordner; in den Docker-Abschnitt aufnehmen.

### R3-12 (blockierend M2c, am Spec-Text): angezeigter Befehl, Ketten ohne Sperre

(a) 4.3 Schritt 8 (und 7): bei `terminal` kommt `command: "mcpwarden-gate apply-change <id>"` **ohne** `--policy`/`--manage-dir`, und derselbe Schritt sagt: „in keiner Antwort einen Code, **Pfad** oder Schlüssel“. 4.5: `--policy` hat den Standard `gateway.toml` im Arbeitsverzeichnis des CLI, `manage_dir` wird „wie das Dashboard“ aus der Policy aufgelöst. Im Container (`--manage-dir /manage`, Policy unter `/data/…`) führt der angezeigte Befehl zu Exit 2 (Vorschlag unbekannt): das CLI sieht ein anderes `manage_dir`. Korrektur: den Befehl nur mit den Argumenten anzeigen, die der Start kennt (`--manage-dir`/`--policy` nur wenn nicht Standard, als `visible()`-gesäuberter Text, nicht als Pfad-Offenbarung für den Token-Besitzer, der sie ohnehin sieht), und für Docker den Rahmen `docker exec -it <container> …` in 9.
(b) `flock` ist zwischen Host und Container nicht verlässlich (4.4, „nicht lösbar“). Folge, die dort nicht steht: zwei Schreiber ohne Sperre hängen gleichzeitig Zeilen an, beide mit `prev` der **vorigen** Zeile, die Kette ist **dauerhaft** gebrochen (`log_broken`, bis `--repair`), nicht nur „ein Fremdschreiber im Fenster A10/A11 geht verloren“. Das ist die empfohlene Docker-Anordnung (Dashboard im Container, `apply-change` auf dem Host). In `docs/manage-limits.md` aufnehmen und für diesen Fall `manage_dir` im Container-only-Betrieb vorschreiben.

### R3-13 (blockierend M2c, am Spec-Text): „nicht von ihm selbst“ ist nicht berechenbar

**Beleg.** 4.5: das Dashboard meldet „**jede** erweiternde `policy_changed`-Zeile, die nicht von ihm selbst stammt (`via: "terminal"`)“. T-33: „Dashboard A meldet eine erweiternde Zeile von **B** als ‚seen in log‘“ (B ist ein Dashboard, `via: "ui"`). Das Zeilenformat (5) hat kein Feld, das den Schreiber nennt.

**Fehlerfall.** Nach der Klammer meldet A nur `terminal`-Zeilen, nach T-33 auch fremde `ui`-Zeilen; beides lässt sich aus `via` allein nicht entscheiden. **Korrektur:** das Dashboard merkt sich im Speicher die `seq`-Nummern, die es selbst geschrieben hat; alle anderen neuen Zeilen mit `widening` meldet es (beim Start: alles bisherige als gesehen). Dann gilt T-33 und der Klammerzusatz entfällt.

### R3-14 (blockierend M2c, abgeleitet): `backups_full` sperrt das Rückgängig

**Beleg.** 4.7: letzte 50 plus jede Sicherung, auf die eine `widening: true`-Zeile zeigt, 30 Tage; harte Obergrenze 300 Dateien/64 MB; bei Erreichen verweigert `apply` (`backups_full`). A7 schreibt die Sicherung **vor jedem** `apply`, auch vor Rückgängig und vor Verengungen. 6.1: `apply` 2/s.

**Fehlerfall.** Ein Token-Besitzer (Standard `manage_escalate_after = 0`) wendet 250 erweiternde Änderungen mit verschiedenen Domains an (`add_egress d1` … `d250`, ~2 Minuten bei 2/s): 250 Sicherungen sind „erweiternd“ und bleiben 30 Tage. Ab da sind **jedes** `apply`, das Rückgängig und `apply-change` mit `backups_full` verweigert. Seine 250 Erweiterungen kann die Person weder über die Seite noch über das CLI zurücknehmen (A7 gilt für beide); „die Person räumt von Hand“ heißt: `backups/` löschen oder `gateway.toml` editieren. Der Angriff braucht den Token (wie jede Erweiterung), aber er **nimmt der Person den schnellen Rückweg**, den die Spec als Gegengewicht führt. Dieselbe Natur, kleiner: `used_full` (4.1, bis 15 Minuten, blockiert auch Rückgängig, das einen Vorschlag anlegt).
**Korrektur:** `backups_full` nur für **erweiternde** Vorschläge; Verengungen und Rückgängig einer Erweiterung räumen die älteste nicht erweiternde, danach die älteste erweiternde Sicherung ab (die Sicherung der gerade rückgängig gemachten Änderung bleibt). Test in T-18.

---

## C. Nit

### R3-15 (Nit, vorgeführt; vor Lieferung von `docs/manage-limits.md` erledigen): Sandbox-Fix ist in `main`

**Beleg.** `git log`: `51e72c3 fix(B5): macOS-Profil: file-write-data nur auf state_dir und Geraete (R2-3)` (19:26), gemergt als PR #16 um 19:58:17, **fünf Sekunden vor** PR #17 (Spec Fassung 3, 19:58:22). `src/mcpwarden_gate/sandbox.py` enthält den Kommentar „file-write-data MUST stay filtered … (R2-3)“ und nur noch gefilterte Schreibregeln; `tests/test_b5_sandbox_macos_real.py` startet echte Kinder unter `sandbox-exec`: **13 passed** auf diesem macOS (Darwin 24.6), nicht übersprungen.

**Folge.** Abschnitt 0 (Zeile „Ein Server mit Dateizugriff“: „macOS, aktuelles Profil: … unqualifiziertes `(allow file-write-data)`“), Abschnitt 5 („Je Plattform“), 10.1 Punkt 10, 14 (Voraussetzung M2a), T-41 (`[Vorb.]` „gilt als erfüllt, wenn der PR gemergt ist“), Kurzliste Nr. 2 und 15.5 Nr. 6 beschreiben eine offene Lücke. Das betrifft auch den Inhalt der Lieferung `docs/manage-limits.md` (Plattformtabelle). **Korrektur:** die macOS-Zeile auf „gleich Linux: Schreibisolation, Schlüssel nicht lesbar (Lesefilter), `manage_dir` nicht beschreibbar“ ändern, 10.1 Punkt 10 und 15.5 Nr. 6 als erledigt führen, T-41 auf `tests/test_b5_sandbox_macos_real.py` verweisen. Die Aussage „wirksam nur unter Linux mit Sandbox oder macOS nach dem Fix“ wird zu „unter Linux und macOS mit Sandbox; sonst keine Isolation“.

### R3-16 (Nit, vorgeführt): `apply-change`, Prüfung von `isatty` und Anzeige

**Beleg.** 4.5: das CLI verlangt `isatty(0)` **und** `isatty(1)`, druckt Diff und Hinweise (stdout), fragt über `/dev/tty` (`_tty_confirm` schreibt die Frage nach **stderr**, liest von `/dev/tty`), „das hebt die Hürde gegen `subprocess`-Aufrufe mit abgefangener Ausgabe“. Nichts verlangt, dass stdin/stdout **dasselbe Gerät** sind wie `/dev/tty`.

Vorgeführt (`tiocsti.py`, macOS 15): ein Kindprozess im Terminal T (das steuernde Terminal der Person) legt sich eine **eigene** Pty Q an, startet den Prüfling mit stdin/stdout = Q (`isatty` wahr, keine neue Sitzung, steuerndes Terminal bleibt T) und schiebt per `ioctl(TIOCSTI)` `y\n` in T: der Prüfling liest `y` von `/dev/tty` (= T). Weder Pty-als-steuerndes-Terminal noch Lesezugriff auf T sind nötig; der Diff ging nach Q, die Person sah im Versuch nur die Frage (mit `_tty_confirm` ginge selbst die nach stderr, also ebenfalls an den Aufrufer). Unter Linux ist `TIOCSTI` seit Kernel 6.2 hinter `dev.tty.legacy_tiocsti` (Standard je nach Distribution aus).

**Einordnung.** Es erweitert nicht, was ein Prozess desselben Benutzers kann (er könnte die Policy selbst schreiben; 4.5 sagt das ehrlich), aber 0 und 4.5 nennen für das CLI „Eingabe **und** Lesezugriff“ als Voraussetzung: hier genügt **Eingabe**, und der Satz „hebt die Hürde“ ist für den Fall „Agent im selben Terminal wie die Person“ (Claude Code im Terminal startet seine Werkzeuge in derselben Sitzung) zu stark. **Korrektur (klein):** Diff, Hinweise und Frage ausschließlich über `/dev/tty` (öffnen, ausgeben, lesen); `os.fstat(0).st_rdev == os.fstat(ttyfd).st_rdev` verlangen und `tcgetpgrp(ttyfd) == getpgrp()`; den Satz in 4.5 und in `docs/manage-limits.md` auf „Terminal des Prozesses“ statt „isatty“ stützen. T-21 um den Fall (Pty Q als stdin/stdout, Antwort durch TIOCSTI/Weiterleitung) erweitern: erwartet Exit 3.

### R3-17 (Nit, am Code): `remove_server` löscht einen Abschnittstrenner des Repo-`gateway.toml`

**Beleg.** 3.3: eine Tabelle besitzt alle Zeilen „bis zum Beginn des Kommentarblocks **über dem nächsten Kopf**“, wobei dieser Block zusammenhängend und ohne Leerzeile zum Kopf sein muss. `gateway.toml` Zeilen 53 bis 60: `[servers.weather]` (53), Schlüssel (54 bis 56), Leerzeile (57), `# ---------- profiles: one per task ----------` (58), Leerzeile (59), `[profiles.inbox_summary]` (60). Der Trenner in Zeile 58 steht durch Zeile 59 vom Kopf getrennt und gehört damit nach 3.3 zu `[servers.weather]`.

**Folge.** `remove_server weather` auf dem Beispiel-`gateway.toml` (das ist die T-6-Fixture) löscht Zeile 58 mit; der Dialog zeigt sie unter `comments_removed`, `unrated: true`. Das ist gewollt entworfen („Kosten“), aber bei Eskalation (`N > 0`, `Z + W > N` mit `W = 0`) erzwingt `unrated` für das Entfernen **jedes** kommentierten Servers das Terminal, obwohl 4.6 ein schnelles Zurücknehmen im Browser sichern will. **Korrektur (Wahl des Auftraggebers):** Kommentarzeilen mit Trenner-Muster (`# ----`, Leerzeile davor und danach) dem **nächsten** Kopf zuordnen, oder `unrated` für das Entfernen reiner Kommentare nicht zur Eskalation zählen; mindestens T-10 um diesen Fall mit der Repo-Datei ergänzen.

### R3-18 (Nit): Sammelposten

1. **Schlüssel-Veröffentlichung** (1.2 Punkt 4 gegen `inbox.create_key`): `create_key` macht `os.link(tmp, key)` und danach `unlink(tmp)`; in dem Fenster hat der Schlüssel `st_nlink == 2` (vorgeführt, `dirfd.py`). Ein zweiter Starter, der in dem Fenster prüft, scheitert an „`st_nlink == 1`“ mit Exit 2. Für `manage.key` Wiederholung (kurz) zulassen. Der Rückfall von `create_key` auf `os.rename` bei `EPERM/ENOTSUP/EXDEV/EMLINK` (kein Hardlink) überschreibt bei einem Rennen den vorhandenen Schlüssel; die Spec übernimmt „Temp + `link`“ ohne diesen Rückfall zu erwähnen (und ohne ihn zu verbieten).
2. **`audit_name` verbirgt lange Domains** (4.6 und 5): Namen über 64 Zeichen werden zu `sha256:…`. Domains dürfen bis 253 Zeichen (2.2), und das Beispiel aus 4.2 ist genau die lange Domain mit der registrierbaren Domain **am Ende**. Die Meldungszeile außerhalb des Browsers zeigt dann nur den Hash. Vorschlag: bei Domains die **letzten** 64 Zeichen (`…` davor) statt des Hashes.
3. **`no_effect`** (2.3 Nr. 2) bei `add_egress`: „Domain schon eingetragen“ muss ohne Unterschied der Schreibung gelten (`Policy` kleinschreibt; ein Eintrag `Example.com` in der Datei und `add_egress example.com` ergibt einen leeren Diff, vorgeführt in `e2.py`, und damit `selfcheck_c2` statt `no_effect`).
4. **4.4 Absturztabelle:** Zeile „während A12“ fehlt (abgerissene `policy_changed`-Zeile: Reparatur der Schlusszeile plus `late`-Abgleich; ableitbar, aber nicht genannt). Die Zeile „A9 (Temp)“ der Fehlertabelle sagt „dann Abgleich: aborted“, während A10/A11 sofort `policy_change_aborted` schreiben; für einen behandelten Fehler bei A9 gilt dasselbe, nicht ein Abgleich beim nächsten Mal.
5. **A2:** „`confirm` stimmt mit der Policy überein“ ist bei Eskalation (`confirm: terminal` trotz `manage_confirm = click`) mehrdeutig; gemeint ist „mindestens so stark wie gefordert“. **A5** prüft `unrated` nicht neu (4.6 verlangt es beim Anlegen).
6. **Exit-Codes** (4.5): `apply-change` nennt 0 bis 6; Fehler wie `selfcheck_c*`, `notes_mismatch`, `backups_full`, `log_broken` und `display_mismatch` haben keinen; `manage-log --repair` hat keinen Code außer „ohne Terminal 3“. Auch `apply-change`/`manage-log` brauchen auf Windows ein „Exit 2“.
7. **`manage-log --repair` ohne `--new-key`** (5 Punkt 2): ist **keine** Zeile mehr gültig (Schlüssel ersetzt), ist der Schlüssel verdächtig; Reparatur mit dem vorhandenen Schlüssel signiert die neue Kette mit dem, den ein Angreifer gesetzt haben kann. `--new-key` sollte dann Pflicht sein. Ebenso: nach `--repair` ein `policy_observed{expected: false}` für die unbekannte Zwischenzeit.
8. **Rückgängig, „keine Abkürzung“** (4.7): C1 (`tomllib(neu) == tomllib(Sicherung)`), C3 (`neu` byte-gleich Sicherung) und C2 (`compare(aktuell, Sicherung)`) sind für `restore` identisch ausgerechnet: kein unabhängiger Prüfer. Der eigentliche Schutz ist das Tor „aktueller Hash == `new_sha256` der letzten Zeile **und** `sha256(Sicherung) == base_sha256`“ (das trägt: es beschränkt Rückgängig auf die **Umkehr der letzten Änderung**, also auf `WRITABLE`-Pfade). Den Satz abschwächen und das Tor als die Prüfung benennen.
9. **Login:** „höchstens eine Ausgabe je 2 s“ (1.1 Punkt 4): ein Enter innerhalb 2 s druckt **nichts**; die Person sieht keine Wirkung (besser: dieselbe Zeile erneut ausgeben). Wer nur schreiben kann (ohne zu lesen) und alle 2 s Enter schickt, ersetzt jeden Code der Person vor dem Einlösen (`issue` ersetzt den alten): Login-DoS für „nur Eingabe“.
10. **Benennung:** die Ablehnungen heißen `R1..R5` (3.2) und kollidieren mit der Marke `[R3]`, den Befund-IDs `R2-n`/`R3-n` und „R1“ (erstes Review). Umbenennen (`X1..X5`).
11. **Rotation:** ein zweiter Tab oder Browser beendet den ersten (höchstens eine Sitzung); in 7 als Kosten aufnehmen. Ein Neuladen der Seite verliert den Token (liegt nur im Speicher, `api.ts`) und verlangt ein neues Enter: ebenso.
12. **Protokollzeile `changes_truncated`:** 4.6 liest `Z` aus den gekürzten `changes` (höchstens 100). Das ist **sicher**, weil `compare` nach Schweregrad sortiert (erweiternd zuerst) und `N ≤ 100`; sobald mehr als 100 erweiternde Einträge in einer Zeile stehen, ist `Z ≥ 100 ≥ N`. Das gehört als Begründung in die Spec (sonst bricht eine Änderung der Sortierung es unbemerkt).
13. **`GET state`/T-31:** `manage-log --verify` bei abgerissener Schlusszeile (Exit 0 oder 1?) ist nicht festgelegt.
14. **1.4 / C4** nennt `Policy.from_bytes(neu)` (siehe R3-1); 10.1 Punkt 8 („Darstellung für `diff`/`explain` unverändert“) und Punkt 9 (nicht kürzend) widersprechen sich nicht, brauchen aber einen gemeinsamen Parameter (siehe R3-1).

---

## D. Was hält (geprüft, kein Befund)

- **Array-Regeln und Golden-Beispiele (3.2).** Ich habe die Regeln wörtlich als Code umgesetzt (`arrays.py`, einzeilig und mehrzeilig, LF und CRLF): **G1 bis G16 ergeben byte-genau die angegebene Ausgabe** (32 Läufe, 0 Abweichungen); alle sechzehn Vorher-/Nachher-Paare lesen sich mit `tomllib` zu den erwarteten Daten (`golden.py`). Ein Fuzz mit 20 000 zufälligen Arrays (einzeilig mit Leerraum/Tabs/Schluss-Komma/Dubletten, mehrzeilig mit Leerzeilen/Schluss-Komma/Tabs/CRLF, beliebige Operation) ergab **0** ungültige Dateien und **0** falsche Daten. Die Ablehnungen R1 bis R5 sind alle gültiges TOML (also echte Ablehnungen des Editors, kein Zufall).
- **Lexer-Gegenprobe (3.1).** `T ⊆ H ∪ P(H) ∪ D` und `H ⊆ T` sind berechenbar und gelten für die TOML-Fälle, die ich aus der `tomllib`-Semantik durchgegangen bin (Punktschlüssel, Inline-Tabellen, implizite Obertabellen, Unterkopf unter punktdefinierter Tabelle, `[[a]]` mit Untertabellen; abgeleitet, ich habe keinen Lexer gebaut). Die Mengen vergleichen Pfade, nicht Positionen; ein Lexer, der einen Kopf in einem String findet und den echten verpasst, wird erst von C1/C3 gefangen: die drei Ebenen decken sich.
- **Eskalationsformel (4.6).** `Z + W > N` stimmt mit den Beispielen in T-22/T-34 überein (N = 2: zwei Einzelerweiterungen oder ein Paket mit zweien per Klick, die nächste im Terminal); A5 rechnet unter L2 neu, damit auch 50 vorab angelegte Klick-Vorschläge nicht an der Grenze vorbeikommen; das Rückgängig einer Verengung ist selbst erweiternd und zählt (abgeleitet aus 4.7/4.6, nicht ausgeführt). Eine Verengung gefolgt von Rückgängig umgeht den Zähler also nicht.
- **`E` gegen den Code (3.5).** Die `kind`-Namen `profile_tool_added/removed`, `egress_allow_added/removed`, `server_removed` und ihre Schweregrade stimmen mit `policydiff.compare` überein (vorgeführt); `remove_server` erzeugt im Diff genau die erwarteten Einträge, das Umbenennungs-Erkennen (`_server_sig`) spielt ohne `add_server` keine Rolle. Die Vielfachheit (ein `Change` je Element) wird durch die Mengenbildung richtig behandelt.
- **Absturztabelle.** Bis auf die genannte Zeile „während A12“ (R3-18 Nr. 4) lückenlos; die Reihenfolge A6 (Verbrauchen) vor A7 (Sicherung) vor A8 (Intent) macht jede Zeile eindeutig. `os.replace` mit `src_dir_fd`/`dst_dir_fd` funktioniert unter macOS (vorgeführt, obwohl `os.replace` in `os.supports_dir_fd` fehlt); `fsync(dirfd)` ebenso.
- **Login-Thread.** Die Prüfung `tcgetpgrp(fd) != getpgrp()` erkennt den Hintergrundjob wie beschrieben (`bg.py`).
- **`scheme_also`** (2.2/4.2): `gateway._check_resource_egress` liest `scheme in egress` (Zeile ~821), die Warnung stimmt. **Lage-Regeln** (1.2): die Kombination `manage_dir` neben dem Standard-`state_dir` (`~/.local/state/mcpwarden-gate/manage/<h>` gegen `…/mcpwarden-gate/<h12>`) besteht die eigene Prüfung. **Sandbox auf Linux** (`--ro-bind / /`: Schlüssel lesbar, nicht schreibbar) stimmt mit `sandbox.py`.
- **Protokoll-Reparatur gegen Fälschung.** Ich finde **keinen Weg**, mit `manage-log --repair` eine gültige Kette zu fälschen: die Reparatur verlangt Terminal und L2, archiviert das alte Protokoll, trägt `last_valid_line_sha256` ein und setzt `Z = ∞`; die automatische Reparatur der Schlusszeile (Kopie nach `torn-*`, `ftruncate`) verwirft nichts, was in der Kette stand. Was ein Dateischreiber mit dem Schlüssel kann (neue Kette, Kürzen am Ende, Löschen samt Schlüssel), sind die in Abschnitt 0 benannten Grenzen. Offen sind nur R3-3 d, R3-18 Nr. 7.

## E. Belege und Skripte

Alle Skripte liegen im Scratchpad (nicht im Repo), gelaufen mit Python 3.11 (`/opt/homebrew/bin/python3.11`, wegen `tomllib`) unter macOS 15 (Darwin 24.6):

| Skript (Pfad: `/private/tmp/claude-503/-Users-t-gelzleichter-Claude-A043-Paper/6a9dff21-d42b-4674-9675-d41c98dd8566/scratchpad/`) | zeigt |
|---|---|
| `golden.py`, `arrays.py` | G1 bis G16 byte-genau (LF/CRLF), Daten-Gleichheit, Fuzz 20 000 Fälle (Abschnitt D) |
| `e2.py` | `compare`-Ausgabe für `remove_server`, Pfad-Strings, `***`-Maskierung von Namen (R3-1), leerer Diff bei Dubletten (R3-18 Nr. 3) |
| `ratelimit.py` | Login-Limit gegen Angreiferrate (R3-7) |
| `hup.py`, `bg.py` | SIGHUP beendet den Prozess ohne Handler; Hintergrundprüfung (R3-8) |
| `tiocsti.py` | `isatty` erfüllt, Antwort per `TIOCSTI` (R3-16) |
| `dirfd.py` | `os.replace`/`link` mit `dir_fd`, `st_nlink == 2`-Fenster (R3-18 Nr. 1) |
| `python3.11 -m pytest tests/test_b5_sandbox_macos_real.py` | 13 passed, Sandbox-Fix wirksam (R3-15) |

**Nicht geprüft:** Docker (nicht vorhanden; R3-10 bis R3-12 sind abgeleitet und so gekennzeichnet), Linux-Verhalten von `bwrap`/`TIOCSTI`, Abschnitt 8 (M5), die Frontend-Teile `[M3]`, Lizenz des `toml-test`-Korpus.
