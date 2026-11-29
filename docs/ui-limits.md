# Das Dashboard `mcpwarden-ui`: Was das nicht kann

Das Dashboard liest das Audit-Log und zeigt es. Es gilt alles aus `docs/report-limits.md`, `docs/audit-v2-limits.md` und `docs/ui-data-limits.md` (Datenschicht); hier steht, was das Dashboard zusätzlich festlegt. Die Entscheidungen stehen in `docs/SPEC-ui.md` („Entscheidungen (Builder 4b)“).

## Wer es benutzen darf
- **Nur lokal, ein Nutzer.** Der Server bindet ausschließlich an `127.0.0.1` (es gibt keine Option für einen anderen Host), ohne HTTPS und ohne Konten. Mehrbenutzerbetrieb und Zugriff aus dem Netz gibt es nicht.
- **Der Token schützt nur vor anderen Webseiten und fremden lokalen Nutzern,** nicht vor Schadcode des Nutzers selbst und nicht vor einem Prozess mit Leserecht auf Arbeitsspeicher oder Terminalausgabe (die URL mit dem Token steht auf der Standardausgabe). Er steht im Fragment der URL (`#t=`), wird von der Seite sofort aus der Adresszeile entfernt und nur im Speicher gehalten. Ein Neuladen der Seite braucht die URL aus dem Terminal erneut.
- Anfragen mit fremdem `Host`, fremdem `Origin` oder `Sec-Fetch-Site: cross-site` werden abgewiesen (Schutz gegen DNS-Rebinding und Seiten anderer Herkunft); es gibt nie CORS-Header.

## Was es zeigt
- **Nur Protokolliertes.** Argument-Werte stehen weder im Log noch im Dashboard. Was ein Feld im Log nicht hat (z. B. `labels_before` in älteren Logs), zeigt es als „nicht protokolliert“, nie als geratenen Wert.
- **Chain-Status „ok“ beweist nichts ohne externen Anker** (D2): die Zeilen passen zueinander, mehr nicht. Ein Angreifer mit Schreibrecht kann das Log vollständig neu schreiben. `log_rewritten` und weitere Befunde der Datenschicht (`file_removed`, `file_replaced`, `too_many_files`, `log_limit_reached`, `tail_error`) erscheinen als Probleme im Banner. Ein Befund bleibt stehen, bis der Server neu gestartet wird (das Dashboard kann nichts bestätigen oder zurücksetzen).
- **„laufend“ heißt nur: kein `session_end` im Log;** „inaktiv“ nur: die letzte Zeile ist älter als `--stale-after`. Absturz, Pause und ein abgeschnittenes Log sind im Log nicht unterscheidbar; das Dashboard sagt nie „abgestürzt“.
- **Live-Daten sind so aktuell wie das Log:** das Log wird einmal je Sekunde gelesen (bei sehr großen Logs wird das Modell höchstens einmal je Sekunde neu gebaut, dazwischen kann die Anzeige einen Takt zurückliegen; das Banner sagt es). Eine Änderung in der Mitte einer Datei wird erst beim nächsten Vollcheck (alle 60 s) erkannt.
- **Zeichenketten sind gekürzt und sichtbar gemacht** (Steuer-, Bidi- und unsichtbare Zeichen als `\uXXXX`); das Dashboard setzt sie ausschließlich als Text ein. Wer den genauen Wert braucht, liest das Log.
- **Gekürzt wird nie still:** Zeitleisten zeigen die letzten 2.000 Ereignisse je Session, Tabellen 500 Zeilen, die Sessions-Tabelle die 500 neuesten; der Live-Feed die letzten (bis zu 300) Ereignisse der 30 neuesten Sessions. Jede Kürzung steht als Zahl im Banner oder unter der Tabelle.
- Die **Policy-Ansicht** zeigt Start-Befehle mit der Maskierung von `scan` (Geheimnisse in Argumenten als `***`; die Maskierung ist heuristisch und fängt nicht jedes Muster), von `env` nur die Namen. Sie wird einmal beim Start gelesen; eine später geänderte Policy erscheint erst nach einem Neustart. Die Allowlist-Spalte der Ziele vergleicht mit dieser Policy, nicht mit der, die zur Zeit der Session galt (das Log hält nur die Prüfsumme der Policy).

## Was es nicht tut
- **Kein Schreiben:** keine Freigaben, keine Änderung von Policy, Lock oder Log (die Inbox ist Stufe 5). Der Server kennt nur `GET` und `HEAD`, liest nie einen Request-Body und öffnet nie eine Datei zum Schreiben.
- **Keine Fremdquellen:** keine Bibliothek, kein CDN, keine Schrift von außen; Skripte und Stile liegen in eigenen Dateien (CSP ohne `unsafe-inline` und ohne `unsafe-eval`).
- **Kein Zugriffsprotokoll:** der Server schreibt nichts je Anfrage auf die Ausgabe.

## Grenzen des Servers
Request-Zeile höchstens 2 KB, alle Köpfe zusammen höchstens 16 KB, 10 s für das Senden einer Anfrage, höchstens 64 gleichzeitige Verbindungen und 8 Streams (darüber 503), Antworten höchstens 5 MB, Seiten der Ereignisliste höchstens 500 Ereignisse. Jede Verbindung wird nach einer Antwort geschlossen. Ein Stream meldet nur „etwas hat sich geändert“ (`update`, `rewritten`, alle 15 s `heartbeat`), nie Daten.

## Browser
Gebaut und geprüft mit einem aktuellen Chromium-Browser (Module, `fetch` mit `ReadableStream`, SVG). Ohne JavaScript zeigt die Seite nur einen Hinweis. Die Oberfläche ist per Tastatur bedienbar (Tabs mit Pfeiltasten, sichtbarer Fokus), folgt `prefers-color-scheme` und `prefers-reduced-motion` und ist druckbar; eine Prüfung mit Screenreadern oder durch ein Werkzeug für Barrierefreiheit hat nicht stattgefunden.
