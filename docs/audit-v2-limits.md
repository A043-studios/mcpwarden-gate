# Audit v2: Was das nicht kann

Die Kette macht Veränderungen *im* Log sichtbar. Sie ist kein Beweis gegen jemanden, der die Datei kontrolliert.

- **Abschneiden am Ende ist unsichtbar.** Werden die letzten Zeilen einer Session entfernt, bleibt der Rest eine gültige Kette. Nur die Warnung `unterminated` (fehlendes `session_end`) deutet darauf hin, und sie entsteht auch bei einem Absturz. Wer die Datei samt `session_end` kürzt oder eine ganze Session-Datei löscht, hinterlässt keine Spur (im Verzeichnis-Modus bleibt höchstens die Zeile in `index.jsonl`, die selbst nicht verkettet ist).
- **Neu berechnen ist möglich.** Wer schreiben kann, kann alle Zeilen ändern und `hash`/`prev_hash` neu berechnen. Die Genesis ist ein öffentlicher Wert, es gibt keinen Schlüssel und keine Signatur. Ohne externen Anker (Stufe D2: z. B. Wurzel-Hash an einen anderen Ort schreiben) ist das nicht zu erkennen.
- **`index.jsonl` ist nicht geschützt.** Es ist eine Lesehilfe ohne Kette; es kann fehlen, veraltet oder gefälscht sein. Maßgeblich sind die Session-Dateien.
- **Sessions sind nicht untereinander verkettet.** Eine fehlende Session-Datei fällt nur auf, wenn man ihre `session_id` anderswo kennt.
- **`session_id` und `ts` sind nicht beglaubigt.** Die Zeit stammt von der Uhr des Rechners, die ID ist Zufall; beide können beim Neuberechnen frei gewählt werden.
- **`identity` ist leer.** Es gibt noch keine Authentifizierung; das Feld ist ein Platzhalter und sagt nichts darüber, wer gehandelt hat.
- **Der Policy-Hash belegt nicht, dass die Policy durchgesetzt wurde.** Er bindet die Session an die Bytes von `gateway.toml` beim Laden; später geänderte Dateien oder ein anders gestartetes Gateway schreiben ihren eigenen Hash. Das Lock hat dasselbe Verhältnis (`lock_sha256` beim Konstruieren).
- **Nur das Gateway-Log.** Was ein Upstream-Server außerhalb des Gateways tut, steht nicht darin. Argumente liegen nur als Hash, Namen und Ziel-Hosts vor; ein Hash kleiner Wertemengen kann erraten werden.
- **Nebenläufigkeit.** Eine `Audit`-Instanz ist threadsicher und eine Session ist eine Kette. Zwei Instanzen auf *dieselbe Datei* (Legacy-Modus) mischen ihre Zeilen; die Prüfung gruppiert nach `session_id` und bleibt gültig, aber Reihenfolge zwischen Sessions ist nicht belegt. Es gibt keine Dateisperre über Prozesse hinweg.
- **Absturz mitten im Schreiben** kann eine halbe letzte Zeile hinterlassen; sie wird als `unparsable_line` bzw. `hash_mismatch` gemeldet.
- **Dateirechte `0600`** gelten nur für neu angelegte Dateien und schützen nicht vor dem gleichen Benutzer oder root.
- **v1-Logs** haben keine Kette; sie werden gelesen, aber nur mit der Warnung `no chain (v1)`. `evidence --seal` versiegelt sie nachträglich, das beweist nur den Stand ab Versiegelung.
