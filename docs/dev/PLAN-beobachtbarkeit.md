# Fahrplan 5: Beobachtbarkeit und Mengenkontrolle

Stand: 01.12.2026. Ergänzt `docs/PLAN-governance.md` (Fahrplan 4). Anlass: die Frage, ob Latenz, Fehlerquoten,
Nutzungsmuster, Verbrauch nach Team/Projekt/Nutzer, Rate Limits, Budgets und Caching zum Werkzeug passen.

Die Bestandsaufnahme stammt aus dem Code auf `main`; was ich nicht geprüft habe, steht als „zu prüfen“.

## 1. Grundsatz: was das Gateway sehen kann

`mcpwarden-gate` sitzt **zwischen dem Client und den MCP-Servern**, nicht vor dem Modell. Es sieht Werkzeugaufrufe und ihre
Ergebnisse. Es sieht **nicht**, wie viele Token das Modell für Prompt und Antwort verbraucht. Daraus folgt:

- Beobachtbarkeit der Werkzeugaufrufe (Dauer, Fehler, Muster): voll machbar.
- Mengenbegrenzung und Zuordnung zu Clients: machbar, sobald Identität je Client steht (G1 im Governance-Plan).
- Abrechnung von Modell-Token: nicht Aufgabe dieses Werkzeugs. Wir können höchstens aus der Ergebnisgröße schätzen und
  müssen das als Schätzung kennzeichnen.

## 2. Bestand

| Punkt | Stand |
|---|---|
| Nutzungsmuster | vorhanden: Sitzungen, Aufrufe je Werkzeug, Ablehnungen und Fehler, über Zeiträume gebündelt (`logstats`, Dashboard) |
| Fehlerquote | teilweise: Fehler werden gezählt; eine Quote je Upstream-Server und Werkzeug ist zu prüfen |
| Latenz | fehlt: im Audit-Log gibt es Zeitstempel, aber keine gemessene Dauer je Aufruf (im Code nicht gefunden) |
| Nutzung je Team/Nutzer | fehlt: hängt an G1 (Client-Kennung in jeder Zeile; im Token-Modus heute nicht vorhanden) |
| Rate Limits | nur ein IP-Limit im HTTP-Modus (100 Anfragen/s je Adresse); keine Grenzen je Client oder Werkzeug (das ist G3) |
| Budgets | fehlt |
| Caching | fehlt, und mit dem Ziel „keine Daten halten“ (G5) nicht vereinbar ohne eigene Bewertung |

## 3. Stufen

### O1: Dauer je Aufruf (klein, unabhängig)
- Neues optionales Feld `duration_ms` in den Audit-Zeilen für Werkzeug-, Ressourcen- und Prompt-Aufrufe (Zeit zwischen
  Weiterleitung an den Upstream und Antwort). Additiv: Schema v2 bleibt lesbar, `verify_log` und die Hashkette ändern sich
  nicht in ihrer Regel. Zeilen ohne das Feld bleiben gültig.
- Dashboard: Median und p95 je Server und Werkzeug, Fehlerquote je Server, Verlauf über die Zeit. Auswertung nur aus dem
  Log, keine neue Datenquelle.
- Messung monoton (`time.monotonic`), nicht über die Systemuhr.
- Abnahme: Aufruf mit künstlich langsamem Upstream zeigt die Dauer; ein altes Log ohne Feld lädt weiter; Datenschutz:
  Dauer verrät keine Argumentwerte.
- Aufwand: klein bis mittel (`gateway.py`, `audit.py`, `logmodel.py`, `logstats.py`, Frontend).

### O2: Auswertung nach Client und Gruppe (nach G1)
- Jede Zeile trägt die Client-Kennung. Das Dashboard gruppiert nach Client und nach einer in der Policy benannten Gruppe
  (Team, Projekt) und filtert danach.
- Gruppen sind Etiketten in der Policy, keine Nutzerverwaltung. Änderungen daran laufen über die Einstellungsseite
  (geschlossene Liste der Operationen).
- Aufwand: mittel; kleiner Anteil Code, größerer Anteil Frontend und Tests.

### O3: Budgets als Mengen- und Schätzgrenzen (nach G3)
- Aufbauend auf den Grenzen aus G3: Tages- und Monatsbudget je Client und Gruppe in Aufrufen, Ergebnis-Bytes und
  geschätzten Token (Zeichen geteilt durch vier, als Schätzung benannt). Bei einem Preis je Werkzeug auch Geld, etwa für
  bezahlte APIs hinter einem Server.
- Verhalten bei Überschreitung: `warn`, `approve` (Freigabe verlangen) oder `block`. Stufen bei 80 und 100 Prozent.
- Zähler im `state_dir`, unterstützen Neustart und mehrere Prozesse (Sperre wie beim Lockfile, zu prüfen).
- Klare Aussage in Doku und Dashboard: **keine Abrechnung der Modell-Token**.
- Aufwand: mittel.

### O4: Metrikexport (zusammen mit G4)
- Zähler und Verteilungen als OpenTelemetry-Metriken oder Prometheus-Textformat, ohne Argumente, ohne Ergebnisse, ohne
  freie Texte. Standardmäßig aus; Ziel nur aus der Egress-Allowlist.
- Der Export ist eine Kopie. Maßgeblich bleibt das Log mit Hashkette.
- Aufwand: mittel.

### O5: Zwischenspeicher (nur Untersuchung)
- Kein Ziel dieses Plans. Falls gewünscht: Studie, ob ein kurzer Zwischenspeicher für ausdrücklich freigegebene,
  schreibfreie Werkzeuge (`effect = "none"`) Nutzen bringt.
- Bedingungen: Ergebnisse halten widerspricht „keine Ergebnisse im Gateway“; Lebensdauer in Sekunden bis Minuten, nur im
  Speicher, nie auf Platte; Schlüssel enthält Client und Argument-Hash, sonst kommen fremde Ergebnisse an den falschen
  Client; Ergebnis bleibt nach den Prüfungen von Inhalt und Pinning erhalten (nie gecachte Antwort an einem Prüfschritt
  vorbei). Muss vor einer Umsetzung durch G5 bewertet werden.

## 4. Reihenfolge

1. **O1** sofort möglich und unabhängig. Gibt Latenz und Fehlerquote, ohne dass andere Stufen fertig sind.
2. **G5** (Datenschutzprüfung), **G1** (Identität), **G3** (Mengen) aus Fahrplan 4.
3. **O2** und **O3** nach G1 und G3.
4. **O4** zusammen mit **G4**.
5. **O5** nur auf ausdrücklichen Wunsch.

Abhängigkeit: O1 berührt `gateway.py` und `audit.py`, die der andere Agent mit B2/B3 anfasst. Start erst nach dessen Merge
oder in Absprache.

## 5. Was wir nicht versprechen

- Keine Abrechnung oder Prognose der Modellkosten; Schätzungen sind als solche beschriftet.
- Keine Zusage, Latenz des Modells oder des Netzes zu messen, nur die Zeit von Weiterleitung bis Antwort am Gateway.
- Kein Zwischenspeicher als Standard.

## 6. Offene Entscheidungen

| # | Frage | Empfehlung |
|---|---|---|
| 1 | O1 vor G5 beginnen? Sie ist unabhängig und klein. | ja, nach dem Merge von B2/B3 |
| 2 | Geld-Budgets mit Preis je Werkzeug zulassen, oder nur Mengen? | zuerst nur Mengen |
| 3 | Soll das Dashboard Schätz-Token anzeigen? | ja, mit Kennzeichnung „geschätzt“ |
| 4 | Metrikexport als OpenTelemetry oder Prometheus? | Prometheus-Textformat zuerst (einfacher, ohne Abhängigkeit) |
| 5 | Zwischenspeicher (O5) überhaupt untersuchen? | nein, bis jemand es braucht |
