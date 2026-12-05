# Fahrplan 4: Sicherheit, Governance und Datenschutz

Stand: 01.12.2026. Anlass: die Frage, ob `mcpwarden-gate` die üblichen Governance-Punkte eines KI-Gateways abdeckt:
zentrale Authentifizierung, API-Schlüssel, Guardrails, Audit-Logs, PII-Maskierung, Zero Data Retention.

Die Einschätzung unten stammt aus dem Code auf `main` (Stand nach PR 17), nicht aus der Dokumentation. Wo ich etwas nicht
geprüft habe, steht „zu prüfen“.

## 1. Kurzantwort

Das Werkzeug ist heute ein **lokales Policy-Gateway für MCP** (ein Gateway je Arbeitsplatz oder Dienst, Policy in einer Datei).
Es ist stark bei Guardrails und Audit-Log, hat Teile von Authentifizierung und Schlüsselverwaltung und deckt **PII-Maskierung**
und **Aufbewahrungsregeln** nicht ab. Die Punkte, die ein *zentrales* Gateway für ein Team braucht (Identität je Nutzer,
Schlüssel je Client, Mengenbegrenzung, Export ins SIEM), fehlen.

| Punkt | Stand | Kern der Lücke |
|---|---|---|
| Zentrale Authentifizierung | teilweise | Eingehend: B2 Bearer-Token oder B3 OAuth (JWT, nur RS256). Im Token-Modus gibt es nur **einen** Token ohne Identität. Keine Nutzerverwaltung, kein Sperren einzelner Clients. Im stdio-Modus gibt es keine Anmeldung (Prozessvertrauen). |
| API-Schlüssel | teilweise | Upstream-Schlüssel stehen als `${VAR}` in `http_headers`, kommen aus der Umgebung, werden nie geloggt und in Vorschauen maskiert. Es fehlen: Schlüssel je Client mit Ablauf und Widerruf, Anbindung an einen Secret-Store, OAuth-Client gegenüber Upstreams (B3a, geplant). |
| Guardrails | stark | Profile (Least Privilege), Pinning, Egress-Allowlist, Rule of Two, Freigaben, Inhaltsbereinigung. Es fehlen: Mengen- und Kostenbegrenzung je Client, Regeln auf Argumentwerten (zu prüfen, ob schon teilweise vorhanden), Inhaltsprüfung der Ergebnisse (DLP). |
| Audit-Logs | stark | Hashkette, externe Verankerung, Bericht, Dashboard; Argumente nur als Hash. Es fehlen: Export an SIEM/Syslog/OTLP, Rotation und Aufbewahrung, die Identität des Clients im stdio-Modus. |
| PII-Maskierung | fehlt | Maskiert werden **Geheimnisse** (Schlüssel, Token) in Vorschauen und URLs, nicht personenbezogene Daten in Argumenten oder Ergebnissen. E-Mail-Adressen in Argumenten werden nur als möglicher Abfluss gemeldet. |
| Zero Data Retention | teilweise, nicht belegt | Das Log speichert keine Argumentwerte und keine Ergebnisse, nur Hashes und Metadaten. Es gibt aber keine einstellbare Aufbewahrung, keine Rotation, und die Aussage „Zero Data Retention“ gilt höchstens für das Gateway, nicht für Upstream-Server oder das Modell. |

Wichtig für die Werbung: „Zero Data Retention“ darf nur gesagt werden, wenn eine Prüfung (Stufe G5) belegt, was das Gateway
in welcher Datei wie lange hält. Bis dahin sagen wir „das Log enthält keine Argumentwerte und keine Ergebnisse“.

## 2. Vorentscheidung: lokal oder zentral?

Die Begriffe „zentralisiert“ und „Guardrails je Team“ setzen ein Gateway voraus, das mehrere Menschen und Agenten bedient.
Das geht mit B2 (`serve`) und B3 (OAuth) schon. Die Frage ist, wie weit wir gehen:

- **Weg A, lokal zuerst (Empfehlung):** Das Werkzeug bleibt ein Gateway, das ein Team selbst betreibt, mit einer Policy-Datei
  und Dashboard. Wir ergänzen Identität je Client, Mengenbegrenzung, PII-Regeln, Aufbewahrung und Export. Kein eigener
  Nutzerspeicher, keine Datenbank, keine Mandanten.
- **Weg B, Team-Produkt:** Nutzerverwaltung, Rollen in der Oberfläche, Mandanten, zentrale Schlüsselausgabe. Das ist ein anderes
  Produkt mit eigener Angriffsfläche (Datenbank, Sitzungen, Rechte) und widerspricht dem bisherigen Grundsatz „Policy in einer
  Datei, Änderungen prüfbar“. Nicht jetzt.

Der Plan unten folgt Weg A. Er lässt Weg B offen, weil Identität (G1) und Export (G4) die Grundlage wären.

## 3. Stufen

Reihenfolge nach Nutzen und Abhängigkeit. Jede Stufe folgt dem üblichen Ablauf: Spec, blinde Tests, Bau, Review, Fixer.

### G1: Identität je Client (Klammer für alles andere)
- Heute: Token-Modus kennt keinen Client, nur der JWT-Modus liefert `sub`.
- Ziel: mehrere Client-Einträge in der Policy, je mit Name, Token-Hash (nie der Token selbst), Profil, Ablaufdatum, Status.
  Das Gateway ordnet jeden Aufruf einem Client zu, schreibt `client_id` in jede Audit-Zeile und wählt das Profil daraus.
- Widerruf: Eintrag auf `revoked` setzen, wirkt beim nächsten Aufruf (Policy-Neuladen oder Signal).
- Befehle: `mcpwarden-gate client add|list|revoke` (zeigt den neuen Token genau einmal an, speichert nur den Hash).
- stdio: `client_id` aus einer Umgebungsvariable oder dem Namen im Hook, sonst `local`. Sagt klar, dass das keine
  Authentifizierung ist.
- Abnahme: Aufruf mit widerrufenem Token wird abgelehnt und protokolliert; zwei Clients mit verschiedenen Profilen sehen
  verschiedene Werkzeuge; der Token steht in keiner Datei außer als Hash.
- Aufwand: mittel. Berührt `http_server.py`, `config.py`, `audit.py`, Policy-Diff (neue Art von Erweiterung: Client mit
  größerem Profil).

### G2: Schlüsselverwaltung für Upstreams
- Heute: `${VAR}` aus der Umgebung.
- Ziel: zusätzlich eine Quelle `secret:`-Verweis auf eine Datei mit Rechten 0600 oder einen Befehl (z. B. Schlüsselbund,
  `op read`), mit Ablaufprüfung und Meldung im Bericht, welche Schlüssel älter als N Tage sind. Gateway hält Schlüssel nur im
  Speicher und gibt sie nie an den Client weiter (prüfen und testen).
- OAuth-Client gegenüber Upstreams ist B3a (siehe `docs/PLAN-reichweite.md`), nicht hier.
- Abnahme: Schlüssel erscheint in keinem Log, keiner Vorschau, keiner Fehlermeldung (Testkorpus mit bekannten Schlüsseln).
- Aufwand: klein bis mittel.

### G3: Mengen- und Kostenbegrenzung
- Ziel: je Client und je Werkzeug: Aufrufe pro Minute und pro Tag, größter Ergebnisumfang, Tageshöchstmenge an Bytes.
  Überschreitung heißt ablehnen und protokollieren (`control="quota"`), optional Freigabe verlangen.
- Das ist die einzige echte Guardrail-Lücke gegen außer Kontrolle laufende Agenten (Schleifen, Massenabfluss).
- Zustand: Zähler im `state_dir`, nicht in der Policy.
- Abnahme: Schleife eines Agenten wird nach der Grenze gestoppt; Neustart setzt Zähler nicht für Tageslimits zurück.
- Aufwand: mittel.

### G4: Audit-Export und Aufbewahrung
- Export: Ausgabe jeder Zeile zusätzlich an Syslog, eine Datei im JSON-Lines-Format für einen Sammler oder per HTTPS-POST
  (nur zu Zielen aus der Egress-Allowlist). Die Hashkette bleibt maßgeblich; der Export ist eine Kopie.
- Aufbewahrung: `audit_retention_days` und `audit_max_bytes`. Rotation ohne Bruch der Kette: neue Datei beginnt mit einem
  `chain_continues`-Eintrag, der den letzten Hash der alten Datei trägt; `verify` prüft über Dateigrenzen. Löschen alter
  Dateien nur per Befehl `mcpwarden-gate log prune`, der die Verankerung (D2) vorher prüft.
- Abnahme: Rotation über drei Dateien verifiziert; manipulierte mittlere Datei wird erkannt; Export fällt aus, ohne das Gateway
  zu blockieren (Warnung, kein Verlust im lokalen Log).
- Aufwand: mittel bis groß (Kette über Dateigrenzen ist der heikle Teil).

### G5: Datenschutzprüfung und Aufbewahrung der Zustände
- Prüfung: Liste jeder Datei, die das Gateway, das Dashboard und der Hook anlegen (Log, `state_dir`, Inbox, Sandbox, Backups,
  Temp-Dateien), was darin steht und wie lange. Wo Klartext steht (Inbox-Vorschau, maskierte Argumente), Lebensdauer prüfen
  und begrenzen.
- Ergebnis: `docs/datenschutz.md` mit der Aussage, was wir **belegen** können. Erst danach der Begriff „Zero Data Retention“
  für das Gateway, mit dem ausdrücklichen Zusatz, dass Upstream-Server und Modellanbieter eigene Regeln haben.
- Optional: Modus `--no-log` bzw. `audit_log = ""` mit Warnung, dass dann kein Nachweis entsteht.
- Aufwand: klein (eine Prüfung plus Doku), danach Behebung der Befunde.

### G6: PII-Erkennung und Maskierung
- Ziel: optionaler Abschnitt `[pii]` in der Policy: Detektoren (E-Mail, Telefonnummer, IBAN, Kreditkartennummer mit
  Prüfsumme, Steuer-ID, frei definierbare Muster), Wirkung je Richtung und Werkzeug: `detect` (nur zählen), `mask`
  (ersetzen durch `[PII:email]`), `block` (ablehnen), `approve` (Freigabe verlangen).
- Richtung: Argumente an den Upstream und Ergebnisse an den Client (dort liegt das eigentliche Datenschutzrisiko, weil
  Ergebnisse ins Modell wandern).
- Audit: nur Zähler und Typen, nie der Fund selbst.
- Grenzen offen sagen: Mustererkennung findet Namen und Freitext nicht. Keine Zusage von Vollständigkeit; Maskierung ist
  Verringerung, keine Grenze. Rechenaufwand muss linear bleiben (wie `sanitize.py`).
- Abnahme: Testkorpus mit echten Formaten und Gegenbeispielen (Telefonnummer vs. Bestellnummer), keine Laufzeit-Explosion
  bei bösartigen Eingaben, Maskierung ändert kein JSON-Gerüst.
- Aufwand: mittel bis groß; größte Schwierigkeit sind Fehlalarme und Fehlschläge bei Mehrsprachigkeit.

## 4. Reihenfolge und Abhängigkeiten

1. **G5 zuerst** (klein): sagt uns, was wir behaupten dürfen, und deckt Risiken auf, bevor wir Funktionen bauen.
2. **G1** (Identität): Grundlage für G3, G4 (Export mit Client) und für Weg B.
3. **G3** (Mengen) und **G2** (Schlüssel) unabhängig voneinander.
4. **G4** (Export und Rotation) nach G1.
5. **G6** (PII) zuletzt, weil am aufwendigsten und am wenigsten sicher.

Abhängigkeiten zu anderen Bauvorhaben: G1 und G3 ändern die Policy-Form und müssen durch `policydiff` als Erweiterung erkannt
werden; sie hängen deshalb an der Einstellungsseite (`docs/SPEC-manage.md`: neue Operationen nur in deren geschlossener Liste
ergänzen). G1 berührt `http_server.py`, also erst nach Abschluss der B2/B3-Arbeit durch den anderen Agenten.

## 5. Was wir nicht versprechen

- Keine Zusage, PII vollständig zu finden oder zu maskieren.
- „Zero Data Retention“ nur für das Gateway und nur nach G5; nicht für Upstreams, Modellanbieter oder das Betriebssystem
  (Swap, Backups).
- Keine Zertifizierung (SOC 2, ISO 27001, DSGVO-Konformität). Das Werkzeug kann bei Nachweisen helfen, ersetzt sie nicht.
- Zentrale Nutzerverwaltung und Mandanten (Weg B) sind nicht Teil dieses Plans.

## 6. Offene Entscheidungen

| # | Frage | Empfehlung |
|---|---|---|
| 1 | Weg A (lokal zuerst) oder Weg B (Team-Produkt)? | A |
| 2 | Reihenfolge G5, G1, G3, G2, G4, G6 so in Ordnung? | ja |
| 3 | Soll G6 (PII) bei Fund standardmäßig `detect` sein (nur zählen), `mask` nur auf Wunsch? | ja, kein stilles Verändern von Ergebnissen |
| 4 | Soll `client add` Tokens auch per Dashboard anzeigen (nur einmal), oder nur im Terminal? | nur Terminal, bis die Einstellungsseite (M2) steht |
| 5 | Prüfung G5 vor dem Bau von G1 als eigener Auftrag an einen Reviewer? | ja |

## 7. Einordnung im Gesamtkonzept

Fahrplan 1 und 2 (`PLAN.md`) bauten das Gateway und hoben die fünf Grenzen auf. Fahrplan 3 (`docs/PLAN-reichweite.md`) macht
mehr Server anschließbar und die Einrichtung automatisch. Dieser Fahrplan 4 ergänzt, was ein Team von einem Governance-Gateway
erwartet. Er ist unabhängig von Fahrplan 3 planbar, teilt aber die Policy-Änderungsschiene (Einstellungsseite) und hängt an
B2/B3.
