# Die lokale Approvals-Inbox: Grenzen und Betriebshinweise

Gilt für `approval = "inbox"`, `mcpwarden-gate approve` und `mcpwarden-ui --inbox` (Spec: `docs/SPEC-inbox.md`).

## Was sie leistet
Das Gateway legt einen gesperrten Aufruf als Datei in ein Zustandsverzeichnis und wartet. Ein Mensch entscheidet im Terminal oder im Dashboard, getrennt vom Chatfenster des Modells. Die Entscheidung ist signiert (HMAC-SHA256), an genau diesen Aufruf gebunden (Anfrage-ID, Tool, Session, Argument-Hash, Entscheidung, Erstellzeit) und gilt einmal. Alles andere (kein Entscheid, falsche Signatur, anderer Aufruf, kaputte oder falsche Datei, volle Inbox) ist eine Ablehnung, nie eine Freigabe.

## Grenzen
- **Zustandsverzeichnis (`state_dir`) und Schlüssel gehören dem Menschen, nicht dem Agenten.** Wer `approvals.key` lesen und in `approvals/` schreiben kann, kann Entscheidungen fälschen. Das Verzeichnis muss 0700 sein und dem Benutzer gehören, der Gateway, `approve` und Dashboard startet; das Gateway startet sonst nicht (Exit 2). Ein Agent mit Dateizugriff (Shell, Dateitool, ein Server mit Schreibrecht) auf dieses Verzeichnis hebt den Schutz auf. Lege es in einen Bereich, den die Werkzeuge des Agenten nicht erreichen: anderer Benutzer, Sandbox, eigenes Volume. Ein Agent mit Dateizugriff kann auch die Anfragen lesen (Vorschau der Argumente).
- **Dasselbe Konto genügt nicht gegen Schadcode des Nutzers.** Läuft der Agent unter demselben Benutzer und ohne Sandbox, schützen 0700 und 0600 nicht.
- **Der Argument-Hash im Log und in der Bindung hat 64 Bit** (wie `args_sha256` im Audit-Log). Die Bindung an die Anfrage-ID macht das praktisch unkritisch; die Zahl ist trotzdem kürzer als ein volles SHA-256.
- **Nicht signiert** sind `via` und `decided_ts` der Entscheidung; das Gateway übernimmt `via` nur aus `cli` und `ui`, sonst `unknown`.
- **Die Vorschau ist eine Heuristik:** Geheimnisse werden maskiert (`scan.protect_free`), was kein Muster trifft (ein Passwort ohne Stichwort), steht lesbar in der Anfragedatei und auf dem Bildschirm. Werte werden auf 200 Zeichen gekürzt; der Mensch sieht nicht alles. Im Audit-Log stehen nie Werte.
- **Client-Timeouts:** Der Client wartet, solange das Gateway wartet (Standard `approval_timeout = 300` s). Viele Clients brechen früher ab (oft 30 bis 60 s je Tool-Aufruf). Setze `approval_timeout` kleiner als den Timeout des Clients, sonst ist die Anfrage noch offen, wenn der Client schon aufgegeben hat. Schließt der Client, lehnt das Gateway ab (`client closed`) und löscht die Anfrage.
- **Ein Aufruf nach dem anderen:** Das Gateway verarbeitet Nachrichten nacheinander; während es auf einen Menschen wartet, bleiben weitere Aufrufe desselben Clients in der Warteschlange.
- **Höchstens 100 offene Anfragen** je Zustandsverzeichnis; weitere Aufrufe werden sofort abgelehnt (`inbox full`). Ein Angreifer, der Aufrufe erzeugen darf, kann die Inbox füllen: das ist ein Ablehnungs-, kein Freigabefall.
- **Eine gefälschte oder beschädigte Entscheidungsdatei beendet die Anfrage mit einer Ablehnung** (Verfügbarkeit, nicht Sicherheit): wer schreiben kann, kann Freigaben verhindern.
- **Uhren:** Ablauf zählt nach Wanduhr (Dateien) und nach der monotonen Uhr des Gateways; der frühere gewinnt. Eine zurückgestellte Systemuhr verlängert nichts.
- **Aufräumen:** Beendet sich das Gateway normal (auch per SIGTERM), löscht es seine Anfragen. Nach einem Absturz bleiben Dateien liegen; sie erscheinen nicht mehr (abgelaufen) und werden beim nächsten Start eines Gateways mit `inbox` entfernt.
- **Nur ein Mensch, keine Identität:** Die Entscheidung trägt nur `cli` oder `ui`, keine Person. Mehrere Personen, Rollen, Benachrichtigungen und begrenzte Freigaben über mehrere Aufrufe gibt es nicht (Spec, Teil 7).
- **Nur POSIX getestet:** Rechteprüfungen (0700/0600, Besitzer) gelten dort; auf Windows werden sie nicht geprüft.

## Dashboard mit `--inbox`
Mit `--inbox` ist das Dashboard **nicht mehr nur lesend**. Es hat genau einen schreibenden Endpunkt (`POST /api/v1/inbox/<id>/decision`), der nur eine signierte Entscheidungsdatei im Zustandsverzeichnis schreibt. Verlangt werden: Bearer-Token, `Origin` gleich der eigenen Adresse (ein fehlender `Origin` wird abgewiesen), `Content-Type: application/json`, der Kopf `X-MWG-CSRF` mit dem Wert dieses Prozesses, Body höchstens 1 KB; höchstens 5 solche Anfragen je Sekunde. Das Frontend sendet nie ohne Klick; „Freigeben“ verlangt einen Bestätigungsdialog (Fokus zuerst auf „Ablehnen“), es gibt keine Tastenkürzel dafür. Ohne `--inbox` bleibt es bei `GET` und `HEAD`: kein Schlüssel wird gelesen, kein Zustandsverzeichnis geöffnet.
Der Token schützt nur vor anderen Webseiten und fremden lokalen Nutzern (siehe `docs/ui-limits.md`); ein Prozess des Nutzers, der die Terminalausgabe liest, kann damit entscheiden.

## Betrieb
1. `mcpwarden-gate approve --policy gateway.toml --init` legt das Verzeichnis (0700) und den Schlüssel (0600) an.
2. Policy: `approval = "inbox"`, optional `[gateway] state_dir = "..."`, `approval_timeout` kleiner als der Client-Timeout.
3. Entscheiden: `mcpwarden-gate approve --policy gateway.toml` (Terminal; Enter lehnt ab; ohne Terminal Exit 3) oder `mcpwarden-ui --policy gateway.toml --inbox`.
4. `mcpwarden-gate approve --list` zeigt offene Anfragen, ohne zu entscheiden.
