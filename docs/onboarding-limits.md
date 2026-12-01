# `mcpwarden-gate init / add / update`: Was das nicht kann

Die drei Onboarding-Befehle helfen dabei, einen neuen MCP-Server in die Policy aufzunehmen und im Lockfile zu verankern. Sie ersetzen weder das Gateway noch einen vollständigen Security-Audit.

## `init`

- **Es startet keinen Server.** `init` liest Client-Konfigurationen, schreibt eine Starter-Policy und druckt den nächsten Schritt. Ob ein Server tatsächlich ansprechbar ist, ob sein Binary heute dasselbe tut wie gestern, ob Abhängigkeiten sauber sind: unbekannt.
- **Die erzeugte Policy erlaubt nichts.** Alle Tool-Calls sind bis auf Weiteres verweigert. Die Policy enthält nur die Startbefehle aus den Client-Configs; Tools, Profile und Rechte fehlen, bis `add` und anschließend `review`/`derive` gelaufen sind.
- **`init` kennt nur die Orte der `scan`-Spec.** Was `scan` nicht findet, findet auch `init` nicht (Remote-Server, unbekannte Clients, Org-Configs). Leerer Bericht heißt „nichts gefunden", nicht „nichts installiert".
- **TOCTOU beim Schreiben.** Zwischen der Prüfung (`os.path.lexists`) und dem atomaren Schreiben kann jemand mit Schreibrecht auf das Verzeichnis einen Symlink anlegen. `_write_atomic` verwendet `os.replace` (kein `O_NOFOLLOW`). Das Risiko betrifft nur Verzeichnisse, auf die Dritte schreiben können; der eigene Home-Ordner ist typischerweise nicht betroffen.
- **`--force` überschreibt die bestehende Datei, aber nicht gescannte Client-Configs.** `init` prüft nicht, ob der `--policy-out`-Pfad zufällig mit einer gescannten Config übereinstimmt. Wer `--policy-out ~/.cursor/mcp.json --force` angibt, überschreibt die Cursor-Config.

## `add`

- **Quarantäne ist kein vollständiger Sandbox.** `add` startet den Server einmalig (`initialize` + `tools/list`), ohne Tool-Calls durchzulassen. Der Prozess läuft mit denselben Rechten wie der aufrufende Nutzer, hat Zugriff auf Dateisystem und Netzwerk und kann beliebige Nebeneffekte bei `initialize` erzeugen. Ein bösartiger Server kann bereits in der Initialisierungsphase schaden.
- **Nur Quarantäne-Prüfung, kein Policy-Overlay.** Der Quarantäne-Modus setzt kein temporäres `approval = "deny"`-Overlay über das Gateway; er umgeht es ganz. Tool-Calls während `add` gehen nicht durch das Gateway, aber es findet auch keine Approval-Prüfung statt. Laufende Gateway-Sessions sind davon getrennt.
- **Tool-Liste ist ein Schnappschuss.** Was `tools/list` beim ersten Start zurückgibt, wird gepinnt. Ein Server kann beim nächsten Start andere Tools anbieten (z. B. abhängig von Umgebungsvariablen, Dateisystem oder Netzwerk). Drift wird erst bei `update` sichtbar.
- **Tool-Fingerprints decken nur sichtbare Felder ab.** `tool_fingerprint` hasht Name, Beschreibung und `inputSchema`. Weitere Metadaten (z. B. `annotations`, vendor-spezifische Felder) gehen nicht in den Fingerprint ein und erzeugen kein `schema_changed` bei `update`.
- **Parallelität nicht gesichert.** Zwei gleichzeitige `add`-Aufrufe für verschiedene Server lesen und schreiben die Lockdatei ohne Datei-Lock. Der zuletzt schreibende Prozess gewinnt; der andere überschreibt seine Daten still. Workaround: `add` nur sequenziell aufrufen.
- **`env_passthrough`-Hinweise sind Heuristiken.** `add` meldet Env-Variablen, deren Name auf ein Geheimnis hindeutet (Muster: `key`, `token`, `secret`, …). Ein Geheimnis ohne verräterischen Namen wird nicht gemeldet. Ein falsch-positiver Hinweis erzeugt keine Fehlkonfiguration; er muss manuell in die Policy übernommen werden.
- **Client-Snippets sind Muster, keine fertige Config.** Die Ausgabe enthält nur den Gateway-Aufruf; `env_passthrough`-Variablen, Profile, Tool-Rechte und projekt-spezifische Optionen fehlen. Die Snippets müssen vor dem Einsatz geprüft und angepasst werden.

## `update`

- **`update` erkennt keine umbenannten Tools.** Ein Tool, das umbenannt wurde, erscheint als `removed` + `added`, nicht als `name_changed`. Das ist kein Fehler des Gateways, sondern eine Folge der namensbasierten Indizierung.
- **`description_changed` erscheint als `schema_changed`.** `tool_fingerprint` hasht Beschreibung und Schema gemeinsam; eine reine Beschreibungsänderung ist vom diff nicht von einer Schema-Änderung zu unterscheiden.
- **Dasselbe Parallelitätsproblem wie bei `add`** gilt auch für `update`: kein Datei-Lock auf die Lockdatei.

## Allgemein

- **Keine Sandbox, keine Isolierung.** Der Prozess, den `add`/`update` starten, läuft mit vollen Nutzerrechten. Das Gateway schützt laufende Clients, aber nicht den Onboarding-Vorgang selbst.
- **Terminal-Sichere Ausgabe, aber keine Garantie.** Server-Namen und Tool-Namen werden durch `_safe()` bzw. `scan.esc()` für das Terminal escaped (Steuer-, Format- und Bidi-Zeichen als `\uXXXX`). Policy-Autoren können trotzdem Strings wählen, die in der Ausgabe irreführend aussehen (Homoglyphen, sehr lange Namen).
- **`/dev/tty` muss vorhanden sein.** Ohne explizites `--yes` liest `add`/`update` die Bestätigung von `/dev/tty`. Ist das Gerät nicht vorhanden (z. B. in CI ohne Pseudo-TTY), wird die Bestätigung als abgelehnt gewertet (Exit 1). Für automatisierte Abläufe `--yes` verwenden.
- **Kein `/api/v1/servers`-Endpoint in dieser Stufe.** Das Dashboard zeigt noch keine „Server"-Seite. Der Endpoint ist in der Spec beschrieben und für eine spätere Stufe vorgesehen.
