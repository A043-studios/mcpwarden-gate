# Spec: Stufe 5a, `diff`, `explain` und Flow-Marke (C2, C3, UI-Folgefund)

Ziel: Änderungen an der Policy sichtbar und prüfbar machen (`diff`), Entscheidungen erklärbar machen (`explain`) und die Anzeige des Flow-Schutzes vervollständigen. Alles **nur lesend, ohne Netz, ohne Prozessstart**. Die Approvals-Inbox (UI-4a) ist **nicht** Teil dieser Stufe (sie braucht die Anbindung der `PendingQueue` im Gateway und eine eigene Sicherheitsbetrachtung).

Leitlinien: kein neues Laufzeit-Paket; Geheimnisse und `env`-Werte erscheinen nirgends (nur Namen; Start-Befehle maskiert mit `scan.protect_argv`); Ausgaben deterministisch; Steuer-/Bidi-Zeichen sichtbar gemacht (`logmodel.visible`); Fremdtexte (Server-/Toolnamen, Hosts) nie roh in Terminal oder SARIF.

---

# Teil 1: `mcpwarden-gate diff ALT NEU` (C3)

`mcpwarden-gate diff ALT.toml NEU.toml [--format text|json|sarif] [--out FILE|-] [--fail-on widening|changed|never]`
- Lädt beide Dateien mit `Policy.load` (strikt; Fehler in einer Datei → Exit 2 mit Klartext, nennt welche).
- Exit 0, wenn keine Änderung die `--fail-on`-Stufe erreicht; Exit 1, wenn doch (Standard `widening`); Exit 2 bei Fehlern. `never` gibt immer 0 (außer Fehler).
- `--out` wie bei `scan` (atomar, 0600, nie eine der beiden Eingaben überschreiben, vorhandene Datei nur mit `--force`).

## Änderungsarten und Stufen
Jede Änderung hat `kind`, `severity` (`widening` = mehr Rechte oder weniger Schutz, `changed` = prüfpflichtig ohne klare Richtung, `narrowing` = weniger Rechte oder mehr Schutz) und einen Pfad (z. B. `servers.fs.tools.write_file.effect`).

**widening:**
- neuer Server; jede Änderung von `trust` (siehe Review 5a, R2); neues `env_passthrough`-Element; `command` geändert (Start-Befehl, maskiert angezeigt; geänderte Argumente einzeln benannt)
- Tool-Policy: `effect` gesenkt (`destructive`→`state`→`communication`→`none`), `labels` entfernt oder verkleinert (z. B. `["U","D"]`→`["D"]`), `recipient_args` entfernt oder von leer auf nicht leer (siehe Review 5a, R1), `path_args` hinzugefügt, `owner_reply_ok` eingeschaltet, neue Tool-Policy mit schwächeren Werten als der Standard für `third_party` (Standard: kein Eintrag = schlimmster Fall)
- Profile: neues Profil mit Tools, Tool zu einem Profil hinzugefügt
- `egress_allow`: Eintrag hinzugefügt (jeder neue Host einzeln)
- `initial_labels`: Label entfernt
- Kontrollen: `pinning`, `least_privilege`, `egress`, `sanitise`, `flow`, `outbound_filter`, `circuit_breaker` von an auf aus; `approval` von `elicit`/`deny` auf `stamp`, von `deny` auf `elicit`
- Grenzen erhöht: `max_calls`, `max_calls_per_tool`, `max_rejected`, `approval_timeout`
- `owner` geändert (der Besitzer ist Empfänger ohne Freigabe): immer `widening`

**narrowing:** das Gegenteil, soweit es ein Gegenteil gibt (`trust` und das Befüllen von `recipient_args` haben keines; Server/Tool/Profileintrag/Host entfernt, Schutz eingeschaltet, Grenzen gesenkt, `approval` auf `deny`).

**changed:** `audit_log` (anderer Pfad; entfernt oder Nullgerät: widening, Review 5a R4), `lockfile`/`root` (jetzt widening, Review 5a R4; Hinweis „check the lock file“), Reihenfolge-unabhängige Umbenennungen (Server gleicher Start-Befehl unter neuem Namen: als entfernt + neu gemeldet mit Hinweis `renamed?`), unbekannte/zusätzliche Felder, `owner_reply_ok` ausgeschaltet bei gleichzeitig anderem Wert.

Wichtig: **Reihenfolge und Kommentare sind keine Änderung** (zwei semantisch gleiche Dateien → keine Findings, Exit 0). Mengen (`egress_allow`, Profile) vergleichen als Mengen.

## Ausgabe
- **Text:** gruppiert (widening zuerst), je Änderung eine Zeile mit Pfad, alt → neu (Werte gekürzt und sichtbar gemacht), Zusammenfassung (Zähler je Stufe), Hinweis bei `lockfile`-Änderung.
- **JSON:** `{"diff_version":1,"old":{"path","sha256"},"new":{"path","sha256"},"changes":[{"kind","severity","path","old","new","note"}],"summary":{"widening":N,"changed":N,"narrowing":N}}`, Schlüssel sortiert, `changes` sortiert nach (Stufe, Pfad, Art); `old`/`new` JSON-Werte (Strings sichtbar gemacht; Start-Befehle maskiert; `env`-Werte nie, nur Namen).
- **SARIF 2.1.0:** `tool.driver.name = "mcpwarden-gate"`, Regel-IDs `D001` (widening) , `D002` (changed), `D003` (narrowing); `level` `error`/`warning`/`note`; `locations` verweisen auf die NEU-Datei (`region.startLine` = Zeile des geänderten Schlüssels, wenn ermittelbar, sonst 1); Ergebnisse nur für widening und changed (narrowing optional als note).
- Deterministisch (gleiche Eingaben → gleiche Bytes), keine Zeitstempel.

## Abnahme Teil 1
Je Änderungsart (alle oben genannten) ein Test mit der richtigen Stufe; Reihenfolge/Kommentare → leer; Fehlerfälle (fehlende, ungültige, FIFO-/zu große Datei, strikte Policy-Fehler) → Exit 2; Geheimnisse in `command`/`env` nie im Klartext in text/json/sarif; Steuer-/Bidi-Zeichen in Namen sichtbar gemacht; `--fail-on`-Matrix; `--out`-Schutz; Determinismus; SARIF-Mindestschema; Symmetrie (diff(A,B) widening-Menge = diff(B,A) narrowing-Menge, bis auf `changed`).

---

# Teil 2: `mcpwarden-gate explain` (C2)

Zwei Betriebsarten, beide rein lesend.

## 2a. Trockenlauf: `explain --policy P --profile X --tool server.tool [--args JSON | --args-file FILE] [--labels U,D] [--calls N] [--schema FILE] [--format text|json]`
- Baut aus der Policy (und, falls vorhanden, der Lock-Datei: Status `pinned`/`unknown`; **ohne** Lock oder ohne Start der Server) ein `ToolInfo` und ruft **dieselbe `decide()`-Funktion** wie das Gateway auf (kein zweiter Entscheidungspfad; Test: für zufällige Eingaben ist das Ergebnis gleich dem von `Gateway`/`decide`).
- `--labels`: Labels der Session vor dem Aufruf (Standard: `initial_labels` der Policy); `--calls`: bereits ausgeführte Aufrufe (für `circuit_breaker`); `--schema`: ein `inputSchema` als JSON-Datei (ohne: Schema unbekannt = schemaloser Fall, wie im Gateway).
- Ausgabe: **Entscheidung** (`allow` | `deny` | `ask`), **Kontrolle**, **Grund** (derselbe Text wie im Gateway), danach **„Was würde das ändern“**: eine Liste konkreter Möglichkeiten, jede mit Kosten:
  - `least_privilege`: „Tool in Profil X aufnehmen“ (Policy-Zeile als TOML-Schnipsel) und Hinweis „erweitert das Profil“.
  - `egress_allowlist`: je blockiertem Host „Host zu `egress_allow` hinzufügen“ **mit Warnung** („jeder Host in der Allowlist darf Daten empfangen“), oder „`path_args`, falls das Feld ein Dateipfad ist“, oder „Empfängerfeld in `recipient_args` aufnehmen“, je nach Ursache.
  - `integrity`/`rule_of_two`: „gewollt: die Session hält U (und D) und der Aufruf ändert Zustand oder sendet. Optionen: eine Session/ein Profil ohne die untrusted Quelle verwenden, den Aufruf freigeben (Freigabe-Dialog), Tool-Wirkung (`effect`) prüfen“; **kein** Vorschlag, die Kontrolle auszuschalten.
  - `pinning`: „`review`, dann `lock`“.
  - `circuit_breaker`: Limit nennen.
  - `deny` wegen unbekanntem Argument: Schemafeld/`recipient_args`/`path_args` nennen.
- Die Vorschläge sind **Text**, die Policy wird **nie** geändert oder geschrieben.
- Exit 0 bei Entscheidung `allow`, 1 bei `deny`/`ask` (mit `--format json` immer 0 außer Fehler; die Entscheidung steht im JSON), 2 bei Fehlern (unbekanntes Tool, kaputte Argumente).

## 2b. Rückblick auf ein protokolliertes Ereignis: `explain --log PFAD --event s-<sid>-<seq> [--policy P]`
- Findet die Zeile im Log (Anker wie im Dashboard, auch `s-<sid>-i<index>` und `s-<sid>-<seq>-<n>`), zeigt Ereignis, Tool, Ergebnis, Kontrolle, Grund, `labels_before` → `labels`, Modus bei Freigaben, und denselben Block „Was würde das ändern“ (ohne `--policy` nur der erklärende Teil ohne TOML-Schnipsel).
- **Argumente stehen nicht im Log**: die Ausgabe sagt das ausdrücklich und führt keinen Trockenlauf aus.
- Unbekannter Anker → Exit 2.

## Abnahme Teil 2
Gleichheit mit `decide()` (parametrisierter Vergleich über alle Kontrollen: pinning, least_privilege, egress mit Hosts/`path_args`/Schema/ohne Schema, integrity, rule_of_two, circuit_breaker, approval-Modi); jeder Vorschlagstyp erscheint genau bei seiner Ursache; keine Policy-Datei wird geschrieben (Dateien 0400, Hash vor/nach); Geheimnisse in Argumenten nie in der Ausgabe (Argumentwerte werden nicht ausgegeben, nur Namen); feindliche Eingaben (Steuerzeichen in Toolnamen, riesige Argumente, kaputtes JSON) → Exit 2 ohne Traceback; Log-Rückblick (alle Anker-Formen, unbekannter Anker, v1-Zeilen); deterministisch.

---

# Teil 3: Flow-Marke im Modell und Dashboard
- `logmodel`: je Session zusätzlich `flow_trigger_seq` (erste Zeile mit `control` in {`rule_of_two`, `integrity`}) und `flow_trigger_control`; `rule_of_two_seq` bleibt unverändert (nur `rule_of_two`). `flow_trigger_in_view` wie `rule_of_two_in_view`.
- `mcpwarden-ui`: in der Session-Detailansicht die Karte „Flow-Schutz“ statt „Rule of Two“: „ausgelöst bei seq N (Kontrolle integrity|rule_of_two)“ bzw. „nicht ausgelöst“; der Label-Streifen markiert die Stelle des ersten Auslösers (wie bisher die Rule-of-Two-Marke), die Legende sagt es. Texte zeigen den Kontrollnamen, der Frontend-Code erfindet keine neuen Zustände.
- `report.py` bleibt **unverändert** (bitgleich; das Beispiel-Log enthält kein `integrity`), die Abweichung wird in `docs/report-limits.md` genannt.
- Tests: Modell (nur `integrity`, nur `rule_of_two`, beides, keins, Zeile außerhalb des Fensters), UI-API (die Felder liegen in `/api/v1/model` (`sessions[]`) und in der Session-Liste, nicht in der Ereignisseite `/api/v1/sessions/<sid>`), statische Prüfung des Frontends.

---

# Reihenfolge
Builder (Teil 1 bis 3) und Spec-Tester parallel, Merge, adversarialer Review, Fixer.

---

# Entscheidungen (Builder 5a)

Unklarheiten der Spec, wie sie umgesetzt wurden (Details und Grenzen: `docs/diff-explain-limits.md`).

**Kommandozeile**
- `command` bleibt ein einzelnes Positional; dahinter nimmt `files` (`nargs="*"`) die Dateien von `diff`: `diff ALT NEU` **und** `diff --old ALT --new NEU` (nicht gemischt, genau zwei, sonst Exit 2 über argparse). Gelesen wird mit `parse_intermixed_args`, damit Optionen zwischen den Positionalen stehen dürfen. Positionale Dateien bei anderen Befehlen: Fehler wie bisher.
- `--fail-on` hat keine feste `choices`-Liste mehr, sondern wird nach Befehl geprüft: `diff` widening|changed|never (Standard widening), alle anderen Befehle wie bisher critical|high|medium|low|info|never (Standard high). Ein falscher Wert beendet wie vorher mit argparse-Exit 2.
- `--format` bleibt text|json|sarif; `explain` lehnt `sarif` mit Exit 2 ab. Zusätzliche Flags: `--old`, `--new`, `--tool`, `--args`, `--args-file`, `--labels`, `--calls`, `--schema`, `--event` und, über die Spec hinaus, `--calls-tool N` (Zähler für das Tool-Limit des Circuit-Breakers; `--calls` setzt nur den Zähler der Session).
- `explain` schreibt nie (`--out` wird mit Exit 2 abgelehnt).

**diff**
- `Policy.load` ist in `load` (sicheres Lesen) und `Policy.from_bytes(path, data)` geteilt, damit Hash, Text (für Zeilennummern) und Policy aus denselben Bytes stammen. Rohwerte für `lockfile`, `audit_log` und `root` werden vor der Auflösung verglichen (zwei Dateien in verschiedenen Ordnern mit gleichem relativem `lockfile` sind gleich).
- Mehrere Änderungen am selben Pfad sind je ein Eintrag (je Host, je Element von `recipient_args`/`path_args`/`env_passthrough`/Profil-Tools). Art-Namen: `server_added|removed`, `trust_raised|lowered`, `command_changed`, `env_passthrough_added|removed`, `env_name_added|removed`, `env_value_changed`, `tool_effect_lowered|raised`, `tool_labels_reduced|extended`, `tool_recipient_arg_added|removed`, `tool_path_arg_added|removed`, `tool_owner_reply_enabled|disabled`, `tool_policy_added|removed`, `profile_tool_added|removed`, `profile_added|removed` (nur leere Profile), `egress_allow_added|removed`, `initial_label_added|removed`, `owner_changed`, `limit_raised|lowered`, `lockfile_changed`, `audit_log_changed`, `root_changed`, `control_off|on`, `approval_relaxed|tightened`.
- Labels: fällt irgendein Label weg, ist es `widening` (auch beim Tausch); nur Zusatz ist `narrowing`. `initial_labels` umgekehrt (Label weg = `widening`).
- Umbenennung: nur wenn Befehl, `trust`, `env`, `env_passthrough` und alle Tool-Einträge gleich sind; beide Einträge `changed`, Hinweis `renamed?`.
- SARIF: nur `widening` (D001, error) und `changed` (D002, warning) als Ergebnisse; alle drei Regeln stehen immer in `rules`. JSON-`path` und Texte sind sichtbar gemacht; `old`/`new` bei Befehlen sind maskierte Listen, bei `env` immer null.

**explain**
- Entscheidung: `ask` entspricht dem Verdict `approve` unter `controls.approval = "elicit"`; im JSON steht zusätzlich das rohe `verdict` und `approval_mode`.
- `status` (siehe Grenzen): ohne Lock-Datei `unlocked`; Server fehlt im Lock `new`; Start-Befehl weicht ab `changed`; Tool im Lock `pinned`, sonst `new`. Die Lock-Datei wird sicher gelesen (regulär, höchstens 4 MB); eine kaputte Lock-Datei ist Exit 2.
- Unbekanntes Tool: Fehler (Exit 2) nur bei unbekanntem Server, fehlendem Punkt, Steuerzeichen oder Länge über 160; ein Tool, das nirgends vorkommt, wird wie ein neues behandelt (so lässt sich auch „warum wäre ein neues Tool abgelehnt“ fragen). Ein nicht definiertes Profil ist kein Fehler (es erlaubt kein Tool; der Hinweis steht in der Ausgabe).
- Die Ursache bei Egress wird dem Grundtext von `decide()` entnommen (Präfixe als Konstanten in `explain.py`); die Zuordnung Host → Feld im Trockenlauf wiederholt nur die Klassifizierung der Felder mit denselben `sanitize`-Funktionen und entscheidet nichts.
- `--event`: gefunden wird über die Zeitleiste des Modells (`s-<sid>-<seq>`, `-<n>`, `-i<index>` als Zeilennummer in der Session); `load_model` prüft das Log, das Ergebnis erscheint nicht.


---

# Entscheidungen (Review 5a)

Befunde R1 bis R12 des Reviews, wie sie behoben wurden (Grenzen: `docs/diff-explain-limits.md`).

**diff, Richtung (R1 bis R4)**
- **`recipient_args` (R1).** Ein Aufruf mit nicht leerem `recipient_args` prüft weniger: bei bekanntem Schema werden die übrigen Felder nicht mehr auf Hosts gescannt, und `owner_reply_ok` wirkt nur dann (`is_owner_reply` verlangt eine nicht leere Liste). Deshalb: leer (oder kein Eintrag) auf nicht leer = `widening`, Hinweis „the other fields are no longer scanned for hosts“ (und, wenn `owner_reply_ok` gesetzt ist, „owner_reply_ok becomes effective“); ein entferntes Element = `widening`; nur Elemente zu einer bereits nicht leeren Liste = `narrowing`; nicht leer auf leer = `widening` (die Elemente sind entfernt). Die Art bleibt `tool_recipient_arg_added|removed`.
- **`trust` (R2).** Jede Änderung ist `widening` (Art `trust_raised|lowered` bleibt: `raised` = auf `internal`). Ohne Annotationen ist der Standard eines `internal`-Tools `destructive`, der eines `third_party`-Tools `communication` mit `integrity` nicht anwendbar; in keiner Richtung ist das ein Zugewinn an Schutz, den ein Vergleich zweier Dateien belegen könnte. Hinweis: Standardwerte für Tools ohne Eintrag ändern sich.
- **`internal`-Server (R3).** Der echte Standard kommt aus den Annotationen (unbekannt). Darum ist auf `internal`-Servern `widening`: ein entfernter Tool-Eintrag (`tool_policy_removed`), ein entferntes `effect`/`labels`-Feld (`tool_effect_unset`, `tool_labels_unset`) und ein auf der neuen Seite ungesetztes Feld. Ein hinzugefügter Eintrag oder ein hinzugefügtes Feld bleibt `changed` (`tool_policy_added`, `tool_effect_set`, `tool_labels_set`), wenn es den Standard von `third_party` (`communication`, `{U}`) nicht unterschreitet; unterschreitet es ihn (`effect` darunter, `U` fehlt), ist es `widening`. Auf `third_party`-Servern ändert sich nichts.
- **Pfade und Umgebung (R4).** `root_changed`, `lockfile_changed`, `env_name_added`, `env_value_changed` sind `widening` (der Lock-Pfad hebelt Pinning aus, `root`/`env` wählen, was der Server lädt). `audit_log` entfernt oder auf ein Nullgerät (`/dev/null`, `nul`) = `widening`; ein anderer Pfad = `changed`. `env_name_removed` bleibt `changed`. „Fehlend“ und „ausdrücklich auf dem Standardwert“ sind keine Änderung: `lockfile` `mcp.lock.json`, `root` `.` (Pfade werden mit `os.path.normpath` verglichen, `./mcp.lock.json` gleicht `mcp.lock.json`).
- **Laufzeit (R5).** Die Umbenennungs-Erkennung berechnet die Signatur jedes Servers einmal und paart über `dict[Signatur -> Namen]` in sortierter Reihenfolge (linear, bisher quadratisch).
- **`diff --out` (R9).** Geschützt (auch mit `--force`): die beiden Eingaben, `lockfile` und `audit_log` beider Policies, bei einem `audit_log`-Verzeichnis das Verzeichnis und alles darin.

**Kern (R6, R8)**
- **Logdateien lesen (R6).** `evidence` öffnet jede Logdatei mit `O_NONBLOCK|O_NOFOLLOW`, prüft `fstat` (`S_ISREG`) und liest höchstens `MAX_LOG_FILE_BYTES` (1 GiB). Verstößt eine Datei: Datei-Modus = `OSError` (die Aufrufer melden Exit 2 mit Klartext, `report`, `explain`) bzw. in `evidence` Exit 2; Verzeichnis-Modus = die Datei wird übersprungen und als Problem `file_skipped: NAME (Grund)` gemeldet (Modell: `chain.ordered`; `load_log` ohne Modell: Eintrag in der Liste der nicht lesbaren Zeilen, damit nichts still verschwindet; `evidence --seal` verweigert dann ohne `--force`). Normale Dateien lesen sich bitgleich wie zuvor. Ein Symlink als Logdatei wird nicht mehr verfolgt.
- **Ladefehler (R8).** Fehlermeldungen von `config.py` nennen Feldpfad und Typ (`command: expected a list of strings, element 3 is int`), nie den Wert. Ein unbekannter Schlüsselname darf stehen (mit „did you mean“), gekürzt auf 60 Zeichen und sichtbar gemacht. Alle Befehle fangen einen Ladefehler ab (Exit 2, kein Traceback).

**explain**
- **Pfadvorschlag (R7).** `path_args` wird nur vorgeschlagen, wenn der Wert wie ein lokaler Pfad aussieht (lokal geprüft, der Wert wird nie gezeigt): beginnt mit `/` (nicht `//`), `./`, `../`, `~/` oder `X:\`, enthält weder `://` noch Zeilenumbruch, höchstens zwei Wörter, kürzer als 1024 Zeichen. Der Vorschlag trägt die Warnung, dass in einem `path_args`-Feld eingebettete Adressen nicht mehr erkannt werden. Für Freitext kommt stattdessen nur „Feld ist ein Empfänger: `recipient_args`“.
- **Server nicht gestartet (R10).** Weicht der Start-Befehl vom Lock ab oder fehlt der Server im Lock, kommt zusätzlich der Hinweis „server not started: ... (the gateway would answer: unknown tool)“ (JSON: `hints`). `decision`, `control` und `reason` bleiben das Ergebnis von `decide()`.
- **Sprache und Schnipsel (R12).** Die Ausgabe ist Englisch (auch die Ereignisarten des Rückblicks). Ein verweigerter Symlink (`--args-file`, `--schema`, Lock-Datei) meldet „symlink not followed“. Ein TOML-Schnipsel für eine bestehende Tabelle trägt keine Kopfzeile, sondern die Zeile „# addition in [servers.S.tools.T]“; für eine neue Tabelle bleibt die Kopfzeile.

**UI (R11)**: `undefined` ist für `flow_trigger_seq`, `flow_trigger_control` und `flow_trigger_in_view` zulässig (ältere Modelle bleiben darstellbar); die Karte „Flow-Schutz“ zeigt dann „keine Angabe“, bei `null` „nicht ausgelöst“.
