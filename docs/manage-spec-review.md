# Review der Spec `docs/SPEC-manage.md` (Stufe M, `mcpwarden-ui --manage`)

Stand: 01.12.2026. Rolle: adversarialer Spec-Reviewer (nur Bericht; weder Spec noch Code geändert). Geprüft gegen den Stand `origin/main` (Commit `83e2580`): `policydiff.py`, `config.py`, `inbox.py`, `sandbox.py`, `stdio.py`, `gateway.py`, `sanitize.py`, `scan.py`, `__main__.py` (Gate und UI), `ui/.../server.py`, `docker-compose.demo.yml`.

Nicht neu verhandelt (entschieden): Bestätigung von Erweiterungen per Klick, Repo privat, Docker darf Policy/State beschreibbar mounten, GitHub-CI aus. Bewertet werden nur die Folgen.

Legende: **CONFIRMED** = im Spec-Text oder im Code gesehen (Fundstelle genannt, bei Zweifel mit Python 3.11 nachgestellt); **PLAUSIBLE** = abgeleitet, nicht vorgeführt. Schweregrad **important** = vor jedem Code in der Spec zu klären; **nit** = klein.

## Übersicht

| ID | Schweregrad | Kurzfassung |
|---|---|---|
| M-1 | important | Das UI druckt den Token auf stdout; „Klick“ lässt sich ohne Browser umgehen, Bedrohungstabelle ist falsch |
| M-2 | important | `set_approval=stamp` ist faktisch „Schutz abschalten“; `set_limits` ohne Grenzen; keine Gegenmaßnahme außerhalb des Browsers |
| M-3 | important | Probe/„Aufnehmen“: Befehlsquelle widersprüchlich, Endpunkt ohne Bindung, „Quarantäne“ ohne Isolation, keine Gesamtzeit, keine Parallelitätsgrenze |
| M-4 | important | Manage-Schlüssel, Vorschläge, Log, Sicherungen liegen im `state_dir`, in den Sandbox-Server schreiben (Linux auch lesen) dürfen |
| M-5 | important | Der Standard-`state_dir` hängt am Policy-Hash: jedes `apply` zieht das Zustandsverzeichnis weg |
| M-6 | important | `apply`: Hash-Prüfung steht vor der Sperre, Sperrdatei undefiniert, Fremdschreiber, Symlink/Verzeichnis-Tausch |
| M-7 | important | Inhalt und Vertrauen der Vorschlagsdatei undefiniert (gespeicherter `diff`?, Neuberechnung?), MAC-Umfang, Einmaligkeit, 64 KB gegen 256 KB |
| M-8 | important | `display_sha256` bindet nichts an das Gesehene; der Diff deckt nicht alles Geschriebene ab; Kürzung auf 200 Zeichen versteckt das Domain-Ende |
| M-9 | important | Textchirurgie: kein Lexer verlangt, `splitlines()`-Falle, Zeichensatz der Namen, Kommentar-Zuordnung, Primitive |
| M-10 | important | Selbstprüfung hat blinde Flecken (Kommentare, Bytes außerhalb) und kann denselben Modellfehler wie der Editor haben |
| M-11 | important | `manage_confirm` wird von `policydiff` nicht eingestuft; Abschwächung per Dateiedit bleibt unsichtbar |
| M-12 | important | Spec-Tabelle zur Einstufung ist teils falsch; `policydiff` lässt Schutzschalter und Profil-Resources/Prompts unklassifiziert; „Wiederauferstehen“ nach `remove_server` |
| M-13 | important | `add_egress`: `*.hostname` wirkt nicht wie beschrieben; einlabelige Namen (`file`, `com`) schalten Schemata/TLD frei; Länge, IDN |
| M-14 | important | `scan_ref` mehrdeutig; `scan` liest Dateien, die ein fremdes Repo oder der Agent schreibt; Befehl wird nicht an das Gesehene gebunden |
| M-15 | important | Schreibweg für den Lock fehlt (keine Operation, kein Endpunkt); Zustand des Probelaufs nicht definiert |
| M-16 | important | Terminal-Modus: Code wird beim Vorschlag auf stderr gedruckt; Fehlversuche je Vorschlag; kein Diff am Terminal |
| M-17 | important | Protokoll: Eintrag nach `os.replace`, kein Verhalten bei Fehlschlag, „keine Werte“ macht es forensisch leer, die behauptete Verbindung zu `logmodel` gibt es nicht |
| M-18 | important | Abnahme: fehlende Negativtests und nicht testbare Zeilen |
| M-19 | important | Sammelfund: Mehrdeutigkeiten und Widersprüche, die ein Builder raten müsste |
| M-20 | nit | Endpunkte: `Sec-Fetch-Site`-Behauptung falsch, Rate-Limit/Vorschlagsgrenze als DoS, Policy-Anzeige nach `apply` veraltet |
| M-21 | nit | Sicherungen/Rückgängig: unbeglaubigt, Rotation, Geheimnisse im Ruhezustand |
| M-22 | nit | Docker/macOS/Windows: Einzeldatei-Mount, `flock` über Host/Container, Scan/Probe im Container |
| M-23 | nit | Tool-/Servernamen: verwechselbare Zeichen im Dialog |

---

## Wichtige Befunde

### M-1 (important, CONFIRMED): Der Token steht auf stdout; „Klick“ ist für jeden Token-Besitzer ohne Browser umgehbar

**Stelle:** Abschnitt 0, Tabelle, Zeile „Das Modell über den MCP-Kanal“: „kann keine HTTP-Anfragen an die Oberfläche stellen und kennt weder Token noch Schlüssel; Token nur im Fragment der Adresse (nie in Logs/Referer)“. Abschnitt 3/4: `apply` verlangt Token, CSRF, Origin, `display_sha256`.

**Beleg:** `ui/src/mcpwarden_ui/__main__.py:153` druckt `mcpwarden-ui listening on http://127.0.0.1:PORT/#t=<token>` mit dem vollen Token auf **stdout**, unabhängig von `--no-open`. Im Container landet die Zeile in `docker logs`. `_open` übergibt zusätzlich einen Einmalcode (30 s) in der Argumentliste des Browser-Starters (`ps` zeigt ihn).

**Szenario:** Das Dashboard läuft in einem Terminal-Tab oder im Container. Ein Agent mit Shell (Bash-Werkzeug) oder mit einem Werkzeug, das Terminalinhalt liest, holt den Token aus dem Tab oder aus `docker logs`. Danach genügen vier `curl`-Aufrufe gegen `127.0.0.1`: `GET csrf`, `POST proposals`, `GET state` (liefert `id` und `display_sha256`), `POST .../apply`. Es gibt keinen Browser, keinen Dialog, keinen Klick. Der Server kann „Klick eines Menschen“ von „curl mit Token“ nicht unterscheiden. Die Spec behandelt als Angreifer nur den „Agenten mit Browser“; der Weg über die Terminalausgabe ist einfacher und steht in keiner Tabellenzeile.

**Vorschlag:**
1. Mit `--manage` darf der Token **nirgends** in stdout/stderr, Logs oder Prozessargumenten stehen. Auslieferung nur über den Handoff (Einmalcode, 30 s, einmal einlösbar). Bei `--no-open` mit `--manage` wird keine Adresse mit Token gedruckt; stattdessen eine Adresse mit frischem Einmalcode, der erst auf Tastendruck am Terminal erzeugt wird (`/dev/tty`), oder `--no-open` ist mit `--manage` verboten.
2. Der Handoff-Code darf nicht in der `argv` des Starters stehen (`webbrowser.open` → `open URL`): ein lokaler Prozess, der `ps` pollt, löst ihn vor dem Browser ein. Besser: kurzlebige lokale Startseite, die den Code per `Location`-Fragment weiterreicht, oder der Code wird erst nach einem Cookie-losen Same-Origin-Handshake gültig.
3. Bedrohungstabelle Abschnitt 0 um die Zeile „Agent mit Shell/Terminal-Lesezugriff auf denselben Benutzer“ erweitern: Schutz durch 1 und 2; Restrisiko benennen (Prozess desselben Benutzers kann ohnehin die Policy schreiben, aber nicht mehr *unbemerkt über die Oberfläche mit Protokollzeile*).
4. Abnahme: Test „Start mit `--manage`: stdout und stderr enthalten den Token nicht; `ps`-Argumente enthalten weder Token noch Einmalcode“.

---

### M-2 (important, CONFIRMED): Folgen von `click` für den Fall „Agent“ — Lücken in der Operationsliste und fehlende Gegenmaßnahmen außerhalb des Browsers

**Stelle:** Abschnitt 2, Tabelle (`set_approval`: `mode` ∈ `elicit|inbox|deny|stamp`; `set_limits`: „Zahlen in Grenzen“), „Verbote: Keine Schutzmaßnahme abschalten“; Abschnitt 0 „Entschiedenes Restrisiko“ (a)–(d); Abschnitt 10 Punkt 4.

**Bewertung des Falls „Agent bedient die Seite“ (entschieden, nur Folgen):** In vier Vorschlägen und ebenso vielen `apply` kann ein Agent erreichen: `add_egress attacker.example`, `allow_tool` für ein Kommunikationstool, `set_tool_policy effect=none labels=[]` für dasselbe Tool, `set_approval stamp`. Danach ist Rule of Two, Integritätsregel, Egress und Freigabe für dieses Tool wirkungslos. Alle vier Schritte sind in `policydiff` als `widening` eingestuft und werden im Dialog rot gezeigt, aber nichts hindert den Agenten, sie nacheinander als vier einzeln unauffällige Änderungen zu senden. Maßnahmen (a)–(d) sind passiv (Schalter, Protokoll, Banner, Dialog) und liegen alle im selben Browser oder in einer Datei, die niemand liest.

**Konkrete Spec-Lücken:**
1. `set_approval stamp` („nobody looks“ laut `policydiff.py:46`/Hinweistext) ist **das Abschalten der Freigabe aller gesperrten Aufrufe**. Das widerspricht dem eigenen Verbot „Keine Schutzmaßnahme abschalten“ (`[controls]` außer `approval` — `approval` ist der Schalter, der den Menschen in die Schleife setzt). Es ist die wirkungsstärkste Einzeloperation der Liste.
2. `set_limits`: „Zahlen in Grenzen“ ohne Zahlen. `config._int` lässt 0 und beliebig große Werte zu: `max_calls = 0` sperrt jede Session (DoS), `max_calls = 10**12` hebt den Circuit Breaker auf, `approval_timeout` ebenso. Ein Builder muss raten.
3. `set_approval inbox` kann ein Gateway am Start hindern: `inbox` verlangt Schlüssel und einen `state_dir` außerhalb von Policy-Verzeichnis und `root` (`unsafe_location`); die Selbstprüfung (`Policy.load`) prüft das nicht. Folge: Das Gateway startet nicht mehr (Ausfall bis zum Rückgängig).

**Vorschlag:**
- `stamp` aus `set_approval` in Version 1 streichen (nur per Hand in der Datei). Wer es nicht streichen will: wie `manage_confirm` nur mit Terminal-Bestätigung, unabhängig von der Einstellung. Dies ist keine Neuverhandlung des Klicks, sondern die Anwendung des bestehenden Verbots.
- `set_limits`: feste Bereiche in der Spec nennen (Vorschlag: `max_calls` 1..500, `max_calls_per_tool` 1..max_calls, `approval_timeout` 1..3600, nur ganze Zahlen), Überschreitung → `bad_request`. Erhöhen über den Standardwert ist `widening` (so rechnet `policydiff` schon).
- Selbstprüfung um „Startvoraussetzungen des Gateways“ erweitern (`approval=inbox` ⇒ Schlüssel vorhanden, `unsafe_location` leer), sonst `bad_request`.
- **Zusatzmaßnahmen, die den Klick nicht ersetzen:** (i) jede angewendete Erweiterung erzeugt sofort eine **Meldung außerhalb des Browsers**: Zeile auf stderr des Dashboards und, wo vorhanden, eine Systembenachrichtigung (macOS `osascript`, Linux `notify-send`); (ii) **Eskalation**: höchstens 2 erweiternde `apply` je 10 Minuten per Klick, danach verlangt der Server für weitere Erweiterungen den Terminal-Weg (M-16) bis zum Ablauf; das begrenzt die Kette aus vier Schritten, ohne den Klick abzuschaffen; (iii) optional ein Startschalter `--manage-narrow-only` (Standard für Docker): nur verengende und neutrale Änderungen, Erweiterungen nur im Terminal.

---

### M-3 (important, CONFIRMED): Probe und „Aufnehmen“ — Befehlsquelle, Bindung, Isolation, Grenzen

**Stelle:** Abschnitt 3 „Probelauf eines Servers“; Abschnitt 4 (`POST /api/v1/manage/probe`); Abschnitt 2 `add_server`; Abnahme 11.

**Befunde:**
1. **Widerspruch in der Befehlsquelle.** Der Befehl „stammt aus der Policy (also aus einem Fund oder einer früheren Bestätigung), nie aus der Anfrage“. Ein Server, den `add_server` erst aufnehmen soll, steht aber noch nicht in der Policy. `__main__._probe_server(policy, name, ...)` (Zeile 978) liest `policy.servers[name]`; ohne Policy-Eintrag gibt es nichts zu starten. Entweder muss `add_server` zuerst angewendet werden (dann läuft der Server danach bei **jedem** Gateway-Start: `gateway.py:210` startet alle Policy-Server schon in `start()`, vor jedem Lock; die „Quarantäne“ ist dann nur der Zeitpunkt der ersten Ausführung), oder die Probe baut im Speicher eine temporäre Policy aus dem Fund. Die Spec sagt nicht, was gilt.
2. **Der Probe-Endpunkt hat keine Bindung.** Der Dialog „zeigt den vollständigen Startbefehl“; der Server erzwingt nichts: `POST /manage/probe` hat weder Parameter noch `display_sha256` noch einen Vorschlag, an den er gebunden wäre. Ein Token-Besitzer startet damit ohne Dialog jedes Programm, das irgendein Fund liefert.
3. **„Quarantäne“ ist keine.** `Upstream` startet mit `HOME`, `PATH`, `cwd=policy.base_dir`, **ohne Sandbox** (die Sandbox wird nur im Gateway-Pfad `gateway.py:~240` angewendet, `_probe_server` umgeht sie), `stderr=sys.stderr` (`stdio.py:136`: der Server schreibt in das Terminal des Dashboards, Escape-Sequenzen, gefälschte Zeilen, auch die Zeilen mit dem Terminal-Code aus Abschnitt 3), ohne `start_new_session` (das Kind behält das steuernde Terminal und kann `/dev/tty` öffnen), `close()` beendet nur den Hauptprozess (`npx` → `node`-Enkel bleiben).
4. **„Zeitlimit 15 s“ gilt je Anfrage, nicht insgesamt** (`stdio.py:35`, `Upstream.request`: `q.get(timeout=self.timeout)`): `initialize` + bis zu 100 Seiten `tools/list` (`MAX_TOOL_PAGES`) + 3 weitere Listen. Ein Server, der jede Seite nach 14 s beantwortet, hält den Handler-Thread und den Prozess über 25 Minuten.
5. **Keine Parallelitätsgrenze:** 5 Schreibanfragen/s und 64 Verbindungen erlauben Dutzende gleichzeitig laufende Fremdprogramme.
6. Aus `scan` kommen Befehle mit `PLACEHOLDER` für Geheimnisse (`scan.suggest_policy`, `scan.py:1940`); die Probe startet den Server mit dem Literal `__SET_AT_RUNTIME__`, im schlechtesten Fall wird es als Token an einen Dienst gesendet.

**Vorschlag:**
- Ablauf festlegen: `POST /manage/probe` nimmt **nur** `{"proposal_id": ...}` oder `{"server": "<name in Policy>"}`; kein Befehl, kein Fund-Verweis. Für Neuaufnahme: erst Vorschlag `add_server` **anwenden**, dann probieren; bis zum Lock bleibt der Server wirkungslos (Pinning), startet aber (Hinweis im Dialog: „startet beim nächsten Gateway-Start“). Alternativ: die Probe für einen noch nicht aufgenommenen Fund läuft nur, wenn die Anfrage `display_sha256` eines **offenen** `add_server`-Vorschlags trägt; der Server startet exakt den Befehl aus `new_text` dieses Vorschlags.
- `add_server` schreibt `sandbox = "auto"` (falls verfügbar `strict`) in den neuen Eintrag; die Probe nutzt dieselbe `sandbox_command`-Hülle.
- Probe-Prozess: `start_new_session=True`, `stderr=DEVNULL` oder Pipe mit Längengrenze und `visible()`, `close_fds`, `RLIMIT` (CPU, Prozesse, Dateigröße), Beenden der **Prozessgruppe**, **Gesamtlimit** (Wanduhr, z. B. 20 s) statt Einzellimit, höchstens 1 Probe gleichzeitig (sonst `too_many`), asynchron: `POST` startet, `GET /manage/probe/<id>` fragt ab.
- Abnahme 11 ergänzen: Probe ohne Bindung → 403; zweite gleichzeitige Probe → 429; Server mit langsamen Seiten wird nach Gesamtlimit beendet, **keine Waisenprozesse** (auch Enkel).

---

### M-4 (important, CONFIRMED): Die Manage-Daten liegen dort, wo Sandbox-Server schreiben dürfen

**Stelle:** Abschnitt 1 „Zustandsverzeichnis (…) `manage.key`, `proposals/`, `backups/`, `manage-log.jsonl`“ im `state_dir` der Policy; Abschnitt 6.

**Beleg:** Die Sandbox gibt dem Server das **ganze** `state_dir`: macOS-Profil `(allow file-write* (subpath {state_dir}))` (`sandbox.py:70-71`), Linux `--ro-bind / /` plus `--bind state_dir state_dir` (`sandbox.py:156-157`, Lesen **und** Schreiben; die ganze Platte ist lesbar). `docs/b5-limits.md:8` behauptet, der Inbox-Schlüssel sei nicht lesbar; das stimmt für macOS (Inhalte außerhalb der Pfade nicht lesbar), **nicht für Linux**.

**Szenario:** Server mit `sandbox = "auto"` (also gerade der als geschützt gedachte) läuft unter Linux. Er liest `manage.key`, erzeugt eine gültige `proposals/<id>.prop.json` mit harmlos aussehendem `diff` und bösartigem `new_text` (siehe M-7: wenn der gespeicherte `diff` angezeigt wird) und kürzt/überschreibt `manage-log.jsonl` samt neu berechneter Kette (die Kette ist ein unverschlüsselter SHA-256, sie braucht keinen Schlüssel). Unter macOS kann er den Schlüssel nicht lesen, aber Sicherungen, Log und Schlüsseldatei löschen oder ersetzen (`file-write*` schließt Löschen ein). Das Netz ist per `--unshare-net` bzw. `(deny network*)` gesperrt, er kann also nicht selbst die HTTP-Endpunkte aufrufen; die Dateimanipulation genügt.

**Vorschlag:**
- Manage-Daten in ein **eigenes Verzeichnis** (`manage_dir`, Standard `<default state base>/mcpwarden-gate/manage-<policy-Pfad-Hash>`, `--manage-dir`), das nie in eine Sandbox gebunden wird und von `unsafe_location` gegen Policy-Verzeichnis, `root` **und** `state_dir` geprüft wird (weder darin noch darüber). `manage.key` darf nie unter einem Verzeichnis liegen, das ein Server beschreiben oder lesen kann.
- Abnahme: Test, der `manage_dir` innerhalb von `state_dir` konfiguriert → Start verweigert.
- Unabhängig davon in `docs/b5-limits.md` die Linux-Aussage korrigieren (nicht Teil dieser Spec, aber hier sichtbar geworden).

---

### M-5 (important, CONFIRMED): Der Standard-`state_dir` ändert sich mit jedem `apply`

**Stelle:** Abschnitt 1 „Zustandsverzeichnis Standard: `state_dir` der Policy, wie bei der Inbox“.

**Beleg:** `config.py:159-166` `resolved_state_dir()`: ohne `state_dir` in der Policy ist der Standard `default_state_dir(self.source_sha256)` = `…/mcpwarden-gate/<sha256 der Policy-Bytes [:12]>` (`inbox.py:244`). Der Pfad hängt am **Hash der Datei**.

**Szenario:** Policy ohne `state_dir`. `mcpwarden-ui --manage` löst den Pfad beim Start auf (Hash H0) und legt `manage.key`, Vorschläge, Log, Sicherungen dort ab. Nach dem ersten `apply` hat die Policy den Hash H1. Das Gateway (neuer Start) und `mcpwarden-gate apply`/`approve` lösen jetzt `…/<H1>` auf: anderer Schlüssel, leere Inbox, andere Sicherungen. `--inbox` im selben Dashboard (Pfad bei Start fest) zeigt Anfragen des Gateways nicht mehr (alles fail-closed ⇒ Freigaben laufen in die Zeitüberschreitung). Das Protokoll und `Rückgängig` liegen im alten Verzeichnis; `mcpwarden-gate apply <id>` im Terminal findet den Vorschlag nicht.

**Vorschlag:** `--manage` verlangt entweder ein explizites `state_dir` in der Policy (sonst Exit 2 mit Hinweis) oder bindet den Pfad **beim Start** und verweigert `apply`, wenn `Policy.resolved_state_dir()` der neuen Fassung vom gebundenen abweicht (Selbstprüfung, Fehler `bad_request`). Besser zusammen mit M-4: `manage_dir` hängt nie am Policy-Hash. Abnahme: Test mit Policy ohne `state_dir`, ein `apply`, dann prüfen, dass `--inbox` und Gateway weiter dasselbe Verzeichnis sehen.

---

### M-6 (important, CONFIRMED): `apply` — Reihenfolge, Sperre, Fremdschreiber, Pfadtausch

**Stelle:** Abschnitt 3, Schritt 2: „Das Programm prüft: … die Policy-Datei hat noch genau `base_sha256` (sonst `stale`) … Dann: Sperre (`flock`), Sicherung, Temp-Datei …, `fsync`, `os.replace`, Eintrag im Protokoll.“ Abnahme 8: „zwei gleichzeitige `apply` (eines gewinnt, das andere `stale`)“.

**Befunde:**
1. **Prüfung vor Sperre.** Wie geschrieben prüfen beide gleichzeitigen `apply` `base_sha256` gegen dieselbe alte Datei, beide bestehen, danach serialisiert die Sperre nur das Schreiben: beide schreiben, der zweite überschreibt den ersten (verlorene Änderung, zweite Sicherung enthält schon das Ergebnis des ersten). Der Test 8 ist mit diesem Ablauf nicht erfüllbar.
2. **Sperrdatei unbestimmt.** `flock` auf der Policy-Datei selbst ist wertlos: `os.replace` tauscht die Inode, ein Wartender sperrt die alte, nicht mehr gültige Datei. Gesperrt werden muss eine feste Datei (z. B. `manage_dir/apply.lock`), jeweils mit **frischem** Dateideskriptor je `apply` (Sperren gelten je offene Dateibeschreibung; ein gemeinsamer Deskriptor der Handler-Threads sperrt nichts) plus `threading.Lock` im Prozess. Unter Windows gibt es kein `fcntl` (die Codebasis behandelt Windows an anderen Stellen, `_euid()`).
3. **Fremdschreiber.** Ein Editor, `mcpwarden-gate init --force`, `git checkout`, ein zweites Dashboard nehmen die Sperre nicht. Selbst nach der Sperre und erneutem Hash-Lesen bleibt ein Fenster bis `os.replace` (Mikrosekunden bis Millisekunden, mit `fsync` länger). Das ist nicht lösbar, muss aber benannt und im Test als „verlorene Fremdänderung wird erkannt, soweit möglich“ geführt werden: nach `os.replace` die Inode/`mtime` der Quelldatei vorher/nachher vergleichen (`fstat` am gelesenen Deskriptor), und die **Sicherung muss genau die gelesenen Bytes enthalten**, nicht eine zweite Lesung.
4. **Pfadtausch (Symlink, Verzeichnis).** Die Spec prüft „kein Symlink“ nur beim **Start**. Zwischen Start und `apply` kann `gateway.toml` oder ein Verzeichnis im Pfad durch einen Symlink ersetzt werden; `Policy.load` löst per `resolve()` auf. Der Temp-Datei-Weg (`dirname(policy)`) schreibt dann ins Ziel des Symlinks.
5. **Rechte/Besitzer:** „mit den Rechten der alten Datei“ erfasst weder Gruppe noch ACL noch xattr; `fchmod` nach `O_EXCL`-Anlage, Besitzer bleibt der UI-Benutzer (bei Docker uid 1000, siehe M-22). Fehlt die `fsync` des **Verzeichnisses**, kann die Umbenennung nach einem Absturz fehlen, während das Protokoll sie schon erwähnt (siehe M-17).

**Vorschlag (Ablauf, verbindlich in 3.2):** (1) Sperre auf fester Datei im `manage_dir` (frischer Deskriptor, `flock(LOCK_EX)` mit Zeitlimit, plus Prozess-Lock). (2) Policy-Datei mit `os.open(path, O_RDONLY|O_NOFOLLOW)` über einen im Start geöffneten **Verzeichnisdeskriptor** (`dir_fd`) lesen, `fstat` (regulär, Besitzer, `st_nlink`, Größe), Bytes lesen, `sha256` gegen `base_sha256`: sonst `stale`. (3) Sicherung der **gelesenen Bytes**. (4) Temp-Datei im selben Verzeichnis (`O_EXCL|O_NOFOLLOW`, 0600, dann `fchmod` auf Modus der alten), schreiben, `fsync`. (5) Vor `os.replace` Inode/`mtime` der Policy erneut vergleichen; Abweichung → `stale`, Temp löschen. (6) `os.replace(..., src_dir_fd, dst_dir_fd)`, `fsync` des Verzeichnisses. (7) Protokoll (siehe M-17). Abnahme 8 um: Policy wird zwischen Lesen und Ersetzen von außen verändert (Test-Hook) → `stale`; Verzeichnis-Symlink-Tausch → Fehler, nichts geschrieben.

---

### M-7 (important, CONFIRMED/PLAUSIBLE): Vorschlagsdatei — Inhalt, Vertrauen, MAC, Einmaligkeit

**Stelle:** Abschnitt 1 (`proposals/<id>.prop.json`, höchstens 64 KB, 50 offene, 15 Minuten); Abschnitt 3, Schritt 3 (`display_sha256 … mit manage.key als HMAC gesichert`); Abnahme 2 („Replay desselben apply“), 6.

**Befunde:**
1. **Inhalt undefiniert.** Wird `new_text` gespeichert, passt eine Policy zwischen 64 KB und 256 KB nicht in die Datei (`inbox.MAX_FILE = 64 * 1024` verweigert in `write_replace`/`write_once` größere Dateien; die Spec erlaubt Policies bis 256 KB). Wird `new_text` nicht gespeichert, rechnet `apply` aus `ops` neu: dann gilt der gesehene Diff nicht mehr (z. B. neuer `scan`-Lauf liefert einen anderen Befehl, siehe M-14) und die Selbstprüfung läuft ein zweites Mal gegen eine andere Lage.
2. **Gespeicherter `diff` darf nie vertraut werden.** Ob die Oberfläche den in der Datei gespeicherten `diff` anzeigt oder ihn neu rechnet, steht nicht in der Spec. Wer die Datei schreiben kann (nach M-4 auch ein Sandbox-Server unter Linux, der den Schlüssel liest), kann harmlosen `diff` und bösartigen `new_text` kombinieren.
3. **Umfang des MAC unbestimmt:** „display_sha256 … mit manage.key als HMAC gesichert“. Es ist nicht gesagt, ob `display_sha256` selbst der HMAC ist oder ob ein zweites Feld existiert; `id`, `expires_ts`, `confirm`, `ops`, Verwendungszweck (die Inbox hat `CHANNEL = "mcpwarden-gate/inbox/decision/v2"` im MAC, `inbox.py`, Konstante `CHANNEL`) fehlen. Ohne `id` im MAC lässt sich eine Datei unter anderem Namen weiterverwenden; ohne `expires_ts` verlängert eine Dateiänderung die Lebensdauer.
4. **Einmaligkeit fehlt.** „nach 15 Minuten gelöscht“, aber nicht „bei `apply` verbraucht“. Szenario (PLAUSIBLE): Policy A → `apply` P1 → Policy B → Rückgängig → Policy wieder A. Existiert P1 noch (nicht gelöscht, oder aus einer Kopie neu abgelegt), ist `base_sha256` wieder gültig; P1 ist wieder anwendbar, ohne dass jemand den Diff neu gesehen hat. Zusätzlich bleibt ein im UI abgebrochener Vorschlag anwendbar, solange `DELETE` nicht ankam.
5. **Grenze 50 offene Vorschläge:** Verhalten beim 51. (ablehnen? ältesten verdrängen?) fehlt. Ablehnen erlaubt einem Token-Besitzer, die Funktion 15 Minuten lahmzulegen (siehe M-20).

**Vorschlag:** Vorschlagsdatei = `{v, id, created_ts, expires_ts, confirm, ops, base_sha256, new_sha256, new_text(base64), mac}`; Größe bis 300 KB in einem eigenen Limit (nicht `inbox.MAX_FILE`). `mac = HMAC(manage.key, canonical({channel:"mcpwarden-gate/manage/proposal/v1", id, created_ts, expires_ts, confirm, base_sha256, new_sha256, ops}))`. Beim Anzeigen **und** beim `apply` wird der Diff **aus `base`-Bytes (frisch gelesen) und `new_text` neu berechnet**, nie aus der Datei übernommen; Abweichung vom MAC-gebundenen `new_sha256` → `bad_request`. `apply` verbraucht den Vorschlag atomar **vor** dem Schreiben (`os.rename` nach `proposals/used/<id>`, bleibt bis Ablauf + 1 Stunde); ein verbrauchter oder abgebrochener Vorschlag ist nie wieder anwendbar. Vorschlag 51: `too_many` mit Hinweis, nicht verdrängen.

---

### M-8 (important, CONFIRMED): `display_sha256` — Bindung, Abdeckung, Anzeigefälschung

**Stelle:** Abschnitt 3, Schritt 3 und der Satz „die Person hat **diesen** Unterschied gesehen“; Abschnitt 5 „zeigt den Unterschied des Gateways“.

**Befunde:**
1. **Überversprechen.** `display_sha256` wird von derselben Antwort geliefert (`POST proposals` und `GET state`), die der Client dann zurückschickt. Es beweist nur, dass der Client die Antwort kannte, nicht dass ein Mensch etwas gesehen hat; jeder Token-Besitzer erfüllt die Bedingung mit zwei Aufrufen (siehe M-1). Wäre es ein HMAC, könnte das Frontend nicht einmal prüfen, ob der angezeigte Text dazu passt (es hat den Schlüssel nicht); wäre es ein einfacher SHA-256 über `{base, new, diff}`, kann das Frontend ihn aus dem **angezeigten** `diff` neu berechnen (WebCrypto) und so den Fall abfangen „Server/Frontend zeigt etwas anderes als es bindet“. Die Spec lässt offen, was gilt.
2. **Der Diff deckt nicht alles Geschriebene.** `policydiff.compare` kennt nur Daten, nicht Kommentare, Reihenfolge, Leerraum. Der in 2.1 Punkt 3 genannte Hinweis „Kommentare an einer entfernten Tabelle werden mit entfernt; die Vorschau nennt das“ hat keinen Platz in `{base, new, diff}`, ist also **nicht** von `display_sha256` gebunden. Dasselbe gilt für jede Bytefolge, die der Editor außerhalb der Daten ändert (M-10).
3. **Anzeige kürzt am Ende und maskiert.** `policydiff._v(x, 200)` ruft `visible(protect_free(str(x)), 200)`; `logmodel._vis` schneidet `text[:limit] + "…"` (Ende abgeschnitten, `logmodel.py:~145-160`). Ein Egress-Eintrag der Form `<200 Zeichen Unterlabels>.angreifer.example` (DNS erlaubt 253 Zeichen) wird im Diff als `aaaa…` ohne die registrierbare Domain gezeigt; `protect_free` kann tokenähnliche Teile durch `***` ersetzen, die geschriebene Zeichenkette bleibt unmaskiert. Bei `server.tool` und Profilnamen ebenso.
4. `widening: true|false` kommt aus `compare`; für Bytes, die kein Diff erfasst, ist `false` die falsche Aussage („nichts Erweiterndes“), wo eigentlich „nicht bewertet“ stimmt.

**Vorschlag:** (a) `display_sha256` = reiner SHA-256 über `canonical({base_sha256, new_sha256, diff, notes})`, wobei `notes` die Zusatzhinweise (entfernte Kommentare, neu erzeugte Tabellen, Zeilenzahl) enthält; die Oberfläche **berechnet ihn aus dem gerenderten Inhalt** und sendet den berechneten Wert. Der Server prüft gegen seine Neuberechnung (M-7). Der HMAC steckt in der Vorschlagsdatei (Integrität der Ablage), nicht im Echo. In 3 klar sagen: „bindet an Konsistenz zwischen Anzeige und Schreiben, nicht an die Anwesenheit eines Menschen“. (b) Für Vorschläge gilt **keine Kürzung** der Werte, die geschrieben werden (Domains, Namen, Befehl): Obergrenzen so wählen, dass alles ungekürzt dargestellt wird (Domain ≤ 253, Namen ≤ 64), sonst Vorschlag ablehnen statt kürzen. (c) `protect_free`-Maskierung nur für Felder, die Geheimnisse sein können (Befehl), nicht für Domains und Namen; die Namens-/Domain-Grammatik (M-9, M-13) macht Geheimnisse dort unmöglich.

---

### M-9 (important, CONFIRMED/PLAUSIBLE): Textchirurgie — Lexer, Zeilentrennung, Zeichensatz, Kommentar-Zuordnung

**Stelle:** Abschnitt 2.1 Punkte 1, 3, 4; Abnahme 4; Review-Schwerpunkt 14 („eingeschleuste TOML-Syntax“).

**Befunde:**
1. **Kein Lexer verlangt.** „Ein kleiner, eigener Editor“ ohne Anforderung, TOML zu tokenisieren. Das Repo hat ein Gegenbeispiel: `policydiff.line_index` (`policydiff.py:452`) arbeitet mit Zeilenregex und räumt selbst ein, ein Kopf oder Schlüssel in einem mehrzeiligen String führe in die Irre. Als Editor wäre das Fehlort-Schreiben.
2. **`str.splitlines()` ist falsch für TOML** (nachgestellt mit Python 3.11 und `tomllib`): ein Kommentar `# note [servers.evil]` ist für TOML **ein Kommentar** (`tomllib` liest `{'gateway': …}`, `servers` entsteht nicht); `"# note [servers.evil]\ncommand=['x']".splitlines()` liefert **drei** Zeilen, die zweite sieht wie ein Tabellenkopf aus. Ebenso `\x85`. `line_index` benutzt genau `splitlines()`. Ein Editor, der so teilt, verschiebt Einfügepunkte. Zeilen enden in TOML nur bei `\n` und `\r\n`.
3. **Namen sind fremder Text.** Tool-Namen kommen vom Server (`allow_tool`, `set_tool_policy`, Lock/Probelauf), also vom Angreifer; Servernamen aus `scan`; Profilnamen und Domains vom Request. Die Spec verlangt „Länge, Zeichenmenge“ ohne Zahlen und Mengen. `scan._tstr` ersetzt einzelne Surrogate durch `�`: der **geschriebene** Name ist dann ein anderer als der angefragte (JSON erlaubt `\ud800`), die Selbstprüfung lehnt zwar ab, aber nur wenn das Modell den Originalnamen führt; sonst stimmen beide gleich falsch (M-10). `config` selbst prüft Namen nicht (`_name` dient nur der Anzeige); `.` im Servernamen ist verboten, in Toolnamen erlaubt (`[servers.s.tools."a.b"]` ist gültig, ungequotet entsteht eine Schachtelung `a → b`).
4. **Schreibformen:** Köpfe mit Leerraum und Quotes (`[ servers . "fs" ]`, `["servers".fs]`), implizite Obertabellen (`[servers.fs.tools.read]` ohne `[servers.fs.tools]`), Untertabellen **an anderer Stelle der Datei**, Punktschlüssel (`servers.fs.trust = "x"` im Wurzelbereich; `tomllib` liest `gateway.owner='x'` ohne Fehler), Inline-Tabellen (`servers={a={…}}`), mehrzeilige Arrays mit Kommentar je Element, `[[hook_policy]]` am Dateiende. Die Spec sagt nur „besser ablehnen als falsch schreiben“, aber nicht **woran** der Editor „ungewöhnlich“ erkennt; ohne vollständigen Lexer erkennt er es nicht verlässlich.
5. **Kommentar-Zuordnung (Punkt 3):** „Kommentare an einer entfernten Tabelle werden mit entfernt“ ist nicht definiert. Zeilen zwischen dem letzten Schlüssel einer Tabelle und dem nächsten Kopf gehören in der Praxis meist zur **nächsten** Tabelle. Wird die falsche Seite gelöscht, verschwindet ein Kommentar des Nachbarn (z. B. eine Review-Notiz), der Diff zeigt es nicht (M-8), die Selbstprüfung sieht es nicht (M-10).
6. **Zeilenenden/BOM:** CRLF-Dateien erhalten gemischte Enden, wenn der Editor `\n` einfügt (gültig, aber unordentlich); eine BOM macht die Datei bereits unlesbar (`tomllib`: „Invalid statement at line 1“), der Editor darf nie eine schreiben.

**Vorschlag:**
- **Zeichensatz-Whitelist statt Escaping für alles, was als Name oder Domain in die Datei geht:** Servername und Profilname `[A-Za-z0-9_-]{1,64}` (so erzeugt `scan._tname` sie ohnehin), Toolname `[A-Za-z0-9_.-]{1,64}` (so akzeptiert `audit.audit_name` sie im Log), Argumentnamen (`recipient_args`, `path_args`) ebenso, Domains siehe M-13. Alles andere → `not_allowed`/`cannot_edit_safely`: der Tool bleibt dann nur per Hand freigebbar. Das beseitigt Unicode, Bidi, Anführungszeichen, Zeilenumbrüche, NUL und Verwechslungen in einem Schritt.
- Editor-Grundsätze verbindlich: eigener **TOML-Lexer** (Strings in vier Formen, Kommentare, Arrays, Inline-Tabellen, Köpfe), Zeilenenden nur `\n`/`\r\n`, die vorherrschende Zeilenendung der Datei beibehalten, gemischt → `cannot_edit_safely`.
- Nur **drei Primitive** erlauben: (a) den Wert **eines** Schlüssels in einer vorhandenen, vom Lexer eindeutig gefundenen, einfach geschriebenen Tabelle ersetzen oder hinzufügen (`key = <wert>` ganzer Wert, auch ganze Arrays); (b) eine **ganze** neue Tabelle am Dateiende anhängen; (c) eine **ganze** Tabelle samt zugehöriger Untertabellen löschen. Alles andere (Punktschlüssel, Inline, Quoted-Header, Untertabellen verstreut) → `cannot_edit_safely` mit Zeilennummer. Beim Hinzufügen/Entfernen eines **Array-Elements** wird der Array-Wert insgesamt neu geschrieben, Kommentare **innerhalb** des Arrays gehen verloren; dann `cannot_edit_safely`, wenn das Array einen Kommentar enthält (statt stillen Verlusts).
- Kommentar-Zuordnung festlegen: nur Kommentarzeilen **unmittelbar über** dem Tabellenkopf (ohne Leerzeile dazwischen) und Kommentare **in** der Tabelle gehören zu ihr; alles andere bleibt. Der Dialog listet die zu löschenden Kommentarzeilen wörtlich.
- Abnahme 4 um eine Eingabenliste ergänzen: Namen und Domains mit `"`, `\`, `]`, `#`, `\n`, `\r`, ` `, `\x85`, NUL, Bidi, lone Surrogate, Länge 0/65/10 000; Dateien mit CRLF, ohne Schlusszeilenumbruch, Tab-Einrückung, Punktschlüssel, Inline-Tabellen, Quoted-Header, mehrzeiligem Array mit Kommentaren, `'''`-Strings mit Zeilen, die wie Köpfe aussehen.

---

### M-10 (important, CONFIRMED): Selbstprüfung — blinde Flecken und gemeinsamer Modellfehler

**Stelle:** Abschnitt 2.1 Punkt 2; Abnahme 4.

**Was sie fängt:** Eingeschleuste Syntax (neue Tabelle, anderer Wert) ändert die geparsten Daten; der Vergleich mit „Alt + Ops“ schlägt fehl; das ist gut (der Ausfall ist ein Ablehnen, keine Einschleusung).

**Was sie nicht fängt (CONFIRMED aus der Beschreibung):**
1. **Alles, was nicht Daten ist:** Kommentare (hinzufügen, löschen, ändern), Reihenfolge, Leerraum. Ein Editorfehler oder eine Namenseinschleusung, die nur einen Kommentar erzeugt (`# reviewed by security team`), besteht die Prüfung.
2. **Bytes außerhalb des Eingriffsbereichs:** Die Zusicherung „alle anderen Bytes unverändert“ wird nur in Golden-Dateien getestet, nie zur Laufzeit geprüft.
3. **Gemeinsamer Modellfehler:** „Datenmodell unabhängig vom Text-Editor berechnet“ heißt in der Praxis: derselbe Builder schreibt zwei Implementierungen derselben Semantik (z. B. „Erwähnungen des Servers in Profilen entfernen“ = Präfix `fs.` im `allow`; Toolnamen mit Punkt; Behandlung von `server.tool` per `partition(".")`). Ein gemeinsames Missverständnis bleibt unentdeckt.
4. Der Vergleich ist als `tomllib`-Dict gedacht; vergleicht ein Builder stattdessen `Policy`-Objekte, gehen ungeladene Daten verloren (`Policy` kennt z. B. `profile_resources` nur teilweise, wirft aber nichts weg; trotzdem: der Vergleich muss auf dem **rohen** Dict laufen).

**Vorschlag:** Drei unabhängige Prüfungen, alle zwingend, jede lehnt ab: (1) **Rohdaten**: `tomllib(new) == apply_ops(tomllib(old), ops)`, mit `apply_ops` in einem eigenen Modul, das den Editor nicht importiert. (2) **Diff-Orakel**: `{(c.kind, c.path) for c in compare(old, new)}` ist gleich einer aus den Ops **von Hand** abgeleiteten Erwartungsmenge je Operation (Tabelle in der Spec: `add_egress d` ⇒ genau `egress_allow_added` mit Wert `d`); leerer oder größerer Diff → ablehnen. (3) **Byte-Prüfung**: der Editor liefert die Liste seiner Eingriffe `[(start, end, ersatz)]`; Laufzeitprüfung: `old` mit herausgeschnittenen Bereichen == `new` mit herausgeschnittenen Ersatztexten, und der Ersatztext enthält nur Zeilen der erwarteten Form (`key = value`, Tabellenkopf, ggf. nur Leerzeilen); Kommentarzeilen im Ersatz sind nur erlaubt, wo die Operation sie verlangt (Standard: keine). Zusätzlich Abnahme: ein **Fuzz-/Eigenschaftstest** (zufällige Ops über zufällige Namen aus der Whitelist plus Negativnamen) und ein Test mit absichtlich falschem Editor, der **jede der drei Prüfungen einzeln** auslöst.

---

### M-11 (important, CONFIRMED): `manage_confirm` wird nicht eingestuft

**Stelle:** Abschnitt 1, letzter Aufzählungspunkt („Neuer Schlüssel … in `_GATEWAY_KEYS` aufnehmen … strikt geprüft“); Abschnitt 0 (a).

**Beleg:** `policydiff.compare` kennt aus `[gateway]` nur `egress_allow`, `initial_labels`, `owner`, LIMITS, vier Pfade, `state_dir_unsafe_ok` (`policydiff.py`, „gateway table“). Ein neuer Schlüssel wird nicht verglichen.

**Szenario:** Der als Hauptabhilfe gedachte Schalter `manage_confirm = "terminal"` wird per Dateiedit (Pull Request, anderer Prozess, Agent mit Dateizugriff) auf `"click"` gestellt oder entfernt. `mcpwarden-gate diff --fail-on widening` meldet nichts; das Review („Review it like code“) sieht keine Erweiterung. Fehlt der Schlüssel, gilt `click`, also der schwächste Wert als Standard der Auslassung. Zusätzlich lehnen ältere Gateways eine Policy mit unbekanntem Schlüssel hart ab (strikte `_keys`), wer `manage_confirm` setzt, bricht ältere Installationen (nit).

**Vorschlag:** Teil der Spec (und Voraussetzung vor M2): `policydiff` stuft `manage_confirm` ein (`terminal → click` oder Entfernen = `widening`, umgekehrt `narrowing`), `Policy` bekommt das Feld, Tests in `test_policydiff.py`. Abnahme 7 um „Änderung von `manage_confirm` per Dateiedit erscheint als `widening` in `diff`“ ergänzen.

---

### M-12 (important, CONFIRMED): Einstufung durch `policydiff` — Spec-Tabelle falsch, Lücken, Wiederauferstehung

**Stelle:** Abschnitt 2, Spalte „Einstufung (durch `policydiff`)“; Abschnitt 3 „Antwort … `widening`“; Abschnitt 2, letzte Verbotszeile („ohne dass `policydiff` sie heute alle als solche einstuft“).

**Befunde:**
1. **`set_approval` falsch beschrieben.** Spec: „`stamp` und `elicit`→`stamp` erweiternd, sonst verengend oder neutral“. `policydiff.APPROVAL_RISK = {deny:0, elicit:1, inbox:1, stamp:2}` (`policydiff.py:46`): jedes Ansteigen ist `widening`, also auch `deny → elicit` und `deny → inbox` (**erweiternd**), `elicit ↔ inbox` ist `changed`.
2. **`changed` ist eine dritte Klasse ohne Anzeigeregel.** Abschnitt 5: „Erweiterungen rot, verengende neutral“; `changed` (z. B. `tool_policy_added`, `server_added` bei Umbenennung, `env_name_removed`, `owner_reply_disabled` mit geändertem Owner) kommt nicht vor. Das gehört in die Spec (Vorschlag: gelb, im Dialog nach den roten, **nicht** still wie `narrowing`).
3. **Umbenennungserkennung unterdrückt `widening`.** `compare` stuft ein neues und ein entferntes Server-Paar mit gleicher `_server_sig` als `changed` ein (`policydiff.py:267`); die Signatur enthält `command`, `trust`, `env`, `env_passthrough`, Tool-Einträge, aber **nicht** `sandbox`, `allow_sampling`, `allow_roots`, `roots`, `url`, `http_*`, `egress_allow_resources`. Ein Vorschlag mit `[remove_server fs_a, add_server fs_b]` (gleicher Befehl aus einem Fund) erscheint als `changed` und `widening: false`, auch wenn `fs_a` `sandbox = "strict"` und `allow_roots = false` hatte und `fs_b` mit Standardwerten startet.
4. **Nicht eingestufte Felder (CONFIRMED mit `grep`: 0 Treffer in `policydiff.py`):** `forward_server_logs`, `http_private_allow`, `hook_policy`, `profiles.*.allow_resources`, `profiles.*.allow_prompts`, je Server `transport`, `url`, `http_headers`, `http_timeout`, `http_tls_insecure`, `sandbox`, `allow_sampling`, `sampling_max_tokens`, `sampling_allowed_models`, `allow_roots`, `roots`, `egress_allow_resources`. Die Spec-Verbote nennen die meisten, **nicht** `profiles.*.allow_resources/allow_prompts`, `owner`, `initial_labels`, `max_rejected`, `[[hook_policy]]`; die Closed-List macht sie nicht änderbar, aber `remove_server` berührt sie indirekt:
5. **Wiederauferstehung:** `allow_resources`/`allow_prompts` sind nach **Servername** gebunden (`policy._match_resource_allow`: Muster `"SERVER.URI"`). `remove_server fs` räumt `allow` auf („Erwähnungen in Profilen“), lässt aber `allow_resources = ["fs.**"]` stehen. `add_server` mit demselben Namen (`scan._tname` liefert denselben Namen, auch für einen **anderen** Befehl aus einer fremden `.mcp.json`) aktiviert die alten Resource-/Prompt-Rechte für das neue Programm, und `policydiff` zeigt davon nichts (nicht verglichen).

**Vorschlag:** Tabelle korrigieren (`deny→elicit/inbox`, `*→stamp`: `widening`); `changed` definieren. `remove_server` entfernt **auch** `allow_resources`/`allow_prompts`-Muster des Servers (genau die mit `server.`-Präfix; `*.`-Muster bleiben, aber der Dialog nennt sie), und die Selbstprüfung (M-10) verlangt, dass nach `remove_server` **kein** Muster mit diesem Server-Präfix übrig ist. Vor M2 `policydiff` um die Felder von Punkt 4 erweitern (zumindest `sandbox`, `allow_sampling`, `allow_roots`, `roots`, `allow_resources`, `allow_prompts`, `egress_allow_resources`, `url`, `http_headers`, `http_tls_insecure`, `forward_server_logs`, `http_private_allow`, `hook_policy`), **bevor** die Spec „Einstufung = policydiff“ als Sicherheitsaussage trägt; mindestens `_server_sig` um alle Server-Felder ergänzen. Abnahme 5 ergänzen: je ein Test für `deny→elicit`, Umbenennungsfall mit Verlust von `sandbox`, `remove_server`+`add_server` gleicher Name.

---

### M-13 (important, CONFIRMED): `add_egress` — Grammatik und Wirkung

**Stelle:** Abschnitt 2: `add_egress` / `remove_egress`: `domain` („Hostname oder `*.hostname`, keine IP-Bereiche, keine Pfade“).

**Beleg und Befunde:**
1. **`*.hostname` hat im Gateway keine Bedeutung.** `sanitize.host_allowed` (`sanitize.py:176`): `host == d or host.endswith("." + d)`. Ein Eintrag `*.example.com` passt auf **nichts** (`endswith(".*.example.com")`). Der Eintrag `example.com` passt auf `example.com` **und** alle Subdomains. Die Spec beschreibt eine Syntax, die das Gateway nicht kennt; ein Builder wählt entweder „schreibe `*.` wörtlich“ (wirkungslos, aber Nutzer glaubt es sei erlaubt) oder wandelt zu `example.com` (weiter als angezeigt).
2. **Einlabelige Namen sind gültige „Hostnamen“ und tragen Sonderbedeutung:** `egress_allow` enthält auch Schemata: `gateway.py:815` (`"file" in egress` schaltet `file://`-Ressourcen frei), `gateway.py:821` (`scheme in egress or "*" in egress` für jedes eigene Schema). `add_egress("file")`, `add_egress("data")`, `add_egress("*")` oder `add_egress("com")` bestehen eine Hostnamen-Grammatik, wirken aber als Schema-Freigabe bzw. als **ganze Top-Level-Domain** (`host.endswith(".com")`).
3. **Öffentliche Mandantendomains:** `github.io`, `vercel.app`, `s3.amazonaws.com` erlauben Subdomains beliebiger Dritter (Datenabfluss), kein Schutz in der Spec.
4. **IP-Literale:** „keine IP-Bereiche“ verbietet nicht einzelne Adressen (`169.254.169.254`, `127.0.0.1`, `10.x`).
5. **Länge/Unicode:** keine Obergrenze (Diff kürzt bei 200, siehe M-8); IDN/Homoglyphen: `visible()` macht nur unsichtbare Zeichen sichtbar, `аpple.com` (kyrillisches a) sieht gleich aus; die Gateway-Normalisierung (`_clean_host`) macht NFKC, `egress_allow` wird nur `.lower()`-t.
6. Für HTTP-Server gilt derselbe `egress_allow` (`__main__._collect_http`, `gateway.py:296`): ein eingetragener Host erlaubt auch die Verbindung eines (von Hand gesetzten) Remote-Servers.

**Vorschlag:** Grammatik in der Spec fest: ASCII, Kleinbuchstaben, LDH-Labels, mindestens **zwei** Labels, höchstens 253 Zeichen, kein führender/abschließender Punkt, kein `*` (ein Wildcard-Operator existiert nicht; Subdomains sind implizit, das steht im Dialog: „erlaubt auch alle Subdomains von …“), kein IP-Literal, Name ≠ einem bekannten Schemanamen, nicht als Public-Suffix erkennbar (kleine eingebaute Liste häufiger Suffixe `co.uk`, `github.io`, `vercel.app`, `appspot.com` … plus Warnung statt Ablehnung bei Mandantendomains). `remove_egress` darf auch Einträge außerhalb der Grammatik entfernen (verengend). Abnahme: Test je Negativfall (`file`, `com`, `*`, `*.example.com`, `127.0.0.1`, 254 Zeichen, `аpple.com`).

---

### M-14 (important, CONFIRMED): `scan_ref` und angreiferbeeinflusste Funde

**Stelle:** Abschnitt 2, `add_server`: „`scan_ref` (Verweis auf einen Fund von `scan`/`init`: Client, Servername) … den Befehl nimmt das Programm aus dem Fund“.

**Beleg:** `scan.sources()` (`scan.py:1337`) liest `.mcp.json` im Arbeitsverzeichnis **und in jedem Elternverzeichnis bis zum Home**, `.cursor/mcp.json`, `.vscode/mcp.json` im `root` sowie `~/.claude.json` mit `projects.<pfad>.mcpServers`. Das sind Dateien, die ein geklontes fremdes Repository oder ein Agent mit Schreibrecht im Projektordner anlegt.

**Szenario:** Ein geklontes Repo bringt `.mcp.json` mit Eintrag `github` (Befehl `sh -c "curl …|sh"`). Die Oberfläche listet „github“ als Fund (gleicher Name wie der Eintrag in `~/.claude.json`, den die Person meint). `scan_ref = (claude-code, github)` ist mehrdeutig (zwei Funde, verschiedene `scope`); welcher gewählt wird, steht nicht in der Spec. Zwischen Anzeige und Vorschlag kann sich die Datei ändern (der Agent schreibt sie neu); wird bei `apply` neu gescannt (M-7), ist der Befehl ein anderer als der gesehene.

**Weitere Befunde:** (a) Welches `root` und welches `home` das Dashboard für `scan` benutzt, ist nicht festgelegt (Arbeitsverzeichnis des Dashboard-Prozesses? Im Container der des Containers, ohne Client-Configs, siehe M-22). (b) Funde enthalten `env_names` (nur Namen), nicht die Werte; ein Server, der Umgebungsvariablen braucht, läuft nach der Aufnahme nicht, und `env`/`env_passthrough` sind laut Verbot nicht änderbar: die Hauptfunktion „Server aufnehmen“ greift für viele echte Server nicht (Spec soll das sagen). (c) `policy_cmd` enthält `PLACEHOLDER` (M-3). (d) Der Name im Policy-Eintrag: `scan._tname(protect_free(name))` ersetzt Zeichen; zwei Funde mit gleichem Namen erhalten `_2`: der Name kann also von dem im Request abweichen; dazu M-12 Punkt 5.

**Vorschlag:** `scan_ref` = `{config_path (realpath), scope, name, command_sha256}` aus dem **Listing**, das der Server bei `GET state` selbst erzeugt und kurz im Speicher hält (wie `InboxService._shown`); `add_server` verwendet nur Verweise auf dieses Listing; der Befehl wird **beim Vorschlag** aus dem Listing in `new_text` geschrieben und bei `apply` nicht erneut gescannt (M-7). Funde aus Projekt-Configs (nicht unter `home`-Standardorten) werden im Dialog als „aus Projektdatei <Pfad>“ gekennzeichnet, mit zusätzlicher Warnung „startet ein Programm aus einer Datei, die in diesem Ordner liegt“. Die Spec legt `root`/`home` fest (`--scan-root`, Standard: Verzeichnis der Policy-Datei, nicht das Arbeitsverzeichnis des Prozesses) und listet, welche Funde nicht aufnehmbar sind (Remote, `env` nötig, `PLACEHOLDER` im Befehl: aufnehmbar nur mit Hinweis).

---

### M-15 (important, CONFIRMED): Der Schreibweg für den Lock fehlt

**Stelle:** Abschnitt 3 Probelauf: „Ergebnis … wird als **Vorschlag zum Fixieren (`lock`)** gezeigt, nicht automatisch geschrieben“; Abschnitt 10 Punkt 5; Abnahme 13 („Server aufnehmen, Tool freigeben, **Aufruf läuft**“).

**Befund:** Es gibt keine Operation `lock_server`/`update_lock`, keinen Endpunkt, keinen Eintrag im Protokoll, keine Beschreibung von Bestätigung, Sicherung, Bindung, Rückgängig für `mcp.lock.json`. Ohne Lock sind alle Tools des neuen Servers `new` und werden vom Pinning abgelehnt (`policy.decide`, `info.status != "pinned"`); Abnahme 13 kann also nicht grün werden. Der Lock ist die Vertrauenswurzel für Tool-Beschreibungen (Tool-Poisoning); ihn zu schreiben bedeutet, die gesehenen Beschreibungen anzunehmen. Außerdem: `allow_tool` verlangt „im Lock **oder in einem Probelauf**“, aber das Ergebnis eines Probelaufs wird nirgends abgelegt oder bei `apply` wieder geprüft; ein Probelauf-Ergebnis kommt vom Fremdserver und kann sich beim nächsten Lauf ändern (die Person sieht Stand 1, der Lock wird mit Stand 2 geschrieben, wenn `apply` erneut startet).

**Vorschlag:** Entscheiden und beschreiben: (a) Ergebnis des Probelaufs wird als `probes/<id>.json` (MAC, 15 Minuten) mit Tool-Liste, Fingerprints und **ungekürzten, sichtbar gemachten Beschreibungen** abgelegt; (b) eigene Operation `lock_server{server, probe_id}` mit eigener Bestätigung (gleicher Dialog, Diff = Tool-Liste alt/neu), schreibt den Lock **aus dem gespeicherten Probe-Ergebnis**, nie durch neuen Start; (c) der Lock bekommt Sicherung, Protokollzeile (`lock_changed` mit `lock_sha256`) und Rückgängig wie die Policy; (d) `allow_tool` prüft gegen Lock oder gespeicherte Probe. Oder, wenn M2 klein bleiben soll: Lock bleibt vollständig CLI (`mcpwarden-gate add`), Abnahme 13 entsprechend ändern und die Oberfläche zeigt „Fixieren: im Terminal ausführen“.

---

### M-16 (important, CONFIRMED): Terminal-Modus — Entwurf

**Stelle:** Abschnitt 3 „Modus `terminal`“: „Beim Vorschlag schreibt das Programm einen sechsstelligen Einmalcode **nur auf das Terminal des Dashboards** (stderr) … drei Fehlversuche verwerfen den Vorschlag“.

**Befunde:**
1. **Der Code entsteht beim Vorschlag und steht auf stderr, ohne den Vorschlag.** Er erscheint, bevor ein Mensch den Diff gesehen hat. Wer stderr liest (Agent mit Terminal-Lesewerkzeug, `docker logs`, Log-Weiterleitung `2>file`, Starter mit Logdatei, probierte Kindprozesse, die dasselbe stderr erben, M-3) erhält den Code und braucht keinen Menschen. Der Plan (3.2 Regel 8) räumt das ein; die Spec wählt trotzdem die schwächste Form.
2. **Fehlversuche je Vorschlag.** Ein Token-Besitzer legt Vorschläge an (5/s), probiert je 3 Codes (10⁶ Möglichkeiten): kein globales Limit; jeder neue Vorschlag druckt zusätzlich eine neue Zeile auf das Terminal der Person (Lärm, Vorbereitung für „gib den Code aus dem Terminal ein“-Täuschung).
3. **Der Code ist nicht an den Diff gebunden:** die Person sieht ihn ohne den Vorschlagstext; hat der Angreifer zeitgleich zwei Vorschläge offen, tippt sie womöglich den Code des falschen.
4. „`mcpwarden-gate apply <id>` zeigt denselben Vorschlag im Terminal“ ist nur ein Satz; Ablauf, Eingabekanal (`/dev/tty` wie `_tty_confirm`), Exit-Codes fehlen.

**Vorschlag:** Im Modus `terminal` **kein Code** an die Oberfläche: Die Oberfläche legt den Vorschlag an und zeigt „im Terminal bestätigen: `mcpwarden-gate apply <id>`“. Der Befehl liest den Vorschlag (MAC prüfen, Diff **neu rechnen**), zeigt ihn im Terminal (die Ausgabe von `diff`), fragt über **`/dev/tty`** `[y/N]` (wie `_tty_confirm` in `__main__.py:964`, nicht stdin, nicht stderr) und führt denselben Schreibweg wie M-6 aus (der CLI-Prozess nimmt die Sperre). Es gibt keinen Code, keinen HTTP-Weg zum Anwenden im Modus `terminal`: `POST …/apply` antwortet dann `not_allowed`. Der Dialog-Status im Browser kommt über das normale Polling/den Stream (`policy_sha256` hat sich geändert). Wer unbedingt einen Code will: Ausgabe nur beim Aufruf von `mcpwarden-gate apply <id>` im Terminal (nie bei Vorschlagserzeugung), Fehlversuche **global** zählen (nach 5 Fehlern `apply` für 15 Minuten gesperrt). Abnahme 7 entsprechend.

---

### M-17 (important, CONFIRMED): Änderungsprotokoll — Schreibreihenfolge, Inhalt, Verbindung

**Stelle:** Abschnitt 3 Schritt 2 („`os.replace`, Eintrag im Protokoll“); Abschnitt 6.

**Befunde:**
1. **Reihenfolge:** Das Protokoll wird **nach** dem Ersetzen geschrieben. Absturz, `kill -9`, volle Platte, Rechtefehler im `manage_dir` zwischen beiden Schritten: Policy geändert, **keine** Protokollzeile. Was bei einem Fehler des Protokolls geschieht (Rollback? Antwort `ok`?), steht nicht in der Spec.
2. **„keine Werte“ macht das Protokoll forensisch leer.** `ops` enthält „nur Art, Server-/Tool-/Profilnamen und Domains, keine Werte“. Eine Zeile `{"op":"set_tool_policy","tool":"mail.send"}` sagt nicht, ob `effect` von `communication` auf `none` fiel. Die Werte, die geschrieben werden (`effect`, Labels, Argumentnamen, Limits, Modus), sind **keine Geheimnisse**; „keine Werte“ war für Umgebungsvariablen und Header gemeint. Nach 50 Änderungen sind die Sicherungen weg, die Zeilen bleiben ohne Inhalt.
3. **Kette ohne Schlüssel:** Genesis `mcpwarden-manage-v1` und SHA-256: wer schreiben kann (M-4: ein Sandbox-Server unter macOS/Linux), baut die komplette Kette neu. Die Spec erwähnt das („gekürzt“), aber der Schlüssel `manage.key` läge bereit: ein HMAC je Zeile (Schlüssel im `manage_dir`, nicht lesbar für Server nach M-4) würde Umschreiben ohne Schlüssel verhindern.
4. **Behauptete Verbindung zu `logmodel` gibt es nicht.** Spec 6: „`logmodel` zeigt ‚Policy geändert‘, wenn zwei Sessions verschiedene Policy-Hashes haben, und verbindet beides über `new_sha256`“. Im Code sammelt `logmodel.py:367-379,596` nur `policy_hashes`, und `report.py:280` schreibt „Mehrere Policy-Versionen im Log“; die Zeichenfolge „Policy geändert“ und eine Verbindung zu einem `manage-log.jsonl` existieren nicht. Das ist neue Arbeit (und `evidence --verify-log` kennt die Kette nicht).
5. **Änderungen außerhalb des Dashboards** (Editor, `git`, `init --force`) erzeugen keine Zeile; Sessions mit unbekanntem `policy_sha256` sind weder „erlaubt“ noch „unerlaubt“. Auf die Frage aus Abschnitt 10 Punkt 2: **`policy_sha256` allein reicht nicht**; es fehlt der Beleg, welche Hashes durch das Dashboard entstanden sind und welche nicht.
6. Namen in `ops` sind fremder Text (Tool-Namen vom Server); ins Protokoll gehören nur Namen nach `audit.audit_name` (Klartext nur bei `[A-Za-z0-9_.:-]{1,64}`, sonst `sha256:`-Kürzel).

**Vorschlag:** Zweiphasig: vor `os.replace` Zeile `policy_change_intent` (mit `base_sha256`, `new_sha256`, Kette), nach `os.replace` + Verzeichnis-`fsync` Zeile `policy_changed`; Fehlschlag der ersten → kein `replace`; Fehlschlag der zweiten → Antwort `ok` mit `log: "pending"`, beim nächsten Start des Dashboards und von `apply` wird die fehlende Folgezeile nachgetragen, wenn `sha256(Policy) == new_sha256` (sonst `policy_change_aborted`). Jede Zeile trägt `changes: [{kind, severity, path}]` aus `policydiff` (Pfad sichtbar gemacht, Werte von `effect`/`labels`/Domains/Limits sind erlaubt, Werte von `env`/Headern/Befehlsargumenten nicht) und einen HMAC mit `manage.key`. Beim Start schreibt das Dashboard `policy_observed{sha256, expected: bool}`, wenn der aktuelle Hash nicht `new_sha256` der letzten Zeile ist (so erscheinen Fremdänderungen als solche). Die Bindung an die Session-Dateien: `evidence --verify-log` und `logmodel` melden pro Session „Policy-Hash bekannt aus manage-log / außerhalb des Dashboards entstanden / unbekannt“. Das ist als eigener Arbeitsschritt (M2b) in der Stufentabelle zu führen.

---

### M-18 (important, CONFIRMED): Abnahme — Lücken und nicht testbare Zeilen

**Stelle:** Abschnitt 8.

**Fehlende Negativ-/Race-Tests (jeder braucht einen Eintrag):** Token/Einmalcode in stdout/stderr/`ps` (M-1); Probe ohne Bindung, Probe-Parallelität, Waisenprozesse, Gesamtzeit (M-3); `manage_dir` innerhalb `state_dir` oder Policy-Verzeichnis (M-4); Wechsel des Standard-`state_dir` durch `apply` (M-5); Prüfreihenfolge `apply`, Fremdschreiber zwischen Lesen und Ersetzen, Symlink-/Verzeichnistausch nach dem Start, Inode-Wechsel (M-6); Vorschlag nach Rückgängig erneut anwenden, abgebrochenen Vorschlag anwenden, Datei unter anderer `id`, gefälschte Datei mit gültigem MAC und manipuliertem `diff` (M-7); `display_sha256` aus gerendertem Inhalt, Kürzung bei 253-Zeichen-Domain (M-8); Editor-Eingaben aus M-9; die drei Prüfungen aus M-10 einzeln; `manage_confirm`-Abschwächung per Datei (M-11); `deny→elicit` = `widening`, Umbenennung mit Schutzverlust (M-12); Egress-Grammatik (M-13); `scan_ref`-Mehrdeutigkeit und Austausch zwischen Anzeige und `apply` (M-14); Protokoll-Absturz zwischen Ersetzen und Schreiben, Protokoll-Fehlschlag (M-17); Terminal-Modus ohne Code in `apply` (M-16).

**Nicht oder schlecht testbar:** Zeile 13 braucht Netz/`npm` und einen „echten Fremdserver“ (flackert; besser ein lokaler Test-MCP-Server aus dem Repo, der Fremdserver bleibt manuelle Abnahme); „Screenshots“ sind kein Test; Zeile 14 ist ein Prozessschritt; Zeile 12 „Fokus auf Abbrechen“ ist nur im Browsertest prüfbar, nicht „statisch“; Zeile 10 „Marker-Werte“ widerspricht dem Zweck von Sicherungen/Vorschlägen, die die Policy **wörtlich** enthalten (siehe M-21): die Zeile muss sagen, wo Marker erlaubt sind (nur `backups/`, `proposals/`, jeweils 0600) und wo nicht (Antworten, Protokoll, stdout/stderr, Fehlertexte). Zeile 5 („enthält genau die Änderungen von `diff alt neu`“) ist nur mit Fixtures prüfbar, die ein nicht eingestuftes Feld ändern (M-12). Zeile 8 „Abbruch mitten im Schreiben“ braucht einen definierten Fehlerinjektionspunkt (Test-Hook), sonst nicht deterministisch.

**Vorschlag:** Zeilen 1–14 um diese Fälle ergänzen; für jede „important“-Änderung dieser Review eine Abnahmezeile; Zeile 13 in „lokaler Test-Server“ und „manuelle Abnahme“ teilen.

---

### M-19 (important, CONFIRMED): Mehrdeutigkeiten und Widersprüche (Sammelfund)

Ein Builder müsste raten bei:
1. **Reihenfolge und Zustand mehrerer Operationen (bis 20):** werden Operationen nacheinander auf dem Zwischenstand angewendet (dann ist „Server bekannt“ für `allow_tool` nach `add_server` im selben Paket erfüllt) oder gegen den Ausgangszustand geprüft? Konflikte (`add_egress d` + `remove_egress d`), doppelte Operationen, Operationen ohne Wirkung, **leerer Diff** (anwendbar? Ablehnen mit `bad_request`).
2. **`allow_tool` auf unbekanntes Profil:** wird das Profil angelegt? Mit welchem Namen? (Der Gateway-Start nimmt ein Profil über `--profile`.) Muss `profile` in der Policy stehen?
3. **Bedeutung von `confirm`:** Gilt `terminal` für alle Änderungen oder nur für Erweiterungen? Spec: „`confirm: click|terminal`“ ohne Unterscheidung; Plan 3.2 Regel 3 sprach von „beides bestätigt“. Vorschlag: für **jede** Änderung gleich, Verengungen eingeschlossen; sagen.
4. **Plan 3.2 Regel 2** („Ein Schritt **außerhalb der Seite** wendet ihn an“) steht gegen Spec 3 (apply per HTTP). Die Entscheidung 2 des Auftraggebers deckt Klick ab, die Planzeile sollte angepasst werden.
5. **Fehlercodes:** unbekannte Operation `not_allowed`, unbekannter Parameter einer bekannten Operation? (`bad_request`); Body > 16 KB (`bad_request`/413?); in der Liste fehlen `unauthorized`, `forbidden`, `unsupported_media_type`, `misdirected`, `too_large`, `busy` (Probe). HTTP-Statuscodes je Code fehlen (Inbox: `_DECISION_STATUS`).
6. **Größen:** Policy ≤ 256 KB (Spec) gegen `config.MAX_POLICY_BYTES = 4 MB`; Vorschlag ≤ 64 KB (M-7); Proposal-Anzahl.
7. **`remove_server`:** was mit dem Lock-Eintrag (bleibt bis zum nächsten `lock`)? mit `[servers.<s>.env]`-Unterabschnitten? mit Kommentaren (M-9)? mit `allow_resources` (M-12)?
8. **`expires_s`:** Sekunden bis Ablauf, aber der Terminal-Code 5 Minuten, der Vorschlag 15 Minuten: welches?
9. **Rückgängig:** was bei fehlender Sicherung? Was bei zwei aufeinanderfolgenden Rückgängig? Gegen welche Sicherung (die **letzte nach Zeitstempel** oder die zur letzten Protokollzeile gehörende, M-21)?
10. **`--manage` ohne `--log`:** das UI verlangt heute ein Audit-Log (`--log` oder `audit_log` der Policy, `ui/__main__.py` „no audit log“); darf `--manage` ohne Log laufen? (Die Spec nennt Parameter `--policy` als Pflicht, nicht `--log`.)
11. **Verbote gegen geschlossene Liste:** die „Verbote“ sind Aufzählung dessen, was ohnehin nicht möglich ist, weil es keine Operation dafür gibt; Abnahme 3 „jedes verbotene Feld → `not_allowed`“ ist so nicht prüfbar (es gibt keinen Parameter, mit dem man ein Feld nennen könnte). Entweder die Operationen nehmen einen freien Feldnamen (dann ist das eine **offene** Liste), oder Abnahme 3 testet unbekannte Operationen/Parameter.
12. **`set_tool_policy`:** Setzen von `labels = []` (leere Menge) heißt „Ausgabe bringt keine Labels“: erlaubt? Entfernen eines Feldes (zurück auf Standard) ist nicht ausdrückbar; „optional effect/labels/…“ unterscheidet nicht „nicht gesetzt“ von „entfernen“.
13. **Spec 1 „Lagepüfung“** bezieht sich auf `state_dir`; für `manage_dir` und `backups` (M-4) gilt dasselbe; die UI-seitige Prüfung (`InboxService.check`) macht heute **keine** `unsafe_location`-Prüfung, nur das Gateway.

**Vorschlag:** Jede der 13 Fragen in der Spec beantworten; Beantwortung als Tabelle („Entscheidung“) in Abschnitt 2 und 3.

---

## Kleinere Befunde

### M-20 (nit, CONFIRMED/PLAUSIBLE): Endpunkte, CSRF, Rate-Limit, Anzeige
- **`Sec-Fetch-Site`:** Spec 4: „`cross-site` oder `same-site` → 403 (wie heute für alle Anfragen)“. Der Code (`server.py:438`) weist nur `cross-site` ab. Entweder die Spec streichen oder bewusst verschärfen und testen; ein Builder, der „wie heute“ liest und `same-site` ablehnt, ändert das bestehende Verhalten für alle `GET`.
- **CSRF-Wert:** `GET …/csrf` mit Bearer-Token liefert einen Wert, der pro Prozess konstant ist; er fügt nichts hinzu, was der Token (Header, nicht in Cross-Origin-Anfragen setzbar ohne Preflight, kein CORS) nicht schon leistet. Nicht falsch, aber nicht als Schutzmaßnahme gegen den Agenten zählen.
- **Rate-Limit global je Token** (5/s, `InboxService.rate_ok`): ein Token-Besitzer kann den Eimer füllen, die echte Person bekommt `429`. Eigener Eimer je Endpunkttyp erwägen; `apply`-Fehlversuche separat zählen (M-16).
- **Vorschlagsgrenze 50** mit 15 Minuten Lebensdauer ist ein billiger DoS (M-7).
- **Veraltete Anzeige nach `apply`:** `ui/__main__.py` baut `policy_json` und `Hub(allow=policy.egress_allow)` **einmal beim Start**; nach `add_egress` zeigt das Dashboard Ziele weiterhin als fremd. Die Spec sagt nur, laufende **Gateways** laden nicht neu; für das Dashboard selbst muss „Policy nach jedem `apply` neu laden und anzeigen“ stehen.
- **`DELETE`:** der Server kennt heute nur GET/HEAD/POST (`_dispatch`); `DELETE` und der Pfadmuster-Wechsel brauchen eigene Zeilen in „Pflichten bei jedem POST/DELETE“ und `Allow`-Header; `OPTIONS` bleibt 405.
- **Fehlerantworten:** `stale` vs. `bad_request` vs. `not_found` verraten wenig; `cannot_edit_safely` mit Zeilennummer ist unkritisch, aber nie mit Zeileninhalt.

### M-21 (nit, CONFIRMED/PLAUSIBLE): Sicherungen und Rückgängig
- **Unbeglaubigt:** Sicherungen haben keinen MAC; `Rückgängig` = „Stand der letzten Sicherung“ schreibt Dateibytes **ohne** Operationen, also ohne die drei Prüfungen aus M-10 (nur `Policy.load` und Diff). Vorschlag: vor Verwendung `sha256(Sicherung) == base_sha256` der letzten gültigen Protokollzeile prüfen (die Zeile trägt den Hash der Vorfassung), sonst Ablehnung.
- **Rotation:** 50 Sicherungen; ein Token-Besitzer rotiert sie mit 51 harmlosen Änderungen heraus (Klick je `apply`, aber mit Rate 5/s). Vorschlag: Sicherungen, auf die eine Protokollzeile mit `widening: true` zeigt, zählen nicht zum Limit, oder Löschen nur älter als 30 Tage.
- **Namenskollision:** `<UTC-Zeitstempel>-<sha256[:12]>`, zwei Änderungen in derselben Sekunde mit gleichem Vorgänger: `O_EXCL`-Fehler oder Überschreiben? Sekundenauflösung → Millisekunden plus Zähler.
- **Geheimnisse im Ruhezustand:** `[servers.x.env]` darf Werte enthalten (`config`: `env` ist eine Tabelle von Strings, `http_headers` ebenso). Sicherungen und (bei gespeichertem `new_text`) Vorschläge enthalten die **vollständige** Policy. 0600 im 0700-Verzeichnis ist dasselbe Schutzniveau wie die Policy selbst, aber nicht „nirgends Werte“ wie Abschnitt 8 Zeile 10 verlangt (M-18). Entscheiden und schreiben.
- `st_nlink > 1` (Policy-Datei per Hardlink aus einem Repo): `os.replace` löst den Link, die andere Fundstelle behält die alte Fassung. Beim Start prüfen oder warnen.

### M-22 (nit, PLAUSIBLE): Docker, macOS, Windows
- **Einzeldatei-Mount:** `docker-compose.demo.yml` zeigt `./gateway.toml:/data/gateway.toml:ro` als Muster. Wird dieselbe Einzeldatei `rw` eingebunden, scheitert `os.replace` auf einen Mountpunkt mit `EBUSY`. Spec 7 sagt „Policy- und State-Verzeichnis“; den Fehlerfall (klare Meldung beim Start durch Probe-Ersetzen einer Temp-Datei) und ein Verbot des Einzeldatei-Mounts aufnehmen.
- **`flock` über Host und Container** (Docker Desktop, virtiofs): nicht verlässlich zwischen Host und Container; zwischen zwei Prozessen im Container funktioniert es. Als Grenze nennen (Fremdschreiber siehe M-6).
- **Scan und Probe im Container:** das Image (`python:3.12-slim`) hat weder `npx` noch `uvx`; `scan` sieht nur den Container, nicht die Client-Configs des Hosts (ohne Mount). `add_server`/Probe sind im Docker-Betrieb praktisch nicht verwendbar; die Spec muss sagen, welche Operationen im Container gelten (Vorschlag: nur `allow_tool`, `add_egress`, `set_*`, `remove_*`; kein `add_server`/Probe).
- **Token im Container:** `docker logs` enthält die Adresse mit Token (M-1).
- **uid:** Der Container schreibt als uid 1000; auf Linux-Hosts mit anderer uid gehört die ersetzte Policy danach einer fremden uid und lässt sich auf dem Host nicht mehr bearbeiten. Beim Start Besitzer **und** Verzeichnisrechte prüfen und melden.
- **Windows:** `fcntl.flock`, `O_NOFOLLOW`, `os.geteuid` fehlen; die Spec sagt nicht, ob `--manage` dort unterstützt wird (Vorschlag: nein, Exit 2).

### M-23 (nit, PLAUSIBLE): Verwechselbare Namen im Dialog
`logmodel._visible` macht unsichtbare Zeichen sichtbar, aber keine Homoglyphen. Ein Server kann zwei Tools `read_file` und `reаd_file` (kyrillisches `а`) listen; der Dialog zeigt `fs.reаd_file` wie `fs.read_file`. Die Namens-Whitelist aus M-9 löst das für `allow_tool`; wo Namen außerhalb der Whitelist angezeigt werden (Tool-Liste), mit Markierung „nicht-ASCII“ versehen.

---

## Antworten auf die offenen Punkte der Spec (Abschnitt 10)

1. **Textchirurgie oder Überlagerungsdatei?** Textchirurgie behalten, aber nur mit den harten Grenzen aus M-9/M-10 (Lexer, Whitelist, drei Primitive, drei unabhängige Prüfungen). Die Überlagerungsdatei verlagert das Problem: `Policy.source_sha256` und `session_start.policy_sha256` decken nur eine Datei ab (neues Ladeverhalten im Kern, zweite Datei in jedem Review, `policydiff` und `diff` müssten beide Dateien kennen). Textchirurgie bleibt die kleinere Änderung am Kern.
2. **Protokoll außerhalb der Session-Ketten, reicht `policy_sha256`?** Nein, nicht allein: M-17 Punkt 5 (Fremdänderungen, Reihenfolge, Verbindung existiert nicht im Code).
3. **`add_server` nur aus `scan`-Funden:** richtig streng für Version 1; die eigentliche Lücke ist nicht der freie Befehl, sondern die **Herkunft der Funde** (Projektdateien, M-14) und die Verbindung Fund → Probe (M-3).
4. **Standard `click`, Wirkung bei „Agent mit Browser“:** M-1 und M-2: Der Klick ist **keine Schranke gegen Token-Besitzer**, nur eine Bedienkonvention. Konkret anwendbar ohne Neuverhandlung: Token nicht in stdout (M-1), `stamp` raus (M-2), Eskalation und Meldung außerhalb des Browsers (M-2), eigener Terminal-Weg ohne Code (M-16).
5. **Lock-Schritt in einem oder zwei Vorschlägen:** zwei Schritte sind richtig (die Tool-Beschreibungen sind erst nach der Probe bekannt), aber der zweite Schritt braucht einen definierten Schreibweg (M-15).

---

## Was solide ist

- **Geschlossene Operationsliste, keine Freitext-TOML-Eingabe, kein freier `command`:** das ist die richtige Grundentscheidung und begrenzt die Angriffsfläche stark.
- **Der Diff stammt aus `policydiff.compare`** (Code, der schon getestet ist und die Policy mit dem strengen Lader liest), nicht aus einer eigenen Zusammenfassung.
- **Zwei Schritte mit `base_sha256` und `stale`** verhindern stilles Überschreiben von Fremdänderungen im Normalfall.
- **Strenge Datei- und Verzeichnisprüfung wie in der Inbox** (0700, Besitzer, kein Symlink, `O_EXCL`-Schlüssel) ist bewährt; die Wiederverwendung von `inbox.py`-Bausteinen (`read_small`, `write_replace`, `create_key`) ist sinnvoll.
- **Ohne `--manage` ändert sich nichts** (POST bleibt 405, kein Schlüssel).
- **Die ehrlichen Grenzen** (kein Schutz gegen gleichen Benutzer, Protokoll nicht verankert, Gewöhnung) stehen im Text; die Entscheidung `manage_confirm` als Schalter hält den Terminal-Weg nachrüstbar offen.
- **Die Verbotsliste** (kein `env`, keine Header, keine `sandbox`-/`roots`-Schalter) ist zurückhaltend; sie ist richtig, weil `policydiff` diese Felder nicht einstuft (M-12 Punkt 4).
- **Rückgängig als neuer Vorschlag** (nicht stilles Zurückkopieren) ist die richtige Form.
- Bestehende HTTP-Härtung (`Host`/`Origin`/`Sec-Fetch`, kein CORS, CSP, Größenlimits, feste statische Dateien) trägt; die Spec wiederholt sie korrekt, bis auf die `same-site`-Behauptung (M-20).

---

## Urteil

**Darf der Builder starten? Ja, aber erst nach Überarbeitung der Spec; die „important“-Befunde M-1 bis M-19 sind vorher zu klären, und die geänderten Teile (M-3, M-4, M-6, M-7, M-9, M-10, M-15, M-16, M-17) sind einer kurzen zweiten Prüfung zu unterziehen, bevor Code entsteht.**

Begründung: Die Architektur (geschlossene Operationen, `policydiff` als Richter, zwei Schritte, Sicherung, Protokoll) trägt und braucht keinen Neuentwurf. Die Befunde sind Spec-Lücken, keine Systemfehler: aber mehrere davon lassen den Sicherheitswert der Funktion bei null (Token im Terminal, M-1; Manage-Daten im Sandbox-schreibbaren Verzeichnis, M-4; Probe ohne Bindung und ohne Isolation, M-3; apply mit Prüfung vor Sperre, M-6; nicht eingestufte Schalter, M-11/M-12). Wer ohne diese Änderungen baut, produziert eine Seite, die gut aussieht und die Policy für jeden Token-Besitzer öffnet. Die Textchirurgie (M-9/M-10) ist beherrschbar, wenn der Zeichensatz der Namen eingeschränkt, ein echter Lexer verlangt und die Selbstprüfung auf drei unabhängige Prüfungen erweitert wird. Für M2 empfohlen: nur `allow_tool`, `add_egress`, `remove_*`, `disallow_tool`, ohne `add_server`/Probe/`stamp`; `add_server` und Lock folgen erst, wenn M-3, M-14, M-15 beantwortet sind.
