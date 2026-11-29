# Spec: Stufe 4, Datenschicht und lokales Dashboard `mcpwarden-ui` (UI-2)

Ziel: Ein lokales, **nur lesendes** Dashboard, das zeigt, was das Gateway entschieden hat und warum. Es ist ein eigenes Paket; der Kern (`mcpwarden-gate`) bleibt ohne Abhängigkeiten. Stufe 4a liefert die gemeinsame Datenschicht im Kern, Stufe 4b das Paket `mcpwarden-ui`.

Leitlinien (aus `docs/SPEC-report.md`, Abschnitt „Offen für Stufe 4“, und der Roadmap):
- Das Log ist **feindlicher Input**. Jede Zeichenkette aus dem Log ist Daten, nie Markup, nie Code.
- Das Dashboard **zeigt nur, was im Log steht**, und sagt nie mehr, als die Kette belegt (kein externer Anker, siehe `docs/audit-v2-limits.md`).
- Das Dashboard **ändert nichts**: kein Schreiben ins Log, in die Policy, ins Lock, keine Freigaben (die Inbox kommt in Stufe 5).
- Der Unterschied zu fremden Dashboards ist die Durchsetzung: Label-Streifen, Rule-of-Two-Marke, Begründung je Blockierung, Chain-Status.

---

# Teil A: Datenschicht (Stufe 4a, im Kern)

## A1. Gateway: Feld `labels_before` (additiv, Schema bleibt v2)
Jedes Ereignis, das heute `labels` trägt (`call_allowed`, `call_blocked`, `call_unknown`, `call_failed`, `approval_*`, `result_*`, `outbound_filtered`), bekommt zusätzlich `labels_before`: sortierte Liste der Session-Labels **vor** diesem Ereignis (also die Labels, mit denen entschieden wurde). Fehlt das Feld (ältere Logs), zeigt das Modell „nicht protokolliert“, nie einen geratenen Wert. Keine weiteren Felder, kein Argument-Klartext.

## A2. Prüfung (`evidence.verify_log`)
1. **N9, fremde `session_id` in einer Datei (Verzeichnis-Modus):** Der Dateiname ist `<session_id>.jsonl`. Eine Zeile mit anderer `session_id` ist Problem `foreign_session` (Datei und Zeile nennen). Im Legacy-Modus (eine Datei, mehrere Sessions erlaubt) entfällt die Prüfung. `load_log` liefert dafür je Datensatz die Herkunft (Dateiname, Zeilennummer), ohne das Format der Records zu ändern (z. B. paralleler Rückgabewert oder `load_log_ex`; `load_log` bleibt unverändert nutzbar).
2. **N10, Reihenfolge nach Schwere:** `problems` bleibt in Entstehungsreihenfolge (Kompatibilität); neu `verify_log(...)["ordered"]`: Liste von `{code, severity, ...}` sortiert nach Schwere (`problem` vor `warning`, innerhalb nach Code und Position). Banner und Dashboard nutzen `ordered`.

## A3. Modul `mcpwarden_gate.logmodel` (neu, ohne Abhängigkeiten)
`build_model(records, *, verify=None, policy=None, unparsable=0, origin=None) -> dict`
- Rechnet `verify` selbst (`evidence.verify_log`), wenn `None`; **übergebenes `verify` muss zu `records` passen** (Prüfung per `records`-Zähler und `sessions`-Zähler; Abweichung → `ValueError`). Ein Prüfergebnis, das nicht zu den Records gehört, erzeugt nie ein Modell.
- `load_model(path, *, policy=None) -> dict`: lädt (`load_log`), prüft und baut in einem Schritt (Records und Prüfergebnis stammen aus derselben Quelle). `report_cmd` nutzt `load_model`-konsistent denselben Pfad (kein getrenntes Laden und Prüfen mehr; Ausgabe des Berichts bleibt bitgleich).
- Ausgabe: reines JSON-Objekt (dict/list/str/int/float/bool/None), **deterministisch** (gleiche Eingabe → gleiche Bytes bei `json.dumps(sort_keys=True)`), **versioniert**: `model_version: 1`.

### Struktur (`model_version` 1)
```
{
 "model_version": 1,
 "origin": {"kind": "file|directory|memory", "sha256": "<hex>|''"},   // Eingabebytes, wenn bekannt
 "chain": {"ok": bool,
           "ordered": [{"code","severity":"problem|warning","text","detail"}],   // nach Schwere
           "unparsable": N, "has_v1": bool, "policy_hashes": [..]},
 "summary": {"sessions": N, "sessions_unvouched": N, "calls": N,
             "allowed": N, "blocked": N, "asked": N, "stamped": N, "granted": N,
             "first_ts": float|null, "last_ts": float|null},
 "sessions": [ {
    "sid": "<16 hex>", "anchor": "s-<sid>", "file": "<name>|null",
    "state": "ended|open|stale",
    "start_ts", "end_ts", "profile", "policy_sha256", "lock_sha256", "gateway_version",
    "events": N, "calls": N, "blocked": N, "asked": N, "stamped": N, "granted": N,
    "labels_end": ["D","U"]|null, "rule_of_two_seq": int|null,
    "strip": {"known": bool, "segments": [{"from_seq","to_seq","state":"none|U|D|UD|other","labels":[..]}], "truncated": N}
 } ],
 "events": {"<sid>": [ { "seq","anchor":"s-<sid>-<seq>","ts","rel_ms","kind","group","label",
                        "tool","outcome","control","reason","labels","labels_before","mode"} ]},
 "blocks": [{"control","count","tools":[..],"reasons":[{"text","count"}]}],
 "egress": [{"host","count","first":{"sid","seq"},"allowed":true|false|null}],
 "approvals": [{"control","asked","granted","stamped","rate_percent","fatigue":bool,"unreviewed":bool}],
 "quarantine": [{"sid","seq","kind","server","tool","reason"}],
 "limits": {"events_per_session": 2000, "table_rows": 500, "strip_segments": 200}
}
```
- **Alle Zeichenketten sind bereits sichtbar gemacht** (wie `report._visible`: Steuer-, Format-, Bidi- und unsichtbare Zeichen als `\uXXXX`, Werte über 200 Zeichen gekürzt mit „…“), damit **jeder Client** sie ungefährlich anzeigen kann, auch einer, der Fehler beim Einfügen macht. Das Modell enthält nie Argumentwerte (sie stehen nicht im Log).
- **Zustand einer Session:** `ended` mit `session_end`; sonst `open` (Log wird noch beschrieben oder die Session endete ohne `session_end`); `stale` nur, wenn der Aufrufer `now` und `stale_after` mitgibt (`build_model(..., now=ts, stale_after=300)`) und die letzte Zeile älter ist. **Das Modell behauptet nie „abgestürzt“** (`unterminated` und Absturz sind im Log nicht unterscheidbar; dieselbe Warnung wie im Bericht).
- **Ereigniskatalog:** Tabelle `EVENT_CATALOG` in `logmodel` mit je bekanntem `kind`: `group` (`session|call|decision|approval|result|egress|quarantine|server|limit|other`), `label` (kurzer Satz), und für Anzeige: `severity` (`info|notice|block`). Abgedeckt sind alle Ereignisse des Gateways: `session_start`, `session_end`, `call_allowed`, `call_blocked`, `call_unknown`, `call_failed`, `approval_requested`, `approval_granted`, `approval_stamped`, `approval_denied` (falls vorhanden), `result_cleaned`, `result_filtered`, `result_not_delivered`, `outbound_filtered`, `server_failed`, `server_quarantined`, `tool_quarantined`, `circuit_breaker`, `input_limits`, `input_required`, `owner_reply`. Unbekannte Ereignisse (feindliches oder neueres Log) bekommen `group: "other"`, `label` = sichtbar gemachter Rohname, nie einen Fehler. Zähler und Abschnitte für die bisher nur als Rohname gezeigten Ereignisse (`outbound_filtered`, `result_cleaned`/`result_filtered`, `approval_*.mode`, `owner_reply`, `server_failed`) stehen im Modell (`summary.by_kind` und je Session `kinds`) und in der Ansicht.
- **Anker:** `s-<sid>` je Session, `s-<sid>-<seq>` je Zeile; nur aus validierten Session-IDs (16 Hex) und ganzzahligem `seq`.
- **Grenzen** wie im Bericht (2.000 Ereignisse je Session, 500 Tabellenzeilen, 200 Streifenabschnitte); jede Kürzung als Zähler im Modell, nie still.
- Pseudo-Sessions ohne Beleg (v1-Zeilen nach v2, v2 ohne gültige `session_id`) zählen nur in `summary.sessions_unvouched` und im Prüfergebnis.
- Der Bericht (`report.render`) darf auf das Modell umgestellt werden, **muss aber bitgleich** bleiben (`docs/examples/report-demo.html`-Test und alle Report-Tests grün); ist das nicht ohne Risiko möglich, bleibt `report.py` unverändert, und ein Konsistenztest stellt sicher, dass die Zahlen von Modell und Bericht für dieselben Eingaben übereinstimmen (Sessions, Aufrufe, Blockierungen, Freigaben, Ziele).

## A4. Live-Lesen: `mcpwarden_gate.logtail` (neu)
`LogTail(path, *, stale_after=300.0)` liest ein Legacy-Log (Datei) oder ein Verzeichnis-Log inkrementell.
- `poll() -> TailUpdate` mit `new_records` (nur neue, vollständige Zeilen), `model_changed: bool`, `rewritten: bool`. Ein Aufruf liest höchstens **die neuen Bytes** (Offset je Datei), nicht die ganze Datei neu.
- **Halb geschriebene letzte Zeile:** Nur Zeilen, die mit `\n` enden, werden verarbeitet. Ein unvollständiges Ende wird **gehalten** (nicht als `unparsable_line` gezählt) und beim nächsten `poll()` vervollständigt. Ein dauerhaft unvollständiges Ende über 1 MB oder älter als `stale_after` Sekunden wird als `unparsable_line` gemeldet.
- **Inkrementelle Verifikation:** Je Session hält `LogTail` `next_seq`, `prev_hash` und den Zustand (`started`, `ended`); neue Zeilen werden gegen diesen Zustand geprüft (gleiche Regeln und Codes wie `verify_log`: `seq_gap`, `hash_mismatch`, `chain_break`, `after_session_end`, `foreign_session`, …). Für jedes Log gilt: **das Ergebnis des inkrementellen Lesens in beliebigen Schritten ist gleich dem Ergebnis von `verify_log` über die ganze Datei** (Pflichttest, mit Zufallsschnitten der Datei und gestückelten Schreibvorgängen).
- **Umschreiben/Abschneiden/Rotation:** Schrumpft eine Datei, ändert sich ihr Inode oder passen die bisher gelesenen Bytes nicht mehr (Prüfung der letzten gelesenen Zeile per Hash), setzt `LogTail` alles zurück, liest vollständig neu und meldet `rewritten=True` plus Problem `log_rewritten` im Modell (sichtbar als Warnung: „die Datei wurde seit dem letzten Lesen verändert“). Das Log verhält sich dabei **append-only erwartet**; eine Veränderung ist ein Befund, kein Normalfall.
- **Verzeichnis-Modus:** Neue Dateien erscheinen beim nächsten `poll()`; `index.jsonl` wird mitgelesen (nur Anzeige der Reihenfolge, keine Beglaubigung); Dateien, die verschwinden, sind Problem `file_removed`.
- Nur Lesen: `LogTail` öffnet Dateien nie zum Schreiben, folgt keinen Symlinks als Logdatei (`O_NOFOLLOW`), liest nur reguläre Dateien (kein FIFO, Device), und begrenzt: höchstens 8 MB je `poll()`, höchstens 1.000 Dateien, Zeile höchstens 1 MB (längere → `unparsable_line`).
- `model() -> dict` liefert den aktuellen Modellstand (wie `build_model`) ohne die Datei neu zu lesen.

## A5. Abnahme Teil A
1. Alle bisherigen Tests laufen (1556 + 1 xfail + 24 xpass).
2. `labels_before` in jedem labelled Ereignis, additiv; v2-Logs ohne das Feld bleiben les- und prüfbar (Modell: `labels_before: null`).
3. `foreign_session` (Verzeichnis-Modus), `ordered` nach Schwere.
4. `build_model`: Struktur, Determinismus, `model_version`, passende/unpassende `verify` (`ValueError`), alle Katalogereignisse, unbekannte Ereignisse, Anker, Grenzen, Zeichen sichtbar gemacht (feindliches Log mit Steuer-/Bidi-/Markup-Zeichen: keine rohen gefährlichen Zeichen in irgendeiner Zeichenkette des Modells).
5. Konsistenz Modell ↔ Bericht (Zahlen); Bericht bitgleich zum Beispiel.
6. `LogTail`: gestückelte Schreibvorgänge (Zufallsschnitte) ≙ `verify_log`; halbe Zeile wird gehalten, nicht gezählt; Abschneiden/Rotation/Umschreiben → `log_rewritten`; Verzeichnis-Modus; Limits; kein Schreiben (Test mit gepatchtem `open`); FIFO/Symlink.
7. Adversarial-Review ohne offene „important“-Befunde.

---

# Teil B: Paket `mcpwarden-ui` (Stufe 4b)

## B1. Paket
Eigene Distribution im selben Repo unter `ui/` (`ui/pyproject.toml`, Name `mcpwarden-ui`, Import `mcpwarden_ui`, **einzige Abhängigkeit `mcpwarden-gate`**, keine Drittpakete, kein Build-Schritt fürs Frontend, keine CDN-Zugriffe zur Laufzeit). Befehl `mcpwarden-ui`; `python -m mcpwarden_ui` gleichwertig. Im Repo-Test lässt sich das Paket über `pythonpath` laden (`tests/` des UI-Pakets unter `ui/tests/`, gemeinsame `pytest`-Konfiguration erweitert).

`mcpwarden-ui [--policy gateway.toml] [--log PFAD] [--port 8421] [--no-open] [--stale-after 300]`
- `--log` wie bei `report` (Datei oder Verzeichnis; Standard `audit_log` der Policy); `--policy` optional (Allowlist-Vergleich und Policy-Ansicht; ohne: „unbekannt“).
- Beim Start: Token erzeugen (`secrets.token_urlsafe(32)`), URL `http://127.0.0.1:<port>/#t=<token>` auf stdout ausgeben (Fragment, damit der Token nie im Server-Log, Referer oder Proxy landet), Browser nur mit Zustimmung öffnen (Standard: ja, `--no-open` verhindert; geöffnet wird die URL mit Fragment über `webbrowser.open`). Port belegt → Exit 2 (kein stilles Ausweichen). Fehlendes Log → Exit 2 mit Klartext; ein Log, das noch nicht existiert, ist ein Fehler.
- **Bindet ausschließlich an `127.0.0.1`** (nie `0.0.0.0`, kein `--host`, kein IPv6-Wildcard); ein Argument dafür gibt es nicht.

## B2. Server (Standardbibliothek: `http.server.ThreadingHTTPServer`)
- **Nur `GET` und `HEAD`**; alles andere → 405 (`Allow: GET, HEAD`). Kein Request-Body wird je gelesen. Keine Schreibpfade irgendwo im Server (Test: `open` im Schreibmodus ist gepatcht und wird nie aufgerufen; Ausnahme: nichts).
- **Anti-DNS-Rebinding und CSRF:** jede Anfrage prüft `Host`: genau `127.0.0.1:<port>` oder `localhost:<port>`, sonst 421. Ist `Origin` gesetzt, muss er `http://127.0.0.1:<port>` oder `http://localhost:<port>` sein, sonst 403. `Sec-Fetch-Site`, wenn vorhanden, darf nicht `cross-site` sein. **Nie CORS-Header** (kein `Access-Control-*`), auch nicht auf dem Stream.
- **Token:** Alle `/api/`-Pfade brauchen `Authorization: Bearer <token>` (konstantzeitiger Vergleich, `hmac.compare_digest`); sonst 401 ohne Details. Statische Dateien (HTML, JS, CSS) brauchen keinen Token (sie enthalten keine Daten). Der Token steht nie in Pfad, Query oder Log des Servers; Zugriffsprotokoll des Servers ist aus (kein `log_message` mit Pfaden und Köpfen auf stderr, höchstens Zähler).
- **Header jeder Antwort:** `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cross-Origin-Resource-Policy: same-origin`, `X-Frame-Options: DENY`; HTML zusätzlich `Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'` (**kein** `unsafe-inline`, **kein** `unsafe-eval`; alle Skripte und Stile in eigenen Dateien).
- **Statische Dateien:** nur aus `mcpwarden_ui/static/`, per fester Liste (`index.html`, `app.js`, `style.css`, `favicon.svg`); kein Verzeichnislisting, keine Traversierung (`..`, `%2e`, Backslash, doppelte Slashes → 404), `Content-Type` fest nach Endung.
- **Grenzen:** Header zusammen ≤ 16 KB, Pfad ≤ 2 KB, höchstens 8 gleichzeitige Streams, höchstens 64 gleichzeitige Verbindungen, Lese-Timeout 10 s je Anfrage; Antworten ≤ 5 MB.

## B3. API (alle JSON, `GET`, Präfix `/api/v1`)
- `/api/v1/health`: `{"ok": true, "model_version": 1, "version": "<mcpwarden-ui>"}`.
- `/api/v1/model`: Übersicht ohne `events` (Zusammenfassung, Sessions, Blockierungen, Ziele, Freigaben, Quarantäne, Prüfergebnis).
- `/api/v1/sessions/<sid>?after=<seq>&limit=<n>`: Ereignisse der Session (`sid` validiert: 16 Hex, sonst 404), `limit` Standard 200, höchstens 500; Antwort enthält `next_after` und `truncated`.
- `/api/v1/policy`: Zusammenfassung der Policy: Server (Name, `trust`, Programmname, **maskierter** Start: Geheimnisse in Argumenten durch dieselbe Maskierung wie `scan` ersetzt, `env`-Werte nie, nur Namen), Profile mit erlaubten Tools, `egress_allow`, Kontrollen, `owner`; Tool-Policies (`effect`, `labels`, `recipient_args`). Ohne `--policy`: `{"known": false}`. Nie Lock- oder Dateipfade außerhalb des Policy-Verzeichnisses.
- `/api/v1/stream`: `text/event-stream`. Ereignisse: `update` (kompakter Hinweis `{ "changed": true, "last_seq": {...}, "chain_ok": bool }`, der Client holt Details per `/model` und `/sessions/<sid>?after=`), `rewritten`, `heartbeat` alle 15 s. **Nie Rohdaten im Stream**, nur Hinweise; Daten kommen nur über die geprüften Endpunkte.
- Fehler: JSON `{"error": "<kurz>"}` mit passendem Statuscode, nie ein Traceback, nie Pfade, nie Teile des Logs.
- Intern wird **einmal** pro Intervall (1 s) per `LogTail.poll()` gelesen und das Modell gecacht; alle Clients lesen aus dem Cache (ein feindlich großes Log wird nicht je Client neu verarbeitet). Antworten sind begrenzt wie im Modell.

## B4. Frontend (`mcpwarden_ui/static/`)
- **Kein Framework, keine Bibliothek**: reines ES-Modul-JavaScript (`app.js`, ggf. weitere Module) mit einem kleinen Helfer `h(tag, attrs, children)`, der **ausschließlich** `createElement`, `textContent` und `setAttribute` mit Allowlist nutzt. **Kein `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval`, `new Function`, kein `setTimeout`/`setInterval` mit String, keine `javascript:`-URLs, kein dynamisches `href`/`src` aus Log-Daten** (Test: statische Suche im Quelltext, plus ein Browser-Test mit feindlichem Log, in dem keine Elemente aus Log-Strings entstehen). Entscheidung: Das Spike „Preact+HTM gegen server-gerendertes HTML“ entfällt; ein Framework bringt keinen Nutzen, der die Prüfbarkeit aufwiegt. Wird die Oberfläche später zu groß, wird neu entschieden.
- Token aus `location.hash` (`#t=...`) lesen, **sofort** per `history.replaceState` aus der Adresszeile entfernen, im Speicher halten (kein `localStorage`). API-Aufrufe per `fetch` mit `Authorization`; der Stream per `fetch` + `ReadableStream` (EventSource kann keinen Header setzen).
- **Ansichten:** (1) Kopf mit Chain-Banner (Texte wie im Bericht: „ok“ beweist nichts ohne externen Anker; Schwere vorn; `log_rewritten` auffällig), (2) **Live-Feed** (neueste Ereignisse über alle Sessions, Filter nach Art, Ergebnis, Tool, Kontrolle, Pause-Knopf, Anzeige „laufend/inaktiv“ je Session, keine Behauptung „abgestürzt“), (3) **Sessions** (Tabelle wie im Bericht, Sortierung per Klick), (4) **Session-Detail** (Label-Streifen als SVG via `createElementNS`, Rule-of-Two-Marke, Zeitleiste mit Spalte „Warum“ aus `control`/`reason`, `labels_before`/`labels`, Anker `#s-<sid>-<seq>`), (5) **Blockierungen**, **Ziele (Egress)**, **Freigaben** (inkl. Approval-Fatigue-Hinweis und „ohne Prüfung durchgelassen“), **Quarantäne**, (6) **Policy** (aus `/api/v1/policy`, maskiert). Auf jeder Seite der Hinweis, was nicht belegt ist (Link auf die Grenzen).
- **Barrierefrei:** semantisches HTML, Tastaturbedienung (Tabs, Pfeile, Fokus sichtbar), Farbe nie einziger Träger (Muster/Text im Label-Streifen), `prefers-color-scheme` hell/dunkel, `prefers-reduced-motion`, ausreichender Kontrast, druckbar.
- **Robustheit:** Verbindung weg → sichtbarer Zustand „getrennt“ mit Wiederverbinden (Backoff, höchstens 30 s); keine Endlosschleife bei kaputten Antworten; Kürzungen („N weitere nicht gezeigt“) immer sichtbar; riesige Modelle werden seitenweise geladen.

## B5. Eigenschaften und Grenzen (in `docs/ui-limits.md` festhalten)
- Nur lokal, ein Nutzer; kein Auth über Konten; der Token schützt nur vor anderen Webseiten und fremden lokalen Nutzern, nicht vor Schadcode des Nutzers selbst oder einem Prozess mit Leserecht auf die Arbeitsspeicher-/Terminalausgabe.
- Zeigt nur Protokolliertes; Kette „ok“ ohne externen Anker beweist nicht, dass nichts fehlt (D2).
- Kein Schreiben, keine Freigaben, keine Policy-Änderung (Stufe 5).
- Live-Daten sind so aktuell wie das Log (1 s Intervall); eine laufende Session erscheint als „offen“, ein Absturz ist nicht von einer langsamen Session unterscheidbar.
- Kein Mehrbenutzerbetrieb, kein Netzzugriff, keine HTTPS-Terminierung (loopback only).

## B6. Abnahme Teil B
1. Alle bisherigen Tests laufen, Teil A grün.
2. API-Verträge (Statuscodes, Struktur, Grenzen, Fehlerformat); Pagination; Token (fehlt/falsch/richtig, konstantzeitig); Host-/Origin-/Sec-Fetch-Prüfung (DNS-Rebinding-Fälle: fremder Host, `localhost.evil`, Port-Variationen, Origin `null`); nur GET/HEAD; keine CORS-Header; Header-Satz vollständig; CSP ohne `unsafe-*`; statische Dateien nur aus der Liste, Traversierung 404; Stream (Heartbeat, `update`, `rewritten`, Client-Grenze, sauberes Ende beim Beenden, kein Rohdatenleck); Bindung nur an 127.0.0.1; Port belegt → Exit 2.
3. **Feindliches Log:** Steuer-/Bidi-/Markup-Zeichen, überlange Werte, unbekannte Ereignisse, 100.000 Zeilen, halb geschriebene Zeile, Umschreiben während des Laufs: kein Traceback, keine rohen gefährlichen Zeichen in API-Antworten, Antwortzeiten begrenzt, ein Log wird je Intervall nur einmal verarbeitet.
4. **Statische Frontend-Prüfung** (Quelltext-Suche, siehe B4) und, wo verfügbar, ein Browser-Test (eingebauter Browser oder headless): Seite lädt unter der CSP ohne Verstoß (Konsole leer), feindliches Log erzeugt nur Textknoten, Label-Streifen und Zeitleiste zeigen die richtigen Stellen, Tastaturbedienung, Hell/Dunkel.
5. Nur lesen: kein Schreibzugriff auf Log, Policy, Lock (Test mit gepatchtem `open`/`os`-Funktionen und Dateirechten 0400).
6. Adversarial-Review ohne offene „important“-Befunde.

---

# Reihenfolge und Zuständigkeit
Stufe 4a (Teil A) zuerst: Builder (Kern) + Spec-Tester parallel, Merge, Review, Fixer. Danach Stufe 4b (Teil B) mit demselben Ablauf; der Browser-Test läuft am Ende durch den Hauptagenten im eingebauten Browser.

---

## Entscheidungen (Builder 4a; Lücken der Spec, engste Lesart)
1. **`labels_before` (A1)** ist der Stand der Session-Labels **bei der Entscheidung** des Aufrufs (`Gateway.call` merkt ihn sich am Anfang). Alle Ereignisse desselben Aufrufs tragen denselben Wert, auch `result_*` und `call_allowed` (dessen `labels` die Verfärbung schon enthält). Nicht an `session_start`, `session_end`, `server_*`, `tool_quarantined` (wie `labels`). Dadurch ändert sich der Byte-Inhalt des Beispiel-Logs und damit nur die Fußzeilen-Prüfsumme von `docs/examples/report-demo.html` (neu erzeugt); die Berichtsausgabe für ein gegebenes Log ist unverändert.
2. **`report.py` bleibt unverändert** (Risiko, kein Gewinn); `report_cmd` liest Datensätze, unlesbare Zeilen, Herkunft und Prüfsumme in einem Schritt (`evidence._load_log`), prüft mit `origins` (`foreign_session`) und gibt dasselbe aus. Konsistenz Modell ↔ Bericht ist per Test gesichert.
3. **`verify_log`** liefert zusätzlich `ordered`; neuer Parameter `origins` (nur mit `directory=True` wirksam). `load_log_ex(path)` gibt `(records, bad, origins)`, `load_log` bleibt gleich. Der Code eines Befunds ist der Text vor dem ersten `:` (`no chain (v1)` wird `no_chain_v1`). Sortierung: `problem` vor `warning`, dann Code, dann (Session, Index), dann Entstehungsreihenfolge. `foreign_session` gilt für jede Zeile, deren `session_id` nicht dem Dateinamen (ohne `.jsonl`) entspricht.
4. **`evidence.LogChecker`** ist `verify_log` zeilenweise; `verify_log` selbst läuft darüber (gleicher Code, gleiche Ergebnisse). `LogTail` hält einen Checker je Datei.
5. **v1-Zeilen** (vor der ersten v2-Zeile) bilden im Modell die Pseudo-Session `sid: "n1"`, Anker `s-n1`, `state: "open"`, ohne Streifen (wie im Bericht). Zeilen ohne Beleg zählen nur in `summary.sessions_unvouched`.
6. **Etiketten im Modell:** `labels` und `labels_before` je Ereignis sortiert (`["D","U"]`) oder `null`; Streifenzustände `none|U|D|UD|other`; Ergebnis je Ereignis (`outcome`) als Kürzel `allowed|blocked|unknown|failed|asked|granted|stamped|denied` oder `""`. Katalogtexte sind deutsch. Das Ereignis `owner_reply` steht im Katalog, ist aber im Gateway ein Feld von `call_allowed`; es hat keinen eigenen Zähler.
7. **Zusätzliche Felder (additiv):** je Session `events_truncated` und `kinds`; `summary.by_kind` und `summary.truncated` (Zähler aller Kürzungen); je Block `tools_truncated`, `reasons_truncated`; je Ziel `sent` (Zahl der erlaubten Aufrufe, wie „davon erlaubt“ im Bericht; `allowed` ist die Allowlist). Die oberste Ebene des Modells hat genau die Schlüssel der Spec.
8. **`chain.ok`** = keine Probleme der Kette und keine Befunde der Leseschicht; `unparsable_line` ist eine Warnung und ändert `ok` nicht (wie N3 im Bericht). Ein übergebenes `verify` darf `unparsable_line:`-Probleme enthalten (wie `report_cmd` sie bildet); sie werden als `unparsable` gezählt. Ein `verify`, das nicht zu `records` passt (Probleme, Warnungen oder Sessionzahl), ist ein `ValueError`; geprüft wird durch Nachrechnen.
9. **`stale`:** `now - letzte numerische ts der Session > stale_after`, nur mit beiden Parametern, nur ohne `session_end`.
10. **`LogTail`:** Zusatzfeld `TailUpdate.more` (Byte-Budget erschöpft). `log_rewritten` und `file_removed` sind Probleme (`chain.ok` false) und bleiben für die Lebensdauer des Objekts stehen; `file_skipped` und `too_many_files` sind Warnungen. Nach einem Umschreiben liefert `new_records` alle erneut gelesenen Zeilen. Eine Zeile ohne `\n` am Ende wird auch dann nicht übernommen, wenn sie gültiges JSON ist. Verschwindet die Datei im Datei-Modus, gilt das wie im Verzeichnis-Modus als `file_removed`; die schon gelesenen Datensätze bleiben im Modell. Konstruktor-Parameter `clock` (Standard `time.time`) für Zeitentscheidungen.

---

## Entscheidungen (Review 4a)
Ein Reviewer hat die Datenschicht gegen feindliche und große Logs geprüft. Die folgenden Entscheidungen gelten zusätzlich zu A1 bis A5 und zu den Entscheidungen des Builders; wo sie Zahlen aus A3/A4 ändern, gehen sie vor (A4: 1.000 Dateien, A3: 2.000 *erste* Ereignisse).

1. **Tiefe und `poll()` wirft nie.** Eine Logzeile ist höchstens **100** Ebenen tief verschachtelt (oberste Ebene = 1); tiefer ist sie `unparsable_line`, in `LogTail`, `load_log`, `load_model` und `report` gleich (`evidence.parse_line` ist die eine Tür). Eine Zeile, die sich nicht hashen lässt, ist beim Prüfen von Datensätzen im Speicher `unhashable_record` (`verify_log` und `build_model` werfen nie wegen des Inhalts einer Zeile). `LogTail.poll()` fängt jede Ausnahme: Problem `tail_error` (Name des Fehlertyps, nie Text oder Pfad), der Zustand bleibt stimmig: ein Datensatz wird erst **nach** erfolgreicher Prüfung gehalten, der Lesefortschritt wird je Zeile festgeschrieben, nichts wird doppelt geliefert.
2. **Mehr als 5.000 Dateien.** Gelesen werden die **neuesten** `MAX_FILES = 5000` Dateien (nach `start_ts` der `index.jsonl`, ohne Eintrag nach Änderungszeit); der Rest ist das **Problem** `too_many_files` (`chain.ok` false) mit Zähler `summary.truncated.files`. Das Fenster gleitet mit neuen Dateien mit; eine aus dem Fenster gefallene Datei ist kein `file_removed`. Es werden höchstens 200.000 Verzeichniseinträge angesehen (die weiteren zählen nur).
3. **Rollback-Rennen.** Beim Fortsetzen wird die gehaltene Halbzeile per `pread` gegen die Datei geprüft; weicht sie ab (der Schreiber hat sie abgeschnitten und etwas anderes geschrieben), wird sie verworfen und ab `consumed` neu gelesen (Prüfsumme und Fenster folgen nur den verbrauchten Bytes).
4. **Ersetzte Dateien.** Eine schon gelesene Datei, die Symlink, FIFO, Verzeichnis oder unlesbar wird, ist das **Problem** `file_replaced` (bleibt stehen); eine nie gelesene ist Warnung `file_skipped`, im Modell gezählt (`summary.truncated.skipped_files`).
5. **Änderung in der Mitte.** (a) `LogTail(recheck_every=60.0)`: alle 60 s (Uhr `clock`, innerhalb von `poll()`, nie zwei gleichzeitig) liest ein **Vollcheck** die verbrauchten Bytes aller Dateien erneut und vergleicht je 64-KB-Block eine Prüfsumme; höchstens 64 MB je Check, darüber rotierende Stichproben-Blöcke (jeder Block kommt der Reihe nach dran). Abweichung: `rewritten=True` und Problem `log_rewritten` („in der Mitte der Datei verändert“), alles wird neu gelesen. (b) `chain.live_check` ist `"full"` (der letzte Vollcheck, oder das erste vollständige Lesen, ist höchstens zwei Intervalle her und war vollständig) oder `"partial"` (nur Anfang/Ende der Dateien und Stichproben); `chain.live_checked_at` ist die Zeit dieses letzten vollständigen Checks (oder `null`). Ohne Live-Leser (`build_model`, `load_model`) steht `"full"`/`null`: es wurde alles gelesen. (c) Eine Zeile über 1 MB lässt das Prüffenster nicht schrumpfen (Anfang, Ende, Prüfsumme laufen über ihre Bytes weiter). **Es gibt keinen Echtzeitschutz gegen Änderungen in der Mitte, nur Erkennung beim nächsten Vollcheck.**
6. **Grenzen und Speicher.** Insgesamt höchstens `MAX_RECORDS = 1.000.000` Zeilen (lesbare, unlesbare, `{}`) und `MAX_TOTAL_BYTES = 256 MB`; danach liest `LogTail` nichts mehr und meldet das **Problem** `log_limit_reached` (Zeilen, Bytes, ungelesene Bytes in `summary.truncated.unread_bytes`). Gehalten wird je Zeile eine **schlanke Kopie** der vom Modell gelesenen Felder (gleiche Zeichenketten und Label-Listen geteilt), nie die geparste Zeile. Die Sessions-Tabelle zeigt die **500 neuesten** (Anzeige weiter nach Startzeit; `summary.truncated.sessions`; `summary.sessions` zählt alle; Summen, Blockierungen, Ziele, Freigaben, Quarantäne beziehen alle Sessions ein; `events` nur die der gezeigten). Ein Prüfergebnis führt höchstens 10.000 Probleme als Liste (`problems_dropped`), das Modell zeigt 500 Befunde, der Rest steht als Zähler in `summary.truncated.findings`. `model()` baut höchstens einmal je `min_interval = 1.0` s neu, **solange ein Neubau teuer ist** (dauerte zuletzt mehr als `cheap_build = 0.02` s); dazwischen kommt der alte Stand mit `chain.stale_model: true`.
7. **Zeitleiste behält die letzten 2.000 Ereignisse** (nicht die ersten). `events_truncated` zählt die verworfenen älteren, neu je Session `first_kept_seq`; `rule_of_two_seq` bleibt der echte Wert, `rule_of_two_in_view` sagt, ob er in der Zeitleiste liegt. Der Bericht ändert sich nicht.
8. **Anker sind eindeutig:** wiederholter `seq` → `s-<sid>-<seq>-<n>` (n = 2, 3, …, in Zeilenreihenfolge); ungültiger `seq` → `s-<sid>-i<Zeilenindex in der Session>`.
9. **Weiteres.** (a) `summary.unvouched_rows` zählt v1-Zeilen nach v2 und v2-Zeilen ohne gültige `session_id`; `sessions_unvouched` zählt je 1 für alle v1-Spätzeilen zusammen und je 1 für jede verschiedene ungültige `session_id`. (b) Die Pseudo-Session `n1` hat keinen Streifen (`strip.known: false`), kein `rule_of_two_seq`, kein `labels_end` und ist nie `stale`. (c) `log_rewritten` bleibt ein Problem (Text: „Datei wurde ersetzt oder verändert“); `chain.rewritten_files` nennt die Dateien; `LogTail.acknowledge()` setzt die Historie neu (liest alles neu, löscht `log_rewritten`, `file_removed`, `file_replaced`, `tail_error`; `chain.reset_count` zählt das). (d) `verify_log(records, directory=True, origins=...)` und `build_model(origins=...)` mit anderer Länge als `records` sind ein `ValueError`. (e) Das Modell macht ein echtes `\` als `\\` sichtbar (damit der Text `‮` und das Zeichen U+202E verschieden aussehen) und Variationsselektoren (U+FE00 bis FE0F, U+E0100 bis E01EF, U+180B bis 180F, U+17B4/17B5, U+2D7F, U+1D167 bis 1D169) als `\uXXXX`; dafür hat `logmodel` eine eigene `_visible`, `report._visible` bleibt. (f) `order_findings` liest die Position nur aus der festen Form am Ende; `verify_log` kennt die Positionen selbst und parst nicht. (g) Über 32 Labels fallen `U` und `D` nie aus der Anzeige; `truncated.labels` zählt eine gekürzte Menge einmal. (h) `chain.loading` ist der Zustand von `TailUpdate.more`; das 8-MB-Budget je `poll()` wird reihum auf die Dateien verteilt (mindestens 64 KB je Datei und Runde). (i) `index.jsonl` wird bis 4 MB gelesen (der Rest ordnet nichts mehr). (j) Gegenüber `verify_log`/`load_log` weicht `LogTail` in zwei Fällen bewusst ab: eine letzte Zeile ohne `\n` wird gehalten statt gelesen, und eine Zeile über 1 MB ist `unparsable_line`, auch wenn sie gültig wäre. (k) `new_records` und `model()` sind eigene Kopien: ändert der Aufrufer sie, ändert sich kein Zustand des `LogTail`.
10. **Ausnahmen, die bleiben:** ein Wechsel der Dateien während eines Vollchecks wird erst vom nächsten `poll()` bewertet; eine Session in mehr als einer Datei lässt `LogTail` bei jeder Änderung die Dateien erneut lesen (selten, schon ein Befund `foreign_session`).

---

## Entscheidungen (Builder 4b)
Lücken der Spec, engste Lesart.

1. **Eigener Parser statt `BaseHTTPRequestHandler.parse_request`.** Damit die Grenzen genau gelten (Zeile 2 KB, Köpfe 16 KB, 10 s für die ganze Anfrage), liest `server.Handler` die Anfrage selbst; die Klasse bleibt eine `BaseHTTPRequestHandler`, `ThreadingHTTPServer` der Server. Jede Verbindung wird nach der Antwort geschlossen (`Connection: close`), ein Body wird nie gelesen. `server_bind` überspringt `getfqdn` (der Reverse-DNS-Aufruf der Standardbibliothek hing beim Start mehrere Sekunden).
2. **Prüfreihenfolge:** Anfrage lesbar (sonst 400/414/431) → `Host` (421) → `Origin` (403) → `Sec-Fetch-Site: cross-site` (403) → Methode (405 mit `Allow: GET, HEAD`) → `/api/` ohne gültigen Token (401, auch für unbekannte API-Pfade) → Pfad (404). Doppelte Kopfzeilen sind 400. Ein Ursprung ohne `Origin`-Kopf (normales GET derselben Herkunft) ist zulässig.
3. **Fehlercodes im JSON** (`{"error": ...}`): `bad_request`, `unauthorized`, `forbidden`, `not_found`, `method_not_allowed`, `misdirected`, `uri_too_long`, `headers_too_large`, `busy` (Verbindungsgrenze, 503), `too_many_streams` (503), `internal`, `too_large`.
4. **Sessions-Endpunkt:** `sid` ist 16 Hex **oder `n1`** (die Pseudo-Session der v1-Zeilen, sonst gäbe es für ältere Logs keine Zeitleiste). `after` zählt `seq`: geliefert werden die Zeilen ab der ersten mit `seq > after` (Zeilen ohne gültigen `seq` davor entfallen); `after=-1` heißt von vorn. `limit` 1 bis 500 (größere Werte werden auf 500 gekürzt), Standard 200; ungültige oder wiederholte Parameter und unbekannte Schlüssel sind 400. Antwort zusätzlich: `sid`, `state`, `total`, `events_truncated`, `first_kept_seq`; `next_after` ist der `seq` der letzten gelieferten Zeile (ohne Zeilen: der übergebene Wert). Ereignisse kommen aus dem Cache und enthalten höchstens die letzten 2.000 Zeilen der Session.
5. **`/api/v1/model`** ist das Modell von `LogTail.model()` ohne `events` (sonst unverändert, keine zusätzlichen Schlüssel). Die Spalte `egress[].allowed` füllt der Hub aus der Policy (`LogTail` kennt keine Policy); ohne `--policy` bleibt sie `null`.
6. **Stream:** beim Verbinden sofort ein `update` (der Client kann etwas verpasst haben), danach `update` bei jeder Änderung des Caches (`{"changed", "last_seq", "chain_ok", "version"}`), vor einem `update` nach einem Umschreiben ein `rewritten` (gleiche Felder plus `rewritten: true`), `heartbeat` alle 15 s (`{"ok": true}`). Der Server merkt einen aufgelegten Client durch Lesbarkeit des Sockets und gibt den Stream-Platz frei. Beim Beenden (SIGINT/SIGTERM) wird der Hub geschlossen, die Streams enden ohne Fehler, Exit 0.
7. **Hintergrundleser:** genau ein Thread ruft `poll()` je Sekunde auf (ohne Pause, solange `more` gilt) und baut den Cache neu, wenn sich etwas geändert hat, solange `stale_model` gilt, und sonst höchstens alle 5 s (Zustand „inaktiv“, Vollcheck). Vor der ersten Antwort liest der Start einmal. `/model` und `/policy` liefern fertige Bytes; ein Log wird je Intervall einmal verarbeitet, unabhängig von der Zahl der Clients.
8. **Policy** wird einmal beim Start gelesen (Fehler: Exit 2); `/api/v1/policy` nennt Server mit Programmname, maskiertem Start (`scan.split_command` / `resolve` / `protect_argv`, bei einem Fehler der Maskierung nur das Programm und `***`), `env`-Namen, `env_passthrough`, Tools, Profile, `egress_allow`, Kontrollen, Grenzen, Besitzer, Prüfsumme; keine Lock- oder Log-Pfade. Alle Texte laufen durch `logmodel._vis`.
9. **Statische Dateien:** feste Liste in `server.STATIC_FILES` (`index.html`, `app.js`, `dom.js`, `net.js`, `strip.js`, `views.js`, `style.css`, `favicon.svg`), beim Start einmal gelesen; `/` und `/index.html` liefern die Seite. Die CSP steht nur auf HTML.
10. **Frontend:** `href` ist nur `#...` aus sicheren Zeichen und wird aus geprüften Teilen gebaut (16-Hex-Session-ID, ganzzahliger `seq`, Anker nach festem Muster); `id` ebenso. Kein Zugriff auf `localStorage`, `sessionStorage` oder Cookies. Der Token lebt nur im Speicher; ein Neuladen braucht die URL aus dem Terminal (Seite sagt es). Ansichten per Hash (`#/live`, `#/sessions`, `#/session/<sid>`, `#/blocks`, `#/egress`, `#/approvals`, `#/quarantine`, `#/policy`); die Anker `#s-<sid>` und `#s-<sid>-<seq>` des Modells öffnen die Session-Ansicht und fokussieren die Zeile. Der Live-Feed lädt je der 30 neuesten Sessions nur die letzten etwa 200 Ereignisse und zeigt höchstens 300 Zeilen; der Pause-Knopf friert die gezeigten Zeilen ein, neue werden gezählt.
11. **Chain-Banner** wie der Bericht (Überschriften „Chain-Status: ok / ok (mit Hinweisen) / BROKEN“, derselbe Satz „beweist nicht …“); zusätzlich Hinweise für `loading`, `stale_model`, `live_check: partial`, Kürzungen und `log_rewritten` (eigener auffälliger Absatz). `log_rewritten` und die anderen Befunde der Leseschicht bleiben stehen; `LogTail.acknowledge()` wird vom Dashboard nicht aufgerufen (es ändert nichts, Quittieren ist Stufe 5).
12. **Nicht umgesetzt / offen:** kein `--host`; kein Zugriffszähler im Ausgabestrom; die „Weitere Ereignisse“-Zähler (`outbound_filtered`, `result_*`, `owner_reply`, `server_failed`) stehen als Tabelle „Ereignisse nach Art“ in der Sessions-Ansicht (`summary.by_kind`), `approval_*.mode` je Zeile der Zeitleiste und des Feeds.
