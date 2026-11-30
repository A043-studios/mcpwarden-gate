# Spec: Stufe 5b, lokale Approvals-Inbox (UI-4a)

Ziel: Freigaben, die ein Mensch liest und entscheidet, **auch wenn der Client keine Elicitation kann** (headless Agenten, CI, schwache Clients) und **getrennt vom Chatfenster des Modells**. Das Gateway legt eine Anfrage in eine lokale Warteschlange und wartet auf eine Entscheidung, die der Mensch über `mcpwarden-gate approve` (Terminal) oder `mcpwarden-ui --inbox` (Browser) trifft.

Das ist die **erste schreibende Funktion** des Dashboards und die erste Stelle, an der ein zweiter Prozess über eine Datei Einfluss auf das Gateway hat. Darum gilt: **fail-closed, gebunden, einmalig, signiert, sichtbar im Audit-Log**.

## 0. Bedrohungsmodell und Grenzen
- Das Modell darf keine Freigabe erzeugen, ändern oder wiederverwenden können. Es kennt den Schlüssel nicht und bekommt keinen Pfad dorthin.
- **Grenze (ehrlich):** Ein Agent mit Dateizugriff auf das Zustandsverzeichnis (`state_dir`) kann Anfragen lesen und, wenn er auch den Schlüssel lesen kann, Entscheidungen fälschen. Das Zustandsverzeichnis gehört daher in ein Verzeichnis, das die Tools des Agenten nicht erreichen (anderer Benutzer, Sandbox, Berechtigungen 0700). Die Dokumentation sagt das.
- Die Entscheidung ist an **genau diesen Aufruf** gebunden (Tool, Argument-Hash, Session, Labels). Dieselbe Entscheidung gilt für keinen anderen Aufruf, auch nicht für denselben mit anderen Argumenten, und nur **einmal**.
- Ein Mensch kann sich irren oder abstumpfen (Approval-Fatigue). Die Inbox zeigt deshalb, was passiert (lesbare Form, fremde Ziele zuerst, getarnte Ziele markiert, Wirkung des Aufrufs), nicht die Darstellung des Modells (`approve.readable_form` ist dafür schon da und wird benutzt).

## 1. Policy und Zustand
- Neuer Wert `approval = "inbox"` (neben `elicit`, `deny`, `stamp`); Policy-Feld `[gateway] state_dir = "..."` (Standard: `.mcpwarden-gate/` neben der Policy-Datei; wird mit 0700 angelegt; ein vorhandenes Verzeichnis mit anderen Rechten als 0700, ein Symlink oder ein fremder Besitzer → Fehler beim Start, Exit 2, kein Start).
- `inbox` verlangt, dass `approval_timeout` gesetzt ist (Standard 300 s; Hinweis: viele Clients brechen früher ab, empfohlen ≤ Client-Timeout).
- Schlüssel: `<state_dir>/approvals.key` (32 zufällige Bytes, 0600, `O_EXCL` beim Anlegen, nie in Log/Ausgabe). Das Gateway legt ihn beim ersten Start mit `inbox` an; `mcpwarden-gate approve --init` legt ihn ebenfalls an. Ohne lesbaren Schlüssel mit korrekten Rechten startet das Gateway im Modus `inbox` nicht.
- Dateien: `<state_dir>/approvals/<id>.req.json` (Anfrage, vom Gateway), `<id>.dec.json` (Entscheidung, vom Menschen). Alle Schreibvorgänge atomar (Temp + `os.replace`), 0600, `O_NOFOLLOW`; Lesen nur reguläre Dateien, Größenlimit 64 KB je Datei, höchstens 100 gleichzeitige Anfragen (weitere Aufrufe: sofort `deny` mit Grund `inbox full`).

## 2. Protokoll
**Anfrage** (`<id>.req.json`), `id = secrets.token_hex(16)`:
```
{"v":1,"id","created_ts","expires_ts","session_id","tool","control","reason",
 "labels_before":[..],"args_sha256","args_names":[..],"destinations":[..hosts..],
 "form":{"message","facts"},   // von approve.readable_form
 "preview":{"<argname>":"<gekürzt, maskiert>"}}
```
- `preview`: je Argument höchstens 200 Zeichen, Geheimnisse maskiert (`scan.protect_free`), Steuer-/Bidi-Zeichen sichtbar gemacht, höchstens 20 Felder. **Argumentwerte stehen nur hier (kurzlebig, 0600), nie im Audit-Log.** Die Datei wird nach Entscheidung oder Ablauf gelöscht.
- `args_sha256`: derselbe Hash wie im Audit-Log (`args_sha256`).
**Entscheidung** (`<id>.dec.json`): `{"v":1,"id","decision":"grant"|"deny","args_sha256","decided_ts","via":"cli"|"ui","mac"}`; `mac = HMAC-SHA256(key, canonical({id, tool, session_id, args_sha256, decision, created_ts}))`. 
**Gateway:** schreibt die Anfrage, schreibt `approval_requested` (`mode: "inbox"`, `request_id`), pollt alle 0,2 s auf `<id>.dec.json`, prüft: Datei regulär, Größe, `id` gleich, `args_sha256` gleich dem des Aufrufs, MAC gültig (konstantzeitig), nicht abgelaufen. Erst dann `grant` → `approval_granted` (`request_id`, `via`) und Aufruf; `deny` → `approval_denied` (neu, mit `request_id`, `via`, Grund) und `call_blocked`. **Jede andere Situation → `deny`** mit Grund (`timeout`, `bad signature`, `mismatch`, `malformed`, `inbox full`, `inbox unavailable`). Danach werden `.req.json` und `.dec.json` gelöscht (Entscheidung nie wiederverwendbar; eine zweite Datei mit gleicher `id` wird ignoriert und gemeldet).
- Fehlt jede Entscheidung bis `expires_ts` (= `created_ts + approval_timeout`): `deny` (Grund `timeout`), Anfragedatei gelöscht.
- Beenden des Gateways (Client schließt) löscht alle eigenen offenen Anfragen.
- Das Gateway **liest nie Argumente oder Texte aus der Entscheidungsdatei**, nur die genannten Felder.

## 3. Audit-Log
Neue/ergänzte Ereignisse (Schema bleibt v2): `approval_requested` mit `mode: "inbox"` und `request_id`; `approval_granted` mit `request_id`, `via`; `approval_denied` mit `request_id`, `via`, `reason` (Codes oben). Kein Argument-Klartext, keine Vorschauwerte, kein MAC. `logmodel`/`mcpwarden-ui` kennen die neuen Felder (Katalog `approval_denied`, Spalte „Modus/über“).

## 4. CLI `mcpwarden-gate approve`
- `approve [--policy P] [--once] [--init] [--list] [--explain]` (Zeigt die offenen Anfragen des `state_dir` der Policy; ersetzt die alte, nicht angebundene `PendingQueue`; die alte Datei `pending-approvals.jsonl` wird nicht mehr gelesen; Doku/README korrigieren).
- Zeigt je Anfrage die lesbare Form (`readable_form`), danach Auswahl `[g]rant / [d]eny / [s]kip`; **Standard ist Ablehnen** (Enter = deny). Ein Aufruf ohne Terminal (`stdin` kein TTY) entscheidet **nie** selbst: Ausgabe der Anfragen, Exit 3 („needs a person“); kein `--yes`-Schalter, keine Umgebungsvariable zum Automatisieren.
- Schreibt die signierte Entscheidung (Schlüssel aus dem `state_dir`), nur für nicht abgelaufene Anfragen; zeigt die Restzeit.
- Terminal-Injektion: alle Fremdtexte sichtbar gemacht (wie `scan`).

## 5. Dashboard `mcpwarden-ui --inbox`
- Ohne `--inbox` ändert sich nichts: **nur GET/HEAD**, kein Schlüssel wird gelesen, kein Zustandsverzeichnis geöffnet.
- Mit `--inbox [--state-dir DIR]` (Standard: `state_dir` der Policy; `--policy` ist dann Pflicht): zusätzliche Endpunkte, **nur** diese erlauben `POST`:
  - `GET /api/v1/inbox` → offene Anfragen (`id`, `created_ts`, `expires_ts`, `tool`, `control`, `reason`, `labels_before`, `args_names`, `destinations`, `form`, `preview`, `remaining_s`), höchstens 100, sortiert nach Ablauf; liest nur reguläre Dateien, Limits wie oben; ungültige Dateien werden gezählt (`invalid`), nicht angezeigt.
  - `GET /api/v1/inbox/csrf` → ein zufälliger CSRF-Wert (`secrets.token_urlsafe(16)`, an den Prozess gebunden, nicht an Cookies).
  - `POST /api/v1/inbox/<id>/decision` mit JSON `{"decision":"grant"|"deny"}`; verlangt: Bearer-Token, `Content-Type: application/json`, Header `X-MWG-CSRF` = der CSRF-Wert, `Origin` gleich der eigenen Origin (ein fehlender `Origin` bei POST → 403), Host-Prüfung wie bisher, Body ≤ 1 KB, `id` 32 Hex. Die Antwort sagt nur `{"ok":true}` oder einen Fehler (`expired`, `not_found`, `already_decided`, `bad_request`). Die Entscheidung wird wie in Abschnitt 2 signiert geschrieben (`via: "ui"`).
- **Kein automatisches Entscheiden:** das Frontend sendet nie ohne Klick; „grant“ erfordert einen zweiten Schritt (Bestätigungsdialog mit der lesbaren Form und der Restzeit), „deny“ einen Klick. Standardfokus im Dialog: Ablehnen. Keine Tastenkürzel für grant.
- Frontend: neue Ansicht „Freigaben (offen)“ mit Zähler im Tab; zeigt die lesbare Form (fremde Ziele zuerst, getarnte markiert), die Vorschau (nur Textknoten), Restzeit-Anzeige; alle Texte über `textContent`; kein Rohwert in Attribute; die bestehende statische Prüfung (kein `innerHTML` usw.) gilt weiter; `fetch` mit allen Headern; Fehlerzustände (abgelaufen, schon entschieden, getrennt) sichtbar.
- Stream: ein zusätzlicher Hinweis `inbox` (`pending` Zähler) im bestehenden `update`; keine Rohdaten.
- Server-Grenzen: höchstens 5 POST pro Sekunde und Token (darüber 429), Antworten ohne Details.
- `docs/ui-limits.md` und die Dashboard-Banner-Texte benennen: mit `--inbox` ist das Dashboard **nicht mehr nur lesend**.

## 6. Abnahme
1. Alle bisherigen Tests laufen (3612 + 14 xfail + 67 xpass).
2. **Protokoll:** Gateway mit Fake-Upstream und `approval = "inbox"`: Anfrage erscheint mit allen Feldern; gültige Entscheidung `grant` → Aufruf läuft; `deny` → `call_blocked` + `approval_denied`; kein Entscheid bis Ablauf → `deny/timeout`; falsches MAC, falscher `args_sha256`, fremde `id`, wiederverwendete Entscheidung (zweiter Aufruf mit anderer Anfrage-ID), abgelaufene Anfrage, Entscheidung vor der Anfrage (Vorab-Datei), Datei mit falschem Typ (FIFO/Symlink/Verzeichnis/zu groß), kaputtes JSON, `id`-Pfadtraversierung, Rechte falsch (Schlüssel 0644, `state_dir` 0755) → jeweils `deny` bzw. Startfehler, nie `allow`.
3. **Bindung:** gleiche Entscheidung für einen anderen Aufruf (anderes Argument, anderes Tool, andere Session) → `deny`.
4. **Keine Klartexte:** Audit-Log enthält weder Vorschauwerte noch Argumentwerte noch MAC noch Schlüssel; `.req/.dec` werden nach Abschluss gelöscht; Schlüssel nie in Ausgaben.
5. **CLI:** Anzeige, grant/deny/skip, Standard deny, ohne TTY Exit 3 ohne Entscheidung, `--init`, `--once`, abgelaufene Anfragen, Terminal-Injektion (ESC/Bidi), alte Datei `pending-approvals.jsonl` unbeachtet.
6. **Dashboard:** ohne `--inbox` bleibt POST 405 und es wird nichts geöffnet; mit `--inbox`: GET-Endpunkte, POST-Pflichtfelder (fehlender Token/CSRF/Origin/Content-Type, falsche Origin, falscher Host, zu großer Body, ungültige `id`) → 401/403/400/404/415; Replay; Rate-Limit; Entscheidung wirkt auf das Gateway (End-zu-End mit Subprozessen); Frontend statisch geprüft (kein innerHTML, kein automatisches Senden, Bestätigungsdialog vorhanden, Standardfokus auf Ablehnen); eingebauter Browser: Anfrage erscheint, Dialog, Ablehnung/Freigabe wirken, Konsole leer.
7. **E2E:** der Fremdserver-Lauf aus `docs/e2e/` mit `approval = "inbox"`: erst `deny` über CLI, dann `grant` über das Dashboard; Screenshots in `docs/e2e/screenshots/`.
8. Adversarial-Review ohne offene „important“-Befunde.

## 7. Nicht in dieser Stufe
Mehrere Personen, Identität, Rollen (UI-4b, braucht Auth); Benachrichtigungen; Policy-Änderung aus der Inbox; Freigaben mit Ablauf über mehrere Aufrufe („begrenzte Freigaben“, Paket B6).

## Entscheidungen (Builder 5b)
Klärungen der Umsetzung (Code: `src/mcpwarden_gate/inbox.py`, `gateway.py`, `__main__.py`; `ui/src/mcpwarden_ui/inbox.py`, `server.py`):
1. **MAC.** `inbox.decision_mac(key, id=, tool=, session_id=, args_sha256=, decision=, created_ts=)` = HMAC-SHA256 über `json.dumps({id, tool, session_id, args_sha256, decision, created_ts}, sort_keys=True, ensure_ascii=False)` (UTF-8, `surrogatepass`), als kleingeschriebenes Hex. `created_ts` ist der Wert der Anfragedatei (Zahl, auf drei Stellen gerundete Sekunden). `tool` und `reason` stehen in der Anfrage schon sichtbar gemacht und maskiert (`scan.fsafe`); das Gateway signiert genau die Zeichenkette der Datei.
2. **Dateien.** Anfragen: `os.replace` aus einer Temp-Datei (`.tmp-*`) im selben Verzeichnis. Entscheidungen: Temp-Datei, dann `os.link` auf den Endnamen (scheitert, wenn er vergeben ist: die erste Entscheidung gewinnt, die zweite meldet `already_decided`). Schlüssel: 32 Byte, `O_EXCL`, 0600; beim Lesen Besitzer, Rechte (keine Gruppen-/Fremdbits) und genau 32 Byte geprüft. `state_dir` und `approvals/`: Symlink, Fremdbesitz oder Rechte außer 0700 sind ein Startfehler (Exit 2), nie eine Reparatur.
3. **Gründe der Ablehnung** (`approval_denied.reason`): `declined` (ein Mensch hat abgelehnt), `timeout`, `bad signature`, `mismatch` (andere ID, anderer `args_sha256`, oder eine Entscheidung lag schon vor der Anfrage), `malformed` (Typ, Größe, JSON, Felder), `inbox full`, `inbox unavailable`, `client closed`. Für Fälle ohne Anfragedatei (`inbox full`, `inbox unavailable`) steht `request_id` leer und es gibt kein `approval_requested`. `via` ist `cli` oder `ui` bei einer echten, signierten Entscheidung, sonst `gateway`. Danach schreibt der gemeinsame Pfad `call_blocked`.
4. **Prüfreihenfolge der Entscheidungsdatei:** Typ/Größe/JSON/Pflichtfelder (`malformed`), `id` und `args_sha256` (`mismatch`), MAC konstantzeitig (`bad signature`), Ablauf (`timeout`, auch für eine gültige, aber verspätete Entscheidung). `decided_ts` wird ignoriert, `via` nur aus `cli`/`ui` übernommen.
5. **Warten.** Mit Serve-Schleife wartet das Gateway über die Nachrichtenschlange des Clients (Takt 0,2 s); das Ende des Client-Streams ist `client closed` (Anfrage gelöscht). Bei einem direkten `Gateway.call` ohne Serve-Schleife wird nur geschlafen. SIGTERM beendet die Sitzung im Modus `inbox` normal (Anfragen werden gelöscht). Ein später auftauchendes zweites `.dec.json` einer erledigten Anfrage wird beim nächsten Abschluss gelöscht und auf stderr gemeldet.
6. **Policy.** `approval = "inbox"` verlangt `approval_timeout >= 1` (sonst Ladefehler). `state_dir` ist relativ zur Policy-Datei. `diff`: `state_dir` zählt als `widening`; `elicit` <-> `inbox` ist `approval_changed` (`changed`). `explain` zeigt `inbox` wie `elicit` als `ask`.
7. **CLI.** Ohne Terminal und ohne offene Anfragen: Ausgabe „No open approvals“, Exit 0 (nichts zu entscheiden). Ohne Terminal mit offenen Anfragen: Anzeige, Exit 3, `--list` entscheidet nie und endet mit 0. Eingabe: nur `g`/`grant` gibt frei, `s`/`skip` überspringt, Enter und `d`/`deny` lehnen ab, anderes wird neu erfragt; Ende der Eingabe (EOF) oder Strg-C entscheidet nichts. Fremdtexte der Anfragedatei laufen noch einmal durch eine Sichtbarmachung (ohne Verdoppeln des Gegenschrägstrichs).
8. **Dashboard.** `--inbox` ohne `--state-dir` verlangt `--policy`; `--state-dir` ohne `--inbox` ist Exit 2; das Verzeichnis wird beim Start nur geprüft, nie angelegt (Hinweis auf `approve --init`). Statuscodes der Entscheidung: 200 `{"ok":true}`; 401 Token; 403 fehlender oder falscher `Origin` (muss `http://<Host-Kopf>` sein) oder falscher CSRF-Wert; 415 Content-Type; 400 Body (fehlt, größer als 1 KB, kein JSON, andere Felder als `decision`, Query, Transfer-Encoding); 404 ungültige oder unbekannte ID; 409 `already_decided`; 410 `expired`; 429 Rate-Limit; 503 Schlüssel/Verzeichnis. Das Rate-Limit zählt Anfragen, die alle Prüfungen bis zur ID bestanden haben (nicht die, die schon an Token, Origin, Content-Type, CSRF oder Body scheitern). `GET /api/v1/inbox` liefert zusätzlich `pending` und je Anfrage `preview_more`; entschiedene (Entscheidungsdatei da) und abgelaufene Anfragen fehlen. Ohne `--inbox` sind die Inbox-Pfade 404 und jedes POST 405. Der Stream-Hinweis ist `inbox: {"pending": N}` in jedem `update`; die Zeile „Modus“ der Zeitleiste zeigt bei `approval_granted`/`approval_denied` das `via` (kein neues Feld im Modell).
9. **Lesbare Form.** `approve.inbox_view`: die Zeile „Arguments“ der `readable_form` wird durch die gekürzte, maskierte Vorschau ersetzt; Ziele im Text und in `facts` laufen durch `scan.fsafe` (kein Rohtext, keine Zeilenfälschung). `readable_form` selbst macht jetzt auch in der Elicitation die Anzeige fremder Ziele sichtbar (Steuerzeichen als `\uXXXX`, Geheimnisse maskiert).
10. **Entfernt/angepasst.** `PendingQueue` und vier Tests dazu (`tests/test_approve.py`, `tests/test_base_review.py` F10) entfallen, weil die Klasse ersetzt ist; `docs/SPEC-base-hardening.md` Abschnitt 10 trägt einen Nachtrag. Bestehende UI-Tests, die „nur GET/HEAD ohne `--inbox`“ verlangen, sind unverändert.
