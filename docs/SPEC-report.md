# Spec: `mcpgate report` (UI-1)

Ziel: Aus Audit-Logs (v2, alte v1-Logs eingeschränkt) eine **einzelne, selbstenthaltene, deterministische HTML-Datei** erzeugen, die zeigt, was passiert ist und warum etwas blockiert oder gefragt wurde. Nur Lesen; das Gateway wird nicht verändert (außer Abschnitt 1).

## 1. Voraussetzung: Feld `labels` (additiv, Schema bleibt v2)
Jedes Ereignis, das eine Entscheidung oder einen Aufruf betrifft (`call_allowed`, `call_blocked`, `call_unknown`, `call_failed`, `approval_*`, `result_*`, `outbound_filtered`), bekommt das Feld `labels`: sortierte Liste der Session-Labels **nach** diesem Ereignis (z. B. `["D","U"]`). So lässt sich der Label-Streifen („wann bekam die Session U, wann D?") aus dem Log ableiten. Fehlt das Feld (ältere v2-Logs), zeigt der Report „Labels nicht protokolliert" statt zu raten. Kein Argument-Klartext, keine weiteren Felder.

## 2. CLI
`mcpgate report [--policy gateway.toml] [--log PFAD] [--out report.html] [--title TEXT]`
- `--log`: Datei oder Verzeichnis; Standard `audit_log` aus der Policy (wie `evidence`). `--out` Standard `mcpgate-report.html`; `-` schreibt auf stdout.
- Exit 0, wenn erzeugt; Exit 2 bei fehlendem oder leerem Log; **Exit 0 auch bei gebrochener Kette** (der Bericht zeigt dann das Banner), aber nie ein Bericht ohne Prüfergebnis.
- Ruft intern `evidence.load_log` und `evidence.verify_log` auf und zeigt deren Ergebnis; keine eigene Prüflogik.

## 3. Inhalt (Reihenfolge)
1. **Kopf + Banner:** Titel, Zeitraum (`ts` min/max aus dem Log), Chain-Status (ok / BROKEN mit Problemcodes / Warnungen). Banner ganz oben und visuell eindeutig, wenn `verify_log` Probleme meldet oder mehr als ein `policy_sha256` im Log steht oder v1-Zeilen vorkommen.
2. **Übersicht:** Anzahl Sessions, Aufrufe, Ergebnis (erlaubt / blockiert / gefragt / freigegeben), `policy_sha256` je Session (gekürzt auf 12 Zeichen, voller Wert im `title`-Attribut).
3. **Sessions:** Tabelle (Start, Profil, Policy-Hash, Aufrufe, Blockierungen, Freigaben, Labels am Ende, `session_end` ja/nein).
4. **Session-Detail** je Session (Detail-Block mit Anker `#s-<session_id>`): Zeitleiste aller Ereignisse (seq, relative Zeit, Ereignis, Tool, Ergebnis, Kontrolle, Begründung) und darüber der **Label-Streifen** als SVG: Zeitachse nach `seq`, farbige Abschnitte für „kein Label", `U`, `D`, `U+D`, markiert die Stelle des ersten Rule-of-Two-Treffers (`control == "rule_of_two"`).
5. **Blockierungen:** Zähler je `control` und je Tool, mit Begründungen (eindeutige Texte, Häufigkeit).
6. **Ziele (Egress):** alle `destinations` aus dem Log, je Host: Anzahl, Erstsichtung (Session, seq), ob in der Allowlist (nur wenn `--policy` angegeben; sonst „unbekannt").
7. **Freigaben:** Anzahl angefragt / gestempelt / gewährt, Freigabequote je Kontrolle (Warnhinweis ab ≥ 95 % bei ≥ 10 Anfragen: Approval-Fatigue).
8. **Quarantäne und Drift:** `server_quarantined`, `tool_quarantined` mit Grund.
9. **Fußzeile:** Version des Reports/Gateways, SHA-256 der Eingabelog-Bytes. **Kein Erzeugungszeitpunkt.**

## 4. Eigenschaften
- **Deterministisch:** gleiche Eingabe (Log + Policy + Optionen) → bitgleiche Ausgabe. Keine Uhrzeit, keine Zufallswerte, stabile Sortierung.
- **Selbstenthaltend:** eine Datei, kein externes Laden (keine URLs in `src`/`href` außer `#`-Anker), Diagramme als Inline-SVG, **kein JavaScript**.
- **Strikte CSP** als `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:">` (kein `script-src`).
- **Alle Log-Inhalte werden HTML-escaped** (Text und Attribute, inkl. `title`, SVG-Text, Anker-IDs). Anker-IDs nur aus validierten `session_id` (16 Hex), sonst Zähler.
- **Lange Werte** werden auf 200 Zeichen gekürzt (mit Auslassungszeichen); Steuerzeichen und Bidi-Zeichen werden sichtbar als `\uXXXX` dargestellt, nicht gerendert.
- **Nie mehr zeigen als im Log steht;** keine Argumentwerte.
- Barrierearm: semantisches HTML (`table`, `th scope`, `h1..h3`), Kontrast ausreichend, Farbe nie einziger Träger (Label-Streifen mit Text/Muster), druckbar (`@media print`).
- Größe: Bericht über 5.000 Ereignisse bleibt unter 10 MB; Zeitleiste je Session kürzt ab 2.000 Zeilen mit Hinweis.

## 5. Abnahme
1. Alle bisherigen Tests laufen (200).
2. Demo-Log (`demo/run_demo.py` oder ein erzeugtes Beispiel mit mindestens einer Rule-of-Two-Auslösung) → Bericht enthält alle Abschnitte; Label-Streifen markiert die richtige Stelle.
3. XSS-Log: Werte mit `<script>`, `onerror=`, `"`, `'`, `</svg>`, Steuer- und Bidi-Zeichen, überlangen Strings, Anker-Injektion → keine ausführbaren Inhalte, keine ungeescapten Fragmente (Test per HTML-Parser: kein `script`-Element, keine `on*`-Attribute, keine `javascript:`-URLs).
4. Determinismus: zweimal erzeugen → bitgleich.
5. Gebrochene Kette → Banner + Problemcodes sichtbar, Exit 0.
6. v1-Log → Bericht mit Hinweis „keine Kette (v1)", ohne Label-Streifen.
7. `docs/report-limits.md` „Was das nicht kann" (zeigt nur Protokolliertes; Authentizität hängt an externem Anker; keine Kosten/Tokens).

## Entscheidungen (Builder, Lücken der Spec; engste Lesart)
1. **`labels` (§1)** steht an `call_allowed`, `call_blocked`, `call_unknown`, `call_failed`, `outbound_filtered`, jedem `approval_*` und jedem `result_*`; Wert = `sorted(session.labels)` zum Zeitpunkt des Schreibens (bei `call_allowed` nach der Verfärbung durch das Ergebnis, bei `approval_*`/`call_blocked` unverändert). Nicht an `session_start`, `session_end` (hat schon `labels` am Ende), `server_*`, `tool_quarantined`. `session_labels` an `call_allowed` bleibt.
2. **CLI**: `--policy` ohne Angabe bedeutet `gateway.toml`, wird aber nur geladen, wenn es gebraucht wird (kein `--log`) oder ausdrücklich angegeben ist; die Allowlist wird **nur bei ausdrücklichem `--policy`** benutzt, sonst „unbekannt". `--out` hat für `report` den Standard `mcpgate-report.html` (für `derive`/`export` weiter `-`). Exit 2 auch bei einem Log, das nur unlesbare Zeilen enthält, bei fehlender Policy-Datei und bei nicht beschreibbarer Ausgabe. Unlesbare Zeilen erscheinen als Problem `unparsable_line: <datei:zeile>` im Banner (wie bei `evidence --verify-log`); Verzeichnis-Logs prüfen mit `directory=True`.
3. **`render`-Signatur** `render(records, *, verify=None, policy=None, title="mcpgate report", source_sha256="") -> str`. `verify=None`: wird mit `verify_log(records)` berechnet. `policy`: `Policy` (oder alles mit `egress_allow`, oder eine Liste von Hosts); nur die Allowlist wird benutzt. Leeres `source_sha256`: die Fußzeile sagt „nicht angegeben". `source_sha256(path)` (Funktion in `report.py`) hasht bei einer Datei ihre Bytes, bei einem Verzeichnis die Bytes der Session-Dateien (ohne `index.jsonl`) hintereinander in `load_log`-Reihenfolge.
4. **Welche Zeilen zählen**: wie `evidence.decisions()`: v2-Zeilen mit gültiger Session-ID und v1-Zeilen vor der ersten v2-Zeile. Andere Zeilen (`v1_after_v2`, ungültige ID) werden nicht als Session gezeigt, nur gezählt („nicht belegte Zeile(n) ignoriert", Prüfcodes im Banner). Die v1-Zeilen bilden eine Pseudo-Session mit Anker `#s-n1` (Zähler statt ID).
5. **Zählung**: „Aufrufe" = `call_allowed` + `call_blocked`/`call_denied` + `call_unknown` + `call_failed`; „blockiert" = `call_blocked`/`call_denied`; „gefragt" = `approval_requested`; „freigegeben" = `approval_granted`; `call_unknown` und `call_failed` stehen zusätzlich einzeln in der Übersicht. „Gestempelt" = `approval_stamped`. Freigabequote je Kontrolle = gewährt / angefragt; Warnung bei ≥ 95 % und ≥ 10 Anfragen **je Kontrolle** (nicht gesamt).
6. **Label-Streifen**: Achse nach `seq` (bei ungültigem oder über 10^9 liegendem `seq` nach Zeilenindex); er beginnt beim ersten Ereignis mit `labels` (kein Raten über den Zustand davor), `session_end` zählt nicht als Ereignis mit Labels, aufeinanderfolgende gleiche Zustände sind ein Abschnitt; Zustände „kein Label", `U`, `D`, `U+D` mit Text und Muster. Markiert wird die erste Zeile der Session mit `control == "rule_of_two"` (das ist normalerweise `approval_requested`, ohne Mensch das `call_blocked`). Hat eine Session keine Zeile mit `labels`: „Labels nicht protokolliert". „Labels am Ende" = `session_end.labels`, sonst `labels` des letzten Ereignisses, sonst „unbekannt".
7. **Darstellung**: Sprache Deutsch (`lang="de"`); Steuer-, Format- (Bidi, Zero-Width, BOM), Zeilen-/Absatztrenner und Surrogate als `\uXXXX` mit **Kleinbuchstaben-Hex** (wie `backslashreplace` im Audit), jenseits U+FFFF `\UXXXXXXXX`; Kürzung auf 200 Zeichen vor dem Maskieren, markiert mit „…". Kein `xmlns` im Inline-SVG (damit keine URL im Dokument steht). Zeiten als UTC (`JJJJ-MM-TT hh:mm:ss.mmmZ`), relative Zeit als `+x.xxxs` zum ersten Ereignis der Session.
8. **Egress**: je Host Ereignisse mit diesem Ziel (auch blockierte Versuche), davon `call_allowed`, Erstsichtung (erste Session in Berichtsreihenfolge, `seq` der Zeile), Allowlist ja/nein/unbekannt.
9. **Sortierung**: Sessions nach erstem `ts`, dann `session_id` (Pseudo-Session zuerst); Tabellen nach Anzahl absteigend, dann Text; Hosts alphabetisch; Zeitleiste in Eingabereihenfolge der Session.
10. **Quarantäne**: nur `server_quarantined` (Server, `reason`) und `tool_quarantined` (Tool, `status`); `server_failed` gehört nicht dazu.
11. **Beispiel**: `docs/examples/report-demo.html` entsteht aus `docs/examples/make_report_demo.py` (echtes Gateway mit In-Process-Tools, feste Uhr und feste Session-IDs); ein Test prüft, dass die Datei dem Skript entspricht.
