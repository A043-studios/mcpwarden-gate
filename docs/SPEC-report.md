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
