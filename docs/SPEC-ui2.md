# Plan und Spec: Dashboard 2 (`mcpwarden-ui`, neue Oberfläche)

Anlass: Die erste Oberfläche (`docs/SPEC-ui.md`, reines JavaScript ohne Bibliothek) ist sicher und funktioniert, sieht aber nach Werkzeug aus, nicht nach Produkt. Referenz ist ein Analytics-Dashboard im Stil moderner Produkt-Oberflächen (Bildschirmfoto vom 30.11.2026): Seitenleiste mit Quellenwahl und Navigation, Kopfzeile mit Zeitraum-Filtern, Kennzahl-Karten, Diagramme (Verlauf, Ring, Balken), ruhiges Schwarz-Weiß mit viel Weißraum.

Dieses Dokument ist der Plan und die Spec. Die **Sicherheitsregeln aus `docs/SPEC-ui.md` (Teil B) und `docs/SPEC-inbox.md` gelten unverändert**, soweit unten nicht ausdrücklich geändert.

## 1. Entscheidungen

**D1. „Vercel UI SDK“ ist ein Sammelname, kein einzelnes Paket.** Recherche (30.11.2026, Quellen im Anhang): Es gibt kein offizielles „Vercel UI SDK“ für Dashboards. Vercel-nah sind (a) **shadcn/ui** (Komponenten auf Radix und Tailwind, Quelltext wird ins Projekt kopiert; offizielle Diagramm-Komponenten auf Recharts), (b) **Tremor** (React, Tailwind, Radix; von Vercel übernommen; Kennzahl-Karten und Diagramme), (c) **Geist** (Vercels Designsystem; React-Komponenten `@vercel/geistcn`, Schrift und Symbole als eigene Pakete; die Doku nennt keine Diagramme). Die Referenz sieht aus wie shadcn/ui mit Recharts. **Wahl: shadcn/ui (Radix, Tailwind) mit den shadcn-Diagramm-Komponenten (Recharts) und Lucide-Symbolen; Schrift und Farben kommen aus der Corporate Identity von A+43 (D7), nicht aus Geist**, in React mit TypeScript, gebaut mit Vite. Tremor bleibt Alternative, falls ein Diagramm in shadcn fehlt. Offen und zu prüfen vom Builder: genaue Versionen, Lizenzen (alle müssen MIT/ISC/Apache-2.0/BSD/0BSD/OFL sein), Node-Kompatibilität (lokal Node 20.14).

**D7. Corporate Identity A+43 (www.a043.xyz, gelesen am 30.11.2026).** Die Oberfläche trägt die Gestaltung der Website von A+43, nicht ein Fremd-Theme:
- **Farben (Variablen der Website):** Weiß `#ffffff`, Schwarz `#0b0b0b` (Text und Flächen), Beige `#d8cbb6` (Akzent, Hervorhebung, Hover-Flächen), Grau `#8a8580` (Nebentext, Linien). Hintergrund weiß, Text `#0b0b0b`. Dunkles Layout: Hintergrund `#0b0b0b`, Text weiß, gleiche Akzente. **Statusfarben für Bedeutung (blockiert, gefragt, ok) kommen zusätzlich dazu**, bleiben gedämpft und werden nie als einziger Träger verwendet; Beige ist KEINE Statusfarbe.
- **Schriften:** `Jost` (variabel, 100–900) für Fließtext und Überschriften (Überschriften fett, 700), `Barlow Condensed` (500 und 700) in Großbuchstaben mit Laufweite für Beschriftungen, Navigation, Kennzahl-Titel und Zeitraum-Schalter (wie „MENU“ und „SCROLL DOWN“ auf der Website). Bezug über die npm-Pakete `@fontsource-variable/jost` und `@fontsource/barlow-condensed` (Schriften unter SIL Open Font License; die Website liefert dieselben Dateien `jost-latin-wght-normal.woff2`, `barlow-condensed-latin-500/700-normal.woff2` selbst aus), lokal eingebunden, `font-src 'self'`; Lizenztext in `ui/THIRD_PARTY.md`.
- **Marke:** Kopf der Seitenleiste zeigt das Logo von A+43 (`a43-logo-sm.webp`, Höhe 26 px wie im Kopf der Website; die Website invertiert es per Filter je nach Untergrund: das Verhalten ist im Browser mit der Website zu vergleichen und nachzubauen) neben dem Produktnamen **mcpwarden** (Barlow Condensed, Großbuchstaben). Favicon und Touch-Symbol: `favicon.svg` (schwarzes Quadrat mit abgerundeten Ecken, weißer Kreis mit Kreuz), `favicon.ico`, `apple-touch-icon.png` von der Website. Die Dateien liegen als Kopie im Repo unter `ui/frontend/public/brand/` (Herkunft und Abrufdatum in `ui/frontend/public/brand/README.md`); Rechte an Logo und Marke liegen bei A+43, die MIT-Lizenz des Codes erstreckt sich NICHT auf die Marke (Hinweis in README und `ui/THIRD_PARTY.md`).
- **Ton der Gestaltung:** klar, grafisch, viel Weißraum, wenig Dekoration; scharfe bis leicht gerundete Kanten (Rundung klein, 2–6 px; die Referenz „Yavio“ hat größere Rundung: die Website von A+43 gewinnt); Linien dünn, Grau; große Kennzahlen in Jost 700; Beschriftungen Barlow Condensed in Großbuchstaben. Die Seite „Über das Projekt“ (Fußzeile der Seitenleiste) nennt A+43 und verlinkt auf www.a043.xyz (Link über die geprüfte Konstante, nicht aus Log-Daten).

**D2. Das widerruft die Entscheidung „kein Framework“ aus `docs/SPEC-ui.md`.** Sie war ausdrücklich widerrufbar („wird die Oberfläche später zu groß, wird neu entschieden“). Der Preis ist eine größere Angriffsfläche durch Fremdcode im Browser. Darum die Regeln in D3 bis D5.

**D3. Bauen ohne Node für Nutzer.** Quelltext in `ui/frontend/` (Vite, React, TypeScript, Tailwind, shadcn/ui-Komponenten als Quelltext). Das **gebaute Ergebnis wird eingecheckt** in `ui/src/mcpwarden_ui/static/` (Skripte und Stile in Dateien mit festen Namen, Hash im Dateinamen erlaubt, Allowlist des Servers wird aus dem Build-Manifest erzeugt). Das Python-Paket bleibt ohne Node und ohne Abhängigkeiten. Ein CI-Job `frontend` baut neu (`npm ci --ignore-scripts`, `npm run build`) und schlägt fehl, wenn sich die eingecheckten Dateien ändern (reproduzierbarer Build).

**D4. Lieferkette.** Exakte Versionen, `package-lock.json` mit Integritätssummen, Installation nur mit `--ignore-scripts`, keine Laufzeit-Netzzugriffe, Schrift lokal, Lizenz-Allowlist (Prüfung in CI), Stückliste `ui/THIRD_PARTY.md` (Paket, Version, Lizenz; erzeugt beim Build), Dependabot für npm (wöchentlich, gruppiert), möglichst wenige direkte Abhängigkeiten (React, React-DOM, Recharts, Radix-Pakete, Tailwind als Build-Werkzeug, Lucide, Geist-Schrift, class-variance-authority, clsx, tailwind-merge).

**D5. Sicherheitsinvarianten bleiben.** CSP: `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'` (neu nur `font-src 'self'`; kein `unsafe-inline`, kein `unsafe-eval`). Folgen: kein Bibliothekscode, der `<style>`-Elemente oder `style=`-Attribute im Markup erzeugt (React setzt Stile über das DOM-Objektmodell, das ist erlaubt); Komponenten, die das nicht können, werden ersetzt oder angepasst. Alle Log-Strings erscheinen als React-Textknoten; **verboten im eigenen Quelltext**: `dangerouslySetInnerHTML`, `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval`, `new Function`, dynamische `href`/`src` aus Log-Daten (nur aus geprüften Teilen, wie bisher `sessionHref`/`anchorHref`-Muster), kein `localStorage` für Token (Token bleibt im Speicher; erlaubt ist `localStorage` nur für Oberflächen-Einstellungen wie Theme, mit try/catch), kein Cookie. Durchsetzung: ESLint-Regeln, statische Quelltext-Tests (Tests prüfen jetzt den **eigenen Quelltext** `ui/frontend/src`, nicht mehr das gebündelte Ergebnis, das React enthält), und ein **Laufzeittest im Browser**: Seite lädt, alle Ansichten werden besucht, die Konsole enthält keinen CSP-Verstoß und keinen Fehler.

**D6. Ehrlich bleiben.** Keine erfundenen Kennzahlen: das Log enthält keine Latenz, keine Kosten, keine Umsätze, keine Nutzer (`identity` ist leer). Kennzahlen: Sessions, Aufrufe, erlaubt, blockiert (Quote), gefragt/freigegeben/gestempelt, fremde Ziele, Kettenstatus. Eine Veränderung gegenüber dem Vorzeitraum erscheint nur, wenn beide Zeiträume Daten haben; **Division durch null zeigt „–“** (nie „Infinity%“, wie in der Referenz). Jede Karte hat einen Hinweis „Quelle: Audit-Log, Ereignis X“. Der Banner zum Kettenstatus und der Hinweis „Was dieses Dashboard nicht belegt“ bleiben sichtbar auf jeder Seite (kompakter, aber nicht versteckt).

## 2. Informationsarchitektur und Aussehen

**Rahmen:** feste Seitenleiste links (ab 1024 px; darunter einklappbar), Kopfzeile mit Seitentitel, Zeitraum-Schaltern (`1 Std.`, `24 Std.`, `7 Tage`, `30 Tage`, `Alles`, dazu Datumsbereich), Profil-Filter (Auswahl aus den Profilen im Log) und Theme-Schalter (hell, dunkel, System). Seitenleiste: Marke `mcpwarden`, darunter eine **Quellenkarte** (Name der Policy-Datei oder des Log-Pfads als Dateiname, Zustand der Kette als Punkt und Text, „verbunden“/„getrennt“), dann Navigation mit Symbolen: Übersicht, Live, Sessions, Blockierungen, Ziele, Freigaben, Inbox (Zähler, nur mit `--inbox`), Quarantäne, Policy; unten Einstellungen (Theme, Sprache später) und Version. Ruhige Typografie (Geist), große Zahlen in Karten, Rundung 8 px, dünne Rahmen, wenig Farbe: Schwarz/Weiß/Grau, **Farbe nur für Bedeutung** (blockiert, gefragt, ok), nie als einziger Träger (Symbol und Text).

**Übersicht (Startseite):**
- Kettenstatus-Banner (wie bisher, kompakter).
- Sechs Kennzahl-Karten: Sessions, Aufrufe, Blockiert (Zahl und Quote), Gefragt (davon freigegeben/abgelehnt/gestempelt), Fremde Ziele, Kette. Jede mit Vergleich zum Vorzeitraum, wenn möglich.
- Diagramm „Aufrufe über die Zeit“ (gestapelt: erlaubt, blockiert, gefragt, unbekannt/fehlgeschlagen) mit Umschalter Stunde/Tag/Woche; Tooltip; Tastaturzugriff; Tabelle-Alternative („Als Tabelle anzeigen“).
- Ringdiagramm „Blockierungen nach Kontrolle“ mit Legende und Zahlen (mit Text, nicht nur Farbe).
- Balkendiagramm „Top-Tools“ (Aufrufe, Anteil blockiert).
- Karte „Ziele“ (Hosts, Anzahl, auf der Allowlist ja/nein/unbekannt).
- Karte „Label-Verlauf“: die letzten Sessions als kleine Label-Streifen (U, D, UD) mit Auslöser-Marke.
- Tabelle „Letzte Sessions“ (Start, Profil, Aufrufe, Blockierungen, Freigaben, Labels am Ende, Zustand) mit Link zur Detailseite.

**Weitere Seiten** (Funktionen wie in `docs/SPEC-ui.md` B4, neu gestaltet mit denselben Bausteinen): Live (Tabelle mit Filtern, Pause, Zustand je Session), Sessions (sortierbare Tabelle, Suche), Session-Detail (Kopfkarten, Label-Streifen als eigene SVG-Komponente mit Mustern und Legende, Flow-Schutz-Karte, Zeitleiste mit „Warum“, Labels vorher → nachher, Anker `#s-<sid>-<seq>`), Blockierungen (nach Kontrolle, Gründe), Ziele, Freigaben (Quote, Fatigue-Hinweis, „ohne Prüfung durchgelassen“), Inbox (Karten, Bestätigungsdialog mit Radix-Dialog: Fokus auf „Ablehnen“, kein automatisches Senden, Restzeit, Regeln aus `docs/SPEC-inbox.md` unverändert), Quarantäne, Policy (Karten mit maskierten Start-Befehlen).

**Qualität:** Leere Zustände, Ladezustände (Skeleton), Fehlerzustände („unlesbare Antwort“, getrennt mit Wiederverbinden). Responsiv (Telefonbreite lesbar, kein horizontales Scrollen der Seite). Barrierefrei: Tastaturbedienung, sichtbarer Fokus, Rollen und Beschriftungen, Kontrast AA in hell und dunkel, `prefers-reduced-motion`, Diagramme mit Tabellen-Alternative. Texte deutsch, wie bisher; Texte liegen in einer Datei (Vorbereitung für Englisch).

## 3. Neue API: Statistik

`GET /api/v1/stats?from=<epoch>&to=<epoch>&bucket=hour|day|week&profile=<name>` (Bearer-Token, alle bestehenden Regeln für Host, Origin, Header, Grenzen):
```
{"stats_version":1,
 "range":{"from","to","bucket","buckets":N},
 "totals":{"sessions","calls","allowed","blocked","asked","granted","denied","stamped","unknown","failed","foreign_destinations"},
 "previous":{...dieselben Summen für den gleich langen Zeitraum davor...} | null,
 "series":[{"t","allowed","blocked","asked","unknown","failed"}],
 "by_control":[{"control","count"}],
 "tools":[{"tool","calls","blocked","asked"}],      // höchstens 20, nach Aufrufen
 "hosts":[{"host","count","allowed"}],              // höchstens 20; allowed true/false/null
 "profiles":["..."],
 "truncated":{...Zähler, wenn etwas gekürzt wurde...}}
```
- Berechnet **aus allen gelesenen Records** (nicht aus der auf 2.000 Ereignisse gekürzten Zeitleiste des Modells), gecacht je (Log-Stand, Parameter), höchstens 500 Zeitabschnitte (sonst `bucket` automatisch gröber, `truncated.bucket_coarsened`), Zeitraum höchstens 366 Tage, ungültige Parameter → 400, `from > to` → 400, höchstens 1.000.000 Records je Berechnung in unter 2 Sekunden.
- Alle Strings sichtbar gemacht und gekürzt (`logmodel.visible`), kein Argumentwert. Zeitabschnitte in UTC, ganze Vielfache der Bucketgröße. Zeitstempel ungültig oder fehlend → Ereignis zählt in den Summen „ohne Zeit“ (`totals_untimed`), nicht in der Reihe.
- Zählregeln wie im Modell/Bericht (gleiche Quelle: `logmodel`; Konsistenztest gegen `build_model` für den Zeitraum „Alles“).
- Neues Modul im Kern: `mcpwarden_gate.logstats` (`build_stats(records, *, from_, to, bucket, profile, allow)`), Endpunkt im Dashboard; Spec-Tests aus dieser Spec.

## 4. Phasen

| Phase | Inhalt | Abnahme |
|---|---|---|
| P1 | `logstats` und `/api/v1/stats` (Kern + Dashboard), Spec-Tests, Review | Teil 3, alle bisherigen Tests grün |
| P2 | `ui/frontend/` Gerüst: Vite, React, TS, Tailwind, shadcn/ui, Recharts, Geist-Schrift; Build nach `static/`; Server-Allowlist aus dem Manifest; CI-Job `frontend` (reproduzierbarer Build, Lizenz-Allowlist, Stückliste); ESLint-Regeln (D5) | `npm run build` reproduzierbar, Seite lädt unter der strikten CSP ohne Konsole-Fehler |
| P3 | Rahmen (Seitenleiste, Kopfzeile, Theme) und Übersicht | Bilder im eingebauten Browser, hell und dunkel, Telefonbreite |
| P4 | Alle übrigen Seiten portiert, Inbox mit Dialog, Live-Strom, Zustände | Funktionsparität zu `docs/SPEC-ui.md` B4 und `docs/SPEC-inbox.md` (bestehende UI-Tests laufen, soweit sie Verhalten prüfen; Quelltext-Prüfungen zeigen auf den neuen Quelltext) |
| P5 | Adversarialer Review (XSS-Tests mit feindlichem Log, CSP im Browser, Lieferkette, Barrierefreiheit), Fixer | keine offenen „important“-Befunde |
| P6 | Neue Screenshots (`docs/e2e/screenshots/`), Doku (`docs/ui-limits.md`, README), `PLAN.md` | Bilder zeigen das echte E2E-Log |

## 5. Was sich an den Tests ändert
- Tests, die die **ausgelieferten JS-Dateien** nach verbotenen Wörtern durchsuchen (`ui/tests/test_ui_frontend_static.py` u. a.), prüfen künftig den **eigenen Quelltext** (`ui/frontend/src`); das Bündel enthält Bibliothekscode (React enthält z. B. `innerHTML` für SVG-Namensräume) und wird stattdessen im Browser unter der CSP geprüft. Jede solche Umstellung wird begründet.
- Die Allowlist der statischen Dateien im Server wird aus dem Build-Manifest erzeugt; Tests prüfen weiter: nur diese Dateien, Traversierung 404, feste Content-Types.
- Neue Tests: Statistik-Endpunkt (Teil 3), Build-Manifest ↔ Server-Allowlist, Quelltext-Regeln (D5), Lizenz-Allowlist.

## Anhang: Quellen der Recherche (30.11.2026)
shadcn/ui Diagramme und Blöcke (ui.shadcn.com), Tremor (von Vercel übernommen; React, Tailwind, Radix), Geist-Designsystem (vercel.com/geist; `@vercel/geistcn`), Bklit UI (shadcn-Registry für Diagramme). Es sind überwiegend Dokumentationsseiten und Blogs; Versionen, Lizenzen und Node-Kompatibilität sind vom Builder gegen die Pakete selbst zu prüfen.


## Entscheidungen (Builder P1, Statistik-API)
Die Spec ist an diesen Stellen offen; so ist es umgesetzt (Details und Grenzen in `docs/stats-limits.md`):
- **Zeitraum:** beidseitig geschlossen (`from <= ts <= to`). `previous` ist halboffen (`from-L <= ts < from`) und `null`, wenn dort keine gezählte Zeile liegt, bei Länge 0 und bei „Alles“.
- **Fehlende Grenzen:** `from`/`to` dürfen fehlen; eine fehlende Grenze kommt aus den Daten, höchstens 366 Tage von der gegebenen entfernt (`truncated.range_clamped`). Fehlen beide, ist der Zeitraum unbegrenzt. (Im Kern: `from_=None`/`to=None` sind gültig; die Spec-Tests, die `None` ablehnten, wurden angepasst.)
- **`bucket`:** epoche-ausgerichtet (Woche beginnt donnerstags 00:00 UTC); ohne Angabe der feinste, der in 500 Abschnitte passt; ein zu feiner angeforderter wird gröber (`truncated.bucket_coarsened` = 1, `range.bucket` nennt den tatsächlichen); passt selbst `week` nicht (nur bei „Alles“), zeigt die Reihe die neuesten 500 Abschnitte (`truncated.buckets_dropped`). Die Reihe ist dicht (leere Abschnitte enthalten).
- **`sessions`:** Sessions mit mindestens einer Zeile im Zeitraum. **`foreign_destinations`:** verschiedene Hosts außerhalb der Allowlist; ohne Policy 0 und `hosts[].allowed` = `null`.
- **Ungültige Zeiten** (fehlend, keine Zahl, Wahrheitswert, NaN/inf, negativ, nach dem Jahr 9999) zählen nur in `totals_untimed` (gleiche Form wie `totals`, zusätzlicher Top-Level-Schlüssel).
- **Listen:** `tools` und `hosts` höchstens 20, `by_control` und `profiles` höchstens 500; Rest als Zähler in `truncated`; bis zu 100.000 verschiedene Schlüssel werden verfolgt, der Rest steht unter `*_untracked`.
- **API:** unbekannter oder doppelter Query-Schlüssel, nicht ziffernförmiges oder negatives `from`/`to`, unbekannter `bucket`, `from > to`, Zeitraum über 366 Tage, `profile` über 200 Zeichen → 400 `bad_request`; leeres `profile=` heißt kein Filter. Cache je (Log-Stand, Parameter), höchstens 32 Antworten; gemessen: 1.000.000 Records in 0,77 s.

## Entscheidungen (Review des Hauptagenten nach P2/P3)
- **Lizenz-Ausnahmen für reine Entwicklungswerkzeuge sind bestätigt:** `lightningcss` mit Plattform-Binärdateien (MPL-2.0, von Tailwind 4 verlangt), `argparse` (Python-2.0), `caniuse-lite` (CC-BY-4.0, Daten), `graceful-fs` (BlueOak-1.0.0). Bedingung: nichts davon im ausgelieferten Bündel (`finalize-build.mjs` und die Lizenzprüfung belegen es), jede Ausnahme mit Grund in `scripts/lib/licenses.mjs`; als Produktionsabhängigkeit bleibt jede Lizenz außerhalb der Allowlist ein Verstoß. MPL-2.0 gilt für Änderungen an diesen Dateien; sie werden nicht verändert und nicht weitergegeben.
- **Gestaltung nach dem ersten Bild (Fixture-Daten):** Kennzahl-Karten tragen zu viel Quellentext (Karten werden ungleich hoch): die Quellenangabe wandert hinter ein kleines Info-Symbol (Tooltip und aufklappbares Detail, nur Text); das Verlaufsdiagramm zeigt **Zählungen**, daher keine geglätteten Kurven (sie erfinden Zwischenwerte): gestapelte Balken oder Stufenlinien; Quellenkarte bekommt echte Namen über `source` im Modell (siehe P4).


## Entscheidungen (Builder P4)
- **Auslieferung:** die statischen Dateien kommen ausschließlich aus `static/manifest.json` (Pfad, Größe, sha256, Content-Type); `/`, `/index.html` und `/manifest.json` kommen dazu. Der Content-Type folgt der Endung (nicht dem Manifest; das Manifest muss übereinstimmen), JSON außer dem Manifest ist nicht erlaubt. Das Manifest wird beim Start geprüft; jede Abweichung ist Exit 2. Das CSP mit `font-src 'self'` steht auch auf SVG (eine direkt geöffnete SVG führt kein Skript aus).
- **`source` im Modell** (`/api/v1/model`): `{log_name, policy_name}`, Dateiname (bei einem Verzeichnis dessen Name) mit `logmodel.visible`, 80 Zeichen; `policy_name` ist `null` ohne `--policy`. Zusätzlicher Schlüssel des Modells, nicht des Kerns (der Hub setzt ihn).
- **Inbox-Abfrage nur auf Hinweis:** die Seite fragt `/api/v1/inbox` nur, wenn der Strom `inbox` meldet. Grund: ein Probe-Abruf ohne `--inbox` ergibt eine 404 und damit eine Fehlerzeile in der Konsole (Vorgabe: Konsole leer). Der erste `update` des Stroms kommt sofort beim Verbinden.
- **Umbenennung:** die Ansicht „Freigaben (offen)“ heißt in der Navigation „Inbox“; der Banner-Text „Dieses Dashboard ist nicht nur lesend (--inbox)“ bleibt.
- **Tests der alten Oberfläche:** die Knoten-Tests von `logic.js` sind nach vitest umgezogen; ein Python-Test führt Antworten eines echten Servers durch dieselben Prüfer (übersprungen ohne `npm ci`). Die Tests auf `app.js`, `style.css`, `favicon.svg` verwenden die Namen des Builds (Hash im Namen, gefunden über die Seite).
- **Offen:** Diagramm „Aufrufe“ stapelt `asked` auf `allowed`/`blocked` (Spec); `serve-csp.mjs` ohne die neuen Endpunkte; Paket `mcpwarden-ui` prüft das Manifest, nicht den Quelltext des Frontends.
