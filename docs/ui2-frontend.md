# Neue Oberfläche (`ui/frontend/`): Aufbau, Befehle, Entscheidungen, Grenzen

Stand: Phase P4 aus `docs/SPEC-ui2.md`: alle Seiten sind in React portiert, der Server liefert den eingecheckten Build
(`ui/src/mcpwarden_ui/static/`, siehe unten „Phase P4“). Die alte Oberfläche (reines JavaScript) ist entfernt.

## Aufbau
```
ui/frontend/
  src/main.tsx, App.tsx          Start (Fixtures nur im Vite-Entwicklungsserver), Rahmen, Routing per Adressfragment
  src/index.css                  Tailwind, Schriften, Farb-Variablen (hell/dunkel), Marke (Logo-Filter)
  src/i18n/de.ts                 ALLE Texte (deutsch) in einer Datei
  src/lib/                       api.ts (Token im Speicher, Transport), stream.ts, credential.ts, validate.ts (Laufzeitprüfung),
                                 types.ts, format.ts (Quote, Vergleich, „–“), range.ts, chain.ts, safe-href.ts, prefs.ts, brand.ts
  src/hooks/                     use-dashboard (Daten), use-route, use-theme
  src/components/ui/             shadcn/ui-Quelltext (button, card, badge, table, toggle-group, select, input, skeleton, chart)
  src/components/                Seitenleiste, Kopfzeile, Kettenbanner, Kennzahlen, Diagramme, Karten, Tabellen, Zustände
  src/pages/                     overview, live, sessions, session, lists (Blockierungen, Ziele, Freigaben, Quarantäne), policy, inbox
  src/mock/                      Fixtures (nur Entwicklung, siehe unten)
  public/brand/                  Logo, Favicon, Touch-Symbol von www.a043.xyz (README: Herkunft, Rechte)
  public/theme-init.js           setzt das Theme vor dem ersten Bild (eigene Datei: keine Inline-Skripte)
  scripts/                       finalize-build, install-static-next, check-licenses, third-party, serve-csp
```

## Befehle (in `ui/frontend/`)
| Befehl | Wirkung |
|---|---|
| `npm ci --ignore-scripts` | genau das Lockfile installieren, keine Paket-Skripte (`.npmrc` setzt `ignore-scripts`, `save-exact`, `engine-strict`) |
| `npm run dev` | Vite-Entwicklungsserver `http://127.0.0.1:5173/`; `?mock=1` lädt Fixtures (siehe unten) |
| `npm run lint` / `typecheck` / `test` | ESLint (Regeln aus D5), `tsc --noEmit`, Vitest |
| `npm run build` | `tsc`, `vite build`, dann `scripts/finalize-build.mjs`: prüft `dist/` auf die strikte CSP und schreibt `dist/manifest.json` |
| `npm run build:install` | Build, dann `ui/src/mcpwarden_ui/static/` ersetzen (ganzes Verzeichnis, mit `manifest.json`). Das Ergebnis wird eingecheckt; CI baut neu und verlangt `git diff --exit-code` |
| `npm run licenses` | Lizenz- und Lieferketten-Prüfung des Lockfiles (Exit 1 bei Verstoß) |
| `npm run third-party` | erzeugt `ui/THIRD_PARTY.md` aus dem Lockfile (`-- --check` vergleicht nur) |
| `node scripts/serve-csp.mjs [--mode normal\|hostile\|empty\|nostats\|error]` | liefert den **Produktionsbuild** wie der echte Server aus: nur Dateien aus `manifest.json`, die strikte CSP als HTTP-Header, dieselben Sicherheits-Header, dazu ein Fake von `/api/v1` hinter dem Token. URL mit Token steht in der Ausgabe |

`dist/manifest.json`: `{manifest_version, entry, files:[{path, content_type, size, sha256}]}`, sortiert, ohne Datum. Zwei Builds
nacheinander ergeben ein byte-gleiches Manifest (geprüft). Dateinamen tragen einen Inhalts-Hash.

## Entscheidungen (Builder P2/P3)
1. **Versionen** (alle exakt, Node 20.14 getestet): React 18.3.1 (nicht 19: ruhigere Kombination mit Radix und Recharts), Recharts 3.10.1
   (die aktive Linie; 2.x ist als veraltet markiert), `react-is` 18.3.1 (Peer-Abhängigkeit von Recharts 3, direkt gepinnt, damit es zu
   React passt), Vite 6.4.6, Tailwind 4.3.5 (`@tailwindcss/vite`, nur Build-Werkzeug), TypeScript 5.9.3, ESLint 9.39.5,
   typescript-eslint 8.55.0 (neuere verlangen `eslint-visitor-keys` 5 und damit Node >= 20.19), Vitest 3.2.7, Lucide 0.577.0.
   Alle Versionen sind mindestens 14 Tage alt.
2. **Radix:** nur `react-slot` und `react-toggle-group`. **Radix Select, Dialog, Popover, Dropdown und Scroll-Area werden NICHT verwendet**:
   Select, Dialog und Dropdown ziehen `react-remove-scroll` (erzeugt zur Laufzeit ein `<style>`-Element, von `style-src 'self'` blockiert),
   Scroll-Area schreibt ein `<style>` per `dangerouslySetInnerHTML`. Ersatz: natives `<select>` (`ui/select.tsx`); für den Bestätigungsdialog der
   Inbox in P4 das native `<dialog>` mit `showModal()` (wie in der bisherigen Oberfläche) oder Radix Dialog mit gesondertem CSP-Test.
3. **CSP-Verstöße von Bibliothekscode (alle dokumentiert):**
   - shadcn `chart`: `ChartStyle` erzeugt `<style dangerouslySetInnerHTML>` für `--color-<key>`. **Ersetzt:** `ChartContainer` setzt die Variablen
     per `el.style.setProperty` (Stil-Objektmodell, von der CSP erlaubt) in einem `useLayoutEffect`; Farben sind CSS-Variablen, ein Zweig je Theme entfällt.
     Der Tooltip-Inhalt ist neu geschrieben (kein `toLocaleString()` ohne Locale, Werte nur als Text).
   - Recharts selbst: setzt Stile über React (`style`-Prop = Stil-Objektmodell) und erzeugt kein `<style>`; im Browser unter der CSP **kein** Verstoß
     beim Laden, Umschalten des Zeitabschnitts, Tooltip, Tabelle, Theme-Wechsel (Positivkontrolle: ein von Hand erzeugtes `<style>` löst
     `style-src-elem` aus, der Zähler sieht es).
   - Radix `toggle-group`, `slot`: kein Verstoß. Lucide: Inline-SVG, kein Verstoß.
   - Vite-Standard: Modulepreload-Polyfill ist aus (`modulePreload.polyfill: false`); nichts wird inline (`assetsInlineLimit: 0`); eine CSS-Datei
     (`cssCodeSplit: false`); kein Source-Map-Verweis.
4. **Nichts im Produktionsbündel von den Fixtures:** `main.tsx` importiert `src/mock` hinter `import.meta.env.DEV`; `finalize-build.mjs` bricht ab,
   wenn Marker der Fixtures (`MWG_MOCK_FIXTURE_SENTINEL`, `onerror=alert(1)`, `createMockTransport`) in `dist/*.js` stehen (geprüft: kein Treffer).
5. **Fixtures** (`?mock=<Modus>` nur im Entwicklungsserver): `normal` (modelliert nach dem E2E-Lauf: Fremdserver `files.*`, Demo-Mail `mail.*`, Kontrollen
   `egress_allowlist`, `least_privilege`, `integrity`, `pinning`, `rule_of_two`), `hostile` (Markup, Bidi, `__proto__`, `constructor`, 300 Zeichen, NUL und
   Zero-Width, `javascript:` in Namen, Dateinamen, Profilen, Befunden), `empty`, `zero` (Vorzeitraum ohne Daten), `nostats` (404), `error` (500),
   `badshape` (unlesbare Antwort). Dieselben Fälle (außer `zero`) liefert `serve-csp.mjs` für den Produktionsbuild.
6. **Statistik und Modell sind getrennte Anfragen.** Fehlt `/api/v1/stats` (noch nicht gebaut), zeigen Kettenbanner, Quellenkarte, Label-Verlauf und
   Sessions-Tabelle weiter Daten aus `/api/v1/model`; die Kennzahlen bleiben „–“ und eine Meldung nennt den Grund. Die Antwort wird gegen das
   Schema aus `docs/SPEC-ui2.md` Teil 3 geprüft (`validate.ts`); jede andere Form ist „Unlesbare Antwort“ und zeigt nichts davon (auch keinen Kettenstatus).
7. **Vergleich mit dem Vorzeitraum** nur, wenn beide Zeiträume Aufrufe haben; ein Vorwert 0, NaN oder Infinity ergibt „–“ (Tests in `format.test.ts`).
   „Quote“ ist 0 von 0 = „–“.
8. **Zeitabschnitte in UTC** (wie die Schnittstelle), im Diagramm vermerkt. `to` wird auf die nächste volle Minute aufgerundet (Cache der Schnittstelle),
   „Alles“ beginnt beim ersten Zeitstempel (höchstens 366 Tage), der Abschnitt wird clientseitig auf höchstens 500 Abschnitte vergröbert.
9. **Token:** wie bisher aus `#t=` oder Einmal-Code `#c=` (Tausch gegen Token über `/api/v1/handoff`), nur im Speicher von `lib/api.ts`, das Fragment wird sofort
   entfernt; ein neues Fragment bei offener Seite startet die Daten neu (kein Neuladen). `localStorage` nur in `lib/prefs.ts` (Theme, try/catch) und im
   Theme-Skript `public/theme-init.js`.
10. **ESLint (D5)** und ein Test, der die Regeln mit verbotenem Code füttert (`src/lint-rules.test.ts`, 18 verbotene und 3 erlaubte Schnipsel), dazu ein
    Textscan des eigenen Quelltexts. `href`/`src` nur als Literal oder Ergebnis von `sessionHref`/`anchorHref`/`routeHref`/`safeHref` (und die Konstante `A043_URL`);
    kein Attribut-Spread im eigenen Markup (nur in `components/ui`, wie shadcn es schreibt).
11. **Lizenzen:** Allowlist MIT, ISC, Apache-2.0, BSD-2/3, 0BSD (OFL-1.1 nur für `@fontsource*`). **Vier Ausnahmen, nur Entwicklungswerkzeuge, nichts davon
    im Ausgang** (`scripts/lib/licenses.mjs`, jede mit Grund; als Produktionsabhängigkeit wäre es ein Verstoß): `lightningcss` und seine Plattform-Binärdateien
    (MPL-2.0, von Tailwind 4 verlangt), `argparse` (Python-2.0), `caniuse-lite` (CC-BY-4.0), `graceful-fs` (BlueOak-1.0.0). **Das braucht die Bestätigung des
    Auftraggebers**, sonst Tailwind 3 (ohne lightningcss) als Ausweg. Plattform-Binärdateien ohne Lizenzfeld im Lockfile erben die Lizenz ihres Elternpakets
    (mit `npm view` geprüft).
12. **Quellenkarte:** Die Schnittstelle liefert keinen Dateinamen von Policy oder Log-Pfad. Gezeigt wird die Datei der ersten Session (`sessions[].file`) und die Art
    der Quelle (`origin.kind`); „Policy geladen“ lässt sich ohne neues Feld nicht anzeigen. Vorschlag für P1/P4: `source: {log_name, policy_name}` im Modell.
13. **Zugänglichkeit:** Sprunglink, `nav` mit `aria-current`, Fokus nach Seitenwechsel auf `main`, Menü auf dem Telefon (Esc schließt, Fokus zurück),
    Diagramme als `role=group` mit Beschriftung, Tabelle-Alternative, Legenden mit Zahlen, Label-Streifen mit Muster und Buchstabe, Status immer mit Symbol und Text,
    `prefers-reduced-motion`, Kontrast AA (Test `contrast.test.ts` liest die Farbwerte aus `index.css`).

## Corporate Identity A+43 (Änderung D7)
- Farben: Weiß `#ffffff`, Schwarz `#0b0b0b`, Beige `#d8cbb6` (Akzent: gewählter Menüpunkt, Hover), Grau `#8a8580` (Linien, Grafik). Das Grau ist als **Text** auf Weiß
  unter 4,5:1; Nebentext nimmt darum ein dunkleres Grau (`#5c5752` hell, `#aaa49b` dunkel). Dunkel: Hintergrund `#0b0b0b`. Statusfarben gedämpft, nie allein.
- Schriften: Jost (variabel, Überschriften 700, große Kennzahlen 700) und Barlow Condensed 500/700 in Großbuchstaben mit Laufweite (Klasse `label-caps`) für Navigation,
  Kennzahl-Titel, Kartentitel, Tabellenköpfe, Zeitraum-Schalter. Pakete `@fontsource-variable/jost` 5.3.0 und `@fontsource/barlow-condensed` 5.3.0 (OFL). Geist ist entfernt.
- Marke: `public/brand/` (Kopien, README mit Herkunft, Abrufdatum 30.11.2026 und Hinweis auf die Rechte bei A+43). **Das Logo ist ein weißes Zeichen auf
  transparent**; die Website setzt `filter: invert(1)` auf hellem Grund und `none` auf dunklem (`.hdr-logo img`, im Browser gelesen). Nachgebaut als `.brand-logo`
  (hell: invertiert, dunkel: ohne Filter); Vergleich per Screenshot: schwarzes Zeichen auf Weiß, weißes auf Schwarz wie auf der Website.
- Seitenleiste: Logo (26 px hoch) und „MCPWARDEN“, unten der Link „Über A+43“ auf die Konstante `A043_URL` (`rel="noopener noreferrer"`, neuer Tab).
  Die Seite „Über das Projekt“ aus D7 gibt es noch nicht (nur der Link).
- Rundung 2 bis 6 px (`--radius-*` in `index.css`), dünne Linien.

## Bekannte Grenzen und offene Punkte
- Nur die Übersicht ist umgesetzt; alle anderen Routen zeigen einen Platzhalter (P4). Session-Detail, Inbox-Dialog, Live-Strom fehlen.
- `/api/v1/stats` war beim Bau nicht verfügbar: getestet gegen die Fixtures und den Fake in `serve-csp.mjs` (gleiche Form wie in der Spec), nicht gegen den echten Endpunkt.
  Felder, die die Spec offen lässt (`totals_untimed`, `truncated.bucket_coarsened`) werden nur gelesen, wenn sie da sind.
- Log-Strings stehen in einigen `title`-Attributen (abgeschnittene Namen). React setzt sie als Attributwert, nicht als Markup; ein strenger Reviewer kann sie verbieten
  (dann Volltext nur in der Tabelle darunter).
- Das Diagramm „Aufrufe“ stapelt `asked` (Zahl der Freigabe-Ereignisse) auf `allowed`/`blocked`: das ist so in der Spec; eine Anfrage ist kein eigener Aufruf, die Summe der Reihen ist
  also nicht die Zahl der Aufrufe (die Kennzahl „Aufrufe“ ist die richtige).
- Die Seitenleiste ist ab 1024 px fest, darunter ein Menü; auf Desktop nicht einklappbar (Spec: „darunter einklappbar“).
- ESLint 9.39.5 meldet bei `npm ci` „no longer supported“ (Hinweis, kein Fehler); ein Wechsel auf ESLint 10 braucht Node >= 20.19.
- Recharts erzeugt keine eigenen Tastenkürzel außer `accessibilityLayer` (Pfeiltasten im Diagramm); getestet wurde Tab-Reihenfolge und sichtbarer Fokus, nicht jede Taste im Diagramm.


## Phase P4: alle Seiten, Auslieferung, Polierung (Entscheidungen Builder P4)
- **Routen** per Fragment wie bisher (`#/`, `#/live`, `#/sessions`, `#/session/<sid>`, `#s-<sid>-<seq>`, `#/blocks`, `#/egress`, `#/approvals`, `#/quarantine`, `#/policy`, `#/inbox`). Der Rahmen (`App.tsx`, `Frame`) zeigt auf **jeder** Seite Kettenstatus, den Hinweis „nicht nur lesend“ (mit `--inbox`), Fehler des Modells und „Was dieses Dashboard nicht belegt“. Ein nicht lesbares Modell zeigt nichts von sich, auch keinen Kettenstatus.
- **Daten:** `use-dashboard` hält Modell, Statistik und Inbox; ein unverändertes Modell wird nicht neu gesetzt (Signatur `stableSig`), damit Fokus, Scrollposition und aufgeklappte Teile bleiben. Ereignisse laden `use-events` je Session per Cursor (`lib/events.ts`: `pageStep`, Eintrag nie doppelt, ein Seitenabruf ohne Fortschritt ist ein sichtbarer Fehler und wird wiederholt). Zeilen tragen stabile Schlüssel (Anker, Session und Anker); React behält so den DOM-Knoten (im Browser mit wachsendem Log geprüft: derselbe Knoten behält den Fokus, auch wenn seine Zeile nach unten rückt).
- **Anker-Fokus:** `#s-<sid>-<seq>` öffnet die Session, zeigt genug Zeilen, scrollt einmal zur Zeile und fokussiert sie (Fund beim Browsertest: die Position darf nicht gemerkt werden, weil das Feld im Bucket wächst).
- **Label-Streifen** (`session-strip.tsx`): eigene SVG-Komponente mit Mustern und Buchstaben, Legende, Tabelle als Alternative, Auslöser-Marke aus `flow_trigger_*`. Flow-Schutz-Karte daneben.
- **Inbox:** natives `<dialog>` mit `showModal()` (Radix Dialog wurde nicht verwendet: `react-remove-scroll` erzeugt ein `<style>`). Standardfokus auf „Ablehnen“, „Freigeben“ nur im Dialog (zweiter Schritt), gesendet wird nur aus `onClick` (Test im Quelltext, auch ohne Tastenkürzel und ohne Effekt), der Dialog hält eine Kopie der Anfrage (ID) und sagt „nicht mehr offen“, wenn sie aus der Liste verschwindet; Restzeit aus `req.at` (Zeit der Antwort); Fehlerabbildung 401/403/404/409/410/429/503 (`lib/inbox.ts`); CSRF-Wert im Speicher, bei 403 verworfen. Die Inbox wird nur abgefragt, wenn der Strom `inbox` meldet.
- **Übersicht poliert:** Kennzahl-Karten ohne langen Quellentext (Info-Knopf: Tooltip und aufklappbares Detail, nur Text); Verlauf als **gestapelte Balken** (Zählungen, nichts zwischen zwei Abschnitten erfunden; je Reihe ein eigenes Muster, `series-patterns.tsx`); Quellenkarte mit den echten Namen aus `source`.
- **Regel für `title`-Attribute:** erlaubt sind feste Texte und Strings der Schnittstelle **wie sie sind** (schon sichtbar gemacht und gekürzt, über React-Props), z. B. `source.log_name`, `source.policy_name`, Profilnamen; nie zusammengesetzte Texte (ESLint-Selektor, Test `test_title_attributes_carry_no_built_strings`); keine Rohwerte aus anderen Quellen.
- **Server:** `load_static` (`server.py`) erzeugt die Allowlist aus `manifest.json` und prüft Größe und sha256; `/api/v1/model` hat `source: {log_name, policy_name}`; CSP mit `font-src 'self'`, auch auf SVG.
- **Tests:** Quelltext-Prüfungen zeigen auf `ui/frontend/src` (`ui/tests/test_ui_frontend_static.py`), die Auslieferung wird über HTTP geprüft (`test_ui_build.py`: Manifest ↔ Allowlist, kaputtes Manifest, Content-Types, `source`, Paketinhalt); die Logik der alten `logic.js` ist nach vitest umgezogen (`src/lib/logic.test.ts`), Antworten eines echten Servers laufen über `src/lib/real-api.test.ts` (Brücke aus `test_ui_review.py`).
- **Grenzen / offen:** der Browsertest unter der CSP ist inzwischen automatisiert (siehe „Politur“); von Hand bleiben das Live-Anhängen und die Inbox mit echtem Gateway. `serve-csp.mjs` kennt die neuen Endpunkte (Ereignisse, Policy, Inbox) nicht. Das Diagramm stapelt `asked` auf die Aufrufe (siehe oben).

## Politur (nach Phase P4)
- **Tool-Namen** (Zeitleiste, Live, Blockierungen; auch Kontrollnamen) stehen in `ToolName` (`components/bits.tsx`): der Text wird nach `.`, `_`, `-`, `/` und `:` in Teile zerlegt, zwischen den Textknoten steht ein React-`<wbr/>`-Element (nur Darstellung, jeder Teil bleibt Text, nie HTML aus Daten). Die Spalte hat `min-w-[14ch]`; `overflow-wrap:anywhere` bleibt nur als Notfall für ein Wort ohne Trennstelle. Geprüft im Browser bei 1360, 1280, 1024 und 375 px: kein Seitenüberlauf, kein Umbruch mitten in einem Teil (auch im Browsertest).
- **Seite „Über das Projekt“** (`#/about`, `pages/about.tsx`, Link in der Fußzeile der Seitenleiste): feste Texte aus `de.ts` plus die Version aus `/api/v1/health` (als Text, auf 40 Zeichen gekürzt). Der Link auf www.a043.xyz kommt aus `A043_URL` (`rel="noopener noreferrer"`). Die Paketzahlen im Lizenztext (`aboutPage.shippedDirect`, `shippedTransitive`) prüft ein Test gegen `ui/THIRD_PARTY.md`; ändert sich die Liste, muss die Zahl mit.
- **`npm run ci`** enthält jetzt `node scripts/third-party.mjs --check`.
- **Inbox-Fehlerzustände:** ein Komponententest je Status (401/403/404/409/410/429/503, `pages/inbox-errors.test.tsx`): deutscher Text im Statusfeld, `fail` und `reload` aufgerufen, nach 404/409/410 schließt der Dialog, sonst bleibt er offen. Im Browsertest: die Anfrage erscheint, der Dialog fokussiert „Ablehnen“, „Ablehnen“ wirkt, ein zweiter Versuch mit derselben Anfrage (die Liste der Seite ist eingefroren) endet in einer der Meldungen 404/409/410 und schließt den Dialog.
- **Browsertest** `ui/tests/test_browser_csp.py`: Chrome headless über das DevTools-Protokoll (Client nur mit der Standardbibliothek; Suche: `CHROME_BIN`, `google-chrome`, `chromium`, macOS-Anwendung). CI: nur Ubuntu/Python 3.12 mit `REQUIRE_BROWSER=1` (fehlendes Chrome ist dort ein Fehler); die übrigen Bahnen setzen `NO_BROWSER=1`.
