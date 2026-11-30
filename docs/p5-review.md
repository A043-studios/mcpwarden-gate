# P5 Review: Dashboard 2 Sicherheitsaudit

**Stand: 2026-11-30**
**Reviewer: Adversarial Review (automatisiert)**
**Branch geprüft: origin/main (read-only)**

---

## Ergebnis-Übersicht

| Schwere | Anzahl |
|---------|--------|
| critical | 0 |
| important | 1 |
| minor | 4 |

---

## Befunde

### [P5-01] important: Kritische CVEs in Dev-Dependencies (tinypool RCE, vitest Path Traversal)

**Kategorie:** Lieferkette (Supply Chain)
**Datei:** `ui/frontend/package.json` (devDependencies)
**Reproduktion:**
```bash
cd ui/frontend
npm audit --json | python3 -c "import sys,json; d=json.load(sys.stdin); [print(k,v.get('severity')) for k,v in d.get('vulnerabilities',{}).items()]"
# Ausgabe: tinypool critical, vitest critical, typescript-eslint/... moderate (je 8 Treffer total, 2 critical)
```
Konkreter Angriffsweg für tinypool: "Prototype Pollution gadget in worker options leads to Remote Code Execution"
(GHSA, betrifft vitest ≤ 3.x, das tinypool als Worker-Backend nutzt). Ein manipuliertes
`__proto__`-Feld in Worker-Optionen führt zu beliebiger Code-Ausführung im Node.js-Prozess, der
`npm test` ausführt.

**Risiko:**
- In der CI/CD-Pipeline: `npm test` → tinypool RCE → Umgebungsvariablen (Secrets, Tokens) lesbar,
  Artefakte manipulierbar, Build-Outputs ersetzt.
- Lokal: Jeder Entwickler, der `npm test` oder `npm install && npm run ci` ausführt, läuft das gleiche
  Risiko, falls ein weiteres Paket im Dependency-Graph das gadget triggern kann.
- Der servierten Build (`dist/`) sind die Dev-Deps nicht enthalten, Endnutzer sind nicht direkt betroffen.

**Empfehlung:** `vitest` auf ≥ 3.2.8 (oder aktuelles Patch-Release mit Fix) aktualisieren; `npm audit fix`
prüfen und danach `package-lock.json` committen. CI-Lane sollte `npm audit --audit-level=high` als
Pflicht-Schritt vor `npm test` führen.

---

### [P5-02] minor: Statistik-Endpunkt ohne dedizierten Rate-Limit

**Kategorie:** API
**Datei:** `ui/src/mcpwarden_ui/api.py:284–304`, `ui/src/mcpwarden_ui/server.py:456–462`
**Reproduktion:**
```bash
# Mit gültigem Token:
for i in $(seq 1 200); do
  curl -s -H "Authorization: Bearer $TOKEN" \
    "http://127.0.0.1:PORT/api/v1/stats?from=0&to=99999999${i}&bucket=hour" &
done
# 200 parallele Anfragen mit verschiedenen Parametern erzwingen jeweils eine Neuberechnung
# (kein Cache-Treffer wegen unterschiedlicher `to`-Werte).
```
**Risiko:** Eine Instanz mit gültigem Token kann den Server durch rechenintensive Statistikabfragen
(unterschiedliche `from`/`to`/`profile`-Kombinationen, Cache-Miss) CPU-seitig belasten. Da der Server ein
lokales Tool ist und das Token für den Angriff nötig ist, bleibt das Risiko gering. Ohne Token ist keine
Abfrage möglich. Die globale Verbindungsobergrenze (64 Verbindungen) begrenzt den Parallelismus.

**Empfehlung:** Token-basiertes Rate-Limit für `/api/v1/stats` analog zu `rate_ok()` in
`ui/src/mcpwarden_ui/inbox.py` ergänzen (z.B. max 10 Anfragen/Sekunde). Alternativ: Min-Intervall für
Cache-Miss pro Anfragedimension senken (aktuell 2 s).

---

### [P5-03] minor: `data:` in `img-src` der CSP

**Kategorie:** CSP
**Datei:** `ui/src/mcpwarden_ui/server.py:75–76`
**Reproduktion:** Response-Header prüfen:
```bash
curl -I http://127.0.0.1:PORT/ | grep -i "content-security-policy"
# img-src 'self' data:
```
**Risiko:** `data:` in `img-src` erlaubt beliebige Base64-kodierte Bilder aus dem JS-Kontext
(`new Image(); img.src = 'data:image/svg+xml,...'`). SVG-Daten-URIs können bei manchen Browsern
Skripte enthalten, die jedoch durch `script-src 'self'` blockiert werden – das Risiko ist daher
rein theoretisch und aktuell nicht ausnutzbar unter dieser CSP. Die eigentliche Nutzung (Brand-Logo
als Data-URI im Build) rechtfertigt die Ausnahme, falls nötig.

**Empfehlung:** Prüfen, ob das Brand-Logo als `/brand/`-Pfad serviert werden kann (es scheint bereits
so zu sein: `src /brand/a43-logo-sm.webp` in `app-sidebar.tsx:68`). Wenn ja, `data:` aus `img-src`
entfernen. Das würde die CSP auf maximale Strenge bringen.

---

### [P5-04] minor: Browser-Test prüft keine Bidi-Konfusionsdarstellung im Browser

**Kategorie:** XSS / Browser-Test
**Datei:** `ui/tests/test_browser_csp.py:321–433`
**Reproduktion:**
```python
# In EVIL fehlt ein Eintrag wie:
# '\u202e\u2066TOOL\u2069'  # Bidi-Override + Pop-Directional-Isolate
# Serverseitig werden Bidi-Zeichen escaped (logmodel._ESCAPED_CATEGORIES enthält "Cf"),
# aber der Browser-Test überprüft nie, ob die escaped Form (\uXXXX) als lesbarer Text erscheint,
# statt als unsichtbares Konfusions-Zeichen.
```
**Risiko:** `logmodel.visible()` escapet Bidi- und andere unsichtbare Zeichen korrekt zu `\uXXXX`
(Kategorie `Cf` ist in `_ESCAPED_CATEGORIES`, `logmodel.py:88`). Der Browser zeigt damit den
Escape-String als Text – kein Konfusionsangriff möglich. Der Browser-Test deckt diesen Pfad aber nicht
explizit ab: Ein Regressionstest fehlt. Wenn `visible()` künftig geändert wird und Bidi-Zeichen
durchlässt, würde es kein Browser-Test bemerken.

**Empfehlung:** Einen Eintrag mit einem Bidi-Override-Zeichen (U+202E) in `EVIL` aufnehmen und im
hostile-log-Test überprüfen, dass der Browser es als `\u202e`-Text zeigt (nicht als unsichtbares
Steuerzeichen). Damit wird die Regressionsabdeckung für `visible()` im Browser gesichert.

---

### [P5-05] minor: Verbindungsstatus-Punkt nutzt Farbe als einziges visuelles Merkmal

**Kategorie:** Barrierefreiheit
**Datei:** `ui/frontend/src/components/app-sidebar.tsx:82–83`
**Reproduktion:**
```tsx
<span aria-hidden className={cn("size-2 shrink-0 rounded-full", dot)} />
<span role="status">{connText}</span>
```
**Risiko:** Der farbige Punkt (`bg-ok` / `bg-muted-foreground` / `bg-bad`) trägt `aria-hidden` und
hat keinen eigenen Text. Für Nutzer, die Farben nicht unterscheiden können (Deuteranopie, Protanopie),
ist der Verbindungsstatus allein durch die benachbarte `role="status"`-Span zugänglich – das ist
ausreichend für Screenreader, aber der Punkt selbst bleibt für sehende Nutzer mit Farbfehlsichtigkeit
nur durch Kontext interpretierbar (kein Icon, kein Muster, keine Form-Unterscheidung).

**Empfehlung:** Dem Punkt ein zusätzliches nicht-farb-basiertes Merkmal hinzufügen (z.B. ein kleines
Icon oder unterschiedliche Formen). Alternativ ist der aktuelle Stand akzeptabel, da der Textlabel in
unmittelbarer Nähe steht und programmatisch als `role="status"` zugänglich ist. WCAG 1.4.1 (Use of
Color) verlangt nur, dass Farbe nicht das einzige Mittel zur Informationsvermittlung ist – der Text
daneben erfüllt dies.

---

## Was gut ist

### XSS-Schutz ist außergewöhnlich gründlich

Das Frontend hat keinen einzigen `innerHTML`-, `dangerouslySetInnerHTML`- oder `eval()`-Aufruf in
Produktionscode. Alle Log-Strings werden ausschließlich als React-Text-Nodes gerendert. Die ESLint-Konfiguration
(`ui/frontend/eslint.config.js`) verbietet über 35 konkrete Muster (berechnete Property-Namen, `Reflect.set`,
`setAttribute href`, `location.assign`, `createElement`, `postMessage`, `import(x)` mit Variablen, u.v.m.)
und wird in `lint-rules.test.ts` durch Vitest verifiziert. Die Tests bestätigen auch, dass die
Linter-Regeln selbst korrekt feuern.

### Strikte CSP ohne `unsafe-*`

```
default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:;
font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'
```
Kein `unsafe-inline`, kein `unsafe-eval`, keine Wildcards. WebSocket-/SSE-Verbindungen (connect-src
'self') sind auf denselben Ursprung begrenzt. Der Browser-Test `test_every_route_light_and_dark_is_quiet_under_the_csp`
verifiziert mit echtem Chrome, dass über alle Routen keine CSP-Verletzung auftritt.

### DNS-Rebinding-Schutz ist mehrschichtig

Der Server bindet ausschließlich an `127.0.0.1` (kein Wildcard). Jede Anfrage wird auf drei Ebenen geprüft:
(1) `Host`-Header muss exakt `127.0.0.1:PORT` oder `localhost:PORT` sein, (2) `Origin`-Header (falls
vorhanden) muss zum erlaubten Ursprung gehören, (3) `Sec-Fetch-Site: cross-site` wird abgelehnt. Der
Decision-Endpunkt erzwingt zusätzlich einen `Origin`-Header (kein Origin → 403) und prüft ihn gegen den
Host-Header.

### CSRF-Schutz des Inbox-Endpunkts ist vollständig

Der POST-Endpunkt `/api/v1/inbox/<id>/decision` ist mehrfach gesichert: Bearer-Token, Origin-Prüfung
(erforderlich), `X-MWG-CSRF`-Header mit prozessgebundenem Wert (verglichen mit `hmac.compare_digest`),
JSON Content-Type-Prüfung, Body-Limit 1 KB, Rate-Limit 5 Entscheidungen/Sekunde. `grant`-Entscheidungen
erfordern zwei Klicks (Dialog mit Fokus auf "Ablehnen"). Kein Keyboard-Shortcut für `grant` (verifiziert
per Text-Scan und Lint-Test).

### Token-Handling ist sicher

Das Bearer-Token wird nie in `localStorage`, `sessionStorage`, Cookies oder der Browser-History gespeichert.
`takeCredential()` entfernt das Token sofort aus dem Fragment (`window.history.replaceState`). Der
One-Time-Handoff-Code hat ein 30-Sekunden-TTL und wird nach fünf Fehlversuchen ungültig. Die Token-Quelle
ist streng auf `localStorage` in `src/lib/prefs.ts` beschränkt (Lint-Regel + Text-Scan-Test).

### Produktionsabhängigkeiten: sauber und exakt gepinnt

Alle 12 Produktions-Abhängigkeiten verwenden exakte Versionen (keine `^`- oder `~`-Ranges). Keine
Produktionsabhängigkeit hat `postinstall`/`preinstall`-Skripte (verifiziert via `package-lock.json`).
`npm audit` meldet für die Produktionsabhängigkeiten keine Vulnerabilities.

### Statische Dateien: signiert und allowlist-basiert

Der Server liest alle statischen Dateien einmalig beim Start und überprüft SHA-256 und Größe gegen die
`manifest.json`. Nur gelistete Dateien werden serviert; Symlinks und unbekannte Dateien werden abgelehnt.
Content-Types sind fest nach Dateiendung vergeben, nie aus dem File gelesen.

### Barrierefreiheit: solid

Alle interaktiven Elemente haben `aria-label` oder sichtbaren Text. Modals/Dialoge verwenden das native
`<dialog>`-Element mit `showModal()` (kein Bibliotheks-Wrapper, der einen `<style>` injecten würde, der
die CSP bricht). Fokus startet im Dialog auf "Ablehnen", Escape schließt ohne Entscheidung, Fokus kehrt
zum Auslöser zurück. Skip-Link vorhanden. `aria-current="page"` auf aktiven Nav-Links. `role="status"`,
`role="alert"`, `role="timer"` korrekt eingesetzt. Screenreader-only-Text für Icon-Buttons und zählende
Badges.

### Feindliche-Log-Test ist produktionsreif

`test_hostile_log_makes_no_element_and_runs_nothing` injiziert fünf EVIL-Strings (img-onerror, script,
iframe-javascript:, svg-onload, style+object+embed) in alle Log-Felder (Tool, Host, Control, Reason,
Server, Profile) und prüft über alle Routen mit echtem Chrome: keine DOM-Elemente aus Log-Strings,
kein `window.__pwned`, keine CSP-Verletzung. Der positive Kontrolltest (`test_positive_control_a_handmade_style_is_a_csp_violation`)
stellt sicher, dass der Testrahmen CSP-Verletzungen tatsächlich erkennt.

---

## Grenzen dieser Prüfung

1. **Kein dynamischer Fuzzing-Test**: URL-Parameter, Header-Werte und Inbox-Request-Bodies wurden nicht
   mit zufälligen Eingaben gefuzzt. Die statische Prüfung der Regex-Validierung und der Längengrenzen
   wurde manuell durchgeführt.

2. **Kein Penetrationstest gegen laufenden Server**: Die Checks wurden code-basiert durchgeführt.
   Netzwerk-basierte Angriffe (HTTP-Request-Smuggling, Slow-Loris, etc.) wurden nicht aktiv getestet,
   nur der Code auf entsprechende Schutzmechanismen geprüft.

3. **Keine Kryptographie-Prüfung der Inbox-Signaturen**: `mcpwarden_gate.inbox.write_decision` und die
   Schlüsselverwaltung wurden als vertrauenswürdig aus der Gate-Prüfung übernommen und hier nicht
   eigenständig verifiziert.

4. **Keine Laufzeit-Prüfung der Paket-Integrität**: Die `package-lock.json`-Hashes wurden nicht gegen
   das npm-Registry-Manifest geprüft; es wurde angenommen, dass `npm ci` dies tut.

5. **Kein Test unter --bind-in-container**: Der `--bind-in-container`-Pfad (Wildcard-Bind) wurde nicht
   geprüft. Er fällt außerhalb der hier betrachteten Schutzziele (loopback-only).
