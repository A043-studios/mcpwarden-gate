# Vergleich mit Yavio (teamyavio/yavio) und was wir daraus übernehmen

Gelesen am 30.11.2026 über die GitHub-Schnittstelle (README, Verzeichnisbaum, `docker-compose.yml`, `packages/dashboard/package.json`, `packages/dashboard/Dockerfile`, `.github/workflows/ci.yml` und `sdk-mcp-compat.yml`, `SECURITY.md`). Nicht gelesen: der restliche Quelltext, die Doku-Seite, Lizenzen der Abhängigkeiten. Aussagen zur Reife stammen aus der README („v0.1 Alpha“) und dem Repo (MIT, TypeScript, 31 Sterne, letzter Push 26.11.2026).

## Was Yavio ist
Produkt-Analytics für MCP-Apps und ChatGPT-Apps: ein SDK (`@yavio/sdk`) wickelt einen MCP-Server ein und schickt Ereignisse an einen Ingest-Dienst; ein Next.js-Dashboard (Next 16, Auth.js, Radix, Recharts, Tailwind 4) zeigt Aufrufe, Funnel, Fehler. Betrieb per Docker Compose mit Postgres, ClickHouse, Migrationsdienst, Ingest, Dashboard und Doku; pnpm-Arbeitsbereich mit Turborepo und Biome.

## Warum es **nicht** unsere Basis wird
- **Anderes Problem:** Yavio misst, was passiert (Ereignisse kommen vom SDK im Server). Wir **entscheiden und belegen** (das Gateway blockiert, das Log ist Beweis, das Dashboard liest nur). Wir haben weder Konten noch Workspaces noch Umsätze.
- **Zu schwer für lokal:** vier bis sechs Dienste, zwei Datenbanken, Anmeldung. Unser Dashboard ist ein Prozess ohne Datenbank, nur lesend, loopback-only, ohne Konto.
- **Sicherheitsmodell passt nicht:** Next.js mit Server-Rendering und Auth.js braucht Inline-Skripte oder Nonces; unser Dashboard läuft unter `script-src 'self'; style-src 'self'` ohne Ausnahmen. Das Log ist feindlicher Input: jede Zeichenkette ist Text, nie Markup.
- **Reife:** Alpha, Schemas ändern sich ohne Migrationspfad (laut README).

## Was uns bestätigt
Derselbe Oberflächen-Stack wie unsere Wahl in `docs/SPEC-ui2.md` (Radix, Tailwind 4, Recharts, Lucide, class-variance-authority, tailwind-merge, React). Das ist Rückenwind für D1, kein Grund zum Wechsel. **Wir übernehmen keinen Code**; MIT würde es erlauben, aber unsere Komponenten sind eigens für die strikte CSP angepasst.

## Was wir übernehmen (als Muster, nicht als Code)
| Muster bei Yavio | Bei uns | Wo |
|---|---|---|
| Wöchentlicher Lauf gegen die **aktuelle und die älteste unterstützte** Version der MCP-SDK (`sdk-mcp-compat.yml`: floor, latest, v2) | CI-Job „SDK-Kompatibilität“: der Test mit dem Python-`mcp`-SDK (Interop-Tests) läuft gegen die Untergrenze und die neueste Version, wöchentlich per Zeitplan und bei Änderungen am Gateway; ein bruchhafter SDK-Release fällt vor den Nutzern auf | Paket G / CI |
| Änderungserkennung (`paths-filter`): nur betroffene Suiten laufen | unsere Suite dauert fast 10 Minuten: Gateway-Tests, Dashboard-Tests (UI) und Frontend-Jobs getrennt nach Pfaden; Änderungen an `pyproject.toml`, Lockfile oder `.github/` lösen alles aus | CI |
| Ein Einzelwert als Quelle für Image-Versionen (ClickHouse-Tag aus der Compose-Datei in die CI gelesen) | Bei uns: das Node-Image und die Python-Basis in Dockerfile und CI aus **einer** Datei, mit Digest festgelegt | Docker |
| `SECURITY.md` mit Meldeweg und Fristen, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md` | fehlen bei uns; Paket G („`SECURITY.md`, Meldeweg, keine Telemetrie“) | Repo-Hygiene |
| `scripts/setup-env.sh` (Geheimnisse zufällig erzeugen), `ops/backup` (Sicherungsskripte) | Unser Gegenstück: `approve --init` und `lock` gibt es schon; **fehlend ist eine Sicherung des Audit-Logs** (Kopie an einen zweiten Ort mit Prüfung der Kette, Rotation); das ist auch ein Teil von D2 | `ops/` |
| Mehrstufiges Dockerfile, Laufzeit-Image mit eigenem Benutzer ohne Rechte, Healthcheck in Compose | für `mcpwarden-ui` und, später, das Gateway als HTTP-Dienst (B2/B3) | Docker |
| Compose-Dateien mit Überlagerungen (`test`, `prod`, `proxy`) | eine Demo-Umgebung (`docker-compose.demo.yml`) und später Überlagerungen für den HTTP-Betrieb | Docker |

## Docker und Compose: was bei uns anders ist (Entwurf, noch nicht gebaut)
1. **Das Gateway läuft nicht im Container.** Es spricht stdio mit dem Client, der es startet (Claude Desktop, Cursor …). Ein Container hilft hier nicht, außer als **Sandbox für Upstream-Server** (Paket B5). Compose lohnt sich für: (a) die Demo (Gateway + Beispielserver + Dashboard, ein Befehl, reproduzierbar), (b) das Dashboard, (c) das spätere HTTP-Gateway.
2. **Dashboard im Container hat ein Bindungsproblem.** Der Server bindet bewusst nur an `127.0.0.1`. Im Container ist das vom Host aus nicht erreichbar. Ein sicherer Weg: ein ausdrücklicher Schalter (`--bind-in-container`, nur wenn `/.dockerenv` oder eine Umgebungsvariable vorliegt, sonst Fehler), im Container an `0.0.0.0`, aber auf dem Host **nur** `127.0.0.1:PORT:PORT` veröffentlichen; Host-, Origin- und Token-Prüfung bleiben unverändert (Browser nutzt `localhost:PORT` oder `127.0.0.1:PORT`). Das Log wird **schreibgeschützt** (`:ro`) gemountet; mit `--inbox` zusätzlich das Zustandsverzeichnis, dort bleibt die Regel „nicht im Arbeitsverzeichnis eines Servers“.
3. **Image:** `python:3.12-slim` oder Chainguard-Python per Digest, Benutzer ohne Rechte, `read_only: true`, `tmpfs` für `/tmp`, alle Capabilities gestrichen, `no-new-privileges`, kein Netz nötig (`network_mode: none` genügt, wenn der Browser über den veröffentlichten Port zugreift; alternativ internes Netz). Das Frontend wird im Build-Schritt mit `npm ci --ignore-scripts` gebaut; das Ergebnis ist ohnehin eingecheckt, das Image braucht Node nur für die Prüfung des reproduzierbaren Builds.
4. **Nutzen für den Bau:** ein Container mit **Node 22** für den Frontend-Build macht ihn unabhängig von der lokalen Node-Version (hier Node 20.14, daher Vite 6 statt 7; ESLint 10 braucht Node ≥ 20.19). CI nutzt Node 22 auf dem Runner; lokal reproduziert `docker run … npm ci && npm run build` dasselbe.

## Folgen für den Plan
Neue Punkte (alle klein, ohne Einfluss auf die Sicherheitsregeln): CI-Job SDK-Kompatibilität (floor/latest, wöchentlich), Pfadfilter in der CI, `SECURITY.md`/`CONTRIBUTING.md`/`CODE_OF_CONDUCT.md`, `ops/backup-audit.sh` (Kopie plus `evidence --verify-log` plus Rotation), `Dockerfile.ui` und `docker-compose.demo.yml` mit der Härtung oben, Bindungsschalter für Container. Einordnung: Paket G (Verteilung und Gemeinschaft) und D2; sie stehen in `PLAN.md`, „Fahrplan 2“.
