# HANDOVER — 2026-12-05

Branch: `A043-studios/feat-walrus-tool-overview`

## Was gebaut wurde (diese Session)

### TOML Config Editor — vollständiger Write-Path

Das Dashboard kann jetzt Server direkt in `gateway.toml` schreiben. Kein Copy-Paste mehr.

#### Backend

| Datei | Was geändert |
|-------|-------------|
| `ui/src/mcpwarden_ui/api.py` | `ConfigService` Klasse: CSRF-Token, `add_server(doc)` validiert + schreibt atomar `[servers.NAME]`-Block; `_server_block()` erzeugt TOML für stdio/http/sse; `_SECTION_HEAD_RE` findet existierende Names → 409 statt überschreiben |
| `ui/src/mcpwarden_ui/api.py` | `route()` bekommt `config=`-Parameter → `config_editable` im Health-Response + `GET /api/v1/config/csrf` |
| `ui/src/mcpwarden_ui/server.py` | `UIServer.__init__` nimmt `config: api.ConfigService | None`; `_dispatch` routet `POST /api/v1/config/servers` → `_config_add_server()` (same-origin + bearer + content-type + CSRF + body ≤ 4096 Byte) |
| `ui/src/mcpwarden_ui/__main__.py` | Erstellt `ConfigService(Path(args.policy))` wenn `--policy` gegeben, gibt ihn an `UIServer` |

#### Frontend

| Datei | Was geändert |
|-------|-------------|
| `ui/frontend/src/lib/types.ts` | `Health.config_editable?: boolean` |
| `ui/frontend/src/lib/api.ts` | `Transport.addServer()` + `configCsrf`-Cache; `TransportType`, `AddServerArgs` exportiert |
| `ui/frontend/src/hooks/use-dashboard.ts` | `Dashboard.configEditable: boolean` aus Health |
| `ui/frontend/src/pages/servers.tsx` | `AddDialog` mit `SaveState`: "idle"→"saving"→"saved"/"conflict"/"error"; "In Datei speichern" wenn configEditable; ruft `onSaved` (d.reload) nach Erfolg |
| `ui/frontend/src/i18n/de.ts` | `dlgNoteEditable`, `dlgSave`, `dlgSaving`, `dlgSaved`, `dlgSaveExists`, `dlgSaveError` |
| `ui/frontend/src/mock/index.ts` | `addServer` stub (wirft 405) |

#### Docker starten (mit TOML-Schreiben)

```bash
docker run --rm -d --name mcpwarden-live \
  -v /pfad/zu/audit.jsonl:/data/audit.jsonl:ro \
  -v /pfad/zu/gateway.toml:/data/gateway.toml \
  -p 127.0.0.1:8421:8421 \
  mcpwarden-ui:latest \
  --log /data/audit.jsonl \
  --policy /data/gateway.toml \
  --bind-in-container
```

> `gateway.toml` muss **ohne** `:ro` gemountet werden, damit geschrieben werden kann.

#### Wie es funktioniert

1. Dashboard startet mit `--policy gateway.toml`
2. Health-Endpoint liefert `"config_editable": true`
3. Frontend zeigt im AddDialog "In Datei speichern" statt Copy-Button
4. Klick → `GET /api/v1/config/csrf` (einmalig, gecacht) → `POST /api/v1/config/servers` mit CSRF-Header
5. Backend validiert, prüft auf Duplikat, schreibt atomar (temp-Datei → rename)
6. Bei Erfolg: Dashboard lädt Policy neu (`d.reload`) → neuer Server erscheint in "Konfiguriert"-Tab
7. Toast zeigt: "✓ Gespeichert — mcpwarden neu starten"

#### Sicherheitsdesign

Gleiche Strategie wie `--inbox`:
- Bearer-Token (Pflicht für alle `/api/`-Pfade)
- Same-Origin (`Origin` Header muss exakt mit `Host` übereinstimmen)
- CSRF-Token (Zufallswert pro Server-Prozess, in Memory, nie im Log)
- Content-Type: `application/json`
- Body-Limit: 4096 Byte
- Nur Anhängen, kein Überschreiben (409 bei bestehendem Namen)

---

## Phase 6 — Security hardening & optimizations (2026-12-05)

### Security fixes

| File | Fix |
|------|-----|
| `api.py:_check_client_path` | Restricted scanned paths to home directory (authenticated endpoint, but hardening: paths outside `~` now return 400) |
| `servers.tsx:toml()` | Fixed unescaped URL/cmd in TOML preview — now uses `JSON.stringify()` matching backend `_server_block()` |

### Vitest fixes (were failing from redesign)

| Test | Fix |
|------|-----|
| `layout.test.ts` | Column count 7→8: labels column added in redesign commit |
| `about.tsx` | Added missing limits section (`de.limits.items`, `de.limits.readOnly`, `de.limits.writesInbox`) |

### Optimization plan — all items done

| # | Item | Where |
|---|------|-------|
| 1 | Removed `testserver` demo artifact | `gateway.toml` |
| 2 | Added context7 tools to `profiles.assistant` | `gateway.toml` |
| 3 | `nav.clients` i18n key already present | confirmed |
| 4 | Custom client path validation (must start with `/` or `~`) | `clients.tsx`, `de.ts` |
| 5 | Scan-error badge for failed custom client scans | `clients.tsx`, `de.ts` |
| 6 | Restart-needed banner in PolicyPage after any config save | `policy.tsx`, `de.ts` |
| 7 | Quarantine-review note after server add in servers dialog | `servers.tsx`, `de.ts` |

### Test state

- **vitest**: 322 passed, 0 failed
- **pytest (Python 3.11)**: 1,008 passed, 0 failed
- Python 3.9 (system) has stale setuptools: `test_the_installed_package_holds_every_file_of_the_build` fails there (pre-existing, passes with Python 3.11)

---

## Phase 7 — mcpwarden-mcp: LLM-controllable MCP server bridge (2026-12-05)

### Was gebaut wurde

`ui/src/mcpwarden_ui/mcp_server.py` — ein vollständiger MCP-Server, der das Dashboard über stdio für LLMs erreichbar macht.

```
Claude Desktop / Claude Code
        │  stdio
        ▼
  mcpwarden-mcp
        │  HTTP + Bearer
        ▼
  mcpwarden-ui :8421
        │
        ▼
  audit log / gateway.toml
```

#### Einrichten (Claude Desktop)

`claude_desktop_config.json`:
```json
{
  "mcpServers": {
    "mcpwarden": {
      "command": "mcpwarden-mcp",
      "args": ["--url", "http://127.0.0.1:8421", "--token", "<token-from-ui-startup>"]
    }
  }
}
```

Das Token steht in der ersten Zeile, die `mcpwarden-ui` beim Start druckt (das `#t=…`-Fragment).

#### Tools (17 gesamt)

| Gruppe | Tools |
|--------|-------|
| Read | `get_health`, `get_model`, `get_stats`, `get_session`, `get_policy`, `get_clients`, `get_inbox` |
| Config writes (braucht `--policy`) | `add_server`, `delete_server`, `update_gateway`, `update_controls`, `add_profile`, `update_profile`, `delete_profile`, `add_tool_policy`, `update_tool_policy` |
| Inbox (braucht `--inbox`) | `decide` |

#### Resources (3)

| URI | Inhalt |
|-----|--------|
| `mcpwarden://health` | Live-Health und Capability-Flags |
| `mcpwarden://policy` | Aktuelle Policy als JSON |
| `mcpwarden://sessions` | Live-Modell (Sessions, Egress, Call-Counts) |

#### Prompts (3)

| Name | Zweck |
|------|-------|
| `audit_review` | Schritt-für-Schritt Audit-Review einer Session (sid + focus) |
| `security_check` | Vollständige Security-Posture-Analyse (quick/full) |
| `add_server_guided` | Geführter Dialog zum Hinzufügen eines neuen Servers |

#### Implementierungsdetails

- `MCPServer` aus `mcp.server.mcpserver` (mcp 2.3.0, nicht deprecated FastMCP)
- Async `httpx.AsyncClient` für alle HTTP-Requests, ein Client pro Prozess
- CSRF-Token wird gecacht (wie im Frontend), bei 403 automatisch neu geholt
- Argument-Schemas werden aus Python-Typannotationen inferiert (mcp 2.x)
- Entry point: `mcpwarden-mcp = "mcpwarden_ui.mcp_server:main"` in `ui/pyproject.toml`

#### Teststand nach dieser Phase

- **vitest**: 322 passed, 0 failed
- **pytest (Python 3.11)**: 1008 passed (899 + 109 config), 10 xfailed, 28 xpassed

---

## Frühere Phasen dieser Branch (Zusammenfassung)

- **Dark-Mode Palette**: bg `#0d0c0a`, card `#1a1816`, primary `#d8cbb6` (beige), dark als Standard
- **AnimatePresence** Seitenübergänge, Stagger-KPI-Cards, pulsierender Verbindungspunkt
- **MCP-Server-Seite**: Konfiguriert-Tab (Cards) + Entdecken-Tab (16 Katalog-Einträge) + Detail-Dialog
- **Profile-Picker**: Custom-Dropdown ohne Radix (CSP blockiert Radix's injizierte Styles)
- **QUELLE-Widget**: offene Sessions + Aufrufe + letzte Aktivität in der Sidebar
- **Collapsible Timeline** in session.tsx, klickbare Zeilen in sessions.tsx
- "Was dieses Dashboard nicht belegt" aus allen Seiten entfernt

---

## Offene Punkte / mögliche nächste Schritte

| Was | Prio | Notiz |
|-----|------|-------|
| Server **updaten** (nicht nur hinzufügen) | Mittel | Derzeit 409 bei bestehendem Namen — PATCH-Endpoint wäre nötig |
| `env_passthrough` und Tool-Policies im Dialog | Mittel | Aktuell schreibt der Dialog nur `command`/`url` + `trust` |
| English Strings | Niedrig | Alles ist Deutsch, `de.ts` ist der einzige i18n-Namespace |
| Tests für ConfigService | Mittel | `api.py` ist getestet, `ConfigService` noch nicht |
| PR auf main | — | Branch ist `A043-studios/feat-walrus-tool-overview`, main-Branch ist `main` |
| Custom client persistence in gateway.toml | Niedrig | Aktuell in localStorage; API-Endpoint `POST /api/v1/config/custom-clients` wäre nötig |

---

## Infrastruktur-Hinweise

- **Docker-Runtime**: Colima (`~/.colima/default/docker.sock`)
- Colima neu starten: `colima stop && colima start`
- Port 8421 belegt von Colima SSH-Mux: `lsof -ti:8421 | xargs kill -9`
- Build-Pipeline: `npm run build:install` (im `ui/frontend/`-Verzeichnis) → `docker build -f Dockerfile.ui .`
- Python-Tests: `pytest` aus Repo-Root (nutzt `pyproject.toml` testsuite)
