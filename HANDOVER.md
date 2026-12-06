# Übergabe (Handover)

Stand: 01.12.2026 (Europe/Berlin), vormittags. Wer hier weiterarbeitet (ein anderer Agent oder ein Mensch): zuerst dieses Blatt, dann `AGENTS.md`, `PLAN.md` und die Spec der Stufe, an der gearbeitet wird. Das Blatt sagt, wo wir stehen, was als Nächstes kommt und was man nicht still ändern darf.

## 1. Was das ist
`mcpwarden-gate`: ein Policy-Gateway für das Model Context Protocol (stdio), Fork von `A043-studios/mcp-policy-gateway` (Basis: Tag `paper-2026-05`, siehe `BASE.md`) mit Audit v2 (Hash-Kette), `report`, `scan`, `diff`, `explain`, lokaler Approvals-Inbox und einem lokalen, nur lesenden Dashboard (`mcpwarden-ui`, Paket in `ui/`). Python 3.11+, im Kern ohne Abhängigkeiten. Repo (privat): https://github.com/A043-studios/mcpwarden-gate. Der Auftraggeber (Tim, A+43 Studios) arbeitet auf Deutsch; Doku und Spec sind deutsch, Programmausgaben englisch.

## 2. Stand der Stufen (Details in `PLAN.md`)
Stand: 01.12.2026, vormittags. `main`: aktueller Stand mit `git log origin/main` (Pull Requests 1 bis 6, 8 bis 13 gemergt; 7 geschlossen). **GitHub Actions ist bewusst aus** (Entscheidung des Auftraggebers vom 01.12.2026: wird nicht bezahlt). Das Merge-Gate ist **`ops/check-local.sh`** (alle CI-Prüfungen lokal; `--quick` für Zwischenstände). Ein PR wird gemergt, wenn der volle Lauf ohne `--quick` grün ist; der PR-Text sagt das und nennt übersprungene Prüfungen.

| Stufe | Inhalt | Stand |
|---|---|---|
| 1–3b | Audit v2, `report`, `scan`, Härtung der Upstream-Basis | fertig, mehrfach adversarial geprüft |
| 4, 5a, 5b | Datenschicht, erstes Dashboard, `diff`, `explain`, Approvals-Inbox | fertig, E2E mit echtem Fremdserver (`docs/e2e/`) |
| CI | Tests Linux 3.11–3.13 und macOS, Frontend, Paket-Check, Policy-Diff-Gate, Docker-Job, Pfadfilter, wöchentlicher SDK-Kompatibilitätslauf, Dependabot | Workflows liegen als Vorlage unter `.github/` (nie auf einem Runner gelaufen); **gilt: `ops/check-local.sh`** |
| Dashboard 2 | neue Oberfläche (shadcn/ui, Recharts, A+43), Statistik-API, Reviews, Politur, Standardzeitraum „Alles“ bei alten Logs | fertig, auf `main` |
| G: Docker und Gemeinschaft | `Dockerfile.ui` (Digest-Pin in `ops/base-images.env`, Auffrischen mit `ops/refresh-base-images.sh`), Compose-Demo, `ops/docker-smoke.sh`, `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `ops/backup-audit.sh` | fertig, auf `main`, lokal mit Colima geprüft |
| B9: Onboarding | `init`, `add`, `update` | fertig, auf `main` |
| B4: Resources/Prompts/Logging | durch das Gateway mit denselben Kontrollen | fertig, auf `main`; das adversarial Review liegt auf Branch `b4-review` und ist noch nicht eingearbeitet |
| B1: HTTP/SSE-Upstream | Remote-Server per Streamable HTTP, statische Header, kein OAuth | fertig, auf `main`; Spec-Tests auf Branch `b1-spec-tests` (noch nicht gegen den gemergten Code gelaufen) |
| CLI-Hilfe | Übersicht plus eine Seite je Befehl (`cli_help.py`) | fertig |
| B5 Sandbox, B8 Sampling/Roots, B10 Client-Hook | von anderen Agenten gebaut | Branches `b5-builder`, `b8-builder`, `b10-builder`; **nicht gemergt, nicht geprüft** |
| B2/B3 HTTP-Server mit OAuth, D2 | geplant | geplant; der Auftraggeber hat am 01.12.2026 entschieden, das externe Security-Review vor B2/B3 zu überspringen (Risiko bewusst getragen) |

## 3. Was als Nächstes zu tun ist (offene Schritte, in dieser Reihenfolge)
1. **Mit `ops/check-local.sh` arbeiten** (siehe oben). Die GitHub-Workflows bleiben aus; sie zu aktivieren hieße zahlen und zuerst die Fehler beheben, die nie jemand gesehen hat (Docker-Job, Pfadfilter, SDK-Lauf).
2. **Branches `b5-builder`, `b8-builder`, `b10-builder`** prüfen: je Spec-Tester (nur aus der Spec) und adversarial Review, dann mergen. Sie ändern `__main__.py` und `gateway.py`; vorher auf `main` rebasen (die CLI-Hilfe sortiert neue Optionen anhand ihres Hilfetexts: `docs`-Präfix wie `scan:` setzen oder `COMMON`/`EXTRA` in `cli_help.py` ergänzen, sonst erscheint die Option unter „Other options“ auf jeder Seite).
3. **B1-Spec-Tests** (`b1-spec-tests`) gegen `main` laufen lassen, **B4-Review** (`b4-review`) einarbeiten (Fixer, erst rote Tests).
4. **Fahrplan 2 Rest:** B2/B3 (HTTP-Server, OAuth), D2.
5. **Aufräumen** (nur nach Rückfrage, es sind Löschungen): rund 30 Agenten-Worktrees unter `.claude/worktrees/` und ihre Branches, veraltete Remote-Branches, lokales `main` im Haupt-Checkout ist alt.
6. **Kleine Restpunkte:** Statistik-Hinweise zeigen nur Zähler; Docker: `buildx` und das Compose-Plugin fehlen lokal (Legacy-Builder, `docker-compose` standalone).

**Achtung, gemeinsamer Haupt-Checkout:** Andere Agenten schalten den Haupt-Checkout um (zuletzt `b8-builder`). Wer woanders arbeitet, nimmt einen eigenen Git-Worktree (`git worktree add .claude/worktrees/<name> -b <branch> origin/main`).

## 4. Regeln, die man nicht still ändert
- **Ablauf je Stufe:** Spec zuerst (`docs/SPEC-*.md`), dann **Builder** (schreibt `src/`/`ui/`) und **Spec-Tester** (schreibt Tests NUR aus der Spec, liest die Umsetzung nicht) getrennt und parallel, **Merge nur bei grüner Suite**, dann **Reviewer** (adversarial, nur lesend, jeder Befund mit Reproduktion), dann **Fixer** (rote Tests zuerst), dann eigene Stichproben. Unklarheiten werden in der Spec geklärt („Entscheidungen“-Abschnitte), nicht still im Code. Rollen und Regeln: `AGENTS.md`.
- **Sicherheitsinvarianten:** fail-closed; keine Argumentwerte im Audit-Log; Geheimnisse nirgends im Klartext (Ausgabe, Fehler, SARIF, Policy-Vorschläge); strikte Dateiöffnung (`O_NOFOLLOW`, nur reguläre Dateien, Größenlimit) überall, wo Eingaben gelesen werden; Dashboard: nur `127.0.0.1`, Token, Host-/Origin-/Sec-Fetch-Prüfung, CSP ohne `unsafe-inline` und `unsafe-eval`, alle Log-Strings als Text, nur lesend (mit `--inbox` einziger Schreibpfad, mit CSRF, Origin-Pflicht, Bestätigungsdialog, Fokus auf „Ablehnen“); Inbox: Entscheidung gebunden (Tool, Argument-Hash, Session, angezeigte Felder), einmalig, signiert; `state_dir` außerhalb von Policy-Verzeichnis und Arbeitsverzeichnissen der Server.
- **Ehrliche Grenzen** stehen in `docs/*-limits.md` und `docs/threat-model.md`; eine neue Funktion bekommt ihre Grenzen-Seite. Keine erfundenen Kennzahlen im Dashboard.
- **Formatkonstanten bleiben:** `mcpgate-evidence-v1` (Genesis der Hash-Kette) und `mcpgate_approval` (Name aus der Zeit vor der Umbenennung) werden nicht umbenannt.
- **Marke:** Logo, Schrift und Farben stammen von www.a043.xyz (A+43); die MIT-Lizenz des Codes deckt die Marke nicht (`ui/frontend/public/brand/README.md`).
- **Nie pushen** in `A043-studios/mcp-policy-gateway` (Remote `upstream-ref`, nur zum Lesen). Eigenes Repo: Remote `origin`.

## 5. So arbeitet man hier
- **Python:** `python3.11` in `.venv` (Homebrew-Python; das System-`python3` ist 3.9 und zu alt). Tests: `PYTHONPATH=src:ui/src .venv/bin/pytest -q -p no:cacheprovider` (ca. 4.000 Tests, ca. 10 Minuten; für schnelle Läufe einzelne Dateien oder `-k`). Optionale Pakete für alle Tests: `pytest`, `mcp>=2`.
- **Frontend:** `cd ui/frontend && npm ci --ignore-scripts && npm run ci` (Lint, Typen, Tests, Build, Lizenzen). Node 20.14 lokal (daher Vite 6; CI nutzt Node 22). `npm run build:install` schreibt den Build nach `ui/src/mcpwarden_ui/static/` (wird eingecheckt; reproduzierbar, `manifest.json` mit Summen). Nie ein Paket ohne `--ignore-scripts` installieren, nie ohne Lockfile.
- **CI:** `.github/workflows/ci.yml` (Aktionen per Commit-SHA festgelegt, Dependabot aktiv). Ein roter Lauf: `gh run view <id> --log-failed`.
- **Agenten in eigenen Git-Worktrees:** Worktrees können auf `main` statt auf dem Arbeitsbranch beginnen; im Auftrag steht dann `git merge --ff-only <Branch>`. Bei Abbruch durch das Nutzungslimit bleibt die Arbeit im Worktree liegen; der Agent lässt sich per `SendMessage` fortsetzen (oder ein neuer Agent liest den Worktree).
- **Beispiel-Umgebung mit echtem Fremdserver:** `docs/e2e/README.md` (Server `@modelcontextprotocol/server-filesystem@1.0.0`, per `npm install --ignore-scripts` mit festem Pin; Version 2.x braucht Node 24).

## 6. Stolpersteine (alle schon einmal passiert)
- Shell ist **zsh**: eine Variable mit Leerzeichen wird nicht in Wörter zerlegt (`$p`); `sed -i` ist BSD-`sed` (`sed -i ''`); `timeout` gibt es nicht; `rm` mit Variablen im Pfad wird von der Schutzprüfung blockiert (literale Pfade nutzen).
- Der Scratchpad unter `/private/tmp/claude-503/…` ist flüchtig (macOS räumt `/private/tmp` auf). Alles Behaltenswerte gehört ins Repo (`docs/e2e/` enthält Skripte, Vorlagen, Ausgaben, Bilder).
- Das Nutzungslimit der Agenten ist begrenzt (5-Stunden-, Wochen- und Monatslimit): große Aufträge in kleine, früh committende Schritte schneiden.
- Bilder in `docs/e2e/screenshots/` zeigen lokale Pfade; vor einer Veröffentlichung prüfen. Die Autor-E-Mail in den Commits wäre bei einem öffentlichen Repo sichtbar.

## 7. Offene Entscheidungen beim Auftraggeber
Sichtbarkeit des Repos (derzeit privat); Prüfung des Namens `mcpwarden-gate` auf Marke und Konflikt (`mcp-warden` ist auf PyPI/npm vergeben, `github.com/mcpwarden` existiert); Sicherung außerhalb von GitHub; Reihenfolge in Fahrplan 2 (`PLAN.md`); Lizenzfrage für die zusätzlichen Arbeiten.

## 8. Wo was liegt
`src/mcpwarden_gate/` Kern · `ui/src/mcpwarden_ui/` Dashboard-Server und gebaute Oberfläche · `ui/frontend/` Quelltext der Oberfläche · `tests/`, `ui/tests/` Tests · `docs/SPEC-*.md` Specs mit „Entscheidungen“ · `docs/*-limits.md` Grenzen · `docs/e2e/` Beispiel-Lauf mit Bildern · `demo/` Demo-Server und Ablation · `papers/` historische Forschungsartefakte (nicht ändern) · `PLAN.md` Fahrplan · `AGENTS.md` Rollen.

## 9. Politur (erledigt, Branch `polish`)
Tool-Namen brechen nur noch an `.`/`_` um (`ToolName`, `min-w-[14ch]`); Seite `#/about` („Über das Projekt“) mit Version, A+43-Link, Marken-, Lizenz- und Grenzen-Text; `npm run ci` prüft `THIRD_PARTY.md`; die Inbox-Fehlerzustände 401/403/404/409/410/429/503 haben je einen Komponententest; der Browsertest unter der CSP ist automatisiert (`ui/tests/test_browser_csp.py`, Chrome über CDP; in der CI Pflicht in der Bahn Ubuntu/Python 3.12 über `REQUIRE_BROWSER=1`, sonst übersprungen). Einzelheiten: `docs/ui2-frontend.md` (Abschnitt „Politur“), `docs/ui-limits.md`.
