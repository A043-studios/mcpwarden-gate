# Übergabe (Handover)

Stand: 30.11.2026, 18:30 (Europe/Berlin). Wer hier weiterarbeitet (ein anderer Agent oder ein Mensch): zuerst dieses Blatt, dann `AGENTS.md`, `PLAN.md` und die Spec der Stufe, an der gearbeitet wird. Das Blatt sagt, wo wir stehen, was als Nächstes kommt und was man nicht still ändern darf.

## 1. Was das ist
`mcpwarden-gate`: ein Policy-Gateway für das Model Context Protocol (stdio), Fork von `A043-studios/mcp-policy-gateway` (Basis: Tag `paper-2026-05`, siehe `BASE.md`) mit Audit v2 (Hash-Kette), `report`, `scan`, `diff`, `explain`, lokaler Approvals-Inbox und einem lokalen, nur lesenden Dashboard (`mcpwarden-ui`, Paket in `ui/`). Python 3.11+, im Kern ohne Abhängigkeiten. Repo (privat): https://github.com/A043-studios/mcpwarden-gate. Der Auftraggeber (Tim, A+43 Studios) arbeitet auf Deutsch; Doku und Spec sind deutsch, Programmausgaben englisch.

## 2. Stand der Stufen (Details in `PLAN.md`)
| Stufe | Inhalt | Stand |
|---|---|---|
| 1–3b | Audit v2, `report`, `scan`, Härtung der Upstream-Basis | fertig, mehrfach adversarial geprüft |
| 4 | Datenschicht (`logmodel`, `logtail`) und Dashboard (alte Oberfläche) | fertig |
| 5a/5b | `diff`, `explain`, Flow-Marke; Approvals-Inbox (`approval = "inbox"`, `approve`, `mcpwarden-ui --inbox`) | fertig, E2E mit echtem Fremdserver in `docs/e2e/` |
| CI | Tests Linux 3.11–3.13 und macOS, Paket-Check, Policy-Diff-Gate | fertig, Pull Request 1 gemergt (alle sechs Checks grün) |
| Dashboard 2 | neue Oberfläche (shadcn/ui, Recharts, Corporate Identity A+43), Statistik-API | **fertig und geprüft** (zwei Reviews, Fixer, volle Suite grün); Pull Request 2 (`ui2` → `main`) wartet auf CI und Merge |
| Docker | `Dockerfile.ui`, `docker-compose.demo.yml`, Bindungsschalter für Container | **als Nächstes** nach Dashboard 2 |
| Fahrplan 2 | die fünf bekannten Grenzen aufheben (HTTP, Resources/Prompts, Sampling, Onboarding, Sandbox/Hooks) | geplant (`PLAN.md`) |

## 3. Womit es gerade weitergeht (in dieser Reihenfolge)
1. **Pull Request 2** (https://github.com/A043-studios/mcpwarden-gate/pull/2): CI abwarten (`gh pr checks 2`), bei Rot beheben, bei Grün mergen. Die bekannte kleine Politur ist erledigt (Abschnitt „Politur“ unten).
2. (erledigt) **Review** der Statistik-API (`src/mcpwarden_gate/logstats.py`, Route `/api/v1/stats`) und der neuen Oberfläche (adversarial, nur lesend, Befunde mit Reproduktion), dann **Fixer** (rote Tests zuerst), dann neue Screenshots nach `docs/e2e/screenshots/` (Werkzeug: `docs/e2e/cdp.py` und `cdp_inbox.py`, Chrome headless, nur Standardbibliothek).
3. **Docker** (Entwurf in `docs/yavio-vergleich.md`): `Dockerfile.ui` (mehrstufig, Basis per Digest, Benutzer ohne Rechte, read-only, Capabilities gestrichen), `docker-compose.demo.yml` (Gateway + Beispielserver + Dashboard), Bindungsschalter fürs Dashboard im Container (sonst nur `127.0.0.1`), Log schreibgeschützt mounten; dazu `ops/backup-audit.sh` (Kopie, `evidence --verify-log`, Rotation) und `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`. Docker wurde lokal per Homebrew installiert (`colima`, `docker`, `docker-compose`); die VM muss mit `colima start --cpu 2 --memory 4 --disk 20` gestartet werden. In der CI läuft Docker ohnehin.
4. Danach **Fahrplan 2** aus `PLAN.md` (Reihenfolge dort).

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
