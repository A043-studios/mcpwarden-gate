# Übergabe (Handover)

Stand: 30.11.2026, ~21:00 (Europe/Berlin). Wer hier weiterarbeitet (ein anderer Agent oder ein Mensch): zuerst dieses Blatt, dann `AGENTS.md`, `PLAN.md` und die Spec der Stufe, an der gearbeitet wird. Das Blatt sagt, wo wir stehen, was als Nächstes kommt und was man nicht still ändern darf.

## 1. Was das ist
`mcpwarden-gate`: ein Policy-Gateway für das Model Context Protocol (stdio), Fork von `A043-studios/mcp-policy-gateway` (Basis: Tag `paper-2026-05`, siehe `BASE.md`) mit Audit v2 (Hash-Kette), `report`, `scan`, `diff`, `explain`, lokaler Approvals-Inbox und einem lokalen, nur lesenden Dashboard (`mcpwarden-ui`, Paket in `ui/`). Python 3.11+, im Kern ohne Abhängigkeiten. Repo (privat): https://github.com/A043-studios/mcpwarden-gate. Der Auftraggeber (Tim, A+43 Studios) arbeitet auf Deutsch; Doku und Spec sind deutsch, Programmausgaben englisch.

## 2. Stand der Stufen (Details in `PLAN.md`)
| Stufe | Inhalt | Stand |
|---|---|---|
| 1–3b | Audit v2, `report`, `scan`, Härtung der Upstream-Basis | fertig, mehrfach adversarial geprüft |
| 4 | Datenschicht (`logmodel`, `logtail`) und Dashboard (alte Oberfläche) | fertig |
| 5a/5b | `diff`, `explain`, Flow-Marke; Approvals-Inbox (`approval = "inbox"`, `approve`, `mcpwarden-ui --inbox`) | fertig, E2E mit echtem Fremdserver in `docs/e2e/` |
| CI | Tests Linux 3.11–3.13 und macOS, Paket-Check, Policy-Diff-Gate | fertig, Pull Request 1 gemergt (alle sechs Checks grün) |
| Dashboard 2 | neue Oberfläche (shadcn/ui, Recharts, Corporate Identity A+43), Statistik-API | **in Arbeit** – P4 fertig auf Branch `wip/p4-frontend-pages` (anderer Agent), P5 Review offen |
| G: Docker + Community | `Dockerfile.ui`, `docker-compose.demo.yml`, `--bind-in-container`, `ops/backup-audit.sh`, `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md` | **Code fertig, committed** – Branch `docker-community` |
| B9: Onboarding | Spec `docs/SPEC-onboarding.md`: `init`, `add`, `update`; Implementierung in `src/mcpwarden_gate/__main__.py` (alle Befehle verdrahtet, `--yes`/`--timeout`/`--policy-out`, `--help` grün) | **Builder-Teil fertig, committed** – Branch `docker-community`; Spec-Tester und Reviewer noch offen |
| Fahrplan 2 | die fünf bekannten Grenzen aufheben (HTTP, Resources/Prompts, Sampling, Onboarding, Sandbox/Hooks) | geplant (`PLAN.md`); nach B9/G |

## 3. Womit es gerade weitergeht (in dieser Reihenfolge)
1. **Dashboard 2, Phase P4** – noch ausstehend von einem anderen Agenten (`wip/p4-frontend-pages`). Spec: `docs/SPEC-ui2.md`, `docs/ui2-frontend.md`. Wenn der Agent fertig ist: Testlauf grün, CI-Job reproduzierbarer Build, dann PR von `wip/p4-frontend-pages` nach `ui2` (und danach `ui2` nach `main`). **Nicht anfassen.**
2. **Dashboard 2, Phase P5 Review** – adversariale Prüfung der Statistik-API und der neuen Oberfläche (XSS mit feindlichem Log, CSP im Browser, Lieferkette, Barrierefreiheit). Erst nach Merge von P4.
3. **B9 Spec-Tester** – Tests für `init`, `add`, `update` schreiben, NUR aus `docs/SPEC-onboarding.md` (Implementierung NICHT lesen). Testdateien: `tests/test_onboarding_init.py`, `tests/test_onboarding_add.py`, `tests/test_onboarding_update.py`. Danach `PYTHONPATH=src:ui/src .venv/bin/pytest -q -k "onboarding"` grün? Dann Review.
4. **B9 Adversarial Review** – Lesen: `src/mcpwarden_gate/__main__.py` (Funktionen `init_cmd`, `add_cmd`, `update_cmd`, `_probe_server`, `_tty_confirm`, `_env_hints`, `_lock_one`, `_client_snippets`, `_show_tools_table`). Prüfen: Terminal-Injection bei feindlichem Server-Namen und Tool-Namen (wird `scan.esc()` überall aufgerufen?); TOCTOU bei `--policy-out`; `_tty_confirm` auf Systemen ohne `/dev/tty`; `--yes` allein reicht nicht, wenn Policy fehlt; ob `update` ohne vorherigen `add` korrekt abbricht.
5. **Branch `docker-community` mergen** – alle neuen Dateien sind fertig (Stand ~21:00). Vor dem Merge:
   - `git merge --ff-only docker-community` in `ui2` (oder PR aufmachen).
   - `Dockerfile.ui` lokal bauen und testen: `docker build -f Dockerfile.ui -t mcpwarden-ui .` und `docker compose -f docker-compose.demo.yml up`.
   - `ops/backup-audit.sh` mit einer Testdatei testen.
   - Digest-Pins in `ops/base-images.env` setzen (siehe Kommentar in `Dockerfile.ui`).
6. Danach **Fahrplan 2** aus `PLAN.md` (B4 Resources/Prompts als Nächstes laut Reihenfolge).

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
