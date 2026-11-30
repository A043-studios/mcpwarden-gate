# Übergabe (Handover)

Stand: 01.12.2026 (Europe/Berlin), früh am Morgen. Wer hier weiterarbeitet (ein anderer Agent oder ein Mensch): zuerst dieses Blatt, dann `AGENTS.md`, `PLAN.md` und die Spec der Stufe, an der gearbeitet wird. Das Blatt sagt, wo wir stehen, was als Nächstes kommt und was man nicht still ändern darf.

## 1. Was das ist
`mcpwarden-gate`: ein Policy-Gateway für das Model Context Protocol (stdio), Fork von `A043-studios/mcp-policy-gateway` (Basis: Tag `paper-2026-05`, siehe `BASE.md`) mit Audit v2 (Hash-Kette), `report`, `scan`, `diff`, `explain`, lokaler Approvals-Inbox und einem lokalen, nur lesenden Dashboard (`mcpwarden-ui`, Paket in `ui/`). Python 3.11+, im Kern ohne Abhängigkeiten. Repo (privat): https://github.com/A043-studios/mcpwarden-gate. Der Auftraggeber (Tim, A+43 Studios) arbeitet auf Deutsch; Doku und Spec sind deutsch, Programmausgaben englisch.

## 2. Stand der Stufen (Details in `PLAN.md`)
Stand: 01.12.2026, früh. `main` ist `9fa1f63` (Pull Request 1 und 2 gemergt, alle sieben CI-Checks grün).

| Stufe | Inhalt | Stand |
|---|---|---|
| 1–3b | Audit v2, `report`, `scan`, Härtung der Upstream-Basis | fertig, mehrfach adversarial geprüft |
| 4, 5a, 5b | Datenschicht und erstes Dashboard; `diff`, `explain`, Flow-Marke; Approvals-Inbox | fertig, E2E mit echtem Fremdserver (`docs/e2e/`) |
| CI | Tests Linux 3.11–3.13 und macOS, Frontend, Paket-Check, Policy-Diff-Gate, Dependabot | fertig, auf `main` |
| Dashboard 2 | neue Oberfläche (shadcn/ui, Recharts, A+43), Statistik-API, zwei Reviews, Fixer | **fertig, auf `main`** |
| Politur Dashboard 2 | Tool-Namen-Umbruch, Seite „Über das Projekt“, automatisierter Browsertest unter der CSP, Inbox-Fehlerzustände, `npm run ci` mit Stücklisten-Prüfung | **fertig auf Branch `polish`**, Pull Request offen/folgt (siehe 3.1) |
| G: Docker und Gemeinschaft | `Dockerfile.ui`, `docker-compose.demo.yml`, `--bind-in-container`, `ops/backup-audit.sh`, `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md` | **Code fertig, aber NICHT gemergt und nicht gebaut/getestet mit Docker**; Branch `docker-community` |
| B9: Onboarding | `init`, `add`, `update` (Spec, Builder, 53 Spec-Tests, Review, Fixer) | **fertig, nicht gemergt**; Branch `docker-community` |
| B4: Resources/Prompts/Logging | Spec fertig (`docs/SPEC-b4.md`) | **Builder und Spec-Tester stehen aus**; Branch `docker-community` |
| Fahrplan 2 (Rest) | B1 HTTP-Upstream, B5 Sandbox, B8 Sampling/Roots, B10 Client-Hooks, B2/B3 HTTP-Server mit OAuth, D2 Verankerung | geplant (`PLAN.md`) |

## 3. Was als Nächstes zu tun ist (offene Schritte, in dieser Reihenfolge)
1. **Pull Request „Politur Dashboard 2“** (Branch `polish`, dieser Stand): Tool-Namen-Umbruch, Seite `#/about`, Browsertest `ui/tests/test_browser_csp.py` (Chrome über CDP; in der CI nur Ubuntu/Python 3.12 mit `REQUIRE_BROWSER=1`, alle anderen Bahnen `NO_BROWSER=1`), `npm run ci` mit Stücklisten-Check, Komponententests je Inbox-Fehlerzustand. Voller Lauf lokal: 4380 grün. **Beim ersten CI-Lauf beobachten:** der Browsertest lief noch nie auf einem Ubuntu-Runner (`--no-sandbox`, `DevToolsActivePort` sind vorgesehen) und die Ausdrücke in `ci.yml` für `REQUIRE_BROWSER`/`NO_BROWSER` sind nur syntaktisch geprüft. Bei grüner CI mergen.
2. **Dependabot-Pull-Requests #3 und #4** (npm: `frontend-runtime` mit 6 Updates, `frontend-tooling` mit 12): **nicht blind mergen.** Sie ändern `package.json` und Lockfile, aber nicht den eingecheckten Build in `ui/src/mcpwarden_ui/static/` und nicht `ui/THIRD_PARTY.md`: der CI-Job „reproduzierbarer Build“ wird rot. Vorgehen: Branch auschecken, `cd ui/frontend && npm ci --ignore-scripts`, `npm run build:install`, `node scripts/third-party.mjs`, `npm run ci`, im Browser ansehen (Übersicht, Session-Detail, Inbox), Lizenzen prüfen (`npm run licenses`), dann Build und Stückliste mit auf den Branch committen. Prüfe Node-Verträglichkeit (lokal Node 20.14; Vite 7 und ESLint 10 brauchen ≥ 20.19, CI nutzt 22) und `hasInstallScript`-Pakete im Lockfile. Laufzeit-Gruppe (React, Recharts, Radix) zuerst, mit der Browser-Prüfung; bei Zweifel schließen und die Versionen später gezielt anheben.
3. **Branch `docker-community` mergen** (anderer Agent; lokal `e992dba`, auf GitHub nur `2b26f06`: **zuerst pushen lassen**). Er liegt auf dem alten Stand (vor Dashboard 2); vor dem Pull Request `git merge origin/main`, Konflikte voraussichtlich in `HANDOVER.md`, `PLAN.md`, `README.md` und `ui/src/mcpwarden_ui/{__main__,server}.py` (der Server wurde in Dashboard 2 umgebaut: `load_static`, Manifest; der Bindungsschalter `--bind-in-container` muss dazu passen und die Sicherheitsregeln in `docs/SPEC-ui.md` B2 einhalten). **Die `HANDOVER.md` dieses Branches ist veraltet** (sie nennt Dashboard 2 „in Arbeit“); beim Merge diese Fassung behalten und nur das Fehlende nachtragen. Danach: Docker lokal prüfen (siehe 5), `Dockerfile.ui` bauen, `docker compose -f docker-compose.demo.yml up`, `ops/backup-audit.sh` mit einem Test-Log (Kette prüfen, Rotation), Digest-Pins in `ops/base-images.env` setzen. Offene Punkte aus dem B9-Review stehen in der `HANDOVER.md` jenes Branches („Bekannte offene Punkte“) und in `docs/onboarding-limits.md`.
4. **B4 umsetzen** (Spec `docs/SPEC-b4.md`): Builder (`gateway.py`: `resources/list|read`, `prompts/list|get`, Egress-Prüfung für URIs, Bereinigung der Ergebnisse, Lockfile-Erweiterung in `pinning.py`, neue Audit-Ereignisse) und Spec-Tester parallel, dann Review, Fixer, Merge.
5. **Docker lokal:** `colima`, `docker` und `docker-compose` sind per Homebrew installiert (`/opt/homebrew/bin`); die VM läuft nicht: `colima start --cpu 2 --memory 4 --disk 20`. Ohne laufende VM kann nichts gebaut werden; in der CI ist Docker vorhanden (Ubuntu-Runner), ein CI-Job für Image-Bau und Compose-Start fehlt noch.
6. **Danach Fahrplan 2** (Reihenfolge in `PLAN.md`): B1 HTTP-Upstream → B5 Sandbox und B10 Client-Hooks → B8 Sampling/Roots → B2/B3 HTTP-Server und OAuth erst nach externem Review; D2 (externe Verankerung des Audit-Logs) läuft parallel.
7. **CI-Verbesserungen aus `docs/yavio-vergleich.md`:** wöchentlicher Lauf gegen älteste und neueste MCP-SDK-Version, Pfadfilter, Docker-Job.
8. **Aufräumen** (nur nach Rückfrage beim Auftraggeber, es sind Löschungen): rund 20 gemergte Agenten-Worktrees unter `.claude/worktrees/` und ihre lokalen `worktree-agent-*`-Branches; veraltete Remote-Branches `ci-setup`, `ui2`, `wip/p4-frontend-pages` (alle gemergt); lokaler `main` steht auf dem alten Stand `90f9b7f` (`git fetch && git branch -f main origin/main`, wenn er nicht ausgecheckt ist).

**Achtung, gemeinsamer Haupt-Checkout:** Ein anderer Agent hat den Haupt-Checkout auf `docker-community` umgeschaltet. Wer woanders arbeitet, nimmt einen eigenen Git-Worktree (`git worktree add .claude/worktrees/<name> -B <branch> origin/main`) und fasst den Haupt-Checkout nicht an.

**Bekannte kleine Restpunkte nach der Politur:** Die Statistik-Hinweise zeigen nur Zähler, keine Details; die Inbox-Fehlerzustände sind in der Oberfläche per Komponententest und, je nach Politur-Ergebnis, im Browsertest belegt; `scripts/serve-csp.mjs` kennt neuere Endpunkte nicht.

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
