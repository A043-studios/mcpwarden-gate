# mcpgate-ops: Plan

> Umbenennung: Das Produkt heißt jetzt **mcpwarden-gate** (Fork von mcp-policy-gateway, Version `1.1.0.dev0`, Paket `mcpwarden_gate`, Befehl `mcpwarden-gate`). Das Arbeitsverzeichnis `mcpgate-ops` behält seinen Namen.

Basis: `A043-studios/mcp-policy-gateway` @ Tag `paper-2026-05` (5690968), 2.004 Zeilen, 60 Tests grün.
Quelle der Anforderungen: `Claude Code Roadmap.md` (Stand 2026-11-28). Dieses Repo ist ein eigenes Repo; das Original wird nicht verändert.

## Ziel
Aus dem Gateway ein Werkzeug machen, das Menschen bedienen können: **Enforce → Evidence → Operate**.
Zuerst das Fundament (Audit v2), dann der Report, dann `scan`, dann das lokale Dashboard.

## Leitlinien (aus der Roadmap)
Kern ohne Laufzeit-Abhängigkeiten, domänenfrei, das Gateway entscheidet und die Anzeige nie, jede Stufe einzeln lauffähig, ein Audit-Schema für alles.

## Arbeitsweise mit mehreren Agenten
Siehe `AGENTS.md`. Kurz: Jede Stufe hat eine Spec in `docs/`. Ein Builder setzt um, ein zweiter Agent schreibt Tests **nur aus der Spec** (ohne die Umsetzung zu lesen), ein dritter prüft adversarial. Abweichungen zwischen Tests und Umsetzung sind Befunde, keine Fehler eines Agenten.

## Stufen
| # | Stufe | Spec | Status |
|---|---|---|---|
| 0 | Baseline importieren, Tests grün | – | fertig |
| 1 | **Audit v2** (session_id, seq, profile, policy-Hash, Hash-Kette beim Schreiben, Datei je Session, Index) | `docs/SPEC-audit-v2.md` | fertig (200 Tests, Review-Befunde behoben) |
| 2 | `mcpwarden-gate report` (statisches HTML, deterministisch, XSS-fest) | `docs/SPEC-report.md` | fertig (367 Tests, Review-Befunde behoben) |
| 3 | `mcpwarden-gate scan` (Client-Configs) | `docs/SPEC-scan.md`; fertig (statisch, `--run` offen), Review-Befunde behoben | fertig |
| 3b | Härtung der Upstream-Basis (Review: Schema ohne properties, Egress-Formen, Markdown, lock/Lockfile, Limits, Umgebung, strikte Policy) | `docs/SPEC-base-hardening.md` | fertig (1539 Tests) |
| 4 | Datenschicht (`logmodel`, `logtail`) und `mcpwarden-ui`, lokales Dashboard (nur lesend) | `docs/SPEC-ui.md` | fertig (zwei Review-Runden; E2E mit echtem Fremdserver und Screenshots in `docs/e2e/`) |
| 5a | Policy-Diff (`diff`), `explain`, Flow-Marke im Dashboard | `docs/SPEC-diff-explain.md` | fertig (Review und Fixer durch, 3585 Tests) |
| 5b | Lokale Approvals-Inbox (`approval = "inbox"`, `approve`, `mcpwarden-ui --inbox`) | `docs/SPEC-inbox.md` | fertig (Review und Fixer durch, 3998 Tests; E2E in `docs/e2e/`; Grenze: kein Schutz gegen Prozesse desselben Benutzers) |
| 5c | Dashboard 2: Oberfläche in React (`ui/frontend/`, Build eingecheckt, Server liefert nach `manifest.json`), alle Seiten portiert, `source` im Modell | `docs/SPEC-ui2.md`, `docs/ui2-frontend.md` | P1–P4 fertig (P5 Review, P6 Bilder offen) |
| 6+ | B1–B7, D2, F1, UI-4b/5 laut Roadmap | – | später |

## Abnahme jeder Stufe
1. Alle bisherigen 60 Tests laufen weiter.
2. Neue Tests aus der Spec (unabhängig geschrieben) laufen.
3. Adversarial-Review ohne offene „important"-Befunde.
4. Eine Seite „Was das nicht kann" in `docs/`.

## Offene Entscheidungen (bei dir)
- Name und GitHub-Ort des neuen Repos (jetzt nur lokal: `mcpgate-ops`).
- Lizenz. Paketname entschieden: `mcpwarden-gate` (Fork).
