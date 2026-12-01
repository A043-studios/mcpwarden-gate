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
| 6a | B9 Onboarding (`init`, `add`, `update`), Docker, CLI-Hilfe pro Befehl | `docs/SPEC-onboarding.md` | fertig |
| 6b | B4 Resources/Prompts/Logging, B1 HTTP/SSE-Upstream | `docs/SPEC-b4.md`, `docs/SPEC-b1.md` | fertig (Review B4 und Spec-Tests B1 stehen aus) |
| 6c | B5 Sandbox, B8 Sampling/Roots, B10 Client-Hook | – | Builder-Branches liegen vor, ungeprüft |
| 7+ | B2/B3 HTTP-Server mit OAuth, D2, F1 laut Roadmap | – | später |

## Abnahme jeder Stufe
1. Alle bisherigen 60 Tests laufen weiter.
2. Neue Tests aus der Spec (unabhängig geschrieben) laufen.
3. Adversarial-Review ohne offene „important"-Befunde.
4. Eine Seite „Was das nicht kann" in `docs/`.

## Offene Entscheidungen (bei dir)
- Name und GitHub-Ort des neuen Repos (jetzt nur lokal: `mcpgate-ops`).
- Lizenz. Paketname entschieden: `mcpwarden-gate` (Fork).

## Fahrplan 2: die fünf Grenzen aufheben (Stand 30.11.2026)
Heute gilt (siehe README, `docs/threat-model.md`): (1) nur stdio auf beiden Seiten, (2) nur Tools, (3) Sampling und Roots vom Server werden geblockt, (4) kein Plug-and-Play (Eintragen, `review`, `lock`, Quarantäne, Umgebung nicht vererbt), (5) das Gateway sieht nicht, was ein Server intern tut, und die eingebauten Tools des Clients laufen gar nicht über MCP. Ziel: jede Grenze wird entweder aufgehoben oder **sichtbar und prüfbar** gemacht. Jede Stufe folgt weiter dem Ablauf Spec → Builder und Spec-Tester getrennt → adversarialer Review → Fixer → eigene Stichproben; nichts davon darf die Sicherheitsregeln der bisherigen Stufen schwächen (fail-closed, gebunden, ohne Klartext im Log).

| Grenze | Ziel | Pakete (Roadmap) | Abnahme |
|---|---|---|---|
| 1 Nur stdio | **Upstream per Streamable HTTP/SSE** (Remote-Server wie gehostetes Notion, Linear, Atlassian hinter dem Gateway); danach **das Gateway selbst als HTTP-Server** (Clients, die nur URLs nehmen: Custom Connectors, Browser) mit **OAuth 2.1** (Token-Prüfung, Audience, Identität ins Audit-Feld `identity`); eigene Sessions je Verbindung (löst S3 „eine Audit-Instanz = eine Session“) | B1 (Upstream), B2 (HTTP-Server), B3 (OAuth); **externes Review vor B3**, weil aus einem Werkzeug ein Dienst wird | Remote-Server läuft durch dieselbe Entscheidungslogik; Egress-Prüfung gilt auch für die Upstream-URL (Allowlist, Pinning des Hosts, TLS-Prüfung, kein Redirect auf fremde Hosts); Gateway bindet nur an Loopback, solange keine Authentifizierung eingeschaltet ist; Test mit echtem SDK-Client über HTTP |
| 2 Nur Tools | **Resources, Prompts, Templates, Completion, Logging** durch das Gateway, mit denselben Kontrollen: Ergebnisse von `resources/read` und `prompts/get` sind untrusted (Label U, Bereinigung, Markdown-Filter), Resource-URIs gehen durch die Egress-Prüfung, Listen werden gepinnt (Fingerprint wie bei Tools) und per Profil freigegeben | B4 | Resource-Injection-Korpus (feindliche Prompts/Resources) bleibt wirkungslos; `list_changed` führt zu Quarantäne wie bei Tools; keine stillen `-32601` mehr, sondern entweder durchgereicht oder mit klarer Begründung im Audit abgelehnt |
| 3 Sampling und Roots geblockt | **Richtlinie statt Pauschalverbot:** Sampling nur, wenn die Policy es je Server erlaubt, jede Anfrage als Freigabe (Inbox) mit lesbarer Form, Länge und Modell begrenzt, Ergebnis als untrusted markiert und im Audit; Roots nur als von der Policy vorgegebene Liste (nie vom Server gewählt) | neues Paket B8 (Sampling/Roots unter Policy), nutzt `inbox` und `approval` | ohne Policy-Eintrag bleibt es wie heute geblockt; mit Eintrag: gebunden, einmalig, Audit-Ereignis `sampling_requested/granted/denied`; Server kann Roots nicht erweitern |
| 4 Kein Plug-and-Play | **Ein geführter Ablauf:** `mcpwarden-gate init` (scannt Client-Configs mit `scan`, schlägt Policy vor, zeigt die Befunde), `add <Server>` (trägt ein, startet **einmalig in Quarantäne**, zeigt Tool-Beschreibungen und Fingerprints, fragt, ob gepinnt wird), `update <Server>` (zeigt, was sich geändert hat: Tool-Diff wie `diff`, Beschreibung, Schema; pinnt erst nach Bestätigung), Umgebung: `env_passthrough`-Vorschläge aus dem Start-Befehl des Servers mit Warnung statt Fehlstart; Einbindungsschnipsel für Claude Desktop, Claude Code, Cursor (Konfiguration, die auf `mcpwarden-gate run` zeigt); Dashboard-Seite „Server“ mit Zustand (gepinnt, geändert, Quarantäne) und dem Befehl für den nächsten Schritt | neue Pakete B9 (Onboarding-Befehle) und G (Verteilung: `pipx`/`uvx`, Releases, `SECURITY.md`); nutzt `scan --suggest-policy`, `review`, `lock`, `diff`, `explain` | frische Maschine → in unter zehn Minuten zu einem laufenden, gepinnten Gateway; kein Schritt verlangt, TOML von Hand zu schreiben; ein geänderter Server wird nie still gepinnt |
| 5 Prinzipielle Grenzen | **Sichtbar machen und, wo möglich, eingrenzen:** (a) Sandbox-Starter für Upstream-Server (Dateisystem- und Netzbeschränkung: macOS `sandbox-exec`/Container, Linux `bwrap`/Container), damit ein Server nicht nebenbei Daten abfließen lässt; (b) **Client-Hooks**: für Claude Code ein `PreToolUse`-Hook, der die eingebauten Tools (Bash, Dateizugriff) durch dieselbe Entscheidungslogik schickt (`explain`-Weg, Policy-Datei, Audit); (c) `scan` meldet, welche Clients eingebaute Werkzeuge haben, die am Gateway vorbeilaufen, und was dagegen hilft; (d) Doku sagt ehrlich, was bleibt (Prozess unter demselben Benutzer, siehe `docs/inbox-limits.md`) | B5 (Sandbox-Starter), B6 (begrenzte Freigaben), neues Paket B10 (Client-Hooks) | Server in der Sandbox kann nicht in fremde Verzeichnisse schreiben und keine fremden Hosts erreichen (Test mit bösartigem Server); Hook-Entscheidungen erscheinen im selben Audit-Log und im Dashboard; `docs/threat-model.md` nennt die verbleibende Lücke |

**Reihenfolge (Vorschlag):** (1) Stufe 4 abschließen (neues Dashboard, in Arbeit), (2) B9 Onboarding und G Verteilung, weil sie die Nutzbarkeit am stärksten erhöhen und wenig Risiko tragen, (3) B4 Resources/Prompts, (4) B5 Sandbox und B10 Client-Hooks, (5) B1 HTTP-Upstream, (6) B8 Sampling/Roots, (7) B2/B3 HTTP-Server und OAuth erst nach externem Review. D2 (externe Verankerung des Audit-Logs) läuft parallel, weil es die Aussagekraft von Report und Dashboard erhöht.

**Nachtrag (Vergleich mit Yavio, `docs/yavio-vergleich.md`):** Yavio wird nicht unsere Basis (anderes Problem, zu schwer, anderes Sicherheitsmodell), liefert aber Muster für Paket G und die CI: wöchentlicher Lauf gegen älteste und neueste MCP-SDK-Version, Pfadfilter in der CI, `SECURITY.md`/`CONTRIBUTING.md`/`CODE_OF_CONDUCT.md`, gehärtetes mehrstufiges Dockerfile und Compose-Demo, Sicherungsskript für das Audit-Log (mit Prüfung der Kette). Das Gateway selbst läuft nicht im Container (stdio); Container dienen als Sandbox für Upstream-Server (B5), für das Dashboard und später für das HTTP-Gateway (B2/B3).

## Fahrplan 4: Sicherheit, Governance und Datenschutz (Stand 01.12.2026)

Siehe `docs/PLAN-governance.md`: Bestandsaufnahme zu Authentifizierung, Schlüsseln, Guardrails, Audit, PII-Maskierung und Zero Data Retention, dazu Stufen G1 bis G6 und offene Entscheidungen.

## Fahrplan 5: Beobachtbarkeit und Mengenkontrolle (Stand 01.12.2026)

Siehe `docs/PLAN-beobachtbarkeit.md`: Dauer je Aufruf, Auswertung nach Client, Budgets als Mengengrenzen, Metrikexport; Modell-Token-Abrechnung ist ausdrücklich kein Ziel.
