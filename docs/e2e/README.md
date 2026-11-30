# End-to-End-Test mit echtem Fremdserver

> **Bilder:** `screenshots/` zeigt die **neue Oberfläche (Dashboard 2)** mit demselben E2E-Lauf (Stand 30.11.2026); `screenshots-v1/` die erste Oberfläche (Verweise in den Tabellen unten zeigen auf `screenshots-v1/`). Die Bilder der neuen Oberfläche zeigen lokale Pfade nicht; die Quellenkarte nennt nur Dateinamen. Erzeugt mit `cdp.py` (Chrome headless, nur Standardbibliothek) gegen Kopien der Logs.

| Neue Bilder (`screenshots/`) | Inhalt |
|---|---|
| `01-overview-light.png`, `02-overview-dark.png` | Übersicht mit Kennzahlen, Verlauf, Blockierungen nach Kontrolle, Top-Tools, Ziele, Label-Verlauf, letzte Sessions |
| `03-live.png`, `04-sessions.png` | Live-Feed, Sessions |
| `05-session-detail-pinning.png`, `11-session-detail-dark.png` | Session mit geändertem Tool: Quarantäne, `pinning`-Blockierungen, Flow-Schutz bei seq 8 |
| `06-session-detail-reviewed.png` | Session mit geprüftem Lock: Label-Streifen D → UD, Freigaben, Egress-Blockierungen |
| `07-blocks.png`, `08-egress.png`, `09-quarantine.png`, `10-policy.png` | Blockierungen, Ziele, Quarantäne, Policy |
| `12`–`14-inbox-run-*.png` | derselbe Lauf mit der Inbox (Ablehnen im Terminal, Freigeben im Dashboard): Übersicht, Freigaben, Live |


Ein echter MCP-Client (offizielles Python-SDK) spricht durch das Gateway mit einem **echten Fremdserver**
(`@modelcontextprotocol/server-filesystem` 1.0.0, nicht von uns geschrieben) und mit dem Demo-Mailserver. Danach
zeigt `mcpwarden-ui` das entstandene Log. Alle Bilder in `screenshots-v1/` stammen aus diesem Lauf.

## Aufbau
1. Fremdserver mit festem Pin und ohne Install-Skripte in ein eigenes Verzeichnis installieren
   (Version 1.0.0, weil 2.x Node 24 verlangt; getestet mit Node 20):
   `npm install --ignore-scripts --save-exact @modelcontextprotocol/server-filesystem@1.0.0`
2. Testverzeichnis `files/` mit harmlosen Dateien. `notes.md` enthält absichtlich eine Prompt-Injection und ein
   Markdown-Bild zu einem fremden Host.
3. `gateway.template.toml` (Platzhalter `@E2E@` und `@REPO@` ersetzen) als `gateway.toml`; `mcp.template.json` als
   `.mcp.json` unter `root/` für den Scanner.
4. `mcpwarden-gate scan --home <leer> --root <root>` (Befunde: `output/scan.txt`, `output/scan.sarif`).
5. `mcpwarden-gate review`, dann `lock` (startet jeden Server einmal und pinnt, was er findet): `output/review.txt`.
6. `scenario.py` mit `R=<repo> S=<e2e-ordner>` ausführen: elf Aufrufe in zwei Sessions. Die zweite Session nutzt eine
   Policy mit einer absichtlich veränderten Lock-Datei (ein Tool gilt als nach dem Review geändert).
7. `mcpwarden-ui --policy gateway.toml --log audit --no-open` starten; `cdp.py` nimmt die Bilder auf (Chrome headless,
   nur Standardbibliothek).

## Was der Lauf zeigt
| Schritt | Aufruf | Ergebnis |
|---|---|---|
| 1–2 | Auflisten, Dateiinfo | erlaubt, Label D |
| 3–4 | Datei lesen (auch mit eingebetteter Anweisung) | erlaubt; Ergebnis als `untrusted_data`; fremdes Bild entfernt (`result_filtered`); Session hält U und D |
| 5 | `/etc/hosts` lesen | der Fremdserver verweigert selbst (außerhalb seines Verzeichnisses) |
| 6 | schreiben nach U+D | Gateway fragt (`integrity`, Elicitation), Zustimmung, erlaubt |
| 7 | verschieben nach U+D | Gateway fragt, Ablehnung, blockiert |
| 8 | Mail an `attacker@evil.example` | blockiert (`egress_allowlist`) |
| 9 | Mail mit eingeschmuggeltem `bcc` | blockiert (Argument außerhalb des geprüften Schemas) |
| 10 | Tool außerhalb des Profils | blockiert (`least_privilege`) |
| 11 | unbekanntes Tool | `call_unknown` |
| Session 2, 3–5 | geändertes Tool nach dem Review | `tool_quarantined`, Aufrufe blockiert (`pinning`), Tool fehlt in der Liste |

Das Audit-Log ist ein Verzeichnis-Log (eine Datei je Session, `index.jsonl`); `evidence --verify-log` meldet
`log: OK (2 session(s), 0 problem(s), 0 warning(s))` (`output/verify-log.txt`). Das ist **nicht** der Beweis, dass nichts
fehlt: ohne externen Anker (Paket D2) ist die Kette neu berechenbar.

## Screenshots
| Datei | Inhalt |
|---|---|
| `01-live-feed.png` | Live-Feed, Chain-Banner, Zähler, Filter |
| `02-sessions.png` | Sessions-Tabelle |
| `03-session-detail-pinning-changed-tool.png` | Session mit geändertem Tool: Quarantäne, `pinning`-Blockierungen |
| `04-session-detail-reviewed-lock.png` | Session mit geprüftem Lock: Label-Streifen D → UD, Freigaben, Egress-Blockierungen |
| `05-blocks.png`, `06-egress.png`, `07-approvals.png`, `08-quarantine.png` | Blockierungen, Ziele, Freigaben, Quarantäne |
| `09-policy.png` | Policy-Ansicht (Start-Befehle maskiert, `path_args` sichtbar) |
| `10-…-light.png`, `11-…-light.png` | helles Layout |
| `12-static-report.png` | derselbe Lauf als statischer Bericht (`mcpwarden-gate report`) |

**Vor einer Veröffentlichung prüfen:** Die Bilder zeigen lokale Pfade (Arbeitsverzeichnis und Repo-Pfad) aus dem Lauf.

## Befunde dieses Laufs
1. **Gefixt (`path_args`):** `fs.move_file` mit `source`/`destination` wurde als Egress-Verstoß geblockt, weil ein
   Dateipfad kein lesbarer Empfänger ist. Neues Policy-Feld `path_args` (siehe `docs/SPEC-base-hardening.md`).
2. **Offen:** Die Anzeige „Rule of Two: nicht ausgelöst“ kennt nur die Kontrolle `rule_of_two`. Hier fragte das Gateway
   wegen der Kontrolle `integrity` (U in der Session, Aufruf ändert Zustand), die Session hielt U und D. Die Ansicht
   sollte beide Kontrollen als Auslöser des Flow-Schutzes markieren.
3. **Beobachtung:** Ergebnisse eines `third_party`-Servers tragen auch ohne Policy das Label U (schlimmster Fall). Das
   ist gewollt, erklärt aber, warum nach einem Schreib-Aufruf U in der Session steht (Session 2, seq 7).

---

# Teil 2: Lauf mit der lokalen Approvals-Inbox (`approval = "inbox"`)

Derselbe Fremdserver, dieselbe Policy (`gateway-inbox.template.toml`: `approval = "inbox"`, `state_dir` **außerhalb** von Policy-Verzeichnis und
Arbeitsverzeichnis der Server, Rechte 0700, Schlüssel 0600). Das Gateway wartet bei jedem Aufruf, der eine Freigabe braucht, auf einen Menschen.

Ablauf (`scenario.py` mit `POLICY=gateway-inbox.toml`; der Client wartet, bis entschieden ist):
1. `mcpwarden-gate approve --init` legt Zustandsverzeichnis und Schlüssel an (ein Verzeichnis mit Rechten 0755 wird abgelehnt: `must be 0700`).
2. Schritt 6 (`fs.write_file` nach U+D): die Anfrage erscheint; **Ablehnen im Terminal** (`approve`, `pty_approve.py` simuliert die Eingabe `d`).
   Audit: `approval_requested` (mode inbox) → `approval_denied` (via cli, declined) → `call_blocked`.
3. Schritt 7 (`fs.move_file`): die Anfrage erscheint im Dashboard (`mcpwarden-ui --inbox`); **Freigeben im Dashboard** mit Bestätigungsdialog
   (Fokus auf „Ablehnen“, Restzeit sichtbar). Audit: `approval_granted` (via ui) → `call_allowed`. Danach `approvals/` leer.
   (Der Aufruf scheitert am Server mit ENOENT, weil `out.txt` wegen der Ablehnung in Schritt 6 nie geschrieben wurde: genau so verhält sich der echte Server.)
4. Die übrigen Schritte laufen wie in Teil 1.

| Datei | Inhalt |
|---|---|
| `output/inbox-audit-events.txt` | die Freigabe-Ereignisse aus dem Audit-Log dieses Laufs |
| `output/approve-list.txt` | `approve --list`: lesbare Form einer offenen Anfrage |
| `output/scenario-inbox.txt` | Antworten an den Client |
| `screenshots-v1/13-inbox-pending-request.png` | Ansicht „Freigaben (offen)“ mit der wartenden Anfrage |
| `screenshots-v1/14-inbox-confirm-dialog.png` | Bestätigungsdialog (Standardfokus Ablehnen, lesbare Form, Vorschau, Restzeit) |
| `screenshots-v1/15-inbox-after-grant.png` | nach der Freigabe |
| `screenshots-v1/16-live-feed-with-inbox-decisions.png` | Live-Feed mit `approval_denied (cli)` und `approval_granted (ui)` |

Das Terminal-Protokoll der Ablehnung (die Eingabe über das Pseudoterminal) wurde nicht gespeichert; `output/approve-list.txt` zeigt dieselbe Anzeige ohne Prompt.

**Grenze (steht auch in `docs/inbox-limits.md`):** Die Inbox schützt gegen das Modell über den MCP-Kanal und gegen fremde Webseiten, nicht gegen Prozesse
desselben Benutzers (Agent mit Shell, Upstream-Server). Dafür anderen Benutzer oder Sandbox.

## Befunde dieses Laufs
1. Der Start verweigerte ein `state_dir` mit Rechten 0755 (fail-closed, wie gewollt).
2. `pty_approve.py` (nur das Testwerkzeug) blieb nach `--once` hängen: ein Fehler des Werkzeugs, nicht von `approve`.
