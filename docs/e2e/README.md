# End-to-End-Test mit echtem Fremdserver

Ein echter MCP-Client (offizielles Python-SDK) spricht durch das Gateway mit einem **echten Fremdserver**
(`@modelcontextprotocol/server-filesystem` 1.0.0, nicht von uns geschrieben) und mit dem Demo-Mailserver. Danach
zeigt `mcpwarden-ui` das entstandene Log. Alle Bilder in `screenshots/` stammen aus diesem Lauf.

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
