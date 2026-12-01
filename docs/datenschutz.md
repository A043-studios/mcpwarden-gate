# Datenschutz: Was mcpwarden speichert

Ergebnis einer vollständigen Quelltextprüfung (gateway.py, audit.py, config.py, anchor.py,
inbox.py, hook.py, http_server.py, sandbox.py, ui/server.py, ui/api.py).
Stand: 2026-12-01.

---

## Was wir belegen können

- Das Audit-Log enthält **keine Argumentwerte** und **keine Ergebnisse** (nur Argumentnamen, einen
  SHA-256-Hash der Argumente und extrahierte Ziel-Hosts, nie den Volltext der Argumente).
- Die Inbox-Vorschau (`.req.json`) enthält **gekürzte** Argumentwerte (max. 200 Zeichen pro Feld,
  max. 20 Felder) — dies ist die einzige Stelle, an der Aufruf-Inhalte auf Disk erscheinen, und
  nur für die Dauer der Genehmigungsanfrage.
- Das Dashboard (UI-Server) schreibt **nichts** auf Disk; alle Daten verbleiben im Arbeitsspeicher.
- Der Bearer-Token des HTTP-Modus wird nur im Speicher verglichen, nie gespeichert.
- Sandbox-Profile werden **sofort nach dem Start** des Kindprozesses gelöscht.
- Alle sicherheitsrelevanten Dateien werden mit 0600 (Dateien) bzw. 0700 (Verzeichnisse) angelegt.

---

## Dateien und Lebensdauer

| Datei / Muster | Inhalt | Lebensdauer | Rechte |
|---|---|---|---|
| `audit.jsonl` (Einzeldatei-Modus) | Audit-Ereignisse: session_id, seq, ts, event-Name, profile, Argumentnamen (`arg_names`), Argument-Hash (`args_sha256`, 16 Hex), Ziel-Hosts (`destinations`), Hash-Kette (`prev_hash`, `hash`) | Bis manuell gelöscht; keine Rotation | 0600 |
| `<session_id>.jsonl` (Verzeichnis-Modus) | Wie oben, eine Datei pro Session | Bis manuell gelöscht | 0600 |
| `index.jsonl` (Verzeichnis-Modus) | Index-Einträge: session_id, start_ts, profile, policy_sha256 | Bis manuell gelöscht | 0600 |
| `mcp.lock.json` (Lockfile, konfigurierbar) | SHA-256-Fingerabdrücke von Tool-Definitionen, Server-Kommandos und URLs; keine Klartextwerte | Bis `mcpwarden-gate lock` überschreibt | 0600 |
| `mcp.lock.json.lock` (temp.) | Mutex-Datei für atomare Lock-Writes | Kurzlebig (Sekunden) | — |
| `approvals.key` | 32 zufällige Bytes (HMAC-SHA256-Schlüssel für Entscheidungs-Signaturen) | Bleibt; nie exportiert oder geloggt | 0600 |
| `approvals/<id>.req.json` | Genehmigungsanfrage: session_id, Tool-Name, Kontrollname, Grund, Labels, args_sha256 (Hash), Argumentnamen, Ziele (Liste), Formular, Vorschau (gekürzte Argumentwerte, max. 200 Zeichen/Feld, max. 20 Felder), Ablaufzeit | Wird nach Entscheidung oder Gateway-Neustart sofort gelöscht; spätestens 60 s nach Ablauf durch Sweep | 0600 |
| `approvals/<id>.dec.json` | Entscheidung: grant/deny, args_sha256, Zeitstempel, via, display_sha256, HMAC-MAC | Wird gemeinsam mit der .req.json gelöscht | 0600 |
| `anchor-YYYY-MM-DD.json` (D2, optional) | Hash-Ankerpunkt: ts, head_hash (letzter Audit-Ketten-Hash), entry_count, backend | Wird täglich überschrieben; kein automatisches Löschen älterer Dateien | 0600 |
| `sandbox/<name>_<pid>_<n>.sb` (macOS, temporär) | macOS sandbox-exec-Profil: Pfade zum Binary und zum State-Dir; keine Aufruf-Daten | Sofort nach Prozessstart gelöscht | Standard |
| HTTP-Session-IDs (B2-Modus) | UUID4; nur im Arbeitsspeicher; `Mcp-Session-Id`-Header im HTTP-Response | Nur bis Session-Ende (In-Memory) | — |
| IP-Adressen (B2-Modus) | In Audit-Ereignissen `auth_failed` und `rate_limited` | Wie Audit-Log | 0600 |
| OAuth-Sub-Claim / client_id (B2 + B3) | Wenn OAuth aktiv: `sub`-Claim des JWT wird im `session_start`-Ereignis geloggt | Wie Audit-Log | 0600 |

---

## Was im Audit-Log steht — Ereignistypen (Auswahl)

| Ereignis | Felder (zusätzlich zu den fixen) |
|---|---|
| `session_start` | policy_sha256, lock_sha256, gateway_version, protocol_version, ggf. client_id |
| `session_end` | calls, blocked, approvals, labels |
| `call_allowed` / `call_blocked` | tool (Name), control, reason, labels, labels_before |
| `call_allowed` | Zusätzlich: **arg_names** (Namensliste), **args_sha256** (Hash), **destinations** (Ziel-Hosts) |
| `call_unknown` | tool (Name/Hash), arg_names, args_sha256 |
| `approval_requested` / `approval_granted` / `approval_denied` | tool, control, mode, request_id |
| `resource_read` | server, uri (ohne Query-String), mime_type, content_length, uri_redacted (bool) |
| `hook_call` | tool_name, decision, session_id, arg_names, args_sha256 |
| `anchor_sent` | backend, head_hash, entry_count |
| `auth_failed` / `rate_limited` (B2) | ip, path |
| `sandbox_started` | server, sandbox_type |

**Nicht im Audit-Log:** Argumentwerte, Tool-Ergebnisse, Ressourceninhalte, Bearer-Token.

---

## Was wir nicht belegen / Was fehlt

- **Keine Log-Rotation, keine Aufbewahrungsgrenze:** Das Audit-Log wächst unbegrenzt. Weder Code
  noch Konfiguration sehen eine maximale Dateigröße oder ein automatisches Löschen vor.
- **Ankerdateien akkumulieren:** `anchor-YYYY-MM-DD.json` wird täglich neu geschrieben, alte
  Dateien werden nicht gelöscht. Kein automatisches Housekeeping.
- **Inbox-Vorschau enthält Aufruf-Inhalte:** Die gekürzten Argumentwerte in `.req.json` sind die
  einzige Stelle, an der inhaltliche Daten auf Disk landen. Die Kürzung (200 Zeichen/Feld) ist
  kein Datenschutz-Mechanismus, sondern ein Größen-Limit für die Anzeige.
- **Kein Verschlüsselung at rest:** Alle Dateien liegen im Klartext; Schutz erfolgt ausschließlich
  über Dateisystemrechte (0600/0700).
- **State-Dir-Pfad in Fehlermeldungen:** Bei `state_dir_unsafe_ok = true` erscheint der Pfad des
  State-Verzeichnisses in stderr-Ausgaben.
- **IP-Adressen im Audit-Log:** Im HTTP-Modus (B2) werden Client-IPs bei fehlgeschlagener
  Authentifizierung und Rate-Limiting geloggt. Kein Anonymisierungsmechanismus.
- **OAuth-Sub-Claim dauerhaft:** Der `sub`-Claim des JWT (ggf. eine Nutzer-ID) wird im Audit-Log
  unter `session_start` dauerhaft gespeichert.

---

## Was "Zero Data Retention" bedeutet (und was nicht)

**Nur für das Gateway und nur in diesem Sinne:** Das Gateway speichert keine Klartextwerte von
Tool-Argumenten oder -Ergebnissen in dauerhaften Dateien. Genehmigungsanfragen mit gekürzten
Vorschau-Daten werden unmittelbar nach Entscheidung gelöscht.

**Nicht zutreffend für:**

- **Das Audit-Log selbst:** Es ist eine dauerhaft wachsende Datei ohne automatische Löschung.
  Es enthält Metadaten zu jedem Aufruf (Zeitstempel, Tool-Name, Argument-Hashes, Ziel-Hosts).
- **Upstream-MCP-Server:** Was ein Server mit den weitergeleiteten Argumenten macht, liegt
  außerhalb des Gateways.
- **Modellanbieter (Anthropic, etc.):** Der Inhalt der Prompts und Ergebnisse, aus denen Claude
  Tool-Aufrufe formuliert, wird nicht vom Gateway kontrolliert.
- **Betriebssystem:** Swap, Crash-Dumps, Backups und Filesystem-Journals können Speicherinhalte
  persistieren, unabhängig von den Dateirechten des Gateways.
- **HTTP-Modus (B2):** IP-Adressen erscheinen im Audit-Log; in OAuth-Konfiguration auch User-IDs.
