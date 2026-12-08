# B2 Adversarial Review: HTTP-Server-Modus

Reviewer: Adversarial-Review-Agent
Branch: `b2-builder`
Dateien: `docs/SPEC-b2.md`, `src/mcpwarden_gate/http_server.py`, `src/mcpwarden_gate/config.py`, `src/mcpwarden_gate/__main__.py`, `docs/b2-limits.md`

**Ergebnis: 2 CRITICAL · 5 IMPORTANT · 4 MINOR**

Die drei bekannten Spec-Test-Failures werden unten einzeln begründet.

> **Stand main (02.12.2026):** Alle hier genannten Befunde sind in der aktuellen
> Implementierung behoben (Connection-Timeout, SIGTERM, unbekannte Session-ID,
> `--max-sessions` CLI-Flag, Größenprüfung ohne Content-Length, Connection-Close
> nach 413, Host-Header-Port, Rate-Limiter-Eviction, 405-Status, IPv6).

---

## Spec-Test-Failures (bestätigt)

### AC8 — `test_ac8_max_sessions_one_rejects_second`

Das Spec-Test-Skript (rekonstruiert aus `test_b2_spec_check.pyc`) ruft `mcpwarden-gate serve` mit dem Flag `--max-sessions 1` auf. Dieses Flag existiert in `__main__.py` nicht — argparse kennt es nicht und lehnt den Aufruf ab. Die Session startet nie; `wait_ready()` läuft in den Timeout. Der Test schlägt fehl, bevor er die Kapazitätsgrenze überhaupt prüfen kann.

**Hinweis:** Die `_SessionManager`-Logik selbst (`len >= _max → return None`) ist korrekt. Das Problem liegt ausschließlich am fehlenden CLI-Argument.

### AC9 — `test_ac9_oversized_body_rejected`

`_read_body()` liest `Content-Length` als String aus den Headern und defaultet auf `"0"` wenn der Header fehlt. Die Prüfung `if content_length > _MAX_BODY` funktioniert also nur, wenn der Client tatsächlich einen `Content-Length`-Header sendet. Sendet das Spec-Test das große Payload ohne `Content-Length` (oder per Chunked Encoding), liest der Server 0 Bytes, verarbeitet einen leeren Body und gibt 200 zurück — kein 413.

Ein zweites Problem: Wenn `Content-Length` korrekt gesetzt ist und der Server 413 schickt, hängt der große, ungelesene Body im Socket-Puffer. Der HTTP-Handler schließt die Verbindung nicht explizit. Bei HTTP/1.1 Keep-Alive versucht der Server-Loop danach, den Body als nächsten HTTP-Request zu parsen — das führt zu Parse-Fehlern und einem `BrokenPipeError` auf Client-Seite (genau die im Task beschriebene Symptomatik).

### AC11 — `test_ac11_session_id_continuity`

Das Spec-Test sendet nach einem erfolgreichen `initialize` eine zweite Anfrage mit `Mcp-Session-Id: nonexistent-session-id-xxxxxxx` und erwartet HTTP 400 oder 404. Der aktuelle Code tut folgendes (`http_server.py:296–298`):

```python
if session is None:
    # Unknown session ID → start a new session, ignore the bad ID
    session = self.server.session_manager.create(...)
```

Statt einen Fehler zu liefern, öffnet der Server eine neue Session. Der Test schlägt fehl, weil er `400` oder `404` erwartet, aber `200` bekommt.

---

## CRITICAL

## [CRITICAL] Keine Connection-Timeout auf Einzelverbindungen — Slowloris möglich

**Reproduktion:** Client öffnet TCP-Verbindung zu `/mcp`, sendet HTTP-Request-Header byteweise mit 1 Byte/s. Der Handler-Thread blockiert in `rfile.readline()` unbestimmt lange.

**Problem:** `_McpServer` setzt `self.timeout = _READ_TIMEOUT` (Zeile 480). Das ist der Timeout für `select()` auf dem Listening-Socket im Server-Loop — **nicht** der Socket-Timeout für einzelne Verbindungen. `StreamRequestHandler.setup()` wertet `self.timeout` auf der **Handler-Instanz** aus, die nie gesetzt wird; `_McpHandler` erbt keinen `timeout`-Wert. Deshalb ruft `setup()` nie `connection.settimeout()` auf. Jede Verbindung blockiert den Thread unbegrenzt. `ThreadingTCPServer` öffnet für jede Verbindung einen neuen Thread — Slowloris erschöpft den Thread-Pool.

Auch der Write-Timeout (60 s laut Spec) ist nirgends implementiert.

## [CRITICAL] SIGTERM löst keinen Graceful Shutdown aus

**Reproduktion:** `kill <pid>` (SIGTERM) während aktiver Sessions.

**Problem:** `run_serve()` fängt nur `KeyboardInterrupt`. `SIGTERM` beendet den Prozess sofort ohne Python-Exception; der `finally`-Block mit `session_manager.close_all()` und `server.server_close()` wird nicht ausgeführt. Aktive Sessions (inkl. Upstream-Prozesse) bleiben verwaist. Der `run`-Subcommand installiert SIGTERM-Handler für `approval == "inbox"` (`__main__.py:1432`), `serve` tut das nicht.

---

## IMPORTANT

## [IMPORTANT] Unbekannte Session-ID erzeugt neue Session statt Fehler (AC11)

**Reproduktion:** `POST /mcp` mit `Mcp-Session-Id: irgendwas-unbekanntes`.

**Problem:** `http_server.py:294–298` erstellt bei unbekannter Session-ID stillschweigend eine neue Session. Die Spec (SPEC-b2.md, Abschnitt "Session model") sagt, die Session-ID im Response-Header ermöglicht Folge-Requests zur gleichen Session. Eine unbekannte ID sollte abgelehnt werden (404). Das aktuelle Verhalten erlaubt es außerdem, mit einer ungültigen ID die `max_sessions`-Schranke zu unterlaufen, wenn Kapazität vorhanden ist.

## [IMPORTANT] Fehlendes `--max-sessions` CLI-Flag (AC8)

**Reproduktion:** `mcpwarden-gate serve --max-sessions 1 --policy P --token T --port 9000` → argparse-Fehler, Exit 2.

**Problem:** `__main__.py` registriert kein `--max-sessions`-Argument für den `serve`-Subcommand. Die Spec-Tests (pyc-Datei) erwarten dieses Flag. Ohne es kann man max_sessions nur über die Policy-Datei setzen — kein ad-hoc-Override möglich.

## [IMPORTANT] 1-MB-Limit nicht durchgesetzt bei fehlendem Content-Length (AC9)

**Reproduktion:** `POST /mcp` mit Body > 1 MB, aber ohne `Content-Length`-Header (z. B. Chunked Transfer Encoding oder roher TCP-Stream).

**Problem:** `_read_body()` liest `self.headers.get("Content-Length", "0")` und defaultet auf `"0"`. Die Prüfung `content_length > _MAX_BODY` ist dann False. Der Server liest 0 Bytes, verarbeitet einen leeren Body und gibt keinen 413-Fehler. Ein Angreifer kann beliebig große Daten ohne Content-Length senden — der ungelesene Body korrumpiert den HTTP-Request-Stream der Verbindung.

## [IMPORTANT] Host-Header-Prüfung akzeptiert Host ohne Port bei nicht-Standard-Port

**Reproduktion:** Server läuft auf Port 8080. Client sendet `Host: 127.0.0.1` (kein Port).

**Problem:** `_check_host()` (Zeile 353–357): Im Else-Zweig (kein `:` im Header) wird nur der Hostname verglichen, kein Port. Die Spec sagt "Host header is compared against the configured bind host **and port**". Ein DNS-Rebinding-Angriff könnte einen Hostnamen auf 127.0.0.1 auflösen und `Host: attacker.com` senden — das würde abgelehnt — aber ein Client, der `Host: 127.0.0.1` ohne Port sendet, kommt durch, obwohl der Port (8080) nicht bestätigt wurde. Die DNS-Rebinding-Schutzwirkung ist damit unvollständig.

## [IMPORTANT] Kein Connection-Close nach 413 — Body korrumpiert nächsten Request

**Reproduktion:** Client sendet Request mit `Content-Length: 2MB` (> 1 MB). Server antwortet 413, beendet `do_POST`. HTTP/1.1 Keep-Alive lässt die Verbindung offen. Der Server-Loop liest danach den noch im Socket befindlichen Body als nächsten HTTP-Request → Parse-Error, `BrokenPipeError` auf Client-Seite.

**Problem:** Nach `self._reply(413, ...)` in `_read_body()` wird keine `Connection: close`-Header gesetzt und die Verbindung nicht geschlossen. Der HTTP-Handler schließt die Verbindung nicht. Der ungelesene Body (ggf. MB groß) bleibt im Socket-Puffer und wird als nächster Request interpretiert.

---

## MINOR

## [MINOR] Unbegrenztes Wachstum der Rate-Limiter-Bucket-Map

**Reproduktion:** Viele unterschiedliche Quell-IPs (z. B. via Spoofing oder hinter einem offenen Proxy).

**Problem:** `_RateLimiter._buckets` wächst ohne Eviction-Strategie unbegrenzt. Jede neue IP fügt dauerhaft einen Eintrag ein. Bei genug IPs erschöpft das den Arbeitsspeicher.

## [MINOR] `GET /mcp` und `POST /health` geben 404 statt 405

**Reproduktion:** `GET /mcp` oder `POST /health`.

**Problem:** `do_GET` antwortet für alles außer `/health` mit 404. `do_POST` antwortet für alles außer `/mcp` mit 404. Korrekt wäre HTTP 405 (Method Not Allowed) mit `Allow`-Header für falsche Methoden auf bekannte Pfade. Kein Sicherheitsproblem, aber inkorrekte HTTP-Semantik.

## [MINOR] IPv6-Host-Header-Vergleich schlägt immer fehl

**Reproduktion:** Server bindet auf `::1`, Client sendet `Host: [::1]:8080`.

**Problem:** `_check_host()` splittet auf `":"` und bekommt dann `"[::1]"` als Host-Teil. `self.server.bind_host` ist `"::1"` (ohne Klammern). Der Vergleich `"[::1]" == "::1"` ist False — jeder Request mit korrektem IPv6-Host-Header wird mit 400 abgelehnt.

## [MINOR] Kein HTTP-Audit-Log auf Request-Ebene

**Reproduktion:** Fehlgeschlagene Auth-Versuche (401, 403) werden nicht protokolliert.

**Problem:** Der HTTP-Handler (`_McpHandler`) schreibt kein Audit-Log für eingehende Requests, Auth-Failures oder Rate-Limit-Events. Der `log_message`/`log_error`-Override unterdrückt auch das Standard-Access-Log. Angriffe (Brute-Force, Auth-Scanning) bleiben damit vollständig unsichtbar. Per-Session-Audit-Logs existieren nur für erfolgreiche Sessions.

---

## Grenzen-Ehrlichkeit: `docs/b2-limits.md`

Die bestehende `b2-limits.md` ist weitgehend korrekt und ehrlich. Folgende Punkte fehlen oder sind unvollständig:

- **Kein effektiver Read/Write-Timeout**: Die Datei erwähnt keine Timeout-Einschränkung. Der tatsächliche Zustand (kein Connection-Timeout) ist eine Lücke, die dokumentiert werden sollte.
- **SIGTERM schließt Sessions nicht sauber**: Nicht erwähnt.
- **Host-Header-Prüfung akzeptiert host-only**: Nicht erwähnt — der Abschnitt zur DNS-Rebinding-Prävention vermittelt ein zu optimistisches Bild.

---

## Zusammenfassung

| Schwere    | Anzahl |
|------------|--------|
| CRITICAL   | 2      |
| IMPORTANT  | 5      |
| MINOR      | 4      |

**Spec-Test-Failures bestätigt:**
- `test_ac8_max_sessions_one_rejects_second` → fehlendes `--max-sessions` CLI-Flag
- `test_ac9_oversized_body_rejected` → fehlende Größenprüfung ohne Content-Length + Connection-Close nach 413
- `test_ac11_session_id_continuity` → unbekannte Session-ID erstellt neue Session statt 404
