# B1 Adversarial Review: HTTP-Upstream-Transport

**Reviewer:** Adversarial review (read-only)
**Branch:** `main` (B1 landed in `feat(B1): HTTP/SSE upstream transport`)
**Files reviewed:** `docs/SPEC-b1.md`, `src/mcpwarden_gate/http_upstream.py`,
`src/mcpwarden_gate/config.py`, `docs/b1-limits.md`

**Ergebnis: 0 CRITICAL · 2 IMPORTANT · 3 MINOR**

> **Stand main (02.12.2026):** Beide IMPORTANT-Befunde und MINOR-Befund 1 (SSE-Größe)
> in `http_upstream.py` behoben: `_MAX_RESPONSE = 10 MB`, `resp.read(_MAX_RESPONSE+1)`
> mit Größenprüfung, SSE-`data_lines`-Akkumulation abgesichert, `_session_id`-Zugriff
> unter `_lock` (double-checked locking in `_post`, Lock-Read in `_build_headers`).

---

## Positive findings

Bevor die Probleme: Mehrere Eigenschaften sind korrekt umgesetzt.

- **TLS verifiziert by default.** `_make_ssl_context(tls_verify=True)` ruft
  `ssl.create_default_context()` auf — volle Kette, Hostname und Ablauf. Kein
  `check_hostname=False`, kein `CERT_NONE` ohne explizites `http_tls_insecure = true`.
- **Redirect-Schutz ist korrekt.** Same-Origin-Prüfung vergleicht Schema, Host und
  normalisierten Port (Default HTTPS→443, HTTP→80). Ein `301 Location: https://evil.example`
  löst `redirect_blocked` aus, keine weitere Anfrage an den fremden Host.
- **Auth-Header nie geloggt.** Die `_headers`-Dict (inkl. substituierter Tokens) wird
  an den HTTP-Request übergeben, aber nie inspiziert, geloggt oder in Fehlermeldungen
  aufgenommen. Kommentar und Code stimmen überein.
- **Kein Proxy-Env-Var-Lesen.** `http.client` verbindet direkt; `http_proxy`,
  `HTTPS_PROXY` u. a. werden nicht gelesen. SSRF über Proxy-Manipulation ist nicht möglich.
- **Redirect-Schleife gebunden.** `redirect_count >= 5` → `redirect_loop`. Die
  Schranke ist klar und beendet die Schleife zuverlässig.
- **Secret-URI-Unterstützung.** `_secret.resolve_secret()` für Werte mit Secret-URI-
  Format; der substituierte Wert wird nie zurückgegeben, nur direkt in die Headers geschrieben.

---

## [IMPORTANT] Race condition auf `_session_id`-Initialisierung

**Reproduktion:**
Zwei gleichzeitige `request()`-Aufrufe auf derselben `HttpUpstream`-Instanz, bevor
die erste Antwort zurückgekehrt ist:

```python
t1 = Thread(target=lambda: ups.request("tools/list"))
t2 = Thread(target=lambda: ups.request("tools/call", {...}))
t1.start(); t2.start()
```

**Problem:**
`request()` hält `_lock` nur während der `_dead`-Prüfung (Zeile 292–294), nicht
während des eigentlichen HTTP-Calls. Danach rufen beide Threads `_post()` ohne Lock
auf. In `_post()` lesen beide `self._session_id is None` (wahr für den ersten Request),
senden beide ohne Session-ID, und erhalten beide eine neue `Mcp-Session-Id` aus dem
Server-Antwort-Header. Der zweite Thread überschreibt dann die Session-ID des ersten
(Zeilen 251–253):

```python
sid = resp.getheader("Mcp-Session-Id")
if sid and self._session_id is None:
    self._session_id = sid   # ungeschützt
```

Ergebnis: Der erste Thread hat eine Session-ID gesendet, die der Server nicht (mehr)
kennt — Folge-Requests des ersten Threads schlagen mit 404 fehl. Außerdem entstehen
zwei Server-Sessions statt einer.

**Einschränkung:** MCP-Clients sprechen sequentiell mit dem Gateway; in der Praxis
wird `request()` selten wirklich parallel aufgerufen. Das Risiko ist gering, aber
die Klasse trägt kein `# not thread-safe`-Hinweis und bricht die Erwartung eines
lock-geschützten `_lock`.

**Empfehlung:** `_session_id`-Zugriff unter `_lock` stellen, oder die
Session-ID-Initialisierung auf einen gesonderten `initialize()`-Aufruf beschränken,
der vor der ersten parallelen Nutzung abgeschlossen sein muss (wie es bereits
die Praxis ist — dann sollte die Einschränkung dokumentiert werden).

---

## [IMPORTANT] `resp.read()` ohne Byte-Limit — Memory Exhaustion durch böswilligen Server

**Reproduktion:**
Ein Remote-MCP-Server antwortet auf `tools/list` mit einem 500-MB-JSON-Body
(Content-Type: application/json, kein SSE). Das Gateway liest den Body komplett:

```python
data = resp.read()          # Zeile 267 — kein Limit
return json.loads(data)
```

**Problem:**
Für `application/json`-Antworten liest `resp.read()` den gesamten Body in Bytes.
Es gibt kein Byte-Limit. Ein kompromittierter oder böswilliger Upstream-Server
kann beliebig große Antworten senden und so den Gateway-Prozess durch Memory
Exhaustion zum Absturz bringen. `http_timeout` begrenzt die Zeit pro Socket-
Operation, nicht die kumulierte Datenmenge.

Für SSE-Antworten akkumuliert `_parse_sse_stream()` zusätzlich `data_lines` zwischen
Blank-Lines ohne Größenprüfung (vgl. MINOR-Befund unten).

**b1-limits.md** erwähnt dieses Risiko nicht.

**Empfehlung:** Für `resp.read()` ein Limit setzen (z. B. das bestehende `_MAX_BODY`
aus `http_server.py`, 1 MB für normale Responses, konfigurierbar):

```python
MAX_RESPONSE = 10 * 1_048_576   # 10 MB
data = resp.read(MAX_RESPONSE + 1)
if len(data) > MAX_RESPONSE:
    raise RpcError(-32001, "http_error: response too large")
```

Und `b1-limits.md` ergänzen.

---

## [MINOR] `_post_raw` Rückgabetyp-Annotation falsch

**Problem:**
`_post_raw` ist annotiert als `-> "http.client.HTTPResponse"` (Zeile 171), gibt aber
ein Tuple `(response, connection)` zurück (Zeile 179). Der Caller entpackt es korrekt
(`resp, conn_to_close = self._post_raw(...)`), aber die Annotation ist irreführend
und würde bei statischer Typprüfung Fehler erzeugen.

**Empfehlung:** Annotation korrigieren:
```python
def _post_raw(self, body_bytes, path, headers) -> "tuple[http.client.HTTPResponse, http.client.HTTPConnection]":
```

---

## [MINOR] SSE `data_lines` ohne Größengrenze

**Problem:**
`_parse_sse_stream()` akkumuliert Zeilen in `data_lines` zwischen SSE-Blank-Lines.
Ein Server, der vor der abschließenden Blank-Line viele `data:`-Zeilen sendet (z. B.
1 GB in kleinen Chunks), befüllt `data_lines` unbegrenzt im Speicher. Erst die
Blank-Line oder das EOF löst die Verarbeitung aus.

**Empfehlung:** Maximale kumulierte Länge von `data_lines` pro SSE-Event prüfen:
```python
if sum(len(l) for l in data_lines) > MAX_RESPONSE:
    raise RpcError(-32001, "SSE event too large")
```

---

## [MINOR] `close()` unterbricht laufende Requests nicht

**Problem:**
`close()` setzt `_dead`, aber nur unter `_lock` und nur für *neue* Requests
(Zeile 360–361). Ein laufender `_post()`-Call (im Blocking-Socket-Read) läuft bis
zum Socket-Timeout durch. Bei `http_timeout = 300` (Max-Wert) kann Shutdown bis
zu 5 Minuten dauern.

`b1-limits.md` dokumentiert den fehlenden Reconnect, aber nicht dieses Shutdown-
Verhalten.

**Empfehlung:** In `b1-limits.md` ergänzen. Alternativ bei `close()` die
Socket-Verbindung schließen, um `readline()` zu unterbrechen.

---

## Zusammenfassung

| Schwere   | Anzahl |
|-----------|--------|
| CRITICAL  | 0      |
| IMPORTANT | 2      |
| MINOR     | 3      |

Die kritischen Angriffsvektoren von B1 (SSRF via URL aus Policy, TLS-Stripping,
Redirect auf fremden Host, Token-Leakage ins Log, Proxy-Manipulation) sind korrekt
abgesichert. Die beiden IMPORTANT-Befunde betreffen ein Race-Condition-Risiko bei
konkurrenten Aufrufen und unbegrenzten Memory-Verbrauch durch böswillige Server —
beides Robustheitsthemen, keine direkten Bypass-Angriffe auf die Policy-Engine.
