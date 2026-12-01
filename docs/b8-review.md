# B8 Adversarial Review: Sampling/Roots unter Policy

**Reviewer:** Claude Sonnet 4.6 (automatisierter Review-Worker)
**Branch:** `b8-builder` (commit `1afc0f4`)
**Datum:** 2026-12-01
**Ergebnis:** 0 CRITICAL · 2 IMPORTANT · 2 MINOR

---

## [IMPORTANT] Race Condition auf `_next_id` zwischen `_ask_client` und `_forward_sampling_to_client`

**Reproduktion:**
1. Gateway läuft mit `allow_sampling = true` und `approval = "elicit"` (oder `"inbox"`).
2. Der Server sendet `sampling/createMessage` gleichzeitig, während der Hauptthread eine Elicitation-Anfrage an den Client schickt (z.B. beim Warten auf menschliche Freigabe eines Tool-Calls).
3. Beide Threads inkrementieren `self._next_id` und konstruieren `rid = f"gw-{self._next_id}"`.

**Problem:**
`_ask_client` (gateway.py:511–512) inkrementiert `self._next_id` ohne Lock:
```python
self._next_id += 1
rid = f"gw-{self._next_id}"
```
`_forward_sampling_to_client` (gateway.py:1162–1164) inkrementiert `self._next_id` unter `_server_pending_lock`:
```python
with self._server_pending_lock:
    self._next_id += 1
    rid = f"gw-{self._next_id}"
    self._server_pending[rid] = q
```
Das Python-Attribut-`+=` ist kein atomares Bytecode-Op (LOAD\_ATTR → BINARY\_OP → STORE\_ATTR), sodass der GIL zwischen LOAD und STORE wechseln kann. Bei gleichzeitiger Ausführung können beide Threads denselben `rid`-Wert erhalten.

Konsequenz: `_pump` (gateway.py:462–473) prüft zuerst `_server_pending`. Wenn `"gw-6"` dort eingetragen ist (Sampling), aber der Client gerade die Elicitations-Antwort `"gw-6"` schickt, wird die Antwort des Menschen in die Sampling-Queue geroutet statt in `_inbox`. Der `_ask_client`-Aufruf im Hauptthread läuft in einen Timeout. Die menschliche Genehmigung geht verloren — der Call wird fälschlicherweise abgelehnt oder hängt bis `approval_timeout`.

**Fix-Richtung:** `_next_id` immer unter `_server_pending_lock` inkrementieren — auch in `_ask_client`. Alternativ: separaten atomaren Zähler (z.B. `threading.Lock()` für alle ID-Vergaben).

---

## [IMPORTANT] `*` im Modell-Glob matcht keine Namen mit Schrägstrich (z.B. `claude/sonnet`)

**Reproduktion:**
```toml
sampling_allowed_models = ["*"]
```
Server sendet `sampling/createMessage` mit `modelPreferences.hints[0].name = "claude/sonnet"`.

**Problem:**
`_match_glob` (policy.py:19–29) implementiert `*` explizit als `[^/]*`:
```python
def part_to_regex(p: str) -> str:
    return re.escape(p).replace(r"\*", "[^/]*")
```
`"*"` matcht also keinen Schrägstrich. `"claude/sonnet"` wird von `"*"`, `"claude-*"` oder `"anthropic/*"` **nicht** gematcht, obwohl ein Operator `["*"]` als „alle Modelle erlaubt" lesen würde.

Konsequenz: Ein Operator schreibt `sampling_allowed_models = ["*"]` und erwartet, dass alle Modelle erlaubt sind. Modelle mit `/` im Namen werden still geblockt (`sampling_blocked` im Audit, kein Hinweis warum `"*"` nicht passte). Erst `"**"` würde vollständig matchen. Dies ist in keiner SPEC-Stelle oder `b8-limits.md` dokumentiert; das SPEC-Beispiel zeigt nur `["claude-*", "gpt-4*"]` (ohne `/`).

**Fix-Richtung:** Entweder `*` für Modell-Matching auf `.*` (alles) erweitern, oder in SPEC-b8.md und b8-limits.md explizit dokumentieren, dass `*` keinen Schrägstrich matcht und für Modelle mit Slash `**` erforderlich ist.

---

## [MINOR] Totes Code-Stück: EOF-Signal für `_server_pending`-Queues unerreichbar

**Reproduktion:**
Client trennt die Verbindung während ein Sampling-Request auf Antwort wartet.

**Problem:**
In `_pump` (gateway.py:461–473):
```python
if isinstance(msg, dict):       # msg wurde gerade als dict geprüft
    ...
    if q is not None:
        q.put(msg)
        # EOF is also signalled via _inbox so the serve loop can exit
        if msg is None:         # UNERREICHBAR: msg ist hier immer ein dict, nie None
            self._inbox.put(msg)
        continue
```
`msg` kann innerhalb von `if isinstance(msg, dict):` niemals `None` sein. Der Kommentar beschreibt eine beabsichtigte, aber nicht implementierte EOF-Signalisierung. Folge: Wenn der Client die Verbindung schließt, wartet eine laufende `_forward_sampling_to_client`-Queue nicht auf Fast-Fail, sondern auf `q.get(timeout=self.policy.approval_timeout)`. Die Sampling-Anfrage hängt bis zum Timeout statt sofort zu scheitern.

**Auswirkung:** Erhöhte Wartezeit (bis zu `approval_timeout` Sekunden), wenn der Client während Sampling die Verbindung trennt. Kein Sicherheitsproblem.

---

## [MINOR] `roots`-URIs werden nicht sanitiert vor dem Senden an den Server

**Reproduktion:**
```toml
roots = ["file:///workspace\x00injection", "file://\u202E/evil"]
```

**Problem:**
`_handle_server_roots_request` (gateway.py:1037–1044):
```python
return {"roots": [{"uri": r} for r in srv.roots]}
```
Die `roots`-Strings werden direkt aus der Config übernommen und ohne `_safe_str()` oder Validierung an den Server weitergegeben. Control-Zeichen, Null-Bytes oder Bidi-Override-Zeichen in konfigurierten Roots-URIs erreichen den Server unverändert.

**Einschränkung:** `roots` sind Operator-konfiguriert (nicht Server- oder Modell-kontrolliert), daher ist das Angriffsvektor gering. Eine einfache URI-Validierung beim Config-Load (z.B. `urlparse` + `_safe_str`) würde das Problem beseitigen.

---

## Positiv-Befunde (keine Findings)

- **Kein Nachrichteninhalt im Audit:** Step 4 in `_handle_server_sampling_request` hasht ausschließlich `maxTokens` und `messageCount` — kein Inhalt erreicht das Audit-Log. Die `removed`-Liste aus `clean()` in Step 3 wird korrekt verworfen (`_`). ✓
- **Sampling-Response mit unbekannter ID:** Wenn der Client eine Response mit einer dem Gateway unbekannten ID schickt, fällt sie durch zu `_inbox`, wo `_dispatch` sie als Late-Answer still verwirft (`"method" not in msg`). Kein Crash, kein Zustandsschaden. ✓
- **`sampling_max_tokens`-Capping:** Der gecappte Wert wird korrekt in `params["maxTokens"]` überschrieben und dann in `_forward_sampling_to_client(params)` tatsächlich so an den Client gesendet. ✓
- **`allow_roots=True`, `roots=[]`:** Gateway gibt `{"roots": []}` zurück — keine Fehlermeldung, korrektes Verhalten. ✓
- **Approvals-Inbox für Sampling:** `_inbox_approve_sampling` nutzt denselben `Inbox.submit()`/`poll()`/`finish()`-Mechanismus wie normale Tool-Approvals — gleiche CSRF/Origin-Absicherung. ✓
- **Alle 7 Audit-Ereignisse korrekt eingehängt:** `sampling_blocked`, `sampling_requested`, `approval_requested` (Inbox-Pfad), `sampling_denied`, `sampling_granted`, `roots_blocked`, `roots_served` — alle via `self._log()` → `self.audit.log()` in die Hash-Kette. ✓
- **`b8-limits.md`-Vollständigkeit:** Alle drei SPEC-Sicherheitsinvarianten (untrusted Sampling-Ergebnis, kein Schutz ohne Inbox, Modell-Auswahl beim Client) sind dokumentiert. Zusätzlich korrekt: HTTP-Upstreams, Blocking des Reader-Threads, keine dynamische Root-Erweiterung. ✓
- **Fail-closed für HTTP-Upstreams:** `_server_request_callback` wird nur gesetzt, wenn `hasattr(up, "_server_request_callback")` — `HttpUpstream` hat dieses Attribut nicht, daher bleibt B8 für HTTP-Upstreams inaktiv (wie in `b8-limits.md §4` dokumentiert). ✓
