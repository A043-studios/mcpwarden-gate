# D2 Adversarial Review: Externe Verankerung des Audit-Logs

**Reviewer:** automatisierter Adversarial-Review (Claude)
**Branch:** `d2-builder` (review-d2)
**Datum:** 2026-12-01
**Ergebnis:** 2 CRITICAL · 3 IMPORTANT · 4 MINOR

---

## [CRITICAL] verify_anchor erkennt Zeilenlöschung in der Mitte nicht

**Reproduktion:**
```python
# 1. Audit-Log mit 10 Einträgen erzeugen, verankern
anchor_once(policy)
# 2. Zeilen 3–7 aus der JSONL-Datei löschen, Zeile 1, 2, 8, 9, 10 beibehalten
#    (letzte Zeile bleibt physisch unverändert)
# 3. verify_anchor aufrufen → erwartet: Fail; tatsächlich: Pass (wahrscheinlich)
ok, msg = verify_anchor(policy)
```

**Problem:** `_head_hash_and_count` liest den gespeicherten `hash`-Wert aus dem letzten Record
(`records[-1].get("hash", "")`), anstatt ihn neu zu berechnen. Wenn ein Angreifer Zeilen aus
der Mitte des Logs löscht, aber die letzte Zeile physisch unverändert lässt, bleibt das
`hash`-Feld der letzten Zeile identisch mit dem verankerten Wert — `verify_anchor` gibt `True`
zurück, obwohl das Log manipuliert wurde.

Das tatsächliche Ergebnis hängt vom Verhalten von `_load_log` ab: Wenn `_load_log` die
Hash-Kette validiert und Records nach dem ersten Kettenbruch ausschließt, würde
`records[-1]` auf den letzten validen Record *vor* dem Bruch zeigen, und das Hash würde
abweichen — Tamper erkannt. Wenn `_load_log` jedoch alle physisch vorhandenen Records
zurückgibt, greift der Angriff.

Die Funktion `_head_hash_and_count` dokumentiert: *"return the hash of the last row"* — es
ist kein Recompute, nur ein Read. Die SPEC verspricht in §Tamper-Evidence: *"Löschen, Ändern
oder Umordnen sichtbar wird"* — das ist für das Mittenlöschen nicht garantiert durch den Code.

Damit zusammenhängend fehlt in `d2-limits.md` ein Abschnitt, der klarstellt, dass
`verify_anchor` nur den gespeicherten Kettenkopf liest (und nicht die gesamte Kette intern
verifiziert), sofern `_load_log` keine eigenständige Kettenvalidierung durchführt.

**Was fehlt:** Test für `verify_anchor` nach Löschen von Mittelzeilen unter Beibehalt der
letzten Zeile; alternativ explizite Aussage in `d2-limits.md`.

---

## [CRITICAL] SSL-Kontext `ctx` wird nie an den Opener übergeben (toter Code)

**Reproduktion:** `anchor.py:191–199`
```python
ctx = ssl.create_default_context()           # erstellt, aber ...
opener = urllib.request.build_opener(_NoRedirectHandler())
req = urllib.request.Request(...)
with opener.open(req, timeout=10) as resp:   # ... ctx wird hier NICHT genutzt
```

**Problem:** `opener.open()` akzeptiert keinen `context`-Parameter. `context` ist nur ein
Argument von `urllib.request.urlopen()`. Der explizit aufgebaute `ctx` ist ein toter
Variable — das Webhook-Backend führt HTTPS-Requests mit dem Kontext des Standard-
`HTTPSHandler` durch, nicht mit dem hier konfigurierten Kontext.

Sicherheitstechnisch ist das aktuell nicht fatal, weil Pythons Standard-`HTTPSHandler`
System-CA-Zertifikate verifiziert (kein `verify=False`). Das ist korrekt. Aber:

1. **Irreführend:** Der Code suggeriert explizite TLS-Härtung, die nicht stattfindet.
   Jemand, der ein Client-Zertifikat pinnen oder die CA einschränken will, würde hier
   ansetzen und bemerken, dass es wirkungslos ist.
2. **Fehlendes Testversagen:** Wäre `ctx` für einen verschärften Trust-Store gedacht
   (z. B. gesperrte Root-CAs), würde kein Test das fehlende Binding aufdecken.
3. **SPEC §Webhook-Request:** Zeigt `urlopen(req, context=ctx, timeout=10)` — die
   Implementierung weicht davon ab.

Das ist CRITICAL, weil die dokumentierte und im Code-Kommentar implizierte
TLS-Absicherung nicht im Code umgesetzt ist. Der SPEC-Pseudocode nutzt `urlopen` mit
`context=ctx`; der echte Code nutzt `opener.open` ohne `context`.

---

## [IMPORTANT] SSRF: Kein Private-IP-Check für `anchor_webhook_url`

**Reproduktion:**
```toml
[gateway]
anchor_backend = "webhook"
anchor_webhook_url = "https://169.254.169.254/latest/meta-data/"
# oder: https://10.0.0.1/admin , https://192.168.1.1/api
```

**Problem:** Server-URLs werden in `config.py` gegen private IP-Bereiche geprüft
(`_is_private_host`) und RFC-1918-Adressen werden ohne explizites `http_private_allow`
abgelehnt. Für `anchor_webhook_url` existiert kein analoger Check — weder in
`config.py` (Zeile 336–341) noch zur Laufzeit in `_anchor_webhook` (Zeile 176–182).
Einzige Prüfung: `startswith("https://")`.

Ein Angreifer mit Policy-Schreibzugriff (oder ein unbedachter Admin) kann die
Anchoring-Funktion als SSRF-Vektor missbrauchen: Der Hash-Payload wird als POST an eine
interne Adresse gesendet. Die Auswirkung ist begrenzt (fixer JSON-Body ohne sensible
Inhalte), aber die Asymmetrie zur bewusst eingebauten Server-URL-Härtung ist ein
Designfehler, der in `d2-limits.md` nicht dokumentiert ist.

---

## [IMPORTANT] CLI-Flag-Diskrepanz: SPEC `--verify`, Code `--verify-log`

**Reproduktion:**
```
# SPEC-d2.md § "Neuer Befehl":
mcpwarden-gate anchor [--policy PATH] [--verify] [--once]

# Tatsächliche Argparse-Definition (__main__.py:1317):
p.add_argument("--verify-log", action="store_true", ...)

# Dispatch (__main__.py:1444):
anchor_cmd(policy, verify=a.verify_log, once=a.once)
```

**Problem:** Die SPEC definiert `--verify` als Flag für das Anchoring-Subcommand.
Implementiert ist `--verify-log`. Das Flag `--verify` existiert im CLI, ist aber für das
`evidence`-Subcommand reserviert und erwartet einen Dateinamen als String-Argument.

Folgen:
- Ein Nutzer der SPEC würde `anchor --verify` aufrufen und entweder einen Parsing-Fehler
  erhalten oder `--verify` wird als Pfad-Argument für `evidence` interpretiert.
- Die Tests (z. B. `test_anchor_verify_ok`) benutzen `--verify-log`, sind also konsistent
  mit der Implementierung — die Diskrepanz liegt zwischen Doku und Code.

---

## [IMPORTANT] `anchor_once` nicht vollständig exception-safe (file-Backend-Pfad)

**Reproduktion:** Fehlerfall in `_anchor_dir`, der nicht durch den äußeren try/except
in `anchor_once` abgedeckt wird:

```python
def anchor_once(policy, audit=None):
    ...
    try:
        head_hash, entry_count = _head_hash_and_count(policy.audit_log)
    except Exception as exc:
        ...
        return False
    # Kein try/except um den Rest des file-Backends:
    if backend == "file":
        path = _anchor_file(policy, audit, head_hash, entry_count)
```

`_anchor_file` ruft `_anchor_dir(policy)` auf, bevor `_write_anchor_file` erreicht wird.
`_anchor_dir` kann werfen (z. B. `AttributeError` wenn `policy.policy_dir` nicht
existiert, oder OS-Fehler aus `resolved_state_dir()`). `_anchor_file` fängt nur
`OSError` — andere Exceptions propagieren unkontrolliert aus `anchor_once`, obwohl
die Funktion als fail-open dokumentiert ist ("never raises").

Das `anchor_failed`-Ereignis wird in diesem Fall ebenfalls nicht geschrieben.

---

## [MINOR] CWD-Fallback in `_anchor_dir` ist riskant

**Reproduktion:** `anchor.py:84`
```python
return Path(".").resolve()
```

**Problem:** Wenn weder `anchor_dir` konfiguriert ist, noch `resolved_state_dir()`
funktioniert, noch `policy_dir` gesetzt ist, landen Ankerdateien im aktuellen
Arbeitsverzeichnis des Prozesses. Dieses ist kontextabhängig und kann bei
systemd-Units, Cron-Jobs oder containerisierten Deployments unerwartet sein.
Der Fallback ist nicht in `d2-limits.md` dokumentiert.

---

## [MINOR] Leeres Log erzeugt kein `anchor_failed`-Audit-Ereignis

**Reproduktion:** `anchor.py:248–251`
```python
if not head_hash:
    print("[mcpwarden-gate] anchor: audit log is empty, nothing to anchor",
          file=sys.stderr)
    return False
```

**Problem:** Der Fail-open-Pfad bei leerem Log schreibt nur auf stderr, kein
`anchor_failed`-Ereignis ins Audit-Log. Alle anderen Fehlerpfade nutzen `_log_failed`.
Für ein Monitoring-System, das nur Audit-Ereignisse auswertet, ist der Leerlog-Fall
damit unsichtbar.

---

## [MINOR] Testlücken

Die Testdatei deckt das Happy-Path-Szenario und die dokumentierten Fehlerfälle gut ab.
Folgende Fälle fehlen:

1. **Mittelzeilen-Tamper:** `verify_anchor` nach physischem Löschen von Mittelzeilen
   unter Beibehalt der letzten Zeile (siehe CRITICAL #1).
2. **SSL-Kontext:** Test, der sicherstellt, dass der Kontext aus `create_default_context`
   tatsächlich auf die HTTPS-Verbindung wirkt (würde den toten Code in #CRITICAL aufdecken).
3. **Private-IP-Block im Webhook:** Analog zur Server-URL-Prüfung; keine Tests, ob z. B.
   `https://169.254.169.254/x` abgelehnt wird.
4. **`anchor_dir`-Fallback-Kette:** Test für `resolved_state_dir()` → Exception →
   `policy_dir`-Fallback → CWD-Fallback, um die Prio-Reihenfolge zu sichern.
5. **`anchor_loop`:** Kein Test für das Loop-Verhalten oder die korrekte
   Intervallanpassung (`max(1, int(interval))`).

---

## Grenzen-Ehrlichkeit: `d2-limits.md`

`d2-limits.md` ist inhaltlich solide. Folgende Punkte fehlen oder sind unvollständig:

| Fehlendes Thema | Einschätzung |
|---|---|
| `verify_anchor` liest gespeicherten Hash, berechnet nicht neu — Mittelzeilen-Tamper bei bestimmten `_load_log`-Implementierungen nicht erkannt | Sollte dokumentiert werden |
| Kein Private-IP-Check für `anchor_webhook_url` (SSRF-Asymmetrie zu Server-URLs) | Sollte dokumentiert werden |
| CWD-Fallback wenn `state_dir` und `policy_dir` fehlen | Sollte im Deployment-Hinweis erwähnt werden |
| `--verify-log` statt `--verify` (Nutzungsfehler möglich) | Kann im User-Guide korrigiert werden |

---

## Zusammenfassung

| Schwere | Anzahl | Themen |
|---|---|---|
| CRITICAL | 2 | verify_anchor Mittelzeilen-Lücke; SSL-Kontext toter Code |
| IMPORTANT | 3 | SSRF webhook-URL; CLI-Flag-Mismatch; exception-safety |
| MINOR | 4 | CWD-Fallback; leeres-Log-Event; Testlücken |
