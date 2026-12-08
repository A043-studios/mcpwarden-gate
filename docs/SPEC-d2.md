# SPEC-d2: Externe Verankerung des Audit-Logs

**Status:** Implementiert
**Phase:** D2
**Abhängigkeit:** Audit-Log mit Hash-Kette (SPEC-audit-v2.md)

---

## Ziel

Das Audit-Log führt eine interne Hash-Kette: jede Zeile bindet die vorherige ein, so
dass Löschen, Ändern oder Umordnen sichtbar wird. D2 fügt *externe Verankerung* hinzu:
periodisch wird der aktuelle Kettenkopf (der Hash der letzten Zeile) an einen externen
unveränderlichen Dienst geschickt. Damit entsteht ein unabhängiger Beweis, der Log-Manipulationen
*nach der Verankerung* aufdeckt: der gespeicherte Ankerwert stimmt dann nicht mehr mit
dem neu berechneten Kettenkopf überein.

---

## Kern-Anforderungen

### Tamper-Evidence

Nach einer Verankerung kann jede Manipulation des lokalen Audit-Logs nachgewiesen werden:
`mcpwarden-gate anchor --verify-log` berechnet den aktuellen Kettenkopf neu und vergleicht
ihn mit dem zuletzt geschriebenen Ankerwert. Eine Abweichung zeigt eine Manipulation.

### Datenschutz

Es werden nur Hashwerte nach außen geschickt, niemals Audit-Inhalte (Argumente, Werkzeugnamen,
Sitzungs-IDs). Konkret:

```json
{"ts": "2026-11-15T10:00:00Z", "head_hash": "sha256hex", "entry_count": 42, "backend": "file"}
```

### Fail-open

Wenn das Anchoring scheitert (Dienst nicht erreichbar, Schreibfehler), läuft das Gateway
weiter. Der Fehler wird ins lokale Audit-Log als `anchor_failed`-Ereignis geschrieben.
Das Anchoring stoppt das Gateway nie.

---

## Backends

### Backend 1: Filesystem-Anchor (`backend = "file"`)

Immer verfügbar, kein externes Service nötig.

**Verhalten:**
- Schreibt den aktuellen Kettenkopf-Hash periodisch in eine separate JSON-Datei.
- Dateiname: `anchor-YYYY-MM-DD.json` im `anchor_dir` (Default: `state_dir`).
- Format der Datei:
  ```json
  {"ts": "2026-11-15T10:00:00Z", "head_hash": "<sha256hex>", "entry_count": 42, "backend": "file"}
  ```
- Rotiert täglich: pro Tag eine Datei, neue Verankerung überschreibt die Tagesdatei.
- Atomar: Schreiben über eine temporäre Datei + `os.replace`.

**Prüfung:**
```
mcpwarden-gate anchor --verify-log
```
Liest die neueste Ankerdatei, berechnet den Kettenkopf des Audit-Logs neu und meldet
ob beide übereinstimmen.

### Backend 2: HTTP-Webhook (`backend = "webhook"`)

Optional, konfigurierbar über `anchor_webhook_url`.

**Verhalten:**
- POSTet den Hashwert an eine konfigurierte URL.
- Payload:
  ```json
  {
    "ts": "...",
    "head_hash": "...",
    "entry_count": 42,
    "gateway_id": "<sha256[:12] des Policy-Hashs>"
  }
  ```
- TLS-verifiziert (kein `verify=False`), kein Follow-Redirect, 10 s Timeout.
- Nur stdlib: `urllib.request` (kein `requests`).
- Bei HTTP-Fehler oder Netzwerkfehler: schreibt `anchor_failed`-Ereignis ins Audit-Log,
  kein Neuversuch.
- Bei Erfolg: schreibt `anchor_sent`-Ereignis mit `backend` und `response_hash`
  (SHA-256 der Response-Body, 16 Hex-Zeichen).

---

## Neuer Befehl: `mcpwarden-gate anchor`

```
mcpwarden-gate anchor [--policy PATH] [--verify-log] [--once]
```

| Flag       | Bedeutung |
|------------|-----------|
| `--verify-log` | Prüft ob die neueste Ankerdatei mit dem aktuellen Audit-Log übereinstimmt (exit 0 = OK, 1 = Abweichung, 2 = kein Log/keine Ankerdatei) |
| `--once`   | Einmalig verankern, dann beenden (für Cron/systemd) |
| *(kein Flag)* | Dauerloop: verankert alle `anchor_interval_seconds` Sekunden |

---

## Konfiguration in `[gateway]`

```toml
anchor_interval_seconds = 3600      # Wie oft verankern (Default: 3600 = 1 Stunde)
anchor_backend = "file"             # "file" | "webhook"
anchor_webhook_url = "https://..."  # Nur bei backend=webhook
anchor_dir = ""                     # Wo Ankerdateien landen (Default: state_dir oder policy_dir)
```

**Validierung:**
- `anchor_interval_seconds`: positive ganze Zahl.
- `anchor_backend`: genau `"file"` oder `"webhook"`.
- `anchor_webhook_url`: wenn `backend=webhook`, muss mit `https://` beginnen (kein HTTP).
- `anchor_dir`: Pfad (relativ zu Policy-Datei) oder leer (Default).

---

## Audit-Ereignisse

| Ereignis | Felder | Bedeutung |
|----------|--------|-----------|
| `anchor_sent` | `backend`, `head_hash`, `entry_count`, `response_hash` | Verankerung erfolgreich |
| `anchor_failed` | `backend`, `reason` | Verankerung fehlgeschlagen (Dienst nicht erreichbar etc.) |

Diese Ereignisse sind selbst Teil der Hash-Kette.

---

## Implementierungsdetails

### Kettenkopf-Berechnung

Der Kettenkopf ist der `hash`-Wert der letzten Zeile des Audit-Logs. Er wird aus dem
Log neu berechnet (nicht aus einer gecachten Variable), so dass die Prüfung unabhängig
vom laufenden Prozess ist.

### Atomares Schreiben der Ankerdatei

```python
fd, tmp = tempfile.mkstemp(prefix=".anchor-", dir=anchor_dir)
os.write(fd, data)
os.close(fd)
os.replace(tmp, final_path)
```

### Webhook-Request (stdlib only)

```python
import urllib.request, urllib.error, ssl

ctx = ssl.create_default_context()
req = urllib.request.Request(url, data=payload, method="POST",
                              headers={"Content-Type": "application/json"})
with urllib.request.urlopen(req, context=ctx, timeout=10) as resp:
    body = resp.read(4096)
```

Redirects werden nicht gefolgt (`redirect_handler` entfernt).

---

## Abnahme-Kriterien

1. `pytest -q --tb=no` grün (alle bestehenden Tests + neue D2-Tests).
2. `anchor --once` mit `backend=file`: schreibt `anchor-YYYY-MM-DD.json`.
3. `anchor --verify-log` mit intakter Kette: exit 0.
4. `anchor --verify-log` nach manuellem Editieren des Logs: exit 1.
5. Webhook-Fehler: Gateway läuft weiter, `anchor_failed` im Log.
