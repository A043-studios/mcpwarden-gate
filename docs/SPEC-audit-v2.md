# Spec: Audit-Schema v2

Ziel: Jedes Ereignis ist einer Session, einer Policy-Version und einer Position zuordenbar; Löschen, Ändern und Umordnen sind im Log selbst erkennbar. Alte (v1-)Logs bleiben les- und prüfbar.

## 1. Felder jeder Zeile (v2)
| Feld | Typ | Bedeutung |
|---|---|---|
| `v` | int | `2`. Fehlt das Feld, ist die Zeile v1. |
| `session_id` | str | 16 Hex-Zeichen, zufällig (`secrets.token_hex(8)`), pro `Audit`-Instanz |
| `seq` | int | beginnt bei 0, +1 je Zeile derselben Session, ohne Lücken |
| `ts`, `event`, übrige Felder | | unverändert wie v1 |
| `profile` | str | angewandtes Profil (leer, wenn unbekannt) |
| `identity` | str | immer `""` (Platzhalter bis HTTP/OAuth) |
| `prev_hash`, `hash` | str | Kette, siehe 2 |

## 2. Hash-Kette (identisch zu `evidence.py`)
- `body` = Zeile ohne die Felder `hash` und `prev_hash`.
- `hash = sha256(prev_hash + "\n" + canonical(body))`, `canonical` = `json.dumps(body, sort_keys=True, ensure_ascii=False)`.
- Erste Zeile einer Session: `prev_hash = "mcpgate-evidence-v1"` (Genesis aus `evidence.py`).
- Folge: `evidence.seal(bodies)["chain"]` ist gleich der Liste der `hash`-Werte. Das ist ein Pflichttest.

## 3. Sondereignisse
- `session_start` (immer `seq` 0): `policy_sha256` (SHA-256 der Bytes von `gateway.toml`), `lock_sha256` (SHA-256 der Lock-Datei oder `""`), `gateway_version`, `protocol_version`. Wird in `Gateway.start()` geschrieben, nicht im Konstruktor.
- `session_end` (letzte Zeile): `calls`, `blocked`, `approvals`, `labels` (sortierte Liste am Ende, z. B. `["D","U"]`). Wird beim Ende von `Gateway.serve()` geschrieben (auch bei Fehler, `finally`). Fehlt es, gilt die Session als „unterminated" (Warnung, kein Prüffehler).

## 4. Ablage
- `audit_log` zeigt auf eine **Datei** → Legacy-Modus: alle Zeilen in diese Datei, v2-Felder trotzdem vorhanden. Mehrere Sessions in einer Datei sind erlaubt; die Prüfung gruppiert nach `session_id`.
- `audit_log` zeigt auf ein **Verzeichnis** (existiert oder endet auf `/`) → `<dir>/<session_id>.jsonl` je Session, plus `<dir>/index.jsonl` mit je einer Zeile pro Session: `session_id`, `start_ts`, `profile`, `policy_sha256`.
- `Audit(None)` schreibt nichts, hält Ereignisse aber in `events` (Testmodus). Mit Pfad wird `events` **nicht** im Speicher gehalten (Parameter `keep_events: bool | None`, Standard: `True` genau dann, wenn `path is None`).
- Dateirechte: neue Logdateien `0600`.

## 5. Prüfung (`evidence.py`)
Neue Funktion `verify_log(records: list[dict]) -> dict` mit `{"ok": bool, "problems": [...], "warnings": [...], "sessions": n}`.
Pro Session (nach `session_id`; v1-Zeilen ohne `session_id` bilden eine Pseudo-Session `"v1"`, für die nur Warnung „no chain (v1)" kommt):
- `seq` lückenlos ab 0 → sonst Problem `seq_gap` (Index der Lücke angeben)
- jede `hash` stimmt nach 2 → sonst Problem `hash_mismatch` (Index)
- `prev_hash` jeder Zeile = `hash` der vorherigen → sonst Problem `chain_break`
- Zeilen in falscher Reihenfolge → `seq_gap` oder `chain_break`
- Fehlt `session_end` → Warnung `unterminated`
- Fehlt `session_start` an `seq` 0 → Problem `no_session_start`
Ein Löschen der **letzten** Zeilen (Abschneiden) ist durch die Kette allein nicht erkennbar; das ist eine dokumentierte Grenze (siehe D2: Verankerung), nur `unterminated` warnt.

## 6. CLI
- `mcpgate evidence` bekommt `--verify-log` (prüft das Log mit `verify_log`, Exit 0/1). Bestehendes Verhalten bleibt unverändert.
- `report()` zeigt zusätzlich Session-Anzahl und Policy-Hash(es), wenn vorhanden.

## 7. Abnahme
1. Alle 60 bestehenden Tests laufen (Änderungen daran nur, um `session_*`-Ereignisse in Mengenvergleichen auszufiltern; jede solche Änderung im Commit begründen).
2. Neue Tests: Felder vorhanden; `seq` lückenlos; Kette = `evidence.seal`; Löschen/Ändern/Umordnen/Einfügen in der Mitte wird erkannt; v1-Log wird gelesen; Verzeichnis-Modus erzeugt Datei je Session und Index; zwei `Audit`-Instanzen mit gleichem Verzeichnis zerstören sich nicht; `keep_events`; Argumente nie im Klartext; Rechte 0600.
3. Grenze dokumentiert: Abschneiden am Ende, Schreiber mit Zugriff auf die Datei können die Kette neu berechnen (ohne externen Anker, D2).
