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
- `session_end` (letzte Zeile): `calls`, `blocked`, `approvals`, `labels` (sortierte Liste am Ende, z. B. `["D","U"]`). Wird beim Ende von `Gateway.serve()` geschrieben (auch bei Fehler, `finally`). Fehlt es, gilt die Session als „unterminated" (Warnung, kein Prüffehler). Nach `session_end` schreibt das Gateway keine Zeile mehr (`serve()` und `handle()` verweigern die Weiterbenutzung). Ein Fehler beim Schreiben von `session_end` ersetzt nie die Ausnahme, die `serve()` beendet hat (Hinweis auf stderr); die Upstreams werden in jedem Fall geschlossen. `session_start` gilt erst als geschrieben, wenn `audit.log` zurückkehrt: schlägt es fehl, ist das Gateway nicht gestartet und es entsteht kein `session_end`.

## 4. Ablage
- `audit_log` zeigt auf eine **Datei** → Legacy-Modus: alle Zeilen in diese Datei, v2-Felder trotzdem vorhanden. Mehrere Sessions in einer Datei sind erlaubt; die Prüfung gruppiert nach `session_id`.
- `audit_log` zeigt auf ein **Verzeichnis** (existiert oder endet auf `/`) → `<dir>/<session_id>.jsonl` je Session, plus `<dir>/index.jsonl` mit je einer Zeile pro Session: `session_id`, `start_ts`, `profile`, `policy_sha256`.
- `Audit(None)` schreibt nichts, hält Ereignisse aber in `events` (Testmodus). Mit Pfad wird `events` **nicht** im Speicher gehalten (Parameter `keep_events: bool | None`, Standard: `True` genau dann, wenn `path is None`).
- Dateirechte: neue Logdateien `0600`, ein neu angelegtes Log-Verzeichnis `0700`. Logdateien werden mit `O_NOFOLLOW` geöffnet (ein Symlink als Logdatei oder `index.jsonl` wird nicht verfolgt).
- Schreibfehler: Eine halb geschriebene Zeile wird zurückgenommen (Datei auf die vorherige Größe gekürzt); gelingt das nicht, beginnt die nächste Zeile mit `\n`, sodass die Hälfte nie an eine gute Zeile klebt (sie wird als `unparsable_line` gemeldet). `seq` und Kettenstand rücken erst nach erfolgreichem Schreiben der Session-Zeile vor.
- Zeichenketten (rekursiv, auch Schlüssel) werden vor Hash und Schreiben mit `encode("utf-8", "backslashreplace")` bereinigt (ein einzelnes Surrogat `\ud800` wird zum Text `\ud800`); der Hash gilt über den bereinigten Body, `evidence.seal` über die Datei bleibt ausgerichtet.

## 5. Prüfung (`evidence.py`)
`verify_log(records: list[dict], directory: bool = False) -> dict` mit `{"ok": bool, "problems": [...], "warnings": [...], "sessions": n}`.

Zeilenarten: **v1** = Feld `v` fehlt; **v2** = `v` vorhanden. Eine v2-Zeile braucht eine gültige `session_id` (genau 16 Hex-Zeichen), sonst Problem `missing_session_id` (die Zeile gilt als nicht belegt). Es gibt keinen Schlüssel, der mit einer echten ID kollidieren kann: eine echte Session mit der ID `v1` ist eine ungültige ID, wird gemeldet und trotzdem wie jede Session geprüft.

v1-Zeilen bilden die Pseudo-Session (nur Warnung `no chain (v1)`), aber nur **vor** der ersten v2-Zeile. Eine v1-Zeile nach der ersten v2-Zeile (derselben Eingabe/Datei) ist Problem `v1_after_v2`. Im Verzeichnis-Modus (`directory=True`; die CLI setzt es, wenn `audit_log` ein Verzeichnis ist) ist jede v1-Zeile Problem `v1_in_directory`. Nicht-dict-Einträge: Problem `bad_record`.

Pro Session (nach `session_id`):
- `seq` lückenlos ab 0 → sonst Problem `seq_gap` (Index der Lücke angeben)
- jede `hash` stimmt nach 2 → sonst Problem `hash_mismatch` (Index)
- `prev_hash` jeder Zeile = `hash` der vorherigen → sonst Problem `chain_break`
- Zeilen in falscher Reihenfolge → `seq_gap` oder `chain_break`
- Fehlt `session_end` → Warnung `unterminated`
- Fehlt `session_start` an `seq` 0 → Problem `no_session_start`
- `session_start` an Position >0 oder mit `seq`>0 → Problem `dup_session_start`
- jede Zeile nach dem ersten `session_end` → Problem `after_session_end`; ein weiteres `session_end` zusätzlich `dup_session_end`
- keine Sessions in der Eingabe → Warnung `empty_log`

Sessions-Zählung: `sessions` in `verify_log` und die Zeile „N session(s)" im Bericht zählen gleich: jede gültige `session_id` plus eine für die Pseudo-Session, wenn es v1-Zeilen gibt. Ungültige IDs zählen nicht.

`decisions()`, `foreign_sends()` und `report()` übernehmen keine v1-Zeilen nach der ersten v2-Zeile und keine v2-Zeilen ohne gültige ID als Entscheidungen; der Bericht nennt ihre Zahl („N unverified row(s) ignored").

Ein Löschen der **letzten** Zeilen (Abschneiden) ist durch die Kette allein nicht erkennbar; ebenso das Abschneiden und anschließende Anhängen neuer Zeilen mit fortgesetzter Kette, solange kein `session_end` mehr folgt. Das ist eine dokumentierte Grenze (siehe D2: Verankerung und `docs/audit-v2-limits.md`), nur `unterminated` warnt.

## 6. CLI
- `mcpwarden-gate evidence` bekommt `--verify-log` (prüft das Log mit `verify_log`, Exit 0/1; kein Log: Meldung und Exit 2; `--strict`: auch Warnungen, z. B. `empty_log`, ergeben Exit 1). `--verify`, `--verify-log` und `--seal` sind getrennte Aktionen; zusammen angegeben ist das ein Fehler (Exit 2).
- `evidence --seal` verweigert mit Exit 1 (nichts geschrieben), wenn `load_log` unlesbare Zeilen meldet; `--force` versiegelt trotzdem und schreibt eine Warnung ins Output. Unlesbare Zeilen erzeugen immer eine Warnung auf stderr; der Bericht nennt „N unparsable lines".
- `report()` zeigt zusätzlich Session-Anzahl und Policy-Hash(es), wenn vorhanden.

## 7. Abnahme
1. Alle 60 bestehenden Tests laufen (Änderungen daran nur, um `session_*`-Ereignisse in Mengenvergleichen auszufiltern; jede solche Änderung im Commit begründen).
2. Neue Tests: Felder vorhanden; `seq` lückenlos; Kette = `evidence.seal`; Löschen/Ändern/Umordnen/Einfügen in der Mitte wird erkannt; v1-Log wird gelesen; Verzeichnis-Modus erzeugt Datei je Session und Index; zwei `Audit`-Instanzen mit gleichem Verzeichnis zerstören sich nicht; `keep_events`; Argumente nie im Klartext; Rechte 0600.
3. Grenze dokumentiert: Abschneiden am Ende, Schreiber mit Zugriff auf die Datei können die Kette neu berechnen (ohne externen Anker, D2).

## Entscheidungen (Builder, Lücken der Spec; engste Lesart)
1. **Zähler in `session_end`**: `calls` = `Session.calls` (an den Upstream weitergereichte Aufrufe, wie der Circuit Breaker zählt; geblockte und unbekannte Aufrufe zählen nicht); `blocked` = Anzahl `call_blocked`; `approvals` = Anzahl `approval_requested` (an einen Menschen gerichtete Anfragen; `stamp`-Modus zählt nicht, Ausgang der Anfrage ist egal). `labels` = sortierte Session-Labels am Ende.
2. **`session_end` nur nach `session_start`, danach nichts mehr**: Wurde `start()` nie aufgerufen (Client sendet nur `ping` oder nichts) oder schlug das Schreiben von `session_start` fehl, schreibt `serve()` weder Start noch Ende. Nach einem beendeten `serve()` ist die Gateway-Instanz verbraucht: ein zweites `serve()` löst `RuntimeError` aus, `handle()` einen `RpcError`, und kein `audit.log`-Aufruf des Gateways schreibt mehr (die Prüfung meldet solche Zeilen sonst als `after_session_end`).
3. **`session_start.protocol_version`** = die ausgehandelte Version (`initialize`), `2026-07-28` bei zustandslosem Pfad (`server/discover` oder `_meta`), sonst `2025-11-25`.
4. **`policy_sha256`** = Hash der Bytes der Policy-Datei, wie sie beim Laden gelesen wurden (`Policy.source_sha256`; leer bei einer nicht aus Datei geladenen `Policy`). **`lock_sha256`** = Hash der Lock-Datei beim Konstruieren des `Gateway`, `""` wenn sie fehlt.
5. **Verzeichnis-Modus**: Verzeichnis ist, was beim Konstruieren schon eines ist, oder ein String mit `/` am Ende, oder (aus der Konfiguration) ein `audit_log`-Wert mit `/` am Ende (`Policy.audit_log_dir`, `Audit.for_policy`). Ein noch nicht existierender `Path` ohne Schrägstrich ist eine Datei. Das Verzeichnis wird beim ersten Schreiben angelegt (Standardrechte); Logdateien und `index.jsonl` sind `0600` (nur neue Dateien; bestehende werden nicht umgestellt).
6. **Index**: eine Zeile beim Schreiben der ersten Zeile (`seq` 0) der Session, also normalerweise zusammen mit `session_start`; `policy_sha256` ist `""`, wenn die erste Zeile kein `session_start` ist. `index.jsonl` wird von `load_log` nicht als Log gelesen.
7. **Rahmenfelder sind nicht überschreibbar**: Übergibt ein Aufrufer `v`, `session_id`, `seq`, `ts`, `profile`, `identity`, `hash` oder `prev_hash` als Feld, wird es verworfen.
8. **Schreibfehler**: `seq` und Kettenstand rücken erst nach erfolgreichem Schreiben der Session-Zeile vor (ein Fehler erzeugt keine Lücke und nie ein doppeltes `seq`); eine halbe Zeile wird zurückgerollt oder die nächste Zeile beginnt mit `\n` (siehe 4); die Ausnahme wird weitergereicht, wie in v1. Im Verzeichnis-Modus wird `index.jsonl` nach der Session-Zeile geschrieben und ist nicht fatal: ein Fehler dort erzeugt eine Warnung auf stderr (einmal), der Eintrag wird beim nächsten Schreiben erneut versucht.
9. **`verify_log`**: Problem- und Warnmeldungen sind Strings, die mit dem Code beginnen (`seq_gap: session <id> index <i> ...`). Der Index ist die 0-basierte Position der Zeile innerhalb ihrer Session in Eingabereihenfolge (bei `bad_record`, `missing_session_id`, `v1_after_v2`, `v1_in_directory`: die Position in der Eingabe). `hash` wird mit dem in der Zeile genannten `prev_hash` nachgerechnet, `chain_break` prüft separat, dass dieser dem Vorgänger (bzw. Genesis) entspricht; eine geänderte Zeile meldet daher nur `hash_mismatch`, eine gelöschte Zeile in der Mitte `seq_gap` und `chain_break`. `sessions` zählt die Pseudo-Session der v1-Zeilen mit (genau eine, ohne Schlüssel, der mit einer ID kollidieren kann); der Bericht zählt genauso. `unterminated` gilt, wenn keine Zeile `session_end` ist.
10. **CLI**: `evidence --verify-log` liest Datei oder Verzeichnis (`evidence.load_log`); nicht lesbare Zeilen (auch ungültiges UTF-8) zählen als Problem `unparsable_line`. `load_log` zerlegt nur an `\n` (nicht `str.splitlines()`), damit U+2028/U+2029/U+0085 in einem Feld die Zeile nicht zerreißen; im Verzeichnis-Modus gilt die Reihenfolge der `index.jsonl` (`start_ts`, bei Gleichheit die Reihenfolge der Indexzeilen, dann Dateiname), Dateien ohne Indexzeile folgen nach Dateiname, damit das Kettenpräfix eines früheren Siegels in einem späteren erhalten bleibt. Ohne vorhandenes Log: Meldung; Exit 2 bei `--verify-log`, sonst Exit 0 (wie bisher). `evidence --seal` und der Bericht lesen ebenfalls Verzeichnisse.
11. **`keep_events`**: Wer die Ereignisse eines Pfad-Audits im Speicher braucht (Demo-Harness), setzt `keep_events=True`; `demo/harness.py` wurde entsprechend angepasst.
12. **Bestehende Tests** blieben unverändert grün; ein Ausfiltern von `session_*` war nicht nötig (sie prüfen Teilmengen oder rufen `start()` nicht auf).
13. **Gründe ohne Argumenttext (P1)**: `reason` enthält keine Argumentwerte: unlesbare Empfänger nur als Anzahl und Kurz-Hash, unbekannte Argumentnamen nur, wenn sie einfache Bezeichner sind (sonst Anzahl und Kurz-Hash), Upstream-Fehler als festes Kürzel plus Fehlerklasse, `call_unknown.tool` höchstens 120 Zeichen mit `tool_sha256` des Originals.
14. **Export (P4)**: `policy_to_toml` behält die Elternverzeichnisse von `audit_log` (relativer Pfad bleibt erhalten; ein absoluter Pfad unterhalb des Ausgabeverzeichnisses wird relativ geschrieben, sonst bleibt er absolut).

## Offen für HTTP/Mehrfach-Sessions
Bewusst nicht umgesetzt (Befund S3 des Reviews). Festgelegt ist: **eine Audit-Instanz = ein Prozess = eine Session**. Offen bleibt, bis es HTTP oder mehrere Sessions je Prozess gibt:
- eine Audit-Instanz je Session (nicht je Prozess) und das Profil je Audit-Instanz statt eines von `Gateway` überschriebenen Feldes (zwei Gateways mit derselben `Audit` überschreiben sonst ihr Profil);
- Fork-Sicherheit: ein `fork()` nach dem Anlegen der `Audit` teilt `session_id`, `seq` und Kettenstand mit dem Kind und erzeugt doppelte `seq`; ein Kind braucht eine neue Instanz;
- Sperren über Prozesse hinweg für mehrere Schreiber auf dieselbe Datei.
