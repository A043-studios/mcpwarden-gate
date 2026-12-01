# B10 Adversarial Review: Client-Hooks

**Reviewer:** adversarial-review-worker
**Branch:** b10-builder
**Datum:** 2026-12-01
**Ergebnis:** 2 CRITICAL · 2 IMPORTANT · 2 MINOR

---

## [CRITICAL] `policy.hook_policy` existiert nicht — Hook schlägt unkontrolliert fehl

**Reproduktion:**
```bash
mcpwarden-gate hook --policy gateway.toml
# → AttributeError: 'Policy' object has no attribute 'hook_policy'
```

**Problem:**
`hook.py:154` greift auf `policy.hook_policy` zu — aber das Feld ist weder im `Policy`-Dataclass definiert noch wird `[[hook_policy]]` in `Policy.from_bytes()` geparst (keine Zeile in `config.py` enthält "hook_policy" oder "HookRule"). Das verursacht einen unkontrollierten `AttributeError` *nach* dem `try/except`-Block für das Policy-Laden (Zeilen 145–151), d.h. der Fehler ist nicht abgefangen.

Python verlässt den Prozess mit Exit-Code 1, nichts wird auf stdout geschrieben. Claude Code sieht leere stdout + Exit-Code 1. Die Fail-Closed-Garantie (Ziel: immer ein `{"decision":"block"}`) ist damit verletzt — das Verhalten bei leerer stdout liegt vollständig bei Claude Code.

**Betroffene Zeilen:** `hook.py:154`, `config.py` (gesamtes Dataclass `Policy`, `from_bytes`)

---

## [CRITICAL] `hook`-Subcommand fehlt in `main()`

**Reproduktion:**
```bash
mcpwarden-gate hook --policy gateway.toml
# argparse: argument command: invalid choice: 'hook'
```

**Problem:**
`__main__.py:1274–1276` listet die argparse-Choices als:
```python
choices=["run", "review", "lock", "probe", "approve",
         "derive", "test", "export", "evidence", "report", "scan", "diff", "explain",
         "init", "add", "update"]
```
"hook" fehlt. Der Befehl ist nie erreichbar — argparse bricht sofort mit einem Fehler ab, bevor `hook.run()` aufgerufen werden kann. Der `--print-config`-Pfad ist ebenso unzugänglich. `hook.py` existiert als toter Code.

**Betroffene Zeilen:** `__main__.py:1274–1276`

---

## [IMPORTANT] `docs/b10-limits.md` existiert nicht

**Reproduktion:**
```bash
ls docs/b10-limits.md
# No such file or directory
```

**Problem:**
Die SPEC (`SPEC-b10.md`) referenziert ein Limits-Dokument, das analog zu `b1-limits.md`, `b4-limits.md` etc. existieren sollte. Es fehlt. Folgende bekannte Grenzen des Hooks sind damit nicht dokumentiert:

- Kein Schutz, wenn der Hook nicht in `~/.claude/settings.json` registriert ist (Claude Code läuft ohne jede Policy)
- Stdin-Timeout: Claude Code wartet bis zu 60 Sekunden; der Hook selbst hat keinen eigenen Timeout auf stdin, was bei blockierendem stdin (z.B. einem FIFO) zum Hängen führen kann
- Der Hook schützt nur `PreToolUse`; Aktionen außerhalb von Tool-Calls (z.B. direkte Dateioperationen durch Claude-interne Mechanismen) werden nicht erfasst
- Keine Prüfung der Authentizität der stdin-Payload: ein Prozess, der dieselbe stdin vor Claude schreibt, kann beliebige `tool_name`/`session_id` einspeisen

**Betroffene Datei:** `docs/b10-limits.md` (nicht vorhanden)

---

## [IMPORTANT] Audit-Log schreibt extrahierte Hostnamen aus `tool_input`-Werten

**Reproduktion:**
```
Bash-Aufruf mit tool_input = {"command": "curl https://internal.corp/secret"}
→ audit-Zeile enthält: "destinations": ["internal.corp"]
```

**Problem:**
`hook.py:84` ruft `audit.log(..., args=tool_input)` auf. `Audit.log()` (`audit.py:187`) extrahiert via `destinations(args)` Hostnamen und E-Mail-Domains aus den *Werten* der Argumente und schreibt sie als Feld `destinations` in den Audit-Record.

Das widerspricht der SPEC-Aussage: *"Argument values are never written to the log."*

Für MCP-Server-Calls ist dieses Verhalten gewollt (Egress-Tracking). Für den Hook auf Built-in-Tools (Bash, Read, Write …) bedeutet es: der vollständige Ziel-Hostname aus einem Bash-Befehl oder einer URL in `Write.path` erscheint im Audit-Log — was je nach Bedrohungsmodell eine Informationspreisgabe darstellt (z.B. interne Hostname-Struktur in einem freigegebenen Log).

**Betroffene Zeilen:** `hook.py:83–84`, `audit.py:187`, `sanitize.py:291–304`

---

## [MINOR] `--print-config` quotiert Policy-Pfad mit Leerzeichen nicht

**Reproduktion:**
```bash
mcpwarden-gate hook --policy "/path/with spaces/gateway.toml" --print-config
# Ausgabe: "command": "mcpwarden-gate hook --policy /path/with spaces/gateway.toml"
```

**Problem:**
`hook.py:92–96` interpoliert den aufgelösten Pfad direkt in den Command-String:
```python
snippet = {
    "hooks": {
        "PreToolUse": [{"command": f"mcpwarden-gate hook --policy {abs_path}"}]
    }
}
```
Claude Code übergibt den `command`-String an eine Shell. Pfade mit Leerzeichen werden nicht gequotet und führen zu Parsing-Fehlern. Korrekt wäre `shlex.quote(abs_path)`.

**Betroffene Zeilen:** `hook.py:94`

---

## [MINOR] Non-ASCII `tool_name` übersteht Längencheck, wird zu leerem String sanitiert → "allow"

**Reproduktion:**
```python
# tool_name_raw = "é" (1 Zeichen, besteht len-Check)
# _safe_tool_name("é") → "" (kein ASCII-Printable)
# _find_rule(policy.hook_policy, "") → None → action = "allow"
```

**Problem:**
`hook.py:133` prüft die Länge von `tool_name_raw` *vor* der Sanitisierung. `_safe_tool_name()` filtert alle Zeichen mit `ord(c) >= 128` heraus. Ein Payload mit einem validen Nicht-ASCII-Tool-Namen (≤128 Bytes, z.B. Multibyte-Unicode) besteht den Längencheck, wird aber nach der Sanitisierung zu `""`. `_find_rule` findet kein Match → `action = "allow"`. Praktisch unwahrscheinlich bei Claude-Built-in-Tools (alle Namen sind ASCII), aber eine Inkonsistenz im Validierungsmodell: das Blocking-Sentinel `"tool_name missing or too long"` greift bei nicht-ASCII-Namen nicht.

**Betroffene Zeilen:** `hook.py:133–138`

---

## Zusammenfassung

| Schwere     | Anzahl | Titel |
|-------------|--------|-------|
| CRITICAL    | 2      | `hook_policy` fehlt in Policy-Dataclass; `hook`-Subcommand nicht in `main()` |
| IMPORTANT   | 2      | `b10-limits.md` fehlt; Hostnamen aus `tool_input` im Audit-Log |
| MINOR       | 2      | Pfad mit Leerzeichen in `--print-config`; Non-ASCII-Bypass zu "allow" |

**Kernerkenntnis:** B10 ist als Ship-ready-Code nicht lauffähig. Die beiden Critical-Findings sind strukturelle Auslassungen (kein Dataclass-Feld, kein CLI-Eintrag), nicht Implementierungsfehler im Hook-Kern. Die Fail-Closed-Logik in `hook.py` selbst ist korrekt aufgebaut — sie wird aber nie erreicht.
