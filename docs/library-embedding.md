# Policy-Engine als Bibliothek und eingebetteter Hook

## Hintergrund

mcpwarden-gate läuft heute als Proxy: stdio zwischen Client und Upstream-Servern,
oder als HTTP-Server (B2). Das ist der Haupt-Deployment-Modus. Die Frage ist, ob
die Entscheidungslogik auch ohne den Proxy-Layer verwendbar sein soll — als
importierbares Python-Paket oder als direkter Funktionsaufruf in einem Agent.

## Was schon da ist

Der `hook`-Command (`mcpwarden-gate hook`) **ist bereits der eingebettete Modus**
für Claude Code. Er liest ein `PreToolUse`-Event von stdin, entscheidet mit
derselben Policy-Engine wie der Proxy und schreibt allow/block auf stdout —
kein Gateway dazwischen, Policy-Ausführung direkt im Client-Prozess:

```
Claude Code → PreToolUse-Hook → mcpwarden-gate hook → Policy-Entscheidung → allow/block
```

Die Entscheidungslogik sitzt in `gateway.py::Gateway._decide()`. Sie ist IO-frei:
Input ist Policy + Toolname + Argumente + Kontext, Output ist Entscheidung + Grund.

## Was für eine echte Bibliotheks-API fehlen würde

| Was | Heute | Für Bibliothek |
|-----|-------|----------------|
| Aufruf | Subprocess (`mcpwarden-gate hook`) | `from mcpwarden_gate.engine import decide` |
| Policy-Loading | Via CLI-Argument `--policy` | `Policy.load(path)` direkt importierbar |
| Entscheidung | In Subprocess, Ergebnis via stdout | `decide(policy, tool, args) -> Decision` |
| Audit | Schreibt in Datei (subprocess-seitig) | Caller bekommt Decision-Objekt, loggt selbst |

Der Aufwand wäre gering: `Gateway._decide()` braucht ca. 50–100 Zeilen Thin Wrapper
als öffentliche API; `config.Policy` ist bereits aus `config.py` importierbar.

## Architekturprinzip für die Zukunft

Die interne Schichtung soll so bleiben, dass eine Bibliotheks-API jederzeit ohne
Umbau des Kerns ergänzt werden kann:

1. **`gateway.py::Gateway._decide()` macht kein IO** — tut es jetzt schon nicht.
2. **Policy-Parsing und Entscheidungslogik sind nicht verwachsen** — `config.py`
   lädt, `gateway.py` entscheidet; keine zirkulären Abhängigkeiten.
3. **Wer `Gateway` aus `gateway.py` importiert, kann es ohne Server-Infrastruktur
   instanziieren** — das funktioniert heute schon.

Solange diese drei Punkte gelten, ist der Weg zur Bibliothek kurz.

## Empfehlung

**Jetzt: nichts anfassen.** Der Hook-Command deckt den einzigen konkreten
"Policy-im-Client"-Usecase (Claude Code) bereits ab. Eine Bibliotheks-API vor dem
ersten konkreten Caller zu bauen ist YAGNI und würde Refactoring in stabilem,
gut getestetem Code bedeuten.

**Wenn der Bedarf entsteht** (z. B. ein Agent-Framework importiert direkt):

```
docs/SPEC-library.md   ← API-Spec schreiben
src/mcpwarden_gate/engine.py   ← Thin wrapper um Gateway._decide()
```

Die Spec sollte festlegen:
- Welche Policy-Felder für embedded-Betrieb ignoriert werden (Audit-Log, Lockfile-Pfade)
- Threading-Modell (`Gateway`-Instanz ist nicht thread-safe für concurrent `_decide()`)
- Wie der Caller Audit-Events bekommt (Callback? Return-Value? Kein Audit?)

## Warum "Gateway dazwischen" und "Policy im Client" kein Widerspruch sind

Beide Modi nutzen dieselbe Policy-Datei und dieselbe Entscheidungslogik. Der
Unterschied ist nur, wo der Gateway-Prozess läuft:

- **Proxy-Modus:** Gateway als eigenständiger Prozess, Client spricht stdio/HTTP
- **Hook-Modus:** Gateway-Entscheidungslogik läuft im Client-Prozess (Subprocess-
  Aufruf via `mcpwarden-gate hook`)
- **Bibliotheks-Modus:** Gateway-Entscheidungslogik läuft im Client-Prozess
  (direkter Python-Import, kein Subprocess)

Die Deployment-Frage ("Gateway dazwischen oder Policy im Client?") ist orthogonal
zur Frage der Entscheidungslogik. Die Policy-Engine passt in beide Modelle, weil
sie heute schon IO-frei und in sich geschlossen ist.
