# SPEC-B5: Sandbox-Starter für stdio-Upstream-Server

## Ziel

Das Gateway soll stdio-Upstream-Server optional in einer OS-Sandbox starten können,
damit ein kompromittierter Server keine Daten abfließen lassen und nicht auf das
Dateisystem des Hosts zugreifen kann, die über sein eigentliches Verzeichnis hinausgehen.

## Anforderungen

### 1. Feld `sandbox` in `ServerConfig`

```toml
[servers.my_server]
command = ["npx", "-y", "my-mcp-server"]
sandbox = "auto"   # none | auto | strict
```

| Wert | Verhalten |
|------|-----------|
| `"none"` | kein Sandbox-Wrapper (Standard) |
| `"auto"` | beste verfügbare Sandbox; wenn nicht verfügbar → Warnung, Server startet ohne Sandbox |
| `"strict"` | Sandbox ist Pflicht; wenn nicht verfügbar oder fehlgeschlagen → Fehler, Server startet **nicht** |

### 2. Neue Datei `src/mcpwarden_gate/sandbox.py`

Öffentliche Funktion:

```python
def sandbox_command(cmd: list[str], config: ServerConfig, state_dir: Path) -> list[str]:
    """Gibt die modifizierte Befehlsliste zurück (mit Sandbox-Wrapper vorne dran).
    Wirft SandboxError bei strict + nicht verfügbarer Sandbox."""
```

#### macOS (`sys.platform == "darwin"`)

Wrapper: `/usr/bin/sandbox-exec -f <profil>`

Minimales Sandbox-Profil (TinyScheme):

```scheme
(version 1)
(deny default)
(allow process-exec process-fork)
(allow file-read* (literal "/dev/null") (literal "/dev/urandom"))
(allow file-read-data (subpath "<binary-pfad>"))
(allow file-write-data (literal "/dev/null") (literal "/dev/stdout") (literal "/dev/stderr") (literal "/dev/fd/1") (literal "/dev/fd/2"))
(allow file-read-metadata)
(allow sysctl-read)
(allow signal (target self))
(allow file-read* (subpath "<state_dir>"))
(allow file-write* (subpath "<state_dir>"))
```

- `file-write-data` ist **immer** auf Pfade/Geräte gefiltert. Ein unqualifiziertes `(allow file-write-data)` erlaubt, bestehende Dateien überall zu überschreiben, anzuhängen und zu kürzen (Review R2-3); `tests/test_b5_sandbox_macos_real.py` prüft das mit dem echten `sandbox-exec`.
- Profil-Datei wird nach `<state_dir>/sandbox/<server_name>_<pid>.sb` geschrieben
- Netzwerk ist **nicht** erlaubt (kein `network*`)
- Syntaxfehler im Profil → klare `SandboxError`, kein Start

#### Linux (`sys.platform.startswith("linux")`)

Wrapper: `bwrap` (bubblewrap)

```
bwrap
  --ro-bind / /           (read-only root)
  --bind <state_dir> <state_dir>   (Audit-Log schreiben)
  --unshare-net           (kein Netzwerk)
  --unshare-pid
  --die-with-parent
  --
  <cmd...>
```

- Wenn `bwrap` nicht im PATH:
  - `auto` → Warnung auf stderr, Start ohne Sandbox
  - `strict` → `SandboxError`

#### Andere Plattformen

- `auto` → Warnung auf stderr, Start ohne Sandbox
- `strict` → `SandboxError`

### 3. Integration in `gateway.py`

In `_start_stdio_upstream`:

1. Nach der Pinning-Prüfung, vor dem `Upstream()`-Aufruf:
   ```python
   cmd = sandbox_command(srv.command, srv, state_dir)
   ```
2. Audit-Ereignis `sandbox_started` mit `sandbox_type` ("sandbox-exec" / "bwrap" / "none") und `server`
3. Wenn `strict` und Sandbox fehlgeschlagen: Audit `sandbox_failed`, fail-closed (Server startet nicht)

### 4. Dokument `docs/b5-limits.md`

Ehrliche Grenzen der Implementierung.

## Abnahmekriterien

1. `PYTHONPATH=src:ui/src .venv/bin/pytest -q -p no:cacheprovider --tb=no` grün (4490+)
2. Commit auf `b5-builder`: `feat(B5): sandbox-exec/bwrap sandbox starter for stdio upstreams`
3. `git push origin b5-builder`
