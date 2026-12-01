# B5 Adversarial Review: Sandbox-Starter

**Reviewer:** Claude Sonnet 4.6 (Dispatched Worker)
**Branch:** `b5-builder` (reviewed as `review-b5`)
**Datum:** 2026-12-01

**Zusammenfassung:** 3 Critical · 4 Important · 4 Minor

---

## [CRITICAL] `(allow file-read*)` gewährt vollständigen Lesezugriff auf das gesamte Dateisystem

**Reproduktion:**
1. Server mit `sandbox = "auto"` oder `"strict"` auf macOS starten.
2. Im sandboxten Prozess: `open("/etc/passwd")`, `open("~/.ssh/id_rsa")`, `open(state_dir + "/key.pem")` aufrufen.
3. Alle drei Lesezugriffe gelingen.

**Problem:**
Das Profil-Template in `sandbox.py:36–54` enthält `(allow file-read*)` ohne Pfadeinschränkung. Das erlaubt den Lesezugriff auf _jede_ Datei, die dem Benutzer gehört — einschließlich des Inbox-Privatschlüssels im `state_dir`, SSH-Schlüssel, Passwortdateien und beliebiger Konfiguration. Die SPEC schreibt `(allow file-read-data (subpath "<binary-pfad>"))` vor; die Implementierung weicht davon fundamental ab. Die Sandbox schützt nur gegen _Schreiben_ außerhalb von `state_dir`, nicht gegen _Lesen_. Damit ist das Vertraulichkeitsziel des Features (kein Datenabfluss durch Lesen sensibler Dateien) nicht erfüllt. Der Sandboxted-Server kann den Inbox-Schlüssel lesen und Approvals fälschen.

---

## [CRITICAL] `(allow mach-priv-task-port)` ermöglicht Task-Introspection des Gateway-Prozesses

**Reproduktion:**
1. Server mit `sandbox = "auto"` auf macOS starten (mit deaktiviertem SIP oder auf einem Entwicklergerät).
2. Im sandboxten Prozess: `task_for_pid(gateway_pid)` via Mach-API aufrufen.
3. Über den erhaltenen Task-Port können Speicher und Register des Gateway-Prozesses gelesen und modifiziert werden.

**Problem:**
Das Sandbox-Profil (`sandbox.py:48`) enthält `(allow mach-priv-task-port)`. Diese Direktive erlaubt dem sandboxten Prozess, einen privilegierten Task-Port von anderen Prozessen anzufordern — konkret vom Gateway-Prozess, der unter derselben UID läuft. Damit kann der Server den gesamten Speicher des Gateways lesen (Audit-Logs, Policy, Approval-Zustand, Netzwerkverbindungen) und im schlimmsten Fall Code einschleusen. Das hebt die Sandbox-Isolation vollständig auf. Die Direktive wurde offenbar für dyld benötigt, ist aber so weit gefasst, dass sie jeden Prozess der UID betrifft. Auf macOS mit aktiviertem SIP ist `task_for_pid` eingeschränkt; auf Entwicklergeräten oder mit deaktiviertem SIP ist der Angriff direkt ausführbar.

---

## [CRITICAL] `(allow signal)` ohne `(target self)` — Signale an beliebige Prozesse möglich

**Reproduktion:**
1. Server mit `sandbox = "auto"` auf macOS starten.
2. Im sandboxten Prozess: `kill(gateway_pid, SIGKILL)` aufrufen.
3. Der Gateway-Prozess wird beendet; die Session endet ohne `session_end`-Audit-Eintrag.

**Problem:**
Das Profil (`sandbox.py:42`) enthält `(allow signal)` ohne `(target self)`-Einschränkung. Die SPEC schreibt `(allow signal (target self))` vor. Die aktuelle Form erlaubt dem sandboxten Server, Signale (SIGKILL, SIGTERM, SIGUSR1 etc.) an jeden Prozess zu senden, der unter derselben UID läuft — also auch an den Gateway selbst, an andere MCP-Server-Prozesse oder an den Parent-Prozess des Benutzers. Ein kompromittierter Server kann damit den Gateway ohne Spuren töten oder andere Prozesse manipulieren.

---

## [IMPORTANT] `sandbox_started` wird vor dem tatsächlichen Prozessstart geloggt; Absturz von `sandbox-exec` erzeugt kein `sandbox_failed`

**Reproduktion:**
1. `sandbox-exec` ist auf dem System vorhanden, aber das Profil-Verzeichnis ist nicht beschreibbar.
2. `sandbox_command()` schlägt mit `PermissionError` fehl — das wird von `sandbox_command()` als `SandboxError` gewrappt und in `gateway.py:235` als `sandbox_failed` geloggt. ✓
3. Alternativ: `sandbox_command()` gelingt, aber `sandbox-exec` selbst stürzt beim Start ab (z. B. weil das Profil vom Kernel abgelehnt wird, was `sandbox-exec` als Exit-Code signalisiert). In diesem Fall: Reihenfolge in `gateway.py:232–245`: `sandbox_started` wird geloggt (Z. 233), dann schlägt `Upstream(...)` bzw. `up.initialize()` fehl (Z. 238–240), was als `server_failed` geloggt wird (Z. 245). Das Audit-Log zeigt `sandbox_started` + `server_failed`, aber kein `sandbox_failed`.

**Problem:**
Wenn `sandbox-exec` beim Prozessstart einen Fehler zurückgibt (z. B. weil das Sandbox-Profil syntaktisch ungültig ist oder der Kernel es ablehnt), wird dies nicht als `sandbox_failed` erfasst. Stattdessen erscheint `sandbox_started` gefolgt von `server_failed`. Für einen Auditor ist nicht erkennbar, dass die Sandbox nicht gegriffen hat. Außerdem wird `sandbox_started` geloggt, bevor der Prozess tatsächlich läuft — der Event-Name ist semantisch ungenau.

---

## [IMPORTANT] Newline-Injection in TinyScheme-Profil durch `state_dir`-Pfad

**Reproduktion:**
1. `state_dir` enthält einen Zeilenumbruch, z. B. durch einen bösartigen Symlink oder eine Policy mit `state_dir = "/tmp/foo\n(allow network*)"`.
2. `_sb_escape()` in `sandbox.py:57–59` escaped nur `\` und `"`, nicht `\n`.
3. Das geschriebene Profil enthält eine injizierte Direktive; `(allow network*)` ist nun im Profil aktiv.

**Problem:**
`_sb_escape()` escaped Backslash und Doppelquote, aber nicht Newlines, Carriage Returns oder andere Steuerzeichen. In einem TinyScheme-String-Literal bricht ein Newline die Zeichenkette ab und der restliche Text wird als neue Top-Level-Direktive interpretiert. Ein Angreifer, der den `state_dir`-Pfad beeinflussen kann (z. B. über eine bösartige Policy-Datei oder Symlinks), kann beliebige Direktiven ins Profil einschleusen, z. B. `(allow network*)`. In der Praxis kommen Newlines in Pfaden selten vor, aber die Absicherung fehlt.

---

## [IMPORTANT] Profil-Datei wird nach Prozessende nicht aufgeräumt

**Reproduktion:**
1. Server mit `sandbox = "auto"` viele Male starten und stoppen.
2. `ls state_dir/sandbox/` zeigt `.sb`-Dateien, die unbegrenzt akkumulieren.

**Problem:**
Die Funktion `_write_macos_profile()` schreibt das Profil nach `state_dir/sandbox/{safe_name}.sb`, aber es gibt keinen Cleanup-Mechanismus (kein `finally`-Block, kein Callback beim Prozessende). Die SPEC sagt: "Profil-Datei: wo landet sie, wird sie nach dem Prozessende aufgeräumt?" — der Code räumt sie nie auf. Bei langläufigen Deployments mit häufigen Neustarts akkumulieren die Dateien. Außerdem fehlt die PID im Dateinamen (SPEC: `{server_name}_{pid}.sb`), sodass parallele Starts desselben Servers dieselbe Datei überschreiben (Race-Window).

---

## [IMPORTANT] `auto`-Modus fällt auf macOS nicht auf Kein-Sandbox zurück, wenn `sandbox-exec` fehlt

**Reproduktion:**
1. `/usr/bin/sandbox-exec` umbenennen oder entfernen.
2. Server mit `sandbox = "auto"` starten.
3. `sandbox_command()` gibt eine Liste zurück, die mit `/usr/bin/sandbox-exec` beginnt.
4. `Upstream(...)` schlägt mit `FileNotFoundError` fehl — Server startet nicht.
5. Erwartet (laut SPEC): Warnung auf stderr, Start ohne Sandbox.

**Problem:**
`sandbox_command()` prüft auf macOS nicht, ob `/usr/bin/sandbox-exec` tatsächlich existiert — es wrапpt immer. Wenn `sandbox-exec` nicht vorhanden ist, schlägt erst `Upstream()` fehl, nicht `sandbox_command()`. Der `_UnsupportedPlatform`-Catch-Block wird nie ausgelöst (der Pfad wird nicht geprüft). Das bedeutet: Mit `sandbox = "auto"` kann der Server gar nicht starten statt ohne Sandbox zu starten. `sandbox_type()` prüft das Vorhandensein von `sandbox-exec` via `os.path.exists()`, nutzt diese Information aber nicht für das Wrapping. Die Inkonsistenz führt außerdem dazu, dass `sb_type` in `gateway.py:230` eventuell `"none"` zurückgibt, aber `sandbox_started` trotzdem mit `sandbox_type="none"` geloggt wird — was falsch ist, da der Prozess mit dem `sandbox-exec`-Pfad gestartet wird.

---

## [MINOR] `binary_path` wird berechnet, aber nicht ins Profil eingebaut (totes Code + SPEC-Abweichung)

**Reproduktion:**
`sandbox.py:68–74`: `binary` und `binary_path` werden via `shutil.which()` und `os.path.realpath()` ermittelt. Der `format()`-Aufruf (Z. 71) übergibt `binary_path=_sb_escape(binary_path)`, aber der Template-String (Z. 36–54) enthält keinen `{binary_path}`-Platzhalter. Das Argument wird stillschweigend ignoriert.

**Problem:**
Die SPEC fordert `(allow file-read-data (subpath "<binary-pfad>"))` als restriktive Lesebeschränkung auf den Binary-Pfad. Die Implementierung hat stattdessen `(allow file-read*)`. Der Code zur Ermittlung von `binary_path` ist toter Code, weil das Template ihn nicht verwendet. Der `format()`-Aufruf schlägt nur nicht fehl, weil Python unbenutzte `format()`-Argumente ignoriert. Beim nächsten Template-Edit ist die Absicht des Autors unklar.

---

## [MINOR] `b5-limits.md` behauptet fälschlicherweise, Lesezugriff sei eingeschränkt

**Reproduktion:**
`b5-limits.md:16`: "Das Profil erlaubt Lesezugriff auf den Binary-Pfad des Servers (z. B. `npx`). Wenn der Server seinen Binary-Pfad kennt oder errät, kann er weitere Dateien in diesem Verzeichnisbaum lesen."

**Problem:**
Diese Formulierung impliziert, dass Lesezugriff grundsätzlich auf den Binary-Pfad beschränkt ist und der Server von dort aus nur weitere Dateien lesen kann. Tatsächlich erlaubt `(allow file-read*)` das Lesen _jeder_ Datei ohne Pfadeinschränkung. Das Limits-Dokument unterschätzt die Angriffsfläche erheblich und könnte Betreiber in falscher Sicherheit wiegen. Kritisch fehlt: der Hinweis, dass der Inbox-Privatschlüssel im `state_dir` für den sandboxten Server lesbar ist.

---

## [MINOR] `sandbox_type()` und `sandbox_command()` prüfen Verfügbarkeit von `sandbox-exec` inkonsistent

**Reproduktion:**
`sandbox.py:166`: `sandbox_type()` prüft `os.path.exists("/usr/bin/sandbox-exec")`.
`sandbox.py:83–86`: `_sandbox_macos()` / `sandbox_command()` prüft das nicht.

**Problem:**
Das führt dazu, dass `sandbox_type()` unter Umständen `"none"` zurückgibt (sandbox-exec fehlt), während `sandbox_command()` trotzdem eine Liste mit `/usr/bin/sandbox-exec` zurückgibt. In `gateway.py:230–233` wird `sb_type = sandbox_type(...)` berechnet, dann `cmd = sandbox_command(...)` aufgerufen, und `sandbox_started` mit `sandbox_type=sb_type` geloggt. Das Audit-Event kann daher `sandbox_type="none"` zeigen, obwohl der Prozess mit `sandbox-exec` als Wrapper gestartet wurde — und umgekehrt.

---

## [MINOR] Profil-Dateiname enthält keine PID (SPEC-Abweichung, Kollision bei Parallelstart)

**Reproduktion:**
Zwei gleichnamige Server-Instanzen gleichzeitig starten (oder Gateway schnell neu starten).

**Problem:**
`sandbox.py:78` schreibt nach `{safe_name}.sb`. Die SPEC fordert `{server_name}_{pid}.sb`. Ohne PID im Namen überschreibt ein zweiter Start des gleichen Servers das Profil des ersten während es noch aktiv genutzt wird. Auf macOS liest `sandbox-exec` das Profil beim Start; nach dem Lesen ist eine Überschreibung harmlos. Dennoch: Wenn Start A schreibt, Start B überschreibt, und A noch nicht gestartet hat — liest A das Profil von B. Bei identischen Profilen kein Problem, aber ein Argument für Paranoia-by-default.

---

## Nicht gefundene Lücken

- **Argument-Injection in `sandbox-exec`-Argumente**: Kein Problem. `profile_path` ist ein Pfad aus `state_dir`, nicht aus dem Server-Befehl. Der Befehl selbst wird als Liste an `Upstream()` übergeben, nicht als Shell-String.
- **Command-Injection via Server-Name in Dateinamen**: Kein Problem. `safe_name` filtert in Z. 77 alle nicht-alphanumerischen Zeichen außer `-` und `_`.
- **Fail-Closed bei `strict`**: Korrekt implementiert. `SandboxError` in `gateway.py:234–236` loggt `sandbox_failed` und `return` beendet `_start_stdio_upstream` ohne Server-Start.
- **bwrap-Pfad-Injection**: Kein Problem. `shutil.which("bwrap")` gibt den vollständigen Pfad zurück; `state_dir` wird als separates Argument übergeben, kein Shell-Parsing.
