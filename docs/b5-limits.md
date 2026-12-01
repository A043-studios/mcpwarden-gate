# B5 Limits: Sandbox-Starter für stdio-Upstream-Server

## Was B5 schützt

Ein in der Sandbox gestarteter stdio-Server kann (wenn die Sandbox greift):
- **nicht** auf Dateien außerhalb des State-Directories schreiben
- **nicht** auf das Netzwerk zugreifen (Linux: unshare-net; macOS: kein `network*` im Profil)
- **nicht** auf den privaten Schlüssel des Approvals-Inbox im `state_dir` zugreifen (Dateiinhalte außerhalb der erlaubten Systempfade sind nicht lesbar)

## Grenzen und bekannte Risiken

### macOS: `sandbox-exec`

- **Deprecated.** `sandbox-exec` ist seit macOS 10.x als deprecated markiert. Apple hat es noch nicht entfernt (Stand: macOS 15.x, Sequoia), aber ein zukünftiges Release könnte es ohne Vorwarnung entfernen oder in System Integrity Protection-Kontexten deaktivieren.
- **Kein Netzwerk-Namespace.** `sandbox-exec` kann Netzwerkzugriffe nur auf Verbindungsebene blockieren (Profil-Direktive `network*`). Das aktuelle Profil verzichtet bewusst auf jegliche Netzwerkerlaubnis, aber macOS hat keinen vollständigen Netzwerk-Namespace wie Linux (`unshare --net`). Ein entschlossener Server könnte IPC-Mechanismen oder Shared Memory nutzen, um Sandboxbeschränkungen zu umgehen.
- **Eingeschränkter Datei-Lesezugriff.** Das Profil beschränkt `file-read-data` auf den Binary-Pfad des Servers sowie auf ausgewählte Systempfade (`/usr/lib`, `/usr/local`, `/System/Library`, `/opt/homebrew`). Metadaten-Lesezugriff (`file-read-metadata`) ist unrestricted — der Sandbox-Prozess kann Dateinamen und Attribute sehen, aber keine Dateiinhalte außerhalb der erlaubten Pfade lesen. Der Inbox-Privatschlüssel ist damit nicht lesbar, sofern `state_dir` nicht unter einem der erlaubten Systempfade liegt.
- **Kein Schutz gegen denselben Benutzer.** Ein Server, der unter demselben Unix-Benutzer läuft wie der Gateway-Prozess, könnte `ptrace(2)` oder `/proc/self/mem` (auf Linux), `task_for_pid` (auf macOS) nutzen, um den Sandbox-Wrapper zu umgehen — wenn die Platform das erlaubt und SIP deaktiviert ist.
- **Profil-Schreiben im State-Dir.** Das Profil wird in `state_dir/sandbox/` geschrieben. Wenn `state_dir` von einem anderen (nicht-sandboxed) Prozess kontrolliert wird, könnte das Profil ausgetauscht werden. Der Gateway schreibt das Profil unmittelbar vor dem Start; ein Race-Window bleibt.

### Linux: `bwrap` (bubblewrap)

- **Kernel-Support erforderlich.** `bwrap` benötigt entweder:
  - setuid-Bit auf dem `bwrap`-Binary (ältere Distributionen), oder
  - `CONFIG_USER_NS=y` und unprivileged user namespaces (ab Kernel 3.8, aber viele Distributionen deaktivieren es noch via `kernel.unprivileged_userns_clone = 0`).
  - Wenn keines zutrifft, schlägt `bwrap` mit einem Fehler fehl. Bei `sandbox = "auto"` wird der Server dann ohne Sandbox gestartet; bei `sandbox = "strict"` schlägt der Start fehl.
- **bwrap muss im PATH sein.** Wenn `bwrap` nicht installiert ist (z. B. kein Paket `bubblewrap`), gilt dasselbe wie oben.
- **`--ro-bind / /`** bindet das root-Filesystem als read-only ein. Der Server kann keine Dateien außerhalb von `state_dir` schreiben. Lesen des gesamten Filesystems bleibt möglich (einschließlich Passwort-Dateien, wenn der Server sie lesen kann — aber das sind Lese-Rechte des Unix-Benutzers, nicht der Gateway-Policy).
- **`--unshare-net`** deaktiviert den Netzwerkzugang vollständig (kein Loopback, kein Internet). MCP-Server, die selbst HTTP-Verbindungen benötigen, laufen damit nicht. Für solche Server sollte `sandbox = "none"` gesetzt werden.

### Allgemeine Einschränkungen (beide Plattformen)

- **Kein Schutz vor IPC innerhalb derselben UID.** Unix-Sockets, Named Pipes und Shared Memory unter derselben UID können von einem in der Sandbox laufenden Server genutzt werden, sofern die Sandbox sie nicht explizit sperrt (macOS-Profile tun dies nicht standardmäßig).
- **Sandbox schützt nur den Kinprozess.** Wenn ein Server seinerseits Kindprozesse startet (`fork`/`exec`), erben diese die Sandbox-Beschränkungen (auf macOS: ja, bei `sandbox-exec`; auf Linux mit bwrap: Kindprozesse sind ebenfalls im Namespace).
- **Keine Inhaltsprüfung.** Die Sandbox verhindert Dateioperationen, aber nicht, dass der Server Daten in seiner stdout-Ausgabe (also im MCP-Protokoll) zurückgibt. Das Egress-Filtering des Gateways (B0/B1) bleibt die primäre Verteidigung gegen Datenabfluss über den MCP-Kanal selbst.
- **Fail-open bei `auto`.** Wenn die Sandbox bei `auto` fehlschlägt, wird der Server ohne Sandbox gestartet und es erscheint nur eine Warnung auf stderr. Für sicherheitskritische Deployments sollte `strict` verwendet werden.
