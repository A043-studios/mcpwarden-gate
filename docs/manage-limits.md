# Grenzen der Einstellungsseite (Stufe M2a)

Stand: 01.12.2026. Gilt für die Bibliothek `mcpwarden_gate.manage` und die Unterbefehle `mcpwarden-gate apply-change` und `mcpwarden-gate manage-log` (Spec: `docs/SPEC-manage.md`, Fassung 4). Der HTTP-Teil und der Login (`mcpwarden-ui --manage`) kommen mit M2c und ergänzen diese Seite. Diese Seite sagt, was die Schutzmaßnahmen **nicht** leisten.

## 1. Zuerst: wer ein Terminal bedienen und lesen kann, kann die Policy ändern

Ein Werkzeug mit **Eingabe und Lesezugriff** auf das Terminal, in dem das Dashboard oder `apply-change` läuft, ist so stark wie die Person: `tmux send-keys` plus `capture-pane`, ein in die IDE eingebautes oder von einem Agenten gesteuertes Terminal, AppleScript für Terminal.app oder iTerm, bei Docker `docker attach` bei `tty: true` und jeder, der `docker logs` des Containers lesen darf. Es gibt dagegen **keine Schranke**; `manage_confirm = "terminal"` hilft nicht, weil derselbe Zugang `mcpwarden-gate apply-change` im selben Terminal bedienen kann.

Was bleibt: jede erweiternde Änderung steht im Protokoll (zweiphasig, mit HMAC) und als Zeile auf `stderr` des anwendenden Prozesses (`POLICY WIDENED via …`).

**Empfehlung:** `--manage` und `apply-change` nur in einem Terminalfenster, das **kein** Agentenwerkzeug steuert. Wer das nicht kann, setzt `chmod 444 gateway.toml` (Notaus: `apply` verweigert mit `policy_read_only`), `manage_confirm = "terminal"` zusammen mit `manage_escalate_after = 2`, oder startet `--manage` nicht.

## 2. Das Terminal im Terminal-Modus (`apply-change`)

`apply-change` verlangt, dass `/dev/tty` sich öffnen lässt, stdin und stdout **dasselbe Terminal** sind (nicht irgendein Terminal), und der Prozess im Vordergrund läuft. Diff, Hinweise und die Frage `Apply this change? [y/N]` gehen ausschließlich an `/dev/tty`. Das hebt die Hürde gegen `subprocess`-Aufrufe mit abgefangener Ausgabe und gegen eine fremde Pty als stdin/stdout. Es **beweist keinen Menschen**: jeder Prozess desselben Benutzers kann sich ein Pseudoterminal als **steuerndes** Terminal besorgen (`pty`, `script`, `expect`), `apply-change` darin starten und `y` schreiben; er braucht dafür den `manage.key` und kann den Vorschlag selbst schreiben. Ein Agent, der **im selben Terminal** wie die Person läuft (Claude Code startet seine Werkzeuge in derselben Sitzung), braucht nur Eingabe: unter Linux ist `TIOCSTI` seit Kernel 6.2 hinter `dev.tty.legacy_tiocsti`, je nach Distribution aus.

Die Gleichheit der Geräte wird über Vordergrund-Prozessgruppe und Terminalname geprüft, nicht über `st_rdev` von `/dev/tty` (dessen Gerätenummer ist nie die der echten Pty).

## 3. Plattformen und Sandbox

| Plattform | Was die Trennung von `manage_dir` leistet |
|---|---|
| Linux mit Sandbox (`bwrap`, `--ro-bind / /`) | Ein Sandbox-Server kann nichts außerhalb von `state_dir` und der Geräte schreiben: weder `manage.key` noch Protokoll, Vorschläge, Sicherungen noch die Policy. `manage.key` ist für ihn **lesbar**; das Konzept stützt sich auf Schreibisolation, nicht auf Geheimhaltung des Schlüssels. |
| macOS mit Sandbox (`sandbox-exec`, Profil nach PR 16) | Wie Linux bei der Schreibisolation; `manage.key` ist zusätzlich durch den Lesefilter nicht lesbar. |
| `sandbox = "none"` (Standard) | **Keine Isolation.** Der Server läuft als derselbe Benutzer und kann die Policy ohnehin selbst ändern. |
| Windows | Nicht unterstützt (`flock`, `O_NOFOLLOW`, `dir_fd` fehlen): `apply-change` und `manage-log` enden mit Exit 2, `open_manage` mit `ManageStartError(windows)`. |

Die Lageprüfung (`manage_dir` weder in noch über dem Policy-Verzeichnis, `root`, `state_dir`, `--state-dir`, Arbeitsverzeichnis, `--scan-root`, Verzeichnis des Audit-Logs) gilt nur gegen die **eigene** Policy: ein anderes Gateway, dessen ausdrückliches `state_dir` ein Elternverzeichnis von `manage_dir` ist, bindet es in seine Sandbox.

## 4. Sperren, Dateisysteme, Docker

- `apply.lock` (`flock`) schließt Dashboard-Bibliothek und `apply-change` auf **demselben** Dateisystem gegenseitig aus. Ein Editor, `mcpwarden-gate init --force`, `git checkout` oder ein Dashboard anderer Version nehmen die Sperre nicht. Das Fenster zwischen dem erneuten Lesen der Policy (A10) und dem Ersetzen (A11) ist kurz, aber nicht null; eine dort geschriebene Fremdänderung geht verloren (die Sicherung enthält sie nicht, die nächste nach dem Fund schon).
- `flock` ist zwischen Host und Container (Docker Desktop, virtiofs) **nicht verlässlich**. Ohne Sperre hängen zwei Schreiber gleichzeitig Zeilen an, beide mit `prev` der vorigen Zeile: die Kette ist **dauerhaft** gebrochen (`log_broken`, bis `manage-log --repair`). Darum im Docker-Betrieb: `manage_dir` als **benannter Volume** und `apply-change` **im** Container (`docker exec`).
- Eine Einzeldatei-Einbindung der Policy (Docker `-v datei:/pfad`) lässt sich mit `os.replace` nicht ersetzen (`EBUSY`): unter Linux verweigert der Start (`mountpoint`), überall sonst meldet `apply` `write_failed` ohne Änderung. Das Verzeichnis einbinden, nicht die Datei.
- Rechte der neuen Policy-Datei: Modus der alten. Gruppe, ACL und erweiterte Attribute werden **nicht** erhalten.
- Sicherungen, Vorschläge und die Temp-Datei im Policy-Ordner enthalten die **vollständige** Policy, also auch Werte von `[servers.x.env]` und `http_headers`, falls dort welche stehen (0600 im 0700-Verzeichnis, dasselbe Schutzniveau wie die Policy). Antworten, Protokoll, stdout/stderr und Fehlertexte enthalten nie Werte, Befehlsargumente oder Schlüssel.

## 5. Protokoll und Eskalation

- Das Protokoll ist gekettet und je Zeile mit HMAC gesichert, aber **nicht verankert**: wer die Dateien samt Schlüssel löschen kann, sieht wie ein Erststart aus. Das Kürzen am Ende fällt beim nächsten Start als `policy_observed` mit `expected: false` auf.
- Bei gebrochener Kette ist **kein** `apply` möglich, auch kein verengendes und kein Rückgängig, bis `mcpwarden-gate manage-log --repair` gelaufen ist. Ein Dateischreiber im `manage_dir`, der eine Zeile anhängt, friert die Seite damit ein. Der Notaus bleibt `chmod 444 gateway.toml` und Handedit.
- `manage_escalate_after = N` zählt **Erweiterungen**, nicht Anwendungen; sie begrenzt auch das Paket. Nach `log_reset` und bei gelöschtem Protokoll (Schlüssel da) gilt `Z = ∞` (bei `N > 0`), bis eine Änderung mit Terminal-Bestätigung folgt. Verengende Vorschläge ohne `unrated` bleiben per Klick möglich.
- Beim Start wird eine abgerissene letzte Protokollzeile nach `manage-log.torn-*` kopiert und das Protokoll gekürzt; das ist ein Teil der Kette, den ein Angreifer nicht zum Verstecken nutzen kann, aber die verworfenen Bytes stehen nur in dieser Datei.
- `backups/`: die letzten 50 plus jede, auf die eine erweiternde Zeile zeigt, 30 Tage; harte Grenze 300 Dateien oder 64 MB. Bei Erreichen werden erweiternde Vorschläge verweigert (`backups_full`); Verengungen und das Rückgängig räumen die älteste nicht erweiternde, danach die älteste erweiternde Sicherung ab.

## 6. Grenzen der Textchirurgie

Der Editor schreibt nur drei Eingriffe (Wert eines Schlüssels in einer einfach geschriebenen Tabelle, eine Tabelle am Ende anhängen, eine Tabelle samt Untertabellen löschen). Alles andere (Punktschlüssel oder Inline-Tabelle an der betroffenen Stelle, Köpfe mit Escape-Folgen oder Leerraum, Tabelle an mehreren Stellen, `[[…]]`, Kommentar im betroffenen Array, gemischte Zeilenenden, BOM, einzelnes `\r`) endet mit `cannot_edit_safely` und der Zeilennummer; dann ändert die Person von Hand. Policies über 256 KB sind über die Seite nicht änderbar. Das Entfernen eines Servers löscht dessen Kommentare mit; sie stehen vorher wörtlich in den Hinweisen (`comments_removed`), und die Änderung gilt dann als `unrated`.

`public_suffixes.txt` ist ein von Hand gepflegter Auszug der Public Suffix List (nur Einträge mit mindestens zwei Labels), kein vollständiger Snapshot; wo die Datei einen Eintrag nicht kennt, gilt er als gewöhnliche Domain.
