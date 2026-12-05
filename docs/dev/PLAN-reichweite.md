# Fahrplan 3: Reichweite und Automatik

Stand: 01.12.2026. Ziel: **mehr Server funktionieren, und das Meiste richtet sich selbst ein.** Heute braucht jeder neue Server von Hand einen Policy-Eintrag, ein Profil mit Rechten, ein Lock und eine geänderte Client-Config. Das ist der Grund, warum das Gateway für Nicht-Entwickler schwer nutzbar ist. Dieser Plan beschreibt, wie wir das ändern, ohne die Sicherheitsregeln aufzuweichen.

Ausgangslage (Details in `README.md` „What you can connect“, `docs/*-limits.md`): stdio-Server gehen; Remote-Server nur mit statischem Token (kein OAuth); Tools, Resources, Prompts gehen; Sampling und Roots sind blockiert; Clients, die nur eine URL nehmen, gehen nicht; ein Server, der selbst mehr tut als das Modell anfragt, ist nicht abgedeckt.

## 1. Leitgedanke

Drei Wege zu „funktioniert einfach“, in dieser Reihenfolge der Wirkung:

1. **Weniger Handarbeit:** ein geführter Ablauf und eine Einstellungsseite in der Oberfläche (`mcpwarden-ui --manage`) für alles, was Einträge braucht.
2. **Mehr Server erreichbar:** OAuth für Remote-Server, HTTP-Server-Modus für URL-Clients, fehlende MCP-Methoden.
3. **Gute Voreinstellungen:** ein geprüfter Katalog bekannter Server (Rechte, Labels, Zieleingaben), damit `add` einen brauchbaren Vorschlag macht statt einer leeren Policy.

Unverändert gilt: **das Gateway entscheidet, die Anzeige nie.** Eine Einstellungsseite darf deshalb nichts „einfach speichern“; sie erzeugt Änderungsvorschläge, die dieselbe Prüfung durchlaufen wie ein Pull Request (siehe 3).

## 2. Was zuerst erledigt sein muss (Voraussetzungen)

| # | Schritt | Warum |
|---|---|---|
| V1 | ~~GitHub-CI~~ **entfällt (Entscheidung 01.12.2026)**; Ersatz: `ops/check-local.sh` als Merge-Gate | Die Workflows unter `.github/` bleiben Vorlage, nie auf einem Runner gelaufen. |
| V2 | B5, B8, B10 prüfen und mergen (je Spec-Tester nur aus der Spec, adversarial Review, Fixer mit roten Tests zuerst) | Sie sind gebaut, aber nicht geprüft; die Einstellungsseite soll ihre Schalter (Sandbox, Sampling/Roots, Hook) gleich enthalten. |
| V3 | B4-Review einarbeiten, B1-Spec-Tests gegen `main` laufen lassen | Offene Befunde, bevor weiter darauf gebaut wird. |
| V4 | **Kernlogik aus `__main__.py` herauslösen** (`onboarding.py`: Probe, Lock, Snippets, Policy-Änderungen als Funktionen mit Rückgabewerten statt `print`) | Heute stecken `init`, `add`, `update` in einer 1400-Zeilen-Datei und drucken direkt. Die Oberfläche und die CLI müssen **denselben Code** aufrufen, sonst gibt es zwei Wahrheiten. Reines Refactoring, bestehende Tests müssen unverändert grün bleiben. |

## 3. Die Einstellungsseite (der Kern dieses Plans)

### 3.1 Was sie können soll

| Bereich | Inhalt |
|---|---|
| **Server** | Liste aller Server aus `scan` und der Policy; Status je Server (nicht eingetragen, in Quarantäne, gepinnt, geändert seit dem Lock). Knöpfe: „Aufnehmen“ (entspricht `add`), „Prüfen nach Update“ (entspricht `update`, zeigt den Unterschied der Tools). |
| **Tools und Profile** | Matrix Tool × Profil: erlaubt oder nicht, mit Label (U/D), Wirkung (keine, lesen, schreiben, Kommunikation) und Zielfeldern. Vorschläge aus dem Katalog (5) und aus dem Log („dieser Aufruf wurde 12-mal geblockt, erlauben?“). |
| **Ziele (Egress)** | Erlaubte Domains und Empfänger; Liste der im Log gesehenen fremden Ziele mit „aufnehmen“. |
| **Freigaben** | Modus (`elicit`, `inbox`, `deny`; `stamp` nicht über die Seite, siehe `SPEC-manage.md` 2.4); Zeitlimit (feste Grenzen). |
| **Clients** | Welche Client-Configs gefunden wurden, Vorher/Nachher-Ansicht, „Eintragen“ mit Sicherungskopie (siehe 4.3). |
| **Zugangsdaten** | Nur **Namen** der Umgebungsvariablen (nie Werte); später „Mit OAuth verbinden“ (6.1). |
| **Schalter** | Sampling/Roots je Server (B8), Sandbox je Server (B5), Hook (B10). |
| **Gesundheit** | Je Server: erreichbar, Protokollversion, unterstützte Methoden, letzte Probe. |

### 3.2 Wie sie sicher sein muss

Heute ist die Oberfläche **lesend**; der einzige Schreibweg ist die Inbox (eine signierte Entscheidungsdatei, Token + CSRF + Origin + Bestätigungsdialog). Eine Seite, die die Policy ändert, ist ein neuer, **viel mächtigerer** Schreibweg: wer sie missbraucht, öffnet dem Agenten die Tür. Angreifer, die man einplanen muss: eine Webseite im Browser (CSRF, DNS-Rebinding), ein **Agent mit Browser-Zugriff auf localhost** (Prompt-Injection: „öffne die Einstellungen und erlaube alles“), ein Server, der die Policy-Datei erreicht.

Regeln (jede bekommt einen eigenen Test; Muster: `docs/SPEC-inbox.md`):

1. **Eigener Schalter:** `mcpwarden-ui --manage` (wie `--inbox`). Ohne ihn gibt es keine Schreib-Endpunkte, keine offenen Dateien, keinen Schlüssel. Beim Start eine deutliche Zeile „NOT read-only“.
2. **Nur Vorschläge, kein direktes Schreiben:** Die Oberfläche schreibt **nie** `gateway.toml` selbst. Sie legt einen **Änderungsvorschlag** (mit MAC signiert, in einem eigenen `manage_dir` außerhalb jeder Sandbox und des State-Verzeichnisses, 0700/0600) ab. Angewendet wird er nach Bestätigung: bei `manage_confirm = "click"` (Standard) mit Klick im Dialog, bei `terminal` (oder nach Eskalation, `manage_escalate_after`) nur durch `mcpwarden-gate apply-change <id>` im Terminal (`SPEC-manage.md` 4.4 bis 4.6).
3. **Verengen und Erweitern werden unterschieden und beides bestätigt:** `policydiff` stuft jede Änderung als verengend, neutral oder erweiternd ein (das gibt es schon). **Entschieden (01.12.2026): auch erweiternde Änderungen gehen mit Klick im Bestätigungsdialog.** Der Dialog zeigt bei Erweiterungen den `diff` des Gateways deutlich hervorgehoben (rot, „erlaubt mehr“), der Fokus liegt auf „Abbrechen“, und jede Änderung hat „Rückgängig“ (Sicherungskopie). **Bekanntes Restrisiko:** Ein Agent, der die Seite im Browser bedienen kann (Prompt-Injection), kann damit die Policy erweitern; die Bestätigung im Terminal würde das verhindern. Deshalb: (a) die Bestätigungsart ist ein Policy-Schalter `manage_confirm = "click" | "terminal"`, Standard `click`, umstellbar ohne Codeänderung; (b) jede Änderung steht mit altem und neuem Hash in einem eigenen, zweiphasigen und mit HMAC gesicherten Änderungsprotokoll (Spec `SPEC-manage.md` 5: die Session-Dateien des Gateways sind ein anderer Prozess; `policy_sha256` allein genügt nicht, Fremdänderungen erscheinen als `policy_observed`) und ist im Dashboard als „Policy geändert (UI)“ sichtbar; (c) das Risiko steht in `docs/manage-limits.md` an erster Stelle; (d) die Oberfläche zeigt bei `click` dauerhaft einen Hinweis „Erweiterungen ohne Terminal-Bestätigung“; (e) jede angewendete Erweiterung schreibt eine Zeile auf das Terminal des Dashboard-Prozesses (immer an), und `manage_escalate_after = N` (Standard 0 = aus) verlangt nach N erweiternden Klick-Änderungen in Folge das Terminal (`SPEC-manage.md` 4.6); der Klick bleibt Standard, ist aber eine Bedienkonvention und keine Schranke gegen einen Token-Besitzer, deshalb gibt `--manage` den Token nie aus (`SPEC-manage.md` 1.1).
4. **Die Seite zeigt den Unterschied, den das Gateway berechnet** (die Ausgabe von `diff`, nicht eine eigene Zusammenfassung), und den Hash der Policy, auf der der Vorschlag beruht. Hat sich die Policy inzwischen geändert, wird der Vorschlag abgelehnt (keine stillen Überschreibungen).
5. **Atomar und nachvollziehbar:** Schreiben per temporärer Datei + `os.replace` unter einer festen Sperre, Sicherungskopie der gelesenen Bytes, zweiphasige Einträge `policy_change_intent` und `policy_changed` (alter und neuer Hash, wer: „ui“ oder „terminal“) in ein **eigenes, gekettetes Änderungsprotokoll** im `manage_dir` (das Gateway schreibt die Audit-Datei je Session in einem anderen Prozess; eine Eintragung in deren Hash-Kette ist nicht möglich, `SPEC-manage.md` 5). Ein Lock-Wechsel (`lock`) bleibt ein eigener, sichtbarer Schritt (`lock_server`, erst ab M5).
6. **Keine Geheimnisse:** Werte von Umgebungsvariablen, Tokens und Header-Werte werden nie angezeigt, nie gespeichert, nie ins Log geschrieben (nur Namen und „gesetzt/nicht gesetzt“).
7. **Gleiche Härtung wie bisher:** nur Loopback, Bearer-Token, Host/Origin/Sec-Fetch, strenge CSP, alle Texte aus Logs als Text, Größenlimits. Im Docker-Betrieb darf `--manage` einen beschreibbaren Policy-Mount bekommen (entschieden 01.12.2026); das ist ein bewusster, dokumentierter Gegenpol zum bisherigen `:ro`. Beschreibbar werden das Verzeichnis der Policy, das eigene `manage_dir` (empfohlen als benannter Volume) und, nur mit `--inbox`, das `state_dir` (`SPEC-manage.md` 9); das Audit-Log bleibt `:ro`, der Port bleibt `127.0.0.1:PORT:PORT`, und `--manage` im Container ist ein eigener, ausdrücklich gesetzter Start (nicht in der Demo-Compose-Datei).
8. **Grenzen offen sagen:** `docs/manage-limits.md` („Was die Einstellungsseite nicht kann“): schützt nicht gegen einen Prozess mit denselben Dateirechten, ersetzt kein Review der Policy, die Bestätigung im Terminal (`mcpwarden-gate apply-change`, kein Code in der Oberfläche) schließt nur HTTP-Angreifer aus, nicht einen Prozess mit eigenem Pseudoterminal und nicht ein Werkzeug, das das Terminal der Person steuert (`SPEC-manage.md` 0, 4.5).

### 3.3 Aufbau in Stufen

| Stufe | Inhalt | Abnahme |
|---|---|---|
| M1 | Spec `docs/SPEC-manage.md` (Bedrohungsmodell, Endpunkte, Datei- und Signaturformat, Fehlerfälle) | Review der Spec, bevor Code entsteht |
| M2 | Backend: Vorschlagsmechanismus, `apply` (Klick und `mcpwarden-gate apply-change`), `--manage`-Endpunkte, Änderungsprotokoll; **geteilt in M2a (Bibliothek ohne HTTP, CLI) und M2c (HTTP und Login), `docs/manage-limits.md` ist Lieferung von M2**; **nur `allow_tool`, `disallow_tool`, `add_egress`, `remove_egress`, `remove_server`**. `add_server`, Probe und Lock (M5), `set_tool_policy`, `set_limits`, `set_approval` (M4) folgen später (`SPEC-manage.md` 14) | Spec-Tester (blind), adversarial Review (Schwerpunkt: Erweitern per Klick und was ein Agent damit erreicht, CSRF, Race, Symlink, Pfadausbruch) |
| M3 | Oberfläche: Seite „Server“ und „Ziele“ (Vorschläge aus dem Log kommen mit dem Lernmodus, 4.2, nicht in M3) | Browsertest unter der CSP, Bedienung per Tastatur, Screenshots |
| M4 | Tools-und-Profile-Matrix, Freigaben (`set_approval`, `set_limits`, `set_tool_policy`) | wie M3 |
| M5 | `add_server`, Probe in Isolation, `lock_server` (erst nach zweiter Prüfung von `SPEC-manage.md` 8) | wie M3, plus Review der Probe-Isolation |
| M6 | Schalter für B5/B8/B10, Clients, Gesundheit | wie M3 |

## 4. Automatik: weniger Schritte für den Nutzer

### 4.1 Ein Befehl für alles: `mcpwarden-gate setup`
`init` + `add` für alle gefundenen Server (mit je einer Bestätigung) + Client-Config eintragen + Dashboard starten. Wer die Oberfläche bevorzugt, bekommt denselben Ablauf als Assistent in der Einstellungsseite. **Abnahme:** von einer frischen Maschine mit einer Claude-Desktop-Config bis zum ersten geprüften Tool-Aufruf in unter fünf Minuten, ohne eine TOML-Zeile zu schreiben (gemessen, mit Bildschirmaufnahme).

### 4.2 Lernmodus statt Raten
Das Gateway läuft eine Weile im **Beobachtungsmodus** (es blockiert weiter, was die Policy ohnehin verbietet, aber es protokolliert zusätzlich, was ein Profil zusätzlich bräuchte). Daraus entsteht ein Vorschlag (`derive` aus dem echten Log, das gibt es für Traces schon). Die Einstellungsseite zeigt ihn als Liste „Das hat Ihr Agent benutzt. Erlauben?“. Nichts wird ohne Bestätigung übernommen; erweiternde Punkte folgen Regel 3.

### 4.3 Client-Config automatisch umstellen
`mcpwarden-gate install-client` ersetzt in der Client-Config die Server-Einträge durch den Gateway-Aufruf: **mit Sicherungskopie, Unterschiedsansicht und Bestätigung**, nie ohne. Gleiches Verfahren wie `init` (atomar, kein Symlink-Folgen, nie `--force` auf fremde Configs). Rückbau mit `uninstall-client`.

### 4.4 Änderungen automatisch bemerken
Läuft ein Server nach einem Update anders (Tools, Beschreibung, Startbefehl), geht er schon heute in Quarantäne. Neu: die Oberfläche zeigt das als Hinweis „Server X hat sich geändert“ mit dem Unterschied und „Prüfen und übernehmen“. Optional ein wöchentlicher Lauf, der alle Server startet und Abweichungen meldet (Zusammenspiel mit `review` als CI-Prüfung).

## 5. Katalog bekannter Server (Voreinstellungen)

Eine geprüfte Datei `catalog/servers.toml` im Repo (**solange das Repo privat ist, nur selbst geprüfte Einträge**; Einträge aus der Gemeinschaft erst, wenn das Repo öffentlich ist und ein Review-Prozess in `CONTRIBUTING.md` steht): je bekanntem Server der Paketname, die **gepinnte Version**, Vertrauensstufe, und je Tool Wirkung, Label und Zielfelder (`recipient_args`, `path_args`). `add` nutzt sie für einen **brauchbaren Vorschlag** statt `allow = []`. Regeln:

- Jeder Eintrag ist **ein Vorschlag, den die Person bestätigt**, kein Freibrief; er gilt nur für die genau gepinnte Version (ein anderes Tool-Fingerprint = kein Treffer).
- Einträge entstehen aus echten Proben (`add` gegen die Version), nicht aus Annahmen; jeder hat einen Test, der den Fingerprint prüft.
- Start mit den häufigsten: Dateisystem, Git, Fetch, GitHub, Postgres/SQLite, Slack, Notion. Pro Eintrag die Grenzen des Servers in `docs/catalog-limits.md`.
- Dazu eine **Kompatibilitätsliste** (`docs/compat.md`): welche Server mit welcher Version getestet sind und was nicht ging. Ein Befehl `mcpwarden-gate compat <server>` prüft Protokollversion, Methoden und typische Stolpersteine (Node-Version, fehlende Umgebungsvariablen) und sagt klar, warum ein Server nicht startet. (Beispiel aus der Praxis: der Dateisystem-Server 2.x verlangt Node ≥ 24; heute sieht man nur einen Node-Absturz.)

## 6. Mehr Server erreichbar

### 6.1 OAuth für Remote-Server (B3a, zuerst von der HTTP-Server-Arbeit getrennt)
Heute scheitern Server, die nur einen OAuth-Login anbieten (hosted Notion, Linear, Atlassian). Das Gateway wird **OAuth-Client** gegenüber dem Upstream: Authorization Code mit PKCE, Loopback-Weiterleitung, Metadaten-Erkennung nach MCP-Spezifikation, Token **nicht** in der Policy, sondern in einer 0600-Datei im State-Verzeichnis (später Schlüsselbund), Erneuerung mit Refresh-Token, Widerruf. In der Einstellungsseite: „Mit … verbinden“ öffnet den Login im Browser; das Gateway zeigt nie ein Token an. Sicherheitsfragen für die Spec: Redirect-Validierung, `state`/PKCE, Token-Exfiltration über Header-Echo, SSRF bei Metadaten-URLs (die B1-Schutzmaßnahmen gelten weiter), Scope-Anzeige vor der Zustimmung. **Das ist der Schritt mit dem größten Zuwachs an erreichbaren Servern.**

### 6.2 HTTP-Server-Modus (B2) für Clients, die nur URLs nehmen
Das Gateway als Streamable-HTTP-Server, **zuerst nur Loopback** mit Bearer-Token, erst danach Netz-Betrieb mit OAuth (B3b). Der Beschluss vom 01.12.2026, das externe Security-Review vor B2/B3 zu überspringen, bleibt bestehen; deshalb: Loopback zuerst, Netz-Betrieb nur nach eigener adversarial Review und ausdrücklicher Freigabe.

### 6.3 Fehlende MCP-Methoden
`resources/subscribe` (Benachrichtigungen durchreichen und prüfen), `completion/complete`; Sampling und Roots **nach Policy** (B8, gebaut, wird geprüft); Fortschritt und Abbruch von Aufrufen. Jede Methode bekommt dieselben Kontrollen wie ein Tool-Aufruf (Labels, Bereinigung, Egress) und eine Grenzen-Seite.

### 6.4 Sandbox und Hook
B5 (Sandbox-Starter) und B10 (PreToolUse-Hook für Claude Code) nach Prüfung mergen und in die Einstellungsseite aufnehmen. Der Hook erlaubt, Claude-Code-Tools **ohne** Umkonfiguration jedes Servers zu mediieren.

## 7. Reihenfolge

```
V1 lokales Gate ┐
V2 B5/B8/B10 ──┼─> V4 Kernlogik herauslösen ─> M1 Spec ─> M2 Backend ─> M3 Seite Server/Ziele ─> M4 ─> M5
V3 Reviews ────┘                                   │
                                                   ├─> 4.1 setup, 4.3 install-client   (nutzen die Kernlogik)
                                                   ├─> 5 Katalog (parallel, braucht nur `add`)
                                                   ├─> 6.1 OAuth-Client (eigene Spec, parallel zu M2)
                                                   └─> 4.2 Lernmodus (nach M3, braucht die Vorschlagsliste)
6.2 HTTP-Server (Loopback) nach 6.1; 6.3 fortlaufend.
```

**Entschieden (01.12.2026): zuerst die Einstellungsseite.** V4 zuerst, weil alles andere denselben Code braucht; dann M1 bis M5. OAuth (6.1) folgt danach, kann aber als eigene Spec schon während M2 geschrieben werden (andere Dateien, anderer Agent). Der Katalog (5) läuft nebenher, weil er nur `add` braucht. V4 berührt `__main__.py` und kollidiert mit den Branches von B5, B8 und B10; deshalb **V2 vorher mergen**, sonst Rebase-Aufwand für alle.

## 8. Arbeitsweise und Abnahme

Wie bisher (`AGENTS.md`): Spec zuerst, Builder und Spec-Tester getrennt (der Tester liest die Umsetzung nicht), adversarial Review durch einen dritten Agenten, Fixer mit roten Tests zuerst, Merge nur bei grüner Suite. Jede Stufe liefert eine Grenzen-Seite (`docs/*-limits.md`). Für die Einstellungsseite zusätzlich ein Browsertest unter der strengen CSP und ein E2E mit echtem Fremdserver und Screenshots (`docs/e2e/`).

Messbare Ziele, damit „funktioniert mehr“ nicht Gefühl bleibt:

| Ziel | Messung |
|---|---|
| Erreichbare Server | Kompatibilitätsliste: Anzahl getesteter Server (Start: 8; Ziel nach OAuth: 15), je mit Version und Ergebnis |
| Zeit bis zum ersten geprüften Aufruf | Stoppuhr-Lauf auf frischer Maschine, Ziel unter 5 Minuten, ohne TOML-Zeile von Hand |
| Handarbeit | Anzahl manueller Dateiänderungen bis zum Betrieb: Ziel 0 (alles über `setup` oder die Seite) |
| Sicherheit | Keine Regel aus 3.2 ohne Test; kein „important“-Befund offen |

## 9. Entscheidungen beim Auftraggeber (entschieden am 01.12.2026)

| # | Frage | Entscheidung | Folge |
|---|---|---|---|
| 1 | Reihenfolge | **Zuerst die Einstellungsseite**, OAuth danach | V2 (B5/B8/B10 mergen) und V4 (Kernlogik herauslösen) vorziehen; OAuth-Spec darf parallel entstehen. |
| 2 | Bestätigung erweiternder Änderungen | **Klick im Dialog**, kein Terminal-Code | Restrisiko „Agent bedient die Seite“ ist akzeptiert und dokumentiert; Gegenmaßnahmen in 3.2 Regel 3 (Schalter `manage_confirm`, Audit-Eintrag, deutlicher Dialog, Dauerhinweis). Empfehlung des Autors war der Terminal-Code; der Schalter hält ihn mit einer Zeile Konfiguration nachrüstbar. |
| 3 | Katalog | **Nur selbst geprüfte Einträge, Repo bleibt privat** | Funktioniert ohne Veröffentlichung: der Katalog liegt im privaten Repo. Beiträge Dritter gibt es erst nach einer Veröffentlichung. |
| 4 | Docker | **`--manage` darf beschreibbar mounten** | Nur Policy- und State-Verzeichnis, Log bleibt `:ro`, Loopback-Port, eigener ausdrücklicher Start. |
| 5 | Sichtbarkeit des Repos, Namensprüfung | **Bleibt privat**; Namensprüfung (`mcp-warden` auf PyPI/npm vergeben) noch offen | Vor einer Veröffentlichung klären, nicht davor. |
