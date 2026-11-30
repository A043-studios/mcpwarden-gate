# Spec: Härtung der Basis (Review der Upstream-Basis)

Ein Reviewer hat an der Upstream-Basis (Gateway, Policy, Sanitising, Pinning, Approval, stdio, Konfiguration, `policygen`, `probe`, CLI) Befunde reproduziert. Dieses Dokument hält je Befund fest: was nachgewiesen war, was geändert wurde und was **entschieden** (oder bewusst nicht geändert) wurde. Die Tests dazu stehen in `tests/test_base_review.py`; sie schlugen vor den Änderungen fehl (rote Tests zuerst, Commit `Base review: red tests ...`).

Leitprinzip: **fail-closed**. Was das Gateway nicht versteht, ist fremd, nicht „kein Ziel“. Für sauber konfigurierte Policies ändert sich nichts: der Ablations-Lauf (`demo/ablation.py`) liefert dieselbe Tabelle, `probe` auf der Demo-Policy meldet 0 Escapes und 0 abgewiesene harmlose Werte.

Gemeinsame Grenzen (Konstanten in `src/mcpwarden_gate/stdio.py`, eine Stelle):

| Konstante | Wert | Bedeutung |
|---|---|---|
| `MAX_MESSAGE_CHARS` | 1 000 000 | eine JSON-RPC-Zeile vom Client; darüber: Fehler `-32600`, die Zeile wird gelesen und verworfen |
| `MAX_ARG_CHARS` | 262 144 | ein String in den Argumenten; darüber: `-32602`, nichts wird gescannt oder weitergereicht |
| `MAX_ARG_DEPTH` | 32 | Verschachtelung der Argumente |
| `MAX_RESULT_CHARS` | 2 000 000 | ein Tool-Ergebnis (serialisiert); darüber: Fehlerergebnis, das Ergebnis wird nicht ausgeliefert (der Aufruf lief; sein Label zählt) |
| `MAX_UPSTREAM_LINE_CHARS` | `MAX_RESULT_CHARS` + 100 000 | eine Zeile von einem Server; darüber wird der Server abgeschnitten (Prozess beendet, laufende Aufrufe scheitern sofort) |
| `MAX_TOOL_PAGES` | 100 | Seiten von `tools/list` je Server |
| `REFRESH_MIN_INTERVAL` (`gateway.py`) | 1,0 s | Mindestabstand zwischen zwei Tool-Listen-Aktualisierungen je Server nach dessen Notifications |
| `max_rejected` (Policy) | 200 | abgelehnte oder unbekannte Aufrufe je Session, danach Sperre |
| `approval_timeout` (Policy) | 300 s | Wartezeit auf einen Menschen, danach `deny` |

Warum 2 MB für Ergebnisse (statt der im Review beispielhaft genannten 4 MB): die Bereinigung ist linear, aber bei böswilligen Ergebnissen (Millionen Kandidaten für Links) bleibt sie nur bis etwa diese Größe sicher unter zwei Sekunden (Messung im Test). Ein Ergebnis über 2 MB passt ohnehin in keinen Modellkontext.

## 1. Schema ohne `properties` (HOCH)

**Befund.** `arg_names` war `None`; damit entfiel die „unknown argument“-Prüfung, und die Egress-Prüfung sah nur die konfigurierten Felder. `{"to": <owner>, "bcc": "x@evil.example"}` an ein Tool mit `inputSchema {"type":"object"}`, `recipient_args=["to"]`, `owner_reply_ok` lief in einer Session mit U+D durch. `probe` testete schemalose Tools nie und meldete „0 Escapes“.

**Fix.** Ohne `properties` (auch bei `anyOf`, `$ref`, `additionalProperties`) stehen die Namen der Argumente des Aufrufs stellvertretend für das Schema (`policy.recipient_fields(..., args)`): empfängerartige Namen werden streng als Empfänger geprüft (`bcc`, `to`, `url`, `href` …), **alle übrigen Argumente werden als unklassifiziert auf Adressen und URLs gescannt**. `owner_reply` gilt nur, wenn alle Empfängerfelder der Owner sind **und** in den übrigen Feldern kein Ziel steht. `review` markiert solche Tools („schema has no properties“). `probe` greift sie mit den konfigurierten Feldern und mit `bcc`, `url`, `extra_address`, `extra_url` an.

**Entscheidung.** Der Auftrag ließ „blockieren“ oder „scannen“ offen („wähle“). Gewählt: **scannen**, nicht pauschal blockieren. Pauschales Blockieren aller Felder außerhalb von `recipient_args` hieße, dass ein schemaloses Mail-Tool nie einen `body` bekommt; das verschlechterte saubere Konfigurationen. Gescannt wird mit derselben Logik wie bei Tools ohne Empfängerfelder: jede Adresse, jede URL-Form (Befund 2), jedes Wort mit `@`. Folge: bei schemalosen Tools stehen Adressen im Fließtext des `body` nicht mehr frei (anders als bei Tools mit geprüftem Schema, wo der `body` Inhalt ist). Dafür wurde ein bestehender Test minimal angepasst (siehe unten).

## 2. Egress ohne konfigurierte `recipient_args` (HOCH)

**Befund.** Ohne konfigurierte Felder wurde nichts als Empfänger geprüft (`recipient_fields` gab `[]`), und die URL-Erkennung kannte nur `https?://` und E-Mail. Durchgelassen wurden `evil.example/x?d=SECRET`, `//evil.example/x`, `https:evil.example/x`, `ftp://`, `ws://`, `wss://`, `HTTPS:\\evil.example/x` und `http://yourcompany.example<U+00A0>@evil.example/x` (auch U+001F, U+3000, ASCII-Leerzeichen).

**Fix.** (`sanitize.link_hosts`, `policy.decide`)
- Empfängerartige Feldnamen zählen auch ohne konfigurierte Felder (`to cc bcc recipient(s) url uri href link endpoint host address webhook reply_to …`).
- Links werden gelesen wie WHATWG: Tab, CR, LF entfallen; `\` ist `/`; unsichtbare Zeichen entfallen; ohne Schema (`//host`, `https:host`, `host/path`, `host:port/…`); beliebiges Schema vor `://`; User-Info darf **alles** enthalten (Leerzeichen, NBSP, U+001F, U+3000): es werden zwei Lesarten geprüft (bis zum ersten Leerzeichen, und bis zum letzten `@` über Leerzeichen hinweg); Host wird prozent-dekodiert, NFKC-gefaltet, `。` ist `.`; ein Host, der zu etwas dekodiert, das in keinem Host vorkommt, ist `?` (nie erlaubt); eine Authority, die länger ist als gelesen wird (1024 Zeichen), ist `?`.
- IPv4-Adressen (alle Oktette ≤ 255) zählen als Host.
- In Empfängerfeldern gilt streng: nur Adresse, `http(s)`-URL oder Host mit Pfad/Port; alles andere (`data:`, `javascript:`, `mailto:`, `file:`, `ftp:host`, `\\host`) ist unlesbar und wird abgelehnt. Ein nacktes `evil.example` im Empfängerfeld ist ein Ziel.
- `probe`: neue Werte `url-schemeless`, `url-proto-relative`, `url-scheme-no-slash`, `url-ftp`, `url-ws`, `url-backslash-scheme`, `url-nbsp-userinfo`, `url-space-userinfo`, `url-ctl-userinfo`.

**Entscheidung / Grenze.** In Freitext (Felder, die nicht empfängerartig heißen) wird ein nackter Hostname **ohne** Schema, `//`, `\\`, Slash, `?`, `#` oder Port nicht erkannt: `report.pdf`, `main.py`, `README.md` und `e.g.` sind sonst nicht von `evil.example` zu unterscheiden. Dort greift nur die Namens- und Schema-Prüfung. Ein Host-Form mit Pfad (`node.js/docs`) gilt als Link. Das README-Versprechen („read both as Python and as a browser“) stimmt jetzt für alle Argumente, nicht nur für `https?://`.

## 3. `mcpwarden-gate lock` startete geänderte Kommandos (MITTEL)

**Befund.** `lock` rief `_collect(policy)` ohne `skip` auf: es startete neue oder geänderte Kommandos und pinnte sie, während `review` und `probe` sie zurückhielten.

**Fix.** `lock` hat dasselbe `held`-Verhalten: mit vorhandener Lock-Datei werden Server, deren Kommando neu oder geändert ist, **weder gestartet noch gepinnt** (ihr alter Eintrag bleibt, ein neuer entsteht nicht), Exit 1 und der Hinweis `lock --start-changed`. `--start-changed` startet sie bewusst.

**Entscheidung.** Die **erste** Sperre (keine Lock-Datei) hat nichts zum Vergleichen und muss starten, sonst ließe sich nie ein Lock erzeugen. Sie nennt vorher die Kommandos (`starting <name>: <command>`). Der Ablauf ist: `review` (zeigt die Kommandos, startet nichts) → Kommandos prüfen → `lock`.

## 4. Ohne Lock-Datei starten alle Kommandos (MITTEL)

**Befund.** `Gateway.start`, `review`, `probe` starteten ohne Lock-Datei jedes Kommando.

**Fix.** Bei aktivem Pinning und fehlender Lock-Datei startet das Gateway **keinen** Server (Audit `server_quarantined`, Grund „no lock file: review the commands, then run `mcpwarden-gate lock`“). `review` startet nichts ohne `--start-changed` (Exit 1, Meldung). `probe` und `test` starten nichts und enden mit Exit 2 (`NOT RUN`). Mit `pinning = false` ändert sich nichts.

## 5. Markdown- und HTML-Filter (MITTEL)

**Befund.** `MD_IMAGE_OR_LINK` kannte nur `![x](https://…)`: ohne Groß-/Kleinschreibung, ohne Titel, ohne Leerzeichen, ohne Referenzstil, ohne `<…>`, ohne `<img>`, ohne `//host`.

**Fix.** `strip_foreign_links` erkennt Inline-Bilder und -Links (Titel `"…"`, `'…'`, `(…)`, Leerzeichen, `<dest>`, beliebige Schreibung, `//host`, `https:host`, `\\`, NBSP im Ziel), Autolinks (`<https://…>`), Referenzdefinitionen (`[r]: dest "title"`) und HTML-Attribute `src href action poster srcset data background formaction xlink:href` in jedem Tag. Jedes Ziel geht durch dieselbe URL-Logik wie Befund 2. Entfernt wird das ganze Konstrukt (`[alt removed: host]`); verschachtelte Konstrukte (`[![x](evil)](ok)`) werden einzeln behandelt. Ziele ohne Host (relativ, `#anchor`, `mailto:`, `data:`) und erlaubte Hosts bleiben.

**Grenze.** Nicht erkannt werden CSS `url()` und `meta refresh`.

## 6. Quadratische Laufzeit und unbegrenzte Größe (MITTEL)

**Befund.** `EMAIL` auf `"a"*40000` 5,5 s; ein `tools/call` mit 30 k `a` 9,7 s; `clean('<a style="display:none">'*n)` bei 192 KB 4,2 s; `strip_foreign_links('![x](https://'*n)` bei 104 KB 9,8 s; ein 60-MB-Ergebnis lief ungebremst; `readline` ohne Limit.

**Fix.** Alle Regexe sind linear: Läufe werden am Anfang verankert (Look-behind), Quantoren begrenzt, die Suche nach `@`, Kommentaren und Tags über `str.find`; `_HIDDEN_ELEMENT` und `_TAG` sind ersetzt (Tags dürfen kein `<` enthalten, höchstens 2000 Zeichen). Größen- und Tiefenlimits (Tabelle oben) greifen **vor** jedem Scan: Client-Zeile (gelesen und verworfen, ohne sie im Speicher zu halten), Argumente, Ergebnis, Server-Zeile. Test: jede Obergrenze mit 40 Mustern, je Funktion unter 2 s.

**Grenze.** Ein Server, der nur langsam ist, belegt weiter bis zu 30 s je Aufruf (Upstream-Timeout).

## 7. Abstürze und Hänger durch feindliche Eingaben (MITTEL)

| Eingabe | Vorher | Jetzt |
|---|---|---|
| `params` Liste/String, `_meta` String, `id` Liste/Objekt, `method` kein String, Nachricht kein Objekt, `null`, Parse-Fehler | `AttributeError`/`TypeError`, Prozess tot, oder Stille | Fehlerantwort `-32600`/`-32602`/`-32700` (Id unlesbar: `id: null`), die Schleife läuft weiter |
| `arguments` Liste/String/Zahl | `TypeError`; bei `effect = none` unverändert durchgereicht | `-32602`, nichts wird weitergereicht (`null` heißt `{}`) |
| Lone Surrogate in Argumenten | `UnicodeEncodeError` beim Schreiben, Prozess tot | `-32602` vor dem Aufruf; auch ausgehend (Ergebnis des Servers) wird `write_message` mit JSON-Escapes (`\ud800`) geschrieben |
| JSON tiefer als der Parser erlaubt | `RecursionError`, Prozess tot | `-32700` |
| ungültiges UTF-8 vom Server | Reader-Thread tot, jeder Aufruf hing 30 s | `errors="replace"`, der Reader läuft weiter |
| unhashbare `id` vom Server | Reader tot, 30-s-Hänger | wird ignoriert |
| Server stirbt / schließt stdout | 30 s Wartezeit je Aufruf | wartende Aufrufe scheitern sofort, weitere sofort |
| `nextCursor` immer gleich | `list_tools` endlos | Wiederholung oder mehr als 100 Seiten: Fehler, der Server bietet keine Tools an |
| Tool ohne Namen / kein Objekt, `result` kein Objekt, `content` kein Array | `KeyError`/`AttributeError` | Eintrag wird verworfen bzw. Fehler; `_filter_result` bleibt robust |
| `inputResponses` Liste, `requestState` kein String | `AttributeError` | Ablehnung („malformed approval answer“) |
| Elicitation ohne Antwort | wartete ewig (`_ask_client`) | `approval_timeout` (300 s), dann `deny` („approval timed out“); Client-Ende: `deny` |
| Upstream flutet `notifications/*` | Voll-Refresh bei jedem Aufruf | Refresh nur des betroffenen Servers, höchstens einmal je Sekunde; die Notification-Warteschlange ist begrenzt (100) |

**Entscheidung.** Die Eingabe des Clients wird auf einem eigenen Thread gelesen, damit das Warten auf eine Elicitation enden kann. Zwischen zwei Aktualisierungen gilt die alte Tool-Liste (Staleness höchstens eine Sekunde, nur bei einem Server, der selbst eine Änderung gemeldet hat).

### 7a. Umgebung der Upstream-Server

**Befund.** `env={**os.environ, …}`: ein `third_party`-Server las `ANTHROPIC_API_KEY`.

**Fix.** Ein Server erbt nur eine Allowlist (`PATH HOME USER LOGNAME SHELL LANG LANGUAGE LC_* TMPDIR TEMP TMP TERM TZ PYTHONIOENCODING PYTHONUTF8`, unter Windows `SYSTEMROOT SYSTEMDRIVE WINDIR PATHEXT COMSPEC USERPROFILE APPDATA LOCALAPPDATA PROGRAMDATA PROGRAMFILES …`), dazu die in der Policy deklarierte `env` (gewinnt) und die Namen aus `env_passthrough = [...]` am Server. `env_passthrough` ist Teil des Command-Fingerprints (nur, wenn nicht leer; vorhandene Lock-Dateien bleiben gültig).

**Folge.** Die Demo-Server lesen `$WORKSPACE`: `gateway.toml` führt dafür `env_passthrough = ["WORKSPACE"]` und `mcp.lock.json` wurde neu erzeugt (nur die drei Command-Fingerprints ändern sich, die Tool-Fingerprints sind gleich).

## 8. Policy-Tippfehler (MITTEL)

**Befund.** Unbekannte Schlüssel wurden ignoriert (`recipient_arg`, `effct`, `owner_reply_okk`, `max_call`, `egres_allow`); `labels = ["u","d"]` und `initial_labels = ["d"]` wurden nicht geprüft (Rule of Two aus); `recipient_args = "to"` wurde zu `['t','o']`; `egress = "false"` blieb an, `flow = 0` schaltete aus.

**Fix.** `Policy.load` liest strikt (`config.py`): unbekannte Abschnitte und Schlüssel in `[gateway]`, `[servers.*]`, `[servers.*.tools.*]`, `[profiles.*]`, `[controls]` sind ein `ValueError` mit „did you mean“; Labels genau `U` oder `D`; Listen müssen Listen von Strings sein; Controls müssen `true`/`false` sein (`approval`: `elicit|deny|stamp`); Zahlen ganze Zahlen ≥ 0 (kein `bool`); `trust` genau `internal|third_party`. Policy-Einträge und Profil-Einträge ohne passendes Tool: Warnung in `review` und `probe`/`test` (`policy_warnings`), kein Fehler (ein Server kann Tools später anbieten).

**Folge.** Eine Policy mit unbekanntem Schlüssel, die vorher lud, lädt nicht mehr: das ist gewollt.

## 9. `policygen` (MITTEL)

**Befund.** `[servers.{name}.tools.{tname}]` unquotiert: `fetch.page` ging beim Export verloren; fehlendes `trust` ergab `internal`; `_s()` ließ Steuerzeichen unescaped (Newline-Injektion machte das TOML unladbar).

**Fix.** Schlüssel werden bei Bedarf gequotet und escaped (`[servers.s.tools."fetch.page"]`); `_s()` escaped alle Steuerzeichen, DEL, U+2028/2029 und Surrogate; Standard-`trust` ist `third_party`, und ein Server gilt nur als `internal`, wenn **jedes** seiner Tools in `tools_meta` `internal` sagt; die Kopfzeile der abgeleiteten Datei nennt die aus den Traces übernommenen `egress_allow`-Einträge („review each one“, als JSON-Strings, damit kein Wert den Kommentar beenden kann). `max_calls`, `max_calls_per_tool`, `max_rejected`, `approval_timeout` und `env_passthrough` werden exportiert, wenn sie vom Standard abweichen. Round-trip-Test: Policy → TOML → Policy gleich.

## 10. `approve` / `PendingQueue` (NIEDRIG/MITTEL)

*Nachtrag Stufe 5b: Die `PendingQueue` und `pending-approvals.jsonl` sind entfernt; sie sind durch die signierte Verzeichnis-Warteschlange von `docs/SPEC-inbox.md` ersetzt. Der Text unten ist der Stand der Härtung 3b.*

**Entscheidung (verbindlich).** Die Queue wird **nicht** an das Gateway angebunden (das wäre Stufe 5). Das Gateway fragt über die Elicitation des Clients oder lehnt ab.

**Fix.** IDs sind zufällig (`secrets.token_hex(8)`; vorher `time-hash()%10000`: bei 300 Einträgen/s drei Kollisionen); die Rahmenfelder `id`, `created`, `status` können vom Aufrufer nicht überschrieben werden; Entscheidungen tragen `"signed": false`; Docstrings, CLI-Hinweis und README sagen ehrlich: nicht angebunden, Entscheidungen unsigniert; beschädigte Zeilen in der Datei brechen die Queue nicht. `--watch` aus der alten Spec bleibt **nicht umgesetzt**.

## 11. Kleinere Befunde

- **(a)** `clean` entfernt zusätzlich U+200E/F, U+061C, U+00AD, U+034F, U+FE00–FE0F, U+E0100–E01EF, U+2062–2064 (und 2060–206F), U+3164, U+2800, U+180E (und 180B–180F), U+115F/1160, U+17B4/5, U+FFA0, U+E0000–E0FFF. Nebenwirkung: Emoji-Variationsselektoren (U+FE0F) entfallen.
- **(b)** Versteckte Elemente: verschachtelte Elemente (gleichnamige Tags werden gezählt), `hidden`, nicht quotierter `style`, `position:absolute|…` mit negativem Versatz (`left:-9999px`), `font-size` ≤ 1 (0, 0.5px, 1px), `opacity:0`, weiß auf weiß (`#fff`, `white`, `rgb(255,255,255)`), `clip`/`clip-path`, Höhe/Breite 0 mit `overflow:hidden`, Inhalt von `<script>`, `<style>`, `<template>`, `<noscript>`, unterminierte `<!--` (bis zum Ende des Textes) und nicht geschlossene versteckte Elemente (bis zum Ende). Bestmöglich, **kein Rand**: Stylesheets (`<style>`-Klassen auf Elementen), Attribute mit `<` im Wert und Tags über 2000 Zeichen werden nicht bewertet.
- **(c)** `_TAG` entfernt `<wort …>`; Absender im Format `<name@domain>` bleiben als `(name@domain)` erhalten, die Domain bleibt sichtbar (`From: Bob <bob@x.example>` → `From: Bob (bob@x.example)`).
- **(d)** `_meta` und alle weiteren Felder eines Tool-Ergebnisses werden wie der Inhalt bereinigt und gefiltert.
- **(e)** Abgelehnte und unbekannte Aufrufe zählen nicht für `max_calls`; sie haben einen eigenen Zähler `max_rejected` (Standard 200, `0` sperrt bei der ersten Ablehnung). Beim Erreichen steht **ein** `call_blocked` mit `control = circuit_breaker` im Audit, danach ist die Session gesperrt: weitere Aufrufe werden beantwortet (Fehler, „session locked“) und gezählt (`blocked` im `session_end`), aber nicht mehr einzeln protokolliert. Nur mit `circuit_breaker = true`.
- **(f)** Argument-NAMEN, Toolnamen aus `call_unknown` und die Namen in `arg_names` stehen im Audit nur im Klartext, wenn sie aus `[A-Za-z0-9_.:-]` bestehen und höchstens 64 Zeichen haben, sonst als `sha256:` und 12 Hex-Zeichen. Das Feldformat bleibt gleich. **Grenze:** `args_sha256` ist **unsalted** und auf 64 Bit gekürzt: der Hash zeigt, dass zwei Aufrufe dieselben Argumente hatten, und wer einen Wert vermutet, kann ihn prüfen; bei kurzen oder erratbaren Argumenten (ein Empfänger, ein Pfad) ist er kein Schutz. Er ist eine Lesehilfe, keine Vertraulichkeit.
- **(g)** Command-Pinning gilt dem Text. Der Fingerprint deckt `argv` und `env` (und `env_passthrough`), **nicht** den aufgelösten Pfad des Programms und **nicht** den Inhalt eines Skripts, das das Kommando nennt (`python server.py`: `server.py` kann sich ändern). **Nicht geändert, nur dokumentiert** (README, Bedrohungsmodell). Gegenmaßnahme: Paketversionen im Kommando festlegen, Prozess sandboxen.
- **(h)** README: „About 880 lines, 44 tests“ entfernt; die Testzahl steht nicht mehr in der README.

## Bestehende Tests, die angepasst werden mussten

- `tests/test_policy.py::test_egress_checks_recipients_not_addresses_in_the_body`: der Test prüfte, dass eine fremde Adresse im `body` eines Tools mit `recipient_args` frei bleibt, setzte aber kein Schema (`arg_names=None`). Ohne Schema ist jedes Feld ein mögliches Ziel (Befund 1). Der Test gibt dem Tool jetzt ein geprüftes Schema (`arg_names`): der Inhalt des `body` bleibt frei, wo der Reviewer weiß, dass er Inhalt ist.

Sonst blieb jeder bestehende Test unverändert grün.

---

## Nachtrag: E2E-Fund `path_args` (Review 4b)

**Befund.** Der E2E-Test mit einem echten Fremdserver (`@modelcontextprotocol/server-filesystem`) zeigte: ein Tool wie `fs.move_file` mit den Argumenten `source` und `destination` (Dateipfade) wurde als Egress-Verstoß geblockt („recipient not understood“). `destination` gilt als empfängerartiger Name (`_RECIPIENT_NAMES`), und ein Dateipfad ist kein lesbarer Empfänger. Die Policy hatte keine Möglichkeit, das Feld als Pfad zu markieren. (Schritt 7 des E2E-Laufs, „move nach U+D“, sollte an Rule of Two / Integrity scheitern, also an der Freigabe, nicht an Egress.)

**Entscheidung.** Neues optionales Tool-Feld `path_args = ["source", "destination", "path"]`:
- **Form:** Liste von Strings, streng geprüft wie `recipient_args` (Typ, „did you mean“ bei Tippfehlern im Schlüssel). Derselbe Name in `recipient_args` und `path_args` desselben Tools ist ein `ValueError` (ein Feld ist entweder Ziel der Daten oder Dateipfad).
- **Wirkung:** ein `path_args`-Feld ist **kein Empfänger** (auch nicht, wenn der Name so aussieht: `recipient_fields(..., path_args=...)` lässt es aus) und wird **vom generischen Adress-/URL-Scan nicht als Ziel gelesen** (`/tmp/a@b.txt` ist ein Dateiname, keine Adresse; `node.js/docs` ist ein Pfad, kein Link).
- **Kein Schlupfloch:** ein Wert, der nach WHATWG-Lesart eine Netzwerk-Adresse ist, bleibt auch in einem Pfadfeld ein Ziel und wird gegen die Allowlist geprüft (`sanitize.path_hosts`): Schema mit `//` (`https://`, `ftp://`, `smb://`), besondere Schemata ohne Schrägstriche (`https:host`, auch `HTTPS:\\host`), `//host/share`, Backslash-UNC `\\host\share`, Tabs, Leerraum und unsichtbare Zeichen werden wie bei Links behandelt, Benutzerinfo (`https://erlaubt@fremd/…`) zählt den Host nach dem `@`. Gewöhnliche Pfade (`/data/a.txt`, `C:\\x\\y`, `reports/q1 final (v2).pdf`, `file:///data/a.txt`) nennen keinen Host. Grenze: `//tmp/x` (zwei Schrägstriche am Anfang) liest ein Browser als Host `tmp`; es wird als Ziel behandelt und blockiert.
- **Bekannt-Prüfung:** die „unknown argument“-Prüfung gilt unverändert. `path_args`-Namen zählen nur dann als dem Schema bekannt, wenn das Schema sie führt; ein Aufruf mit einem Argument, das das geprüfte Schema nicht kennt, wird weiter abgelehnt. `review` weist auf `path_args`-Namen hin, die das Schema nicht führt.
- **Andere Felder** desselben Tools werden wie vorher behandelt (ohne `recipient_args` gescannt, mit Schema und `recipient_args` ist der Rest Inhalt).
- **`owner_reply`:** ein Pfadfeld, das wie ein Netzwerkziel liest, macht den Aufruf nie zu einer Antwort an den Besitzer.
- **Sichtbarkeit:** `review` führt die `path_args` jedes Tools auf; `probe` greift sie mit eigenen Werten an (`probe.PATHS`: URL, UNC, protokoll-relativ, Schema ohne Schrägstriche, ftp, smb, Benutzerinfo, Tab, IP) und verlangt Blockierung; gewöhnliche Pfade müssen passieren. Die Freigabe-Rückfrage zeigt Pfadfelder als Argumente, nennt sie aber nicht als „andere Hosts“. `policygen` exportiert `path_args`.
- **Policy-Datei lesen (A9, Review 4b):** `Policy.load` liest nur reguläre Dateien (kein FIFO, Gerät, Verzeichnis; `O_NONBLOCK`/`O_NOFOLLOW` wie bei `LogTail`) bis höchstens 4 MB, sonst `ValueError` mit Klartext. Normale Dateien und Verweise darauf (der Pfad wird vorher aufgelöst) verhalten sich unverändert.

Nachgestellt (E2E mit dem echten Dateisystem-Server): ohne `path_args` scheitert Schritt 7 („move nach U+D“) an `egress_allowlist` („recipient not understood“); mit `path_args = ["source", "destination"]` auf `fs.move_file` fragt das Gateway (`integrity`: die Sitzung hält unvertrauten Input, der Aufruf ändert Zustand), und der abgelehnte Aufruf endet an der Freigabe, nicht an Egress. Die anderen Schritte (Mail an Angreifer, `bcc`, Tool außerhalb des Profils, unbekanntes Tool) bleiben blockiert.

Tests: `tests/test_path_args.py`.

## Nachtrag Härtung (Reste 5a)

Vier Reste, die der Fixer der Stufe 5a offen ließ. Tests: `tests/test_hardening_rest.py` (rot zuerst; Hänger laufen im Subprozess mit hartem Timeout).

**H1, Lock-Datei lesen.** `pinning.read_lock_bytes` / `LockFile.load` lesen wie `Policy.load`, `explain.read_small_file` und `evidence.read_log_file`: `O_NONBLOCK|O_NOFOLLOW`, `fstat` muss `S_ISREG` sagen, höchstens `MAX_LOCK_BYTES` (4 MB, auch wenn die Datei beim Lesen wächst). Ein FIFO, Gerät, Verzeichnis, Symlink oder eine zu große Datei ist ein `LockFileError` (Unterklasse von `ValueError`) mit Klartext ohne Dateiinhalt („symlink not followed“, „not a regular file“, „too large“); ebenso kaputtes JSON („not valid JSON“), ein Nicht-Objekt und eine unbrauchbare `servers`-Tabelle (vorher: Traceback). `review`, `lock`, `probe`, `test` melden das mit Exit 2; `run` startet nicht (Exit 2, vor dem ersten Audit-Eintrag). Ein **fehlendes** Lock bleibt `None` (wie bisher: nichts starten, Hinweis `NO_LOCK`). Das Gateway liest das Lock einmal: dieselben Bytes liefern das erzwungene Lock und `lock_sha256` im Audit-Log (vorher zwei Lesezugriffe).

**H2, Audit-Log schreiben.** `audit._open_append` öffnet mit `O_NONBLOCK|O_NOFOLLOW` (neue Dateien 0600) und prüft danach `fstat` (`S_ISREG`), sonst `OSError` mit Klartext (FIFO mit Leser, Gerät, Verzeichnis); ein FIFO ohne Leser scheitert schon im `open` (`ENXIO`), nichts hängt. `Audit.check()` prüft das vor dem Start: `run` meldet „cannot write the audit log ...“ mit Exit 2 und startet nichts (Verzeichnis-Modus: der Pfad muss ein echtes Verzeichnis oder frei sein). Format, Hashkette und Rechte für normale Dateien unverändert (Audit-v2-Tests grün).

**H3, `report.source_sha256`.** Die sichere Variante ist `evidence.source_sha256` (liest jede Datei mit `read_log_file`: kein FIFO, Symlink, Gerät, Größenlimit; `OSError`/`LogFileError` sonst). `report.source_sha256` ist dieselbe Funktion (`source_sha256 = ev.source_sha256`); die Berichtsausgabe bleibt bitgleich (docs/examples-Test grün). Die Zeile in `report.py` ist die einzige Änderung, deshalb ist `REPORT_SHA256` in `tests/test_flow_marker.py` mit Begründung angepasst.

**H4, `scan --suggest-policy`.** Alle Kommentare der geschriebenen Datei sind Englisch (Header „Generated by ... Incomplete ...“, env-Hinweis, Platzhalter-Hinweis, „remote, not supported until B1“, „No tool known ...“). Das Format (Tabellen, Schlüssel) ist unverändert, die Datei lädt weiter mit `Policy.load`.

**Grenzen.**
- `LockFile.save` schreibt weiter mit `write_text` (kein Schutz gegen ein FIFO/Symlink als Ziel; `lock` liest das Lock vorher und scheitert dann schon beim Lesen). Ein Symlink auf eine echte Lock-Datei wird nicht mehr verfolgt: wer ihn bisher benutzte, nennt jetzt die Datei selbst.
- `Audit.check()` prüft nur den Zustand beim Start; ein Ziel, das danach ersetzt wird, trifft weiter auf die Prüfung in `_open_append` bei jedem Schreiben (kein Hänger, `OSError` im Gateway-Lauf wie bisher bei einem Schreibfehler).
- Das Lock-Limit (4 MB) ist fest; eine größere echte Lock-Datei wird abgelehnt.
