# SPEC-B8: Sampling und Roots unter Policy

## Ziel

Das Gateway blockt bisher `sampling/createMessage` und `roots/list`-Anfragen von Servern
pauschal. B8 ersetzt das Pauschalverbot durch eine serverindividuelle Richtlinie: Sampling
nur wenn die Policy es je Server erlaubt, jede erlaubte Anfrage optional über die
Approvals-Inbox.

---

## 1. Neue Felder in `ServerConfig` (policy.py / config.py)

| Feld                     | Typ            | Standard | Bedeutung |
|--------------------------|----------------|----------|-----------|
| `allow_sampling`         | `bool`         | `False`  | Sampling grundsätzlich erlaubt |
| `sampling_max_tokens`    | `int`          | `1000`   | Obergrenze für `maxTokens` in Anfragen |
| `sampling_allowed_models`| `list[str]`    | `[]`     | Glob-Liste erlaubter Modell-Hints (leer = alle) |
| `allow_roots`            | `bool`         | `False`  | Roots-Anfragen erlaubt |
| `roots`                  | `list[str]`    | `[]`     | Feste Root-URIs, die der Gateway zurückgibt |

TOML-Beispiel:

```toml
[servers.myserver]
command = [...]
allow_sampling = true
sampling_max_tokens = 500
sampling_allowed_models = ["claude-*", "gpt-4*"]
allow_roots = true
roots = ["file:///workspace", "git://project"]
```

---

## 2. Sampling (`sampling/createMessage` vom Server zum Client)

### 2.1 Blocking (Standard)

`allow_sampling = false` → Antwort `-32601` an den Server, Audit `sampling_blocked`.

### 2.2 Prüfungen bei `allow_sampling = true`

Reihenfolge:

1. **maxTokens kappen**: Wenn `params.maxTokens > sampling_max_tokens`, wird
   `params.maxTokens` auf `sampling_max_tokens` gesetzt (kein Fehler, still gecappt).

2. **Modell-Filter**: Wenn `sampling_allowed_models` nicht leer ist, werden die
   Modell-Hints aus `params.modelPreferences.hints[*].name` gegen die Glob-Liste
   geprüft. Wenn Hints angegeben und keiner passt → `-32603` + Audit `sampling_blocked`.
   Wenn keine Hints angegeben → durchgelassen (Client wählt Modell).

3. **Nachrichteninhalt filtern**: Die `messages` im Request werden mit `_filter_result`
   behandelt (Label U, Sanitisation + outbound-filter), bevor sie den Client erreichen.

4. **Audit `sampling_requested`** mit `args_sha256` (SHA-256 über maxTokens +
   Nachrichtenanzahl, nie Nachrichteninhalt), Felder: `server`, `args_sha256`.

5. **Approvals-Inbox** (wenn aktiv):
   - Request in Inbox stellen, auf Entscheidung warten.
   - Ablehnung → `-32603` + Audit `sampling_denied`.
   - Genehmigung → weiter zu Schritt 6.

6. **An Client weiterleiten**: Gateway sendet `sampling/createMessage` an den Client
   (als JSON-RPC-Anfrage über die Client-Verbindung) und wartet auf Antwort.
   - Timeout oder Fehler → `-32603` + Audit `sampling_denied`.
   - Erfolg → Ergebnis filtern (Label U, s. §2.3), dann Audit `sampling_granted`.

7. **Wenn Inbox nicht aktiv**: Bei `allow_sampling = true` wird die Anfrage direkt
   (nach Schritt 1–4) an den Client weitergeleitet, kein Approval-Schritt.

### 2.3 Ergebnis filtern

Das Ergebnis kommt vom Client und ist untrusted (Label U). `_filter_result` wird
angewendet, bevor es dem Server zurückgegeben wird.

---

## 3. Roots (`roots/list` vom Server)

### 3.1 Blocking (Standard)

`allow_roots = false` → Antwort `-32601` an den Server, Audit `roots_blocked`.

### 3.2 Bei `allow_roots = true`

Gateway gibt `{"roots": [{"uri": r} for r in config.roots]}` zurück — der Server
kann niemals die Client-Roots erweitern oder ersetzen. Felder außer `uri` werden
nicht mitgeschickt (minimalste Antwort). Audit `roots_served` mit `count`.

---

## 4. Neue Audit-Ereignisse

| Ereignis             | Felder                                    |
|----------------------|-------------------------------------------|
| `sampling_requested` | `server`, `args_sha256`                   |
| `sampling_granted`   | `server`                                  |
| `sampling_denied`    | `server`, `reason`                        |
| `sampling_blocked`   | `server`, (optional) `reason`             |
| `roots_blocked`      | `server`                                  |
| `roots_served`       | `server`, `count`                         |

---

## 5. Sicherheitsinvarianten

- **Fail-closed**: Ohne explizites `allow_sampling = true` bleibt Sampling geblockt;
  gleiches gilt für `allow_roots`.
- **Keine Argument-/Nachrichtenwerte im Audit**: Nur Hashes und Metadaten.
- **Roots vom Client werden ignoriert**: Der Server bekommt ausschließlich die in
  `config.roots` konfigurierten URIs.
- **Modell-Auswahl liegt beim Client**: Der Gateway schränkt per Glob-Liste ein, was
  der Server anfordern darf; der Client wählt das eigentliche Modell.
- **Thread-Safety**: Sampling-Anfragen werden in einem separaten Thread des Upstreams
  behandelt; der Gateway schützt Stdout-Zugriff und ID-Vergabe mit Locks.

---

## 6. Abnahmekriterien

1. `pytest -q -p no:cacheprovider --tb=no` grün (4490+, inkl. neue B8-Tests).
2. Ohne `allow_sampling = true` wird `sampling/createMessage` mit `-32601` beantwortet.
3. `maxTokens` wird auf `sampling_max_tokens` gecappt, wenn überschritten.
4. Modell außerhalb `sampling_allowed_models` → `-32603`.
5. Ohne `allow_roots = true` wird `roots/list` mit `-32601` beantwortet.
6. Mit `allow_roots = true` werden nur die konfigurierten `roots` zurückgegeben.
7. Alle genannten Audit-Ereignisse werden geschrieben.
