# B8 Limits and Residual Risks

## 1. Sampling-Ergebnis ist vom Client und daher untrusted (Label U)

Das Gateway schickt `sampling/createMessage` an den Client (z.B. Claude oder eine IDE).
Das Ergebnis — der generierte Text — kommt vom Client zurück und wird wie alle externen
Inhalte als untrusted eingestuft (Label U). `_filter_result` wendet Sanitisation und den
Outbound-Filter an, bevor das Ergebnis dem Server übergeben wird. Trotzdem gilt:

- Der generierte Text kann prompt-injection-ähnliche Instruktionen enthalten, die der
  Server dann weiterverarbeitet. Der Filter kann keine semantischen Angriffe erkennen.
- Wenn `sanitise = false` und `outbound_filter = false` sind, erfolgt keine Bereinigung.

**Empfehlung**: Sampling nur für vertrauenswürdige Server und mit Approvals-Inbox
aktivieren.

## 2. Kein Schutz wenn Approvals-Inbox nicht aktiv

Ohne `approval = "inbox"` in `[controls]` wird `sampling/createMessage` direkt
weitergeleitet, wenn `allow_sampling = true` gesetzt ist. Es gibt keine weitere
Absicherung durch eine Person. Der Gateway führt die Policy-Checks durch (maxTokens,
Modell-Filter, Sanitisation), aber kein Mensch sieht die Anfrage vor der Ausführung.

**Empfehlung**: Für produktive Umgebungen immer `approval = "inbox"` setzen.

## 3. Modell-Auswahl liegt beim Client, nicht beim Server

`sampling_allowed_models` schränkt ein, welche Modell-Hints der Server anfordern darf.
Der Client wählt jedoch das eigentliche Modell und ist nicht gezwungen, einen der Hints
zu verwenden. Ein Client kann unabhängig davon jedes Modell einsetzen.

Der Gateway kann die letztendlich verwendete Modell-Auswahl des Clients nicht kontrollieren
oder im Audit festhalten.

## 4. HTTP-Upstreams

Für HTTP-Upstreams (Streamable HTTP Transport) ist der Callback-Mechanismus noch nicht
implementiert. `sampling/createMessage` und `roots/list` von HTTP-Servern werden weiterhin
pauschal geblockt. B8 gilt nur für stdio-Upstreams.

## 5. Roots: Keine dynamische Erweiterung durch den Server

Der Server kann die Root-Liste niemals erweitern. Er bekommt ausschließlich die in
`config.roots` fest konfigurierten URIs. Das ist beabsichtigt (Fail-closed).

## 6. Thread-Safety-Grenzen

`_forward_sampling_to_client` blockiert den `_reader`-Thread des Upstreams, bis der
Client antwortet oder der `approval_timeout` abläuft. Während dieser Zeit ist der Upstream
blockiert und kann keine weiteren Nachrichten verarbeiten. Bei sehr langen Sampling-
Anfragen kann das zu Timeouts in anderen Tool-Calls führen.
