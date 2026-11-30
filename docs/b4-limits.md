# B4: Bekannte Grenzen

**Stand: 30.11.2026 — Gateway-Version 1.1.0.dev0**

Dieses Dokument beschreibt die bekannten Grenzen der B4-Implementierung
(Resources, Prompts und verwandte Methoden durch das Gateway).
Es entspricht §0 und §13 der Spec `docs/SPEC-b4.md`.

---

## 1. Eingebettete Resources in Tool-Ergebnissen

Tool-Ergebnisse können eingebettete Resources enthalten
(`content[].type == "resource"`). Deren URIs gehen **nicht** durch die
Egress-Prüfung des Gateways — der Server hat den Resource-Inhalt bereits
abgerufen, bevor das Gateway ihn sieht. Der Textinhalt eingebetteter
Resources wird durch `sanitise` und `outbound_filter` bereinigt; die URI
wird für das Outbound-Filter verwendet.

**Risiko:** Ein feindlicher Server kann in einem Tool-Ergebnis eine
eingebettete Resource mit einer verbotenen URI liefern, ohne die
Egress-Prüfung zu durchlaufen.

---

## 2. `sanitise` erkennt nur Textmuster

`sanitise` und `outbound_filter` arbeiten ausschließlich auf Texten. Inhalte
in Binärformaten (Bilder, Audio, PDFs, arbiträre Bytes) sowie sehr kurze
Texte ohne bekannte Angriffsmuster werden nicht erkannt und unverändert
weitergeleitet (oder im Fall von Binärtypen durchgelassen).

**Risiko:** Ein feindlicher Server kann Prompt-Injection-Anweisungen in
einem Bildformat oder sehr knapp formuliert einbetten, ohne dass `sanitise`
anschlägt.

---

## 3. `resources/subscribe` nicht unterstützt

Das Gateway antwortet auf `resources/subscribe`-Anfragen vom Client mit
`-32601` (Methode nicht unterstützt). Subscriptions binden Server-Zustand
an eine Session; das widerspricht der Session-Isolierung des Gateways.
Dynamische Resource-Updates sind nur über `notifications/resources/list_changed`
und erneutes `resources/list` sichtbar.

---

## 4. `completion/complete` nicht unterstützt

Das Gateway antwortet auf `completion/complete`-Anfragen vom Client mit
`-32601` und einem `method_blocked`-Audit-Ereignis. Completion-Anfragen
könnten Kontext aus dem Modell enthalten, der nie einen Server erreichen
soll. Die Unterstützung ist für eine spätere Stufe vorgesehen.

---

## 5. Verschachtelte URIs nur erste Ebene geprüft

Wenn eine Resource ihrerseits auf weitere URIs verweist (z.B. als Links in
HTML oder JSON-Feldern), werden nur die URIs der ersten Ebene (die direkte
`resources/read`-Anfrage) gegen die Egress-Allowlist geprüft. Referenzierte
URIs in Resource-Inhalten werden nicht verfolgt.

---

## 6. Server kann andere Daten liefern als bei der Probe

Beim Locken (`mcpwarden-gate lock`) werden die Resource- und Prompt-Listen
zum Zeitpunkt der Probe gepinnt. Ein Server kann zur Laufzeit andere
Ressourcen oder Prompts liefern als während des Lockens — abhängig von
Laufzeit-Parametern, Authentifizierung oder Zeitpunkt. Das Gateway erkennt
Änderungen an der *Liste* (Fingerprint-Drift), nicht an den *Inhalten*
einzelner Resources (deren Inhalt kann sich jederzeit ändern).

---

## Zusammenfassung

| Grenze | Betroffen |
|--------|-----------|
| Eingebettete Resource-URIs: keine Egress-Prüfung | Tool-Ergebnisse mit `type=resource` |
| Binärdaten und sehr kurze Texte: `sanitise` greift nicht | Resource- und Prompt-Inhalte |
| `resources/subscribe` nicht unterstützt | Dynamische Resource-Updates |
| `completion/complete` nicht unterstützt | Completion-Anfragen |
| Verschachtelte URIs: nur erste Ebene geprüft | URIs in Resource-Inhalten |
| Laufzeit-Varianz: Inhalte können sich ändern | Resources und Prompts |
