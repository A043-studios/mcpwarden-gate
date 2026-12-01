# D2 Limits: Ehrliche Grenzen der externen Verankerung

## Was D2 leistet

D2 schreibt den aktuellen Kettenkopf-Hash des Audit-Logs in eine externe, unveränderliche
Referenz (Datei oder Webhook). Wenn das lokale Audit-Log *nach der Verankerung* manipuliert
wird, stimmt der neu berechnete Kettenkopf nicht mehr mit dem Ankerwert überein.
`anchor --verify` deckt diese Abweichung auf.

---

## Was D2 nicht leistet

### 1. Kein Blockchain- oder Transparency-Log-Backend in Phase D2

D2 implementiert Filesystem-Anchor und HTTP-Webhook. Ein echtes Transparency-Log
(z. B. Certificate Transparency, Sigsum, Trillian) oder eine Blockchain-Verankerung
ist nicht implementiert. Die Manipulations-Nachweisbarkeit hängt davon ab, dass die
externe Referenz selbst unveränderlich ist. Eine Datei auf demselben Rechner ist
kein starker Beweis, wenn der Angreifer auch die Datei schreiben kann.

### 2. Filesystem-Anchor schützt nur gegen Manipulationen nach der Verankerung

Wenn das Log *vor* der ersten Verankerung manipuliert wird, gibt es keinen Beweis.
Je seltener verankert wird (großes `anchor_interval_seconds`), desto größer das
ungeschützte Zeitfenster. Für starke Garantien: häufig verankern (z. B. jede Minute)
und die Ankerdatei auf einem separaten, schreibgeschützten Medium speichern.

### 3. Filesystem-Anchor schützt nicht wenn der Angreifer beides kontrolliert

Wenn ein Angreifer das Audit-Log *und* die Ankerdatei(en) manipulieren kann, wird
kein Beweis erzeugt. Der Filesystem-Anchor erhöht den Aufwand für einen Angreifer,
liefert aber keinen kryptografisch starken Beweis. Für stärkere Garantien einen
Webhook an einen unabhängigen Server verwenden.

### 4. Webhook-Backend sendet Hashes an einen externen Server

Der externe Webhook-Server empfängt den Kettenkopf-Hash und die Eintragsanzahl.
Damit kann er (a) feststellen, wann verankert wurde und (b) bei häufigen Anfragen
Muster erkennen. Es werden keine Audit-Inhalte übertragen. Datenschutzprüfung
trotzdem empfohlen, wenn `anchor_webhook_url` auf einen Drittanbieter zeigt.

### 5. Kein automatischer Alarm

D2 gibt es keinen automatischen Mechanismus, der bei einer fehlschlagenden Prüfung
(`anchor --verify` → exit 1) einen Alarm auslöst. Die Prüfung muss aktiv angestoßen
werden (z. B. via Cron). Integration in ein Monitoring-System liegt beim Betreiber.

### 6. Kein Neuversuch bei Webhook-Fehlern

Wenn der Webhook-Aufruf scheitert, wird *kein* Neuversuch unternommen. Der Fehler
landet als `anchor_failed`-Ereignis im Audit-Log. Die nächste Verankerung erfolgt
erst nach `anchor_interval_seconds`. In dieser Zeit fehlt der externe Ankerwert.

### 7. Kettenkopf, nicht Merkle-Root

D2 verankert den Kettenkopf (Hash der letzten Log-Zeile), nicht eine Merkle-Root über
alle Einträge. Eine Merkle-Root würde es erlauben, einzelne Einträge zu beweisen ohne
den gesamten Log zu zeigen. Der Kettenkopf beweist nur, dass die gesamte Sequenz bis
zu diesem Punkt nicht verändert wurde.

---

## Empfehlungen

- Ankerdatei auf einem separaten, schreibgeschützten oder read-only-gemounteten Speicher
  ablegen (`anchor_dir` auf externes Medium zeigen lassen).
- Für operative Systeme `anchor_backend = "webhook"` mit einem unabhängigen Server
  verwenden.
- `anchor --verify` in Cron-Job einbauen und Exit-Code auswerten.
- Intervall an den Schutzbedarf anpassen: kurzes Intervall = kleines Zeitfenster.
