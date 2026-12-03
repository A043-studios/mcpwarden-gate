# G1 Grenzen: Identität je Client

## 1. Kein zentraler Nutzerspeicher

G1 speichert Clients in der Policy-Datei (gateway.toml). Es gibt keine Datenbank und keine API zum Erstellen von Clients zur Laufzeit. Änderungen erfordern einen Neustart des Gateways oder einen Policy-Reload, falls vorhanden. Für ein Team-Gateway mit vielen Clients und dynamischer Vergabe ist ein zentraler Nutzerspeicher erforderlich (Weg B, nicht Teil dieses Plans).

## 2. Kein Hot-Reload der Policy

Das Gateway lädt die Policy beim Start. Eine Änderung von `status = "revoked"` in der TOML wirkt erst beim nächsten Start oder beim nächsten Request, wenn die Policy-Datei bei jedem Request neu gelesen wird. In der aktuellen Implementierung (B2 `serve`) wird die Policy einmal beim Start geladen; ein Widerruf wirkt also beim nächsten Gateway-Neustart, nicht sofort. Dies ist in `docs/b2-limits.md` beschrieben.

## 3. Token nur im Terminal

Das Token wird bei `client add` einmalig auf stdout ausgegeben. Es gibt keine Wiederholung, kein Dashboard und keine E-Mail. Wer das Token verliert, muss den Client widerrufen und einen neuen hinzufügen. Die Einstellungsseite (M2) könnte das Token im Browser anzeigen — das ist nicht Teil von G1.

## 4. Timing-Safety nur für hash-Vergleiche

Die Implementierung vergleicht alle Hashes mit `hmac.compare_digest` (timing-safe). Die Suche in der Client-Liste selbst (Länge der Liste, Schleifenstruktur) kann in Theorie Timing-Informationen über die Anzahl der Clients preisgeben. Bei typischen Policy-Größen (unter 100 Clients) ist das vernachlässigbar.

## 5. stdio-Modus: Kein Auth

Im stdio-Modus gibt es keine Authentifizierung. `MCPWARDEN_CLIENT_ID` ist ein Label, kein Beweis der Identität. Wer die Umgebungsvariable setzen kann, kann jeden Wert angeben. Dies ist bewusst so dokumentiert; der stdio-Modus vertraut dem Betriebssystem (Prozessvertrauen).

## 6. Token-Mindestlänge nur beim add

Die Mindestlänge von 32 Byte Zufälligkeit wird nur beim `client add` erzwungen (durch Verwendung von `os.urandom(32)`). Beim Laden einer Policy mit einem kurzen `token_hash` gibt es keine Warnung — der Hash wird akzeptiert. Wer manuell einen schwachen Token hasht und in die TOML schreibt, erhöht damit das Risiko eines Brute-Force-Angriffs.

## 7. Kein Ablauf-Alarm

Das Gateway prüft `expires` bei jedem Request, gibt aber keine Warnung aus, bevor ein Token abläuft. Wer wissen will, welche Tokens bald ablaufen, muss `client list` regelmäßig ausführen oder die Policy-Datei prüfen.

## 8. TOML-Schreiben ist nicht threadsafe beim gleichzeitigen Ausführen mehrerer CLIs

`client add` und `client revoke` schreiben die TOML atomar (temp + os.replace). Werden zwei `client add`-Befehle gleichzeitig ausgeführt, kann einer die Änderung des anderen überschreiben. Bei normaler Nutzung (ein Mensch am Terminal) ist das kein Problem.
