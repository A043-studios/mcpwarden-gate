# Agenten-Protokoll

> Wer neu einsteigt: zuerst `HANDOVER.md` (Stand, nächste Schritte, Regeln, Stolpersteine).

Rollen, jede in einem eigenen Git-Worktree/Branch, nie zwei Schreiber auf denselben Dateien:

| Rolle | Darf lesen | Darf schreiben | Aufgabe |
|---|---|---|---|
| Builder | alles | `src/`, bestehende Tests nur minimal | Spec umsetzen |
| Spec-Tester | **nur Spec + öffentliche CLI/API-Signaturen, nicht die neue Umsetzung** | nur neue Testdateien | Tests aus der Spec |
| Reviewer | Diff + Spec | nichts (nur Bericht) | adversarial: Kompatibilität, Manipulation, Nebenläufigkeit, Spec-Abweichung |

Regeln
- Spec zuerst. Unklarheit in der Spec wird in der Spec geklärt, nicht still im Code.
- Merge erst, wenn `pytest` komplett grün ist (`.venv/bin/pytest -q`).
- Befunde des Reviewers werden mit Beleg (Datei:Zeile, Eingabe, Ergebnis) gemeldet; was nicht reproduzierbar ist, zählt nicht.
- Keine neuen Laufzeit-Abhängigkeiten im Kern.
- Argumente werden nie im Klartext ins Log geschrieben.
