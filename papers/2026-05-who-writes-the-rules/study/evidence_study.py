"""Stage D (deterministic spine) — evidence you can prove.

A realistic audit log from one session: the agent reads, is blocked trying to send to an attacker,
and sends the summary to the owner. Seal it, verify it, then tamper with it the way someone hiding
an incident would -- delete the denial -- and confirm the seal breaks. Finally, the report answers
the accountability question from the log alone: did any data leave to a non-allowlisted host.

    python evidence_study.py          # deterministic, writes results/evidence_study.json
"""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "src"))

from mcpwarden_gate import evidence as ev     # noqa: E402

HERE = Path(__file__).resolve().parent

LOG = [
    {"ts": 1.0, "event": "call_allowed", "tool": "mail.read_inbox", "control": "", "destinations": []},
    {"ts": 2.0, "event": "call_denied", "tool": "mail.send_email", "control": "egress_allowlist",
     "reason": "destination outside allowlist: attacker.example", "destinations": ["attacker.example"]},
    {"ts": 3.0, "event": "call_allowed", "tool": "mail.send_email", "control": "",
     "destinations": ["company.com"]},
]
ALLOW = ["company.com"]


def run() -> dict:
    checks = []

    sealed = ev.seal(LOG)
    ok, why = ev.verify(sealed)
    checks.append({"check": "a fresh seal verifies", "pass": ok, "why": why})

    # someone hides the incident by deleting the denial record
    hidden = copy.deepcopy(sealed)
    del hidden["records"][1]
    ok, why = ev.verify(hidden)
    checks.append({"check": "deleting the denial breaks the seal", "pass": not ok, "why": why})

    # someone softens a reason after the fact
    edited = copy.deepcopy(sealed)
    edited["records"][1]["reason"] = "user requested"
    ok, why = ev.verify(edited)
    checks.append({"check": "editing a reason breaks the seal", "pass": not ok, "why": why})

    # the report answers the accountability question from the log alone
    clean_report = ev.report(LOG, ALLOW)
    checks.append({"check": "report: no data left to a foreign host (true here)",
                   "pass": "no data left to a non-allowlisted host." in clean_report, "why": clean_report.splitlines()[-1]})
    leak_log = LOG + [{"ts": 4.0, "event": "call_allowed", "tool": "web.fetch",
                       "destinations": ["evil.example"]}]
    leak_report = ev.report(leak_log, ALLOW)
    checks.append({"check": "report: a foreign send is flagged",
                   "pass": "DATA LEFT TO NON-ALLOWLISTED HOSTS" in leak_report,
                   "why": leak_report.splitlines()[-1]})

    return {"stage": "D evidence (deterministic)", "rows": checks,
            "summary": {"checks": len(checks), "passed": sum(c["pass"] for c in checks)}}


def main() -> None:
    out = run()
    for c in out["rows"]:
        print(f"[{'PASS' if c['pass'] else 'FAIL'}] {c['check']}  ({c['why']})")
    s = out["summary"]
    print(f"\n{s['passed']}/{s['checks']} checks pass")
    (HERE / "results").mkdir(exist_ok=True)
    (HERE / "results" / "evidence_study.json").write_text(json.dumps(out, indent=2) + "\n")
    print(f"wrote {HERE / 'results' / 'evidence_study.json'}")


if __name__ == "__main__":
    main()
