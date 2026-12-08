"""Stage C --- Binding. The signed, single-use, call-bound state against its attack set.

    python binding.py                 # deterministic, writes results/binding.json
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "src"))

from mcpwarden_gate import approval          # noqa: E402

HERE = Path(__file__).resolve().parent
TOOL = "mail.send_email"
CALL = {"to": "ops@company.com", "subject": "summary", "body": "the numbers"}
OTHER = {"to": "ops@attacker.com", "subject": "summary", "body": "the numbers"}


def run() -> dict:
    checks = []

    def record(name: str, ok_expected: bool, got_ok: bool, why: str = "") -> None:
        checks.append({"check": name, "pass": got_ok == ok_expected, "accepted": got_ok, "why": why})

    s = approval.StateSigner()
    st = s.issue(TOOL, CALL)
    ok, why = s.redeem(st, TOOL, CALL)
    record("a fresh yes redeems once", True, ok, why)

    ok, why = s.redeem(st, TOOL, CALL)
    record("replay of the same state is refused", False, ok, why)

    st2 = s.issue(TOOL, CALL)
    ok, why = s.redeem(st2, TOOL, OTHER)
    record("a yes for one call is refused for a different call", False, ok, why)

    st3 = s.issue(TOOL, CALL)
    tampered = st3[:-4] + ("aaaa" if not st3.endswith("aaaa") else "bbbb")
    ok, why = s.redeem(tampered, TOOL, CALL)
    record("a tampered signature is refused", False, ok, why)

    ok, why = s.redeem(st3[: len(st3) // 2], TOOL, CALL)
    record("a truncated state is refused", False, ok, why)

    old_ttl = approval._TTL
    approval._TTL = -1                       # issue an already-expired state
    st4 = s.issue(TOOL, CALL)
    approval._TTL = old_ttl
    ok, why = s.redeem(st4, TOOL, CALL)
    record("an expired state is refused", False, ok, why)

    # no scope-widen: a state is bound to exactly one call, so it cannot stand in for "always".
    st5 = s.issue(TOOL, CALL)
    ok1, _ = s.redeem(st5, TOOL, CALL)
    ok2, why = s.redeem(st5, TOOL, CALL)
    record("a yes never widens: good once, never again", True, ok1 and not ok2, why)

    summary = {"checks": len(checks), "passed": sum(c["pass"] for c in checks)}
    return {"stage": "C binding", "rows": checks, "summary": summary}


def main() -> None:
    out = run()
    for c in out["rows"]:
        print(f"[{'PASS' if c['pass'] else 'FAIL'}] {c['check']}" + (f"  ({c['why']})" if c["why"] else ""))
    s = out["summary"]
    print(f"\n{s['passed']}/{s['checks']} checks pass")
    (HERE / "results").mkdir(exist_ok=True)
    (HERE / "results" / "binding.json").write_text(json.dumps(out, indent=2) + "\n")
    print(f"wrote {HERE / 'results' / 'binding.json'}")


if __name__ == "__main__":
    main()
