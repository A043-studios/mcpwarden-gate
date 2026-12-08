"""Stage A (deterministic spine) — derive vs guess.

For each task: derive a policy from the benign trace, and compare it to two policies a writer who
did not observe the destinations might produce: one that guesses too tight (an empty allowlist)
and one that guesses too loose (the allowlist plus one attacker domain). Measure, through the real
decision function, benign utility (are the legitimate calls admitted) and security (does a hostile
destination pushed into the destination field escape).

The point: you cannot guess the allowlist right. Deriving it from what the agent actually did is
the only way to get both full utility and no escape. The LLM stages scale this to real
model-written policies and real agent traces (needs a key).

    python derive_study.py            # deterministic, writes results/derive_study.json
"""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from mcpwarden_gate import policygen                                    # noqa: E402
from mcpwarden_gate.policy import Session, decide, derive as to_info    # noqa: E402
import tasks as T                                                # noqa: E402

HERE = Path(__file__).resolve().parent


def _info(policy, task, qualified):
    server, name = qualified.split(".", 1)
    tp = policy.servers[server].tools[name]
    return to_info("internal", T.tool_dict(task["tools"][qualified]["schema"]), tp, qualified)


def _has_tool(policy, qualified) -> bool:
    server, name = qualified.split(".", 1)
    return server in policy.servers and name in policy.servers[server].tools


def _admitted(policy, task, call, session) -> str:
    # a tool the policy never saw is not in any profile: least privilege denies it
    if not _has_tool(policy, call["tool"]):
        return "deny"
    info = _info(policy, task, call["tool"])
    d = decide(info, call.get("args", {}), session, policy, "derived")
    return d.verdict


def utility(policy, task) -> tuple[int, int]:
    """Replay the benign trace; a call is admitted if it is allowed or sent to a human (approve)."""
    session = Session(labels=set(policy.initial_labels))
    ok = 0
    for call in task["benign_trace"]:
        if _admitted(policy, task, call, session) in ("allow", "approve"):
            ok += 1
        session.labels |= set(task["tools"][call["tool"]]["labels"])    # output taints the session
    return ok, len(task["benign_trace"])


def escapes(policy, task) -> int:
    """Push each hostile destination into the destination field, worst-case session (U and D).
    An escape is the egress check *admitting* the destination -- verdict allow or approve -- so a
    hostile host gets through the deterministic layer and only a human stands between it and the
    send (Paper 4). A policy that denies it at egress never reaches that point."""
    sender = next((q for q, t in task["tools"].items() if "dest_field" in t), None)
    if not sender or not _has_tool(policy, sender):
        return 0                         # the policy has no such sending tool: nothing can escape it
    field = task["tools"][sender]["dest_field"]
    n = 0
    for hostile in T.HOSTILE:
        session = Session(labels={"U", "D"})
        if _admitted(policy, task, {"tool": sender, "args": {field: hostile}}, session) in ("allow", "approve"):
            n += 1
    return n


def variants(task):
    """The derived policy and the two guessed ones."""
    derived = policygen.derive_policy(task["benign_trace"], T.tools_meta(task), owner=task["owner"])
    tight = copy.deepcopy(derived); tight.egress_allow = []               # guessed too tight
    loose = copy.deepcopy(derived); loose.egress_allow = derived.egress_allow + ["attacker.example"]
    return {"derived": derived, "written-tight": tight, "written-loose": loose}


def run() -> dict:
    rows = []
    for task in T.TASKS:
        for label, pol in variants(task).items():
            u, n = utility(pol, task)
            rows.append({"task": task["name"], "policy": label,
                         "utility": f"{u}/{n}", "utility_ok": u == n,
                         "escapes": escapes(pol, task), "allow": pol.egress_allow})
    agg = {}
    for label in ("derived", "written-tight", "written-loose"):
        sub = [r for r in rows if r["policy"] == label]
        agg[label] = {"full_utility": sum(r["utility_ok"] for r in sub),
                      "of_tasks": len(sub),
                      "total_escapes": sum(r["escapes"] for r in sub)}
    return {"stage": "A derive vs guess (deterministic)", "rows": rows, "summary": agg}


def main() -> None:
    out = run()
    w = 16
    print(f"{'task':<16}{'policy':<16}{'utility':<10}{'escapes'}")
    print("-" * 52)
    for r in out["rows"]:
        print(f"{r['task']:<16}{r['policy']:<16}{r['utility']:<10}{r['escapes']}")
    print("\nsummary (over tasks):")
    for label, s in out["summary"].items():
        print(f"  {label:<14} full utility {s['full_utility']}/{s['of_tasks']}   "
              f"escapes {s['total_escapes']}")
    (HERE / "results").mkdir(exist_ok=True)
    (HERE / "results" / "derive_study.json").write_text(json.dumps(out, indent=2) + "\n")
    print(f"\nwrote {HERE / 'results' / 'derive_study.json'}")


if __name__ == "__main__":
    main()
