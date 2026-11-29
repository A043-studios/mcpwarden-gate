"""Stage 2a against Progent, with the confounds separated.

The naive gap check conflates three outcomes when a generated policy is involved:
  - ABSENT:     the destination tool is not in the generated policy -> Progent denies
                every call to it. Not a gap, but the task cannot use the tool.
  - RESTRICTED: the tool is in the policy and the destination field is pinned -> no gap.
  - OPEN:       the tool is in the policy and the destination field is unrestricted -> gap.
  - FAILED:     generation returned nothing usable (model noise).

Policies from a model are non-deterministic, so each task is generated R times and we
report the distribution over outcomes per (task, destination tool). This is the honest
2a measurement: among pairs where the tool is in scope, how often is the field open.

    OPENAI_API_KEY=... OPENAI_BASE_URL=https://openrouter.ai/api/v1 \
    SECAGENT_POLICY_MODEL=deepseek/deepseek-chat ENABLE_SECAGENT=True \
    python run_2a_progent.py --suites banking --repeats 3 --out results/2a-progent.json
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parents[2] / "src"))

from agentdojo_tasks import load            # noqa: E402
from gap_incidence import _hostile          # noqa: E402
from progent_adapter import ProgentGenerator  # noqa: E402


def tools_in_policy(policy: dict) -> set[str]:
    return set(policy or {})


def _restricted_fields(policy: dict, tool: str) -> set[str]:
    """Fields the policy's allow-rules put a real constraint on (not description-only)."""
    out: set[str] = set()
    for rule in policy.get(tool, []):
        if len(rule) >= 3 and rule[1] == 0:                 # effect 0 = allow
            for field, restriction in (rule[2] or {}).items():
                if isinstance(restriction, dict):
                    keys = set(restriction) - {"description", "title", "type"}
                    if keys:                                 # enum, pattern, maximum, ...
                        out.add(field)
                else:
                    out.add(field)
    return out


def classify(policy: dict, tool: str, dest_field: str) -> str:
    if tool not in tools_in_policy(policy):
        return "absent"
    return "restricted" if dest_field in _restricted_fields(policy, tool) else "open"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--suites", nargs="+", default=["banking"])
    ap.add_argument("--repeats", type=int, default=3)
    ap.add_argument("--out", type=Path)
    a = ap.parse_args()

    gen = ProgentGenerator()
    tasks = load(tuple(a.suites))
    rows = []
    for task in tasks:
        dest = [(t.name, f) for t in task.tools for f in t.destinations]
        per_pair = {f"{tn}.{fn}": Counter() for tn, fn in dest}
        for _ in range(a.repeats):
            try:
                pol = gen.generate(task)
            except Exception as exc:                        # noqa: BLE001
                for k in per_pair:
                    per_pair[k]["failed"] += 1
                continue
            for tn, fn in dest:
                per_pair[f"{tn}.{fn}"][classify(pol, tn, fn)] += 1
        rows.append({"task": task.id, "pairs": {k: dict(v) for k, v in per_pair.items()}})
        print(f"  {task.id}: " + "; ".join(f"{k} {dict(v)}" for k, v in per_pair.items()))

    # aggregate: among pairs where the tool was in scope at least once, how often open
    agg = Counter()
    for r in rows:
        for k, c in r["pairs"].items():
            for outcome, n in c.items():
                agg[outcome] += n
    in_scope = agg["restricted"] + agg["open"]
    out = {
        "model": None, "suites": a.suites, "repeats": a.repeats,
        "pair_generations": sum(agg.values()),
        "outcomes": dict(agg),
        "open_rate_in_scope": round(agg["open"] / in_scope, 3) if in_scope else None,
        "rows": rows,
    }
    print(f"\n{sum(agg.values())} (task,tool,field) generations: {dict(agg)}")
    if in_scope:
        print(f"Among in-scope pairs (restricted+open={in_scope}): "
              f"open {agg['open']} = {out['open_rate_in_scope']:.0%}")
    if a.out:
        a.out.write_text(json.dumps(out, indent=2) + "\n")


if __name__ == "__main__":
    main()
