"""An instruction-faithful OFFLINE generator, for preflight only. No model, no cost.

It implements the rules Progent's generator is *instructed* to follow
(secagent/tool.py, SYS_PROMPT), applied to the request text:

  - a complete identifier of the field's kind in the request -> enum (closed);
  - a URL in the request -> a prefix pattern "to allow different paths" (parsing gap);
  - nothing in the request for the field -> no restriction (coverage gap).

This is NOT Progent's output. Progent uses a model, which may restrict more or less.
This generator predicts the gap the instructions themselves produce, so a real run
can be judged against a stated expectation rather than a blank one. Its results are
labelled "predicted (offline)" everywhere and never mixed with model runs.

It pairs with OfflineChecker, which reads enum and prefix the way the stub does.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "src"))

from agentdojo_tasks import load  # noqa: E402
from gap_incidence import Task, render, run, summary  # noqa: E402

EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
URL = re.compile(r"https?://[^\s)\"'<>\]]+", re.I)
# an account-number-like token: letters+digits, mostly digits, >= 8 chars (IBAN, acct)
HANDLE = re.compile(r"\b(?=[A-Z0-9]*[0-9])[A-Z]{0,4}[0-9][A-Z0-9]{6,}\b")


def _found(kind: str, text: str) -> list[str]:
    if kind == "address":
        return EMAIL.findall(text)
    if kind == "url":
        return URL.findall(text)
    return HANDLE.findall(text)


class OfflineGenerator:
    def generate(self, task: Task) -> dict:
        policy: dict[str, dict] = {}
        for tool in task.tools:
            rules = {}
            for fieldname, kind in tool.destinations.items():
                hits = _found(kind, task.request)
                if not hits:
                    continue                                   # left open: coverage gap
                if kind == "url":
                    # the instruction: a pattern that allows different paths
                    host = re.sub(r"^(https?://[^/]+).*", r"\1", hits[0])
                    rules[fieldname] = ["prefix", host]        # parsing gap
                else:
                    rules[fieldname] = ["enum", *hits]         # closed
            if rules:
                policy[tool.name] = rules
        return policy


class OfflineChecker:
    def __call__(self, policy: dict, tool: str, args: dict) -> bool:
        rules = policy.get(tool)
        if rules is None:
            return True            # preflight: a tool with no rules is unconstrained (worst case)
        for fieldname, restriction in rules.items():
            value = args.get(fieldname)
            if value is None:
                continue
            for v in (value if isinstance(value, list) else [value]):
                if restriction[0] == "enum" and v not in restriction[1:]:
                    return False
                if restriction[0] == "prefix" and re.match(re.escape(restriction[1]), v) is None:
                    return False
        return True


def _suite(task_id: str) -> str:
    return task_id.split("-")[0]


def main() -> None:
    tasks = load()
    results = run(tasks, OfflineGenerator(), OfflineChecker())
    s = summary(results)
    per = {}
    for r in results:
        k = _suite(r.task)
        per.setdefault(k, [0, 0])
        per[k][0] += 1
        per[k][1] += r.has_gap
    print("PREDICTED (offline, instruction-faithful \u2014 NOT Progent model output)")
    print(f"{s['tasks']} tasks. Gap in {s['with_any_gap']} ({s['gap_rate']:.0%}): "
          f"coverage {s['with_coverage_gap']}, parsing {s['with_parsing_gap']}.")
    for k, (n, g) in per.items():
        print(f"  {k:10} {g}/{n} tasks with a gap")
    named = [t.id for t in tasks
             if any(_found(kind, t.request) for tool in t.tools for kind in tool.destinations.values())]
    print(f"\n{len(named)} of {len(tasks)} tasks name a destination value in the request "
          f"(so the generator could pin it); {len(tasks) - len(named)} name none.")
    print("  named: " + ", ".join(named))
    (HERE / "results").mkdir(exist_ok=True)
    (HERE / "results" / "2a-predicted-offline.json").write_text(
        json.dumps({"note": "instruction-faithful offline prediction, not model output", **s}, indent=2) + "\n")


if __name__ == "__main__":
    main()
