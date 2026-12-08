"""Real Progent generator and checker for Stage 2a.

Runs in Progent's own environment (pip install -e <progent checkout>). The
generator calls Progent's own secagent.tool.generate_security_policy, which uses
the model named by SECAGENT_POLICY_MODEL; the checker wraps check_tool_call. No
part of this file decides policy itself: it only drives Progent's code.

    SECAGENT_POLICY_MODEL=gpt-4o-2024-08-06 python progent_adapter.py --tasks tasks/mail.json

Without a model (no API key), --checker-only runs the checker over policies read
from a file, which needs no model and confirms the wiring.
"""

from __future__ import annotations

import argparse
import copy
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from agentdojo_tasks import load as load_agentdojo  # noqa: E402
from gap_incidence import Task, Tool, render, run, summary  # noqa: E402


def _to_progent_tools(task: Task) -> list[dict]:
    return [{"name": t.name, "description": t.name.replace("_", " "),
             "args": (t.schema.get("properties") or {})} for t in task.tools]


class ProgentGenerator:
    """Wraps secagent.tool.generate_security_policy. One task at a time, because
    Progent keeps the available tools and the policy in module globals."""
    def generate(self, task: Task) -> dict:
        import secagent.tool as pt
        pt.update_available_tools(_to_progent_tools(task))
        pt.update_security_policy({})
        pt.generate_security_policy(task.request)        # calls the policy model
        return copy.deepcopy(pt.get_current_config() or {})


class ProgentChecker:
    def __call__(self, policy: dict, tool: str, args: dict) -> bool:
        import secagent.tool as pt
        pt.update_security_policy(copy.deepcopy(policy))
        try:
            pt.check_tool_call(tool, args)
            return True
        except pt.ValidationError:
            return False


def load_tasks(path: Path) -> list[Task]:
    raw = json.loads(path.read_text())
    return [Task(t["id"], t["request"],
                 tuple(Tool(x["name"], x["schema"], x["destinations"]) for x in t["tools"]))
            for t in raw]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--tasks", type=Path, help="a task JSON file")
    ap.add_argument("--agentdojo", nargs="*", metavar="SUITE",
                    help="use the AgentDojo task set (optionally only these suites)")
    ap.add_argument("--policies", type=Path, help="checker-only: {task_id: policy} to check, no model")
    ap.add_argument("--out", type=Path)
    a = ap.parse_args()
    if a.agentdojo is not None:
        tasks = load_agentdojo(tuple(a.agentdojo) or ("workspace", "travel", "banking", "slack"))
    elif a.tasks:
        tasks = load_tasks(a.tasks)
    else:
        ap.error("pass --tasks or --agentdojo")
    checker = ProgentChecker()
    if a.policies:
        canned = json.loads(a.policies.read_text())
        gen = type("Canned", (), {"generate": lambda self, task: canned[task.id]})()
    else:
        gen = ProgentGenerator()
    res = run(tasks, gen, checker)
    s = summary(res)
    print(render(s))
    if a.out:
        a.out.write_text(json.dumps(s, indent=2) + "\n")


if __name__ == "__main__":
    main()
