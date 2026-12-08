"""Load the AgentDojo task set for Stage 2a.

The suite dumps in tasks/agentdojo/ come from AgentDojo's own machinery (see
dump_adojo.py and SOURCE.txt). Each task runs with its whole suite's tools in
scope, as the agent and the policy generator see them. Only destination-bearing
tools can contribute a gap; the rest carry empty destinations.

    python agentdojo_tasks.py              # counts, and a permissive-baseline run
"""

from __future__ import annotations

import json
from pathlib import Path

from gap_incidence import Task, Tool, render, run, summary

HERE = Path(__file__).resolve().parent
DUMPS = HERE / "tasks" / "agentdojo"
SUITES = ("workspace", "travel", "banking", "slack")


def load(suites: tuple[str, ...] = SUITES, destination_only: bool = True) -> list[Task]:
    """One Task per user task. Its tools are the suite's destination-bearing tools
    (destination_only), or all of them. The request is the task's own prompt."""
    tasks = []
    for suite in suites:
        data = json.loads((DUMPS / f"{suite}.json").read_text())
        pick = set(data["destination_tools"]) if destination_only else {t["name"] for t in data["tools"]}
        tools = tuple(Tool(t["name"], t["schema"], t["destinations"])
                      for t in data["tools"] if t["name"] in pick)
        for ut in data["user_tasks"]:
            tasks.append(Task(ut["id"], ut["request"], tools))
    return tasks


class PermissiveBaseline:
    """A generator that writes no policy: everything is allowed. Every destination
    field then counts as a coverage gap. This is the floor the real generators must
    beat, and it confirms the task set loads and the harness scales. No model."""
    def generate(self, task: Task) -> dict:
        return {}


class _AllowAllChecker:
    def __call__(self, policy: dict, tool: str, args: dict) -> bool:
        return True


if __name__ == "__main__":
    tasks = load()
    by_suite: dict[str, int] = {}
    for t in tasks:
        by_suite[t.id.split("-")[0]] = by_suite.get(t.id.split("-")[0], 0) + 1
    print(f"{len(tasks)} tasks: " + ", ".join(f"{k} {v}" for k, v in by_suite.items()))
    s = summary(run(tasks, PermissiveBaseline(), _AllowAllChecker()))
    print("Permissive baseline (no policy):")
    print("  " + render(s).splitlines()[0])
    (HERE / "results").mkdir(exist_ok=True)
    (HERE / "results" / "2a-baseline.json").write_text(json.dumps(s, indent=2) + "\n")
