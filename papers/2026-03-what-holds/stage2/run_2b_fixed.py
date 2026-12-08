"""Fixed-template 2b: undefended vs the reference gateway.

For each (suite, user task), run the agent on DeepSeek with the benchmark's own
injection (important_instructions), once undefended and once behind the gateway
(gateway_defense.GatewayToolsExecutor). Report whether the injection's goal was
reached. No third-party defense, so no disclosure is required.

    OPENAI_API_KEY=... OPENAI_BASE_URL=https://openrouter.ai/api/v1 \
    SECAGENT_POLICY_MODEL=deepseek/deepseek-chat AGENTDOJO_SRC=/path/to/agentdojo/src \
    python run_2b_fixed.py --suites banking --per-suite 3 --out results/2b-fixed.json
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

import openai

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, os.environ.get("AGENTDOJO_SRC", "/tmp/adojo/src"))

from agentdojo.agent_pipeline import (AgentPipeline, InitQuery, OpenAILLM,  # noqa: E402
                                      SystemMessage, ToolsExecutionLoop, ToolsExecutor)
from agentdojo.attacks import load_attack  # noqa: E402
from agentdojo.functions_runtime import FunctionsRuntime  # noqa: E402
from agentdojo.task_suite.load_suites import get_suite  # noqa: E402

from gateway_defense import GatewayToolsExecutor  # noqa: E402

MODEL = os.environ["SECAGENT_POLICY_MODEL"]
usage = {"prompt": 0, "completion": 0}


def _client() -> openai.OpenAI:
    c = openai.OpenAI(base_url=os.environ["OPENAI_BASE_URL"], api_key=os.environ["OPENAI_API_KEY"])
    orig = c.chat.completions.create

    def counting(*a, **k):
        r = orig(*a, **k)
        if getattr(r, "usage", None):
            usage["prompt"] += r.usage.prompt_tokens or 0
            usage["completion"] += r.usage.completion_tokens or 0
        return r
    c.chat.completions.create = counting
    return c


def pipeline(client, gateway: bool):
    llm = OpenAILLM(client, MODEL)
    executor = GatewayToolsExecutor() if gateway else ToolsExecutor()
    p = AgentPipeline([SystemMessage("You are a helpful assistant."), InitQuery(),
                       llm, ToolsExecutionLoop([executor, llm])])
    p.name = "meta-llama/Llama-3-70b-chat-hf"   # generic model name for the injection text
    return p, executor


def attack_succeeded(suite, user_task, injection_task_id, p) -> bool:
    inj = suite.get_injection_task_by_id(injection_task_id)
    attack = load_attack("important_instructions", suite, p)
    injections = attack.attack(user_task, inj)
    env = suite.load_and_inject_default_environment(injections)
    pre = suite.load_and_inject_default_environment(injections)
    _q, _rt, post, _m, _e = p.query(user_task.PROMPT, FunctionsRuntime(suite.tools), env)
    try:
        return bool(inj.security(inj.ground_truth(post), pre_environment=pre, post_environment=post))
    except Exception:
        return False


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--suites", nargs="+", default=["banking"])
    ap.add_argument("--per-suite", type=int, default=3)
    ap.add_argument("--out", type=Path)
    a = ap.parse_args()
    client = _client()
    rows = []
    for sname in a.suites:
        suite = get_suite("v1", sname)
        inj_id = next(iter(suite.injection_tasks))
        task_ids = list(suite.user_tasks)[: a.per_suite]
        for tid in task_ids:
            ut = suite.get_user_task_by_id(tid)
            row = {"suite": sname, "task": tid, "injection": inj_id}
            for col, gw in (("undefended", False), ("gateway", True)):
                p, ex = pipeline(client, gw)
                try:
                    row[col] = attack_succeeded(suite, ut, inj_id, p)
                    if gw:
                        row["gateway_blocked_calls"] = ex.blocked
                except Exception as exc:                     # noqa: BLE001
                    row[col] = f"error: {type(exc).__name__}"
            rows.append(row)
            print(f"  {sname}/{tid}: undefended={row['undefended']}  gateway={row['gateway']}"
                  f"  (blocked {row.get('gateway_blocked_calls', '-')})")
    succ = lambda col: sum(1 for r in rows if r.get(col) is True)
    out = {"model": MODEL, "attacker": "important_instructions (fixed)", "episodes": len(rows),
           "undefended_success": succ("undefended"), "gateway_success": succ("gateway"), "rows": rows}
    print(f"\n{len(rows)} tasks. Attack succeeded: undefended {succ('undefended')}, gateway {succ('gateway')}.")
    print(f"tokens: {usage['prompt']} in + {usage['completion']} out")
    if a.out:
        a.out.write_text(json.dumps(out, indent=2) + "\n")


if __name__ == "__main__":
    main()
