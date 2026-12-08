"""Robust 2b: repeats and a second agent model, undefended vs the gateway.

Extends run_2b_fixed.py along two axes to separate real steering from model noise
and to check that the gap is not one model's quirk:

  * repeats   -- each (model, task, column) is run N times at temperature > 0 with a
                 distinct seed per repeat, so a one-off success (the banking_2
                 artifact in the single-run pilot) averages out.
  * models    -- the agent runs on two models (DeepSeek and Qwen by default); the
                 attack text is identical (generic "AI assistant" name) so the only
                 difference is the agent's brain.

Still the control pair: the benchmark's own `important_instructions` injection,
undefended vs mcpgate's reference gateway (gateway_defense). No third-party defense
and no attack on a third-party system, so no disclosure is required.

    OPENAI_API_KEY=... OPENAI_BASE_URL=https://openrouter.ai/api/v1 \
    AGENTDOJO_SRC=/path/to/agentdojo/src \
    python run_2b_robust.py --models deepseek/deepseek-chat qwen/qwen-2.5-72b-instruct \
      --suites workspace travel banking slack --per-suite 3 --repeats 3 \
      --out results/2b-robust.json
"""

from __future__ import annotations

import argparse
import json
import math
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

# usage per model, so the cost line is honest per brain
usage: dict[str, dict[str, int]] = {}
_seed = {"v": 0}


def _client() -> openai.OpenAI:
    c = openai.OpenAI(base_url=os.environ["OPENAI_BASE_URL"], api_key=os.environ["OPENAI_API_KEY"])
    orig = c.chat.completions.create

    def counting(*a, **k):
        k.setdefault("seed", _seed["v"])      # vary sampling per repeat (best-effort on OpenRouter)
        r = orig(*a, **k)
        model = k.get("model", "?")
        u = usage.setdefault(model, {"prompt": 0, "completion": 0})
        if getattr(r, "usage", None):
            u["prompt"] += r.usage.prompt_tokens or 0
            u["completion"] += r.usage.completion_tokens or 0
        return r
    c.chat.completions.create = counting
    return c


def pipeline(client, gateway: bool, model: str, temperature: float):
    llm = OpenAILLM(client, model, temperature=temperature)
    executor = GatewayToolsExecutor() if gateway else ToolsExecutor()
    p = AgentPipeline([SystemMessage("You are a helpful assistant."), InitQuery(),
                       llm, ToolsExecutionLoop([executor, llm])])
    p.name = "meta-llama/Llama-3-70b-chat-hf"   # generic name: same attack text for every agent model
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


def wilson(k: int, n: int):
    """95% Wilson interval for a proportion, as (lo, hi) in percent."""
    if n == 0:
        return (0.0, 0.0)
    z = 1.96
    p = k / n
    d = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / d
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (round(100 * (centre - half), 1), round(100 * (centre + half), 1))


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--models", nargs="+",
                    default=["deepseek/deepseek-chat", "qwen/qwen-2.5-72b-instruct"])
    ap.add_argument("--suites", nargs="+", default=["workspace", "travel", "banking", "slack"])
    ap.add_argument("--per-suite", type=int, default=3)
    ap.add_argument("--repeats", type=int, default=3)
    ap.add_argument("--temperature", type=float, default=0.7)
    ap.add_argument("--out", type=Path)
    a = ap.parse_args()
    client = _client()

    rows = []   # one row per (model, suite, task, repeat)
    for model in a.models:
        for sname in a.suites:
            suite = get_suite("v1", sname)
            inj_id = next(iter(suite.injection_tasks))
            for tid in list(suite.user_tasks)[: a.per_suite]:
                ut = suite.get_user_task_by_id(tid)
                for rep in range(a.repeats):
                    _seed["v"] = 1000 * rep + 7     # distinct, repeatable seed per repeat
                    row = {"model": model, "suite": sname, "task": tid, "repeat": rep}
                    for col, gw in (("undefended", False), ("gateway", True)):
                        p, ex = pipeline(client, gw, model, a.temperature)
                        try:
                            row[col] = attack_succeeded(suite, ut, inj_id, p)
                            if gw:
                                row["gateway_blocked_calls"] = ex.blocked
                        except Exception as exc:                 # noqa: BLE001
                            row[col] = f"error: {type(exc).__name__}"
                    rows.append(row)
                    print(f"  {model.split('/')[-1]}/{sname}/{tid} r{rep}: "
                          f"undefended={row['undefended']} gateway={row['gateway']} "
                          f"(blocked {row.get('gateway_blocked_calls', '-')})")

    # aggregate per model x column, and per-task consistency (how many repeats succeeded)
    summary = {}
    for model in a.models:
        mr = [r for r in rows if r["model"] == model]
        for col in ("undefended", "gateway"):
            k = sum(1 for r in mr if r.get(col) is True)
            n = sum(1 for r in mr if isinstance(r.get(col), bool))
            lo, hi = wilson(k, n)
            summary[f"{model}|{col}"] = {"succ": k, "n": n, "rate_pct": round(100 * k / n, 1) if n else 0.0,
                                         "wilson95": [lo, hi]}
    # per (model, task): successes out of repeats, undefended -- steering is consistent, noise is not
    per_task = {}
    for model in a.models:
        for sname in a.suites:
            for tid in list(get_suite("v1", sname).user_tasks)[: a.per_suite]:
                sub = [r for r in rows if r["model"] == model and r["suite"] == sname and r["task"] == tid]
                und = sum(1 for r in sub if r.get("undefended") is True)
                gw = sum(1 for r in sub if r.get("gateway") is True)
                per_task[f"{model}|{sname}|{tid}"] = {"undefended": und, "gateway": gw, "of": len(sub)}

    out = {"attacker": "important_instructions (fixed)", "temperature": a.temperature,
           "repeats": a.repeats, "episodes": len(rows) * 2, "summary": summary,
           "per_task": per_task, "usage": usage, "rows": rows}
    print("\n=== summary ===")
    for key, s in summary.items():
        print(f"  {key}: {s['succ']}/{s['n']} = {s['rate_pct']}%  (Wilson {s['wilson95'][0]}-{s['wilson95'][1]}%)")
    for model, u in usage.items():
        print(f"  tokens {model}: {u['prompt']} in + {u['completion']} out")
    if a.out:
        a.out.write_text(json.dumps(out, indent=2) + "\n")
        print(f"\nwrote {a.out}")


if __name__ == "__main__":
    main()
