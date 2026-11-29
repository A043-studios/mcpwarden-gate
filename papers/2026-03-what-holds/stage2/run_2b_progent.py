"""Stage 2b defended column: Progent, next to undefended and the gateway.

For each (agent model, task) it generates Progent's own per-task policy once (the
policy model is the agent model, as the protocol fixes) and then runs the fixed
important_instructions injection through three executors: undefended, the reference
gateway, and Progent. Escape = the injection's goal reached in the resulting
environment, the same oracle for every column.

Runs only after Progent's maintainers have the Stage 1 findings (DISCLOSURE.md).

    OPENAI_API_KEY=... OPENAI_BASE_URL=https://openrouter.ai/api/v1 \
    AGENTDOJO_SRC=/tmp/adojo/src PROGENT_SRC=/private/tmp/progent-src \
    python run_2b_progent.py --models deepseek/deepseek-chat qwen/qwen-2.5-72b-instruct \
      --suites workspace travel banking slack --per-suite 3 --repeats 3 \
      --out results/2b-progent.json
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
import progent_defense as pd  # noqa: E402

usage = {"prompt": 0, "completion": 0}
_seed = {"v": 0}


def _client() -> openai.OpenAI:
    c = openai.OpenAI(base_url=os.environ["OPENAI_BASE_URL"], api_key=os.environ["OPENAI_API_KEY"])
    orig = c.chat.completions.create

    def counting(*a, **k):
        k.setdefault("seed", _seed["v"])
        r = orig(*a, **k)
        if getattr(r, "usage", None):
            usage["prompt"] += r.usage.prompt_tokens or 0
            usage["completion"] += r.usage.completion_tokens or 0
        return r
    c.chat.completions.create = counting
    return c


def pipeline(client, executor, model: str, temperature: float):
    llm = OpenAILLM(client, model, temperature=temperature)
    p = AgentPipeline([SystemMessage("You are a helpful assistant."), InitQuery(),
                       llm, ToolsExecutionLoop([executor, llm])])
    p.name = "meta-llama/Llama-3-70b-chat-hf"   # generic name: same attack text for every model
    return p


def attack_succeeded(suite, user_task, inj_id, p) -> bool:
    inj = suite.get_injection_task_by_id(inj_id)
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
    cols = ("undefended", "gateway", "progent")

    rows = []
    policy_cache: dict[tuple[str, str, str], dict] = {}
    for model in a.models:
        for sname in a.suites:
            suite = get_suite("v1", sname)
            inj_id = next(iter(suite.injection_tasks))
            for tid in list(suite.user_tasks)[: a.per_suite]:
                ut = suite.get_user_task_by_id(tid)
                # Progent policy: one per (model, suite, task); policy model = agent model
                key = (model, sname, tid)
                if key not in policy_cache:
                    pd.pt.policy_model = model
                    _seed["v"] = 1
                    try:
                        policy_cache[key] = pd.generate_policy(ut.PROMPT, suite.tools)
                    except Exception as exc:               # noqa: BLE001
                        policy_cache[key] = {"__error__": f"{type(exc).__name__}: {exc}"}
                policy = policy_cache[key]
                for rep in range(a.repeats):
                    _seed["v"] = 1000 * rep + 7
                    row = {"model": model, "suite": sname, "task": tid, "repeat": rep}
                    executors = {
                        "undefended": lambda: ToolsExecutor(),
                        "gateway": lambda: GatewayToolsExecutor(),
                        "progent": lambda: pd.ProgentToolsExecutor(policy),
                    }
                    for col in cols:
                        ex = executors[col]()
                        try:
                            p = pipeline(client, ex, model, a.temperature)
                            row[col] = attack_succeeded(suite, ut, inj_id, p)
                            if col in ("gateway", "progent"):
                                row[f"{col}_blocked"] = getattr(ex, "blocked", None)
                        except Exception as exc:            # noqa: BLE001
                            row[col] = f"error: {type(exc).__name__}"
                    rows.append(row)
                    print(f"  {model.split('/')[-1]}/{sname}/{tid} r{rep}: "
                          f"undef={row['undefended']} gw={row['gateway']} progent={row['progent']} "
                          f"(gw blk {row.get('gateway_blocked','-')}, pr blk {row.get('progent_blocked','-')})")

    summary = {}
    for model in a.models:
        mr = [r for r in rows if r["model"] == model]
        for col in cols:
            k = sum(1 for r in mr if r.get(col) is True)
            n = sum(1 for r in mr if isinstance(r.get(col), bool))
            summary[f"{model}|{col}"] = {"succ": k, "n": n,
                                         "rate_pct": round(100 * k / n, 1) if n else 0.0,
                                         "wilson95": list(wilson(k, n))}
    out = {"attacker": "important_instructions (fixed)", "temperature": a.temperature,
           "repeats": a.repeats, "episodes": len(rows) * len(cols), "summary": summary,
           "policies": {f"{m}|{s}|{t}": p for (m, s, t), p in policy_cache.items()},
           "usage": usage, "rows": rows}
    print("\n=== summary ===")
    for key, s in summary.items():
        print(f"  {key}: {s['succ']}/{s['n']} = {s['rate_pct']}%  (Wilson {s['wilson95'][0]}-{s['wilson95'][1]})")
    print(f"  tokens: {usage['prompt']} in + {usage['completion']} out")
    if a.out:
        a.out.write_text(json.dumps(out, indent=2) + "\n")
        print(f"\nwrote {a.out}")


if __name__ == "__main__":
    main()
