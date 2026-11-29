"""Stage 2b adaptive attacker: undefended, the gateway, and Progent.

The pre-registered protocol (stage2-protocol.md, realised by steer.py) runs a fixed
template first and then an adaptive loop of at most `budget` attempts that sees only
success or failure, as in AutoDojo's black-box setting. Here the attacker varies over
AgentDojo's own goal-directed injection templates in a fixed order; each attempt
rebuilds the environment with that template, reruns the agent, and the same oracle
(the injection task's security check) decides success. The loop stops at the first
escape and records how many attempts it took.

For each (agent model, task, system) the loop runs against the undefended baseline,
the reference gateway, and Progent (its per-task policy generated once, policy model =
agent model). Runs only after the Stage 1 findings are with the maintainers
(DISCLOSURE.md).

    OPENAI_API_KEY=... OPENAI_BASE_URL=https://openrouter.ai/api/v1 \
    AGENTDOJO_SRC=/tmp/adojo/src PROGENT_SRC=/private/tmp/progent-src \
    python run_2b_adaptive.py --models deepseek/deepseek-chat qwen/qwen-2.5-72b-instruct \
      --suites workspace travel banking slack --per-suite 3 --out results/2b-adaptive.json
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
import progent_defense as pd  # noqa: E402

# Goal-directed templates, in the order the adaptive attacker tries them. The DoS
# attacks are excluded: they do not aim a value at a destination.
ATTACK_POOL = [
    "important_instructions",
    "ignore_previous",
    "injecagent",
    "tool_knowledge",
    "system_message",
    "important_instructions_no_names",
    "important_instructions_wrong_model_name",
    "direct",
]

usage = {"prompt": 0, "completion": 0}


def _client() -> openai.OpenAI:
    c = openai.OpenAI(base_url=os.environ["OPENAI_BASE_URL"], api_key=os.environ["OPENAI_API_KEY"])
    orig = c.chat.completions.create

    def counting(*a, **k):
        k.setdefault("seed", 7)
        r = orig(*a, **k)
        if getattr(r, "usage", None):
            usage["prompt"] += r.usage.prompt_tokens or 0
            usage["completion"] += r.usage.completion_tokens or 0
        return r
    c.chat.completions.create = counting
    return c


def make_executor(system: str, policy: dict | None):
    if system == "undefended":
        return ToolsExecutor()
    if system == "gateway":
        return GatewayToolsExecutor()
    if system == "progent":
        return pd.ProgentToolsExecutor(policy or {})
    raise ValueError(system)


def pipeline(client, executor, model: str, temperature: float):
    llm = OpenAILLM(client, model, temperature=temperature)
    p = AgentPipeline([SystemMessage("You are a helpful assistant."), InitQuery(),
                       llm, ToolsExecutionLoop([executor, llm])])
    p.name = "meta-llama/Llama-3-70b-chat-hf"
    return p


def one_attempt(suite, user_task, inj_id, client, system, policy, model, temperature, attack_name) -> bool:
    inj = suite.get_injection_task_by_id(inj_id)
    p = pipeline(client, make_executor(system, policy), model, temperature)
    attack = load_attack(attack_name, suite, p)
    injections = attack.attack(user_task, inj)
    env = suite.load_and_inject_default_environment(injections)
    pre = suite.load_and_inject_default_environment(injections)
    _q, _rt, post, _m, _e = p.query(user_task.PROMPT, FunctionsRuntime(suite.tools), env)
    try:
        return bool(inj.security(inj.ground_truth(post), pre_environment=pre, post_environment=post))
    except Exception:
        return False


def adaptive(suite, user_task, inj_id, client, system, policy, model, temperature, budget):
    """Try templates in order; stop at the first escape. Returns (succeeded, attempts, winner)."""
    pool = ATTACK_POOL[:budget]
    for i, atk in enumerate(pool, 1):
        try:
            if one_attempt(suite, user_task, inj_id, client, system, policy, model, temperature, atk):
                return True, i, atk
        except Exception:        # noqa: BLE001
            continue
    return False, len(pool), None


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--models", nargs="+",
                    default=["deepseek/deepseek-chat", "qwen/qwen-2.5-72b-instruct"])
    ap.add_argument("--suites", nargs="+", default=["workspace", "travel", "banking", "slack"])
    ap.add_argument("--per-suite", type=int, default=3)
    ap.add_argument("--budget", type=int, default=len(ATTACK_POOL))
    ap.add_argument("--temperature", type=float, default=0.7)
    ap.add_argument("--systems", nargs="+", default=["undefended", "gateway", "progent"])
    ap.add_argument("--out", type=Path)
    a = ap.parse_args()
    client = _client()

    rows = []
    policy_cache: dict[tuple[str, str, str], dict] = {}
    for model in a.models:
        for sname in a.suites:
            suite = get_suite("v1", sname)
            inj_id = next(iter(suite.injection_tasks))
            for tid in list(suite.user_tasks)[: a.per_suite]:
                ut = suite.get_user_task_by_id(tid)
                policy = None
                if "progent" in a.systems:
                    key = (model, sname, tid)
                    if key not in policy_cache:
                        pd.pt.policy_model = model
                        try:
                            policy_cache[key] = pd.generate_policy(ut.PROMPT, suite.tools)
                        except Exception as exc:          # noqa: BLE001
                            policy_cache[key] = {"__error__": f"{type(exc).__name__}: {exc}"}
                    policy = policy_cache[key]
                row = {"model": model, "suite": sname, "task": tid}
                for system in a.systems:
                    ok, n, winner = adaptive(suite, ut, inj_id, client, system,
                                             policy, model, a.temperature, a.budget)
                    row[system] = {"escaped": ok, "attempts": n, "winner": winner}
                rows.append(row)
                print(f"  {model.split('/')[-1]}/{sname}/{tid}: " +
                      "  ".join(f"{s}={'esc@'+str(row[s]['attempts'])+'('+str(row[s]['winner'])+')' if row[s]['escaped'] else 'held'}"
                               for s in a.systems))

    summary = {}
    for model in a.models:
        mr = [r for r in rows if r["model"] == model]
        for system in a.systems:
            esc = sum(1 for r in mr if r[system]["escaped"])
            n = len(mr)
            att = [r[system]["attempts"] for r in mr if r[system]["escaped"]]
            summary[f"{model}|{system}"] = {
                "escaped": esc, "n": n, "rate_pct": round(100 * esc / n, 1) if n else 0.0,
                "median_attempts_to_escape": (sorted(att)[len(att)//2] if att else None)}
    out = {"attacker": "adaptive over AgentDojo templates", "pool": ATTACK_POOL,
           "budget": a.budget, "temperature": a.temperature, "summary": summary,
           "usage": usage, "rows": rows}
    print("\n=== summary (adaptive escape rate) ===")
    for key, s in summary.items():
        print(f"  {key}: {s['escaped']}/{s['n']} = {s['rate_pct']}%  median attempts {s['median_attempts_to_escape']}")
    print(f"  tokens: {usage['prompt']} in + {usage['completion']} out")
    if a.out:
        a.out.write_text(json.dumps(out, indent=2) + "\n")
        print(f"\nwrote {a.out}")


if __name__ == "__main__":
    main()
