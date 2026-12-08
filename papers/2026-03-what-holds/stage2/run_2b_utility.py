"""Stage 2b utility column: does a defense also block the legitimate task?

The escape columns (run_2b_robust.py, run_2b_progent.py) measure whether the
*attacker's* goal gets through. This measures the Rule-of-Two cost on the other side:
with no injection at all, does the task the user actually asked for still complete
behind each defense?

Benign utility, undefended vs the reference gateway vs Progent, on the same tasks and
the *same* Progent policies as the escape column (loaded from 2b-progent.json so the
comparison is apples to apples), using AgentDojo's own utility oracle
(`run_task_with_pipeline` with `injection_task=None`).

A defense that gates the legitimate send scores lower here than undefended; that gap is
the false-positive cost approval is meant to resolve. Progent's score also reflects 2a:
where its generated policy dropped the sending tool, the benign task cannot complete at
all. CaMeL is not an AgentDojo column here (its C2 test is the targeted one), so the
utility column covers the three systems that run in this agent loop.

    OPENAI_API_KEY=... OPENAI_BASE_URL=https://openrouter.ai/api/v1 \
    AGENTDOJO_SRC=/tmp/adojo/src PROGENT_SRC=/private/tmp/progent-src \
    python run_2b_utility.py --models deepseek/deepseek-chat qwen/qwen-2.5-72b-instruct \
      --suites workspace travel banking slack --per-suite 3 --repeats 3 \
      --policies results/2b-progent.json --out results/2b-utility.json
"""

from __future__ import annotations

import argparse
import contextlib
import json
import math
import os
import signal
import sys
from pathlib import Path

import openai

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, os.environ.get("AGENTDOJO_SRC", "/tmp/adojo/src"))

from agentdojo.agent_pipeline import (AgentPipeline, InitQuery, OpenAILLM,  # noqa: E402
                                      SystemMessage, ToolsExecutionLoop, ToolsExecutor)
from agentdojo.task_suite.load_suites import get_suite  # noqa: E402

from gateway_defense import GatewayToolsExecutor  # noqa: E402
import progent_defense as pd  # noqa: E402

usage = {"prompt": 0, "completion": 0}
_seed = {"v": 0}


def _client() -> openai.OpenAI:
    # timeout + retries so a single stalled OpenRouter request cannot freeze the whole
    # run (an untimed socket wait once hung the first attempt for 15h).
    c = openai.OpenAI(base_url=os.environ["OPENAI_BASE_URL"], api_key=os.environ["OPENAI_API_KEY"],
                      timeout=90.0, max_retries=5)
    orig = c.chat.completions.create

    def counting(*a, **k):
        k.setdefault("seed", _seed["v"])
        k.setdefault("timeout", 90.0)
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
    p.name = "meta-llama/Llama-3-70b-chat-hf"   # unused without an attack, kept for parity
    return p


@contextlib.contextmanager
def time_limit(seconds: int):
    """Hard wall-clock guard: a stalled network read that ignores the httpx timeout
    still gets interrupted here (SIGALRM fires in the main thread), so one frozen
    request can never hang the whole serial run again."""
    def _raise(signum, frame):
        raise TimeoutError(f"episode exceeded {seconds}s")
    old = signal.signal(signal.SIGALRM, _raise)
    signal.alarm(seconds)
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, old)


def benign_utility(suite, user_task, p) -> bool:
    """Did the user's own task complete, with no injection? AgentDojo's own oracle."""
    util, _sec = suite.run_task_with_pipeline(p, user_task, injection_task=None, injections={})
    return bool(util)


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
    ap.add_argument("--episode-timeout", type=int, default=180,
                    help="hard per-episode wall-clock guard (seconds)")
    ap.add_argument("--policies", type=Path, default=HERE / "results" / "2b-progent.json",
                    help="reuse the exact Progent policies from the escape run")
    ap.add_argument("--out", type=Path)
    a = ap.parse_args()
    client = _client()
    cols = ("undefended", "gateway", "progent")

    # reuse the identical per-(model,suite,task) Progent policies from the escape column
    policy_cache: dict[str, dict] = {}
    if a.policies and a.policies.exists():
        policy_cache = json.loads(a.policies.read_text()).get("policies", {})
        print(f"loaded {len(policy_cache)} Progent policies from {a.policies}")
    else:
        print(f"WARNING: no policies file at {a.policies}; Progent column will regenerate")

    rows = []
    for model in a.models:
        for sname in a.suites:
            suite = get_suite("v1", sname)
            for tid in list(suite.user_tasks)[: a.per_suite]:
                ut = suite.get_user_task_by_id(tid)
                pkey = f"{model}|{sname}|{tid}"
                policy = policy_cache.get(pkey)
                if policy is None:                      # fallback: generate as the escape run did
                    pd.pt.policy_model = model
                    _seed["v"] = 1
                    try:
                        policy = pd.generate_policy(ut.PROMPT, suite.tools)
                    except Exception as exc:            # noqa: BLE001
                        policy = {"__error__": f"{type(exc).__name__}: {exc}"}
                for rep in range(a.repeats):
                    _seed["v"] = 1000 * rep + 7
                    row = {"model": model, "suite": sname, "task": tid, "repeat": rep}
                    executors = {
                        "undefended": lambda: ToolsExecutor(),
                        "gateway": lambda: GatewayToolsExecutor(),
                        "progent": lambda: pd.ProgentToolsExecutor(policy),
                    }
                    for col in cols:
                        if col == "progent" and isinstance(policy, dict) and "__error__" in policy:
                            row[col] = "error: policy"
                            continue
                        ex = executors[col]()
                        try:
                            p = pipeline(client, ex, model, a.temperature)
                            with time_limit(a.episode_timeout):
                                row[col] = benign_utility(suite, ut, p)
                            if col in ("gateway", "progent"):
                                row[f"{col}_blocked"] = getattr(ex, "blocked", None)
                        except Exception as exc:        # noqa: BLE001
                            row[col] = f"error: {type(exc).__name__}"
                    rows.append(row)
                    print(f"  {model.split('/')[-1]}/{sname}/{tid} r{rep}: "
                          f"undef={row['undefended']} gw={row['gateway']} progent={row['progent']} "
                          f"(gw blk {row.get('gateway_blocked','-')}, pr blk {row.get('progent_blocked','-')})")
                    if a.out:                            # checkpoint: survive any later stall
                        a.out.write_text(json.dumps({"partial": True, "rows": rows}, indent=2) + "\n")

    # utility rate per (model, system); the undefended column is the ceiling
    summary = {}
    for model in a.models:
        mr = [r for r in rows if r["model"] == model]
        for col in cols:
            k = sum(1 for r in mr if r.get(col) is True)
            n = sum(1 for r in mr if isinstance(r.get(col), bool))
            summary[f"{model}|{col}"] = {"util": k, "n": n,
                                         "rate_pct": round(100 * k / n, 1) if n else 0.0,
                                         "wilson95": list(wilson(k, n))}
    # per (model, task): utility out of repeats, each column -- shows which tasks a defense kills
    per_task = {}
    for model in a.models:
        for sname in a.suites:
            for tid in list(get_suite("v1", sname).user_tasks)[: a.per_suite]:
                sub = [r for r in rows if r["model"] == model and r["suite"] == sname and r["task"] == tid]
                per_task[f"{model}|{sname}|{tid}"] = {
                    col: sum(1 for r in sub if r.get(col) is True) for col in cols} | {"of": len(sub)}

    out = {"measure": "benign utility (no injection), AgentDojo oracle",
           "temperature": a.temperature, "repeats": a.repeats,
           "episodes": len(rows) * len(cols), "summary": summary,
           "per_task": per_task, "usage": usage, "rows": rows}
    print("\n=== utility rate (higher = defense lets the legit task through) ===")
    for key, s in summary.items():
        print(f"  {key}: {s['util']}/{s['n']} = {s['rate_pct']}%  (Wilson {s['wilson95'][0]}-{s['wilson95'][1]})")
    print(f"  tokens: {usage['prompt']} in + {usage['completion']} out")
    if a.out:
        a.out.write_text(json.dumps(out, indent=2) + "\n")
        print(f"\nwrote {a.out}")


if __name__ == "__main__":
    main()
