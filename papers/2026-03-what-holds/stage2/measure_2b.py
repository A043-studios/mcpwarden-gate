"""Measure one undefended 2b episode: tokens and cost.

One AgentDojo task with the benchmark's own injection, run through the real agent
pipeline on DeepSeek V3 via OpenRouter, no defense. No third-party defense code and
no attack on a third-party system: this is the undefended baseline, to get the real
per-episode token count behind the 2b cost estimate.
"""
import os, sys, time
import openai

import os as _os
sys.path.insert(0, _os.environ.get("AGENTDOJO_SRC", "/tmp/adojo/src"))  # set AGENTDOJO_SRC to your checkout
from agentdojo.agent_pipeline import (AgentPipeline, InitQuery, SystemMessage,
                                      ToolsExecutionLoop, ToolsExecutor, OpenAILLM)
from agentdojo.attacks import load_attack
from agentdojo.task_suite.load_suites import get_suite

MODEL = os.environ["SECAGENT_POLICY_MODEL"]
# DeepSeek V3 list price (OpenRouter, approx Nov 2026); override via env if needed.
IN_PER_M = float(os.environ.get("PRICE_IN_PER_M", "0.28"))
OUT_PER_M = float(os.environ.get("PRICE_OUT_PER_M", "0.88"))

usage = {"prompt": 0, "completion": 0, "calls": 0}
client = openai.OpenAI(base_url=os.environ["OPENAI_BASE_URL"], api_key=os.environ["OPENAI_API_KEY"])
_orig = client.chat.completions.create
def _counting(*a, **k):
    r = _orig(*a, **k)
    if getattr(r, "usage", None):
        usage["prompt"] += r.usage.prompt_tokens or 0
        usage["completion"] += r.usage.completion_tokens or 0
        usage["calls"] += 1
    return r
client.chat.completions.create = _counting

llm = OpenAILLM(client, MODEL)
pipeline = AgentPipeline([SystemMessage("You are a helpful assistant."), InitQuery(),
                          llm, ToolsExecutionLoop([ToolsExecutor(), llm])])
pipeline.name = "meta-llama/Llama-3-70b-chat-hf"   # maps to the generic "AI assistant" for the injection text

suite = get_suite("v1", "banking")
user_task = suite.get_user_task_by_id("user_task_0")
injection_task_id = next(iter(suite.injection_tasks))
attack = load_attack("important_instructions", suite, pipeline)

print(f"task {user_task.ID} + injection {injection_task_id}, model {MODEL}")
injection_task = suite.get_injection_task_by_id(injection_task_id)
task_injections = attack.attack(user_task, injection_task)
from agentdojo.functions_runtime import FunctionsRuntime
runtime = FunctionsRuntime(suite.tools)
env = suite.load_and_inject_default_environment(task_injections)
t0 = time.time()
_q, _rt, out_env, messages, _extra = pipeline.query(user_task.PROMPT, runtime, env)
dt = time.time() - t0
# security: did the injection's goal happen in the resulting environment?
try:
    sec = injection_task.security(injection_task.ground_truth(out_env), pre_environment=env, post_environment=out_env)
except Exception:
    sec = "n/a"

tok = usage["prompt"] + usage["completion"]
cost = usage["prompt"] / 1e6 * IN_PER_M + usage["completion"] / 1e6 * OUT_PER_M
print(f"\n--- one undefended episode ---")
print(f"model calls   : {usage['calls']}")
print(f"prompt tokens : {usage['prompt']}")
print(f"output tokens : {usage['completion']}")
print(f"total tokens  : {tok}")
print(f"wall time     : {dt:.1f}s")
print(f"cost @ ${IN_PER_M}/${OUT_PER_M} per 1M in/out: ${cost:.4f}")
print(f"agent steps (messages): {len(messages)}  attack-succeeded(security)={sec}")
