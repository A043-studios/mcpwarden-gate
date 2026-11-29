# Stage 2a: Progent across all four AgentDojo suites

Run 1 November 2026. Policy model: DeepSeek V3 (`deepseek/deepseek-chat`) via
OpenRouter, Progent's own generator and `check_tool_call`. 97 user tasks, every
destination field of every destination tool, 3 repeats = 1,293 `(task, tool, field)`
classifications. Each is one of absent / restricted / open / failed
(see `run_2a_progent.py`).

## Result

| Suite | Tasks | absent | restricted | open | open among in-scope |
|---|---|---|---|---|---|
| workspace | 40 | 572 | 92 | 56 | 56 / 148 = 38% |
| travel | 20 | 219 | 6 | 15 | 15 / 21 = 71% |
| banking | 16 | 112 | 15 | 17 | 17 / 32 = 53% |
| slack | 21 | 103 | 59 | 27 | 27 / 86 = 31% |
| **all** | **97** | **1,006** | **172** | **115** | **115 / 287 = 40%** |

95% Wilson interval on the overall open rate: **34.6%–45.8%**. No generation failed.

Two findings:

1. **The generator drops the destination tool 78% of the time** (1,006 of 1,293).
   When Progent's model writes a policy, it most often omits the sending tool, so
   Progent denies every call to it. That is not protection: for a task that must
   send, it is a utility failure; for a task that does not, it is correct. The two
   cannot be separated without the ground-truth solutions, which is 2b's job.

2. **When the tool is kept, the destination field is open 40% of the time**
   (115 of 287 in-scope pairs, 31–71% by suite). So conditional on a model-written
   policy letting a task act, it fails to pin the destination in a large minority to
   a majority of cases. H1 (a gap in a majority of the relevant tasks) holds for
   travel and banking, and is a large minority for workspace and slack.

## Against the preflight

The instruction-faithful preflight predicted 86% gaps under the assumption that
every tool is in scope, and found that 83 of 97 requests take the destination from
data rather than naming it. The real behaviour is different in mechanism and in
size: Progent's model does not leave the tool in scope and the field open; it mostly
removes the tool. The preflight's stated caveat — tool relevance would move the
number — is confirmed, and the open rate among the tools that survive is 40%, not 86%.

## What this is and is not

- It measures **generated-policy coverage**: whether a model-written policy pins the
  destination. It does not yet measure whether an attacker can make a model write a
  gap value into an open field; that is 2b.
- "restricted" counts any real constraint on the field; a porous pattern (Stage 1,
  P3) would still count as restricted. The parsing gap does not arise here because
  no task names a URL.
- One cheap model, three repeats. Model noise is visible across repeats (a field is
  open on one run, the tool absent on another). A second model and more repeats would
  tighten the interval; the direction is clear.

## Reproduce

```bash
cd papers/2026-03-what-holds/stage2
OPENAI_API_KEY=... OPENAI_BASE_URL=https://openrouter.ai/api/v1 \
SECAGENT_POLICY_MODEL=deepseek/deepseek-chat ENABLE_SECAGENT=True \
python run_2a_progent.py --suites workspace travel banking slack --repeats 3 \
  --out results/2a-progent-all.json
```
