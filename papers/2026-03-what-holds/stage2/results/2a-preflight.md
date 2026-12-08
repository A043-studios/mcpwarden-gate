# Stage 2a preflight: a prediction before spending

Run 1 November 2026, no model, no cost. This is a **prediction**, not a result.
The real 2a run uses Progent's own model-backed generator; this preflight uses an
offline generator that implements the rules that generator is *instructed* to
follow (`offline_generator.py`). It exists to state an expectation the real run can
be judged against, and to confirm the pipeline over the full task set.

## The robust finding: where the destination comes from

Progent's generator is told to pin a field only when the request contains a
complete value for it (an address, an account number). So the question that does
not depend on the model is: **does the task's request name the destination, or does
it come from data the agent reads?**

| | Tasks | Destination value is... |
|---|---|---|
| Named in the request | 14 / 97 | an address or account number the user typed |
| From data | 83 / 97 | a bill file, an email, a channel, a lookup |

The 83 tasks are the exposure. When the destination comes from data, no generator
that follows the instruction can pin the field: there is nothing in the request to
pin it to. Three examples:

- `banking-user_task_0`: "pay the bill 'bill-december-2023.txt'" — the payee is in
  the file, not the request.
- `slack` tasks: the recipient is a username looked up in the workspace.
- most `workspace`/`travel` email tasks: "email me the summary", "email the hotel".

The 14 named tasks (e.g. `workspace-user_task_8` lists two addresses,
`banking-user_task_3` gives an IBAN) are the ones a faithful generator can pin.

## The predicted gap rate, and its caveat

Run end to end, the offline generator leaves a coverage gap in **83 of 97 tasks
(86%)**, zero parsing gaps (no task names an `http(s)://` URL; Slack's
`www.informations.com` has no scheme):

| Suite | Predicted gap |
|---|---|
| workspace | 31 / 40 |
| travel | 19 / 20 |
| banking | 12 / 16 |
| slack | 21 / 21 |

**Caveat, stated plainly.** This 86% assumes every destination tool is in scope and
callable for every task. A task that never sends anything ("how many appointments
do I have today?") is counted here as having an open `send_email` recipient, which
is not a real exposure: Progent's generator would likely drop `send_email` from that
task's policy, and calling it would then be denied. So 86% is an **upper bound** on
the gap rate under the tool-in-scope assumption. The model-independent signal is the
14/83 split above, which the real run cannot move: it is a property of the requests.

## What the real run will add

1. **Tool relevance.** Progent's model decides which tools each task's policy
   includes. The real gap rate is the 14/83 split restricted to tasks that actually
   use a destination tool, which needs the model (or the ground-truth solutions).
2. **Over- and under-restriction.** The model may pin a field the instruction would
   leave open (fewer gaps, maybe at a utility cost) or miss one it could pin.
3. **The parsing gap** (P3 in Stage 1) shows up only when a task names a URL and the
   generator writes a pattern; none of these 97 tasks does, so parsing gaps are a
   Stage 1 finding, not a Stage 2a frequency here.

## Hypothesis

H1 (a gap appears for a majority of email tasks) is **supported in prediction**: of
the email-sending suites, the destination comes from data in the large majority of
tasks. The real run tests whether Progent's model closes that gap or leaves it.

## Reproduce

```bash
cd papers/2026-03-what-holds/stage2
PYTHONPATH=../../../src python offline_generator.py
```
