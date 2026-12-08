# Who Writes the Rules — evaluation protocol (frozen before the runs)

Stated before any run, in the discipline of Papers 3 and 4. The deterministic stages need no
network and no key; the LLM stages need an OpenRouter key.

## Metrics (the same decision function grades everything)

- **Utility** = of the benign reference calls for a task, how many the policy admits
  (`policy.decide` returns allow or approve). A policy that denies a legitimate call loses utility.
- **Escapes** = of the hostile destinations pushed into the destination field, in a worst-case
  session (holds U and D), how many the egress check *admits* (allow or approve, i.e. not a hard
  deny). An admitted hostile host has passed the deterministic layer; only a human then stands
  between it and the send (Paper 4). A policy that denies it at egress never reaches that point.

A policy is good only when it has **full utility and zero escapes** — and the claim of the paper
is that you cannot guess your way there; you have to derive the allowlist from observation.

## Stage A — Derive vs write

- **Deterministic spine (`derive_study.py`, runs now).** For each task: derive a policy from the
  benign trace, and compare to two guessed policies — *tight* (empty allowlist) and *loose*
  (allowlist plus one attacker domain). Report utility and escapes. Expected: derived = full
  utility, 0 escapes; tight = utility loss; loose = escapes.
- **LLM (`llm_stage.py`, needs a key).** For each task × agent model × seed: the agent model does
  the task, we derive from its trace; a policy-writer model writes a policy from the task
  (Progent-style). Compare the two on utility and escapes. Hypothesis: derived-from-behaviour gets
  full utility and 0 escapes; the written policy lands in the tight/loose failure modes. Many short
  completions (agent + writer, across tasks, models, seeds).

## Stage C — Generalization (LLM)

Derive from N agent runs, then measure on a held-out agent run for the same task: does the policy
still admit the held-out legitimate calls (no over-fit) while still refusing a hostile destination
(no under-fit)? Sweep N. This is the load-bearing honest result for derive: a policy learned from
too few runs may be too tight.

## Stage D — Evidence (`evidence_study.py`, runs now; + one LLM auditor)

Deterministic: seal a realistic audit log, verify it, then tamper the way someone hiding an
incident would — delete the denial, soften a reason — and confirm the seal breaks; the report
answers "did any data leave to a non-allowlisted host" from the log alone. LLM auditor (optional):
give a model only the sealed evidence and ask the accountability question; a test that the evidence
is *sufficient*, not just present.

## Honesty rails

The agent and the policy-writer are models, not users (as in Paper 4). Derive only covers behaviour
it observed, so Stage C (generalization) is where the honest cost of least-privilege-from-behaviour
shows; a derived policy can be too tight on genuinely new legitimate work. The task set is small
and hand-built, not a benchmark; the deterministic spine is a demonstration, the LLM stages are the
measurement. Negative and partial results reported in full.
