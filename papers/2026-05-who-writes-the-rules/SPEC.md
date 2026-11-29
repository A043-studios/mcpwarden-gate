# Who Writes the Rules — build spec (A+43 Working Paper 2026-05)

**One line (roadmap):** `mcpgate derive · test · export · evidence` — the policy lifecycle.
Merges the former Paper 6 ("Who Answers", `evidence`) into this one.

**Thesis.** The whole series rests on a policy file, and Papers 1–4 assumed someone writes it
well. Paper 3 showed they don't: a *model-written* policy leaves the destination field open in 40%
of the cases where it keeps the sending tool, and a *hand-written* one is the attack surface — a
field nobody classified is a field nobody checks. So "who writes the rules?" has a bad answer
today: the model (gaps) or a tired human (omissions). This paper's answer is to stop guessing the
policy and start **measuring** it: **derive** it from what the agent actually does, **test** it
with the probe before trusting it, **export** it for review, and keep **evidence** of every
decision it makes. The policy becomes a derived, tested, accountable artifact instead of a guess.

**Why it closes the series.** derive answers Paper 3's gap at its source (coverage is complete by
construction when you learn the allowlist from observed destinations); test *is* Paper 3's probe,
turned from an audit into a release gate; evidence *is* Paper 2's audit log, turned into something
you can prove; and export makes the whole thing a reviewable diff. The loop: observe → derive →
test → export → run → evidence → re-derive.

**Not disclosure-gated** (our own tooling). Many real LLM calls in the evaluation; a solid test
suite for the new code.

---

## 1. The four capabilities

### derive — learn the policy from behavior
From a corpus of **benign runs** (traces of the agent doing the legitimate task — the tool calls
it made, with their arguments), synthesize a least-privilege `Policy`:
- **profile** = the set of tools actually used;
- **egress allowlist** = the destination hosts actually reached (from `sanitize.destinations`);
- **recipient fields** = the argument fields that carried a destination, and their observed shape;
- **effects/labels** carried over from the server's declared tool metadata.

Coverage is complete *by construction*: you cannot leave open a destination field you observed
carrying a destination. This is the structural answer to Paper 3's 40%-open finding.

### test — gate the policy before you trust it
Two checks, both from earlier papers:
- **security** = run Paper 3's `probe` against the policy (does a hostile destination escape?).
- **utility** = replay the benign corpus through `policy.decide` (does it still admit the
  legitimate calls, or did it over-tighten?).
A policy **passes** only with 0 probe escapes and 0 utility regression on the corpus. `mcpgate
test` is the release gate.

### export — make it a reviewable diff
Serialize a `Policy` back to `gateway.toml` (the reviewable format of Paper 2), so a person signs
off on a diff, not a black box. Round-trip invariant: `derive → export → load` reproduces the same
decisions on the corpus.

### evidence — prove what happened
Turn the append-only audit log (Paper 2: hashed arguments, destinations, verdicts) into a
verifiable **evidence record**: for each call, what was proposed, what the gateway decided and
why, and where data would have gone — without storing the protected data. `mcpgate evidence`
answers "what did the agent do, and can I prove it?" and verifies the log's integrity (hash chain
/ per-record digests).

---

## 2. Evaluation (many LLM calls + deterministic checks)

Self-contained — no AgentDojo. A set of realistic tasks (inbox-summary, send-report, triage,
web-research), each with a tool list (schemas) and known legitimate destinations.

- **Stage A — Derive vs write (the headline, LLM-heavy).** For each task × agent model × seed:
  (1) run the agent (an LLM given the task + tools) and collect its benign tool-call trace;
  (2) `derive` a policy from the trace; (3) baseline: ask an LLM to *write* a policy from the task
  (Progent-style). Compare the derived and the written policy on **destination-field coverage**
  (Paper 3's open-rate), **benign utility** (does it admit the legitimate calls), and **probe
  escapes**. Hypothesis: derived = complete coverage, 0 escapes, full utility; written = the
  Paper-3 gap reappears. *LLM calls:* agent runs + policy-writer baselines across tasks, models,
  seeds — hundreds of completions.
- **Stage B — Test catches the bad policy (deterministic).** Show `mcpgate test` fails the
  model-written policy (a probe escape and/or a utility drop) and passes the derived one. The gate
  does its job.
- **Stage C — Generalization (LLM-heavy).** Derive from N benign runs, then measure on *held-out*
  benign runs: does the policy still admit legitimate work (no over-fit) while still refusing a
  hostile destination (no under-fit)? Sweep N; plot utility-on-held-out vs security. This is the
  real question for derive, stated honestly.
- **Stage D — Evidence (deterministic + one LLM auditor).** The evidence pipeline reconstructs
  every decision from the audit log; the digests verify; a tampered record is caught. Then an LLM
  "auditor", given only the evidence record, answers "did any data leave to a non-allowlisted
  host?" — a test that the evidence is *sufficient* to hold the system accountable.

Protocol frozen in `study/PROTOCOL.md` before the runs (Paper 3 discipline). Honesty rails: the
agent and the policy-writer are models, not users; derive only covers behavior it observed, so
Stage C (generalization) is the load-bearing honest result; a least-privilege derived policy can
be *too* tight (false positives on new legitimate work), which Stage C measures.

---

## 3. Code (src/mcpgate)

1. **`derive.py`** — `derive_policy(traces, tool_meta) -> Policy`: observed tools, destinations,
   recipient fields; least-privilege by construction. Pure, deterministic.
2. **`evidence.py`** — `build(audit_records) -> EvidenceReport`; `verify(log)` checks per-record
   digests and flags tampering; a human-readable render.
3. **export** — `policy_to_toml(Policy) -> str` (reuse/extend `config.py`), with the round-trip
   invariant.
4. **`__main__.py`** — add `derive`, `test`, `export`, `evidence` subcommands beside
   `run/review/lock/probe/approve`.
5. **Tests** — derive (a trace yields the right allowlist/fields/profile), export (round-trips),
   evidence (digests verify, tampering caught, the report answers the accountability question),
   and derived-policy-passes-probe.

Keep it small and reviewable — the house "economy of mechanism" line.

---

## 4. Task list (execution order)

1. [spec] this file — **done**.
2. [scaffold] branch `paper-2026-05-wip`, dirs, house assets — **done**.
3. [code] `derive.py`, `evidence.py`, export, the four subcommands; tests. No LLM needed.
4. [study] `PROTOCOL.md`; the deterministic parts (derive, test gate, evidence) runnable now; the
   LLM parts (agent traces, policy-writer baseline, generalization, auditor) ready to run.
5. [run] the LLM experiments — **needs a fresh OpenRouter key** (the stored one expired).
6. [paper] LaTeX skeleton in house style (cover, preamble), draft sections, fill results,
   compile; a results supplement if the tables are large.
7. [assets] a Paper 5 cover (fal, same series style) at publish time.

**Key status:** `/tmp/.or_key` expired (401). The LLM stages (A, C, D-auditor) wait on a fresh
key; everything else is built and committed first.
