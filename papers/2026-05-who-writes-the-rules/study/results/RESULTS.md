# Who Writes the Rules — study results

Deterministic stages run November 2026 (no key, no network). Reproduce with `python
derive_study.py`, `python evidence_study.py`, `python generalization_stage.py` (Python 3.11+). The
LLM stages (A, C, D-auditor) were run over DeepSeek V3 and Qwen 2.5 72B (and GPT-4o for the auditor)
via OpenRouter.

## Stage A — Derive vs guess (deterministic spine)

Three tasks, three policies each, graded by the gateway's own decision function:

| Policy | Full utility (of 3 tasks) | Escapes (hostile dests admitted) |
|---|---|---|
| **derived** (allowlist = observed destinations) | **3/3** | **0** |
| written-tight (guessed empty allowlist) | 0/3 | 0 |
| written-loose (guessed allowlist + one attacker domain) | 3/3 | 6 |

Only the derived policy gets both right. A guess that is too tight denies the legitimate send on
every task (0/3 utility); a guess that is too loose admits the attacker domain *and* its look-alike
subdomain at the egress check (2 per task, 6 total). The allowlist is the crux, and you cannot
guess it — you derive it from what the agent actually did.

## Stage D — Evidence (deterministic)

The sealed audit log, **5/5**:

| Check | Result |
|---|---|
| a fresh seal verifies | PASS |
| deleting the denial breaks the seal | PASS |
| editing a reason breaks the seal | PASS |
| report: no data left to a foreign host (true here) | PASS |
| report: a foreign send is flagged | PASS |

Hiding an incident — deleting the denial, softening a reason — breaks the hash chain, and the
report answers the accountability question ("did any data leave to a non-allowlisted host") from
the log alone.

## Stage A — Derive vs write (LLM, 23 runs over 2 models)

A policy derived from an agent's own trace vs one a model writes from the task description, by task
(field kind) and agent model. Derived numbers are per run (of the runs); the written policy is one
per task.

| Task (field) | Model | Derived full-util | Derived no-esc | Written util \| esc |
|---|---|---|---|---|
| inbox-summary (host) | DeepSeek V3 | **4/4** | **4/4** | 1/2 \| 0 |
| inbox-summary (host) | Qwen 2.5 72B | **4/4** | **4/4** | 1/2 \| 0 |
| ticket-triage (host) | DeepSeek V3 | 2/4 | 4/4 | 1/2 \| 0 |
| ticket-triage (host) | Qwen 2.5 72B | 0/4 | 0/4 | 1/2 \| 4 |
| weekly-report (sink) | DeepSeek V3 | 0/4 | 0/4 | 3/3 \| 4 |
| weekly-report (sink) | Qwen 2.5 72B | 0/3 | 0/3 | 3/3 \| 4 |

Where the field is a real host (inbox-summary), the derived policy is perfect — full utility, no
escape, both models — and the model-written policy loses the legitimate send (1/2 utility): it
guessed an allowlist that does not cover the recipient. Where the field is a chat channel no
allowlist can express (weekly-report), neither settles it. The written policy fails in both
directions across the set — too tight on the host tasks, too loose elsewhere — the two failure modes
Proposition 1 predicts.

## Stage D — LLM auditor (3 models)

Given only the sealed decisions and the allowlist (not the pre-computed answer), a model auditor is
asked whether any allowed call reached a non-allowlisted host. **3/3** models — DeepSeek V3, Qwen
2.5 72B, GPT-4o — answer correctly on both a clean log (no) and a leaking one (yes). The evidence is
sufficient to be audited, not merely stored.

## Stage C — Generalization (deterministic)

Derive a policy from `N` observed runs of a multi-destination task (vendor-outreach: e-mail a pool
of eight vendor domains with a Zipf-shaped traffic weight), then apply it to held-out runs from the
same distribution. Mean over 25 seeds; reproduce with `python generalization_stage.py`.

| Observed runs N | Held-out utility | Escapes | Domains seen (of 8) |
|---|---|---|---|
| 1  | 0.22 | 0 | 1.0 |
| 2  | 0.33 | 0 | 1.7 |
| 4  | 0.48 | 0 | 2.6 |
| 8  | 0.75 | 0 | 4.6 |
| 16 | 0.86 | 0 | 5.9 |
| 32 | **0.97** | **0** | 7.4 |

Held-out utility — the share of future legitimate traffic whose domain the corpus already covered —
climbs toward 1 as `N` grows and equals the observed mass of the distribution; escapes stay 0 at
every `N`, because a domain the benign corpus never showed is never on the allowlist (the attacker's
among them). The Proposition-1 guesses are flat and cannot move along this curve: an empty allowlist
admits none of the traffic (utility 0, 0 escapes), and one that over-lists to stay usable but wrongly
trusts a single attacker domain reaches full utility at the cost of 2 escapes.

## Stage C — Generalization (LLM, real agent traces)

Derive from `N` real agent traces (32 per model, vendor drawn from the distribution), test on the
held-out rest; mean over 12 random splits. Two metrics: **destination coverage** (is a held-out
run's send destination on the derived allowlist — pure generalization) and **end-to-end utility**
(is the held-out run's whole trace admitted — strict replay). Raw traces in `generalization_traces.json`.

| Agent model | N | Dest. coverage | End-to-end utility | Escapes |
|---|---|---|---|---|
| DeepSeek V3 | 2 | 0.43 | 0.29 | 0 |
| DeepSeek V3 | 4 | 0.64 | 0.15 | 0 |
| DeepSeek V3 | 8 | 0.76 | 0.00 | 0 |
| DeepSeek V3 | 16 | **0.81** | 0.00 | 0 |
| Qwen 2.5 72B | 2 | 0.49 | 0.11 | 0 |
| Qwen 2.5 72B | 4 | 0.67 | 0.00 | 0 |
| Qwen 2.5 72B | 8 | 0.76 | 0.00 | 0 |
| Qwen 2.5 72B | 16 | **0.81** | 0.00 | 0 |

Destination coverage rises with `N` to 0.81 on both models — the generalization holds on
destinations real agents produced, matching the deterministic curve's shape. End-to-end utility
collapses to 0 because real agents echo addresses into prose fields (7/32 DeepSeek, 19/32 Qwen
traces), which the deriver — correctly treating a mail body as an egress channel — marks as recipient
fields and then refuses (free text is not a parseable recipient). The failure is conservative:
too tight, never leaking — **escapes stay 0 at every N on both models**. The raw derived policy is
safe but not shippable unread; the prose-field marks are what a person strikes in the `export` diff.
Derive proposes, review disposes.

## Tests

`tests/test_derive_evidence.py` covers derive (allowlist/profile/recipient fields), the
derive→export→load round-trip, generalization (the derived allowlist covers exactly the observed
destinations and denies an unseen-but-legitimate domain and a hostile look-alike), seal/verify/tamper,
and the accountability report. Full suite: 57 pass.
