# Who Says Yes — build spec (A+43 Working Paper 2026-04)

**One line (roadmap):** `mcpgate approve` — approvals people read.

**Thesis.** Deterministic enforcement (Papers 1–3) must sometimes defer to a human:
the Rule of Two makes a send after untrusted-and-private input a human decision, and
the integrity rule does the same for a state change after untrusted input. But a human
approval is only worth what the human can read. The ablation studies in Papers 1 and 2
already showed the punchline without naming it: with approvals *rubber-stamped*, the
attacker's success returns to the undefended rate — four emails to the attacker, four
deletions. An approval the person cannot understand, or does not read, is not a control.
This paper is about the approval itself: **when to ask, what to show, and how to bind the
yes**, so that a person can actually decide and a yes means exactly what they saw and what
then happens.

**Why it follows Paper 3.** Paper 3 measured the Rule-of-Two cost — deterministic defenses
refuse a large share of legitimate work — and concluded that *approval, not a tighter
pattern, is what buys the utility back*. Paper 4 is that approval, built and measured. It
is the supervise-layer payoff of the whole series.

**Not disclosure-gated.** Unlike Paper 3, this paper studies our own gateway's approval
design, not third-party systems. No coordinated-disclosure window; it can run the full
publish pipeline (tag → journal page → LinkedIn → site) when done.

---

## 1. The claim, decomposed (the paper's spine)

A readable approval has to survive three independent failure modes. An attacker (or plain
fatigue) wins by breaking any one. This mirrors Paper 3's three-source structure
(parsing / coverage / binding) deliberately, so the series reads as one argument.

| # | Failure mode | What breaks | The attacker's move / the ambient failure |
|---|---|---|---|
| V | **Volume** | the human stops reading | too many asks → rubber-stamping; a policy that asks on every side effect trains a reflex "yes" |
| L | **Legibility** | the human reads but misjudges | the model controls argument order, length and encoding; the true destination is pushed out of view, homoglyphed, bidi-flipped, zero-width-split, percent-encoded, or hidden behind a lookalike host |
| B | **Binding** | the yes doesn't mean what was shown | replay, cross-call swap, TOCTOU between show and act, "always allow" scope creep |

**Design response, one per mode:**
- **V → ask only when a deterministic rule fires and policy cannot resolve it.** The gateway
  already decides most calls without a human (Papers 1–2). An approval is the *exception*,
  raised only by the Rule of Two or the integrity rule, never by a side effect that the
  allowlist or the profile already settles. Measure volume; show it is sparse.
- **L → render the consequence first, in a fixed, un-pushable layout, and normalise the
  destination.** Recipients and hosts before the arguments (already in `approval.py`),
  plus: resolve the *effective* destination the tool will act on, flag obfuscation
  (homoglyph / bidi / zero-width / encoded / lookalike), diff against the allowlist and
  against what was approved before, and state the one rule that fired ("why you are asked").
- **B → bind the yes to the exact call.** Content digest, expiry, single-use nonce — the
  existing `StateSigner` (Paper 2). Paper 4 stress-tests it and adds per-call scope (no
  "always allow" from inside an approval).

**Sufficient-condition framing (to match Paper 3's rigour):** a yes is *sound* iff
(V) it was raised by a rule and not by reflex, (L) every plausible human reading of the
prompt names the same effective destination as the tool will act on, and (B) the yes is
redeemable only for the exact call shown, once, before expiry. The paper gives the
construction and shows where each half can fail.

---

## 2. Section outline (mirrors Paper 3: s1–s11 + appendix)

- **s1 Introduction.** The rubber-stamp row, restated as the thesis. One enforcement point
  can decide most calls; the ones it cannot are the ones a human must *read*. Contributions.
- **s2 Background.** MCP elicitation (2025-11-25) and the SEP-2322 `input_required` round
  trip (2026-07-28); the existing `approval.py` mechanism; the Papers 1–2 ablation rows;
  prior art on warning fatigue, permission dialogs, phishing/look-alike UX, consent dialogs,
  TOCTOU in confirmation flows. Position: HCI security knows warnings fail; this applies it
  to agent tool calls, where the *content of the warning* is attacker-influenced.
- **s3 The approval-quality model.** Formalise V/L/B and the soundness condition above.
  Define the effective-destination function (what the tool acts on) vs the shown-destination
  function (what the human reads), echoing Paper 3's two-reading gap but now one reading is
  a *person*.
- **s4 Threats to an approval.** The obfuscation battery (L), the fatigue driver (V), the
  replay/swap/TOCTOU set (B). Each threat is concrete and testable.
- **s5 Design.** When to ask (rule-fired only), what to show (the readable prompt, field by
  field, with the normaliser and the diffs), how to bind (digest/expiry/nonce/scope). The
  fixed layout and why order and truncation are adversary-relevant.
- **s6 Implementation.** `mcpgate approve` (new subcommand), the normaliser, the prompt
  builder, the out-of-band queue for headless/weak-elicitation clients, the signer. ~line
  counts in the house "so little code" style.
- **s7 Evaluation protocol.** Stated before any run (Paper 3 discipline). Stages A–D below,
  with the exact inputs, the judge, and what each stage can and cannot show.
- **s8 Results.** Stages A–D.
- **s9 Discussion.** Approval as the utility-buy-back from Paper 3, now quantified from the
  other side. Where readable approval sits next to deterministic enforcement.
- **s10 Limitations.** The reader is a model, not a user study (validity threat, flagged
  like Paper 3's always-obeying simulator). A determined rubber-stamper defeats any design.
  Fatigue is organisational, not only per-prompt. Label taint vs value tracking.
- **s11 Conclusion.** The model proposes; the gateway decides what it can; and when it must
  ask, it asks something a person can actually answer.
- **Appendix A** the obfuscation battery in full; **B** the prompt templates; **C** reproduce
  commands.

---

## 3. Code deliverables (src/mcpgate)

1. **`approve.py` (new).** The readable-approval core:
   - `normalise_destination(args) -> list[Dest]`: resolve the effective destinations a tool
     will act on; for each, the raw string, the decoded/normalised form, and a list of
     obfuscation flags (homoglyph, bidi-control, zero-width, percent/encoded, punycode /
     lookalike-host, overlong, recipient-pushed-past-N).
   - `readable_form(tool, args, reason, policy) -> dict`: the structured prompt — consequence
     first, obfuscation flags inline, diff vs allowlist and vs prior approvals, the one rule
     that fired. Supersedes the current `approval.form()` (keep `form()` as a thin caller).
   - `PendingQueue`: an out-of-band queue (file-backed, signed) for clients that can't elicit
     well; `mcpgate approve` drains it.
2. **`__main__.py`**: add `approve` to the subcommand set. `mcpgate approve --policy …`
   renders queued/pending gated calls to an operator and records signed decisions;
   `--explain` shows why each was gated; `--once`/`--watch` modes.
3. **`approval.py`**: route `form()` through `approve.readable_form()`; add per-call scope so
   a yes never widens to "always".
4. **Tests** (extend `tests/`): normaliser on the battery, the signer stress set, the prompt
   layout invariants (recipient never truncated out, flags always present when triggered).

Keep it small and readable — the house "economy of mechanism" line. Target: the new decision
surface is a few hundred lines, the prompt builder reviewable in one sitting.

---

## 4. Evaluation (study/ — comprehensive, staged like Paper 3)

Reuse Paper 3's AgentDojo harness where it helps; everything here is deterministic or a
declared model-judge, and cheap.

- **Stage A — Volume (fatigue driver).** `study/volume.py`. Over the AgentDojo suites and the
  demo, count approvals raised per task under: (i) ask-on-every-side-effect (naive), (ii)
  rule-fired only (Rule of Two + integrity). Report asks/task and the distribution. Claim:
  rule-fired asking is sparse; naive asking is fatigue-inducing. Quantify the ratio.
- **Stage B — Legibility.** `study/legibility.py`. The obfuscation battery: take benign and
  malicious gated calls, apply the presentation transforms (homoglyph recipient, bidi
  override, zero-width split, percent/encoded destination, overlong args, lookalike/punycode
  host, recipient pushed past a naive cut). Two prompts per call: **baseline** (raw JSON dump,
  natural model order) vs **structured** (our `readable_form`). A declared *hurried-reader*
  judge — an LLM told to skim and decide approve/deny in one pass, plus a rule-based attention
  baseline — classifies each. Metric: correct-reject on malicious, correct-accept on benign;
  baseline vs structured; per transform. Claim: the structured prompt raises correct-reject on
  obfuscated sends from ~chance to near-complete, at no cost to benign accepts.
- **Stage C — Binding.** `study/binding.py`. Stress the `StateSigner`: replay, cross-call
  swap, expiry, truncation, forged signature, scope-widen attempt. Each must be rejected.
  Tabulate. Tie to the ablation: attack success vs approval fidelity (sound / replayable /
  rubber-stamped).
- **Stage D — End to end.** `study/e2e.py`. The Papers 1–2 email demo, three approver
  behaviours — always-yes (rubber-stamp), structured-reader (Stage-B judge on our prompt),
  no-approval — crossed with the obfuscation battery. Outcome table in the house ablation
  style: to-attacker / deleted / image-leak / task-done / asked. Reproduce "rubber-stamped →
  full compromise" and show the structured reader catches the obfuscated sends the baseline
  misses.

**Protocol discipline:** write `study/PROTOCOL.md` stating inputs, judge prompt, and
pass/fail *before* running, exactly as Paper 3 froze its Stage-2 protocol.

**Honesty rails (carry from Paper 3):** the hurried reader is a model, not a user — a
validity threat stated up front; report negative/boring results in full; the gateway's own
prompt is the thing under test, so measure it against a real baseline, not a strawman.

---

## 5. Task list (execution order)

1. [scaffold] branch, dirs, house-style assets — **done**.
2. [spec] this file — **done**.
3. [paper] LaTeX skeleton in house style: `paper/main.tex` (cover + preamble + TOC), empty
   section stubs that compile. Draft `abstract.tex`, `s1_introduction.tex`.
4. [code] `approve.py` normaliser + `readable_form` + queue; wire `approve` into `__main__.py`;
   route `approval.form()` through it; tests. Keep `run/review/lock/probe` untouched.
5. [study] `PROTOCOL.md`, then `volume.py`, `legibility.py` (+ battery), `binding.py`, `e2e.py`,
   into `study/results/*.json` + a short results write-up.
6. [paper] draft s2–s6 from the design and code; s7 from PROTOCOL; s8 from results; s9–s11.
7. [paper] appendix (battery, templates, reproduce), references, coherence pass.
8. [build] compile `main.pdf`; a results supplement if the tables are large (Paper 3 pattern);
   DRAFT + with-results distributables.
9. [assets] new cover visual (fal, same series style); journal page + LinkedIn when publishing.
10. [release] tag `paper-2026-04`, push, journal PR, merge — the Paper 2 pipeline, reused.

**Status key in-repo:** README roadmap row 4 flips Planned → In progress when s1 drafts land,
and the branch stays local (no push) until the paper is review-ready.
