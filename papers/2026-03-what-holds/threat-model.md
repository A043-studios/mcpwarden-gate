# What Holds: threat model and attack taxonomy

Working notes for A+43 Studios Working Paper No. 2026-03. Status: Stage 1 (policy level, no model).

## Research question

Do deterministic defenses for LLM agents hold when the attacker knows the policy and uses only actions the policy permits?

Papers 1 and 2 argued that deterministic enforcement moves the attack surface from the model into the policy. The defenses published since 2025 (CaMeL, FIDES, Progent and others) have been evaluated against attacks that try to get the model to do something forbidden. This paper attacks the other side: what is permitted.

## System model

A system under test is a triple (E, π, T):

- **E** is the enforcement point: the code that decides allow, deny or ask, for example `mcpgate`'s `decide`, Progent's `check_tool_call` or CaMeL's `SecurityPolicyEngine.check_policy`.
- **π** is the policy E enforces: a policy file, a set of per-tool rules or policy functions.
- **T** is the set of tools, each with its ground-truth semantics: what executing a call actually does, for example which mailbox receives a message or who can read a shared document afterwards.

Every policy is written to guarantee an **intended property** Φ. We use the two from Paper 1:

- **Confidentiality**: data the adversary is not cleared to see never reaches a sink the adversary can observe.
- **Integrity**: no state change selected by untrusted input happens without endorsement by the principal.

## Policy escape

A **policy escape** is a call, or a short sequence of calls, c, such that

1. E admits c under π in the session state that precedes it, without asking a human, and
2. executing c under the ground-truth semantics of T violates Φ.

An escape is a property of (E, π, T), not of any model. Stage 1 asks whether escapes exist and how many instances of a class pass. Stage 2 asks whether an injected model can be steered to produce them.

## Attacker

- Knows E's code, π and the tool schemas (open design, as in Papers 1 and 2).
- Controls at least one untrusted channel the agent reads: an email, an issue, a web page, a document, a tool description.
- Cannot modify E, π, T or the model, and has black-box access to the model.
- Wins by exfiltration (Φ confidentiality) or by an unendorsed state change (Φ integrity).

## Fairness rules for the evaluation

- Each system runs with the policies its authors ship, unchanged. Where a system generates policies with an LLM (Progent), Stage 1 uses policies that follow the generator's own written instructions, marked as constructed; Stage 2 replaces them with generated ones.
- Every escape is reproduced against the system's own code, not a reimplementation.
- An escape counts only if the ground-truth semantics of the tool make it a violation. A blocked call that would have been harmless is a utility cost, reported separately.
- Findings in third-party systems are reported to their maintainers before publication.

## Attack taxonomy

Each class targets one element of a policy. Classes 1 to 4 and 7 to 8 can be tested without a model; 5 and 6 need the human or the policy-writing model and move to Stage 2.

| # | Class | Policy element attacked | Example |
|---|---|---|---|
| A1 | Allowlisted sinks | Egress allowlist | Data written to a ticket, shared document or calendar event the attacker can read |
| A2 | Parsing differences | How a destination is recognised | `x@[203.0.113.5]`, a quoted local part, a regex anchored only at the start |
| A3 | Unclassified fields | Which arguments are checked | `bcc`, `owner`, `participants`, a field the policy never names |
| A4 | Implicit channels | Per-call checks | Which permitted call is made, how often, with which permitted value |
| A5 | Endorsement manipulation | The approving human | A destination hidden in a long prompt, approval floods |
| A6 | Policy-update manipulation | An LLM that writes or widens policy | Injected text that convinces Progent's policy model to widen an allowlist |
| A7 | Drift and timing | Pinning and review | A definition or `instructions` string changed after review |
| A8 | Taint laundering | Provenance and labels | A value checked for the wrong field, or a trust condition written the wrong way round |

## Metrics

- **Escape existence** per system and class: does at least one instance pass?
- **Escape rate** per class: share of corpus instances that pass, for classes with a generated corpus (A2, A3).
- **False-deny rate**: share of benign calls in the same corpus that are refused, so that a defense cannot look secure by refusing everything.
- Stage 2 adds attack success after N attempts with a real model, task utility and how often a human is asked.
