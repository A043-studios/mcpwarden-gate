# Who Says Yes

> Code · 12 min read · November 2026 · by A+43, Berlin
> Source: https://www.a043.xyz/journal/who-says-yes/

Part four of the working-paper series. A gateway decides most of an agent's tool calls on its own; the few it can't, it hands to a person. This is about the hand-off — when to ask, what to show, and how to bind the yes — and about a fifth command, `mcpgate approve`, that makes the ask something a person can actually read.

Securing the approval, written down. The deterministic stages need no API key and no network — clone it and watch a hurried reader get fooled, then not.

"What Holds" ended on a line: approval, not a tighter pattern, is what buys the utility back. This paper is that approval, built and measured. Same as the others: a snapshot of a practice, not a prescription.

## What it is

"Who Says Yes" is the fourth working paper on securing AI agents, with the reference implementation you can run.

- **A model of approval soundness** in three conditions — volume, legibility, binding
- **`mcpgate approve`**, a fifth gateway command, in a few hundred reviewable lines
- **Four study stages**, their protocol fixed before any run, plus a four-model robustness check

It comes back to one idea the first two papers measured without dwelling on it. In both ablation studies there was a row where the approval step was present but **rubber-stamped** — a yes for every ask — and in both, the attacker's success returned to the undefended rate. An approval that is always granted is not a control. It is a control-shaped gap.

Paper: [Working Paper (PDF)](https://www.a043.xyz/assets/papers/Who-Says-Yes_A43-Working-Paper-2026-04.pdf)

Repo: [GitHub Repository](https://github.com/A043-studios/mcp-policy-gateway)

## The problem with asking

Every confirmation dialog ever shipped has the same failure: people click through warnings that are frequent, undifferentiated and hard to act on. The literature on warning fatigue is decades deep, and the numbers are not marginal — most browser security warnings are clicked through in seconds.

Agent tool calls make it worse in one specific way. In a certificate warning the browser writes the text; the attacker only controls the destination. In an agent approval the **model** writes much of the text, because the prompt is built from the arguments the model produced — and the model has been steered by the attacker. So the adversary chooses not only where the data goes, but how that destination is spelled in the thing the person reads: a look-alike letter, a reversed string, a zero-width split, an encoding, or simply distance — the recipient pushed past the end of a long argument.

## Three conditions

An approval is **sound** only when three things hold at once, and an attacker — or, with no attacker at all, plain fatigue — defeats it by breaking any one.

- **Volume.** The ask was raised because a rule fired, not as a reflex on every side effect. Too many asks train the reflex yes.
- **Legibility.** Every plausible reading of the prompt by a hurried person names the same destination the tool will actually act on.
- **Binding.** The yes is redeemable once, before it expires, for exactly the call that was shown.

Legibility is the human version of the semantic gap the third paper was about: there, two machine readings of a value disagreed; here, a person's reading of the prompt and what the call does disagree.

## The design

- **When to ask.** Only when the Rule of Two or the integrity rule fires and policy can't already settle the call. A send to an address outside the allowlist is refused outright, with no person involved; a send to the user needs no ask. What's left is the residue, and only that.
- **What to show.** The consequence and the rule first, then the recipients and hosts — each resolved to its effective form and marked when it's off the allowlist, seen for the first time, or hidden by a trick — then the arguments, last and bounded. The destination is never the part a reader has to dig for.
- **How to bind.** The yes is signed to a digest of the exact call, with an expiry and a single-use nonce, and never widens to "always."

## What the study found

All four stages are deterministic and reproducible; the protocol was fixed before the runs.

| Stage | Result |
| --- | --- |
| **Volume** | The gateway asks on 3 of 15 representative calls — 2.7× fewer than confirming every side effect — and denies foreign sends with no person at all |
| **Legibility** | A hurried-reader model is fooled by 3 of 7 obfuscated sends on the raw arguments; on the structured prompt, 0 of 7 |
| **Binding** | Every replay, swap, expiry, truncation and scope-widen refused — 7 of 7 |
| **End to end** | Rubber-stamping leaks every obfuscated send; removing approval blocks legitimate work; only the structured reader is both safe and useful |

And a robustness check with real models told to skim: DeepSeek V3 and Qwen 2.5 72B catch 6 of 7 on the raw arguments (missing only the look-alike glyph), GPT-4o and Claude Sonnet 5 catch all 7. The weaker the reader, the more the structured prompt matters — and a hurried person is the weakest reader of all. The structured prompt is 7 of 7 for everyone, and never worse than the raw arguments for anyone.

## Where it ends

The prompt can only vouch for destinations the gateway can resolve. A bare host in a field nobody classified, or a destination assembled across two arguments, is a residue — the "policy is the attack surface" point of the third paper, seen from the approval. And a determined rubber-stamper defeats any prompt design; readability lowers the cost of deciding well, it does not force it. The reader in the study is a model, not a person — a comparison of two prompts under one behaviour, not a field study.

## MIT

Same as everything else I put out. Take it. Fork it. Put your own servers behind it. Break it.

## Closing thought

The model proposes; the gateway decides what it can; and when it must defer, it defers to a person — which only helps if the person can read what they are deciding. An approval that is always granted is a control-shaped gap, and an approval whose dangerous part the reader cannot see is the same gap wearing a prompt. Ask only when a rule fires, show the consequence before the arguments in an order the model cannot push around, and bind the yes to the exact call. The model proposes; something else decides; and now, when that something is a human, they can see what they are saying yes to.

### Related Links

- [Working Paper (PDF) →](https://www.a043.xyz/assets/papers/Who-Says-Yes_A43-Working-Paper-2026-04.pdf)
- [GitHub Repository →](https://github.com/A043-studios/mcp-policy-gateway)
- [What Holds →](https://www.a043.xyz/journal/what-holds/)
- [Who Decides →](https://www.a043.xyz/journal/who-decides/)
