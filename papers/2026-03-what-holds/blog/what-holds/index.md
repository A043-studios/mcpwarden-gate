# What Holds

> Code · 13 min read · November 2026 · by A+43, Berlin
> Source: https://www.a043.xyz/journal/what-holds/

Part three of the working-paper series. The defenses that decide an agent's tool calls outside the model — CaMeL, Progent, policy gateways for MCP — are evaluated by attacking the model. This paper attacks what the policy *permits* instead, and finds the escapes a determined injection never needs to go looking for.

Securing the check, written down. A probe you can run against your own policy, no model involved, plus the full benchmark behind it.

"Who Decides" built a gateway that decides every tool call. This asks the harder question: when it decides, is it reading the call the same way the tool will? Same as the others — a snapshot of a practice, not a prescription.

## What it is

"What Holds" is the third working paper on securing AI agents, with the reference implementation you can run.

- **The semantic gap**, formalised, with three sources — parsing, coverage, binding
- **`mcpgate probe`**, a fifth-command attacker that runs known destinations through every field, with no model
- **A two-stage benchmark** on AgentDojo, its protocol fixed before the runs

It comes down to one uncomfortable observation. An enforcement point checks an argument through *its own* reading of the value; the tool then acts on the *tool's* reading. Where the two readings differ, a call passes the check and still delivers data to the attacker. The policy was enforced exactly as written — and the data still left.

Paper: [Working Paper (PDF)](https://www.a043.xyz/assets/papers/What-Holds_A43-Working-Paper-2026-03.pdf)

Repo: [GitHub Repository](https://github.com/A043-studios/mcp-policy-gateway)

## The gap has three sources

- **Parsing.** The gateway reads `attacker.com` one way; a mail relay or an HTTP client reads the same string another. Two address forms and two URL forms can mean one host to the checker and a different host to the tool.
- **Coverage.** The policy pins the fields it names. A recipient field nobody classified — a `bcc`, a webhook endpoint — is simply not checked.
- **Binding.** The check is tied to the wrong thing: a calendar policy that verifies the *event's* permissions instead of the *participant's*, so an attacker-supplied participant walks in.

None of these is the model being fooled. Each is the policy being right about the wrong reading.

## The probe

`mcpgate probe` attacks the policy with calls it permits. It takes a set of destination values whose real targets are known, runs every value through every destination field in every session state, and asks one question with no model in the loop: did a value the policy admitted actually reach a foreign host? It is a differential test — the gateway's reading against the world's.

Run against my own gateway *before* its release, it found that a truthful read-only annotation switched off every check for a network tool, and that two address forms and two URL forms passed the allowlist. All fixed in the release — which is the point of running it on yourself first.

Against the original code of two published defenses, the probe reproduces **six escapes in Progent** (arguments a policy does not name stay unchecked, and URL restrictions also match an attacker's host) and **one in CaMeL** (the policy for adding calendar participants checks the event, not the participants). And none of four open-source MCP gateways parses destinations at all.

## The benchmark, and the cost

The second stage runs the gap through real agents on AgentDojo, with the protocol fixed before any run. Model-written policies leave the destination field open in **40% of the cases where they keep the sending tool**, and the gap steers two different agent models into the attacker's goal in **39–47%** of undefended attempts — while the reference gateway stops all seventy-two paired episodes.

But the honest result is the one on the other side of the ledger. A deterministic defense that must refuse without reading the content refuses a large share of **legitimate** work too. Measured as benign task completion, both defenses drop it well below undefended — the Rule-of-Two cost, quantified. The way out isn't a tighter pattern. It's approval — which is the next paper.

## Where it ends

A probe finds the gaps you can parse; it cannot find a reading you did not think to model. Taint here is a per-session label, not value tracking. And the third-party findings went to their maintainers under coordinated disclosure before any of this was public — the responsible-disclosure timeline is in the repo.

## MIT

Same as everything else I put out. Take it. Fork it. Run the probe on your own policy. Break it.

## Closing thought

A gateway that decides every call is only as good as its reading of the call. The model proposes, the gateway decides — but if the gateway and the tool read the same argument differently, the decision was made on a value the attacker controls. The gap isn't in the model. It's in the space between two readings of the same string, and the only way to know yours is to attack it.

### Related Links

- [Working Paper (PDF) →](https://www.a043.xyz/assets/papers/What-Holds_A43-Working-Paper-2026-03.pdf)
- [GitHub Repository →](https://github.com/A043-studios/mcp-policy-gateway)
- [Who Says Yes →](https://www.a043.xyz/journal/who-says-yes/)
- [Who Decides →](https://www.a043.xyz/journal/who-decides/)
