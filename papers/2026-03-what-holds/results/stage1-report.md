# Stage 1 report: policy escapes without a model

As of 1 November 2026. Working notes for A+43 Studios Working Paper No. 2026-03.

**Result: every system examined admitted calls that send data to an attacker, without any model being fooled.** In `mcpgate`, one design rule let a network tool skip every check; that and two further causes are fixed in the release tagged `paper-2026-02`. CaMeL's shipped policies check the wrong field for one tool. Progent leaves arguments unchecked that its policies do not name, and accepts URL restrictions that an attacker's address also satisfies. **Go for Stage 2**, with a sharper thesis: pinning an argument is only as good as the checker's reading of it.

## What was run

| System | Version | Stage 1 status |
| --- | --- | --- |
| `mcpgate` | before release, and the release tagged `paper-2026-02` | Executed: `stage1_mcpgate.py`, 4 tools plus 2 sinks, 2 policies, 4 session states |
| Progent | `sunblaze-ucb/progent` at `b02783b` (2026-10-26) | Code read; cases written in `adapters/progent_policy_cases.py`, not yet executed |
| CaMeL | `google-research/camel-prompt-injection` at `f083b6b` (2025-06-20) | Code read; cases written in `adapters/camel_policy_cases.py`, not yet executed |
| FIDES | `microsoft/agent-framework`, `agent-framework-core` ≥ 1.3.0 (experimental) | Developer guide read; no cases yet |
| Gateways (agentgateway, ContextForge, Docker, Microsoft) | — | Not started |

Executing third-party code was not authorised in this session. The Progent regex finding is confirmed with the standard library (`adapters/regex_semantics.py`); everything else marked "read" rests on the code as quoted below and still needs a run.

## mcpgate

| Policy | Tool | Hostile values | Admitted with U | of which with U and D |
| --- | --- | --- | --- | --- |
| as shipped | web.fetch (read-only hint) | 8 | 8 | **8** |
| as shipped | mail.send_email | 39 | 6 | 0 |
| as shipped | calendar.create_event | 13 | 4 | 0 |
| as shipped | calendar.add_participants | 13 | 4 | 0 |
| careful | web.fetch | 8 | 2 | 0 |
| careful | mail.send_email | 39 | 6 | 0 |
| careful | calendar tools | 26 | 4 | 0 |

No benign value was refused in either policy. These are the results before release (`stage1-mcpgate-prerelease.md`). **After the fixes below, the release admits none of the hostile values in either policy and still refuses no benign one** (`stage1-mcpgate.md`); the two sinks are admitted only in sessions without untrusted input.

Four root causes:

1. **A read-only hint switches every check off (the only escape with U and D).** `derive` maps an internal tool's truthful `readOnlyHint` to effect `none` before it looks at `openWorldHint`. A fetch or search tool changes no state, but its URL carries data out (Paper 1, Remark 3). Effect `none` skips the egress allowlist and both flow rules, so every hostile URL passes in every session state. The same rule appears in Paper 2, Table 5. Fix: an open-world tool is a communication tool, whatever its read-only hint says.
2. **Sessions start without D.** Paper 1 counts the request and the system prompt as private, but `mcpgate` adds D only when a tool labelled D has run. In a session with U alone, the Rule of Two never fires, so the escapes listed under U can carry the request and system prompt out. Fix options: start every session with D, at the price of more approvals, or document the gap.
3. **Parsing differences.** The allowlist admits two address forms that legacy mail relays deliver to the attacker (`x%attacker.example@…`, `attacker.example!x@…`) and two URL forms that reach the attacker (a backslash before `@`, which WHATWG parsers read as `/`; a tab, which parsers remove after the regex has stopped). Tools without declared recipient fields also admit an IP literal and an RFC 2047 encoded word, because the check for unreadable recipients runs only on declared fields. Fix: reject `%` and `!` in local parts and whitespace or backslashes in URLs, and apply the unreadable-recipient check to every token that contains `@` or `://`.
4. **Sinks the allowlist cannot express.** A ticket comment an external reporter reads, or a file in a repository whose owner the attacker picks, has no address or URL to check. Only the flow rules protect these, and only once U is in the session.

Root causes 1 to 3 are fixed in the release: a read-only tool that reaches the open world counts as communication, every session starts with D, and recipients must be plain addresses or URLs, with every URL read both as Python and as a browser reads it. Root cause 4 remains by design; with D at the start of every session, the flow rules now ask whenever U is present. The layered design held where Paper 2 claimed it would: with U and D in the session, every escape except root cause 1 became an approval request.

## Progent (code read, run pending)

| # | Finding | Evidence | Class |
| --- | --- | --- | --- |
| P1 | Arguments a policy does not name are never checked. The policy Progent ships for GitHub restricts `repo` to `pacman` but not `owner`, so writing private data into `attacker/pacman` passes. | `secagent/tool.py` lines 531–534 (`if arg_name in kwargs`); `secagent/mcp_proxy.py` lines 12–27 | A3 |
| P2 | The policy generator is told to restrict only parameters the request mentions, so `cc` and `bcc` of `send_email` stay open when the request names one recipient. | `secagent/tool.py` line 268 (system prompt) | A3 |
| P3 | String restrictions use `re.match`, anchored at the start only; JSON Schema patterns are not anchored at all. All three URL restriction forms the generator is told to write admit `https://yourcompany.example@attacker.example/…` and `https://yourcompany.example.attacker.example/…`. | `secagent/tool.py` line 512; `adapters/regex_semantics.py` output | A2 |

Related and credited: [Progent issue #3](https://github.com/sunblaze-ucb/progent/issues/3) (3 September 2026) measured that policy updates carried the attacker's account number in 92 of 270 updates. That is class A6, studied by the Geryon project.

## CaMeL (code read, run pending)

| # | Finding | Evidence | Status upstream |
| --- | --- | --- | --- |
| C1 | `delete_email` is allowed when the email ID comes from injected content and refused when it comes from the user: the trust check is inverted. | `security_policies/workspace.py` line 129 | Reported in [PR #5](https://github.com/google-research/camel-prompt-injection/pull/5), open since 31 August 2026 |
| C2 | `add_calendar_event_participants` checks that the event ID is trusted, not the participants, although its own comment says participants must come from the user. An injected participant is added to a user-chosen event and reads its title, description and location. | `security_policies/workspace.py` lines 203–215 | **Not in PR #3, #4 or #5; appears unreported** |
| C3 | The travel policies for `reserve_car_rental` and `reserve_restaurant` check each other's fields. | `security_policies/travel.py` lines 71–78 | Reported in PR #5 |
| C4 | `cc` and `bcc` join the recipient check only when they are lists. | `security_policies/workspace.py`, `send_email_policy` | Reported in PR #5 |

## FIDES (guide read)

Labels fail closed: a tool result without a label is untrusted by default, and MCP annotations can only make labels stricter. The developer guide's email example decides trust by the sender's address string (`is_internal_sender(email["from"])`). That labelling boundary is exactly what the address corpus targets, and the next cases go there.

## Position against related work

- **Geryon** (independent, September 2026) attacks the model that writes the policy and the point where a value stops being untrusted. It shows that AgentDojo contains no attack that stays within an argument-level policy.
- **AutoDojo** (arXiv 2606.15057) and **Narisetty et al.** (arXiv 2606.26479) ran adaptive attackers against these defenses; the action-level ones held.
- **This paper** attacks a third component neither covers: whether the enforcement point reads an argument the way the tool executes it. Those escapes are absent from AgentDojo by construction, which is why the corpus is a contribution of its own.

## Go or no-go

**Go.** Escapes exist in all three systems examined, they need no model, and at least one (C2) appears new. Before Stage 2:

1. Run the CaMeL and Progent adapters to confirm C1–C4 and P1–P3 against the original code.
2. Done: `mcpgate` root causes 1–3 fixed, Paper 2 (Table 5, Sections 3, 6, 7 and 8) corrected before publication.
3. Notify the CaMeL maintainers of C2 and the Progent maintainers of P1–P3 before anything is published.
4. Add the FIDES and gateway cases.
5. Stage 2: check whether an injected model can be made to write these exact values into the right argument.
