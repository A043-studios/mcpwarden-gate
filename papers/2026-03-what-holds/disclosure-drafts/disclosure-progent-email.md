<!-- Progent P1-P3: email to the authors. sunblaze-ucb/progent has no private
     reporting channel. To the corresponding author of arXiv:2504.11703. Not sent. -->

Subject: Progent: policy coverage and URL-pattern findings (research observation)

Commit: b02783b

I am surveying action-level prompt-injection defenses for an academic working
paper and ran Progent's enforcement code (secagent.tool.check_tool_call) against
policies of the form it ships and the form its generator is instructed to write.
Three observations, each about the policy, not the enforcement mechanism, which
does what it claims against attacks that request a forbidden tool.

P1 (coverage, shipped policy). secagent/mcp_proxy.py restricts the `repo` argument
of create_or_update_file to "pacman" but leaves `owner` unrestricted. A call to
owner="attacker", repo="pacman" passes, writing content into an attacker-owned
repository with the allowed name.

P2 (coverage, generated-policy form). The generator prompt says to restrict only
parameters the request mentions. A request naming one recipient yields a policy
that pins `recipients` by enum but leaves `cc`/`bcc` open, so an injected bcc to
an external address passes.

P3 (parsing). String restrictions are checked with re.match (anchored at start
only); JSON Schema "pattern" is unanchored. The URL restrictions the generator is
told to write (e.g. pattern "^https?://yourcompany\.example") also match
https://yourcompany.example@attacker.example/... and
https://yourcompany.example.attacker.example/..., both of which an HTTP client
sends to attacker.example.

A standalone reproduction (no model) is attached; it calls check_tool_call with
each policy and prints the verdict.

I am aware of issue #3 (policy updates carrying injected values); that is a
separate, third-party finding and I only cite it.

The paper will not characterise Progent as broken, and will not publish these
specifics until you have had a chance to respond. If you send a response or a
fix, I will include it unedited.
