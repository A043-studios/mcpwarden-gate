<!-- Draft comment for https://github.com/modelcontextprotocol/modelcontextprotocol/issues/3452
     Not posted. Review, then post it yourself if you want to. -->

Thanks for driving this. I work on the same problem from the gateway side and would like to add one argument and one implementation data point.

**Why approval has to bind to content, not to names.** If approval is a predicate over an identifier (server name, tool name), approving a benign definition at review time also approves whatever later sits behind that name. Rug pulls and configuration swaps (MCPoison, CVE-2025-54136) are the same failure. Binding approval to a hash of the reviewed content revokes it on any change. I wrote this up as Proposition 4 in [Who Decides: A Policy Gateway for the Model Context Protocol](https://www.a043.xyz/) (A+43 Studios Working Paper 2026-02).

**What the digest should cover.** Every field the model can see, not only `description`. The registry numbers posted above already show it: across 14,089 changed tools, `inputSchema` changed 6,911 times and `annotations` 4,228 times. Property descriptions inside `inputSchema` are read by the model like the tool description. So the digest should cover `name`, `title`, `description`, `inputSchema`, `outputSchema` and `annotations`, and the `instructions` string raised earlier in this thread should be pinned the same way.

**Who holds the pin.** A hash the server itself publishes helps against tampering in transit, but not against a malicious or compromised publisher, who simply publishes the new hash. The pin has to live on the client or gateway side and come from a review.

**What happens on change.** In my reference gateway, a changed definition is quarantined: the tool is neither shown to the model nor callable, the change is logged, and a `review` command shows a diff with screening hints and exits non-zero, so it works in CI. This avoids a hard failure while keeping unreviewed text out of the context. Two details mattered in practice: forward only the pinned fields (otherwise unpinned keys such as `_meta` reach the client), and do not start a stdio server whose pinned command changed, not even during review.

Happy to contribute test vectors for the field-coverage cases if useful.
