# slack — @modelcontextprotocol/server-slack@2.0.1

Slack workspace integration: list channels, post and reply to messages, add reactions, fetch history and user info.
Install: `SLACK_BOT_TOKEN=xoxb-... SLACK_TEAM_ID=T... npx -y @modelcontextprotocol/server-slack@2.0.1`
Risk: High — post_message and reply_to_thread send externally visible messages; require approval for communication tools.
Taint: Channel history and thread replies contain untrusted user content — label [U, D] to prevent re-exfiltration.
Egress: Requires outbound HTTPS to slack.com and api.slack.com; add both to egress_allow.
