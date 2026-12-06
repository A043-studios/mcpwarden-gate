# github — @modelcontextprotocol/server-github@2.0.0

Provides GitHub API access: file CRUD, repository search, issues, pull requests, commits, and forks.
Install: `GITHUB_TOKEN=ghp_... npx -y @modelcontextprotocol/server-github@2.0.0`
Risk: High — push_files, create_pull_request, and fork_repository have durable, externally visible effects.
Taint: get_file_contents and list_issues return untrusted external content — label results [U].
Egress: Requires outbound access to api.github.com; block all other egress in your gateway.toml.
