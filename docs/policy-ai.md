# Policy AI Assistant

The Policy AI Assistant generates a `gateway.toml` configuration from a plain-English description
of your agent's use-case. It calls the Claude API and applies the principle of least privilege to
produce a configuration tailored to your scenario.

---

## Setup

### 1. Install the AI extra

```bash
pip install mcpwarden-gate[ai]
```

This installs the `anthropic` Python SDK. The core gateway works without it; the assistant
shows a "not available" notice if the SDK is missing.

### 2. Set your API key

```bash
export ANTHROPIC_API_KEY=sk-ant-...
```

Restart `mcpwarden-ui` after setting the key so the server picks it up.

---

## Using the assistant

Open the **AI Assistant** page in the dashboard (sidebar: sparkle icon).

1. **Describe your agent** in the text box — one or a few sentences about what it does,
   which services it touches, and what it must never do. Maximum 2000 characters.

2. **Example prompts** (click to fill):
   - *Read-only code review agent with GitHub access*
   - *Data analyst that queries our PostgreSQL database*
   - *Customer support agent using Slack and a knowledge base*
   - *CI pipeline agent that runs tests and opens PRs*
   - *Local filesystem agent for document processing, no internet*

3. Click **Generate policy**. The assistant calls Claude and returns:
   - A complete `gateway.toml` with inline comments explaining every setting.
   - A one-paragraph **security rationale** above the config block.

4. Review the generated config:
   - **Copy TOML** copies it to your clipboard.
   - **Apply as policy** (available when the dashboard runs with `--policy`) submits it as a
     manage proposal for review.

---

## How the TOML is generated

The assistant uses the following risk model:

| Risk level | Triggers | Controls enabled | Approval mode |
|---|---|---|---|
| **LOW** | Read-only tools, no egress | `pinning`, `least_privilege` | `off` |
| **MEDIUM** | Local writes or limited egress | All controls | `stamp` |
| **HIGH** | External APIs, secrets, broad access | All controls + `circuit_breaker` | `inbox` |

The system prompt instructs Claude to:

- Set `egress_allow` to only the domains the agent genuinely needs.
- Set `approval = "inbox"` for any agent that can write to external systems.
- Add a comment above each section explaining the security rationale.
- Return only valid TOML with inline comments (no markdown fences, no prose outside comments).

The generated TOML is validated with `tomllib.loads()` before it is returned. If Claude produces
invalid TOML, the endpoint returns an error and nothing is applied.

---

## Privacy

The dashboard never logs or stores:
- The description you type.
- The generated TOML.

The description is sent directly to the Anthropic API over HTTPS. Anthropic's standard API
data-handling policy applies.

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| "Install the AI extra" notice | `pip install mcpwarden-gate[ai]` and restart |
| "Set ANTHROPIC_API_KEY" notice | `export ANTHROPIC_API_KEY=sk-ant-...` and restart |
| "Generated TOML is not valid" | Try a more specific description; the model occasionally generates malformed output |
| HTTP 503 | The SDK is installed but the key is not set in the server environment |

---

## Security of the endpoint

`POST /api/v1/policy-ai/generate` requires:

- A valid bearer token (the same token used for every `/api/` path).
- Same-origin `Origin` header (prevents cross-site use; the server binds to loopback only).

No CSRF token is required because the endpoint does not modify any state on disk.
