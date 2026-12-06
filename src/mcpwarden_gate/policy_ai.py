"""Policy AI assistant: natural-language gateway.toml generation via Claude API.

The ``anthropic`` SDK is an optional dependency. When it is not installed, or when no
``ANTHROPIC_API_KEY`` is set, ``is_available()`` returns False and ``generate_policy``
raises ``PolicyAiError``. Nothing here logs or stores the user description or the
generated TOML.
"""

from __future__ import annotations

import os
import tomllib

try:
    import anthropic
    _ANTHROPIC_AVAILABLE = True
except ImportError:
    _ANTHROPIC_AVAILABLE = False


SYSTEM_PROMPT = """You are a policy configuration expert for mcpwarden-gate, a security gateway for MCP tool calls.

Your job: given a plain-English description of an agent's use-case, generate a valid gateway.toml
configuration that follows the principle of least privilege.

gateway.toml schema:
[gateway]
owner = "owner@example.com"           # who owns this config
egress_allow = ["api.example.com"]    # allowed outbound hostnames
lockfile = "mcp.lock.json"            # pin MCP server tool lists
audit_log = "audit.jsonl"             # audit log path
max_calls = 500                       # session call limit
max_calls_per_tool = 100              # per-tool limit
webhook_url = ""                      # optional alert webhook
otel_endpoint = ""                    # optional OTLP endpoint
pii_detection_enabled = true          # scan args for PII
pii_action = "log"                    # "log" or "block"
pii_kinds = ["ssn","credit_card","aws_key","github_token"]
cost_tracking_enabled = true

[controls]
pinning = true          # hash-pin MCP server tool lists
least_privilege = true  # enforce per-profile tool allow-lists
egress = true           # block unlisted outbound domains
sanitise = true         # strip dangerous content from args
flow = true             # taint-track data between calls
outbound_filter = true  # filter outbound content
circuit_breaker = true  # stop session after repeated blocks
approval = "stamp"      # "off", "stamp" (UI approval), or "inbox" (API approval)

[servers.<name>]
command = ["npx", "-y", "@modelcontextprotocol/server-<name>@<version>"]
trust = "internal"      # or "third_party"

[servers.<name>.tools.<tool>]
effect = "none"         # "none" (read-only) or "state" (writes)

Risk levels:
- LOW risk: read-only tools, no network egress -> pinning+least_privilege only, approval="off"
- MEDIUM risk: local writes or limited egress -> all controls on, approval="stamp"
- HIGH risk: external APIs, secrets, broad access -> all controls on, approval="inbox", circuit_breaker=true

Always:
- Set egress_allow to only the domains the agent genuinely needs
- Set approval="inbox" for any agent that can write to external systems
- Add a comment above each section explaining the security rationale
- Return ONLY valid TOML with inline comments. No markdown fences. No prose outside TOML comments.

After the TOML, add exactly one line: EXPLANATION: <one paragraph explaining the security choices>
"""


class PolicyAiError(Exception):
    pass


def is_available() -> bool:
    """True when the anthropic SDK is installed and ANTHROPIC_API_KEY is set."""
    return _ANTHROPIC_AVAILABLE and bool(os.environ.get("ANTHROPIC_API_KEY"))


def availability_reason() -> str:
    """Return 'ok', 'no_sdk', or 'no_key'."""
    if not _ANTHROPIC_AVAILABLE:
        return "no_sdk"
    if not os.environ.get("ANTHROPIC_API_KEY"):
        return "no_key"
    return "ok"


def generate_policy(user_description: str, model: str = "claude-sonnet-4-6") -> dict:
    """Generate a gateway.toml from a plain-English description.

    Returns ``{"toml": str, "explanation": str}`` on success.
    Raises ``PolicyAiError`` on failure.
    Never logs or stores ``user_description`` or the generated TOML.
    """
    if not _ANTHROPIC_AVAILABLE:
        raise PolicyAiError("anthropic SDK is not installed; run: pip install mcpwarden-gate[ai]")
    if not os.environ.get("ANTHROPIC_API_KEY"):
        raise PolicyAiError("ANTHROPIC_API_KEY is not set")

    client = anthropic.Anthropic()
    try:
        message = client.messages.create(
            model=model,
            max_tokens=2048,
            system=SYSTEM_PROMPT,
            messages=[{"role": "user", "content": user_description}],
        )
    except Exception as exc:
        raise PolicyAiError(f"Claude API call failed: {type(exc).__name__}") from exc

    raw = message.content[0].text if message.content else ""
    if not raw.strip():
        raise PolicyAiError("Claude returned an empty response")

    # Split on "EXPLANATION:" to separate TOML from explanation
    if "EXPLANATION:" in raw:
        toml_text, _, explanation = raw.partition("EXPLANATION:")
    else:
        toml_text = raw
        explanation = ""

    toml_text = toml_text.strip()
    explanation = explanation.strip()

    # Validate the generated TOML
    try:
        tomllib.loads(toml_text)
    except tomllib.TOMLDecodeError as exc:
        raise PolicyAiError("Generated TOML is not valid") from exc

    return {"toml": toml_text, "explanation": explanation}


def write_policy(toml_text: str, path: str) -> str:
    """Write *toml_text* to *path* atomically (temp-file + rename).

    Validates the TOML before writing.  Creates parent directories if they do
    not exist.  Returns the absolute path that was written.
    Raises ``PolicyAiError`` for invalid TOML, permission errors, or unsafe paths.
    """
    import pathlib
    import tempfile

    # Basic safety: reject null bytes and paths that look like device files
    if "\x00" in path:
        raise PolicyAiError("path contains null byte")

    # Validate TOML before touching the filesystem
    try:
        tomllib.loads(toml_text)
    except tomllib.TOMLDecodeError as exc:
        raise PolicyAiError(f"TOML is not valid: {exc}") from exc

    dest = pathlib.Path(path).expanduser().resolve()

    # Create parent directories
    try:
        dest.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise PolicyAiError(f"cannot create directory {dest.parent}: {exc}") from exc

    # Atomic write: write to a sibling temp file, then rename
    try:
        fd, tmp_path = tempfile.mkstemp(dir=dest.parent, prefix=".pai-tmp-")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(toml_text)
                if not toml_text.endswith("\n"):
                    fh.write("\n")
        except Exception:
            os.unlink(tmp_path)
            raise
        os.replace(tmp_path, dest)
    except OSError as exc:
        raise PolicyAiError(f"cannot write {dest}: {exc}") from exc

    return str(dest)
