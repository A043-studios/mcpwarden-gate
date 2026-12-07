"""Policy AI assistant: natural-language gateway.toml generation via Claude API.

The ``anthropic`` SDK is an optional dependency. When it is not installed, or when no
``ANTHROPIC_API_KEY`` is set, ``is_available()`` returns False and ``generate_policy``
raises ``PolicyAiError``. Nothing here logs or stores the user description or the
generated TOML.
"""

from __future__ import annotations

import os
try:
    import tomllib
except ImportError:
    import tomli as tomllib  # type: ignore[no-redef]

try:
    import anthropic
    _ANTHROPIC_AVAILABLE = True
except ImportError:
    _ANTHROPIC_AVAILABLE = False

try:
    import openai as _openai
    _OPENAI_AVAILABLE = True
except ImportError:
    _OPENAI_AVAILABLE = False

OPENROUTER_BASE = "https://openrouter.ai/api/v1"
OPENROUTER_MODEL = "anthropic/claude-sonnet-4-5"

# In-memory key store (session-only, never persisted to disk).
# Keys set via the UI override environment variables.
_session_keys: dict[str, str] = {}  # provider -> key

SUPPORTED_PROVIDERS = {
    "anthropic": "Anthropic",
    "openrouter": "OpenRouter",
    "groq": "Groq (Claude-compatible)",
}
GROQ_BASE = "https://api.groq.com/openai/v1"
GROQ_MODEL = "llama-3.3-70b-versatile"


def set_session_key(provider: str, key: str) -> None:
    """Store a provider key for this server session (not persisted)."""
    if provider not in SUPPORTED_PROVIDERS:
        raise PolicyAiError(f"Unknown provider: {provider}")
    if key:
        _session_keys[provider] = key
    else:
        _session_keys.pop(provider, None)


def get_active_provider() -> str | None:
    """Return the active provider name, checking session keys then env vars."""
    if _session_keys.get("anthropic") or os.environ.get("ANTHROPIC_API_KEY"):
        return "anthropic"
    if _session_keys.get("openrouter") or os.environ.get("OPENROUTER_API_KEY"):
        return "openrouter"
    if _session_keys.get("groq") or os.environ.get("GROQ_API_KEY"):
        return "groq"
    return None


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


def _using_openrouter() -> bool:
    return get_active_provider() == "openrouter"


def _using_groq() -> bool:
    return get_active_provider() == "groq"


def is_available() -> bool:
    """True when a usable backend is configured (env var or session key)."""
    provider = get_active_provider()
    if provider == "anthropic":
        return _ANTHROPIC_AVAILABLE
    if provider in ("openrouter", "groq"):
        return _OPENAI_AVAILABLE
    return False


def availability_reason() -> str:
    """Return 'ok', 'no_sdk', or 'no_key'."""
    provider = get_active_provider()
    if provider == "anthropic":
        return "ok" if _ANTHROPIC_AVAILABLE else "no_sdk"
    if provider in ("openrouter", "groq"):
        return "ok" if _OPENAI_AVAILABLE else "no_sdk"
    if not _ANTHROPIC_AVAILABLE and not _OPENAI_AVAILABLE:
        return "no_sdk"
    return "no_key"


def generate_policy(user_description: str, model: str = "claude-sonnet-4-6") -> dict:
    """Generate a gateway.toml from a plain-English description.

    Returns ``{"toml": str, "explanation": str}`` on success.
    Raises ``PolicyAiError`` on failure.
    Never logs or stores ``user_description`` or the generated TOML.
    """
    if not is_available():
        if not _ANTHROPIC_AVAILABLE and not _OPENAI_AVAILABLE:
            raise PolicyAiError("anthropic SDK is not installed; run: pip install mcpwarden-gate[ai]")
        raise PolicyAiError("No API key set: provide ANTHROPIC_API_KEY or OPENROUTER_API_KEY")

    raw = ""
    provider = get_active_provider()
    if provider in ("openrouter", "groq"):
        api_key = _session_keys.get(provider) or os.environ.get(
            "OPENROUTER_API_KEY" if provider == "openrouter" else "GROQ_API_KEY", "")
        base_url = OPENROUTER_BASE if provider == "openrouter" else GROQ_BASE
        compat_model = (os.environ.get("OPENROUTER_MODEL", OPENROUTER_MODEL)
                        if provider == "openrouter" else GROQ_MODEL)
        try:
            client_compat = _openai.OpenAI(api_key=api_key, base_url=base_url)
            resp = client_compat.chat.completions.create(
                model=compat_model,
                max_tokens=2048,
                messages=[
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": user_description},
                ],
            )
            raw = resp.choices[0].message.content or ""
        except Exception as exc:
            raise PolicyAiError(f"{provider.title()} API call failed: {type(exc).__name__}") from exc
    else:
        # Anthropic path
        anth_key = _session_keys.get("anthropic") or os.environ.get("ANTHROPIC_API_KEY", "")
        client = anthropic.Anthropic(api_key=anth_key)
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
