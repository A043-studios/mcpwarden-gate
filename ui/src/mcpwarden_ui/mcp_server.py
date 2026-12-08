"""``mcpwarden-mcp``: an MCP server that exposes the mcpwarden-ui dashboard as LLM-callable tools.

Usage (stdio transport, the standard for Claude Desktop / Claude Code):

    mcpwarden-mcp --url http://127.0.0.1:8421 --token <bearer-token>

The token is the same one printed by ``mcpwarden-ui`` at startup.

**Recommended — use the env var instead of --token to avoid token exposure in ``ps aux``:**

    export MCPWARDEN_TOKEN=<token>
    mcpwarden-mcp --url http://127.0.0.1:8421

For Claude Desktop add it to ``claude_desktop_config.json`` with the env var::

    {
      "mcpServers": {
        "mcpwarden": {
          "command": "mcpwarden-mcp",
          "args": ["--url", "http://127.0.0.1:8421"],
          "env": {"MCPWARDEN_TOKEN": "<token>"}
        }
      }
    }

If you must pass ``--token`` directly::

    {
      "mcpServers": {
        "mcpwarden": {
          "command": "mcpwarden-mcp",
          "args": ["--url", "http://127.0.0.1:8421", "--token", "<token>"]
        }
      }
    }

Security note:
  Do NOT add mcpwarden-mcp to the MCP config of an agent that is itself running
  through mcpwarden-gate. If the same model that is being gated can also call
  ``decide``, a prompt injection in a tool result can self-approve pending
  requests, bypassing the inbox protection entirely. Use mcpwarden-mcp only
  from a separate, trusted client (e.g. a human operator monitoring a headless
  agent from their own Claude Desktop session).

Architecture:
  Claude → stdio → mcpwarden-mcp → HTTP+Bearer → mcpwarden-ui (:8421) → audit log / gateway.toml

Capabilities:
  Tools (read):
    get_health, get_model, get_stats, get_session, get_policy, get_clients, get_inbox
  Tools (config writes — only when dashboard started with --policy):
    add_server, delete_server, update_gateway, update_controls,
    add_profile, update_profile, delete_profile,
    add_tool_policy, update_tool_policy
  Tools (inbox — only when dashboard started with --inbox):
    decide  (disabled when server started with --no-mcp-decide)
  Resources:
    mcpwarden://health, mcpwarden://policy, mcpwarden://sessions
  Prompts:
    audit_review, security_check, add_server_guided
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import time
from typing import Any

import httpx
from mcp.server.mcpserver import MCPServer
from mcp.types import TextContent

# ---------------------------------------------------------------------------
# HTTP client helpers
# ---------------------------------------------------------------------------

_DEFAULT_TIMEOUT = 15.0


class DashboardClient:
    """Thin async HTTP wrapper around the mcpwarden-ui REST API."""

    def __init__(self, base_url: str, token: str) -> None:
        self._base = base_url.rstrip("/")
        self._token = token
        self._csrf: str | None = None
        # a single client, re-used across calls; created lazily
        self._http: httpx.AsyncClient | None = None

    def _client(self) -> httpx.AsyncClient:
        if self._http is None or self._http.is_closed:
            self._http = httpx.AsyncClient(
                timeout=_DEFAULT_TIMEOUT,
                headers={"Authorization": f"Bearer {self._token}"},
            )
        return self._http

    async def close(self) -> None:
        if self._http and not self._http.is_closed:
            await self._http.aclose()

    # ---- GET helpers -------------------------------------------------------

    async def get(self, path: str, **params: Any) -> dict:
        url = self._base + path
        r = await self._client().get(url, params={k: v for k, v in params.items() if v is not None})
        r.raise_for_status()
        return r.json()

    # ---- CSRF + POST helpers -----------------------------------------------

    async def _get_csrf(self) -> str:
        if self._csrf:
            return self._csrf
        data = await self.get("/api/v1/config/csrf")
        self._csrf = data["csrf"]
        return self._csrf

    async def config_post(self, path: str, body: dict) -> dict:
        csrf = await self._get_csrf()
        url = self._base + path
        r = await self._client().post(
            url,
            json=body,
            headers={
                "Authorization": f"Bearer {self._token}",
                "X-MWG-CSRF": csrf,
                "Content-Type": "application/json",
                "Origin": self._origin(),
                "Host": self._host(),
            },
        )
        if r.status_code == 403:
            self._csrf = None   # stale CSRF, will refetch next call
        r.raise_for_status()
        return r.json()

    async def inbox_post(self, path: str, body: dict, inbox_csrf: str,
                          extra_headers: dict | None = None) -> dict:
        url = self._base + path
        headers = {
            "Authorization": f"Bearer {self._token}",
            "X-MWG-CSRF": inbox_csrf,
            "Content-Type": "application/json",
            "Origin": self._origin(),
            "Host": self._host(),
        }
        if extra_headers:
            headers.update(extra_headers)
        r = await self._client().post(
            url,
            json=body,
            headers=headers,
        )
        r.raise_for_status()
        return r.json()

    def _origin(self) -> str:
        from urllib.parse import urlparse
        p = urlparse(self._base)
        return f"{p.scheme}://{p.netloc}"

    def _host(self) -> str:
        from urllib.parse import urlparse
        return urlparse(self._base).netloc


# ---------------------------------------------------------------------------
# Error formatting
# ---------------------------------------------------------------------------

def _ok(data: dict | list | str) -> list[TextContent]:
    if isinstance(data, str):
        return [TextContent(type="text", text=data)]
    return [TextContent(type="text", text=json.dumps(data, indent=2, ensure_ascii=False))]


def _err(msg: str) -> list[TextContent]:
    return [TextContent(type="text", text=f"Error: {msg}")]


def _http_err(exc: httpx.HTTPStatusError) -> list[TextContent]:
    try:
        body = exc.response.json()
        detail = body.get("error", str(exc))
    except Exception:
        detail = str(exc)
    return _err(f"HTTP {exc.response.status_code}: {detail}")


# ---------------------------------------------------------------------------
# Build the MCP server
# ---------------------------------------------------------------------------

def build_server(client: DashboardClient) -> MCPServer:
    srv = MCPServer(
        name="mcpwarden",
        instructions=(
            "You are connected to a mcpwarden-ui dashboard. "
            "Use get_health first to discover which capabilities are active "
            "(config_editable → write tools; inbox_enabled → decide tool; mcp_decide_enabled → decide is active). "
            "Read tools are always available. Write tools require --policy. The decide tool requires --inbox and is disabled when the server uses --no-mcp-decide."
        ),
    )

    # =========================================================================
    # READ TOOLS
    # =========================================================================

    @srv.tool(
        name="get_health",
        description=(
            "Return dashboard health and capability flags: config_editable (write tools available), "
            "read_errors, version. Call this first to discover what the dashboard supports."
        ),
    )
    async def get_health() -> list[TextContent]:
        try:
            return _ok(await client.get("/api/v1/health"))
        except httpx.HTTPStatusError as e:
            return _http_err(e)
        except Exception as e:
            return _err(str(e))

    @srv.tool(
        name="get_model",
        description=(
            "Return the full dashboard model: active sessions, egress events, chain integrity, "
            "tool call counts, label distributions. This is the main data view of the dashboard."
        ),
    )
    async def get_model() -> list[TextContent]:
        try:
            return _ok(await client.get("/api/v1/model"))
        except httpx.HTTPStatusError as e:
            return _http_err(e)
        except Exception as e:
            return _err(str(e))

    @srv.tool(
        name="get_stats",
        description=(
            "Return call statistics for a time window. "
            "bucket: 'hour'|'day'|'week' (default 'day'). "
            "from_ts / to_ts: Unix timestamps (default: last 7 days). "
            "profile: filter to one profile name (optional)."
        ),
    )
    async def get_stats(
        bucket: str = "day",
        from_ts: float | None = None,
        to_ts: float | None = None,
        profile: str | None = None,
    ) -> list[TextContent]:
        now = time.time()
        f = from_ts if from_ts is not None else now - 7 * 86400
        t = to_ts if to_ts is not None else now
        try:
            return _ok(await client.get("/api/v1/stats", **{"from": f, "to": t, "bucket": bucket, "profile": profile}))
        except httpx.HTTPStatusError as e:
            return _http_err(e)
        except Exception as e:
            return _err(str(e))

    @srv.tool(
        name="get_session",
        description=(
            "Return one page of events for a session (sid: 16 hex chars). "
            "cursor: row index to start from (0 = beginning). "
            "limit: rows per page (1–500, default 200)."
        ),
    )
    async def get_session(
        sid: str,
        cursor: int = 0,
        limit: int = 200,
    ) -> list[TextContent]:
        import re
        if not re.match(r"[0-9a-f]{16}\Z", sid):
            return _err("sid must be 16 lowercase hex characters")
        try:
            return _ok(await client.get(f"/api/v1/sessions/{sid}", cursor=cursor, limit=min(500, max(1, limit))))
        except httpx.HTTPStatusError as e:
            return _http_err(e)
        except Exception as e:
            return _err(str(e))

    @srv.tool(
        name="get_policy",
        description=(
            "Return the current gateway policy: servers (name, transport, trust, tools), "
            "profiles (name, allow list), controls (pinning, egress, …), gateway settings."
        ),
    )
    async def get_policy() -> list[TextContent]:
        try:
            return _ok(await client.get("/api/v1/policy"))
        except httpx.HTTPStatusError as e:
            return _http_err(e)
        except Exception as e:
            return _err(str(e))

    @srv.tool(
        name="get_clients",
        description=(
            "Return AI-client routing status: for each known client (Claude Desktop, Claude Code, "
            "Cursor, VS Code) list their config files and how many servers route through the gateway."
        ),
    )
    async def get_clients() -> list[TextContent]:
        try:
            return _ok(await client.get("/api/v1/clients"))
        except httpx.HTTPStatusError as e:
            return _http_err(e)
        except Exception as e:
            return _err(str(e))

    @srv.tool(
        name="get_inbox",
        description=(
            "Return open approval requests waiting for a human decision. "
            "Only available when the dashboard was started with --inbox. "
            "Returns 404 otherwise."
        ),
    )
    async def get_inbox() -> list[TextContent]:
        try:
            return _ok(await client.get("/api/v1/inbox"))
        except httpx.HTTPStatusError as e:
            return _http_err(e)
        except Exception as e:
            return _err(str(e))

    # =========================================================================
    # CONFIG WRITE TOOLS  (require --policy)
    # =========================================================================

    @srv.tool(
        name="add_server",
        description=(
            "Add a new MCP server to gateway.toml (requires config_editable=true). "
            "transport: 'stdio'|'http'|'sse'. "
            "trust: 'internal'|'third_party'. "
            "For stdio: command=['python', 'server.py']. "
            "For http: url='http://...'. "
            "For sse: sse_url='http://...'. "
            "Returns 409 if a server with that name already exists."
        ),
    )
    async def add_server(
        name: str,
        transport: str,
        trust: str,
        command: list[str] | None = None,
        url: str | None = None,
        sse_url: str | None = None,
    ) -> list[TextContent]:
        body: dict[str, Any] = {"name": name, "transport": transport, "trust": trust}
        if command is not None:
            body["command"] = command
        if url is not None:
            body["url"] = url
        if sse_url is not None:
            body["sse_url"] = sse_url
        try:
            return _ok(await client.config_post("/api/v1/config/servers", body))
        except httpx.HTTPStatusError as e:
            return _http_err(e)
        except Exception as e:
            return _err(str(e))

    @srv.tool(
        name="delete_server",
        description=(
            "Remove a server and all its tool-policy subsections from gateway.toml. "
            "Returns 404 if the server does not exist."
        ),
    )
    async def delete_server(name: str) -> list[TextContent]:
        try:
            return _ok(await client.config_post("/api/v1/config/servers/delete", {"name": name}))
        except httpx.HTTPStatusError as e:
            return _http_err(e)
        except Exception as e:
            return _err(str(e))

    @srv.tool(
        name="update_gateway",
        description=(
            "Update [gateway] fields in gateway.toml. All fields are optional — only provided fields are changed. "
            "owner: string (email/name of the person the agent works for). "
            "egress_allow: list of domain strings (e.g. ['example.com']). "
            "max_calls: int 1–10000. "
            "max_calls_per_tool: int 1–10000. "
            "initial_labels: list of uppercase label strings (e.g. ['D'])."
        ),
    )
    async def update_gateway(
        owner: str | None = None,
        egress_allow: list[str] | None = None,
        max_calls: int | None = None,
        max_calls_per_tool: int | None = None,
        initial_labels: list[str] | None = None,
    ) -> list[TextContent]:
        body: dict[str, Any] = {}
        if owner is not None:
            body["owner"] = owner
        if egress_allow is not None:
            body["egress_allow"] = egress_allow
        if max_calls is not None:
            body["max_calls"] = max_calls
        if max_calls_per_tool is not None:
            body["max_calls_per_tool"] = max_calls_per_tool
        if initial_labels is not None:
            body["initial_labels"] = initial_labels
        if not body:
            return _err("At least one field must be provided")
        try:
            return _ok(await client.config_post("/api/v1/config/gateway", body))
        except httpx.HTTPStatusError as e:
            return _http_err(e)
        except Exception as e:
            return _err(str(e))

    @srv.tool(
        name="update_controls",
        description=(
            "Toggle security controls in [controls] in gateway.toml. All fields optional. "
            "Boolean controls: pinning, least_privilege, egress, sanitise, flow, outbound_filter, circuit_breaker. "
            "approval: 'elicit' (ask human)|'deny' (never allow)|'stamp' (always allow)."
        ),
    )
    async def update_controls(
        pinning: bool | None = None,
        least_privilege: bool | None = None,
        egress: bool | None = None,
        sanitise: bool | None = None,
        flow: bool | None = None,
        outbound_filter: bool | None = None,
        circuit_breaker: bool | None = None,
        approval: str | None = None,
    ) -> list[TextContent]:
        body: dict[str, Any] = {}
        for k, v in [
            ("pinning", pinning), ("least_privilege", least_privilege),
            ("egress", egress), ("sanitise", sanitise), ("flow", flow),
            ("outbound_filter", outbound_filter), ("circuit_breaker", circuit_breaker),
        ]:
            if v is not None:
                body[k] = v
        if approval is not None:
            body["approval"] = approval
        if not body:
            return _err("At least one control must be provided")
        try:
            return _ok(await client.config_post("/api/v1/config/controls", body))
        except httpx.HTTPStatusError as e:
            return _http_err(e)
        except Exception as e:
            return _err(str(e))

    @srv.tool(
        name="add_profile",
        description=(
            "Add a new [profiles.NAME] block to gateway.toml. "
            "allow: list of 'server.tool' strings (e.g. ['mail.read_inbox', 'files.read_file']). "
            "Returns 409 if the profile already exists."
        ),
    )
    async def add_profile(name: str, allow: list[str]) -> list[TextContent]:
        try:
            return _ok(await client.config_post("/api/v1/config/profiles", {"name": name, "allow": allow}))
        except httpx.HTTPStatusError as e:
            return _http_err(e)
        except Exception as e:
            return _err(str(e))

    @srv.tool(
        name="update_profile",
        description=(
            "Replace the allow list of an existing profile. "
            "allow: new list of 'server.tool' strings. "
            "Returns 404 if the profile does not exist."
        ),
    )
    async def update_profile(name: str, allow: list[str]) -> list[TextContent]:
        try:
            return _ok(await client.config_post("/api/v1/config/profiles/update", {"name": name, "allow": allow}))
        except httpx.HTTPStatusError as e:
            return _http_err(e)
        except Exception as e:
            return _err(str(e))

    @srv.tool(
        name="delete_profile",
        description=(
            "Remove a [profiles.NAME] block from gateway.toml. "
            "Returns 404 if the profile does not exist."
        ),
    )
    async def delete_profile(name: str) -> list[TextContent]:
        try:
            return _ok(await client.config_post("/api/v1/config/profiles/delete", {"name": name}))
        except httpx.HTTPStatusError as e:
            return _http_err(e)
        except Exception as e:
            return _err(str(e))

    @srv.tool(
        name="add_tool_policy",
        description=(
            "Add a [servers.SERVER.tools.TOOL] policy block to gateway.toml. "
            "effect: 'none'|'state'|'destructive'|'communication' (optional). "
            "labels: list of uppercase label strings (optional). "
            "recipient_args: list of tool argument names that hold recipients (optional). "
            "path_args: list of tool argument names that hold file paths (optional). "
            "owner_reply_ok: bool — allow replies to the task owner without egress check (optional). "
            "Returns 409 if the policy already exists."
        ),
    )
    async def add_tool_policy(
        server: str,
        tool: str,
        effect: str | None = None,
        labels: list[str] | None = None,
        recipient_args: list[str] | None = None,
        path_args: list[str] | None = None,
        owner_reply_ok: bool | None = None,
    ) -> list[TextContent]:
        body: dict[str, Any] = {"server": server, "tool": tool}
        if effect is not None:
            body["effect"] = effect
        if labels is not None:
            body["labels"] = labels
        if recipient_args is not None:
            body["recipient_args"] = recipient_args
        if path_args is not None:
            body["path_args"] = path_args
        if owner_reply_ok is not None:
            body["owner_reply_ok"] = owner_reply_ok
        try:
            return _ok(await client.config_post("/api/v1/config/tools", body))
        except httpx.HTTPStatusError as e:
            return _http_err(e)
        except Exception as e:
            return _err(str(e))

    @srv.tool(
        name="update_tool_policy",
        description=(
            "Replace a [servers.SERVER.tools.TOOL] policy block (delete + re-append). "
            "Same fields as add_tool_policy. Creates the block if it does not exist."
        ),
    )
    async def update_tool_policy(
        server: str,
        tool: str,
        effect: str | None = None,
        labels: list[str] | None = None,
        recipient_args: list[str] | None = None,
        path_args: list[str] | None = None,
        owner_reply_ok: bool | None = None,
    ) -> list[TextContent]:
        body: dict[str, Any] = {"server": server, "tool": tool}
        if effect is not None:
            body["effect"] = effect
        if labels is not None:
            body["labels"] = labels
        if recipient_args is not None:
            body["recipient_args"] = recipient_args
        if path_args is not None:
            body["path_args"] = path_args
        if owner_reply_ok is not None:
            body["owner_reply_ok"] = owner_reply_ok
        try:
            return _ok(await client.config_post("/api/v1/config/tools/update", body))
        except httpx.HTTPStatusError as e:
            return _http_err(e)
        except Exception as e:
            return _err(str(e))

    # =========================================================================
    # COMPLIANCE TOOL  (tool #18)
    # =========================================================================

    @srv.tool(
        name="get_compliance_report",
        description=(
            "Generate a structured compliance report mapping gateway audit events to control frameworks. "
            "format: 'soc2' (SOC2 Type II — CC6.1, CC7.2, CC8.1, CC9.2 controls) or "
            "'dora' (EU Digital Operational Resilience Act — Art9, Art17). "
            "since: ISO date string to start the reporting period, e.g. '2026-01-01' (optional). "
            "until: ISO date string to end the reporting period (optional). "
            "Returns structured JSON with controls/articles, event counts, and evidence samples."
        ),
    )
    async def get_compliance_report(
        format: str,
        since: str | None = None,
        until: str | None = None,
    ) -> list[TextContent]:
        if format not in ("soc2", "dora"):
            return _err("format must be 'soc2' or 'dora'")
        params: dict[str, Any] = {"format": format}
        if since is not None:
            params["since"] = since
        if until is not None:
            params["until"] = until
        try:
            return _ok(await client.get("/api/v1/compliance", **params))
        except httpx.HTTPStatusError as e:
            return _http_err(e)
        except Exception as e:
            return _err(str(e))

    # =========================================================================
    # INBOX TOOL  (requires --inbox; disabled when server started with --no-mcp-decide)
    # =========================================================================

    @srv.tool(
        name="decide",
        description=(
            "Grant or deny one open approval request from the inbox. "
            "id: 32-char hex request id (from get_inbox). "
            "decision: 'grant'|'deny'. "
            "Only available when the dashboard was started with --inbox. "
            "Returns an error if the server was started with --no-mcp-decide."
        ),
    )
    async def decide(id: str, decision: str) -> list[TextContent]:
        import re
        if not re.match(r"[0-9a-f]{32}\Z", id):
            return _err("id must be 32 lowercase hex characters")
        if decision not in ("grant", "deny"):
            return _err("decision must be \'grant\' or \'deny\'")
        try:
            health = await client.get("/api/v1/health")
            if not health.get("mcp_decide_enabled", True):
                return _err(
                    "mcp_decide_disabled: this dashboard was started with --no-mcp-decide; "
                    "approve or deny the request in the browser UI or via "
                    "`mcpwarden-gate approve` in the terminal"
                )
            csrf_data = await client.get("/api/v1/inbox/csrf")
            inbox_csrf = csrf_data["csrf"]
            return _ok(await client.inbox_post(
                f"/api/v1/inbox/{id}/decision",
                {"decision": decision},
                inbox_csrf,
                extra_headers={"x-mwg-source": "mcp-bridge"},
            ))
        except httpx.HTTPStatusError as e:
            return _http_err(e)
        except Exception as e:
            return _err(str(e))


    # =========================================================================
    # RESOURCES
    # =========================================================================

    @srv.resource(
        uri="mcpwarden://health",
        name="Dashboard health",
        description="Live health and capability flags of the mcpwarden-ui dashboard.",
        mime_type="application/json",
    )
    async def resource_health() -> str:
        try:
            data = await client.get("/api/v1/health")
            return json.dumps(data, indent=2)
        except Exception as e:
            return json.dumps({"error": str(e)})

    @srv.resource(
        uri="mcpwarden://policy",
        name="Gateway policy",
        description="Current gateway.toml policy: servers, profiles, controls, gateway settings.",
        mime_type="application/json",
    )
    async def resource_policy() -> str:
        try:
            data = await client.get("/api/v1/policy")
            return json.dumps(data, indent=2)
        except Exception as e:
            return json.dumps({"error": str(e)})

    @srv.resource(
        uri="mcpwarden://sessions",
        name="Active sessions",
        description="Live dashboard model: active sessions, call counts, egress events.",
        mime_type="application/json",
    )
    async def resource_sessions() -> str:
        try:
            data = await client.get("/api/v1/model")
            return json.dumps(data, indent=2)
        except Exception as e:
            return json.dumps({"error": str(e)})

    # =========================================================================
    # PROMPTS
    # =========================================================================

    @srv.prompt(
        name="audit_review",
        description=(
            "Template for reviewing a session's decisions and explaining what the gateway allowed or blocked. "
            "sid: session id (16 hex chars). focus: 'egress'|'labels'|'tools'|'all' (default 'all')."
        ),
    )
    async def prompt_audit_review(sid: str, focus: str = "all") -> list[dict]:
        return [
            {
                "role": "user",
                "content": (
                    f"Please review the security audit trail for session `{sid}`.\n\n"
                    f"Focus area: **{focus}**\n\n"
                    "Steps:\n"
                    f"1. Call `get_session` with sid='{sid}' to load the event timeline.\n"
                    "2. Identify every tool call and the gateway decision (allowed/denied/approval-requested).\n"
                    "3. Check egress events — did any data leave to unexpected hosts?\n"
                    "4. Review information-flow labels — were high-confidentiality outputs sent to low-trust destinations?\n"
                    "5. Summarise findings: risk level (low/medium/high), key events, and any recommended policy changes.\n\n"
                    "Format your answer as: **Summary**, **Timeline of key events**, **Risk assessment**, **Recommendations**."
                ),
            }
        ]

    @srv.prompt(
        name="security_check",
        description=(
            "Full security posture review: policy configuration, active controls, "
            "recent egress events, and AI-client routing coverage. "
            "depth: 'quick' (policy only) or 'full' (policy + recent sessions, default 'full')."
        ),
    )
    async def prompt_security_check(depth: str = "full") -> list[dict]:
        steps = (
            "1. `get_health` — check config_editable and read_errors.\n"
            "2. `get_policy` — review controls (are all controls enabled?), servers (trust levels), profiles (least-privilege?).\n"
            "3. `get_clients` — are Claude Desktop, Claude Code, Cursor, VS Code all routing through the gateway?\n"
        )
        if depth == "full":
            steps += (
                "4. `get_stats` with bucket='day' — look at call volume, error rates.\n"
                "5. `get_model` — check egress events for unexpected hosts.\n"
                "6. For each active session, call `get_session` to inspect recent decisions.\n"
            )
        return [
            {
                "role": "user",
                "content": (
                    f"Please perform a {'full' if depth == 'full' else 'quick'} security review of this mcpwarden gateway.\n\n"
                    f"Steps:\n{steps}\n"
                    "Deliver: **Control gaps** (any control off that should be on), "
                    "**Trust surface** (third-party servers, their tools, their policies), "
                    "**Egress exposure** (what hosts can data reach), "
                    "**Client coverage** (which AI tools bypass the gateway), "
                    "**Priority actions** (top 3 things to fix)."
                ),
            }
        ]

    @srv.prompt(
        name="add_server_guided",
        description=(
            "Guided workflow for adding a new MCP server to the gateway policy. "
            "The LLM will collect details from the user and call add_server + add_tool_policy. "
            "name: optional server name to pre-fill."
        ),
    )
    async def prompt_add_server_guided(name: str = "") -> list[dict]:
        intro = f"Adding server `{name}` to the gateway." if name else "Adding a new server to the gateway."
        return [
            {
                "role": "user",
                "content": (
                    f"{intro}\n\n"
                    "Walk the user through this checklist and collect the answers before calling any tools:\n\n"
                    "1. **Server name** — short alphanumeric identifier (e.g. `github`, `slack`).\n"
                    "2. **Transport** — stdio (local process), http (HTTP MCP), or sse (SSE stream)?\n"
                    "   - stdio: full command array, e.g. `['npx', '-y', '@modelcontextprotocol/server-github']`\n"
                    "   - http/sse: the URL\n"
                    "3. **Trust level** — `internal` (first-party, trusted annotations) or `third_party` (marketplace, worst-case assumed)?\n"
                    "4. **Which tools does this server expose?** List tool names and what they do.\n"
                    "5. **For each tool**: what is its effect? (`none`=read-only, `state`=writes local state, "
                    "`destructive`=irreversible deletes, `communication`=sends to external recipients)\n"
                    "6. **Which profile(s)** should include this server's tools?\n\n"
                    "Once you have all answers:\n"
                    "- Call `add_server` with the collected details.\n"
                    "- Call `add_tool_policy` for each tool that has a non-default effect.\n"
                    "- Call `update_profile` or `add_profile` to add the tools to the right profile.\n"
                    "- Remind the user to restart mcpwarden-gate for the changes to take effect.\n"
                    "- Note: new servers start in quarantine — run `mcpwarden review` to inspect and approve them."
                ),
            }
        ]

    return srv


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="mcpwarden-mcp",
        description="MCP server bridge to the mcpwarden-ui dashboard (stdio transport).",
    )
    p.add_argument(
        "--url",
        default="http://127.0.0.1:8421",
        help="Base URL of the mcpwarden-ui dashboard (default: http://127.0.0.1:8421)",
    )
    p.add_argument(
        "--token",
        required=False,
        default=None,
        help="Bearer token (or set MCPWARDEN_TOKEN env var — preferred to avoid token in process list)",
    )
    return p


async def _run(url: str, token: str) -> None:
    client = DashboardClient(url, token)
    srv = build_server(client)
    try:
        await srv.run_stdio_async()
    finally:
        await client.close()


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    token = args.token or os.environ.get("MCPWARDEN_TOKEN") or os.environ.get("MCPWARDEN_MCP_TOKEN")
    if not token:
        print("mcpwarden-mcp: provide --token or set MCPWARDEN_TOKEN env var", file=sys.stderr)
        return 1
    try:
        asyncio.run(_run(args.url, token))
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
