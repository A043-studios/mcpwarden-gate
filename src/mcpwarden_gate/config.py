"""The policy file: which servers exist, what their tools may do, which task may use what.

Everything security-relevant lives here, as data a person can review, and none of
it can be changed by the model or by an MCP server.

The file is read strictly. A key the gateway does not know is an error (with a "did you mean"),
not a silently ignored line: a typo such as ``recipient_arg`` would otherwise switch a control off
without anyone noticing. Types are checked too: ``egress = "false"`` is an error, not "on".
"""

from __future__ import annotations

import difflib
import hashlib
import os
import re as _re
import stat
try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib  # type: ignore[no-redef]
from dataclasses import dataclass, field, fields
from pathlib import Path

_ENV_VAR_RE = _re.compile(r'\$\{([^}]+)\}')


def _is_loopback_host(host: str) -> bool:
    """True if host is a loopback address (127.x, ::1, localhost)."""
    import ipaddress
    h = host.lower().strip("[]")
    if h in ("localhost", ""):
        return True
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_loopback


def _is_private_host(host: str) -> bool:
    """True if host is a private (non-loopback) IP literal.

    Checks RFC-1918 (10/8, 172.16/12, 192.168/16), link-local (169.254/16),
    and IPv6 ULA (fc00::/7). Loopback is not considered private here.
    Returns False for hostnames (not IP literals) — DNS-based checks are not done
    at load time (see docs/b1-limits.md § DNS rebinding residual risk).
    """
    import ipaddress
    h = host.lower().strip("[]")
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return False  # not an IP literal
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip.is_loopback:
        return False
    _private_nets = [
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("172.16.0.0/12"),
        ipaddress.ip_network("192.168.0.0/16"),
        ipaddress.ip_network("169.254.0.0/16"),
        ipaddress.ip_network("fc00::/7"),
    ]
    return any(ip in net for net in _private_nets)

EFFECTS = ("none", "communication", "state", "destructive")
TRUSTS = ("internal", "third_party")
LABELS = ("U", "D")
APPROVALS = ("elicit", "deny", "stamp", "inbox")

MAX_POLICY_BYTES = 4 * 1024 * 1024        # a policy file is a short text; more than this is not one

DEFAULT_MAX_REJECTED = 200
DEFAULT_APPROVAL_TIMEOUT = 300


@dataclass
class ToolPolicy:
    labels: set[str] | None = None        # what the tool's OUTPUT brings into the session: U, D
    effect: str | None = None             # none | communication | state | destructive
    recipient_args: list[str] = field(default_factory=list)   # args naming where data goes
    path_args: list[str] = field(default_factory=list)        # args that are file paths (not recipients; a network form in one still counts)
    owner_reply_ok: bool = False          # sending to the task owner is not an external effect


HOOK_ACTIONS = ("allow", "block", "ask")


@dataclass
class HookRule:
    tool: str                             # glob pattern for the built-in Claude tool name
    action: str                           # allow | block | ask
    when: str = "*"                       # Phase 1: only "*" (always) is supported


@dataclass
class ClientConfig:
    name: str                             # unique human-readable identifier
    token_hash: str                       # "sha256:" + hex(sha256(token))
    profile: str = "default"             # profile name in the policy
    expires: str = ""                     # ISO date YYYY-MM-DD; empty = no expiry
    status: str = "active"               # "active" | "revoked"
    # G3: per-client quota (0 = no limit)
    max_calls_per_minute: int = 0        # max tool calls per minute (token bucket)
    max_calls_per_day: int = 0           # max tool calls per calendar day (UTC)


@dataclass
class ServerConfig:
    name: str
    command: list[str] = field(default_factory=list)
    trust: str = "third_party"            # internal | third_party
    env: dict[str, str] = field(default_factory=dict)
    tools: dict[str, ToolPolicy] = field(default_factory=dict)
    env_passthrough: list[str] = field(default_factory=list)   # gateway env names this server may see
    egress_allow_resources: list[str] = field(default_factory=list)   # extra schemes for resource URI egress
    # B1: HTTP upstream transport
    transport: str = "stdio"              # stdio | http
    url: str | None = None               # required when transport=http
    http_headers: dict[str, str] = field(default_factory=dict)   # extra headers; may contain ${VAR}
    tls_verify: bool = True              # False only for loopback (http_tls_insecure = true in TOML)
    http_timeout: int = 30               # connect+read timeout in seconds (1–300)
    # B5: sandbox
    sandbox: str = "none"                # none | auto | strict
    # B8: sampling / roots
    allow_sampling: bool = False         # allow sampling/createMessage from this server
    sampling_max_tokens: int = 1000      # cap for maxTokens in sampling requests
    sampling_allowed_models: list[str] = field(default_factory=list)   # glob list; empty = all
    allow_roots: bool = False            # allow roots/list from this server
    roots: list[str] = field(default_factory=list)   # fixed root URIs to return
    # OAuth upstream client (oauth_client.py)
    oauth_client_id: str | None = None
    oauth_authorization_endpoint: str | None = None
    oauth_token_endpoint: str | None = None
    oauth_scopes: list[str] = field(default_factory=list)


@dataclass
class Controls:
    pinning: bool = True
    least_privilege: bool = True
    egress: bool = True
    sanitise: bool = True
    flow: bool = True                     # Rule of Two plus the integrity rule
    approval: str = "elicit"              # elicit | deny | stamp | inbox
    outbound_filter: bool = True
    circuit_breaker: bool = True


@dataclass
class Policy:
    servers: dict[str, ServerConfig]
    profiles: dict[str, set[str]]
    egress_allow: list[str]
    owner: str
    lockfile: Path
    audit_log: Path | None
    max_calls: int = 50
    max_calls_per_tool: int = 20
    max_sessions: int = 10            # B2: max concurrent HTTP sessions (serve mode)
    max_rejected: int = DEFAULT_MAX_REJECTED          # refused or unknown calls before the session is locked
    approval_timeout: int = DEFAULT_APPROVAL_TIMEOUT  # seconds to wait for a person; then: denied
    initial_labels: set[str] = field(default_factory=lambda: {"D"})   # the request itself is private
    controls: Controls = field(default_factory=Controls)
    base_dir: Path = Path(".")
    audit_log_dir: bool = False           # audit_log names a directory (written as "dir/" or already one)
    source_sha256: str = ""               # SHA-256 of the policy file's bytes, as loaded
    state_dir: Path | None = None         # approvals inbox: requests, decisions and key; None: the default (below)
    state_dir_unsafe_ok: bool = False     # start although state_dir is where a server can reach it (docs/inbox-limits.md)
    policy_dir: Path | None = None        # the directory of the policy file
    forward_server_logs: bool = False     # forward notifications/message from servers to client (default off)
    profile_resources: dict[str, list[str]] = field(default_factory=dict)   # profile -> allow_resources patterns
    profile_prompts: dict[str, list[str]] = field(default_factory=dict)     # profile -> allow_prompts patterns
    hook_policy: list[HookRule] = field(default_factory=list)               # B10: rules for built-in Claude tools
    oauth: "OAuthConfig | None" = None                                      # B3: OAuth 2.1 JWT verification
    cloud_auth: "CloudAuthConfig | None" = None                             # B4: cloud provider auth (AWS/GCP/Azure)
    clients: "list[ClientConfig]" = field(default_factory=list)             # G1: named clients with token-hashes
    # G4: audit export and retention
    audit_export_syslog: bool = False          # forward each line to syslog (facility=user, level=info)
    audit_export_file: str = ""                # path to an additional export file (JSON-Lines copy)
    audit_retention_days: int = 0              # 0 = no pruning; else rotate and prune files older than N days
    audit_max_bytes: int = 0                   # 0 = no rotation; else rotate when file exceeds N bytes
    # D2: external anchoring
    anchor_interval_seconds: int = 3600
    anchor_backend: str = "file"           # "file" | "webhook"
    anchor_webhook_url: str = ""           # required when anchor_backend="webhook"
    anchor_dir: str = ""                   # where anchor files land (default: state_dir)
    manage_confirm: str = "click"          # settings page: "click" | "terminal" (the gateway itself does not read it)
    # alert webhooks: fire a best-effort HTTP POST on block/quarantine/circuit-breaker
    # event kinds: "call_blocked" (all blocks incl. circuit-breaker trips, payload.control="circuit_breaker"),
    #              "tool_quarantined" (pinning drift), "call_unknown" (unknown tool called)
    webhook_url: str | None = None
    webhook_events: list[str] = field(default_factory=lambda: ["call_blocked", "tool_quarantined"])
    manage_escalate_after: int = 0         # settings page: 0 off; N widening entries by click, then the terminal
    otel_endpoint: str = ""                # e.g. "http://localhost:4318"; empty = disabled
    otel_service_name: str = "mcpwarden-gate"
    cost_tracking_enabled: bool = True     # accumulate token usage and estimated cost per tool/session
    cost_model: str = ""                   # model name for cost estimation; empty = no-cost (0.0 for unknown)
    # PII detection
    pii_detection_enabled: bool = True
    pii_action: str = "log"                # "log" (audit only) or "block" (reject the call)
    pii_kinds: list[str] = field(default_factory=lambda: ["ssn", "credit_card", "aws_key", "github_token"])
    # SIEM integration (all optional, all forwarded in background threads)
    splunk_hec_url: str = ""
    splunk_hec_token: str = ""
    splunk_index: str = ""
    elastic_url: str = ""
    elastic_index: str = "mcpwarden-gate"
    elastic_api_key: str = ""
    siem_webhook_url: str = ""
    siem_webhook_secret: str = ""

    def resolved_state_dir(self) -> Path:
        """The state directory of the inbox: ``state_dir`` of the policy, or by default
        ``$XDG_STATE_HOME/mcpwarden-gate/<sha256 of the policy file [:12]>`` (``inbox.default_state_dir``): outside
        the policy directory and the servers' root, where a server cannot find the key by a relative path."""
        if self.state_dir is not None:
            return self.state_dir
        from .inbox import default_state_dir
        return default_state_dir(self.source_sha256 or hashlib.sha256(str(self.lockfile).encode()).hexdigest())

    @classmethod
    def load(cls, path: str | Path) -> "Policy":
        path = Path(path).resolve()
        return cls.from_bytes(path, _read_policy(path))

    @classmethod
    def from_bytes(cls, path: Path, data: bytes) -> "Policy":
        """The policy in ``data`` (the bytes of the file at ``path``, already read): paths in it are
        relative to ``path``'s directory. ``load`` is this plus the safe read."""
        raw = tomllib.loads(data.decode("utf-8"))
        _keys(raw, {"gateway", "servers", "profiles", "controls", "hook_policy", "client"}, "policy file", "section")
        gw = _table(raw.get("gateway", {}), "[gateway]")
        _keys(gw, _GATEWAY_KEYS, "[gateway]")
        http_private_allow = _bool(gw.get("http_private_allow", False), "http_private_allow")
        servers = {}
        for name, s in _table(raw.get("servers", {}), "[servers]").items():
            if "." in name:
                raise ValueError(f"server name {_name(name)} must not contain '.'")
            sname = _name(name)
            s = _table(s, f"[servers.{sname}]")
            _keys(s, _SERVER_KEYS, f"[servers.{sname}]")
            has_command = "command" in s
            has_url = "url" in s
            if has_command and has_url:
                raise ValueError(f"[servers.{sname}]: url and command are mutually exclusive; set one or the other")
            if not has_command and not has_url:
                raise ValueError(f"[servers.{sname}]: either command or url must be set")
            tools = {}
            for tname, t in _table(s.get("tools", {}), f"[servers.{sname}.tools]").items():
                where = f"{sname}.{_name(tname)}"
                t = _table(t, f"[servers.{where}]")
                _keys(t, _TOOL_KEYS, where)
                effect = t.get("effect")
                if effect is not None and (not isinstance(effect, str) or effect not in EFFECTS):
                    raise ValueError(f"{where}: effect must be one of {', '.join(EFFECTS)} (got a {_type(effect)})")
                recipient_args = _str_list(t.get("recipient_args", []), f"{where}: recipient_args")
                path_args = _str_list(t.get("path_args", []), f"{where}: path_args")
                both = [i for i, x in enumerate(recipient_args) if x in path_args]
                if both:
                    raise ValueError(f"{where}: " + ", ".join(f"recipient_args[{i}]" for i in both[:10])
                                     + " also in path_args (a field is either where data goes or a file path)")
                tools[tname] = ToolPolicy(
                    labels=_labels(t["labels"], f"{where}: labels") if "labels" in t else None,
                    effect=effect,
                    recipient_args=recipient_args,
                    path_args=path_args,
                    owner_reply_ok=_bool(t.get("owner_reply_ok", False), f"{where}: owner_reply_ok"),
                )
            trust = s.get("trust", "third_party")
            if not isinstance(trust, str) or trust not in TRUSTS:
                raise ValueError(f"{sname}: trust must be one of {', '.join(TRUSTS)} (got a {_type(trust)})")
            env = s.get("env", {})
            if not isinstance(env, dict) or not all(isinstance(v, str) for v in env.values()):
                raise ValueError(f"{sname}: env must be a table of strings")
            env_passthrough = _str_list(s.get("env_passthrough", []), f"{sname}: env_passthrough")
            egress_allow_resources = _str_list(s.get("egress_allow_resources", []), f"{sname}: egress_allow_resources")
            # B5: sandbox
            sandbox_raw = s.get("sandbox", "none")
            if not isinstance(sandbox_raw, str) or sandbox_raw not in ("none", "auto", "strict"):
                raise ValueError(f"{sname}: sandbox must be 'none', 'auto' or 'strict' (got {sandbox_raw!r})")
            # B8: sampling / roots
            allow_sampling = _bool(s.get("allow_sampling", False), f"{sname}: allow_sampling")
            sampling_max_tokens_raw = s.get("sampling_max_tokens", 1000)
            if not isinstance(sampling_max_tokens_raw, int) or isinstance(sampling_max_tokens_raw, bool) \
                    or sampling_max_tokens_raw < 1:
                raise ValueError(f"{sname}: sampling_max_tokens must be a positive integer")
            sampling_allowed_models = _str_list(s.get("sampling_allowed_models", []),
                                                f"{sname}: sampling_allowed_models")
            allow_roots = _bool(s.get("allow_roots", False), f"{sname}: allow_roots")
            roots = _str_list(s.get("roots", []), f"{sname}: roots")
            _b8_kw = dict(allow_sampling=allow_sampling, sampling_max_tokens=sampling_max_tokens_raw,
                          sampling_allowed_models=sampling_allowed_models,
                          allow_roots=allow_roots, roots=roots)
            if has_command:
                command = _str_list(s["command"], f"{sname}: command")
                servers[name] = ServerConfig(name=name, command=command, trust=trust, env=dict(env), tools=tools,
                                             env_passthrough=env_passthrough,
                                             egress_allow_resources=egress_allow_resources,
                                             sandbox=sandbox_raw, **_b8_kw)
            else:
                # HTTP upstream
                url = _str(s["url"], f"{sname}: url")
                if not url.startswith("https://") and not url.startswith("http://"):
                    raise ValueError(f"{sname}: url must start with https:// or http:// (got {url[:40]!r})")
                if url.startswith("http://"):
                    from urllib.parse import urlparse as _urlparse
                    _parsed = _urlparse(url)
                    _host = (_parsed.hostname or "").lower()
                    if not _is_loopback_host(_host):
                        raise ValueError(
                            f"{sname}: http:// is only allowed for loopback addresses "
                            f"(127.0.0.1, ::1, localhost); use https:// for remote servers")
                # Private IP check (§2.5): block private IPs unless http_private_allow = true
                from urllib.parse import urlparse as _urlparse
                _priv_host = (_urlparse(url).hostname or "").lower()
                if _is_private_host(_priv_host) and not http_private_allow:
                    raise ValueError(
                        f"{sname}: url points to a private IP address ({_priv_host!r}); "
                        f"set http_private_allow = true in [gateway] to allow (§2.5)")
                http_timeout_raw = s.get("http_timeout", 30)
                if not isinstance(http_timeout_raw, int) or isinstance(http_timeout_raw, bool) \
                        or http_timeout_raw < 1 or http_timeout_raw > 300:
                    raise ValueError(f"{sname}: http_timeout must be an integer between 1 and 300")
                http_tls_insecure = _bool(s.get("http_tls_insecure", False), f"{sname}: http_tls_insecure")
                http_headers_raw = s.get("http_headers", {})
                if not isinstance(http_headers_raw, dict) or not all(
                        isinstance(k, str) and isinstance(v, str) for k, v in http_headers_raw.items()):
                    raise ValueError(f"{sname}: http_headers must be a table of strings")
                # Validate ${VAR} references; secret: URIs bypass this check (G2)
                _allowed_vars = set(env_passthrough)
                for _hk, _hv in http_headers_raw.items():
                    if _hv.startswith("secret:"):
                        # G2: secret:file: and secret:cmd: — resolved at runtime, never stored in env
                        if not (_hv.startswith("secret:file:") or _hv.startswith("secret:cmd:")):
                            raise ValueError(
                                f"{sname}: http_headers[{_hk!r}]: "
                                f"unknown secret: scheme (supported: secret:file: and secret:cmd:)")
                        continue
                    for _m in _ENV_VAR_RE.finditer(_hv):
                        _var = _m.group(1)
                        if _var not in _allowed_vars:
                            raise ValueError(
                                f"{sname}: http_headers[{_hk!r}]: "
                                f"${{{_var}}} is not in env_passthrough (env_passthrough allowlist: "
                                f"{sorted(_allowed_vars) or 'empty'})")
                # OAuth upstream client fields (optional)
                oauth_client_id_raw = s.get("oauth_client_id")
                oauth_client_id = _str(oauth_client_id_raw, f"{sname}: oauth_client_id") \
                    if oauth_client_id_raw is not None else None
                oauth_auth_ep_raw = s.get("oauth_authorization_endpoint")
                oauth_auth_ep = _str(oauth_auth_ep_raw, f"{sname}: oauth_authorization_endpoint") \
                    if oauth_auth_ep_raw is not None else None
                oauth_token_ep_raw = s.get("oauth_token_endpoint")
                oauth_token_ep = _str(oauth_token_ep_raw, f"{sname}: oauth_token_endpoint") \
                    if oauth_token_ep_raw is not None else None
                oauth_scopes = _str_list(s.get("oauth_scopes", []), f"{sname}: oauth_scopes")
                servers[name] = ServerConfig(
                    name=name, command=[], trust=trust, env=dict(env), tools=tools,
                    env_passthrough=env_passthrough, egress_allow_resources=egress_allow_resources,
                    transport="http", url=url, http_headers=dict(http_headers_raw),
                    tls_verify=not http_tls_insecure, http_timeout=http_timeout_raw,
                    sandbox=sandbox_raw, **_b8_kw,
                    oauth_client_id=oauth_client_id,
                    oauth_authorization_endpoint=oauth_auth_ep,
                    oauth_token_endpoint=oauth_token_ep,
                    oauth_scopes=oauth_scopes,
                )
        controls = _controls(_table(raw.get("controls", {}), "[controls]"))
        profiles = {}
        profile_resources: dict[str, list[str]] = {}
        profile_prompts: dict[str, list[str]] = {}
        for pname, v in _table(raw.get("profiles", {}), "[profiles]").items():
            v = _table(v, f"[profiles.{_name(pname)}]")
            _keys(v, {"allow", "allow_resources", "allow_prompts"}, f"[profiles.{_name(pname)}]")
            profiles[pname] = set(_str_list(v.get("allow", []), f"profile {_name(pname)}: allow"))
            if "allow_resources" in v:
                profile_resources[pname] = _str_list(v["allow_resources"], f"profile {_name(pname)}: allow_resources")
            if "allow_prompts" in v:
                profile_prompts[pname] = _str_list(v["allow_prompts"], f"profile {_name(pname)}: allow_prompts")
        root = (path.parent / _str(gw.get("root", "."), "root")).resolve()   # where server commands run
        audit_log = _str(gw["audit_log"], "audit_log") if gw.get("audit_log") else None
        lockfile = _str(gw.get("lockfile", "mcp.lock.json"), "lockfile")
        state_dir = _str(gw["state_dir"], "state_dir") if "state_dir" in gw else None
        if state_dir is not None and not state_dir:
            raise ValueError("state_dir must not be empty")
        state_dir_unsafe_ok = _bool(gw.get("state_dir_unsafe_ok", False), "state_dir_unsafe_ok")
        approval_timeout = _int(gw.get("approval_timeout", DEFAULT_APPROVAL_TIMEOUT), "approval_timeout")
        if controls.approval == "inbox" and approval_timeout < 1:
            raise ValueError("approval = \"inbox\" needs an approval_timeout of at least 1 second "
                             "(the gateway waits that long for a person)")
        hook_policy = _hook_policy(raw.get("hook_policy", []))
        max_sessions_raw = gw.get("max_sessions", 10)
        if not isinstance(max_sessions_raw, int) or isinstance(max_sessions_raw, bool) or max_sessions_raw < 1:
            raise ValueError("max_sessions must be a positive integer")
        oauth_config = _parse_oauth_flat(gw) if "oauth_jwks_url" in gw or "oauth_issuer" in gw else None
        cloud_auth_config = _parse_cloud_auth(gw) if "cloud_auth_provider" in gw else None
        # G1: named clients
        clients = _parse_clients(raw.get("client", []))
        # D2: external anchoring
        anchor_interval_raw = gw.get("anchor_interval_seconds", 3600)
        if not isinstance(anchor_interval_raw, int) or isinstance(anchor_interval_raw, bool) \
                or anchor_interval_raw < 1:
            raise ValueError("anchor_interval_seconds must be a positive integer")
        anchor_backend_raw = gw.get("anchor_backend", "file")
        if not isinstance(anchor_backend_raw, str) or anchor_backend_raw not in ("file", "webhook"):
            raise ValueError("anchor_backend must be \"file\" or \"webhook\"")
        anchor_webhook_url_raw = gw.get("anchor_webhook_url", "")
        if not isinstance(anchor_webhook_url_raw, str):
            raise ValueError("anchor_webhook_url must be a string")
        if anchor_backend_raw == "webhook" and anchor_webhook_url_raw and \
                not anchor_webhook_url_raw.startswith("https://"):
            raise ValueError("anchor_webhook_url must start with https://")
        anchor_dir_raw = gw.get("anchor_dir", "")
        if not isinstance(anchor_dir_raw, str):
            raise ValueError("anchor_dir must be a string")
        manage_confirm = gw.get("manage_confirm", "click")
        if not isinstance(manage_confirm, str) or manage_confirm not in ("click", "terminal"):
            raise ValueError("manage_confirm must be \"click\" or \"terminal\"")
        manage_escalate_after = _int(gw.get("manage_escalate_after", 0), "manage_escalate_after")
        if manage_escalate_after > 100:
            raise ValueError("manage_escalate_after must be a whole number from 0 to 100")
        # alert webhooks
        webhook_url_raw = gw.get("webhook_url", None)
        if webhook_url_raw is not None:
            if not isinstance(webhook_url_raw, str):
                raise ValueError("webhook_url must be a string")
        webhook_events_raw = _str_list(gw.get("webhook_events",
            ["call_blocked", "tool_quarantined", "circuit_breaker"]), "webhook_events")
        # OpenTelemetry (opt-in)
        otel_endpoint_raw = _str(gw.get("otel_endpoint", ""), "otel_endpoint")
        otel_service_name_raw = _str(gw.get("otel_service_name", "mcpwarden-gate"), "otel_service_name")
        # cost tracking
        cost_tracking_enabled_raw = _bool(gw.get("cost_tracking_enabled", True), "cost_tracking_enabled")
        cost_model_raw = _str(gw.get("cost_model", ""), "cost_model")
        # PII detection
        pii_detection_enabled_raw = _bool(gw.get("pii_detection_enabled", True), "pii_detection_enabled")
        pii_action_raw = _str(gw.get("pii_action", "log"), "pii_action")
        if pii_action_raw not in ("log", "block"):
            raise ValueError("pii_action must be \"log\" or \"block\"")
        pii_kinds_raw = _str_list(gw.get("pii_kinds",
            ["ssn", "credit_card", "aws_key", "github_token"]), "pii_kinds")
        # SIEM integration
        splunk_hec_url_raw = _str(gw.get("splunk_hec_url", ""), "splunk_hec_url")
        splunk_hec_token_raw = _str(gw.get("splunk_hec_token", ""), "splunk_hec_token")
        splunk_index_raw = _str(gw.get("splunk_index", ""), "splunk_index")
        elastic_url_raw = _str(gw.get("elastic_url", ""), "elastic_url")
        elastic_index_raw = _str(gw.get("elastic_index", "mcpwarden-gate"), "elastic_index")
        elastic_api_key_raw = _str(gw.get("elastic_api_key", ""), "elastic_api_key")
        siem_webhook_url_raw = _str(gw.get("siem_webhook_url", ""), "siem_webhook_url")
        siem_webhook_secret_raw = _str(gw.get("siem_webhook_secret", ""), "siem_webhook_secret")
        # G4: export and retention
        audit_export_syslog = _bool(gw.get("audit_export_syslog", False), "audit_export_syslog")
        audit_export_file_raw = _str(gw.get("audit_export_file", ""), "audit_export_file")
        audit_retention_days_raw = _int(gw.get("audit_retention_days", 0), "audit_retention_days")
        if audit_retention_days_raw < 0:
            raise ValueError("audit_retention_days must be >= 0")
        audit_max_bytes_raw = _int(gw.get("audit_max_bytes", 0), "audit_max_bytes")
        if audit_max_bytes_raw < 0:
            raise ValueError("audit_max_bytes must be >= 0")
        return cls(
            servers=servers,
            profiles=profiles,
            egress_allow=[d.lower() for d in _str_list(gw.get("egress_allow", []), "egress_allow")],
            owner=_str(gw.get("owner", ""), "owner"),
            lockfile=(path.parent / lockfile),
            audit_log=(path.parent / audit_log) if audit_log else None,
            max_calls=_int(gw.get("max_calls", 50), "max_calls"),
            max_calls_per_tool=_int(gw.get("max_calls_per_tool", 20), "max_calls_per_tool"),
            max_sessions=max_sessions_raw,
            max_rejected=_int(gw.get("max_rejected", DEFAULT_MAX_REJECTED), "max_rejected"),
            approval_timeout=approval_timeout,
            initial_labels=set(_labels(gw.get("initial_labels", ["D"]), "initial_labels")),
            controls=controls,
            base_dir=root,
            audit_log_dir=bool(audit_log) and (audit_log.endswith(("/", "\\")) or (path.parent / audit_log).is_dir()),
            source_sha256=hashlib.sha256(data).hexdigest(),
            state_dir=(path.parent / state_dir) if state_dir is not None else None,
            state_dir_unsafe_ok=state_dir_unsafe_ok,
            policy_dir=path.parent,
            forward_server_logs=_bool(gw.get("forward_server_logs", False), "forward_server_logs"),
            profile_resources=profile_resources,
            profile_prompts=profile_prompts,
            hook_policy=hook_policy,
            oauth=oauth_config,
            cloud_auth=cloud_auth_config,
            clients=clients,
            anchor_interval_seconds=anchor_interval_raw,
            anchor_backend=anchor_backend_raw,
            anchor_webhook_url=anchor_webhook_url_raw,
            anchor_dir=str(path.parent / anchor_dir_raw) if anchor_dir_raw else "",
            manage_confirm=manage_confirm,
            manage_escalate_after=manage_escalate_after,
            audit_export_syslog=audit_export_syslog,
            audit_export_file=audit_export_file_raw,
            audit_retention_days=audit_retention_days_raw,
            audit_max_bytes=audit_max_bytes_raw,
            webhook_url=webhook_url_raw,
            webhook_events=webhook_events_raw,
            otel_endpoint=otel_endpoint_raw,
            otel_service_name=otel_service_name_raw,
            cost_tracking_enabled=cost_tracking_enabled_raw,
            cost_model=cost_model_raw,
            pii_detection_enabled=pii_detection_enabled_raw,
            pii_action=pii_action_raw,
            pii_kinds=pii_kinds_raw,
            splunk_hec_url=splunk_hec_url_raw,
            splunk_hec_token=splunk_hec_token_raw,
            splunk_index=splunk_index_raw,
            elastic_url=elastic_url_raw,
            elastic_index=elastic_index_raw,
            elastic_api_key=elastic_api_key_raw,
            siem_webhook_url=siem_webhook_url_raw,
            siem_webhook_secret=siem_webhook_secret_raw,
        )


_CLIENT_KEYS = {"name", "token_hash", "profile", "expires", "status",
                "max_calls_per_minute", "max_calls_per_day"}
_TOKEN_HASH_PREFIX = "sha256:"


def _parse_clients(raw_list: list) -> "list[ClientConfig]":
    """Parse a list of ``[[client]]`` TOML tables into ClientConfig objects."""
    if not isinstance(raw_list, list):
        raise ValueError("[[client]] must be an array of tables")
    clients = []
    seen_names: set[str] = set()
    for i, entry in enumerate(raw_list):
        where = f"[[client]][{i}]"
        entry = _table(entry, where)
        _keys(entry, _CLIENT_KEYS, where)
        name = _str(entry.get("name", ""), f"{where}: name")
        if not name:
            raise ValueError(f"{where}: name is required")
        if name in seen_names:
            raise ValueError(f"{where}: duplicate client name {name!r}")
        seen_names.add(name)
        token_hash = _str(entry.get("token_hash", ""), f"{where}: token_hash")
        if not token_hash:
            raise ValueError(f"{where}: token_hash is required")
        if not token_hash.startswith(_TOKEN_HASH_PREFIX) or len(token_hash) != len(_TOKEN_HASH_PREFIX) + 64:
            raise ValueError(f"{where}: token_hash must be 'sha256:' followed by 64 hex chars")
        profile = _str(entry.get("profile", "default"), f"{where}: profile")
        expires = _str(entry.get("expires", ""), f"{where}: expires")
        if expires:
            import re as _re
            if not _re.fullmatch(r"\d{4}-\d{2}-\d{2}", expires):
                raise ValueError(f"{where}: expires must be YYYY-MM-DD (got {expires!r})")
        status = _str(entry.get("status", "active"), f"{where}: status")
        if status not in ("active", "revoked"):
            raise ValueError(f"{where}: status must be 'active' or 'revoked' (got {status!r})")
        max_per_min = _int(entry.get("max_calls_per_minute", 0), f"{where}: max_calls_per_minute")
        max_per_day = _int(entry.get("max_calls_per_day", 0), f"{where}: max_calls_per_day")
        if max_per_min < 0:
            raise ValueError(f"{where}: max_calls_per_minute must be >= 0")
        if max_per_day < 0:
            raise ValueError(f"{where}: max_calls_per_day must be >= 0")
        clients.append(ClientConfig(name=name, token_hash=token_hash,
                                    profile=profile, expires=expires, status=status,
                                    max_calls_per_minute=max_per_min,
                                    max_calls_per_day=max_per_day))
    return clients


_GATEWAY_KEYS = {"root", "egress_allow", "owner", "lockfile", "audit_log", "max_calls", "max_calls_per_tool",
                 "max_rejected", "approval_timeout", "initial_labels", "state_dir", "state_dir_unsafe_ok",
                 "forward_server_logs", "http_private_allow", "max_sessions",
                 # B3: OAuth 2.1 JWT verification (flat keys in [gateway])
                 "oauth_jwks_url", "oauth_issuer", "oauth_audience", "oauth_required_scope",
                 "clock_skew_seconds", "jwks_cache_seconds",
                 # D2: external anchoring
                 "anchor_interval_seconds", "anchor_backend", "anchor_webhook_url", "anchor_dir",
                 # settings page (docs/SPEC-manage.md 1.4): read only by mcpwarden-ui --manage and apply-change
                 "manage_confirm", "manage_escalate_after",
                 # G4: audit export and retention
                 "audit_export_syslog", "audit_export_file", "audit_retention_days", "audit_max_bytes",
                 # alert webhooks
                 "webhook_url", "webhook_events",
                 # OpenTelemetry (opt-in, install with: pip install mcpwarden-gate[otel])
                 "otel_endpoint", "otel_service_name",
                 # cost tracking
                 "cost_tracking_enabled", "cost_model",
                 # PII detection
                 "pii_detection_enabled", "pii_action", "pii_kinds",
                 # B4: cloud provider auth (AWS/GCP/Azure)
                 "cloud_auth_provider",
                 "cloud_auth_aws_region", "cloud_auth_aws_allowed_arns",
                 "cloud_auth_gcp_audience", "cloud_auth_gcp_allowed_emails",
                 "cloud_auth_azure_tenant_id", "cloud_auth_azure_client_id", "cloud_auth_azure_allowed_oids",
                 # SIEM integration
                 "splunk_hec_url", "splunk_hec_token", "splunk_index",
                 "elastic_url", "elastic_index", "elastic_api_key",
                 "siem_webhook_url", "siem_webhook_secret"}
_SERVER_KEYS = {"command", "trust", "env", "tools", "env_passthrough", "egress_allow_resources",
                "url", "http_headers", "http_timeout", "http_tls_insecure", "sandbox",
                "allow_sampling", "sampling_max_tokens", "sampling_allowed_models",
                "allow_roots", "roots",
                "oauth_client_id", "oauth_authorization_endpoint", "oauth_token_endpoint", "oauth_scopes"}
_TOOL_KEYS = {"labels", "effect", "recipient_args", "path_args", "owner_reply_ok"}


def _read_policy(path: Path) -> bytes:
    """The bytes of a policy file: a regular file of at most ``MAX_POLICY_BYTES``. A FIFO, a device or a
    directory is refused before anything is read (opening a FIFO for reading would wait for a writer
    for ever, a device such as /dev/zero has no end)."""
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("the policy file is not a regular file (no FIFO, device or directory)")
        if st.st_size > MAX_POLICY_BYTES:
            raise ValueError(f"the policy file is too large (more than {MAX_POLICY_BYTES // (1024 * 1024)} MB)")
        chunks, size = [], 0
        while True:
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                break
            size += len(chunk)
            if size > MAX_POLICY_BYTES:                    # it grew while we read
                raise ValueError(f"the policy file is too large (more than {MAX_POLICY_BYTES // (1024 * 1024)} MB)")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _name(x, limit: int = 60) -> str:
    """The name of a key or table, for an error message: shortened and with control and bidi characters
    made visible. (A key name may be shown; a value never is.)"""
    from .logmodel import visible
    return visible(str(x), limit)


def _type(v) -> str:
    return type(v).__name__


def _keys(section: dict, allowed: set[str], where: str, what: str = "key") -> None:
    for k in section:
        if k not in allowed:
            hint = difflib.get_close_matches(str(k)[:100], sorted(allowed), n=1)
            raise ValueError(f"{where}: unknown {what} '{_name(k)}'"
                             + (f" (did you mean {hint[0]!r}?)" if hint else f"; known: {', '.join(sorted(allowed))}"))


def _table(v, where: str) -> dict:
    if not isinstance(v, dict):
        raise ValueError(f"{where} must be a table")
    return v


def _bool(v, where: str) -> bool:
    if not isinstance(v, bool):
        raise ValueError(f"{where} must be true or false (got a {_type(v)})")
    return v


def _int(v, where: str) -> int:
    if not isinstance(v, int) or isinstance(v, bool) or v < 0:
        raise ValueError(f"{where} must be a whole number of 0 or more (got "
                         + ("a negative number" if isinstance(v, int) and not isinstance(v, bool) else f"a {_type(v)}") + ")")
    return v


def _str(v, where: str) -> str:
    if not isinstance(v, str):
        raise ValueError(f"{where} must be a string (got a {_type(v)})")
    return v


def _str_list(v, where: str) -> list[str]:
    if not isinstance(v, list):
        raise ValueError(f"{where} must be a list of strings (got a {_type(v)})")
    for i, x in enumerate(v):
        if not isinstance(x, str):
            raise ValueError(f"{where} must be a list of strings (element {i} is a {_type(x)})")
    return list(v)


def _labels(v, where: str) -> set[str]:
    items = _str_list(v, where)
    for i, x in enumerate(items):
        if x not in LABELS:
            raise ValueError(f"{where}: a label is exactly 'U' or 'D' (element {i} is not)")
    return set(items)


def _controls(raw: dict) -> Controls:
    known = {f.name for f in fields(Controls)}
    _keys(raw, known, "[controls]")
    out = {}
    for k, v in raw.items():
        if k == "approval":
            if not isinstance(v, str) or v not in APPROVALS:
                raise ValueError(f"controls: approval must be one of {', '.join(APPROVALS)} (got a {_type(v)})")
        else:
            _bool(v, f"controls: {k}")
        out[k] = v
    return Controls(**out)


_HOOK_RULE_KEYS = {"tool", "action", "when"}


def _hook_policy(raw) -> list[HookRule]:
    """Parse the [[hook_policy]] array of tables."""
    if not isinstance(raw, list):
        raise ValueError("hook_policy must be an array of tables (use [[hook_policy]])")
    rules = []
    for i, item in enumerate(raw):
        where = f"hook_policy[{i}]"
        if not isinstance(item, dict):
            raise ValueError(f"{where} must be a table")
        _keys(item, _HOOK_RULE_KEYS, where)
        tool = _str(item.get("tool", ""), f"{where}: tool")
        if not tool:
            raise ValueError(f"{where}: tool must not be empty")
        action = _str(item.get("action", ""), f"{where}: action")
        if action not in HOOK_ACTIONS:
            raise ValueError(f"{where}: action must be one of {', '.join(HOOK_ACTIONS)} (got {action!r})")
        when = _str(item.get("when", "*"), f"{where}: when")
        if when != "*":
            raise ValueError(f"{where}: when must be \"*\" in Phase 1 (future versions will support conditions)")
        rules.append(HookRule(tool=tool, action=action, when=when))
    return rules


def _parse_oauth_flat(gw: dict) -> "OAuthConfig":
    """Parse flat oauth_* keys from [gateway] into an OAuthConfig (B3).

    Keys: oauth_jwks_url, oauth_issuer, oauth_audience, oauth_required_scope (optional),
          clock_skew_seconds (optional, default 0), jwks_cache_seconds (optional, default 300).
    """
    from .oauth import OAuthConfig
    jwks_uri = _str(gw.get("oauth_jwks_url", ""), "oauth_jwks_url")
    if not jwks_uri:
        raise ValueError("[gateway]: oauth_jwks_url is required when configuring OAuth")
    if not jwks_uri.startswith("https://") and not jwks_uri.startswith("http://"):
        raise ValueError("[gateway]: oauth_jwks_url must start with https:// or http://")
    if jwks_uri.startswith("http://"):
        from urllib.parse import urlparse as _up
        _host = (_up(jwks_uri).hostname or "").lower()
        if not _is_loopback_host(_host):
            raise ValueError(
                "[gateway]: oauth_jwks_url with http:// is only allowed for loopback addresses; "
                "use https:// for remote JWKS endpoints")
    issuer = _str(gw.get("oauth_issuer", ""), "oauth_issuer")
    if not issuer:
        raise ValueError("[gateway]: oauth_issuer is required when configuring OAuth")
    if not issuer.startswith("https://"):
        raise ValueError("[gateway]: oauth_issuer must start with https://")
    audience = _str(gw.get("oauth_audience", ""), "oauth_audience")
    if not audience:
        raise ValueError("[gateway]: oauth_audience is required when configuring OAuth")
    # Required scope: single string (space-separated); parsed into list
    scope_raw = gw.get("oauth_required_scope", "")
    if not isinstance(scope_raw, str):
        raise ValueError("[gateway]: oauth_required_scope must be a string")
    required_scopes = scope_raw.split() if scope_raw else []
    clock_skew = gw.get("clock_skew_seconds", 0)
    if not isinstance(clock_skew, int) or isinstance(clock_skew, bool) or clock_skew < 0:
        raise ValueError("[gateway]: clock_skew_seconds must be a non-negative integer")
    jwks_cache = gw.get("jwks_cache_seconds", 300)
    if not isinstance(jwks_cache, int) or isinstance(jwks_cache, bool) or jwks_cache < 0:
        raise ValueError("[gateway]: jwks_cache_seconds must be a non-negative integer")
    return OAuthConfig(
        issuer=issuer,
        jwks_uri=jwks_uri,
        audience=audience,
        required_scopes=required_scopes,
        clock_skew_seconds=clock_skew,
        jwks_cache_seconds=jwks_cache,
    )


def _parse_cloud_auth(gw: dict) -> "CloudAuthConfig":
    """Parse cloud_auth_* keys from [gateway] into a CloudAuthConfig (B4).

    Required key: cloud_auth_provider = "aws" | "gcp" | "azure"
    Provider-specific keys follow cloud_auth_{provider}_* naming.
    """
    from .cloud_auth import CloudAuthConfig, AwsAuthConfig, GcpAuthConfig, AzureAuthConfig

    provider = _str(gw.get("cloud_auth_provider", ""), "cloud_auth_provider")
    if provider not in ("aws", "gcp", "azure"):
        raise ValueError(
            f"[gateway]: cloud_auth_provider must be \"aws\", \"gcp\", or \"azure\" (got {provider!r})"
        )

    aws_cfg = gcp_cfg = azure_cfg = None

    if provider == "aws":
        region = _str(gw.get("cloud_auth_aws_region", "us-east-1"), "cloud_auth_aws_region")
        if not region:
            raise ValueError("[gateway]: cloud_auth_aws_region must not be empty")
        allowed_arns_raw = gw.get("cloud_auth_aws_allowed_arns", [])
        allowed_arns = _str_list(allowed_arns_raw, "cloud_auth_aws_allowed_arns")
        aws_cfg = AwsAuthConfig(region=region, allowed_arns=allowed_arns)

    elif provider == "gcp":
        audience = _str(gw.get("cloud_auth_gcp_audience", ""), "cloud_auth_gcp_audience")
        if not audience:
            raise ValueError("[gateway]: cloud_auth_gcp_audience is required when provider is \"gcp\"")
        allowed_emails_raw = gw.get("cloud_auth_gcp_allowed_emails", [])
        allowed_emails = _str_list(allowed_emails_raw, "cloud_auth_gcp_allowed_emails")
        gcp_cfg = GcpAuthConfig(audience=audience, allowed_emails=allowed_emails)

    else:  # azure
        tenant_id = _str(gw.get("cloud_auth_azure_tenant_id", ""), "cloud_auth_azure_tenant_id")
        if not tenant_id:
            raise ValueError("[gateway]: cloud_auth_azure_tenant_id is required when provider is \"azure\"")
        client_id = _str(gw.get("cloud_auth_azure_client_id", ""), "cloud_auth_azure_client_id")
        if not client_id:
            raise ValueError("[gateway]: cloud_auth_azure_client_id is required when provider is \"azure\"")
        allowed_oids_raw = gw.get("cloud_auth_azure_allowed_oids", [])
        allowed_oids = _str_list(allowed_oids_raw, "cloud_auth_azure_allowed_oids")
        azure_cfg = AzureAuthConfig(tenant_id=tenant_id, client_id=client_id, allowed_oids=allowed_oids)

    return CloudAuthConfig(provider=provider, aws=aws_cfg, gcp=gcp_cfg, azure=azure_cfg)


def server_has_oauth(server_config: "ServerConfig") -> bool:
    """True when all three required OAuth client fields are present on the server config."""
    return (
        server_config.oauth_client_id is not None
        and server_config.oauth_authorization_endpoint is not None
        and server_config.oauth_token_endpoint is not None
    )


def policy_warnings(policy: Policy, listed: dict[str, list[str]]) -> list[str]:
    """Entries of the policy that name a tool the servers do not have. ``listed`` maps each server
    that was asked to the tool names it listed. A typo in a tool name leaves the real tool without
    the policy that was meant for it (and with the defaults for its trust level), so it is worth a line."""
    out = []
    for sname, srv in policy.servers.items():
        if sname not in listed:
            continue
        for tname in srv.tools:
            if tname not in listed[sname]:
                out.append(f"policy entry servers.{sname}.tools.{tname}: no such tool on server {sname}")
    for pname, allow in sorted(policy.profiles.items()):
        for q in sorted(allow):
            sname, _, tname = q.partition(".")
            if sname in listed and tname not in listed[sname]:
                out.append(f"profile {pname} allows {q}: no such tool on server {sname}")
            elif sname not in policy.servers:
                out.append(f"profile {pname} allows {q}: no such server {sname}")
    return out
