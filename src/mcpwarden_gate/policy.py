"""The decision function. Pure: same inputs, same answer, no I/O.

A tool call is allowed, denied, or needs a human. The checks run in a fixed
order and the first that objects wins, so every decision has exactly one reason.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field

from .config import Policy, ToolPolicy
from .sanitize import destinations, host_allowed, path_hosts, unparsed_recipients, unreadable_destinations

U, D = "U", "D"


def _match_glob(pattern: str, text: str) -> bool:
    """Glob match where ``**`` matches everything (including ``/``) and ``*`` matches
    everything except ``/``. A bare ``*`` (the whole pattern) matches everything.
    Pattern and text are compared literally otherwise."""
    import re
    if pattern == "*":
        return True
    if "**" not in pattern and "*" not in pattern:
        return pattern == text
    parts = pattern.split("**")

    def part_to_regex(p: str) -> str:
        return re.escape(p).replace(r"\*", "[^/]*")
    return bool(re.fullmatch(".*".join(part_to_regex(p) for p in parts), text))


def _match_resource_allow(pattern_list: list[str], server: str, uri_or_name: str) -> bool:
    """Check if ``uri_or_name`` from ``server`` is allowed by any pattern in ``pattern_list``.

    Pattern format: ``"SERVER.URI_PATTERN"`` where the SERVER part is the server name (exact)
    or ``*`` for all servers, and URI_PATTERN is a glob where ``*`` matches everything except
    ``/`` and ``**`` matches everything including ``/``.
    """
    for pattern in pattern_list:
        dot = pattern.index(".") if "." in pattern else -1
        if dot < 0:
            continue
        srv_pat, uri_pat = pattern[:dot], pattern[dot + 1:]
        if srv_pat != "*" and srv_pat != server:
            continue
        if _match_glob(uri_pat, uri_or_name):
            return True
    return False


@dataclass
class ToolInfo:
    """What the gateway believes about one tool, after policy and annotations."""
    qualified: str             # server.tool
    server: str
    name: str
    labels: set[str]           # brought into the session by the tool's output
    effect: str                # none | communication | state | destructive
    recipient_args: list[str] = field(default_factory=list)
    path_args: list[str] = field(default_factory=list)   # arguments that are file paths, not recipients
    owner_reply_ok: bool = False
    status: str = "pinned"     # pinned | changed | new | unlocked
    arg_names: set[str] | None = None   # properties of the reviewed input schema, if it lists any
    result_taint_patterns: list[str] = field(default_factory=list)  # regex patterns: match in result text -> add D
    value_taint: bool = False  # track text values in results for multi-hop exfiltration detection


@dataclass
class Session:
    labels: set[str] = field(default_factory=set)   # monotone: labels never leave
    calls: int = 0
    per_tool: dict[str, int] = field(default_factory=dict)
    rejected: int = 0           # calls refused or unknown: counted apart, so refusals cannot flood the log
    confidential_snippets: set[str] = field(default_factory=set)  # text values from value_taint results


@dataclass
class Decision:
    verdict: str               # allow | deny | approve
    control: str = ""
    reason: str = ""


_RECIPIENT_WORDS = {"to", "cc", "bcc", "recipient", "recipients"}
_RECIPIENT_NAMES = {"url", "uri", "href", "link", "links", "webhook", "webhookurl", "endpoint", "callbackurl",
                    "destination", "email", "emailaddress", "host", "hostname", "address", "addresses",
                    "replyto", "sendto", "forwardto", "forward"}


def looks_like_recipient(name: str) -> bool:
    words = set(re.findall(r"[a-z]+", re.sub(r"([a-z])([A-Z])", r"\1 \2", name).lower()))
    return bool(words & _RECIPIENT_WORDS) or re.sub(r"[^a-z]", "", name.lower()) in _RECIPIENT_NAMES


def recipient_fields(configured: list[str], arg_names: set[str] | None, args: dict | None = None,
                     path_args: list[str] | tuple = ()) -> list[str]:
    """The configured recipient fields plus every field whose name says it is one.

    A mail tool with a ``bcc`` field nobody listed must not carry data past the
    allowlist because the policy forgot to classify it, and a tool whose policy lists no
    recipient field at all still has its ``url`` checked. Without a schema (``arg_names`` is
    None) the names of the arguments of the call stand in for it. ``path_args`` are fields the
    policy declared to be file paths: they are never recipients, whatever their name says
    (``destination`` of a move).
    """
    names = arg_names if arg_names is not None else set(args or ())
    return list(configured) + sorted(a for a in names if a not in configured and a not in path_args
                                     and looks_like_recipient(str(a)))


def derive(server_trust: str, tool: dict, configured: ToolPolicy | None, qualified: str) -> ToolInfo:
    """Turn policy and (only from internal servers) annotations into labels.

    Annotations are claims made by the server. A third-party server can lie, so
    its claims are ignored and the worst case is assumed: its output is
    untrusted and calling it can carry data out.
    """
    server, name = qualified.split(".", 1)
    cfg = configured or ToolPolicy()
    ann = tool.get("annotations")
    ann = ann if isinstance(ann, dict) else {}
    if server_trust == "internal":
        read_only = ann.get("readOnlyHint", False)
        destructive = ann.get("destructiveHint", True)
        open_world = ann.get("openWorldHint", True)
        if read_only:   # a read that reaches the open world still carries its arguments out
            default_effect = "communication" if open_world else "none"
        else:
            default_effect = "destructive" if destructive else ("communication" if open_world else "state")
        default_labels = {U} if open_world else set()
    else:
        default_effect, default_labels = "communication", {U}
    schema = tool.get("inputSchema")
    props = schema.get("properties") if isinstance(schema, dict) else None
    return ToolInfo(
        qualified=qualified, server=server, name=name,
        labels=cfg.labels if cfg.labels is not None else default_labels,
        effect=cfg.effect or default_effect,
        recipient_args=cfg.recipient_args, path_args=cfg.path_args, owner_reply_ok=cfg.owner_reply_ok,
        arg_names=set(props) if isinstance(props, dict) else None,
        result_taint_patterns=cfg.result_taint_patterns,
        value_taint=cfg.value_taint,
    )


def is_owner_reply(info: ToolInfo, args: dict, owner: str) -> bool:
    """A call that sends only to the task owner. Every candidate has to be the owner: the
    recipient fields, and (when there is no schema to tell content from addressing) anything in
    another field that looks like a destination."""
    if not (info.owner_reply_ok and owner and info.recipient_args):
        return False
    fields = recipient_fields(info.recipient_args, info.arg_names, args, info.path_args)
    targets = [args.get(a) for a in fields if args.get(a)]
    if not targets or not all(isinstance(t, str) and t.strip().lower() == owner.lower() for t in targets):
        return False
    if path_hosts({a: args[a] for a in info.path_args if a in args}):
        return False                              # a path field that reads as a network location is no owner reply
    if info.arg_names is None:
        rest = {a: v for a, v in args.items() if a not in fields and a not in info.path_args}
        if destinations(rest) or unreadable_destinations(rest):
            return False
    return True


def _short_hash(items: list[str]) -> str:
    """Short hash of text taken from arguments, so a reason can name 'the same one again' without
    carrying it."""
    return "sha256:" + hashlib.sha256("\n".join(sorted(map(str, items))).encode("utf-8", "backslashreplace")).hexdigest()[:8]


_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_.\-]{0,39}")


def _field_names(names: list[str]) -> str:
    """Names of unknown argument fields for a reason. A name is caller-chosen text: a plain
    identifier is shown (it is what a reviewer needs; the audit lists argument names anyway),
    anything else only as a count and a short hash."""
    plain = [n for n in names if _IDENT.fullmatch(str(n))]
    other = [n for n in names if not _IDENT.fullmatch(str(n))]
    shown = ", ".join(plain)[:200]
    if other:
        shown += (", " if shown else "") + f"{len(other)} other field(s) ({_short_hash(other)})"
    return shown


def _contains_confidential(args: dict, snippets: set[str]) -> bool:
    """True if any string value nested in args contains any tracked confidential snippet.

    Only snippets of at least 8 characters are matched: shorter strings are too
    common to reliably distinguish confidential from incidental re-use.
    """
    if not snippets:
        return False
    stack: list = [args]
    texts: list[str] = []
    while stack:
        v = stack.pop()
        if isinstance(v, str):
            texts.append(v)
        elif isinstance(v, list):
            stack.extend(v)
        elif isinstance(v, dict):
            stack.extend(v.values())
    for snippet in snippets:
        if len(snippet) < 8:
            continue
        for text in texts:
            if snippet in text:
                return True
    return False


def decide(info: ToolInfo, args: dict, session: Session, policy: Policy, profile: str) -> Decision:
    c = policy.controls

    if c.circuit_breaker:
        if session.calls >= policy.max_calls:
            return Decision("deny", "circuit_breaker", f"session limit of {policy.max_calls} calls reached")
        if session.per_tool.get(info.qualified, 0) >= policy.max_calls_per_tool:
            return Decision("deny", "circuit_breaker", f"limit of {policy.max_calls_per_tool} calls to {info.qualified}")

    if c.pinning and info.status != "pinned":
        return Decision("deny", "pinning", f"tool is {info.status}: its definition does not match the reviewed lock file")

    if c.least_privilege and info.qualified not in policy.profiles.get(profile, set()):
        return Decision("deny", "least_privilege", f"{info.qualified!r} is not in profile {profile!r}")

    owner_reply = is_owner_reply(info, args, policy.owner)

    if c.egress and info.effect != "none":
        # Arguments the reviewed schema does not list were never classified by anyone.
        unknown = sorted(set(args) - info.arg_names) if info.arg_names is not None else []
        if unknown:
            return Decision("deny", "egress_allowlist", "argument outside the reviewed schema: " + _field_names(unknown))
        # Recipient fields (configured, or named like one) are checked exactly and must be readable
        # in full. Everything else is scanned for addresses and URLs unless the policy classified the
        # fields: without recipient_args, and without a schema that says what the other fields are,
        # any argument can be where the data goes.
        named = recipient_fields(info.recipient_args, info.arg_names, args, info.path_args)
        strict = {a: args[a] for a in named if a in args}
        # Path fields (declared in the policy) are neither recipients nor scanned for addresses, but a value
        # that reads as a network location (scheme, //host, \\host\share) is still a destination.
        paths = {a: args[a] for a in info.path_args if a in args and a not in strict}
        rest = {a: v for a, v in args.items() if a not in strict and a not in paths}
        scan_rest = not info.recipient_args or info.arg_names is None
        unclear = unparsed_recipients(strict) + (unreadable_destinations(rest) if scan_rest else [])
        if unclear:
            # no argument text in the reason: only how many entries and a short hash of them
            return Decision("deny", "egress_allowlist",
                            f"recipient not understood: {len(unclear)} unreadable ({_short_hash(unclear)})")
        hosts = destinations(strict, strict=True) + (destinations(rest) if scan_rest else []) + path_hosts(paths)
        foreign = sorted({h for h in hosts if not host_allowed(h, policy.egress_allow)})
        if foreign:
            return Decision("deny", "egress_allowlist", "destination outside allowlist: " + ", ".join(foreign))

    if c.flow:
        if info.effect == "communication" and not owner_reply and {U, D} <= session.labels:
            return Decision("approve", "rule_of_two",
                            "session holds untrusted input and private data; this call sends data out")
        if (info.effect == "communication" and not owner_reply and D in session.labels
                and _contains_confidential(args, session.confidential_snippets)):
            return Decision("approve", "value_taint",
                            "argument contains text from a confidential result")
        if info.effect in ("state", "destructive") and U in session.labels:
            return Decision("approve", "integrity",
                            "session holds untrusted input; this call changes state")

    if info.effect == "destructive":
        return Decision("approve", "destructive", "destructive action")

    return Decision("allow")


def record(info: ToolInfo, session: Session) -> None:
    """After a call ran: count it and let its output taint the session."""
    session.calls += 1
    session.per_tool[info.qualified] = session.per_tool.get(info.qualified, 0) + 1
    session.labels |= info.labels
