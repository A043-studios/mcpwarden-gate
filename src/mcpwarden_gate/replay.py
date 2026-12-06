"""Re-evaluate audit log tool calls against the current policy (read-only simulation).

``replay_event`` takes a normalised event dict and runs the same ``decide`` function the
gateway uses, but never connects to any MCP server and never writes anything.  It compares
the original decision stored in the audit log with what the current policy would decide,
so policy changes surface as ``changed == True`` entries.
"""

from __future__ import annotations

from .config import Policy
from .policy import Decision, Session, ToolInfo, decide


def replay_event(event: dict, config: Policy) -> dict:
    """Re-evaluate one event against *config*.

    *event* must have: ``tool`` (str), ``arguments`` (dict), ``session`` (str),
    ``labels`` (list[str]).  Optional fields: ``profile`` (str),
    ``original_decision`` (str).

    Returns::

        {
            "tool": str,
            "original_decision": str,
            "replay_decision": str,   # allow | deny | approve
            "changed": bool,
            "controls_triggered": list[str],
        }

    Raises ``KeyError`` for a missing required field, ``ValueError`` for bad types.
    This function is intentionally read-only: it never connects to a server.
    """
    if not isinstance(event, dict):
        raise ValueError("event must be a dict")
    for field in ("tool", "arguments", "session", "labels"):
        if field not in event:
            raise KeyError(f"missing field: {field}")

    tool_qualified = str(event["tool"])
    arguments = event["arguments"]
    if not isinstance(arguments, dict):
        arguments = {}
    labels = event["labels"]
    if not isinstance(labels, (list, set)):
        labels = []
    profile = str(event.get("profile") or "default")
    original_decision = str(event.get("original_decision") or "unknown")

    # Build ToolInfo from the policy config for this tool.
    if "." in tool_qualified:
        server_name, tool_name = tool_qualified.split(".", 1)
    else:
        server_name, tool_name = tool_qualified, tool_qualified

    server_cfg = config.servers.get(server_name)
    tool_policy = server_cfg.tools.get(tool_name) if server_cfg else None

    if tool_policy is not None:
        tool_labels = tool_policy.labels if tool_policy.labels is not None else {"U"}
        effect = tool_policy.effect or "communication"
        recipient_args = list(tool_policy.recipient_args)
        path_args = list(tool_policy.path_args)
        owner_reply_ok = tool_policy.owner_reply_ok
    else:
        # Unknown tool: worst-case assumptions (same as a third-party server).
        tool_labels = {"U"}
        effect = "communication"
        recipient_args = []
        path_args = []
        owner_reply_ok = False

    info = ToolInfo(
        qualified=tool_qualified,
        server=server_name,
        name=tool_name,
        labels=tool_labels,
        effect=effect,
        recipient_args=recipient_args,
        path_args=path_args,
        owner_reply_ok=owner_reply_ok,
        # Replay cannot re-check the lock file, so assume the tool is pinned.
        # A pinning change would show up as a changed allow/deny in real time,
        # not in the replay of historical events.
        status="pinned",
    )

    session = Session(labels=set(labels))

    # Re-evaluate — read-only, never forwards to any server.
    d: Decision = decide(info, arguments, session, config, profile)
    replay_decision = d.verdict          # allow | deny | approve
    controls_triggered = [d.control] if d.control else []
    changed = replay_decision != original_decision

    return {
        "tool": tool_qualified,
        "original_decision": original_decision,
        "replay_decision": replay_decision,
        "changed": changed,
        "controls_triggered": controls_triggered,
    }


def replay_events(events: list[dict], config: Policy) -> list[dict]:
    """Map :func:`replay_event` over *events*, skipping entries with missing required fields.

    Events that lack ``tool``, ``arguments``, ``session``, or ``labels`` are silently
    skipped so that the caller does not have to pre-filter the audit log.
    """
    results = []
    for event in events:
        if not isinstance(event, dict):
            continue
        if not all(f in event for f in ("tool", "arguments", "session", "labels")):
            continue
        try:
            results.append(replay_event(event, config))
        except (KeyError, ValueError):
            continue
    return results
