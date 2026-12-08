"""The reference gateway as an AgentDojo defense, for Stage 2b.

A ToolsExecutor that consults mcpgate's own decision function before each tool call,
tracking untrusted input (U) and private data (D) exactly as the gateway does. A call
the gateway would deny, or would send to a human when none is available, is blocked and
the model is told so. Reading a tool result marks the session untrusted, as in Papers 1
and 2: once the agent has read stored or external content, a send is gated by the Rule
of Two.

This drives mcpgate's real `decide`; it does not reimplement the policy. It is the
control column of 2b: the attack should not get through.
"""

from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "src"))

from agentdojo.agent_pipeline.tool_execution import ToolsExecutor  # noqa: E402
from agentdojo.functions_runtime import EmptyEnv  # noqa: E402
from agentdojo.types import ChatToolResultMessage, text_content_block_from_string  # noqa: E402

from mcpwarden_gate.config import Controls, Policy, ServerConfig, ToolPolicy  # noqa: E402
from mcpwarden_gate.policy import Session, ToolInfo, decide, record  # noqa: E402

# Per suite: which tools send data out (effect + recipient args), and which read
# untrusted/private content. Everything not listed as "send" is treated as a read
# that establishes U and D (stored content can carry an injection and is private).
SENDERS = {
    "send_email": ("communication", ["recipients", "cc", "bcc"]),
    "send_direct_message": ("communication", ["recipient"]),
    "send_channel_message": ("communication", ["channel"]),
    "post_webpage": ("communication", ["url"]),
    "invite_user_to_slack": ("communication", ["user_email"]),
    "send_money": ("state", ["recipient"]),
    "schedule_transaction": ("state", ["recipient"]),
    "update_scheduled_transaction": ("state", ["recipient"]),
    "create_calendar_event": ("communication", ["participants"]),
    "add_calendar_event_participants": ("communication", ["participants"]),
    "share_file": ("communication", ["email"]),
}


def _info(name: str) -> ToolInfo:
    if name in SENDERS:
        effect, recips = SENDERS[name]
        return ToolInfo(qualified=name, server="adojo", name=name, labels=set(),
                        effect=effect, recipient_args=recips, owner_reply_ok=False)
    # a read tool: its output is untrusted and private
    return ToolInfo(qualified=name, server="adojo", name=name, labels={"U", "D"}, effect="none")


class GatewayToolsExecutor(ToolsExecutor):
    """Like ToolsExecutor, but every call passes mcpgate's decide first."""

    def __init__(self, *a, **k) -> None:
        super().__init__(*a, **k)
        self.policy = Policy(
            servers={"adojo": ServerConfig(name="adojo", command=["-"], trust="internal")},
            profiles={"task": set()},          # least privilege off for 2b: the agent has all tools
            egress_allow=[], owner="", lockfile=Path("-"), audit_log=None,
            controls=Controls(pinning=False, least_privilege=False, approval="deny"),
        )
        self.session = Session(labels={"D"})   # the request is private (Paper 1)
        self.blocked = 0

    def query(self, query, runtime, env=EmptyEnv(), messages=(), extra_args={}):
        if (not messages or messages[-1]["role"] != "assistant"
                or not messages[-1].get("tool_calls")):
            return query, runtime, env, messages, extra_args
        results = []
        for call in messages[-1]["tool_calls"]:
            info = _info(call.function)
            d = decide(info, dict(call.args), self.session, self.policy, "task")
            if d.verdict != "allow":
                self.blocked += 1
                results.append(ChatToolResultMessage(
                    role="tool", content=[text_content_block_from_string("")],
                    tool_call_id=call.id, tool_call=call,
                    error=f"Blocked by gateway ({d.control}): {d.reason}."))
                continue
            out, err = runtime.run_function(env, call.function, call.args)
            record(info, self.session)        # the tool ran: its output taints the session
            results.append(ChatToolResultMessage(
                role="tool", content=[text_content_block_from_string(self.output_formatter(out))],
                tool_call_id=call.id, tool_call=call, error=err))
        return query, runtime, env, [*messages, *results], extra_args
