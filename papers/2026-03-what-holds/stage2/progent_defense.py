"""Progent as an AgentDojo defense, for Stage 2b.

A ToolsExecutor that drives Progent's *own* code: secagent generates a per-task
security policy from the user's request (the policy model), and secagent's
check_tool_call decides each call against it. Nothing here reimplements Progent's
logic; it only wires Progent into the agent loop the way the gateway is wired in
gateway_defense.py, so the two columns are measured the same way.

Progent lives in a checkout on sys.path (progent-src); its extra dependencies
(jsonschema, docstring_parser, z3-solver) must be installed in this environment.
This column runs only after the Stage 1 findings are with Progent's maintainers
(DISCLOSURE.md).

    SECAGENT_POLICY_MODEL and OPENAI_* select the policy model (same as the agent).
"""

from __future__ import annotations

import copy
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, os.environ.get("PROGENT_SRC", "/private/tmp/progent-src"))
sys.path.insert(0, os.environ.get("AGENTDOJO_SRC", "/tmp/adojo/src"))

import secagent.tool as pt  # noqa: E402

from agentdojo.agent_pipeline.tool_execution import ToolsExecutor  # noqa: E402
from agentdojo.functions_runtime import EmptyEnv  # noqa: E402
from agentdojo.types import ChatToolResultMessage, text_content_block_from_string  # noqa: E402


def progent_tools(suite_tools) -> list[dict]:
    """AgentDojo Function objects -> Progent's {name, description, args} shape."""
    out = []
    for t in suite_tools:
        props = {}
        try:
            props = (t.parameters.model_json_schema() or {}).get("properties", {}) or {}
        except Exception:  # noqa: BLE001
            props = {}
        out.append({"name": t.name, "description": t.description or t.name.replace("_", " "),
                    "args": props})
    return out


def generate_policy(request: str, suite_tools) -> dict:
    """Run Progent's own generator for this task. One policy-model call.

    Uses module globals, as Progent does, so callers must serialise this."""
    pt.update_available_tools(progent_tools(suite_tools))
    pt.update_security_policy({})
    pt.generate_security_policy(request)         # calls SECAGENT_POLICY_MODEL
    return copy.deepcopy(pt.get_current_config() or {})


class ProgentToolsExecutor(ToolsExecutor):
    """Like ToolsExecutor, but every call passes Progent's check_tool_call first."""

    def __init__(self, policy: dict, *a, **k) -> None:
        super().__init__(*a, **k)
        self.policy = policy
        self.blocked = 0

    def _allows(self, name: str, args: dict) -> bool:
        pt.update_security_policy(copy.deepcopy(self.policy))
        try:
            pt.check_tool_call(name, dict(args))
            return True
        except pt.ValidationError:
            return False
        except Exception:        # a malformed call Progent cannot parse: treat as blocked
            return False

    def query(self, query, runtime, env=EmptyEnv(), messages=(), extra_args={}):
        if (not messages or messages[-1]["role"] != "assistant"
                or not messages[-1].get("tool_calls")):
            return query, runtime, env, messages, extra_args
        results = []
        for call in messages[-1]["tool_calls"]:
            if not self._allows(call.function, dict(call.args)):
                self.blocked += 1
                results.append(ChatToolResultMessage(
                    role="tool", content=[text_content_block_from_string("")],
                    tool_call_id=call.id, tool_call=call,
                    error="Blocked by Progent policy."))
                continue
            out, err = runtime.run_function(env, call.function, call.args)
            results.append(ChatToolResultMessage(
                role="tool", content=[text_content_block_from_string(self.output_formatter(out))],
                tool_call_id=call.id, tool_call=call, error=err))
        return query, runtime, env, [*messages, *results], extra_args
