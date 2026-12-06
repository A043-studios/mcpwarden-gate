"""Per-session cost accumulation for token usage and estimated API cost.

SessionCostAccumulator is designed for in-memory accumulation during a single
gateway session. add() is non-blocking and thread-safe (called on the hot path
after each tool call).
"""

from __future__ import annotations

import threading

from .cost import estimate_cost


class SessionCostAccumulator:
    """Accumulates token usage and estimated cost across tool calls in a session.

    Thread-safe; designed to be called from the gateway's hot path without
    introducing latency (all operations are O(1) or O(tools) and never block).
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._total_input_tokens = 0
        self._total_output_tokens = 0
        self._total_cost: float = 0.0
        # tool -> {"input_tokens": int, "output_tokens": int, "cost_usd": float}
        self._per_tool: dict[str, dict[str, float]] = {}

    def add(self, model: str, input_tokens: int, output_tokens: int, tool: str) -> None:
        """Record one tool call. Non-blocking; updates per-tool and session totals."""
        cost = estimate_cost(model, input_tokens, output_tokens)
        with self._lock:
            self._total_input_tokens += input_tokens
            self._total_output_tokens += output_tokens
            self._total_cost += cost
            if tool not in self._per_tool:
                self._per_tool[tool] = {"input_tokens": 0, "output_tokens": 0, "cost_usd": 0.0}
            self._per_tool[tool]["input_tokens"] += input_tokens
            self._per_tool[tool]["output_tokens"] += output_tokens
            self._per_tool[tool]["cost_usd"] += cost

    def total_cost(self) -> float:
        """Total estimated cost in USD across all tool calls."""
        with self._lock:
            return self._total_cost

    def total_tokens(self) -> int:
        """Total token count (input + output) across all tool calls."""
        with self._lock:
            return self._total_input_tokens + self._total_output_tokens

    def per_tool(self) -> dict:
        """Per-tool breakdown: {tool_name: {input_tokens, output_tokens, cost_usd}}."""
        with self._lock:
            return {k: dict(v) for k, v in self._per_tool.items()}

    def to_dict(self) -> dict:
        """Serialisable snapshot of the accumulator state."""
        with self._lock:
            return {
                "total_cost_usd": self._total_cost,
                "total_tokens": self._total_input_tokens + self._total_output_tokens,
                "total_input_tokens": self._total_input_tokens,
                "total_output_tokens": self._total_output_tokens,
                "per_tool": {k: dict(v) for k, v in self._per_tool.items()},
            }
