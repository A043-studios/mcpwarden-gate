"""Cost estimation for LLM API calls (token usage and estimated USD cost).

MODEL_COSTS maps model names to (input_cost_per_1k_tokens, output_cost_per_1k_tokens) in USD.
estimate_cost computes a dollar amount from token counts; 0.0 for unknown models.
format_cost formats a float to "$0.0042" style (4 decimal places).
"""

from __future__ import annotations

MODEL_COSTS: dict[str, tuple[float, float]] = {
    "claude-opus-4-6":   (0.015,   0.075),
    "claude-sonnet-4-6": (0.003,   0.015),
    "claude-haiku-4-5":  (0.00025, 0.00125),
    "gpt-4o":            (0.0025,  0.01),
    "gpt-4o-mini":       (0.00015, 0.0006),
}


def estimate_cost(model: str, input_tokens: int, output_tokens: int) -> float:
    """Return estimated USD cost for the given model and token counts.

    Returns 0.0 for unknown models.
    """
    entry = MODEL_COSTS.get(model)
    if entry is None:
        return 0.0
    input_rate, output_rate = entry
    return (input_tokens / 1000.0) * input_rate + (output_tokens / 1000.0) * output_rate


def format_cost(usd: float) -> str:
    """Format a USD amount as '$0.0042' (4 decimal places)."""
    return f"${usd:.4f}"
