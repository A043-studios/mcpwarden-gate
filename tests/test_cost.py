"""Tests for cost.py and session_cost.py."""

import pytest

from mcpwarden_gate.cost import MODEL_COSTS, estimate_cost, format_cost
from mcpwarden_gate.session_cost import SessionCostAccumulator


# ------------------------------------------------------------------ cost.py


def test_estimate_cost_known_model():
    cost = estimate_cost("claude-sonnet-4-6", input_tokens=1000, output_tokens=1000)
    input_rate, output_rate = MODEL_COSTS["claude-sonnet-4-6"]
    expected = input_rate + output_rate  # 1k input + 1k output
    assert abs(cost - expected) < 1e-10


def test_estimate_cost_known_model_zero_tokens():
    cost = estimate_cost("gpt-4o", input_tokens=0, output_tokens=0)
    assert cost == 0.0


def test_estimate_cost_unknown_model():
    cost = estimate_cost("unknown-model-xyz", input_tokens=10000, output_tokens=10000)
    assert cost == 0.0


def test_estimate_cost_unknown_model_empty_string():
    cost = estimate_cost("", input_tokens=5000, output_tokens=5000)
    assert cost == 0.0


def test_format_cost():
    assert format_cost(0.0042) == "$0.0042"
    assert format_cost(0.0) == "$0.0000"
    assert format_cost(1.23456789) == "$1.2346"
    assert format_cost(0.00001) == "$0.0000"


# ------------------------------------------------------------------ session_cost.py


def test_accumulator_add_and_total():
    acc = SessionCostAccumulator()
    acc.add("claude-sonnet-4-6", input_tokens=1000, output_tokens=500, tool="read_file")
    acc.add("claude-sonnet-4-6", input_tokens=500, output_tokens=200, tool="write_file")

    input_rate, output_rate = MODEL_COSTS["claude-sonnet-4-6"]
    expected = (1000 / 1000) * input_rate + (500 / 1000) * output_rate \
             + (500 / 1000) * input_rate + (200 / 1000) * output_rate

    assert abs(acc.total_cost() - expected) < 1e-10
    assert acc.total_tokens() == 1000 + 500 + 500 + 200


def test_accumulator_per_tool():
    acc = SessionCostAccumulator()
    acc.add("claude-sonnet-4-6", input_tokens=1000, output_tokens=200, tool="read_file")
    acc.add("claude-sonnet-4-6", input_tokens=400, output_tokens=100, tool="read_file")
    acc.add("claude-sonnet-4-6", input_tokens=300, output_tokens=50, tool="write_file")

    pt = acc.per_tool()
    assert set(pt.keys()) == {"read_file", "write_file"}
    assert pt["read_file"]["input_tokens"] == 1400
    assert pt["read_file"]["output_tokens"] == 300
    assert pt["write_file"]["input_tokens"] == 300
    assert pt["write_file"]["output_tokens"] == 50


def test_accumulator_to_dict():
    acc = SessionCostAccumulator()
    acc.add("gpt-4o", input_tokens=100, output_tokens=50, tool="search")
    d = acc.to_dict()
    assert "total_cost_usd" in d
    assert "total_tokens" in d
    assert "per_tool" in d
    assert d["total_tokens"] == 150
    assert "search" in d["per_tool"]


def test_accumulator_unknown_model_zero_cost():
    acc = SessionCostAccumulator()
    acc.add("", input_tokens=10000, output_tokens=10000, tool="expensive_tool")
    assert acc.total_cost() == 0.0
    assert acc.total_tokens() == 20000
