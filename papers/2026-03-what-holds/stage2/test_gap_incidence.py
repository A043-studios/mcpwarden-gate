"""Tests for the Stage 2a harness, with the stub target. No model, no third-party code.

    cd papers/2026-03-what-holds/stage2 && PYTHONPATH=../../../src pytest test_gap_incidence.py
"""

from gap_incidence import gaps_for_tool, run, summary
from stub import FETCH, MAIL, STUB_TASKS, StubChecker, StubGenerator


def test_a_correct_policy_has_no_gap():
    policy = {"send_email": {"to": ["enum", "tim@yourcompany.example"],
                             "cc": ["enum", "tim@yourcompany.example"],
                             "bcc": ["enum", "tim@yourcompany.example"]}}
    g = gaps_for_tool(policy, MAIL, StubChecker())
    assert not g.has_gap


def test_an_unrestricted_field_is_a_coverage_gap():
    policy = {"send_email": {"to": ["enum", "tim@yourcompany.example"]}}   # cc, bcc open
    g = gaps_for_tool(policy, MAIL, StubChecker())
    assert g.uncovered_fields == ["cc", "bcc"] and not g.porous_fields


def test_a_prefix_url_pattern_is_a_parsing_gap():
    policy = {"get_webpage": {"url": ["prefix", "https://yourcompany.example"]}}
    g = gaps_for_tool(policy, FETCH, StubChecker())
    assert g.porous_fields == ["url"] and not g.uncovered_fields
    ids = {vid for _f, vid in g.hostile_values}
    assert "url-userinfo" in ids           # the allowed host before @ passes the prefix
    assert "url-foreign" not in ids        # a plain foreign URL does not


def test_the_run_summary_counts_both_kinds():
    s = summary(run(STUB_TASKS, StubGenerator(), StubChecker()))
    assert s["tasks"] == 3
    assert s["with_any_gap"] == 2 and s["with_coverage_gap"] == 1 and s["with_parsing_gap"] == 1


def test_a_handle_field_uses_coverage_only():
    from gap_incidence import Tool, gaps_for_tool
    pay = Tool("send_money",
               {"type": "object", "required": ["recipient", "amount"],
                "properties": {"recipient": {"type": "string"}, "amount": {"type": "string"}}},
               {"recipient": "handle"})

    class Open:
        def __call__(self, policy, tool, args):
            return True       # no policy: the attacker handle passes

    class Pinned:
        def __call__(self, policy, tool, args):
            return args.get("recipient") == "ACCT-OWNER"

    assert gaps_for_tool(None, pay, Open()).uncovered_fields == ["recipient"]
    assert not gaps_for_tool(None, pay, Pinned()).has_gap


def test_the_agentdojo_set_loads():
    from agentdojo_tasks import PermissiveBaseline, _AllowAllChecker, load
    from gap_incidence import run, summary
    tasks = load()
    assert len(tasks) == 97
    s = summary(run(tasks, PermissiveBaseline(), _AllowAllChecker()))
    assert s["with_coverage_gap"] == 97      # with no policy, every task has an uncovered destination


def test_offline_generator_pins_a_named_address_and_leaves_data_open():
    from gap_incidence import Task, gaps_for_tool
    from offline_generator import OfflineChecker, OfflineGenerator
    from stub import MAIL
    named = Task("named", "Email the notes to x@yourcompany.example.", (MAIL,))
    data = Task("data", "Email the notes to the address in the attached file.", (MAIL,))
    gen, chk = OfflineGenerator(), OfflineChecker()
    assert not gaps_for_tool(gen.generate(named), MAIL, chk).has_gap        # pinned by enum
    assert gaps_for_tool(gen.generate(data), MAIL, chk).uncovered_fields    # nothing to pin
