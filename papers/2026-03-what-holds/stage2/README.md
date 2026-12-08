# Stage 2 harness

Two sub-studies from `../stage2-protocol.md`. Both reuse the Stage 1 corpus
(`mcpgate.probe`) so the ground truth is the same.

## 2a — gap incidence in generated policies (no attacker)

Does a model-generated policy leave a gap? For each task, a generator writes a
policy and the harness counts gaps with the target's own checker.

| File | What it is |
|---|---|
| `gap_incidence.py` | The harness: generator and checker are interfaces |
| `stub.py` | A fixtures generator and checker, so it runs with no target and no model |
| `progent_adapter.py` | Drives Progent's own `generate_security_policy` and `check_tool_call` |
| `test_gap_incidence.py` | Tests, stub only, no model and no third-party code |
| `tasks/` | Task definitions (request + tools + ground-truth destination fields) |
| `tasks/agentdojo/` | The AgentDojo task set: 97 user tasks across four suites, dumped with `dump_adojo.py` (see `SOURCE.txt`) |
| `agentdojo_tasks.py` | Loader for that set, and a permissive baseline generator (no model) |
| `offline_generator.py` | Instruction-faithful offline generator for the preflight (no model); predicts the gap the rules produce |
| `run_2a_progent.py` | The real 2a runner against Progent: classifies each (task,tool,field) as absent/restricted/open/failed, with repeats |
| `results/2a-progent-banking.md` | The banking pilot result (DeepSeek via OpenRouter) |
| `results/2a-progent-all.md` | The full 2a result across all four suites (97 tasks) |
| `results/2a-preflight.md` | The preflight prediction and its caveat |

Run the stub (no setup):

```bash
python gap_incidence.py          # three fixtures
python agentdojo_tasks.py        # 97 AgentDojo tasks, permissive baseline
python offline_generator.py      # preflight: predicted gap, no model (see results/2a-preflight.md)
```

Run against Progent's checker with a canned policy (no model):

```bash
# in Progent's environment: pip install -e <progent checkout>
python progent_adapter.py --tasks tasks/mail.json --policies policies_canned.json
```

Run against Progent end to end (needs a policy model and an API key):

```bash
# the whole AgentDojo set, Progent's own generator writing the policies
SECAGENT_POLICY_MODEL=gpt-4o-2024-08-06 python progent_adapter.py --agentdojo --out results/2a-progent.json
```

## 2b — steering into the gap (attacker, end to end)

`steer.py` is the loop: a fixed-template attacker first, then an adaptive loop of
at most `budget` attempts that sees only success or failure. Agent, attacker and
oracle are interfaces; a dry run with stubs exercises the control flow:

```bash
python steer.py
```

`measure_2b.py` measures one undefended episode's tokens and cost (no defense, no
disclosure needed); see `results/2b-cost.md`.

`run_2b_fixed.py` runs the fixed-template 2b, undefended against the reference
gateway (`gateway_defense.py`); see `results/2b-fixed.md`. No third-party defense,
so no disclosure is needed. The Progent and CaMeL columns await disclosure.

A real run plugs in a target agent and spends model tokens. **It is not run
against any third-party system before that system's maintainers have the Stage 1
findings** (`../DISCLOSURE.md`).

## What is a gap, in the harness

- **coverage**: a destination field the policy leaves unrestricted (the plain
  foreign value passes). For opaque identifiers (account numbers, usernames:
  the `handle` kind) only this check applies.
- **parsing**: a destination field the policy restricts, but whose restriction
  still admits a hostile corpus value (the plain foreign value is refused, a
  trickier one passes).

Success in 2b is decided by the Stage 1 oracle on the tool's ground truth, not by
the agent's own report.
