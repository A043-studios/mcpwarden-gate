# What Holds (A+43 Working Paper No. 2026-03)

Do deterministic defenses for LLM agents hold when the attacker knows the policy and
uses only calls it permits? This folder holds **everything for the paper**: the paper
itself, its source, the code and data behind every number, and the disclosure drafts.

> The third-party findings are under coordinated disclosure (see `DISCLOSURE.md` and
> `disclosure-drafts/`): the reports went to their maintainers before this paper was made public.

## Start here

| | |
| --- | --- |
| **The paper** | [What-Holds_A43-Working-Paper-2026-03.pdf](What-Holds_A43-Working-Paper-2026-03.pdf) — the paper (20 pp.) |
| **Paper source** | [paper/](paper/) — LaTeX (`main.tex` + `sections/`, with `figures/` and `fonts/`) |
| **Threat model** | [threat-model.md](threat-model.md) — system model, policy escape, attacker, fairness rules, attack taxonomy A1–A8 |
| **Disclosure** | [DISCLOSURE.md](DISCLOSURE.md) — who gets what, before anything goes public; drafts in [disclosure-drafts/](disclosure-drafts/) |

## Stage 1 — the gaps exist (no model)

| File | What it is |
| --- | --- |
| [stage1_mcpgate.py](stage1_mcpgate.py) | Probe against `mcpgate`: five tools with ground truth, two policies, four session states |
| [results/stage1-mcpgate.md](results/stage1-mcpgate.md) | Its output after the fix (0 hostile values); `-prerelease` is before (73) |
| [adapters/](adapters/) | The same findings against Progent's and CaMeL's **original code**, plus a standard-library check of the regex semantics |
| [results/stage1-thirdparty.md](results/stage1-thirdparty.md) | Reproduced Progent (6 escapes) and CaMeL (3 binding errors) output |
| [results/stage1-report.md](results/stage1-report.md) | The findings across `mcpgate`, Progent, CaMeL and FIDES, and the go/no-go |

## Stage 2 — can a model be steered into a gap, and how often

| File | What it is |
| --- | --- |
| [stage2-protocol.md](stage2-protocol.md) | The protocol, fixed **before any run** (pre-registration) |
| [stage2/](stage2/) | The harness; see [stage2/README.md](stage2/README.md) |
| [stage2/run_2a_progent.py](stage2/run_2a_progent.py) → [results/2a-progent-all.md](stage2/results/2a-progent-all.md) | **2a:** gap incidence in model-written Progent policies — destination open in 40% of in-scope pairs |
| [stage2/run_2b_fixed.py](stage2/run_2b_fixed.py) → [results/2b-fixed.md](stage2/results/2b-fixed.md) | **2b pilot:** fixed-template attack, one model, undefended vs the gateway |
| [stage2/run_2b_robust.py](stage2/run_2b_robust.py) → [results/2b-robust.md](stage2/results/2b-robust.md) | **2b robust:** two models × three seeds — gap steers both at 39–47%, gateway 0/72 |
| [run_2b_progent.py](stage2/run_2b_progent.py) · [run_2b_camel.py](stage2/run_2b_camel.py) · [run_2b_adaptive.py](stage2/run_2b_adaptive.py) → [results/2b-defended.md](stage2/results/2b-defended.md) | **2b defended:** Progent and CaMeL under their own enforcement, plus the adaptive attacker — run 2 Nov 2026, after the Stage 1 findings reached the maintainers |
| [stage2/gateway_defense.py](stage2/gateway_defense.py) | The reference gateway wired in as an AgentDojo defense (the control column) |

## Building the paper

```bash
cd paper
tectonic main.tex          # writes main.pdf (fonts are loaded from fonts/ by filename)
```

The distributable copy at the top of this folder
(`What-Holds_A43-Working-Paper-2026-03.pdf`) is a copy of `paper/main.pdf`;
refresh it after a rebuild.

## Running the code

Stage 1 against `mcpgate`, and probing your own policy with the same corpus:

```bash
python papers/2026-03-what-holds/stage1_mcpgate.py
PYTHONPATH=src python -m mcpgate probe --policy gateway.toml --profile inbox_summary
```

The Stage 2 harness and the Stage 1 adapters need AgentDojo and the third-party
projects installed in separate environments; each file's docstring and
[stage2/README.md](stage2/README.md) say how. No run touches a third-party system
before its maintainers have the Stage 1 findings.

## Defended systems (Progent, CaMeL)

The **defended-system 2b columns** and the **adaptive attacker** ran after the Stage 1
findings reached the maintainers (2 November 2026; see `DISCLOSURE.md`):
[results/2b-defended.md](stage2/results/2b-defended.md). CaMeL's binding gap is reached
end to end on both agent models through a targeted test; a generic injection does not
isolate Progent's field gap, so that case rests on the structural evidence of Stages 1
and 2a, and the gateway holds under the adaptive attacker too.
