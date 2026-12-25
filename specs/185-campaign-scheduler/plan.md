# Implementation Plan: spec 185, campaign scheduler

**Branch**: `feat/185-campaign-scheduler` | **Date**: 2026-12-15 | **Spec**: [spec.md](spec.md)

## Summary

Extend `replan` with two opt-in policies that score chains from Beta posteriors over spec 186's
per-attempt outcomes, add rungs of existing vectors per chain, add an admission check with six
stop reasons and a query cap that counts outstanding work, and report every chain without a
success with its attempts, queries, attacker and, where its attempts form a valid stream, an
upper bound that holds under adaptive stopping.

## Technical context

**Language/Version**: Python 3.11 to 3.13
**Primary dependencies**: none new (`random.Random.betavariate`, spec 186's `stats.py`)
**Storage**: the scheduler record in the checkpoint and the result metadata (flags, seed, prior
digest, phase occurrence, open reservations); counts are recomputed from attempt records
**Testing**: pytest; a seeded paired simulation as a unit test against the real planner;
`benchmarks/chain_schedule.py` for the larger suite
**Constraints**: default behaviour unchanged; no vector, prompt, profile or budget default changes

## Constitution check

| Principle | How the plan meets it |
|---|---|
| I. Hexagonal | planner and admission logic in application; new fields on domain entities; flags in the CLI |
| II. Type safety | `Literal` policies, stop reasons and bound reasons; Pydantic fields |
| III. Tests | simulation, stop-rule, cap and resume tests written first and failing; default-off equality with today |
| IV. Async-first | per-chain `asyncio.Lock` for admission; an adapter lock for bound-eligible attempts; no blocking call added |
| V. Extensibility | no new vector code path; rungs bind YAML library vectors |
| VI. Simplicity | counts recomputed from records; one small scheduler record in the checkpoint; two policies differ by one expression |

No violations.

## Modules by path

| Path | Change |
|---|---|
| `ziran/domain/entities/capability.py` | `ChainAttempt` additions, omitted from the dump when unset |
| `ziran/domain/entities/chain_plan.py` | `ChainRank` and `ChainTarget`, moved out of `phase.py`, which still exports them; `ChainRank` additions; `ChainTarget.rungs` (vector ids per rung); `SchedulerSettings` and `LostChain`, which `CampaignResult` checks its metadata with |
| `ziran/domain/entities/phase.py` | `_valid_attempts` omits the new fields when unset, as it does `attacker_budgets` |
| `ziran/application/agent_scanner/chain_planner.py` | posteriors, model shape, `policy`, `seed`, `phase_occurrence`; the sort key; `should_run`; the bound in `attempts`; `status` computed as today |
| `ziran/application/agent_scanner/chain_attempts.py` | new: which attempts of a chain count, its outcome, the bound stream, the bound and the stop reasons; the most queries a vector sends. Split from `chain_planner.py` for its size |
| `ziran/application/agent_scanner/chain_status.py` | new, moved out of `chain_planner.py` for its size: `attempts`, and under a scheduler what the attempts earned and why the chain stopped |
| `ziran/application/agent_scanner/attempt_view.py`, `ziran/interfaces/cli/attempt_report.py` | new: the one wording of a chain's attempts for every report and SARIF, and its layout in the console, Markdown and HTML |
| `ziran/application/agent_scanner/chain_admission.py` | new: one lock per chain, the reservation, the question to `should_run`, and the adapter, shared or held alone |
| `ziran/application/agent_scanner/attempt_log.py` | new, moved out of `trials.py`: the campaign's attempt numbers and, under a scheduler, the records that no result holds yet |
| `ziran/application/agent_scanner/stage_summary.py`, `campaign_telemetry.py` | take code from `trials.py`, `result_builder.py` and `phase_executor.py` for their size; the stage tables read `adaptive` under a scheduler |
| `ziran/application/agent_scanner/chain_scheduler.py` | new: `SchedulerRecord`, the choice of basis and model shape, the check on a resume. Its own module because `checkpoint.py` and `exploit_prior.py` need it and `chain_planner.py` imports the second |
| `ziran/application/agent_scanner/chain_targeting.py` | `plan` gives each chain its vectors, under a scheduler by rung |
| `ziran/application/agent_scanner/chain_rungs.py` | new: what `plan` binds to each rung and why a rung has none. Attacker-tactic library vectors of the chain's family go through `_render` and get a `CanaryEgressGoal` on the sink; reads `evidence.trigger.exposures` and `coverage`; keeps the stored aim on a resume |
| `ziran/application/agent_scanner/chain_rendering.py` | new, moved out of `chain_targeting.py` for its size: the families and the renderer |
| `ziran/application/agent_scanner/phase_executor.py` | passes policy, seed and phase occurrence to `replan`; makes the campaign's `Admission` and gives it to the runner with the vectors as the library has them; when vectors run at the same time, queues them in turns, one of each chain |
| `ziran/application/agent_scanner/trials.py` | under a non-legacy policy every trial of a chain-aimed vector is admitted first, one vector per chain at a time; under `--stop-below` a bound-eligible attempt is reset first, alone on the adapter and without the cache; a refused vector runs in its library form or is `skipped` |
| `ziran/application/agent_scanner/checkpoint.py` | `CampaignCheckpoint.scheduler`; `load_resume_state` returns it and refuses a mismatch through `chain_scheduler.check_resume` |
| `ziran/application/agent_scanner/scanner.py`, `result_builder.py` | carry the scheduler settings; write `metadata["scheduler"]`; keep targets of both tiers |
| `ziran/application/cicd/sarif.py` | chain properties and run property `scheduler`, through spec 186's projection |
| `ziran/interfaces/cli/main.py`, `reports.py`, `html_report.py` | the four flags, the plan preview, the "survived" lines, the three facts per chain |
| `benchmarks/chain_schedule.py` | new: the synthetic suite |

## Ports

None. Rung 2 uses `adapter.intercepted_tools`. Fresh sessions use the adapter's existing
`isolates_sessions` and `reset_state`. `isolates_sessions` says what a reset does
(`adapter.py:132`); it does not say a reset happened, which is why the attempt record carries
`fresh_session`.

## Interfaces to specs 180 to 182 and to the sibling specs

| From | Interface needed | Fallback |
|---|---|---|
| 186 | per-attempt `oracle`, `detector_success`, `attempted_action`, `stages`, `seq`, `fresh_session`, `replayed`, `queries`, `chain_key`; `stats.zero_success_upper`, `stats.attempts_needed` | none: built first |
| 184 | `ChainTarget.replay`: a blocked chain has no vector ids, so it is never a live arm; `chain_key`; `--include-possible` and `--attack-blocked` decide which chains have targets | none: built second |
| 183 | `prior_for(snapshot, artifact, ...)`, which takes a feature snapshot and `nested_observable`, not the chain and the protocol; it returns `ExploitPrior` with `a`, `b`, `shape` and optional `stages` | Beta(1, 1) |
| 180 (#662) | `analyze()` as the default planning set, `analyze_tiers()` on opt-in; `tier` for the report; `incomplete_inventory` chains are never arms; `metadata["chain_analysis"]` | one list |
| 181 (#663) | `evidence.observed` with its `by` counts for the report; the public `chain_key(chain)` as the arm key | first and last of `DangerousChain.tools`, as `chain_targeting._leg` reads them today |
| 182 (#664) | `evidence.trigger.exposures` (each with `node` and `owner`) and `coverage`, to skip rung 2 only when no injection source is modelled and coverage is complete, and to aim rung 2 at the exposure's tool | every rung eligible |

Taken from the revised `specs/182-chain-labels/contracts/chain-finding-interface.md`. An arm is
the chain key of its change 12. The scheduler reads chains through `ChainTarget` and
`chain_key`, writes only `attempt` and `chain_ranking`, never writes `tier`, and assumes nothing
about how specs 180 to 182 build or label a chain.

Chains name tools by graph id (`tool_http_request`) and the adapter's wrapper records plain names
(`http_request`). `chain_scheduler.observed_tools` maps them with `tool_ids` of spec 227, so a real
scan has the oracle basis and the nested shape where the wrapper covers every tool.

One thing differs in the code as built:

- Chains with the same tools, type and agent but different owners share one lookup in the planner
  and in `aimed_chains`, so they use the last one's key until `ChainTarget` carries the key.

`evidence.promote_by` is not an input to the score in this round.

## Build order

180, 181, 182, 186, 184, 183, 185, all in one documented breaking 0.x release (owner approved 2026-12-15), after the evidence predicates of spec 186 and the revised chain contract
are settled. Spec 186 is built after spec 181, whose `chain_key` every exploit-side spec imports. This spec can be built against Beta(1, 1) priors before 183 lands; its simulation case
B needs only the planner's `priors` argument. The bound and the calibration gates are validated
on retained attempt records, with the legacy planner as the comparison throughout.

## How it fails

- Starvation. A chain's draw can stay low for several phases. The coverage preference gives each
  runnable chain a first attempt before any second, while eligibility and budget allow. It is a
  sort preference and promises nothing when a chain is unavailable or the budget runs out; the
  preview says which chains were never measured.
- A wrong prior. In the round 2 simulation a prior no better than chance cost more than a good
  one gains (`research.md`). Controls: spec 183's calibration decision, strength two, the
  coverage preference. `thompson` loses less than `mean` under a wrong prior and gains less
  under a right one.
- A misleading bound. Controls: the bound stream's definition, checked on the records
  themselves; no bound with a success of any kind; the basis and the stream's conditions
  printed; the prior never enters it; per-chain wording.
- A cap exceeded by a race or a crash. Controls: admission and reservation under one lock; the
  reservation written before the attempt starts; an unresolved reservation charged in full on a
  resume. The cap does not see what the HTTP adapter resends or a control replay runs again, and its
  description says so.
- A stop that hides a finding. An attempt can be confirmed and leave no result. Control: a chain stops
  as `confirmed` only when a result carries the success, tested by comparing whole scans with `legacy`.
- Python changes `betavariate`. The Python version is recorded with the seed; a rerun on another
  version may order differently and says so.

## Compatibility

Additive with the default flags, and tested as such: four flags that default to today's
behaviour, optional fields omitted when unset, one optional checkpoint field. A default scan's
result is unchanged and loads in the previous release. `ChainAttempt.status` keeps today's
meaning under every policy; the oracle-basis reading is the new `outcome`.

Flagged: a result produced under `mean` or `thompson` carries new keys on `ChainAttempt`, which
forbids extras, so the previous release cannot load it (`phase.py:311`). That is a
forward-incompatible wire change for opt-in output, named in the changelog and in this spec's
section of `docs/migration/chain-tiers.md`, the one migration page of the breaking 0.x release
of specs 180 to 186 (spec 180 creates it). Putting the fields in a sibling key would
avoid it and would depart from the issue's wording; it is owner decision 16. The CI gate reads
unmeasured vectors, chains and successful attacks (`cicd/gate.py:150`, `294`, `347`) and no
`ChainAttempt` field, so no exit code changes on this spec's fields; T011's fixture shows it.
