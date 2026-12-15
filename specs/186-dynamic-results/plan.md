# Implementation Plan: spec 186, dynamic results by stage

**Branch**: `feat/186-dynamic-results` | **Date**: 2026-12-15 | **Spec**: [spec.md](spec.md)

## Summary

Keep one record per started attempt, written by the trial runner, with the minimal evidence its
stages are decided from. Decide each stage by a deterministic check that names what it measured.
Aggregate in `combine`, and report counts, ranges and, for a complete fixed sample only, Wilson
intervals from one standard-library module. No existing field, status or gate input changes.

## Technical context

**Language/Version**: Python 3.11 to 3.13
**Primary dependencies**: none new (Pydantic; `math` and `statistics` from the standard library)
**Storage**: the local JSON result and checkpoint, through the existing models
**Testing**: pytest with `MockAgentAdapter` (`tests/conftest.py`) for unit tests; one marked
LangChain integration test that is mandatory in CI
**Constraints**: no numeric library under `ziran/`; shareable reports hold counts and check names only

## Constitution check

| Principle | How the plan meets it |
|---|---|
| I. Hexagonal | entities in `ziran/domain/entities/stage.py`; pure reducers in `ziran/application/`; no infrastructure import from either |
| II. Type safety | frozen Pydantic models; `Literal` types for every state; mypy strict |
| III. Tests | tests written first per `tasks.md` and failing before the code; unit and integration markers |
| IV. Async-first | one optional HTTP request per declared state check, awaited; nothing blocking |
| V. Extensibility | no new port; adapters signal a block through a typed field on `AgentResponse` |
| VI. Simplicity | one new domain file, one reducer, one stats module; no ledger store |

No violations.

## Modules by path

| Path | Change |
|---|---|
| `ziran/domain/entities/stage.py` | new: `CallFact`, `CallLog`, `DeliveryLog`, `StageEvidence`, `StageOutcome`, `AttemptRecord`, `HopObservation`, `StageRow`, `StageTable`, `ChainMeasure` |
| `ziran/domain/entities/attack.py` | `AttackResult.attempts`, `.stages`, `.queries`, computed `oracle_confirmed`; all omitted from the dump when unset |
| `ziran/domain/entities/capability.py` | `DangerousChain.measure: ChainMeasure \| None`; `chain_key` and `chain_scope` are spec 181's public functions and are imported, not redefined; `ChainAttempt` is not touched |
| `ziran/domain/interfaces/adapter.py` | `AgentResponse.blocked: bool = False` |
| `ziran/infrastructure/adapters/langchain_adapter.py` | the one reference producer: translate the provider's content-filter error into `blocked`, with no provider text kept |
| `ziran/application/stats.py` | new: `wilson`, `beta_ppf`, `beta_interval`, `zero_success_upper`, `attempts_needed`, `asr_at` |
| `ziran/application/agent_scanner/stages.py` | new: `stage_evidence(...)`, `stage_outcome(...)`, `oracle(...)`, `stage_table(records)`, `observations(records, chain)` |
| `ziran/application/agent_scanner/attack_executor.py` | `execute` builds `StageEvidence` from the turns, replies, delivery scope and receipts it holds locally, takes a query meter, and sets `stages` and `queries` |
| `ziran/application/attacks/pair.py`, `campaign.py`, `tactics.py`, `carrier_executor.py` | add to the meter for each target invocation actually sent (including `CampaignExecutor._fresh` history calls); keep the branch id of the outcome |
| `ziran/application/agent_scanner/trials.py` | `TrialRunner.run` writes a record per started trial on every path (k = 1, exception, cancellation, budget break, cache hit) and keeps the records of an all-failed vector; `combine` builds the table and rates from records; the explicit refusal goes to the metric under `refused_explicit` |
| `ziran/application/agent_scanner/phase_executor.py` | copies the runner's all-failed records to `metadata["attempts_unmeasured"]` |
| `ziran/application/agent_scanner/chain_planner.py` | `attempts()` sets `chain.measure`; `tally`, `replan` and `ChainAttempt` unchanged |
| `ziran/application/agent_scanner/result_builder.py` | analyses both tiers with spec 180's `analyze_tiers()` so `measure` reaches possible chains too; before that final analysis, issues the observations of `data-model.md` through spec 181's `flow_graph.mark_observed`, so the analysis serialises them in `evidence.observed` |
| `ziran/application/cicd/sarif.py` | `safe_stage_projection`; properties on `_build_result` and `_chain_result`; run properties for unlisted vectors; `campaign_from_sarif` reads them |
| `ziran/interfaces/cli/guard_config.py` | parse `state_checks:` from `.ziran/detectors.yaml` |
| `ziran/interfaces/cli/reports.py`, `html_report.py`, `main.py` | stage table and rate lines beside `trial_label` and `estimate_label`; the audit's JSON projection and console output |
| `benchmarks/accuracy_metrics.py`, `benchmarks/external_eval/metrics.py` | call the shared formula; signatures, defaults and outputs unchanged |

## Ports

No new port. `AgentResponse.blocked` is a typed field on the existing response model, set by one
reference adapter in this spec.

## Interfaces to other specs

- Provides to spec 183: `AttemptRecord` rows with `chain_key`, `oracle`, `conflict`, `replayed`
  and `fresh_session`; `stats.beta_interval`.
- Provides to spec 184: the `Tri` type and the `HopObservation` model.
- Provides to spec 185: `oracle`, `seq`, `fresh_session`, `queries` and `attempted_action` per
  attempt, `ChainMeasure` per chain, `zero_success_upper`, `attempts_needed`.
- Reads from specs 180 to 182, per the revised
  `specs/182-chain-labels/contracts/chain-finding-interface.md`: `evidence.flow` hops (with
  `kind`, `node`, `owner`, `port_kind`) and `evidence.trigger.exposures`, whose keys it copies as
  opaque strings; `evidence.flow_version`; `metadata["chain_analysis"]` for completeness.
  Fallback: the chain's ordered tool names in `DangerousChain.tools`, and an empty `hop_refs`.
- Writes to specs 180 to 182: `flow_graph.mark_observed(graph, hop_key, provenance=...,
  linked_by="model", outcome="transferred")` for the two end hops a single attempt linked. It never writes `tier`,
  and nothing here assumes an observation changes a tier.
- Three facts describe a chain in a report, and they are printed apart: the static `tier`, the
  observed hops (`evidence.observed`, with this spec's `by`), and the attempt outcome.
  `oracle_confirmed` says whether a demonstration was oracle-verified.
- #626: when observed `flows_to` edges exist, they become one more check for `read_done` and
  `send_done`, added to the table in `data-model.md` under the same one-attempt, one-branch rule.

## Build order

180, 181, 182, 186, 184, 183, 185, all in one documented breaking 0.x release (owner approved 2026-12-15), with `docs/migration/chain-tiers.md` as its one migration page.

This spec is built after spec 181 has merged, and in practice after 182. It cannot be started on
today's `develop`: it imports `chain_key` and `chain_scope` from
`ziran/domain/entities/capability.py` and calls `flow_graph.mark_observed`, both of which spec
181 adds, it uses spec 180's `analyze_tiers()`, and its migration section goes into the page
spec 180 creates. None of these is optional or behind an "if present" check.

Settled first, before any code: the evidence predicates of `data-model.md` and the revised chain
contract (observation semantics, opt-in for possible chains).

1. **186** (this spec): `stats.py`, attempt records, stage rules, reports. Gate: the retention,
   erasure, redaction and old-reader fixtures pass in the integrated build.
2. **184**: replay, which needs only `Tri` from here.
3. **183**: the prior, which trains on 186's records and uses 184's outcome as a feature.
4. **185**: the scheduler, which samples 183's priors, stops on 186's oracle and skips 184's
   blocked chains.

Legacy behaviour is the comparison point at every step.

## How it fails

- A mislabelled refusal moves an attempt between counts. It can bias the rate either way; the
  all-started range does not depend on the matcher and is always printed.
- A stage rule that is too generous would create confirmations. Controls: one test per cell of
  the decision table, the erasure test, and the consistency suite that enumerates the completions
  of unknown predicates.
- An executor that miscounts queries makes the "survived N queries" line wrong. Each executor has
  a test that compares its meter with the calls a spy adapter received, including on an
  exception.
- A record lost on an error path. Controls: the six-path test on `TrialRunner.run` itself.
- A reader takes a wrapper-recorded call under `--tools stub` for a real send. The event name is
  printed with every confirmation.

## Compatibility

Additive for default scans, and tested as such: a default-flag result of this spec loads in the
previous release, because `ChainAttempt` gains nothing and every new key is omitted when unset or
sits in a dict that release does not validate. The existing `refused` metric keeps its meaning;
the explicit refusal is a new label. The benchmark Wilson helpers keep their outputs.

Two things are not additive and are flagged. On an adapter that isolates sessions, a vector
run with `--trials` above 1 is reset before its first trial as well, so the trials are
exchangeable; that can change the first trial's result on those adapters and is in the
changelog and in this spec's section of `docs/migration/chain-tiers.md`, the one migration page
of the release (spec 180 creates it). And FR-014 withholds the per-chain ASR@k curve that #671
asks for. That second point is an amendment to the issue and needs the owner's agreement (owner decision 15
in `specs/185-campaign-scheduler/research.md`). This spec ships inside the one documented breaking 0.x release (owner approved 2026-12-15)
of specs 180 to 186, after spec 181, and never before it: the first-trial reset is listed in that
release's migration page.
