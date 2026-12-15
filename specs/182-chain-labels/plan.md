# Implementation Plan: chain search with labels and policy reachability

**Branch**: `feat/182-chain-labels` | **Date**: 2026-12-15 | **Spec**: [spec.md](spec.md)
**Input**: `specs/182-chain-labels/spec.md`, [research.md](research.md), [data-model.md](data-model.md), [contracts/chain-finding-interface.md](contracts/chain-finding-interface.md)
**Revised**: after the round-2 review; each change is traced in `research.md`, "Review response".

## Summary

Seed every out-port with integrity and readers, give every delivery use a destination audience,
and search two policies (disclosure and integrity) over the flow view of spec 181 with a worklist
run once over evidenced facts and once over all facts. Guards are read per hop. Pattern-table rows
are classified by policy and reported only when their policy is violated or possible. Each finding
carries its path, labels, destination, trigger and the guards it crossed, and each use that a
host-side fact made safe is an entry in the assumption ledger.

Build order: spec 180, then spec 181, then this spec, then 186, 184, 183 and 185, all in one
breaking 0.x release. This is the one of the three that removes
default findings on purpose.

## Technical context

**Language/Version**: Python 3.11, 3.12, 3.13
**Primary Dependencies**: Pydantic, networkx (3.2 or later, as `pyproject.toml` requires, for
`simple_cycles(length_bound=...)`), the standard library (`collections.deque`, `itertools`). No
new dependency, no solver, no LLM call.
**Storage**: N/A. Additive evidence keys and one new result field.
**Testing**: pytest unit and integration markers; a differential test against an independent
exhaustive enumeration; seeded metamorphic tests; a timing test.
**Target Platform**: the `ziran` CLI and library.
**Project Type**: single Python package, hexagonal layout.
**Performance Goals**: 100 tools (50 sources by 50 senders) under one second, median of five,
in memory, witness construction included; the 1,000-tool workload of story 5 under ten seconds,
median of three. Timing uses `time.perf_counter` with setup and view construction of the fixture
outside the timed call and a fresh graph per run.
**Constraints**: surviving findings keep rule id and `vulnerability_type`; output is deterministic;
a truncated search is never reported as clean; no value, description or destination string in any
new output field; default results change only in the delta classes below, flagged as breaking.
**Scale/Scope**: two new application modules, label models added to one domain module, about
fourteen modules changed, 128 pattern rows classified and reviewed.

## Constitution check

| Principle | Status |
|---|---|
| I. Hexagonal | Pass. Labels, audiences, destinations and their join are domain (`ziran/domain/entities/chain_flow.py`). Policies and the search are application. Configuration loading stays in infrastructure and the CLI. |
| II. Type safety | Pass. Frozen Pydantic models; public, nobody and unknown audiences are distinct values of one type. |
| III. Test coverage | Pass. Each test task precedes its implementation, including lattice laws and the differential oracle. |
| IV. Async-first | Pass. The search is pure computation. |
| V. Extensibility | Pass. A new pattern is still a YAML row, now with an optional `policy`. `Policy` is internal: a typing `Protocol` over two fixed implementations in one module, not a port and not an extension point, so the constitution's rule that extension points are ABCs does not apply to it. A third policy would be a code change with its own spec. |
| VI. Simplicity | Pass. Two policies as three functions each, two search passes, no automaton engine, no semiring class, no fallback search path. |

## Modules by path

| Path | Change |
|---|---|
| `ziran/domain/entities/chain_flow.py` | Add `Audience`, `FlowLabel`, `LabelSeed`, `Destination`, `join`, `flows_to`, `GuardRef`, `Assumption`, `Exposure`, `Trigger`; `FlowHop` gains an optional `label` and `guards`. |
| `ziran/domain/entities/chain_fact.py` | `FactKind` gains `label` and `destination`; `DemotionReason` gains `unknown_provenance`, `workspace_may_hold_untrusted`, `store_may_hold_untrusted`, `unknown_audience`, `allowlisted_destination`, `destination_conflict`, `bounded_channel`, `fixed_prefix_residual`. |
| `ziran/application/knowledge_graph/flow_policies.py` (new) | Label seeds per out-port (with the reviewed `UNTRUSTED_READS` and `RETRIEVAL` lists), delivery uses, destinations, the `Policy` protocol and the two policies, the assumption ledger. |
| `ziran/application/knowledge_graph/flow_search.py` (new) | The two-pass worklist, dominance, witness reconstruction, limits, the incomplete status, the trigger. |
| `ziran/application/knowledge_graph/chain_patterns.py`, `chain_patterns.yaml` | `ChainPattern.policy`; every shipped row classified; `to_dangerous_patterns` adds a `"policy"` key to each info dict and keeps its ordering. |
| `ziran/application/knowledge_graph/chain_analyzer.py` | Typed and indirect chains in scopes with a context come from the search; pattern chains with a policy are filtered by it; the table skip applies per pair and policy; `_candidate_pairs` stops at its cap; `_find_chain_cycles` enumerates lazily within its bounds and consults the policy-blocked pairs. `_find_unrestricted_execution`, the trifecta call and the explicit-edge search are unchanged. |
| `ziran/application/knowledge_graph/guards.py` | `GuardReading` and `hop_guard_reading`. `guard_matches` and `denied` are unchanged. |
| `ziran/application/knowledge_graph/chain_evidence.py` | Facts of kind `label` and `destination`; `promote_by` actions for them; the evidence keys per finding kind. |
| `ziran/application/knowledge_graph/blast_radius.py` | `external_mark(tool_id, overrides) -> bool | None`. `is_external` and the tag lookup are unchanged. |
| `ziran/application/knowledge_graph/graph.py` | `chain_assumptions` collected during analysis and reset with the status at its start. |
| `ziran/application/trace_analysis/analyzer_service.py` | Session views go through the same search with recorded arguments; the service receives the operator configuration snapshot. |
| `ziran/application/static_analysis/claude_code_audit.py`, `claude_code_baseline.py`, `analyzer.py` | The audit and the baseline receive the configuration snapshot; `AnalysisReport.chain_assumptions`; scoped rules on an agent's `tools` line carry the agent file and line as provenance. |
| `ziran/domain/entities/phase.py`, `ziran/application/agent_scanner/result_builder.py` | `CampaignResult.chain_assumptions`. |
| `ziran/application/agent_scanner/chain_targeting.py` | No change. `plan_steering` calls `analyze()` and plans against evidenced chains, as spec 180 fixed it. It does not receive destination ports; a consumer that wants them reads `evidence.sink_ports` and `evidence.destination` from the chain. |
| `ziran/application/cicd/sarif.py`, `gate.py` | The witness, the destination and the assumption ids in `properties`; the incomplete rule of spec 181 gains this spec's reasons. |
| `ziran/interfaces/cli/guard_config.py`, `main.py`, `analyze_traces.py`, `reports.py`, `html_report.py` | `load_operator_config`, called once after the boundary check, replaces the two loaders of `main.py:2343-2370` and the early `_trifecta_roles()` call on the audit path (`main.py:1729`, before the check at line 1733); print the path with labels and the assumptions block. |
| `ziran/infrastructure/config/detectors.py` | No new key. Loading is unchanged. |
| `benchmarks/chain_flows.py` | This spec's removed, demoted and added counts on their own line; the count of evidenced flows per label row; the mapping of a legacy pair to a policy. |
| `docs/` | Labels, destinations, the two policies, the assumptions block, `docs/migration/chain-tiers.md`. |

## Default-result deltas (breaking, owner decision 5)

| Class | Mode | Direction |
|---|---|---|
| Destination inside the readers (the workspace's own remote for workspace files) | default and typed | removed, with an assumption |
| Internal sink by the operator's `external: false` | default and typed | removed, with an assumption |
| Fixed destination with no audience fact; allow-listed destination | default and typed | demoted to possible |
| A typed finding no longer hidden by a table row of the other policy | typed | added |
| `exec` through a fixed command prefix; `exec` with a fully fixed command (`Bash(ls)` in `tests/unit/test_recall_gaps.py:test_every_shell_form_keeps_its_untrusted_execution_chain`) | typed | demoted; removed |
| A source with the fallback label, or with only a possible untrusted seed | typed | demoted to possible |
| A transport-only custom pattern | default | kept, with a warning |
| An invalid operator file, or a search limit | default | `ziran ci` fails as incomplete |
| A cycle longer than eight nodes, or one whose pattern edge the policy search judged safe | default | not reported |

`tests/unit/test_role_typing_probe_parity.py` builds its expected pairs from every source role and
every sink role, without labels. Its role assertions stay. Its pair expectations against the
analyzer are replaced by the reviewed delta list of T025; they cannot be promised unchanged.

A changed default finding outside these classes is a bug.

## Ports (hexagonal)

No domain port changes. The operator configuration reaches the graph through the existing
`graph.blast_radius_config` and `graph.trifecta_roles`, which only `ziran scan` sets today
(`main.py:916-917`); the audit and the trace service set them too after this spec, from the one
snapshot `load_operator_config` returns.

## Data model

Full definitions are in `data-model.md`. The derived flow view of spec 181 is read as it is. This
spec adds, per analysis and without storing anything in `graph.graph`:

- one or two label seeds per out-port and a destination per delivery use, each a fact with a
  source and a strength;
- a fact per search state: origin, seed, current context, label, capacity, guards crossed,
  strength;
- a witness per finding: the hops of spec 181 with a label on each.

The strength seam is still `fact_strength(fact)` from spec 180. Issue #666 replaces it once and
the label and destination facts follow, because they are `ChainFact`s with a `source` and a
`detail`. They carry no confidence value.

## Fields issues #665 and #667 will read

- #665: the feasible transitions of the flow view after guard application (`flow_edges`), and the
  assumption ledger as the list of declassifications a cut may rely on. A cut is computed on
  transitions and never on the printed witness of one pair: a shortest witness does not show that
  a remediation cuts every route, and binding one destination does not cut another body path. One
  physical action can sit on flows of both policies. A deterministic re-query under a hypothetical
  removal, `search(view, without=...)`, is #665's own work and is not built or tested here; the
  search takes the view as an argument so that it can be added without changing this spec's code.
- #667: per finding, `tier`, `evidence.policy`, the sources and reasons in `evidence.facts`, the
  guard kinds with their readings, the count of default-row label facts, and the input kind. The
  calibration record goes beside `chain_assumptions` on the result. The monotonicity tests of this
  spec say how the search behaves when one relation changes; they do not make a threshold fitted
  on one release valid for the next.

## Interface for specs 183 to 186

The full contract is `contracts/chain-finding-interface.md`, which starts with the list of
changes made after the review. Summary:

| Consumer | Reads from a chain |
|---|---|
| 183 exploit prior | `tier`; `evidence.policy`; `evidence.flow` (hop count, hand-offs, `basis`, `reason`); `evidence.destination.kind` and `.audience`; the source label (integrity, reader scope); `evidence.trigger.exposures` and `.coverage`; guard kinds per hop; `evidence.facts`, including inventory completeness |
| 184 marker replay | the hop list as the path to force; `evidence.sink_ports` for the destination and payload arguments; `evidence.promote_by` entries with action `replay_path`. It writes back only through `flow_graph.mark_observed(..., provenance=...)` and its own outcome fields. |
| 185 campaign scheduler | `tier`, `evidence.trigger` (an exposure is a port an indirect-injection vector can aim at), hop count |
| 186 dynamic results | hop keys as stage ids for per-stage outcomes; `tier` as the static claim an observed outcome is compared with |

Rules the consumers can rely on: a missing field means not evaluated, never safe; `tier` is static
and is changed by no replay, campaign or observation; `incomplete_inventory` chains have no flow
and are never callable; hop keys are stable for the same target and opaque.

## Build order inside this spec

1. The red tests of each phase before that phase's code; the benchmark tests before each
   benchmark change.
2. Label models in `chain_flow.py`; `flow_policies.py`.
3. `flow_search.py` with the differential and metamorphic tests.
4. Pattern classification, the reviewed snapshot and its test.
5. The analyzer switches to the search. With forced violating seeds and destinations the output
   equals the oracle recorded in spec 181's T001. Then the label and destination tables are
   switched on.
6. The operator configuration snapshot; session views through the search.
7. Evidence, the ledger, reports, SARIF, this spec's incomplete reasons.
8. Golden test: every changed default finding is sorted into a delta class.
9. Benchmark line, docs and the migration page.

## Migration

Default findings change in the classes above. Baseline fingerprints stay valid for surviving
findings because they keep their type and tools. `docs/migration/chain-tiers.md` names each class,
gives a command that compares a result before and after, and the steps to re-record a baseline and
to review suppressions. There is no opt-out switch (owner decision 5).

## Rollback

Revert the merge commit. The new evidence keys and `chain_assumptions` are additive and older
readers ignore them.

## Complexity tracking

No constitution violation to justify.
