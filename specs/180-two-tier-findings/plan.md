# Implementation Plan: chain findings in two tiers, with an unknown-tool node

**Branch**: `feat/180-two-tier-findings` | **Date**: 2026-12-15 | **Spec**: [spec.md](spec.md)
**Input**: `specs/180-two-tier-findings/spec.md`, [research.md](research.md), [data-model.md](data-model.md)
**Revised**: after the round-2 review; each change is traced in `research.md`, "Review response".

## Summary

Add `tier` to `DangerousChain` and `StaticFinding`, computed by one reducer over typed facts that
are resolved the same way on every analysis route. Add one unknown-tool participant per incomplete
inventory and report what depends on it as one possible finding. Give code-execution tools source,
exec and tiered egress proofs without changing `chain_roles`. Carry the tier into JSON, text,
Markdown, HTML, SARIF, the gate, suppressions and the audit baseline. Reachability does not change
in this spec: chains are found on today's co-resident and structure edges, and specs 181 and 182
replace that.

Build order across the three specs is 180, then 181, then 182; the exploit-side specs follow
(186, 184, 183, 185), and all seven ship as one documented breaking 0.x release (owner approved 2026-12-15). Each is one pull request against
`develop`. Spec 181 needs the fact model, the reducer and the unknown-tool participant from here.
Spec 182 needs the flow view from 181.

## Technical context

**Language/Version**: Python 3.11, 3.12, 3.13
**Primary Dependencies**: Pydantic, networkx, click (all present). No new dependency.
**Storage**: N/A. New fields are additive on existing JSON results.
**Testing**: pytest with `@pytest.mark.unit` and `@pytest.mark.integration`; `MockAgentAdapter` in
unit tests.
**Target Platform**: the `ziran` CLI and library.
**Project Type**: single Python package, hexagonal layout.
**Performance Goals**: the reducer is linear in the facts of a chain; `analyze()` on the 100-tool
flat fixture stays under one second, median of five in-memory runs (SC-005).
**Constraints**: default output of existing fixtures moves only in the delta classes below; the
release is flagged as breaking for gate results (owner decision 5; the repository is at 0.45.0 and
`docs/migration/evidence-rule.md` marks the analogous change as breaking); no description, schema
value or argument value in any new output field.
**Scale/Scope**: about 20 modules touched; two new in `ziran/`:
`ziran/domain/entities/chain_fact.py` and `ziran/application/knowledge_graph/chain_evidence.py`.

## Constitution check

| Principle | Status |
|---|---|
| I. Hexagonal | Pass. `Tier`, `ChainFact` and `fact_strength()` are domain. Role resolution, the reducer and guard readings are application. Adapters only set `reason_code` on inventories they already build. |
| II. Type safety | Pass. New fields are Pydantic fields or typed dataclass fields; `Tier`, `GuardEffect`, `ReasonCode`, `FactSource` and `DemotionReason` are literals. |
| III. Test coverage | Pass. Each test task precedes the first implementation task it can fail against (see `tasks.md`). Adapter changes get integration tests. |
| IV. Async-first | Pass. No new I/O. |
| V. Extensibility | Pass. No new port. The knowledge graph stays the source of truth: the unknown-tool participant is derived from `graph.tool_inventories`. |
| VI. Simplicity | Pass. One reducer, one guard-reading function, two new modules. `chain_roles` and `analyze()` keep their signatures, so their callers and tests need no change. No semiring class. |

## Modules by path

Paths were confirmed against `develop` at `aee7c89`, through the code graph and then the cited
lines.

| Path | Change |
|---|---|
| `ziran/domain/entities/capability.py` | `Tier`; `DangerousChain.tier` default `"evidenced"`. No hosted-interpreter flag is added (`AgentCapability` has none and this spec does not need one). |
| `ziran/domain/entities/chain_fact.py` (new) | `ChainFact`, `FactSource`, `FactKind`, `Authority`, `DemotionReason`, `fact_strength()`. This is the seam #666 replaces. `EvidenceSource` in `tool_summary.py` is unchanged. |
| `ziran/domain/tool_summary.py` | Extract `name_evidence(name)` from `_summarize` (lines 188 to 197) so a node without a summary gets the same alias, name-verb or fallback evidence. No behaviour change for summaries. |
| `ziran/domain/entities/tool_inventory.py` | `ReasonCode`, `REASON_PRECEDENCE`, `ToolInventory.reason_code`; `from_records` and `from_capabilities` accept it; the field is omitted from the dump while None. |
| `ziran/domain/tool_aliases.py` | The reviewed `CODE_TOOLS` catalogue. `python_repl` and `tool_python_repl` have no alias and no shell command today. |
| `ziran/domain/tool_roles.py` | Unchanged. `chain_roles` and `has_network_tool` keep their behaviour; role resolution calls `has_network_tool` with capability names. |
| `ziran/application/knowledge_graph/guards.py` | `GuardEffect`, `GUARD_EFFECT`, `guard_reading(guard, tool, obligation)`. `guard_matches` and `denied` unchanged. |
| `ziran/application/knowledge_graph/chain_evidence.py` (new) | `resolve_roles` (every route, lifted from `_find_typed_chains` lines 476 to 512, which today skips evidence for a tool without a summary and invents `name_verb` for a role with no record); the code-tool rules; leg proofs; `trifecta_tiers`; the fact list of a witness; the reducer; `promote_by` with `SETTLING_ACTIONS`, the table that sets each entry's static `available`; `split_tiers(chains)`, the one selection helper. |
| `ziran/application/knowledge_graph/chain_analyzer.py` | `analyze_tiers()` runs the reducer on every branch before de-duplication, adds the unknown-tool participant per scope from `graph.tool_inventories`, groups its chains into `incomplete_inventory`. `analyze()` returns the evidenced list. De-duplication prefers evidenced. `_find_unrestricted_execution` text: "can reach the network unless its runtime blocks it" in place of the unconditional claim (the text reaches `graph.add_chain_finding` as the node's description). |
| `ziran/application/knowledge_graph/trifecta.py` | Unchanged. `trifecta_tiers` in `chain_evidence.py` calls `find_trifectas` twice. |
| `ziran/application/static_analysis/claude_code_audit.py` | `agent_analysis` returns `AgentChainAnalysis` (both tiers and the warnings, also with zero rows) and sets `graph.tool_inventories`; `agent_chains` stays as the evidenced view for existing callers; `agent_inventory` sets `reason_code`; `_audit_agent` passes `tier`, `vulnerability_type` and the safe evidence through `finding()`; the unknown-tool finding nests under SA007. |
| `ziran/application/static_analysis/analyzer.py` | `StaticFinding.tier`, `.vulnerability_type`, `.evidence`; `AnalysisReport.possible_findings`; `passed`, `critical_count` and `high_count` read `findings` only, as today. |
| `ziran/application/static_analysis/claude_code_baseline.py` | `AuditBaselineV2` and `BaselineChainV2` beside the untouched version 1 models; the reader dispatches on `version`; `apply_baseline` compares tier and membership after tools and type. |
| `ziran/domain/entities/phase.py` | `CampaignResult.possible_tool_chains`; a validator over both lists for `tier` and list membership; `_valid_attempts` (attempts only today, line 313) runs over both. |
| `ziran/application/agent_scanner/result_builder.py` | `analyze_tiers()`; `add_chain_finding`, `critical_chain_count` and the chain input of `success` read evidenced chains; `refresh_inventory` sets `refresh_failed`, publishes an `unresolved` inventory when there was none, and marks `refresh_changed`. |
| `ziran/application/agent_scanner/chain_targeting.py` | No code change: `plan_steering` (line 135) calls `analyze()`, which stays evidenced-only. A test pins that a possible chain is never planned, on a first run and on a resume. |
| `ziran/application/pentesting/tools/graph.py` | No code change for selection (it calls `analyze()` and takes the first ten); the rows it returns gain `tier`. |
| `ziran/application/trace_analysis/analyzer_service.py` | `reason_code="trace"`; `analyze_tiers()` and the split happen before phase vulnerabilities and paths are synthesised; `emit_session_findings` takes the selected tier; no unknown-tool participant. |
| `ziran/infrastructure/adapters/http_adapter.py`, `browser_adapter.py`, `openai_agents_adapter.py`, `agentcore_adapter.py`, `bedrock_adapter.py` | Set `reason_code` where an incomplete inventory is built (table in `data-model.md`). |
| `ziran/domain/entities/ci.py` | `chain_content_hash(tools, risk_level, tier="evidenced", member_digest=None)`: tier and digest enter the hash only for possible chains. |
| `ziran/application/cicd/gate.py` | One helper returns the chain list for the selected tier; `_findings`, `_classify`, `below_minimum`, `_policy_message` (which indexes `dangerous_tool_chains` by `GateFinding.index` today, line 316) and `suppressed_chains` all read that list. Backed paths and `result.success` stay evidenced-only. |
| `ziran/application/cicd/sarif.py` | `_chain_result`, the rule initialiser, `generate_audit_sarif` and `campaign_from_sarif` handle both lists, a possible-only rule, mixed order, and the grouped finding's membership. |
| `ziran/interfaces/cli/main.py`, `analyze_traces.py` | `--tier [evidenced|all]` on `audit`, `scan`, `ci`, `analyze-traces`; the audit JSON keeps its `rule` key and gains `tier`, `vulnerability_type`, `possible_findings`. |
| `ziran/interfaces/cli/reports.py`, `html_report.py` | The "Possible chains" block. |
| `benchmarks/chain_flows.py` (new) | Per-tier metrics on labelled scenarios, written under `ziran_results/chain_flows/`. |
| `docs/` | The tier rule, the unknown-tool finding and `--tier` in the chain analysis page; `docs/migration/chain-tiers.md` with the delta classes, a before-and-after comparison command and re-baselining steps. It is the one migration page of the breaking release, for specs 180 to 186: this spec creates it with a section per spec, including the heading for spec 184's default targeting change (a chain a declared guard blocks gets no aimed vector under the default `--chain-replay guards`), which spec 184 fills. |

Readers of `dangerous_tool_chains` that need no change because the list keeps its meaning:
`ziran/application/policy_export/export_service.py`, `ziran/integrations/promptfoo/provider.py`.

## Default-result deltas (need the owner's sign-off, owner decision 3)

Measured after the output split is in place (task T027), not before.

| Class | Why | Known fixtures |
|---|---|---|
| Egress restricted by `network_allowlist` | the chain moves to the possible tier | the operator allow-list cases of `tests/unit/test_guard_facts.py` |
| Destination or command fixed by `fixed_argument` | the same | none on `develop` (no extractor emits the kind yet) |
| `unrestricted_execution` description text | wording only; identity, fingerprint and hash unchanged | every fixture with bare `Bash` |

`tests/unit/test_guard_facts.py:test_unproven_claude_deny_keeps_chains` (exit 1 and
`Read -> WebFetch` in the findings for two unproven denies) stays green under the recommendation,
because an unproven scoped deny attenuates. Under the other side of owner decision 3 it becomes a
fourth class.

Typed mode (`--typed-chains`) has its own golden with deltas limited to chains that name a
code-execution tool, which issue #662 exempts from "same findings".

## Ports

No domain port changes. `BaseAgentAdapter.discover_capabilities`, `discover_guards` and the
`tool_inventories` attribute are used as they are.

## The strength seam

`fact_strength(fact)` is the only place that turns a fact into a tier. Issue #666 replaces its
body: it receives the whole fact, so a calibrated score can depend on the tool (`subject`), the
source and the detail, and be compared with λ ("roles close to λ go to the possible tier"). A
function of the source alone could not do that. Ports (spec 181) and labels (spec 182) are
`ChainFact` kinds with their own rows in the strength table; they have a `source` and a `detail`
and no confidence value, and none is invented for them.

## What issues #665 and #667 will read

- #665 (remediation) reads the chains of both tiers, their `tools`, `graph_path` and
  `evidence.guards` with the per-obligation effect. Nothing here limits it; the cut graph arrives
  in spec 181.
- #667 (flag threshold) reads `tier`, `evidence.facts` (source, reason, and `confidence` where a
  role fact has one), `evidence.guards` and the input kind (audit, scan, trace). The calibration
  record will sit beside `tool_inventories` on `CampaignResult` and `AnalysisReport`. The scoring
  unit is a chain row before grouping and before any cap; a bound for pairs does not transfer to
  the grouped `incomplete_inventory` row.

## Interface for specs 183 to 186 (prior, replay, scheduler, dynamic results)

What a chain exposes after this spec, and what those specs may rely on:

| Field | Meaning | Rule for consumers |
|---|---|---|
| `tier` | static tier, a pure function of static facts | read only; a replay or campaign outcome goes in the consumer's own field and never changes it |
| `evidence.facts` | facts on the chosen witness: `kind`, `subject`, `claim`, `source`, `authority`, `applies_to`, `strength`, `reason`, and `confidence` on role facts | features for the prior |
| `evidence.promote_by` | weak facts with a settling action, its availability and its possible outcomes | replay and the scheduler can rank by it; `replay_path` yields an observation, not a new tier |
| `evidence.guards` | guards on the path, as today, each with its kind | attenuating guards lower the estimate and never the tier |
| `vulnerability_type == "incomplete_inventory"` | grouped unknown-tool finding, `typed == False` | reportable, never callable: no forced call, no campaign target |
| `CampaignResult.possible_tool_chains` | possible chains | planning reads `analyze()`, evidenced only; a spec that wants to replay possible chains with real tools opts in explicitly through `analyze_tiers()` |

A chain without `tier` (an older result) is evidenced. A consumer that runs before this spec lands
defaults the same way.

## Build order inside this spec

1. Golden recording and the red tests of each phase, before that phase's code.
2. Domain: `Tier`, `ChainFact`, `fact_strength`, `ReasonCode`.
3. `chain_evidence.py`, guard readings, the analyzer.
4. Inventory `reason_code` at every site, the unknown-tool participant.
5. Code-tool proofs.
6. Outputs: result builder, audit report, SARIF, gate, hash, baseline, CLI, reports.
7. Golden comparison, benchmark harness, docs and the migration page.

Stories 1, 2 and 3 all edit `chain_analyzer.py` and `chain_evidence.py`; they are done in order,
not in parallel.

## Rollback

Revert the merge commit. Every new field has a default, so results written by the new code load in
the old one except for the extra keys Pydantic ignores on dict payloads; a version 2 audit baseline
is refused by the old reader, which is the reason it is written only on request.

## Complexity tracking

No constitution violation to justify.

## Tier guard follow-up

Use one host restriction check for the egress fact, hop and flow destination. Keep the guard
in evidence. Use specific hosts in fixtures that require a restriction. Extend the scan SARIF
hash input for possible or grouped findings, keeping the existing evidenced default and scope.
