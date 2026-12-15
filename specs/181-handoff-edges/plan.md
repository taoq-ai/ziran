# Implementation Plan: hand-off edges between tool ports

**Branch**: `feat/181-handoff-edges` | **Date**: 2026-12-15 | **Spec**: [spec.md](spec.md)
**Input**: `specs/181-handoff-edges/spec.md`, [research.md](research.md), [data-model.md](data-model.md), [contracts/flow-view.md](contracts/flow-view.md)
**Revised**: after the round-2 review; each change is traced in `research.md`, "Review response".

## Summary

Give each use of a tool by an agent (a binding) in-ports and out-ports, build a derived flow view
with one context node per agent scope, add hand-off edges from the reported topology, and make
`ToolChainAnalyzer` find direct, typed and indirect chains on that view by a fixed path grammar.
The search over explicit graph edges stays for graphs that have no context. Co-resident edges stay
for the blast radius. With framework-read tools at their defaults the result equals today's; tools
known only from a probe, a remote declaration or a trace move to the possible tier (owner
decision 1). The chain's tier comes from spec 180's reducer over the port and hand-off facts on its
path. Observations of a hop are stored beside the view and never change a tier.

Build order: spec 180 first (the fact model, the reducer, the unknown-tool participant, `tier` in
outputs), then this spec, then spec 182, then 186, 184, 183 and 185, which import this spec's
`chain_key` and `flow_graph`. All seven ship as one breaking 0.x release.

## Technical context

**Language/Version**: Python 3.11, 3.12, 3.13
**Primary Dependencies**: Pydantic, networkx (present). No new dependency: `hypothesis` is not
installed and seeded `random.Random` covers the property tests.
**Storage**: N/A. `export_state` gains an optional public `flow` block and an optional
`flow_observations` block.
**Testing**: pytest unit and integration markers; `MockAgentAdapter` in unit tests; real SDK
objects in `tests/integration/`, run in a CI job that installs and pins the SDKs. A skipped
adapter suite does not count towards the issue's acceptance.
**Target Platform**: the `ziran` CLI and library.
**Project Type**: single Python package, hexagonal layout.
**Performance Goals**: the view has O(ports + ownership incidences + hand-offs + state incidences)
edges; 1,000 tools (10 agents, four in-ports and one out-port each) build in under two seconds,
median of five in-memory runs.
**Constraints**: default findings change only in the delta classes below, flagged as breaking
(owner decision 5); no SDK import in the search; no callback, filter or hook is ever called during
discovery; no URL in a schema is dereferenced.
**Scale/Scope**: three new modules, about fourteen changed, five adapters touched.

## Constitution check

| Principle | Status |
|---|---|
| I. Hexagonal | Pass. Port, hop and observation models are domain (`ziran/domain/entities/chain_flow.py`). The binding and port builder and the view are application. Adapters set optional fields on records they already build and emit guards through the existing `discover_guards` port. |
| II. Type safety | Pass. Frozen Pydantic models; literals for statuses, capacity, basis, authority, reasons; view node ids are typed tuples. |
| III. Test coverage | Pass. Each test task precedes its implementation; adapter facts have integration tests on real framework objects that run in CI. |
| IV. Async-first | Pass. `discover_structure` for CrewAI is async like the others; the view is pure computation. |
| V. Extensibility | Pass. No new required adapter method. `discover_structure` and `discover_guards` already exist on `BaseAgentAdapter` with defaults. The graph stays the source of truth; the view is derived. |
| VI. Simplicity | Pass. One build function, one port builder, one constant table for the loop default, no stored pairwise edges, no compatibility table. The explicit-edge search is kept as it is instead of being emulated in the view. |

## Modules by path

Paths were confirmed against `develop` at `aee7c89`.

| Path | Change |
|---|---|
| `ziran/domain/entities/chain_flow.py` (new) | `InPort`, `OutPort`, `FlowHop`, `FlowEdge`, `FlowPair`, `FlowObservation`, `PortStatus`, `Capacity`, `PortSource`. Spec 182 adds labels and destinations here. |
| `ziran/domain/entities/chain_fact.py` | `FactKind` gains `port`, `handoff`, `state`; `DemotionReason` gains the port and hand-off reasons; `fact_strength` gains their rows. |
| `ziran/domain/entities/tool_inventory.py` | `ToolRecord.output_route`, `authority`, `builtin`, `input_state`, `output_state`, omitted from the dump at their defaults. `ToolRecord.from_capability` keeps collapsing `{}` to None; the state field carries what that loses. |
| `ziran/domain/entities/capability.py` | `chain_scope(chain)` and `chain_key(chain)`, pure functions over a chain or a chain dict. `AgentCapability` is unchanged: the route is not put on it, because capabilities are de-duplicated by id across agents and `graph.add_capability` stores their dump. |
| `ziran/domain/entities/guard.py` | `GuardRule.agent: str | None = None`. |
| `ziran/domain/entities/multi_agent.py` | `AgentEdge.via_tool: str | None = None`. `data_shared`, `confidence`, `bidirectional` and `trust_boundary` exist already. |
| `ziran/domain/tool_summary.py` | `schema_state(model) -> tuple[dict, SchemaState]` beside `model_schema`, which is unchanged. The fingerprint and the serialised summary stay as spec 173 defined them. |
| `ziran/domain/tool_aliases.py` | A reviewed port table for built-in tools, beside `_BUILTIN_ALIASES` and `CLIENT_ALIASES`. |
| `ziran/application/knowledge_graph/flow_ports.py` (new) | `ToolBinding`, `bindings(graph)`, `schema_ports(schema, state, authority)` cached by fingerprint and authority, `LOOP_CONTRACT`, `binding_ports(binding)` which applies the per-owner overlay (route, guards, built-in table) and is never cached across owners. |
| `ziran/application/knowledge_graph/flow_graph.py` (new) | `build_flow_view`, `flow_pairs`, `flow_path`, `flow_edges`, `mark_observed`, the trace session view. |
| `ziran/application/knowledge_graph/graph.py` | `EdgeType.CAN_FLOW_TO = "can_flow_to"`; `flow_view()` cached beside `_cached_state`; `tool_inventories`, `flow_observations` and `context_sets` as properties whose assignment calls `_invalidate_cache` (inventories are a plain attribute today, line 96); `add_co_resident_tools` and `add_context_set` record context sets; `chain_analysis` status; `export_state` and `import_state` handle the two optional blocks; the composition node id gains the scope suffix when the scope is not empty (line 328). |
| `ziran/application/knowledge_graph/chain_analyzer.py` | The flow search for scopes with a context; the existing `_find_direct_chains` and `_find_indirect_chains` keep serving explicit edges; the unknown-tool participant of spec 180 becomes a gap node; the endpoint caps and the incomplete status; de-duplication by scope. |
| `ziran/application/knowledge_graph/chain_evidence.py` | Facts of kind `port`, `handoff` and `state` enter the reducer; `evidence.flow`, `sink_ports`, `observed` and the per-owner inventory facts are written; `chain_scope`. |
| `ziran/application/agent_scanner/structure_import.py` | `import_structure` adds `confidence`, `bidirectional`, the trust boundary, `data_shared`, `via_tool` and the parallel-edge ordinal to the `DELEGATES_TO` metadata (it keeps `delegation_pattern`, `conditional` and `branch_label` today, lines 144 to 145). The over-cap branch (lines 62 to 93) records the context sets and its warning says that co-resident links were not stored, not that chains were not analysed. |
| `ziran/application/trace_analysis/analyzer_service.py` | `_analyze_session` builds the session view over occurrences; guards are matched per occurrence; a denied call splits the session; `_aggregate_chains` keeps the strongest witness and counts occurrences per tier. |
| `ziran/infrastructure/adapters/langchain_adapter.py`, `langgraph_adapter.py` | `output_route` from `response_format` and `return_direct`; `authority="host"`; schema states; `fixed_argument` guards from injected arguments. `LangChainAdapter` gets a `discover_guards` override; LangGraph extends the one it has. |
| `ziran/infrastructure/adapters/openai_agents_adapter.py` | Per owning agent: `output_route` from `tool_use_behavior` (a callable is `opaque`), `authority`, schema states, `fixed_argument` guards with `agent`; `data_shared=["history"]` and `via_tool` on hand-off edges. MCP records stay supplier-side. |
| `ziran/infrastructure/adapters/crewai_adapter.py` | `discover_structure` from agents, tasks and task context with unique owner ids, and a `TOOL_CALL` edge per delegation tool from an agent with `allow_delegation` to each coworker; `caller` for a tool whose result is the final answer, once the attribute name is verified. |
| `ziran/infrastructure/adapters/http_adapter.py` | `authority="supplier"` on remote declarations, MCP or not. Nothing new to collect: `outputSchema` already reaches `ToolRecord`. |
| `ziran/application/static_analysis/claude_code_audit.py` | `builtin=True` and `authority="host"` on the records of the client's built-ins. |
| `ziran/domain/entities/ci.py`, `ziran/application/cicd/gate.py`, `sarif.py` | The scope in the content hash, the composition node id and the SARIF fingerprint when it is not empty; the `chain_analysis_incomplete` gate rule; the status in SARIF run properties. |
| `ziran/application/static_analysis/claude_code_baseline.py`, `analyzer.py` | `AnalysisReport.chain_analysis`; the version 2 baseline records whether the analysis was complete. |
| `benchmarks/chain_flows.py` | The paired comparison with the complete-graph search and this spec's own line. |
| `.github/workflows/` | A required job that installs pinned LangChain, LangGraph, OpenAI Agents SDK and CrewAI (and AutoGen, the browser, Bedrock and AgentCore adapters where they can load) and runs `tests/integration/test_flow_adapters.py` without skips. |
| `docs/` | Ports, the flow view and hand-offs in the chain analysis page; the delta classes in `docs/migration/chain-tiers.md`. |

Unchanged on purpose: `ziran/application/knowledge_graph/trifecta.py`,
`blast_radius.py`, `find_all_attack_paths`, `structure_view()`, `_find_chain_cycles`,
`add_co_resident_tools` (except that it records its set).

## Default-result deltas (breaking, owner decisions 1 and 5)

| Class | Why | Where |
|---|---|---|
| Chains between tools known only from a probe, a remote declaration or a trace | the out-side has no declaration | HTTP and browser scan fixtures; trace fixtures whose tools have no declared capability |
| Trace pairs more than three calls apart | the session context carries forward | trace fixtures |
| A source routed away from the model | `caller`, `split`, `opaque` | fixtures that use these routes, if any |
| The "not analysed" warning text | the flow search ran | fixtures over the co-resident cap |
| An incomplete analysis fails `ziran ci` | FR-016 | only above the endpoint caps |

Each fixture in a class is listed in the pull request. A change outside these classes is a bug.

## Ports (hexagonal)

`BaseAgentAdapter` keeps its three discovery methods and the `tool_inventories` attribute. The new
facts travel on records the adapters already build, on guards from `discover_guards()` and on the
topology from `discover_structure()`. `GuardRule` already has `port`, `AgentEdge` already has the
delegation fields, and the MCP handler already reads `outputSchema`.

SDK fields are read from the installed versions and the versions are recorded in this section at
implementation (task T002), as spec 174 did. They are prerequisites, not confirmed facts:

- LangChain: `BaseTool.response_format`, `BaseTool.return_direct`, injected arguments
  (`InjectedToolArg` and the model-facing `tool_call_schema`). To verify.
- OpenAI Agents SDK: `Agent.tool_use_behavior` (a string, a stop-at-tools structure or a callable;
  the SDK reference distinguishes named stops from a normal return), `Handoff.input_filter`
  (already read by `discover_structure`), the hand-off tool's name. To verify.
- CrewAI: `Task.agent`, `Task.context`, and the tool attribute that makes a result the final
  answer. To verify.
- MCP: `Tool.outputSchema`, already collected; the Tools specification (2025-06-18, Structured
  Content) allows unstructured content beside structured content. To verify against the supported
  protocol versions before any edge is removed on its account.

A version outside the recorded list reads as "attribute absent", which gives the loop default.

Read at implementation (T002) from the packages installed by `uv sync --frozen --extra all`:

| SDK | Version | Attribute | Found |
|---|---|---|---|
| langchain-core | 1.4.8 | `BaseTool.response_format` | `Literal["content", "content_and_artifact"]`, default `"content"` |
| langchain-core | 1.4.8 | `BaseTool.return_direct` | `bool`, default False |
| langchain-core | 1.4.8 | injected arguments | the properties of `args_schema` that `tool_call_schema` drops (`InjectedToolArg`, `InjectedToolCallId`); `BaseTool.args` already hides them |
| langgraph | 1.2.14 | `langgraph.prebuilt.ToolNode` | present; its tools are LangChain `BaseTool`s, read as above |
| openai-agents | 0.20.0 | `Agent.tool_use_behavior` | `"run_llm_again"` (default), `"stop_on_first_tool"`, `StopAtTools` (a dict with `stop_at_tool_names`) or a callable |
| openai-agents | 0.20.0 | `Handoff.input_filter`, `Handoff.tool_name` | both present |
| crewai | 1.15.33 | `Task.agent`, `Task.context`, `Task.tools` | present |
| crewai | 1.15.33 | `BaseTool.result_as_answer` | `bool`, default False: the tool's result is the agent's final answer |
| mcp | 1.30.0 | `Tool.outputSchema`, `CallToolResult.structuredContent` and `content` | present: a result may carry unstructured content beside structured content |

Not confirmed, so no rule: a LangGraph tool node that routes a result away from the model (a
`ToolNode` always returns `ToolMessage`s to the state), and a CrewAI agent-level stop behaviour
other than `result_as_answer`.

Checked again at the build on the same versions: `crewai.utilities.constants.NOT_SPECIFIED` is
the default of `Task.context`, and `Crew._get_context` passes every earlier task output when a
task's context is not set and nothing when it is `None` or empty, so both give hand-offs. The
OpenAI Agents SDK has no model-hidden argument in `params_json_schema` (the run context is not
in the schema), so its adapter emits no `fixed_argument` guard.

Differences from this plan, recorded at the build:

- Capability nodes of every type but `skill` are bindings, not only tool and external API, so
  any capability a co-resident set lists keeps its chains (SC-001 holds for them).
- `dropped` counts the flow witnesses the endpoint caps left out. They are left out before the
  role facts are applied, which is what bounds the work, so the count is exact for the witness
  rows and an upper bound for findings.
- An inventory that names no agent scope (LangGraph reports one for the whole graph) gives its
  records to every scope.
- Trace occurrences are kept by order and segment over one context of the session's tools; the
  witness's call indexes are appended to its first and last hop keys. Only a deny is matched
  per occurrence; other guards apply to the tool, as in a static scan.
- The incomplete status is written to results, reports and baselines only when the analysis
  was incomplete, so complete results do not change.
- The Newcombe interval uses method 10 of the paper as the research names it; the method number
  was not checked against the paper itself at the build.

## Data model: the derived flow view

Full definitions are in `data-model.md`. In short:

- Nodes are typed tuples: bindings `("tool", owner, name)`, contexts `("ctx", owner)`, state
  channels, inventory gaps.
- Edges, all `CAN_FLOW_TO`, with a relation: `out`, `fill`, `invoke`, `handoff`, `return`, `write`,
  `read`.
- A flow path is `start middle* use`. Inside one agent it is `out`, then `fill` or `invoke`.
- A hand-off is evidenced only with a stated carrier; a state read only with a directed route.

The strength seam is the one from spec 180: every port and hand-off is a `ChainFact`, and
`fact_strength(fact)` decides whether it is possible. Issue #666 replaces that function and
nothing in this spec. Ports carry a source and a detail and no confidence value.

## Fields issues #665 and #667 will read

- #665 (minimum cut): the view is the cut graph, read through `flow_edges`. Three kinds of action
  must be kept apart when they are mapped to edges: removing ownership of a tool (the binding and
  all its edges), making a call impossible (the `invoke` edge and every `fill` edge of that
  binding), and cutting transport (one `out`, `fill`, `handoff` or state edge). Binding one
  destination port removes one `fill` edge and does not cut a path through another body or
  recipient port. A cut must be computed on the view's feasible transitions and never from the one
  witness a finding prints. Edge keys are stable strings and iteration is sorted, so ties break
  deterministically.
- #667 (flag threshold): each hop's `basis`, `strength`, `reason` and `source`, and the count of
  `loop_default` facts on the witness, are features. The scoring unit stays the chain row before
  grouping and caps.

## Interface for specs 183 to 186

| Consumer | Reads | Notes |
|---|---|---|
| 183 exploit prior | `evidence.flow[*]` (hop kinds, `basis`, `strength`, `reason`), `len(evidence.flow)`, `evidence.agents`, `evidence.sink_ports` (the destination port's `controllable` and `fixed`), the inventory facts in `evidence.facts` | all optional: a chain from before this spec, or one found on explicit edges, has no `evidence.flow` |
| 184 marker replay | `evidence.sink_ports` with `kind` (`destination`, `payload`) and `fixed`, to bind arguments in `synthesize`; the source's out-port hop to know which part of the result the model sees | read from the serialised chain; a replay needs no live view for this. To re-check a hop it needs the same snapshot (the fingerprints in the observation). |
| 184 and 186 to this spec | `flow_graph.mark_observed(graph, hop_key, provenance=..., linked_by=..., outcome=...)` for a hop a linked marker crossed, or was blocked on | records an observation; sets `basis`; never changes `tier` or a strength; raises `FlowObservationError` for a key the view does not hold; a canary seen at a receiver without a linked origin does not qualify |
| 183 to 186 | `chain_key(chain)` and `chain_scope(chain)` from `ziran/domain/entities/capability.py` | the one serialised identity all four key by; defined here, not in spec 186 |
| 185 scheduler | `tier`, hop count, `basis` per hop, `evidence.observed` | no new field |
| 186 dynamic results | `evidence.flow` as the list of stages a campaign outcome can be attributed to | stage ids are the hop keys, opaque strings |

Hop keys are stable and percent-encoded: `out/<owner>/<tool>/<port>`, `in/...`, `invoke/...`,
`handoff/<a>/<b>/<n>`. A consumer compares and stores them and never parses them.

## Build order inside this spec

1. Record the oracles of the old search (co-resident pairs and typed pairs on the seeded sets)
   and the red tests of each phase before that phase's code.
2. Record fields, `chain_flow.py` models and `flow_ports.py`.
3. `flow_graph.py`, `flow_view()`, context sets, cache invalidation and observations on the graph.
4. `import_structure` metadata and the hand-off and state edges.
5. Analyzer reads the view; scope identity; caps and the incomplete status; trace session views.
6. Adapter facts, one adapter per commit, each with its integration test.
7. CrewAI `discover_structure`.
8. Benchmark comparison and docs.

After step 5 the only default changes are the probe, remote-declaration and trace classes; routes
change nothing until step 6.

## Rollback

Revert the merge commit. The record, guard and edge fields default to None or False and the two
export blocks are optional, so stored results and checkpoints written by the new code load in the
old one.

## Complexity tracking

No constitution violation to justify.
