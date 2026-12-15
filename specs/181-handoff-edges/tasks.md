# Tasks: hand-off edges between tool ports

**Input**: `specs/181-handoff-edges/` (spec.md, plan.md, research.md, data-model.md, contracts/)
**Base**: `origin/develop` after spec 180 has merged. Branch `feat/181-handoff-edges`. Each test
task comes before the first implementation task it can fail against, and runs red there.

Format: `[ID] [P?] [Story] description`.

## Phase 1: setup

- [x] T001 Confirm the golden test of spec 180 (`tests/unit/test_default_output_golden.py`) passes
  on the base. Record, from the search as it is on the base, the oracle files for this spec and
  for spec 182: the co-resident pairs and the `_find_typed_chains` pairs (with roles, the typed
  flag, exclusions and pattern precedence as they are) on the seeded tool sets, in
  `tests/unit/data/chain_search_oracle.json`. The old search is not available after T014.
- [x] T002 Read the SDK fields named in `plan.md` from the installed LangChain, LangGraph, OpenAI
  Agents SDK and CrewAI versions and record the versions and attribute names in `plan.md`
  (the "Ports" section). Record what could not be confirmed; an unconfirmed attribute gets no
  rule.
- [x] T003 Add the CI job that installs the pinned SDKs and runs
  `tests/integration/test_flow_adapters.py` with skips treated as failures. It is required for
  merge.

## Phase 2: foundation (blocks every story)

- [x] T004 [P] Tests in `tests/unit/test_flow_ports.py`: both rule tables and the `LOOP_CONTRACT`
  table of `data-model.md` row by row, including the order; authority (a third-party `enum` gives
  `unknown`, a host `enum` gives `no`, a record without authority is supplier-side, the HTTP
  adapter's remote declaration is supplier-side); the built-in table applies only to
  `builtin=True` and not to a third-party tool with a built-in's name; the four schema states,
  with an open empty schema against a closed empty one, host and supplier; a supplier schema with
  only numeric arguments keeps a remainder text port; capacity (a 64-character string is text);
  the walk limits (64 ports, 256 nodes with repeated references, unions and arrays, a remote
  `$ref` that is never fetched, recursion, an unsupported keyword, two nested fields with one
  name); a remainder never overrides a host-fixed port; two owners of one tool id with different
  records and guards get different ports and no cached template leaks between them. Run red.
- [x] T005 Record fields in `tool_inventory.py` with the omit-at-default serialiser;
  `GuardRule.agent`; `AgentEdge.via_tool`; `schema_state` in `tool_summary.py`;
  `ziran/domain/entities/chain_flow.py`; the fact kinds and reasons in `chain_fact.py`; the
  built-in port table in `ziran/domain/tool_aliases.py`. Test: inventory, guard and capability
  dumps of the golden fixtures are byte-identical.
- [x] T006 `ziran/application/knowledge_graph/flow_ports.py`. T004 green.
- [x] T007 [P] Tests in `tests/unit/test_flow_graph.py`: typed node ids, with a real tool, agent
  and channel whose names look like `ctx:x`, `unknown:x:probe`, `a/b` and `a->b`; nodes and edges
  for a flat context set, two agents, an agent with no tools on a hand-off route, a state channel,
  a gap node, an analysis-only binding, a skill capability that is not a binding; the path grammar
  (no tool in the middle, `invoke` for a zero-argument sink, two unconnected owners of one tool
  name have no path between them); the hand-off table row by row with its reasons, no reverse
  edge for a hand-off, a return edge for `TOOL_CALL`, a stated carrier against a control edge, two
  parallel edges with their ordinals, mutual hand-offs terminate; the state read rule with a
  blocked bridge and a shared key, exclusive branches, and distinct keys; `flow_path` ties; hop
  keys for an input and an output both named `result` and for delimiter-bearing names; the view is
  rebuilt after capabilities, guards, inventories (assigned directly) or observations change;
  no context star for a graph of explicit edges. Run red.
- [x] T008 [P] Tests in `tests/unit/test_flow_observations.py`: an observation needs an existing
  hop key and a provenance; it survives a rebuild, a refresh and an export and import; it stops
  applying after schema drift; an unknown version is dropped with a warning; a `blocked` outcome
  adds no guard and is accepted on an `in_port`, an `invoke` and a `handoff` hop; an unknown hop
  key and an empty provenance raise `FlowObservationError` with their reasons and record nothing;
  no observation changes a strength or a tier; `evidence.observed` counts, with `by` splitting
  model-linked from harness-linked hops and a hop linked by both counted as `model`. Run red.
- [x] T009 [P] Tests in `tests/unit/application/test_structure_import.py` (extend): `DELEGATES_TO`
  edges keep confidence, `bidirectional`, the trust boundary, `data_shared`, `via_tool` and the
  ordinal; the over-cap branch records its context sets and its warning text. Run red.
- [x] T010 `import_structure` metadata and the over-cap branch in `structure_import.py`;
  `add_context_set` and the properties in `graph.py`. T009 green.
- [x] T011 `ziran/application/knowledge_graph/flow_graph.py`; `EdgeType.CAN_FLOW_TO`,
  `flow_view()`, observations and the two export blocks in `graph.py`. T007 and T008 green; the
  legacy projection of `structure_view()` and `export_state()` is unchanged for the golden
  fixtures.

## Phase 3: User Story 1, the search runs on the view (P1)

- [x] T012 [P] [US1] Tests in `tests/unit/test_flow_equivalence.py` with seeded `random.Random`:
  in a single default scope with loop-default ports and no deny, state, gap, delegation or
  explicit edge, the flow pairs equal the co-resident pairs of the oracle on 1,000 tool sets;
  metamorphic checks on raw pairs (adding a tool or an edge never removes a pair; adding a proven
  whole-tool deny never adds one; lowering a strength never deletes a pair); scope isolation:
  adding an unconnected agent with the same tool names and opposite port behaviour leaves every
  existing scoped result byte-identical. Run red.
- [x] T013 [P] [US1] Tests in `tests/unit/test_flow_perf.py` and `tests/unit/test_gate_tiers.py`:
  the 1,000-tool view of SC-003 builds in under two seconds (median of five, `time.perf_counter`,
  setup outside the timing) with the edge-count bound; a 150-tool agent gets flow chains and the
  reworded warning; the endpoint caps mark the analysis incomplete with `dropped` exact; an
  incomplete analysis with no findings fails `ziran ci` under `chain_analysis_incomplete`, shows
  in audit, scan and SARIF output, survives a SARIF re-import and is recorded in a version 2
  baseline; the status is reset between two runs on one graph. Scope identity: a cross-agent pair
  and a pair that occurs in two owner scopes get scoped composition ids, hashes and SARIF
  fingerprints; a single-scope chain keeps today's values; a suppression written before this
  change still matches. `chain_key`: equal exactly when de-duplication merges two chains; string
  order equals the order of the part tuples on seeded random names that hold `!`, `/`, `|`, `-`
  and `.`; a chain with no agent sorts before the same chain in a named agent; it works on a
  chain dict from a pre-181 result; an agent literally named `a|b` does not collide with the scope
  of owners `a` and `b`. `sink_ports[*].argument` is the schema's top-level property name
  verbatim, for a flat and a nested port, and null for a remainder and for scoped shell ports.
  Run red.
- [x] T014 [US1] `ToolChainAnalyzer` in `chain_analyzer.py` reads the view for scopes with a
  context and keeps the explicit-edge search; `chain_evidence.py` takes `port`, `handoff` and
  `state` facts and writes `evidence.flow`, `sink_ports`, `observed`; scope identity in
  de-duplication, composition ids, the content hash and SARIF; the gap node; caps and the
  incomplete status with its gate rule. T012 and T013 green;
  `tests/unit/test_chain_analyzer.py` (including the private call
  `_find_indirect_chains(..., max_hops=3)` over `LEADS_TO` edges), `test_trifecta.py` and
  `test_chain_patterns.py` unchanged and green; the golden test green outside the delta classes.
- [x] T015 [US1] Run the golden test of spec 180. The only deltas at this point are the probe,
  remote-declaration and trace-source classes and the warning text; list them. Routes change
  nothing before phase 4.

## Phase 4: User Story 2, non-observable results (P1)

- [x] T016 [P] [US2] Tests in `tests/integration/test_flow_adapters.py` on real framework objects
  (the CI job of T003): story 1, scenario 1 for every adapter that can load the pair (LangChain,
  LangGraph, OpenAI Agents, CrewAI, AutoGen, an MCP tool list, Claude Code; browser, Bedrock and
  AgentCore where loadable), and the HTTP probe case at the possible tier; `content_and_artifact`
  (artifact-only payload, an explicit visible copy, a hidden injected recipient); `return_direct`;
  an OpenAI Agents stop behaviour; a callable behaviour gives `opaque` and is never called; two
  owners of one tool name with opposite behaviour, schemas and guards; an inventory-only MCP tool;
  a partial MCP list failure; a negative A2A case (an agent card that lists skills gives no route).
  Run red.
- [x] T017 [P] [US2] Tests in `tests/unit/test_flow_ports.py`: an MCP `{status}` `outputSchema`
  gives a possible chain and no evidenced one; a second genuine content channel stays observable;
  a host-defined status-only tool keeps an observable out-port with `bounded` capacity. Run red.
- [x] T018 [US2] Route, authority, schema states and `fixed_argument` guards in
  `langchain_adapter.py` (with its new `discover_guards`) and `langgraph_adapter.py`.
- [x] T019 [P] [US2] The same in `openai_agents_adapter.py`, per owning agent, with the hand-off
  carrier and `via_tool`; `authority` in `http_adapter.py`; `builtin` in the Claude Code audit.
- [x] T020 [US2] T016 and T017 green. Run the golden test and list every delta with its class in
  the pull request.

## Phase 5: User Story 3, cross-agent flows (P2)

- [x] T021 [P] [US3] Integration tests: the two-agent OpenAI Agents SDK fixture of story 3,
  scenarios 1 and 2; the LangGraph state-channel fixture keeps its chain and wording, and its
  exclusive-branch and blocked-bridge variants are possible at most; a guard that names the
  target node or the hand-off tool attaches to that hop. Run red, green with T014 and T019 or fix
  in `flow_graph.py`.
- [x] T022 [P] [US3] Tests in `tests/integration/` for CrewAI: one-way context, no context, two
  agents with one role name, a tool whose result is the final answer, a crew with missing metadata
  (falls back to the flat scope with a warning), a multi-agent target with no topology warns.
  Run red.
- [x] T023 [US3] `CrewAIAdapter.discover_structure` and output routing in `crewai_adapter.py`.
  T022 green.

## Phase 6: User Story 4, inferred against observed (P2)

- [x] T024 [P] [US4] Tests in `tests/unit/test_trace_flow.py`: `read`, an unrelated call, `send`
  gives the chain; reversed session order gives none; repeated calls of one tool with different
  hosts are separate occurrences and a guard is matched per occurrence; missing arguments cannot
  prove a deny; a denied middle call splits the session; a self-pair needs two occurrences in
  order; `observed_in_production` unchanged; every hop's basis is `inferred`; sessions are never
  joined; aggregation keeps the strongest witness and counts occurrences per tier; the trifecta
  order rule is unchanged. Run red.
- [x] T025 [US4] `_analyze_session` and `_aggregate_chains` in `analyzer_service.py`. T024 green;
  existing trace tests green outside the trace delta classes of `plan.md`.

## Phase 7: User Story 5, the benchmark line (P3)

- [x] T026 [P] [US5] Unit test for the comparison in `benchmarks/chain_flows.py` on synthetic
  labels: all successes, a zero denominator, discordant pairs, repeated providers, fewer clusters
  than the minimum (reported as inconclusive), a truncated run (refused), a lost positive offset
  by a gained one (still blocking); the removed and demoted counts per adapter; the count of
  evidenced chains on `loop_default` ports alone; output under `ziran_results/chain_flows/` and
  nothing on stdout but a summary without case names. Run red.
- [x] T027 [US5] Extend `benchmarks/chain_flows.py`. T026 green.

## Phase 8: release, conditional on the labels of #658

- T028 [RELEASE], moved out of this PR to plan item ZIRAN-181-MEASURE. Pending until the labelled set exists. Follow the protocol in `research.md`:
  frozen, versioned labels and reference revision; matching typed and guard settings; the
  pre-group, pre-cap feed; per-adapter denominators; paired wins and losses; every lost positive
  reviewed by name. A lost positive blocks the release. Until it has run, SC-004 is reported as
  pending and the release notes claim no measured recall.

## Phase 9: polish

- [x] T029 Docs: bindings, ports, the flow view, hand-offs and carriers, the statement that this
  spec prunes little on plain tool-calling frameworks, and the delta classes in
  `docs/migration/chain-tiers.md`.
- [x] T030 `ruff check .`, `ruff format --check .`, `mypy ziran/`, `pytest --cov=ziran` at or above
  85%, on Python 3.11 to 3.13.
- [x] T031 Changelog entry, marked breaking for gate results: the record, guard and edge fields,
  the `flow` evidence, the export blocks, the delta classes and the fixtures named in T020.

## Dependencies

T001 to T011 block everything. Story 1 (T012 to T015) comes before stories 2 and 3. Story 3's
hand-off edges are built in the foundation (T009 to T011), so T007 can test them before the
adapters change. Story 4 needs T014. Story 5 needs T014 and spec 180's benchmark harness. T028
needs #658.
