# Tasks: chain findings in two tiers, with an unknown-tool node

**Input**: `specs/180-two-tier-findings/` (spec.md, plan.md, research.md, data-model.md, contracts/)
**Base**: `origin/develop`. Branch `feat/180-two-tier-findings`. Each test task comes before the
first implementation task it can fail against, and runs red there.

Format: `[ID] [P?] [Story] description`. `[P]` marks a task that touches different files from its
neighbours and can run in parallel. Tasks that edit `chain_analyzer.py` or `chain_evidence.py`
are never parallel with each other.

## Phase 1: setup

- [x] T001 Record the golden outputs of every existing audit and scan fixture on `origin/develop`
  in `tests/unit/test_default_output_golden.py`, parametrised over the fixture list, as a legacy
  projection: exit code; per chain `tools`, `vulnerability_type`, `risk_level`, rule id,
  `chain_fingerprint`, `chain_content_hash`; SARIF rule ids, levels and
  `partialFingerprints`. A second parameter set records the same with `--typed-chains`. It passes
  before any change. New fields are never part of the projection.

## Phase 2: foundation (blocks every story)

- [x] T002 [P] Tests in `tests/unit/test_chain_tiers.py`: the `fact_strength` table of
  `data-model.md` row by row, with the reason for each demotion; two facts with one source and
  different strength; `GUARD_EFFECT` covers every `get_args(GuardKind)`; `guard_reading` per kind
  and obligation (an allow-list restricts egress only, a fixed non-destination argument restricts
  nothing, an unproven scoped deny attenuates, a `hosts: ["*"]` deny is the no-network fact and
  does not remove the tool); the reducer (OR over proofs, AND over required facts, strongest
  witness); a role with no evidence record counts as `unknown`; a node without a summary gets
  `name_evidence`; `RoleEvidence` built with all four fields. Run red.
- [x] T003 [P] Tests for `promote_by` in `tests/unit/test_chain_tiers.py`: one weak fact, two weak
  facts, the action, its availability (read from `SETTLING_ACTIONS`, with `replay_path` false in
  this spec and true when the table says so) and its outcomes per fact kind; settling with a confirming
  fact promotes and with a refuting fact removes. Run red.
- [x] T004 `Tier` and `DangerousChain.tier` in `ziran/domain/entities/capability.py`;
  `ziran/domain/entities/chain_fact.py`; `name_evidence` in `ziran/domain/tool_summary.py`;
  `GuardEffect`, `GUARD_EFFECT` and `guard_reading` in
  `ziran/application/knowledge_graph/guards.py`.
- [x] T005 `ziran/application/knowledge_graph/chain_evidence.py`: `resolve_roles` on every route
  (moved out of `_find_typed_chains`), the fact list, the reducer, `promote_by`, `split_tiers`.
  T002 and T003 green; `tests/unit/test_chain_analyzer.py` and `test_role_typing*.py` unchanged
  and green.

## Phase 3: User Story 1, one tier rule and a default that moves only in named classes (P1)

- [x] T006 [US1] Tests in `tests/unit/test_chain_tiers.py`: scenarios 2, 3, 4 and 6 of story 1;
  the trifecta cover for LT001 and for LT002, each with a restricted first holder and a clean
  later holder, in the given and in a shuffled tool order, with the reported tools, holders and
  guards matching the cover; a delegated finding is not added for an agent that has the plain one;
  `analyze()` returns evidenced chains only and `analyze_tiers()` both. Run red.
- [x] T007 [US1] `ToolChainAnalyzer` in `chain_analyzer.py`: `analyze_tiers()`, the reducer on
  every branch before de-duplication, de-duplication that prefers evidenced then shortest then
  lexicographic, `trifecta_tiers`, the `unrestricted_execution` wording. T006 green;
  `tests/unit/test_trifecta.py` unchanged and green.
- [x] T008 [US1] Steering tests in `tests/unit/application/`: a chain demoted by a guard is not in
  `plan_steering(...).chains` and is not planned, on a first run and for fresh work on a resume;
  stored attempts are kept; the pentest graph tool lists evidenced chains only. Green with T007 (no
  code change is expected in `chain_targeting.py`).

## Phase 4: User Story 2, the unknown-tool finding (P1)

- [x] T009 [P] [US2] Tests in `tests/unit/test_unknown_node.py`: one participant per incomplete
  inventory; id format and the `unresolved` fallback; scope matching by node id, by name and the
  flat scope; the grouped `incomplete_inventory` chain with every required `DangerousChain` field,
  `typed == False`, its evidence keys, caps, counts and `member_digest`; an eleventh sink that
  sorts last changes the digest and not the listed ids; no row for a gap with nothing to pair
  with, for an empty set and for a set whose tools are all denied; a real tool named like a gap
  id; two gaps in one scan; never a trifecta leg or a pattern match; no participant when the graph
  has no inventories. Run red.
- [x] T010 [P] [US2] Integration test `tests/integration/test_inventory_reason_codes.py`: each
  adapter that reports an incomplete inventory sets a code (HTTP, browser, OpenAI Agents, Bedrock,
  AgentCore, the Claude Code audit, traces), mixed probe and list failures follow
  `REASON_PRECEDENCE`, and the inventory dump of a complete inventory is unchanged. Run red.
- [x] T011 [P] [US2] Refresh tests beside the result builder tests in `tests/unit/application/`:
  failure with and without a previous inventory, a no-op refresh, a refresh that lists a tool the
  graph does not hold, recovery to a complete inventory, recovery to a partial one. Run red.
- [x] T012 [P] [US2] Analyzer-level tests in `tests/unit/test_claude_code_inventory.py` (extend)
  and a scan test with `MockAgentAdapter`: an agent with no `tools` key and no MCP snapshot yields
  one possible chain from `agent_analysis`, stable across two runs; a `partial` probe inventory
  yields one possible chain and no evidenced chain with an `unknown:` id. Run red.
- [x] T013 [US2] `ReasonCode`, `REASON_PRECEDENCE`, `ToolInventory.reason_code` and the factory
  keywords in `ziran/domain/entities/tool_inventory.py`.
- [x] T014 [US2] Set `reason_code` at every site of the table in `data-model.md`, Bedrock and
  AgentCore included; `ResultBuilder.refresh_inventory`. T010 and T011 green.
- [x] T015 [US2] Unknown-tool participant and grouping in `chain_analyzer.py`; `agent_analysis`
  sets `graph.tool_inventories`. T009 and T012 green; `tests/unit/test_trifecta.py` unchanged and
  green.

## Phase 5: User Story 3, code-execution tools (P2)

- [x] T016 [US3] Tests in `tests/unit/test_role_typing_code_tools.py`, through
  `ToolChainAnalyzer`: story 3 scenarios 1 to 5, each with and without `--typed-chains`; the
  egress precedence table row by row; `python_repl` and `tool_python_repl` both match the
  catalogue; `query` and `sql` fields do not qualify; a web tool in another agent, behind a proven
  deny, or the subject itself does not promote; a supporting tool with an allow-list gives
  `restricted_support`; a custom exfiltration pattern onto an unscoped code tool is possible.
  `tests/unit/test_recall_gaps.py` gets one added test that the unscoped-shell chain exists at the
  possible tier; its `chain_roles` assertions are unchanged. Run red.
- [x] T017 [US3] `CODE_TOOLS` in `ziran/domain/tool_aliases.py`; the code-tool rules in
  `chain_evidence.resolve_roles`. T016 green; `test_role_typing.py`,
  `test_role_typing_probe_parity.py`, `test_role_typing_verb_rule.py` and `test_recall_gaps.py`
  green without edits to existing assertions.

## Phase 6: User Story 4, the tier in every output (P2)

- [x] T018 [P] [US4] Tests: `tests/unit/test_chain_sarif.py` (level, `properties.tier`,
  fingerprint unchanged, a possible-only LT rule gets `note`, mixed order of results, round-trip of
  the grouped finding's membership); `tests/unit/test_ci_sarif_gate.py` (JSON to SARIF and back
  with both tiers, a missing tier, an invalid tier, a tier in the wrong list, gate equality between
  the JSON and the re-imported SARIF, including a possible-only LT finding; a chain dict in either
  list with the sibling keys `measure`, `replay` and `exploit_prior` loads, keeps them
  byte-identical through load, dump and `split_tiers`, and is still refused for a wrong `tier`);
  `tests/unit/test_gate_tiers.py` (default counts evidenced; `--tier all`; each with and without a
  suppression file and with weak evidence; a suppressed row of the second list; an index never
  leaves its list; a suppressed possible chain backs no path; content hash unchanged for evidenced,
  changed on promotion, on a new member and on a same-count replacement);
  `tests/unit/test_claude_code_baseline.py` (the matrix of `data-model.md`: version 1 with
  `--tier all`, version 2 with the default tier, promotion, demotion, removals, same-count
  replacement, membership above the bound; a version 1 file is byte-identical when rewritten).
  Run red.
- [x] T019 [P] [US4] Sentinel test `tests/unit/test_chain_output_no_leak.py`: a marker planted in
  a description, a schema default and a settings `env` value appears in no new field of any format
  (JSON, text, Markdown, HTML, SARIF, baseline, graph export); fields that exist on `develop` are
  compared with the golden projection instead. Run red.
- [x] T020 [P] [US4] CLI tests: the exit matrix of `contracts/chain-tier-output.md` for `audit`
  (text fails on critical only, JSON also tests high-only and medium grouped findings with
  `--severity`), `scan`, `ci` and `analyze-traces`;
  the audit JSON keeps `rule` and gains `tier`, `vulnerability_type` and `possible_findings`, also
  when there are no rows; the unknown-tool finding is printed under SA007; trace alerts follow the
  selected tier; `--tier` never changes steering, attempts, composition nodes, critical paths or
  `success`. Run red.
- [x] T021 [US4] `CampaignResult.possible_tool_chains` and the validators in
  `ziran/domain/entities/phase.py`; `ResultBuilder.build` split and evidenced-only chain inputs;
  the trace split before phase synthesis.
- [x] T022 [P] [US4] `StaticFinding` fields, `AnalysisReport.possible_findings`,
  `AgentChainAnalysis` and the audit pass-through.
- [x] T023 [P] [US4] `sarif.py`: `_chain_result`, the rule initialiser, `generate_audit_sarif`,
  `campaign_from_sarif`.
- [x] T024 [P] [US4] `chain_content_hash` in `ci.py`; the selected chain list in `gate.py`.
- [x] T025 [P] [US4] `claude_code_baseline.py` version 2, retaining version 1 severity.
- [x] T026 [US4] `--tier` on `audit`, `scan`, `ci` (`main.py`) and `analyze-traces`
  (`analyze_traces.py`); the "Possible chains" block in `reports.py`, `html_report.py` and the
  terminal output. T018, T019 and T020 green.

## Phase 7: golden comparison (after the output split)

- [x] T027 Run T001 in both parameter sets. List every fixture whose legacy projection changed,
  with its delta class, in the pull request. Deltas in the classes of `plan.md` wait for the
  owner's sign-off (owner decision 3); typed-mode deltas must name a code-execution tool; any
  other delta is a bug.

## Phase 8: User Story 5, the benchmark harness (P3)

- [x] T028 [P] [US5] Unit test for `benchmarks/chain_flows.py` on synthetic labels: metrics for
  evidenced, possible and the union with denominators; a zero denominator shows undefined; the
  scoring feed is chain rows before grouping and before any cap; a truncated run is refused; the
  output path passes `git check-ignore`. Run red.
- [x] T029 [US5] `benchmarks/chain_flows.py`. T028 green.

## Phase 9: release, conditional on the labels of #658

- [ ] T030 [RELEASE] Pending until the labelled set exists. Freeze and version the label file, the
  reference revision, the typed and guard settings and the input snapshots; run the harness on the
  pre-group, pre-cap feed; report per tier and per adapter with denominators; keep results and
  per-case names under `ziran_results/chain_flows/` and out of CI logs. Until it has run, the
  release notes say that per-tier accuracy is not measured, and SC-002's benchmark bullet is
  reported as pending.

## Phase 10: polish

- [x] T031 Docs: the tier rule, the unknown-tool finding, `--tier`; `docs/migration/chain-tiers.md`
  with the delta classes, a comparison command and re-baselining steps. The page is the single
  migration page of the release: it has one section per spec from 180 to 186, each listing the
  defaults that spec changes, and this task adds the headings, including "Chain targeting under
  declared guards (spec 184)". A docs test asserts that no second migration page for these specs
  exists.
- [x] T032 `ruff check .`, `ruff format --check .`, `mypy ziran/`, `pytest --cov=ziran` at or above
  85%, on Python 3.11 to 3.13.
- [x] T033 Changelog entry, marked breaking for gate results: new fields, the new list, `--tier`,
  the delta classes and the fixtures named in T027.

## Dependencies

T002 to T005 block everything. Stories 1, 2 and 3 run in that order because they share
`chain_analyzer.py` and `chain_evidence.py`. Story 4 needs T007 and T015. The golden comparison
(T027) needs T026. The harness (T028, T029) needs T021. T030 needs #658.

## Tier guard follow-up

- [x] T034 Reproduce demotion with wildcard and empty hosts, then fix guard and destination readings.
- [x] T035 Reproduce scan fingerprint collisions on promotion and membership change, then fix them.
