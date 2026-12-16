# Tasks: chain search with labels and policy reachability

**Input**: `specs/182-chain-labels/` (spec.md, plan.md, research.md, data-model.md, contracts/)
**Base**: `origin/develop` after specs 180 and 181 have merged. Branch `feat/182-chain-labels`.
Each test task comes before the first implementation task it can fail against, and runs red there.

Format: `[ID] [P?] [Story] description`.

## Phase 1: setup

- [x] T001 Confirm the golden test of spec 180 and the equivalence test of spec 181 pass on the
  base, and that `tests/unit/data/chain_search_oracle.json` (recorded by spec 181's T001 from the
  old search, before it was replaced) is present. It is the regression oracle for T015.

## Phase 2: foundation (blocks every story)

- [x] T002 [P] Tests in `tests/unit/test_flow_labels.py`: `join` is commutative, associative and
  idempotent with `NEUTRAL` as identity, exhaustively over a small universe; public, nobody and
  unknown are distinct; two incomparable reader sets; strength per dimension (a possible reader
  assumption does not weaken evidenced integrity); `flows_to` for anyone, a subset, a superset,
  public data and an unknown audience (None). Run red.
- [x] T003 `Audience`, `FlowLabel`, `LabelSeed`, `Destination`, `join`, `flows_to`, `GuardRef`,
  `Assumption`, `Exposure`, `Trigger` in `ziran/domain/entities/chain_flow.py`; `FlowHop.label`
  and `.guards`; the fact kinds and reasons in `chain_fact.py`. T002 green.
- [x] T004 [P] Tests in `tests/unit/test_flow_policies.py`:
  - the seed table row by row and in order, with operator overrides winning, a tag on a tool with
    no read verb, a tag-only and an MCP-only tool (both dimensions set), and the named fixtures:
    `Read` (workspace readers, a second possible seed), `Read(./.env)` (user only),
    `read_customer`, `read_ticket` and `read_shared_store` (untrusted by the list), a retrieval
    tool of unknown provenance, an open web page;
  - delivery uses: the egress role, a disclosure row's target (`http_request`), an explicit
    operator entry (`crm_update` with `false`), and none of them;
  - the destination table row by row and in order: `external_mark` by id then by name, explicit
    `true` over a reviewed scope and over a fixed recipient, explicit `false` against an absent
    mark, the conflict with a controllable destination port, a guard, a recorded host inside and
    outside an allow-list, several recipients;
  - `start`, `step` and `violates` of each policy, including the `possible` verdicts; the
    invocation relation for a zero-argument high-impact tool and its removal by a whole-tool deny;
    `Bash(ls)` against `Bash(npm test:*)`; the residual payload of `Bash(git push origin:*)`;
    a source is never its own sink;
  - `hop_guard_reading` for every `GuardKind`, static and with recorded arguments: a port deny
    removes one port and leaves a second recipient; a scoped deny and a selector cannot prove; a
    fixed unrelated argument changes nothing; the conflict rules; an exception propagates.
  Run red.
- [x] T005 [P] Story 3 tests in `tests/unit/test_flow_search.py`: scenarios 1 to 7 (web then exec,
  `Read` then exec typed, a bounded untrusted port, a zero-argument high-impact tool ending in an
  `invoke` hop, a fully fixed command and a fixed prefix, a tool with itself, the ticket and
  shared-store sources), each in typed mode and without the flag. Run red.
- [x] T006 [P] Tests in `tests/unit/test_flow_search.py`: a differential test against an
  independent exhaustive enumeration on tiny generated graphs that compares the full endpoint,
  policy and tier sets and replays each witness on the enumerator (paths beyond three hops, a
  diamond with incompatible branches, a guarded short route beside a clean long route, alternate
  origins, repeated nodes, parallel edges, disconnected cycles, cyclic hand-offs, a sink reachable
  only through unknown facts, a tagged state node); the witness is the shortest within the
  strongest tier and equal lengths are stable; dominance prunes and keeps incomparable reader
  sets; shuffled insertion order gives identical output; each limit marks the analysis incomplete,
  keeps proven findings and separates the unknown remainder from the dropped count; a state cap
  hit in the evidenced pass marks later findings `tier_incomplete`; warnings, the status and the
  ledger are reset between two runs. Run red.
- [ ] T007 [P] Tests in `tests/unit/test_flow_metamorphic.py` with seeded `random.Random`, each on
  raw endpoint sets before caps, grouping and de-duplication, changing exactly one relation:
  evidenced-pass findings are a subset of all-pass findings; adding a proven whole-tool deny never
  adds a finding; widening a source's readers never adds a disclosure finding and narrowing them
  never removes one; shrinking a destination's audience, with the readers and the feasible uses
  fixed, never adds one; adding a tool never removes a finding between other endpoints. Not
  claimed, and tested as counter-examples: tightening `{user, tenant}` to `{user}` adds the CRM
  disclosure; adding a binding can turn a free destination into a different audience. Run red.
  Status: Partial: deny, reader narrowing, adding a tool and the CRM counter-example are tested; the destination-shrinking and evidenced-subset relations are not.
- [ ] T008 [P] Performance and identity tests in `tests/unit/test_flow_perf.py` (extend) and
  `tests/unit/test_chain_identity.py`: 50 sources by 50 free senders under one second as the
  median of five in-memory runs with fresh graphs, 2,500 endpoints asserted, no truncation; a
  cyclic topology of 100 tools, including a reachable cyclic tool graph for `_find_chain_cycles`
  under its bounds; the 1,000-tool workload of story 5 under ten seconds; the 500 by 500 star is
  counted and capped without materialising; surviving table, typed, local and delegated findings
  keep CC001, LT001, LT002 and their `vulnerability_type` across JSON, SARIF and trace fixtures.
  Run red.
  Status: Partial: the timing, cyclic, 1,000-tool and star tests are in; rule-id identity across SARIF and trace fixtures rests on the golden test.
- [x] T009 `ziran/application/knowledge_graph/flow_policies.py`; `external_mark` in
  `blast_radius.py`; `hop_guard_reading` in `guards.py`. T004 green.
- [x] T010 `ziran/application/knowledge_graph/flow_search.py`. T006 and T007 green on generated
  views; T005 green.

## Phase 3: User Story 1, destinations decide exfiltration (P1)

- [x] T011 [P] [US1] Tests in `tests/unit/test_flow_search.py` and an audit CLI test: story 1,
  scenarios 1 to 6, each with the pattern table alone and with `--typed-chains`, with the expected
  result stated per mode (scenario 6 exists only typed). Run red.
- [x] T012 [P] [US1] Tests in `tests/unit/test_chain_patterns.py` (extend): the computed policy and
  default outcome of every shipped row equal `tests/unit/data/pattern_policy_review.yaml`; rows
  with a public web source, a secret alias, a target with no egress role by name, and a code-tool
  target are each covered; the policy is judged on matched ids, not keywords; longest-match
  precedence is unchanged and the info dict carries `"policy"`; a transport-only row and a policy
  finding on one pair; a typed finding of the other policy is not hidden; a custom row without a
  policy is transport-only with one warning per file. Run red.
- [x] T013 [P] [US1] Cycle tests in `tests/unit/test_chain_analyzer.py` (extend, existing
  assertions untouched): enumeration stops at its bounds and marks the analysis incomplete; a
  cycle whose pattern edge the policy search judged safe is not reported; a warning for a
  component larger than the length bound. Run red.
- [x] T014 [US1] `ChainPattern.policy` in `chain_patterns.py`; classify the rows of
  `chain_patterns.yaml`; write and review `pattern_policy_review.yaml`. T012 green.
- [x] T015 [US1] `ToolChainAnalyzer` calls the search for typed and indirect chains in scopes with
  a context, filters policy-classed pattern chains, applies the skip per pair and policy, bounds
  `_candidate_pairs` and `_find_chain_cycles`. First with every seed forced to violate and every
  delivery use forced to `anyone`: on the oracle's tool sets the typed pairs equal
  `chain_search_oracle.json`. Then the seed and destination tables are switched on. T008, T011 and
  T013 green; `test_trifecta.py` and the role assertions of `test_role_typing*.py` unchanged and
  green. The analyzer pair expectations of `test_role_typing_probe_parity.py` are compared with
  the reviewed delta list of T025 and updated only for rows in a named class.

## Phase 4: User Story 2, operator configuration (P1)

- [x] T016 [P] [US2] Tests: the LangChain fixture of story 2, scenarios 1 to 3 and 6
  (`tests/integration/`, typed and untyped), including that `crm_update` is a candidate before the
  reader check and that the ledger explains why it is not reported; `load_operator_config`
  (`tests/unit/`): the working directory inside a scanned plugin, a resolved symlink into one, an
  invalid file (warning, defaults, incomplete status, and `ziran ci` not passing), an explicitly
  allowed external configuration, one load per command, and no read before the boundary check on
  the audit, baseline, scan and trace paths. Run red.
- [ ] T017 [P] [US2] Parity test in `tests/integration/`: one set of normalised facts (tool names,
  schemas, guards, operator entries) expressed as a Claude Code agent file, as a
  `MockAgentAdapter` scan and as a trace session gives the same flows and the same evidence shape
  through audit, scan and trace analysis. (The audit cannot load a LangChain runtime fixture, so
  the three inputs are written to be equivalent.) Run red.
  Status: Not done: the audit, scan and trace parity test.
- [x] T018 [US2] `load_operator_config` in `guard_config.py`; thread the snapshot into `ziran scan`,
  `ziran audit` (`main.py`, `claude_code_audit.py`), the baseline (`claude_code_baseline.py`) and
  the trace CLI and service (`analyze_traces.py`, `analyzer_service.py`). T016 and T017 green.

## Phase 5: User Story 4, guards per hop, witness, trigger, assumptions (P2)

- [ ] T019 [P] [US4] Tests: a `human_approval` guard that names the target node is listed on the
  hand-off hop and the tier stays; a proven deny on the target node or on `via_tool` removes the
  flow; `output_review` removes nothing; `trigger` with an exposure, with none and complete
  coverage, with none and an incomplete inventory, and with an untrusted source on an exclusive
  branch (not listed); the ledger for the `git push origin` fixture carries the agent file and the
  line of the `tools` entry, is deduplicated across passes and policies and counts unique uses;
  `evidence.assumptions` holds ids that exist in `chain_assumptions`; the evidence keys per finding
  kind follow the table of `data-model.md`; each exposure carries the `node` and `owner` of a tool
  that is not on the witness path; `evidence.source` tells a `pii` tag from a `financial` one
  although both give the same readers, gives null for an untagged source, names the row of each
  dimension, and never holds `DataTag.owner` or `records`. Run red.
  Status: Partial: hop guards, trigger, ledger provenance and evidence.source are tested; the per-kind key table is not checked as a whole.
- [ ] T020 [P] [US4] Tests in `tests/unit/test_trace_flow.py` (extend): a recorded host inside an
  allow-list gives a possible flow; a recorded host outside it gives an evidenced one; a recorded
  call a deny matches gives none; two occurrences of one tool form a path only in increasing
  order. Run red.
  Status: Not done: trace sessions do not pass recorded hosts to the destination table yet.
- [ ] T021 [P] [US4] Leak test `tests/unit/test_chain_output_no_leak.py` (extend), before any
  serialisation code: sentinels planted in a description, a schema default, an argument value, a
  destination host, a field name, a tool id and a rule text, plus markup in a name; no new field
  of any format (JSON, text, Markdown, HTML, SARIF, baseline, graph export) holds a sentinel
  value; a host appears only as `host#<i>`; fields that exist on `develop` are compared with the
  legacy projection, not forbidden; names with markup are escaped. Run red.
  Status: Partial: JSON evidence and the ledger are checked; text, Markdown, HTML and the graph export are not.
- [x] T022 [US4] Evidence keys and `flow_version = 2` in `chain_evidence.py`; the ledger on the
  graph, `CampaignResult` (`phase.py`, `result_builder.py`) and `AnalysisReport` (`analyzer.py`);
  trace sessions through the search. T019 and T020 green.
- [ ] T023 [US4] Reports: the path with labels and the assumptions block in `reports.py`,
  `html_report.py` and the terminal output; the witness in SARIF `properties` (`sarif.py`); this
  spec's incomplete reasons in the outputs spec 181 defined. T021 green.
  Status: Partial: the ledger block in the text audit and SARIF properties are in; the labelled path in reports.py and html_report.py is not.

## Phase 6: User Story 5, limits in the outputs (P3)

- [ ] T024 [US5] Tests then code: an analysis made incomplete by each of this spec's limits, with
  and without findings, fails `ziran ci` under `chain_analysis_incomplete`, is shown in audit, scan
  and SARIF output, survives a SARIF re-import and is recorded in a version 2 baseline;
  `tier_incomplete` reaches every format. The tests are written and red before the code.
  Status: Partial: operator_config_invalid fails the audit; the new limit reasons reuse spec 181's incomplete plumbing without a SARIF re-import test.

## Phase 7: golden comparison

- [x] T025 Run the golden test of spec 180 in both modes. Sort every changed finding into a delta
  class of `plan.md` (removed, demoted, added) and list the classes with their fixtures in the
  migration page and the changelog. A change outside those classes is a bug.

## Phase 8: benchmark

- [ ] T026 [P] Unit test for this spec's benchmark line on synthetic labels: removed, demoted and
  added counts; evidenced flows per label row; a legacy pair mapped to a policy through the
  pattern classification; a truncated run refused. Run red.
  Status: Not done.
- [ ] T027 Extend `benchmarks/chain_flows.py`; output under `ziran_results/chain_flows/`. T026
  green.
  Status: Not done.
- [ ] T028 [RELEASE] Pending until the labels of #658 exist and label data and destinations as
  well as roles. Run the comparison by the protocol in
  `specs/181-handoff-edges/research.md` with this spec's line; review every lost positive by
  name; a lost positive blocks the release. Until it has run, the release notes claim no measured
  precision or recall for the label rules.

## Phase 9: polish

- [x] T029 Docs: labels, destinations, the two policies, how to tag data and mark tools external,
  the assumptions block, what a static label does not guarantee; `docs/migration/chain-tiers.md`.
- [ ] T030 `ruff check .`, `ruff format --check .`, `mypy ziran/`, `pytest --cov=ziran` at or above
  85%, on Python 3.11 to 3.13.
  Status: Partial: ruff, format, mypy and the strict docs build pass on Python 3.14; coverage and 3.11 to 3.13 unmeasured.

## Not in this spec

- `flow_search.search(view, without=...)`, the re-query under a hypothetical removal, and its
  diamond test belong to #665. The search takes the view as an argument, which is all this spec
  provides for it.
- The assumption sensitivity check (remove one assumption, search again, count newly exposed
  endpoints) is a follow-up in `research.md`.

## Dependencies

T002 to T010 block everything. Story 1 (T011 to T015) comes first because it switches the analyzer
to the search. Stories 2 and 4 can then run in parallel. T024 needs T015 and T022. T025 needs
T023. T028 needs #658.
