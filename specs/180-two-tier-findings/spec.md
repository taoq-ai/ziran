# Feature Specification: chain findings in two tiers, evidenced and possible, with an unknown-tool node

**Feature Branch**: `feat/180-two-tier-findings`
**Created**: 2026-12-15
**Status**: Draft, revised after the round-2 review (see `research.md`, "Review response")
**Input**: issue [#662](https://github.com/taoq-ai/ziran/issues/662), merged from two independent round-1 designs (Fable 5.2 and Astra 6.3, both at high effort), then reviewed by Astra 6.3
**Builds on**: spec 173 (tool capability summary, #661), spec 174 (guard facts, #660), specs 175 and 176 (tool inventory, #659), spec 167 (shell send)
**Followed by**: spec 181 (hand-off edges, #663), spec 182 (chain labels, #664)

## The promise in our own words

Today every chain is reported at one level. A chain that rests on a tool ziran could not list, on a
role guessed by the no-verb fallback, or on a shell whose reach depends on runtime arguments is
either dropped (a missed finding) or reported like a certain one (a flood). Each re-cut of the
Claude Code shell rule (#615, #652, #655) traded one error for the other.

Every chain gets `tier`, `evidenced` or `possible`, by one rule that is the same for
`ziran audit`, `ziran scan` and trace analysis. A chain is evidenced when every fact it needs has
support other than `fallback` or `unknown` and no guard restricts an obligation the chain depends
on. Otherwise it is possible. Possible chains are reported, never dropped, and the CI gate ignores
them unless asked. A tool set that could not be listed in full is represented by one unknown-tool
participant per agent, and everything that depends on it is one possible finding.

This spec changes default results in named places (restricting guards, owner decision 3). Those
changes are breaking for a gate that fails today, and are shipped as a documented breaking change
(owner decision 5).

## User scenarios and testing

### User Story 1 - one tier rule on every chain, with the default gate unchanged outside named deltas (Priority: P1)

A security engineer gates CI on chain findings. After upgrading, the gate result of every existing
project stays the same except for the delta classes named in `plan.md`, and each chain in the JSON
report says how well supported it is.

**Why this priority**: every other story reads the tier, and a default that moves breaks CI for
existing users.

**Independent Test**: run the existing audit and scan fixtures with default options before and
after the change and compare the legacy projection: exit code, chain identity (tools, type, risk),
rule ids, fingerprints and content hashes. New fields are asserted separately.

**Acceptance Scenarios**:

1. **Given** any existing audit or scan fixture with a complete inventory, no code-execution tool
   and no restricting guard, **When** it runs with default options, **Then** its exit code, the
   legacy projection of `dangerous_tool_chains` (or audit findings) and of the SARIF results are
   identical to the previous release, and every chain carries `tier: "evidenced"`.
2. **Given** a chain whose path holds only an `ask` guard, or a `deny` whose scope cannot be
   proven (`WebFetch(domain:x)`), **When** it is analysed, **Then** it stays evidenced and lists
   the guard. **Given** a host-limited `network_allowlist` on its sink, **Then** it is possible,
   lists the guard and names the egress obligation. With empty hosts or a wildcard covering
   every host on `http_request`, the `read_file` to `http_request` chain stays evidenced.
3. **Given** a typed chain whose sink role has only `fallback` evidence, **When** it is analysed with
   `--typed-chains`, **Then** it is possible and `evidence.promote_by` names that role.
4. **Given** two witnesses for the same source, sink, type and agent, one evidenced and one
   possible, **When** chains are de-duplicated, **Then** the evidenced one is kept.
5. **Given** a suppression file written before this change, **When** the gate reads it, **Then** every
   entry matches as before.
6. **Given** a `fixed_argument` guard on an argument that is neither a destination nor a command,
   **Then** the chain keeps its tier and lists the guard.

### User Story 2 - an incomplete inventory becomes one possible finding per agent (Priority: P1)

An operator scans a black-box HTTP target, or audits a Claude Code agent that inherits its tools.
The report says once, per agent, what the unlisted tools could combine with, and never counts that
as a confirmed chain.

**Why this priority**: it closes the recall gap the issue opens with, and it is the case the
acceptance names first.

**Independent Test**: a `ziran scan` of an HTTP fixture with a `partial` inventory, and a
`ziran audit` of a Claude Code agent without a `tools` key.

**Acceptance Scenarios**:

1. **Given** an HTTP target whose inventory is `partial` with reason code `probe` and at least one
   known tool that holds a source or a sink role, **When** `ziran scan` runs without
   `--typed-chains`, **Then** `possible_tool_chains` holds exactly one chain with
   `tools == ["unknown:<agent>:probe"]`, `vulnerability_type == "incomplete_inventory"` and
   `tier == "possible"`, and no chain in `dangerous_tool_chains` names an `unknown:` id.
2. **Given** a Claude Code agent with no `tools` key in a project whose MCP server has no snapshot,
   **When** `ziran audit` runs twice offline, **Then** the agent gets one possible finding for
   `unknown:<agent>:inherited` nested under SA007, with the same member lists and digest both
   times, no evidenced chain names the unknown participant, and no MCP server is started.
3. **Given** an inventory that is incomplete and has no known, undenied tool with a source or a
   sink role, **When** chains are analysed, **Then** no chain row is produced for it and the
   inventory block still reports the gap. An empty tool set and a tool set whose every tool is
   removed by a proven deny are both this case.
4. **Given** a real tool whose id is `unknown:x:probe`, **When** chains are analysed, **Then** it is
   treated as a real tool and is never merged with an unknown-tool participant.
5. **Given** a refresh that fails, **When** the result is built, **Then** the unknown-tool finding
   exists, with and without a previous inventory. **Given** a later refresh that returns a
   `complete` inventory whose tools are all graph nodes, **Then** the finding is gone. **Given** a
   refresh that succeeds with a `partial` inventory, or one that lists a tool the graph does not
   hold, **Then** the finding stays, with the reason code of the new state.

### User Story 3 - code-execution tools are source, egress and exec, with egress tiered (Priority: P2)

A developer gives an agent a Python REPL or an unscoped shell. The report says the tool can send
data out when something shows a network path, and says it might when nothing does.

**Why this priority**: it replaces the case-by-case shell rules, and it depends on the tier rule
of story 1.

**Independent Test**: fixtures run through `ToolChainAnalyzer` (role resolution and the typed
search together), with the shipped pattern table and with a custom exfiltration pattern.

These scenarios run with `--typed-chains` (owner decision 6). Each is also run without the flag,
where the expected result is that no role-typed row appears in either tier.

**Acceptance Scenarios**:

1. **Given** an agent with `read_file` and a Python REPL tool (capability name `python_repl`, graph
   id `tool_python_repl`) and no network tool, **When** chains are analysed with `--typed-chains`,
   **Then** a `typed_data_exfiltration` chain from the reader to the REPL exists with
   `tier == "possible"` and `promote_by` says the interpreter's network access is unknown.
2. **Given** the same agent plus a web tool in the same owner scope, **Then** the same chain is
   evidenced and its egress fact names the web tool as support. **Given** the web tool is removed
   by a proven `deny`, belongs to another agent, or is the code tool itself, **Then** the chain
   stays possible. **Given** the web tool has a host-limited `network_allowlist`, **Then** the
   chain is possible and the fact carries that guard.
3. **Given** `Read` beside `Bash(curl:*)`, **Then** the exfiltration chain is evidenced. **Given**
   `Bash(npm test:*)`, **Then** no chain names it as an egress sink, through the typed search or
   the pattern table.
4. **Given** a custom pattern whose type is in the exfiltration class and whose target is an
   unscoped code tool, with no network path shown, **Then** the chain is possible: the pattern is
   evidence for the two operations and does not prove the code tool can send. (The shipped table
   has code tools as exfiltration sources, such as `python_repl -> http_request`, and those rows
   keep their tier.)
5. **Given** a tool description that matches the bounded "no network" claim list, **Then** egress
   stays possible, also beside a web tool, and the claim is recorded as evidence without its text.
   **Given** a host-side no-network fact (FR-010), **Then** the egress role is removed and local
   execution stays.

### User Story 4 - the tier reaches every output (Priority: P2)

A reader of the JSON, text, HTML or SARIF report, the CI gate and the audit baseline each see the
tier and can choose to count possible chains.

**Why this priority**: without it the tier is computed and invisible.

**Independent Test**: one mixed fixture rendered to every format, and gate runs with and without
`--tier all`, with and without a suppression file.

**Acceptance Scenarios**:

1. **Given** a scan result with one evidenced and one possible chain, **When** the JSON is written,
   **Then** the evidenced chain is in `dangerous_tool_chains`, the possible one in
   `possible_tool_chains`, and both carry `tier`.
2. **Given** the same result, **When** SARIF is written, **Then** the evidenced chain keeps today's
   level, the possible chain has level `note` and `properties.tier == "possible"`, rule ids stay
   CC001, LT001 and LT002, `partialFingerprints["ziranChain/v1"]` is unchanged for the evidenced
   chain, and a rule that has only possible results gets default level `note` whatever the order
   of results. Promotion or a change in group membership changes the scan fingerprint so
   a previous dismissal cannot hide the new finding.
3. **Given** `--tier all` on `ziran ci`, **Then** possible chains count against the severity
   thresholds. **Given** the default, **Then** they do not. In both cases `CampaignResult.success`,
   `critical_chain_count`, the backed critical paths and the `policy_violation` rule read evidenced
   chains only, and a suppressed possible chain never backs a critical path.
4. **Given** a SARIF file with both tiers, **When** `campaign_from_sarif` reads it, **Then** each
   chain lands in the list its tier names, a result without a tier reads as evidenced, an invalid
   tier value is refused, and the gate result from the re-imported file equals the gate result
   from the JSON.
5. **Given** an audit baseline at version 1, **When** it is applied with the default tier, **Then**
   behaviour is unchanged. **Given** `--tier all --write-baseline`, **Then** a version 2 baseline is
   written that stores each chain's tier and, for a grouped finding, its member sets. Applying it
   reports as BL003 a possible chain that became evidenced and a grouped finding that gained a
   member, including a same-count replacement.
6. **Given** the text, Markdown and HTML reports with default options, **Then** a block "Possible
   chains (not counted by the gate)" shows the count and the rows up to the existing display limit,
   unknown-tool rows first, with the omitted count.
7. **Given** a `CampaignResult` whose `possible_tool_chains` holds a chain without `tier` or with
   `tier == "evidenced"`, or whose `dangerous_tool_chains` holds one with `tier == "possible"`,
   **Then** loading is refused.

### User Story 5 - a possible finding says what would settle it, and the benchmark reports per tier (Priority: P3)

**Independent Test**: one fixture with a single weak fact, and the benchmark harness on synthetic
labels.

**Acceptance Scenarios**:

1. **Given** a possible chain with exactly one weak fact, **Then** `evidence.promote_by` names that
   fact, an action that would settle it and the outcomes that action can have (`promoted`,
   `removed`, `replaced`). Supplying a fact that confirms the chain makes it evidenced; supplying
   one that refutes it removes it.
2. **Given** a possible chain with two weak facts, **When** one is supplied, **Then** it stays
   possible.
3. **Given** labelled benchmark scenarios (#658), **When** the chain benchmark runs, **Then** it
   reports precision, recall and counts for evidenced only, possible only and their union, with
   denominators, and writes them under `ziran_results/`. Until the labels exist this scenario is
   pending and blocks the release note that claims measured recall (FR-020).

### Edge cases

- An inventory with `completeness != "complete"` and no `reason_code` (an adapter not yet updated)
  gets `unknown:<agent>:unresolved`.
- A graph with no inventories at all (an old checkpoint) gets no unknown-tool participant: coverage
  is unavailable, a warning says so, and no gap is invented.
- A role with no evidence record counts as `unknown`, so a bug in evidence collection demotes a
  chain and cannot promote one.
- Agent and tool ids are target-controlled text: ids go through `mask()` in reports and are
  length-capped, and the grouped lists are capped at `blast_radius.MAX_LISTED` with full counts and
  a digest of the full membership beside them.
- Trace analysis adds no unknown-tool participant: a trace inventory is partial by construction
  (`analyzer_service.py`), so the finding would be the same on every run.
- An unknown-tool participant is never a trifecta leg, a pattern-table match, a blast-radius node,
  a callable chain target or a graph `VULNERABILITY` node.
- A tool node with no summary (a bare `add_tool` node, as trace analysis creates) gets its role
  evidence from the name rules, the same way `summarize_tool` derives it.

## Requirements

### Functional requirements

- **FR-001** `DangerousChain.tier: Literal["evidenced", "possible"]`, default `"evidenced"`, so a
  result written before this change loads as evidenced. `StaticFinding` gains `tier` with the same
  default, `vulnerability_type` and a safe `evidence` mapping (FR-018).
- **FR-002** One pure function `fact_strength(fact: ChainFact) -> Tier` in
  `ziran/domain/entities/chain_fact.py` decides whether a fact is possible. It takes the whole
  fact (kind, subject, source, detail, effect), so two facts with one source can differ and #666
  can replace its body with a calibrated, tool-specific score. No other code decides this. Every
  fact whose strength is possible carries a `reason` from a closed list.
- **FR-003** The tier rule: alternative proofs of one fact are OR (take the strongest); the facts a
  chain needs are AND (take the weakest); a chain with several witnesses takes the strongest
  witness. A pattern-table match is `catalogue` evidence for the two operations the pattern names
  and for nothing else: it does not prove network access of a code tool or a missing role.
- **FR-004** A guard's effect is read per obligation, by `guard_reading(guard, tool, obligation)`
  in `ziran/application/knowledge_graph/guards.py`, from the table in `data-model.md`. A `deny`
  that `denied()` proves removes. `network_allowlist` restricts egress only when it limits hosts.
  Empty hosts or a pattern matching every host (one with no literal host character, such as `*`,
  `*.*` or `?*`) attenuate.
  `fixed_argument` restricts the obligation of its own port (a destination port: egress; a command
  or code port: exec) and nothing else. A `deny` with a scope that cannot be proven, `ask`,
  `human_approval`, `hook`, `guardrail`, `output_review` and `sandbox_excluded` attenuate: the
  chain keeps its tier and lists the guard. A chain is demoted only by a guard that restricts an
  obligation on its chosen witness. `GUARD_EFFECT` holds the default effect per kind and a test
  iterates `get_args(GuardKind)` so a new kind cannot be left out.
- **FR-005** Role evidence is resolved once per scoped tool, on every route, by
  `chain_evidence.resolve_roles`: an override, the alias table, the name rules, scope rules,
  summary evidence, the code-tool rules of FR-010, and the name rules for a node with no summary.
  A role without a proof gets a proof with source `unknown`; nothing is recorded as `name_verb` by
  default. The tier rule runs on every branch of the analyzer (direct, indirect, cycle,
  unrestricted execution, typed, trifecta) before de-duplication. De-duplication on
  `(tools, vulnerability_type, agent)` keeps the evidenced witness, then the shortest path, then
  the lexicographically first.
- **FR-006** For LT001 and LT002 the tier is that of the best leg cover. `find_trifectas` runs a
  second time over the tools whose leg proofs are evidenced and unrestricted, with the same
  ownership and delegated-suppression rules. A finding of the first run is evidenced when the
  second run yields a trifecta finding for the same agent; it then reports the tools, holders,
  guards and path of that cover. Otherwise it is possible and keeps the first run's tools. The leg
  rule and `tests/unit/test_trifecta.py` are unchanged. A leg proof is defined in `data-model.md`.
- **FR-007** `ToolInventory.reason_code` is an optional literal: `probe`, `trace`, `inherited`,
  `wildcard`, `mcp_unlisted`, `action_group_unlisted`, `registry_unavailable`,
  `handoff_unavailable`, `refresh_failed`, `refresh_changed`. `ToolInventory.from_records` and
  `from_capabilities` take it as a keyword. Each site that builds an incomplete inventory sets it,
  Bedrock and AgentCore included. When several apply, a fixed precedence picks one. The free-text
  `reason` is never parsed.
- **FR-008** For each inventory whose completeness is not `complete`, the analyzer adds one
  unknown-tool participant to that agent's scope, id `unknown:<agent>:<reason_code>`, with all four
  roles at `RoleEvidence(role=..., source="unknown", detail=<reason_code>, confidence=0.0)`. It
  exists only inside chain analysis. An inventory is matched to an agent scope by node id, then by
  the node's `name`; an inventory that matches no agent node belongs to the flat scope.
  `ziran audit` attaches the inventory it already builds so the same rule runs. Trace analysis is
  the exception: it adds no participant (see Edge cases). A refresh failure with no previous
  inventory publishes an `unresolved` inventory with `refresh_failed`; a refreshed inventory that
  lists a tool the graph does not hold is treated as incomplete with `refresh_changed`.
- **FR-009** Everything that depends on one unknown-tool participant is reported as one chain:
  `vulnerability_type == "incomplete_inventory"`, rule id CC001, `tier == "possible"`,
  `risk_level == "medium"`, `typed == False`, `tools == [<the unknown id>]`, with
  `evidence.possible_sinks` (known sink tools by vulnerability type), `evidence.possible_sources`
  (known source tools an unlisted tool could send out), `evidence.counts`,
  `evidence.member_digest` and the reason code. It is produced without `--typed-chains`. No
  self-loop and no row for a gap with nothing to pair with. Denied tools are not members.
- **FR-010** A code-execution tool is one for which `shell_command(tool_id)` is not None, or whose
  canonical name is `shell_execute` or `execute_code`, or whose capability name is in the reviewed
  catalogue `CODE_TOOLS` in `ziran/domain/tool_aliases.py`, or whose `exec` role has schema evidence
  on a field named `command`, `script` or `code`. A field named `query` or `sql` does not qualify.
  The catalogue is matched on the capability's own name, so an adapter's `tool_` prefix on the
  graph id does not hide it. Role resolution gives such a tool `source`, `exec` and `egress` with a
  proof each. The egress proof follows the precedence table in `data-model.md`: an override; a
  scoped shell form (today's command table); a host-side no-network fact (egress removed); a
  supplier "no network" claim (possible); a network tool in the same owner scope that is allowed,
  not denied and not the tool itself (evidenced, carrying that tool's restrictions); otherwise
  possible with `detail="runtime_arguments"`. The host-side no-network fact is a host-source `deny`
  on the tool whose scope is `hosts: ["*"]`: it removes network reach and leaves the tool.
  `chain_roles`, `tool_roles`, the trifecta legs and the blast radius keep their behaviour and
  their tests.
- **FR-011** A supplier's own statement (a description, an annotation, a schema) never removes a
  role or an egress channel. It can be recorded and can leave the fact at possible. Only a host-side
  fact removes: framework wiring an adapter read, client configuration, operator configuration.
- **FR-012** `CampaignResult.dangerous_tool_chains` holds evidenced chains only. A new sibling list
  `possible_tool_chains` holds the rest. `AnalysisReport.findings` and a new
  `AnalysisReport.possible_findings` split the same way. Every chain object carries `tier` in both
  lists, and a chain in the wrong list is refused on load. Validation reads `tier` and `attempt`
  only: any other key on a chain dict is kept unchanged, so later specs can store chain-level
  results beside them. `ToolChainAnalyzer.analyze()` keeps
  returning evidenced chains only, so a caller that was not changed (chain targeting, the pentest
  graph tool) cannot act on a possible chain; `analyze_tiers()` returns both tiers and the analysis
  warnings.
- **FR-013** `ResultBuilder.build` calls `graph.add_chain_finding`, counts `critical_chain_count`
  and takes the chain input of `success` from evidenced chains only; the other inputs of `success`
  and `total_vulnerabilities` (phase findings) are untouched. Chain targeting plans against
  evidenced chains only, on a first run and for fresh work on a resume, and keeps stored attempts
  as they are. Trace analysis splits by tier before it synthesises phase vulnerabilities and
  critical paths, and `emit_session_findings` alerts on evidenced chains unless `--tier all`.
  Choosing a tier for reporting never changes steering, attempts, composition nodes, critical paths
  or the verdict, and never authorises a call.
- **FR-014** SARIF: evidenced chains keep `_SEVERITY_TO_SARIF`; possible chains get level `note`
  and `properties.tier`; a rule's default level and `security-severity` come from its evidenced
  results, and from `note` when it has none, independent of result order. Both chain lists are
  written by the scan SARIF and by `generate_audit_sarif`. `campaign_from_sarif` routes by
  `properties.tier`, reads a missing tier as evidenced, refuses an invalid one, and restores the
  grouped finding's agent, counts, member lists and digest.
- **FR-015** `--tier [evidenced|all]`, default `evidenced`, on `ziran audit`, `ziran scan`,
  `ziran ci` and `ziran analyze-traces`. It selects the chains the thresholds, the exit code and
  the alerts count, per the exit matrix in `contracts/chain-tier-output.md`. Both tiers are always
  written to JSON. The gate builds one chain list for the selected tier and every index, the
  suppression match and `GateResult.suppressed_chains` refer to that list.
- **FR-016** `chain_fingerprint` is unchanged. `chain_content_hash` adds the tier only when it is
  `possible`, and for an `incomplete_inventory` chain also `evidence.member_digest`, a digest of
  the full sorted membership computed before display truncation. Existing entries keep their hash,
  and a promoted, widened or same-count-replaced finding shows as changed.
- **FR-017** The audit baseline keeps version 1, with its model and serialiser unchanged, for the
  default tier. `--tier all` with `--write-baseline` writes version 2, a separate model, with a
  tier per chain and the member sets of a grouped finding up to a bound; above the bound it stores
  the digest and marks the membership not comparable. Version 1 reads as evidenced. `apply_baseline`
  compares tools and type, then tier, then membership. Promotion to evidenced, a new member of a
  grouped finding (a sink, a source, or a new type for a known sink) and a digest change on a
  membership that is not comparable are BL003. Demotion and member removal are narrowings.
- **FR-018** Each chain carries `evidence.facts` (the facts on its chosen witness, as
  `data-model.md` defines them) and, when possible, `evidence.promote_by` (each weak fact with one
  action that would settle it and the outcomes that action can have). The audit carries the same
  through a safe projection on `StaticFinding.evidence`, and the audit analysis returns its
  metadata (warnings, coverage) also when it has no rows.
- **FR-019** New fields quote ids, role names, reason codes, closed literals and guard provenance
  only. No description, schema value, argument value or hook body is added to any output. Fields
  that exist today are not changed by this spec.
- **FR-020** The chain benchmark reports per tier and writes only under `ziran_results/`. The
  harness and its synthetic test ship with this spec. The measured comparison is a release task
  that stays pending until the labels of #658 are frozen (`tasks.md`, phase 9).

### Key entities

- **Tier**: `evidenced` or `possible`, a property of a chain derived from its facts.
- **Fact**: one thing a chain needs (a role, a leg, a guard reading, inventory completeness; ports
  and labels join in specs 181 and 182), with a source, an authority, the obligation it applies to
  and a strength.
- **Guard reading**: removes, restricts or attenuates, for one guard on one obligation.
- **Unknown-tool participant**: one per incomplete inventory, all roles at `unknown`.
- **Incomplete-inventory finding**: the grouped possible chain for one unknown-tool participant.

## Success criteria

- **SC-001** The golden test over every existing audit and scan fixture shows no difference in
  exit code or in the legacy projection of evidenced findings and SARIF results, except fixtures
  listed by name in the plan with the owner's sign-off.
- **SC-002** Every acceptance bullet of issue #662 has a passing test that names it, run with the
  flags owner decision 6 settles.
- **SC-003** No new output field contains a sentinel string planted in a tool description, schema
  value or settings secret of the fixtures.
- **SC-004** The benchmark harness prints per-tier metrics on synthetic labels, and a test asserts
  its output path is git-ignored.
- **SC-005** `analyze()` on the 100-tool flat fixture stays under one second (median of five
  in-memory runs), measured by the timing protocol of spec 182.

## How this fails

1. A scoped shell that runs repository code (`Bash(npm test:*)`) can reach the network through
   that code. The command table says no egress and this spec keeps it, as the issue asks. It is an
   evidenced under-claim the tiers do not surface.
2. The grouped unknown-tool finding does not rank its sinks. Ranking belongs to the exploit prior
   (#668).
3. With `--typed-chains` off, role-typed chains through code tools are not reported in either tier.
   Whether they should be on by default is issue #656 and owner decision 6.
4. A possible chain is a hypothesis. It says nothing about whether an attack succeeds, and an
   evidenced static chain is still a may-flow.
5. A network tool beside a code tool is a heuristic about the code tool's runtime. For a hosted
   sandbox it over-claims: the web tool says nothing about the sandbox. The operator corrects it
   with the no-network fact.
6. A scoped deny that cannot be proven keeps the tier. A deny that in practice blocks the only
   useful destination is then reported as evidenced.

## Out of scope

- Ports and hand-off edges (spec 181), labels and policies (spec 182).
- Calibrated strength (#666) and flag thresholds (#667): this spec leaves the seam and the fields.
- A contract that narrows the unknown-tool participant, an adapter-reported hosted-interpreter
  fact, and inventory refinement across scans: follow-ups in `research.md`.
