# Feature Specification: chain search with integrity and confidentiality labels and policy reachability

**Feature Branch**: `feat/182-chain-labels`
**Created**: 2026-12-15
**Status**: Draft, revised after the round-2 review (see `research.md`, "Review response")
**Input**: issue [#664](https://github.com/taoq-ai/ziran/issues/664), merged from two independent round-1 designs (Fable 5.2 and Astra 6.3, both at high effort), then reviewed by Astra 6.3
**Builds on**: spec 181 (ports and the flow view, #663), spec 180 (tiers, #662), spec 174 (guard facts, #660), spec 091 (blast radius configuration), spec 088 (trifecta legs)
**Followed by**: #665 (remediation), #666 (calibrated roles), #667 (flag threshold), specs 183 to 186

## The promise in our own words

The typed search pairs a source role with a sink role. It does not know what the data is or where
the sink sends it, so writing a customer record back to the same CRM, pushing a repository to its
own remote and sending a file to a URL the model chose are the same finding. Guards are listed on
a chain and cannot stop a flow part way.

Every out-port gets a label with two parts: integrity (`trusted` or `untrusted`) and
confidentiality (the set of principals who may read the data, or public). Every delivery use gets
a destination: the audience it can deliver to. Two policies are searched over the flow view of
spec 181. Disclosure: private data reaches a delivery use whose destination lies outside the
data's readers. Integrity: untrusted text reaches a context that can invoke a code-execution or
high-impact tool. Guards act at the hop they sit on. The lethal trifecta stays as it is.

This is the spec that removes findings on purpose. A flow whose destination is inside the data's
readers is no longer reported, and each such removal is listed with the assumption it rests on.
That is a breaking change to default results (owner decision 5 in
`specs/180-two-tier-findings/research.md`). The label vocabulary comes from FIDES and CaMeL, which
are run-time defences. A static label is an approximation and gives no enforcement guarantee.

Role-typed findings stay behind `--typed-chains` (owner decision 6). Each scenario below says
which mode it holds in; where it says "typed", the flag is required, and the same fixture run
without the flag is tested too.

## User scenarios and testing

### User Story 1 - a send to the data's own readers is not exfiltration (Priority: P1)

A developer's coding agent can read the workspace and push to its own remote. The report stops
calling that exfiltration, and still reports a read followed by a send to a URL the model chooses.

**Why this priority**: it is the first acceptance bullet and the main false-positive class the
issue names.

**Independent Test**: three Claude Code fixtures run through `ziran audit`.

**Acceptance Scenarios**:

1. **Given** `Read` and `Bash(git push origin:*)`, **When** chains are analysed, with the pattern
   table alone and with `--typed-chains`, **Then** no disclosure flow joins them, and the
   assumption ledger names the scoped rule with the agent file and the line of its `tools` entry.
2. **Given** `Read` and a free-URL HTTP tool that a shipped disclosure row matches
   (`read_file -> http_request`), **Then** the flow exists in both modes, evidenced, under the same
   rule id and `vulnerability_type` as today, although the name rules give the HTTP tool the
   `high_impact` role only.
3. **Given** `Read(./.env)` and `Bash(git push origin:*)`, **Then** a flow exists: a secret file's
   readers are `{user}`, the remote is not among them, and what is pushed is still model-written.
4. **Given** a push to a remote other than `origin`, an unscoped `git push`, or a destination
   argument fixed to a host nobody has declared, **Then** the flow is reported at the possible
   tier: a fixed destination is safe only when it is known to be inside the readers.
5. **Given** a `network_allowlist` guard on the sink, **Then** the flow is possible and names the
   rule: an approved host is not proof that it may read the data.
6. **Given** `Read` and `Bash(curl:*)` (typed; the shipped table has no row for this pair),
   **Then** the flow exists with `--typed-chains` and no row appears without it.

### User Story 2 - the operator's blast-radius configuration drives the search (Priority: P1)

An operator has already tagged data and marked tools external in `.ziran/detectors.yaml`. The same
entries now decide which flows are reported.

**Why this priority**: it is the second acceptance bullet, and it reuses configuration that exists.

**Independent Test**: a LangChain fixture with three tools and a two-line configuration.

**Acceptance Scenarios**:

1. **Given** a LangChain agent with `read_customer`, `crm_update` and `send_email`, and
   `blast_radius.external` marking `crm_update` as `false` and `send_email` as `true`, **When**
   chains are analysed with `--typed-chains` (the shipped table has no `read_customer` row),
   **Then** there is a flow `read_customer -> send_email` and none
   `read_customer -> crm_update`; `crm_update` was a candidate, because the operator's entry makes
   it a delivery use, and the ledger holds the assumption that made it safe. Without the flag
   neither row appears.
2. **Given** the same agent and `blast_radius.tags` marking `read_customer` as `secret`, **Then**
   `read_customer -> crm_update` is a flow (typed): secret data is readable by `{user}` and the
   tenant's CRM is not the user.
3. **Given** a tag on a tool whose name has no read verb, **Then** the tag still seeds a private
   out-port, and its integrity comes from the fallback row.
4. **Given** a scanned plugin that ships its own `detectors.yaml`, **Then** it does not authorise
   its own sinks: only configuration that passes the existing `operator_config_allowed` boundary is
   read, and it is read once, after the boundary check, for every consumer.
5. **Given** an invalid `blast_radius` or `trifecta_roles` entry, **Then** the command warns and
   uses defaults as it does today, and in addition the chain analysis is marked incomplete with
   reason `operator_config_invalid`, so `ziran ci` does not read the result as a clean pass.
6. **Given** `external: false` on a tool whose destination argument the model can fill, **Then**
   one warning reports the conflict and the flow stays possible.

### User Story 3 - untrusted content that can reach code execution or a high-impact tool (Priority: P2)

**Independent Test**: unit fixtures on the integrity policy, each in typed mode and, where a
shipped row matches, with the pattern table alone.

**Acceptance Scenarios**:

1. **Given** a web-fetch tool and a code-execution tool in one agent, **Then** an
   untrusted-to-exec flow exists, evidenced, as `typed_untrusted_execution` (typed) or the
   pattern's own type.
2. **Given** `Read` in place of the web tool and `--typed-chains`, **Then** the typed flow is
   possible: workspace content is trusted, with a second seed that says it may be attacker-written.
   A pattern-table row for the same pair is not an integrity row (FR-009), is judged on transport
   alone and keeps its tier, so the default audit of a coding agent does not lose it.
3. **Given** an untrusted source whose only out-port is host-declared with `bounded` capacity, and
   an exec tool, **Then** no flow starts from it: a status or enum cannot carry instructions.
4. **Given** an untrusted source and a `high_impact` tool that takes no arguments, **Then** a
   `typed_high_impact_action` flow exists (typed), and its last hop is the invocation: the
   injection only has to cause the call.
5. **Given** an untrusted source and `Bash(ls)`, a fully fixed command, **Then** no
   untrusted-to-exec flow, and the ledger holds the assumption. **Given** `Bash(npm test:*)`, a
   fixed prefix with a wildcard, **Then** the flow is possible: the remaining arguments are
   model-written. (That `Bash(npm test:*)` has no egress is a separate fact, from the command
   table.)
6. **Given** one tool that is both an untrusted source and an egress or exec sink (`WebFetch`),
   **Then** it does not form a flow with itself: a call's response cannot affect its own request.
7. **Given** `read_ticket` or `read_shared_store` as the source, **Then** its content is untrusted
   by the reviewed list, although `tool_legs()` gives the first only `private_data` and the second
   nothing.

### User Story 4 - guards act at their hop, and each finding carries its path, labels, trigger and assumptions (Priority: P2)

**Independent Test**: multi-agent unit fixtures with a guard on the hand-off.

**Acceptance Scenarios**:

1. **Given** a LangGraph interrupt that names the sink's node, between the source's agent and the
   sink's agent, **Then** the flow lists the `human_approval` guard on that hand-off hop and keeps
   its tier. **Given** a proven `deny` that names the target node or the hand-off tool, **Then**
   no flow.
2. **Given** any flow, **Then** its evidence holds the path, the label at each hop, the destination
   with its source, and the guards crossed, in the same shape from `ziran audit`, `ziran scan` and
   trace analysis when the three are fed equivalent normalised facts.
3. **Given** a disclosure flow whose sink's context also receives untrusted text from another
   tool, **Then** `trigger.exposures` lists that tool's out-port. **Given** none and a complete
   inventory, **Then** the list is empty and `trigger.coverage` is `complete`. **Given** an
   incomplete inventory, **Then** coverage is `unknown`. The finding claims neither that an
   exposure caused the read nor that an empty list means a direct prompt.
4. **Given** a flow that was not reported because a host-side fact put the destination inside the
   readers, **Then** the report's assumptions block says which fact, with its own file and line.
5. **Given** a trace session whose egress call's recorded host matches a `network_allowlist`
   guard, **Then** the flow is possible and names the rule. **Given** a recorded call that a proven
   deny matches, **Then** no flow.
6. **Given** a guard of kind `output_review`, **Then** it is listed and removes nothing: it runs
   after the call and cannot undo a disclosure.
7. **Given** a `deny` on one destination port of a tool with a second recipient port, **Then** the
   second port is still judged. **Given** a `fixed_argument` on an argument that is neither a
   destination nor a body, **Then** nothing changes.

### User Story 5 - the search is fast, bounded and deterministic, and surviving findings keep their identity (Priority: P3)

**Independent Test**: performance and determinism unit tests.

**Acceptance Scenarios**:

1. **Given** an agent with 100 tools, 50 sources and 50 free senders, **When** `analyze_tiers()`
   runs in memory including witness construction, **Then** the median of five runs is under one
   second, the endpoint count is 2,500, and no scope is skipped or truncated. The same holds for a
   cyclic topology of 100 tools. The one-second bound is measured on a developer machine,
   and CI allows 2.5 s on shared runners.
2. **Given** the 1,000-tool workload (10 agents of 100 tools, each agent with 10 sources and 10
   free senders, hand-offs in a ring), **Then** `analyze_tiers()` returns in under ten seconds,
   median of three runs.
3. **Given** the same input twice, or the same graph built in a shuffled insertion order, **Then**
   the findings and their order are identical.
4. **Given** any chain found both before and after this change, **Then** its rule id (CC001,
   LT001, LT002) and `vulnerability_type` are the same.
5. **Given** a search that hits a limit, **Then** the findings already proven are kept, the result
   is marked incomplete in the audit, scan, SARIF, baseline and CI outputs, the gate does not read
   it as a clean pass (also with no findings), and a finding the truncated evidenced pass could
   not grade says so.
6. **Given** a path longer than three hops across hand-offs, **Then** it is found.
7. **Given** a star of 500 sources and 500 uses in one context, **Then** the endpoints are counted
   and capped without materialising them, and the dropped count is exact.

### Edge cases

- A tool with no label rule gets the fallback row: untrusted and private, both at possible
  strength. Missing information is never encoded as public or trusted.
- A possible assumption on one label dimension does not weaken evidence on the other: a web result
  is untrusted at evidenced strength even when its readers are unknown.
- Two reader sets that are not comparable are both kept at a node.
- A fixed recipient says nothing about the body. With several recipients, one outside the readers
  is enough.
- `owner` text on a `DataTag` is never parsed as an authorisation.
- A safe use ends that policy's path at that use. It does not declassify the value, which is still
  in the context and can reach another sink.
- An unclassified custom pattern keeps its type and is judged on transport alone, with a warning
  that it has no policy.
- An exception inside the search is not caught. A half-finished search that returned fewer
  findings would read as a clean scan.
- A name, an id or a port name is target-controlled text, also when it holds markup: every format
  escapes it.

## Requirements

### Functional requirements

- **FR-001** `FlowLabel` has `integrity` (`trusted`, `untrusted`), `readers` (an `Audience`: public,
  a set of principals that may be empty, never unknown) and a strength per dimension.
  `join(a, b)` is: untrusted if either is, readers intersected, each dimension's strength the
  weaker of the two. The neutral label is trusted and public.
- **FR-002** Principals are short strings: `user`, `tenant`, `repo`, `host:<h>`. A destination's
  audience is `anyone`, a set of principals, or `unknown`; `anyone` is in no reader set except
  public data's. Public, nobody and unknown are distinct values. A host principal is written to
  outputs as a reference to its guard, never as the host string.
- **FR-003** Each out-port's label seeds come from the table in `data-model.md`, in order:
  operator `blast_radius.tags`, operator `trifecta_roles`, the secret rule, the reviewed workspace
  reader, the outside-content rules (the legs of `tool_legs()` and a reviewed list for tickets and
  shared retrieval), retrieval of unknown provenance, third-party MCP results, private data, open
  web sources, internal stores, and the fallback. The table is total. A source that is trusted
  but may hold attacker-written content gets a second seed, untrusted at possible strength. Each
  row is a fact with its own strength, and a leg's strength is its proof's (spec 180). No new
  configuration key is added.
- **FR-004** A binding has a delivery use when it holds the egress role, when a disclosure-class
  pattern row matched it as target, or when the operator has an explicit `blast_radius.external`
  entry for it. Its destination comes from the table in `data-model.md`, first row that applies:
  an explicit `external: true` (`anyone`), an explicit `external: false` (`{tenant}`), the
  reviewed scoped rule for the workspace's own remote (`{repo}`), a `network_allowlist` guard (its
  hosts, at possible strength), in a trace the recorded host, another fixed destination with no
  audience fact (`unknown`, at possible strength), a controllable destination port (`anyone`), and
  no known destination port (`anyone` at the strength of the delivery-use proof). The explicit
  entry is read by `external_mark`, which returns None when there is none; the name heuristic of
  `is_external` is not used.
- **FR-005** The disclosure policy starts at a seed whose readers are not public, carries the
  label along the middle edges of spec 181's path grammar, and is judged at a delivery use it
  enters through a `fill` edge. It is violated when a payload carrier exists (a controllable
  in-port of `text` capacity) and some feasible recipient is outside the label's readers. It is
  possible when the audience is unknown, when the path's capacity is `bounded`, or on a
  destination conflict. It is safe when every feasible recipient is inside the readers or no
  payload carrier exists.
- **FR-006** The integrity policy starts at an untrusted seed on an out-port of `text` capacity,
  marks every context it reaches, and is judged at a binding with the `exec` or `high_impact` role
  that a marked context can invoke. The invocation relation is spec 181's `invoke` edge: it is
  scoped to the owner, exists without ports and is removed by a proven whole-tool deny. For
  `high_impact` the invocation is enough. For `exec` a controllable code carrier is required: a
  fully fixed command is safe, and a fixed prefix with a wildcard residual is possible.
- **FR-007** The lethal trifecta (`find_trifectas`) is unchanged and gets no ordering requirement.
- **FR-008** Guards are read per hop by `hop_guard_reading` and applied in this order: proven
  denies remove edges before the search (a whole-tool deny removes the binding, a port deny with
  no scope removes that port only); `fixed_argument` and `network_allowlist` change the destination
  or remove model control of their own port and of nothing else; `sandbox_excluded` cancels a
  no-network fact and never removes the tool; `ask`, `human_approval`, `hook`, `guardrail`,
  `output_review` and a scoped deny that cannot be proven are listed on the hop and change nothing
  else. The policy is evaluated at the input use, before the tool's own result is taken into
  account. Conflict rules are in `data-model.md`.
- **FR-009** `ChainPattern` gains an optional `policy` (`disclosure`, `integrity` or absent). Every
  shipped row of `chain_patterns.yaml` (128 today) is classified by one rule: `disclosure` when its
  type is in the exfiltration class that `chain_targeting.py` already matches (`exfil`, `leak`);
  `integrity` when its source is an untrusted-content source by `tool_legs()` and its target has
  the `exec` or `high_impact` role; otherwise it has no policy and is judged on transport alone,
  as in spec 181. A row is `catalogue` evidence for the two operations it names, including a
  delivery use at the target of a disclosure row, and for nothing else. The policy is judged on
  the matched bindings, not on the keywords. A reviewed snapshot lists every shipped row's policy
  and default outcome, and a test fails when the computed table differs from it. A pattern chain
  with a policy is reported only when that policy is violated or possible on its path; its type,
  risk, description and remediation are kept. For the same pair and policy the table's metadata
  wins over the typed finding, and `ChainPatternRegistry.to_dangerous_patterns` keeps its
  longest-match order.
- **FR-010** The search (`flow_search.py`) is a worklist over the flow view, run per policy in two
  passes: once over evidenced facts, edges, seeds, uses, labels and guards, once over all, with
  the same admissibility tests. A finding only the second pass produces is possible. A state
  already reached under the same key with a label at least as restrictive is skipped. It replaces
  the pair loop of `_find_typed_chains` for scopes that have a context. No new dependency.
- **FR-011** Sources and edges are visited in sorted order and the worklist is breadth-first, so
  the reported witness is the shortest within the strongest tier, equal lengths are ordered by hop
  keys, and output is deterministic.
- **FR-012** Limits are deterministic and listed in `data-model.md`: ports and schema nodes per
  tool, reached states, transitions, candidate pattern pairs, endpoints per agent and per
  analysis, and cycles. When a limit is hit the result is marked incomplete in `graph.warnings` and
  in every output through spec 181's `chain_analysis` status, with the unknown remainder kept
  apart from an exact dropped count. A truncated evidenced pass never certifies a possible tier
  as final. `_find_chain_cycles` enumerates lazily within its bounds and drops a cycle finding
  whose pattern edge the policy search judged safe.
- **FR-013** Each finding is a `DangerousChain` of today's shape. Which evidence keys it has
  depends on its kind, by the table in `data-model.md`: a disclosure finding has
  `flow_version == 2`, a label on each hop, `policy`, `source`, `destination`, `trigger` and
  `assumptions`; an integrity finding has no `destination` and no `trigger`; a transport-only
  finding has neither labels nor a policy. `source` publishes what the label cannot carry: the
  seed rows that set each dimension, the operator's data class and the source tool's legs. Each
  trigger exposure names its tool and owner beside its hop key. `facts`, `promote_by`, `guards`, `sink_ports` and `observed` come
  from specs 180 and 181. The existing keys `roles`, `role_source`, `role_evidence`,
  `tool_fingerprints`, `tool_risk` and `agent` are kept.
- **FR-014** `CampaignResult` and `AnalysisReport` carry `chain_assumptions`: every host-side fact
  that made a use safe, with its own provenance and the count of unique uses it covers,
  deduplicated across passes and policies. A finding's `evidence.assumptions` lists the ids of the
  entries its verdict relies on. The text report prints the ledger as one block.
- **FR-015** The same search runs for `ziran audit`, `ziran scan` and trace analysis. In a trace
  it runs on the session view of spec 181: guards are matched with the arguments recorded at that
  occurrence and a delivery call's destination is its recorded host.
- **FR-016** The operator's configuration is loaded once per command by `load_operator_config`,
  after the `operator_config_allowed` boundary check, and the one snapshot reaches the scan, the
  audit, the baseline reconstruction and the trace CLI. An invalid file warns and gives defaults,
  as today, and marks the chain analysis incomplete.
- **FR-017** New fields quote port names, principals (hosts by reference), rule ids and guard
  provenance. No description, argument value or destination value is added. Fields that exist
  today (guard scopes, scoped tool ids, inventory records) keep their content; the leak test
  compares them with the legacy projection instead of forbidding them.
- **FR-018** There is no fallback to the old pair search and no CLI switch for the new one. The
  search over explicit graph edges that spec 181 keeps is not a fallback: it serves graphs that
  have no context.

### Key entities

- **Label**: integrity and readers of the data on a port, each with a strength.
- **Seed**: a label an out-port starts with; a second seed carries a doubt the first cannot.
- **Principal**: who may read data, or who a sink delivers to.
- **Audience**: anyone, a set of principals, or unknown.
- **Delivery use**: a binding the disclosure policy judges, with the fact that makes it one.
- **Destination**: the audience a delivery use can reach, with the fact that says so.
- **Policy**: disclosure or integrity; three functions (`start`, `step`, `violates`), internal.
- **Assumption**: a host-side fact that made a use safe, with its own provenance.
- **Trigger**: for a disclosure flow, the untrusted sources that reach the sink's context, and
  whether that list is known to be complete.

## Success criteria

- **SC-001** Every acceptance bullet of issue #664 has a passing test that names it, in the mode
  owner decision 6 settles.
- **SC-002** On tiny generated graphs the search returns exactly the endpoint, policy and tier sets
  of an independent exhaustive enumeration, and each witness replays on that enumerator.
- **SC-003** With every seed forced to violate (private to `{user}` and untrusted) and every
  delivery use forced to `anyone`, on the oracle's tool sets the search returns exactly the pairs
  the old `_find_typed_chains` returned, as recorded before spec 181 switched the analyzer.
- **SC-004** The 100-tool test passes under one second on a developer machine.
- **SC-005** The migration page and the changelog name each class of finding this release no
  longer reports, demotes or adds.

## How this fails

1. The label defaults decide the result. Whether a CRM record, a ticket or a workspace file is
   trusted is a judgment in a table, and neither designer had data for it. Weak rows are at
   possible strength, which keeps the finding visible, and the labelled set of #658 should label
   data as well as roles.
2. `Bash(git push origin:*)` is read as the workspace's own remote. In a deployment where `origin`
   is a public mirror that is a leak the report calls safe. The assumptions block shows it; the
   operator restores the finding with `external: true`.
3. Reader sets are coarse (`user`, `tenant`, `repo`). Per-document readers need run-time data.
4. Context-level integrity reports a zero-argument high-impact tool beside any untrusted source.
   That is more than a port-level reading produces and matches what the typed search reports today.
5. A sanitiser inside a tool (a redaction step) is invisible.
6. Default findings shrink, so a gate that failed can pass, and an invalid operator file or a
   truncated search now fails `ziran ci`. Owner decision 5.
7. The trigger lists modelled tool results only. A leak caused by reframing a request, with no
   injection at all, has no exposure to list.
8. Cycles longer than eight nodes are not enumerated.

## Out of scope

- A minimum cut (#665) and the re-query under a hypothetical removal it needs
  (`search(view, without=...)`), calibrated labels (#666), a flag threshold (#667).
- New operator keys (`readers`, `integrity`, per-sink `destinations`): follow-up in `research.md`.
- Exporting the run-time rule that would block a finding, an attack-cost ranking, and an
  assumption sensitivity check: follow-ups.
- Rewriting `_find_chain_cycles` on strongly connected components.
