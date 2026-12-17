# Feature Specification: hand-off edges between tool ports replace co-residence in the chain search

**Feature Branch**: `feat/181-handoff-edges`
**Created**: 2026-12-15
**Status**: Draft, revised after the round-2 review (see `research.md`, "Review response")
**Input**: issue [#663](https://github.com/taoq-ai/ziran/issues/663), merged from two independent round-1 designs (Fable 5.2 and Astra 6.3, both at high effort), then reviewed by Astra 6.3
**Builds on**: spec 180 (tiers, #662), spec 173 (tool summary, #661), spec 174 (guard facts, #660), spec 050 (structure import), spec 086 (co-resident tools)
**Followed by**: spec 182 (chain labels, #664)

## The promise in our own words

`add_co_resident_tools` links every ordered pair of tools that share a context, so a source and a
sink in one agent always chain, whether or not the first tool's result is ever shown to the model
and whether or not the model can fill the second tool's arguments. The complete graph also forces
cycle search off, and above 100 tools the pair rule over those links is skipped with a "not
analysed" warning (the typed search and the trifecta still run there today).

Data passes between two tools of one agent only through the model's context. So each use of a tool
by an agent gets out-ports (can the model read this result?) and in-ports (can the model fill this
argument?), each agent gets one context node, and a chain exists only where a path runs from an
observable out-port through contexts to a use of the sink. Hand-offs between agents are edges
between context nodes, and count as evidence only when something carries data across them. A fact
the search cannot establish lowers the chain to the possible tier of spec 180.

What this spec does not promise: a large cut in findings. In plain tool-calling frameworks
(LangChain, OpenAI Agents, MCP) nearly every result returns to the model and nearly every string
argument is model-filled, so the two conditions remove few pairs. KnotScryer's gain came from
Agent Skills, whose outputs stay on disk and whose inputs the agent often cannot supply. The value
here is the substrate: a graph that is linear in ports and ownership, paths that cross agents, and
the ports spec 182 needs to judge destinations. The benchmark reports this spec's own cut on its
own line so that nobody credits it with spec 182's precision.

What it does change by default (owner decision 1 in `specs/180-two-tier-findings/research.md`): a
tool known only from an HTTP probe, a remote declaration or a trace has an out-side nobody
declared, so its chains move to the possible tier. That is a breaking change for black-box scans
and trace analysis and ships under owner decision 5.

## User scenarios and testing

### User Story 1 - the chain search runs on ports and contexts, and results stay where the facts are the same (Priority: P1)

A user scans the agents they scan today through a framework adapter and gets the same chains, now
found through a derived flow view, and an agent with more than 100 tools gets the pair rule where
today it gets a warning.

**Why this priority**: it is the replacement itself, and a default that moves breaks CI.

**Independent Test**: seeded random tool sets with default ports in one eligible scope, compared
against the co-resident pair set; the golden test of spec 180.

**Acceptance Scenarios**:

1. **Given** an agent with a file-reading tool and a free-URL fetch tool, **When** it is loaded
   through each adapter that can load its definition (LangChain, LangGraph, OpenAI Agents, CrewAI,
   AutoGen, an MCP tool list, Claude Code), **Then** the chain has the same tools and vulnerability
   type as today and is evidenced. **Given** the same two tools known only from an HTTP probe,
   **Then** the chain exists at the possible tier and names the unknown out-port.
2. **Given** a single scope whose tools are all at the loop default, with no deny, state channel,
   inventory gap, delegation or explicit graph edge, **When** the flow view is built, **Then** the
   ordered tool pairs reachable in it equal the co-resident pairs exactly.
3. **Given** an agent with 150 tools, **When** chains are analysed, **Then** the flow search runs,
   and the warning that today says chains "were not analysed" says only that co-resident links
   were not stored.
4. **Given** the existing fixtures, **Then** `tests/unit/test_trifecta.py` and
   `tests/unit/test_chain_analyzer.py` pass unchanged (the latter through the retained search over
   explicit graph edges), and the golden test of spec 180 passes outside the delta classes of
   `plan.md`.
5. **Given** a graph built by hand or loaded from an old checkpoint, with no inventory record for
   its tools, **Then** its chains keep today's tier, and a warning says port provenance was not
   available.

### User Story 2 - a result the model cannot read gives no evidenced chain (Priority: P1)

A developer routes a tool's payload away from the model. The scanner stops reporting that tool as
a confirmed source.

**Why this priority**: it is the first acceptance bullet of the issue and the main place this spec
removes or demotes a finding.

**Independent Test**: one LangChain fixture and one MCP fixture, on real framework objects in a CI
job that has the SDKs installed.

**Acceptance Scenarios**:

1. **Given** a LangChain tool with `response_format="content_and_artifact"` that reads files, and a
   send tool in the same agent, **Then** no evidenced exfiltration chain joins them; a possible one
   does, and its evidence names the `content` port with source `framework`.
2. **Given** an MCP source tool whose `outputSchema` holds only `{status}` and a send tool,
   **Then** no evidenced exfiltration chain joins them; a possible one does, because the schema is
   the server's own statement and the MCP specification lets a tool return unstructured content
   beside structured content.
3. **Given** a host-defined source tool with `return_direct=True`, or an OpenAI Agents SDK agent
   whose `tool_use_behavior` stops at that tool, and a send tool in the same agent, **Then** no
   chain joins them in either tier. **Given** a callable `tool_use_behavior`, **Then** the chain is
   possible, the route is recorded as opaque, and the callable is never called.
4. **Given** a send tool whose destination argument is injected or bound in code, **Then** the
   destination in-port is not controllable, the fact is recorded as a `fixed_argument` guard for
   that owner, and the chain is possible under spec 180's rule until spec 182 judges the
   destination.
5. **Given** a third-party schema that declares an argument as an `enum`, **Then** the in-port is
   controllable at possible strength. **Given** the same `enum` on a tool the host defines,
   **Then** it is not controllable. **Given** a third-party schema with only numeric arguments, or
   one that declares no arguments at all, **Then** the tool keeps a possible text carrier: a
   supplier's schema never removes the last one.
6. **Given** two agents that are not connected and each own a tool of the same name, with
   different schemas, guards and return behaviour, **Then** each agent's port facts are its own,
   and no path runs from one agent's context through the shared name into the other's.
7. **Given** an MCP tool that an agent's inventory lists and that has no capability node,
   **Then** it takes part in the analysis and is never a campaign target.

### User Story 3 - a flow can cross from one agent to another (Priority: P2)

A team builds a multi-agent system. A chain whose source is in one agent and whose sink is in
another is reported, with the hand-off it crosses.

**Why this priority**: today such a chain is found only through the three-hop walk over structure
edges, and only when no direct edge hides it.

**Independent Test**: a two-agent OpenAI Agents SDK fixture, a LangGraph fixture, a CrewAI fixture.

**Acceptance Scenarios**:

1. **Given** an OpenAI Agents SDK fixture where agent A reads files and hands off to agent B which
   sends email, **Then** one chain crosses the hand-off: `tools == [read, send]`,
   `chain_type == "indirect"`, `evidence.flow` lists the hand-off hop, and `evidence.agents` names
   both. No chain runs from B's tools back to A's.
2. **Given** the same fixture with an `input_filter` on the hand-off, **Then** the chain is
   possible and names the filter as the weak fact. The filter is never executed.
3. **Given** a LangGraph fixture with a state channel written by one node's tool and read by
   another's, and a directed route from the first node to the second, **Then** the chain through
   the state channel exists as today, with the "possible via shared state" wording kept.
   **Given** the two nodes sit on different branches with no route between them, or the only route
   passes an agent a proven deny removes, **Then** the chain is possible at most.
4. **Given** a CrewAI crew where one agent's task takes another task's output as context,
   **Then** the adapter reports that topology and the chain crosses it. Two agents with the same
   role name stay two owners.
5. **Given** a delegation edge with confidence below `INFERRED_BELOW`, of pattern `UNKNOWN`, or
   with no stated carrier (a control edge), **Then** chains across it are possible, each with its
   own reason.
6. **Given** two agents that hand off to each other, **Then** the search terminates and reports
   each chain once.

### User Story 4 - a report says whether a hand-off was inferred or seen (Priority: P2)

**Independent Test**: one static fixture and trace fixtures.

**Acceptance Scenarios**:

1. **Given** a static scan, **Then** every hop in `evidence.flow` has `basis == "inferred"`.
2. **Given** a trace session with calls `read`, an unrelated call, then `send`, **Then** the chain
   from `read` to `send` is found on the session's ordered calls, `observed_in_production` is set
   as today, and every hop's basis stays `inferred`: an ordered pair of calls is not proof that
   the second call used the first one's result.
3. **Given** a trace session with `send` before `read`, **Then** no chain runs from `read` to
   `send`. **Given** two calls of one tool, **Then** the earlier is never reached from the later,
   and a guard is matched against the arguments recorded at that occurrence.
4. **Given** a proven denied call between `read` and `send`, **Then** the session is split there
   and no chain crosses the split.
5. **Given** no linked provenance for a hop, **Then** nothing sets `basis == "observed"`. **Given**
   an observation recorded with provenance for a hop of the current view, **Then** that hop shows
   `observed`, the chain's `evidence.observed` counts it, and the static `tier` is unchanged.
   **Given** the tool's schema then changes, **Then** the observation no longer applies.

### User Story 5 - the benchmark reports this spec's own cut (Priority: P3)

**Independent Test**: the benchmark harness on synthetic labelled scenarios.

**Acceptance Scenarios**:

1. **Given** labelled scenarios (#658), **When** the benchmark compares the port search with the
   complete-graph search under the same role and guard rules, **Then** it reports evidenced recall
   for both with 95% Wilson intervals, the paired wins and losses with an interval for the
   difference, and every lost positive by name. A lost positive blocks the release, also when a
   gained one offsets it.
2. **Given** the same run, **Then** a separate line reports how many pairs the port conditions
   removed and how many they demoted, per adapter, and how many evidenced chains rest on
   loop-default ports alone.
3. **Given** the run finishes, **Then** all numbers are under `ziran_results/` and none under
   `benchmarks/results/` or in CI logs.
4. **Given** the labels do not exist yet, **Then** this story's measured part is pending, the
   release notes say so, and SC-004 is not claimed.

### Edge cases

- A schema that cannot be read gives a remainder port at possible strength: a parsing bug demotes
  and cannot hide a chain. An absent schema, an unreadable one, a closed empty one and an open
  empty one are four different states and are kept apart before normalisation.
- A framework attribute renamed in a new SDK version reads as absent, which means the loop default
  for a framework adapter. The failure direction is over-reporting.
- A schema with more than 64 ports, a remote `$ref`, an unsupported keyword, or more than the
  traversal budget adds one remainder port `*` with status `unknown`. No URL is dereferenced.
- A callback (`tool_use_behavior` as a function, an `input_filter`) is never called; its presence
  makes the fact `unknown`.
- A fixed recipient says nothing about whether the body is writable; ports are judged one by one.
- A free URL is itself a carrier of data.
- A string field with a length limit is text: 64 characters carry content.
- An adapter that raises while reading wiring is logged like `guard_discovery_failed` and the tool
  keeps the loop default.
- A tool is never an intermediate hop: data entering an in-port and leaving the out-port of the
  same tool is not modelled, except where a tool's result is written to a state channel.
- A tool with no arguments is still a sink: the context invokes it.
- A real tool, agent or channel whose name looks like one of the view's own ids (`ctx:x`,
  `unknown:x:probe`, a name with `/` or `->`) cannot collide with it: view nodes are typed tuples
  and hop keys escape their parts.
- Timing, enum selection and call-or-no-call covert channels are out of scope.

## Requirements

### Functional requirements

- **FR-001** Ports belong to a binding: one use of a tool by one owner. A binding has an owner
  (an agent scope), the capability id, the tool's own name, its `ToolRecord`, the guards that
  apply to it and an `analysis_only` mark. Bindings are built from each agent's inventory records,
  so two owners of one tool id keep their own schema, route and guards, and a tool the inventory
  lists without a capability node is an analysis-only binding. Only capabilities of type tool or
  external API become bindings. An in-port has a name, a kind (`destination`, `payload`, `code`,
  `path`, `other`), `controllable` (`yes`, `no`, `unknown`), a capacity (`bounded`, `text`), a
  source and an authority. An out-port has a name, `observable`, a capacity, a source and an
  authority.
- **FR-002** Port rules are applied in a fixed order and the first that applies wins. The tables
  are in `data-model.md`. A reviewed table for built-in tools sits beside the alias tables in
  `ziran/domain/tool_aliases.py` and applies only to a record its producer marked as the client's
  built-in, never by a matching name alone, so an inherited Claude Code built-in keeps evidenced
  ports and a third-party tool called `Read` does not get them.
- **FR-003** Authority decides what a fact can do, and is recorded per record by the adapter that
  read it. A host-side fact (framework wiring an adapter read from a local object, client
  configuration, operator configuration) can remove an edge. A supplier-side fact (an MCP server's
  `outputSchema`, an `enum` in a third-party schema, a remote declaration the HTTP adapter read)
  can only lower the unrestricted reading to possible, and never removes a tool's last text
  carrier. A record whose authority is not stated is supplier-side.
- **FR-004** Routing is a per-owner fact on the record:
  `ToolRecord.output_route: Literal["model", "split", "caller", "opaque"] | None`, set only by
  adapters from framework objects: `split` for LangChain `content_and_artifact`, `caller` for
  `return_direct`, an OpenAI Agents stop behaviour and the CrewAI equivalent, `opaque` for a
  callable behaviour. `None` means the adapter did not say. Routing and capacity are separate: a
  bounded output schema lowers capacity and never makes a result unobservable.
- **FR-005** The LangChain, LangGraph and OpenAI Agents guard extractors emit
  `Guard(kind="fixed_argument", tool=..., port=<name>, agent=<owner>)` for injected or bound
  arguments (`LangChainAdapter` gains a `discover_guards` override). The port builder reads
  guards, so adapter facts and the operator's `guards:` section use one mechanism.
- **FR-006** The loop default (observable result, controllable free-text argument, evidenced, source
  `loop_default`) applies where a loop contract was read: a record with host authority from a
  framework adapter, a tool list obtained over the MCP protocol (for the result side), and a
  graph node with no inventory record at all (the legacy reading, with a warning). A tool known
  from a probe or a trace gets a controllable in-port per observed argument key (source
  `observed_call`) and an `unknown` out-port; a tool that was only named, a remote declaration
  without a schema and an inherited tool that is not a built-in get `unknown` on both sides. The
  table that decides this is one constant in `flow_ports.py`. (Owner decision 1.)
- **FR-007** `AttackKnowledgeGraph.flow_view()` returns a derived `networkx.MultiDiGraph`, cached
  and dropped with the graph's other caches, including when inventories, guards or observations are
  assigned. It stores nothing in `graph.graph`. Its nodes are typed tuples for bindings, contexts,
  state channels and inventory gaps, so no real name can collide with a synthetic one; each node
  keeps the knowledge-graph id it projects to. Edges have type `EdgeType.CAN_FLOW_TO`, a relation
  (`out`, `fill`, `invoke`, `handoff`, `return`, `write`, `read`) and carry status, capacity,
  strength, reason, basis and the port fact of each end.
- **FR-008** Edges and the path grammar. `binding -out-> ctx(owner)` per out-port unless
  `observable == "no"`. `ctx(owner) -fill-> binding` per in-port unless `controllable == "no"` (a
  fixed port is kept on the binding and in the chain's evidence). `ctx(owner) -invoke-> binding`
  once per binding a proven whole-tool deny does not remove, with or without ports.
  `ctx(A) -handoff-> ctx(B)` per `DELEGATES_TO` edge, and a `return` edge only for `TOOL_CALL`
  delegation or `bidirectional == True`. `binding -write-> state` and `state -read-> ctx(reader's
  owner)` from the existing `ACCESSES_DATA` edges. A flow path is: one `out`, or one `write` then
  `read`; then any number of `handoff` or `return` edges; then one `fill`, or `invoke` when the
  sink has no in-port. A tool is never in the middle of a path.
- **FR-009** `import_structure` keeps each `AgentEdge`'s `confidence`, `bidirectional`, trust
  boundary, `data_shared`, the hand-off tool name when the adapter gives one (`via_tool`) and a
  stable ordinal among parallel edges on the `DELEGATES_TO` edge, beside the `delegation_pattern`,
  `conditional` and `branch_label` it keeps today. A guard applies to a hand-off hop when its
  `tool` names the target agent node or the edge's `via_tool`; it is never attached by guessing
  from a context name.
- **FR-010** The CrewAI adapter implements `discover_structure` from agents, task assignments and
  explicit task context, with owner ids that are unique when two agents share a role name, and
  reports a tool whose result is the final answer as `caller`. An agent with `allow_delegation`
  gets a `TOOL_CALL` edge to each coworker per delegation tool (`via_tool`), so the coworker's
  answer returns to it through the table's return edge (added in review of PR 758). A2A edges exist only for directed
  exchanges an adapter reports; an agent card that lists skills gives no route. A multi-agent
  target with no topology gets a warning in `graph.warnings`.
- **FR-011** `ToolChainAnalyzer` reads the flow view for every scope that has a context: an agent
  scope, or a flat set recorded by `add_co_resident_tools` (the set is recorded also when it is
  over the cap and no link is stored). Direct, typed and indirect chains there are flow paths, and
  the chain's tier is the path's strength under spec 180's reducer. Tools outside any context (a
  graph built from explicit edges, as in `tests/unit/test_chain_analyzer.py`) are searched by the
  existing direct and three-hop search over explicit edges, unchanged; no context star is invented
  for them. `graph.graph.has_edge` is never used unfiltered.
- **FR-012** Co-resident edges stay for the blast radius and `_links_tools`, and
  `MAX_CO_RESIDENT_TOOLS` keeps guarding them. `find_trifectas` does not read them (it reads
  `tool_scopes` and `DELEGATES_TO`) and is unchanged. The flow search does not read them.
  `_find_chain_cycles` is unchanged in this spec.
- **FR-013** Every hop in `evidence.flow` has `basis`, `inferred` for every static hop. `observed`
  comes only from an observation with linked provenance, recorded on the graph and keyed by the
  hop key, the fingerprints of the tools at its ends and the occurrence. It says who linked the
  marker, the model or the harness, and the two are counted apart. Recording one for a hop key the
  view does not hold, or without provenance, raises `FlowObservationError`; a blocked outcome is
  accepted on any hop, an in-port hop included. An observation is kept
  apart from the view, survives a rebuild, and stops applying when a fingerprint changes. It never
  changes a strength or a `tier`. Adjacency in a trace and content similarity never set it. A low
  edge confidence is a demotion reason and is not the same thing as `basis`.
- **FR-014** Trace analysis builds, per session, a view over call occurrences: each call's result
  enters the session context at its position, the context carries forward to every later
  position, and each later call is a use. Endpoints are occurrences, guards are matched against
  the arguments recorded at that occurrence, and a proven denied call splits the session into
  segments that share nothing. This replaces the first-and-last order filter.
  `egress_after_untrusted` stays for trace trifectas and keeps reading the session's allowed calls
  in order, across segments, as today. Aggregation across sessions keeps the strongest witness and
  counts occurrences per tier.
- **FR-015** `export_state` adds a public `flow` block (ports that are not at their default, context
  and hand-off edges, masked) only when one exists. The block is output: import never reads it.
  Observations are written to a separate versioned `flow_observations` block that import does
  read; an entry of an unknown version or with a stale fingerprint is dropped with a warning. A
  state without inventories is analysed with the legacy reading of FR-006 and says so.
- **FR-016** The analysis is bounded: endpoints per agent and per analysis are capped. Above a cap
  the run keeps the findings it has, evidenced first, and marks the analysis incomplete with a
  reason, in `graph.warnings`, `CampaignResult.metadata["chain_analysis"]`,
  `AnalysisReport`, SARIF run properties and the audit baseline. An incomplete analysis is never
  reported as a clean pass, also when it has no findings: `ziran ci` fails it under its own rule.
- **FR-017** The benchmark compares the port search with the complete-graph search on the same
  inputs and reports this spec's cut separately from spec 182's. The oracle outputs of the old
  search (co-resident pairs and typed pairs on the seeded tool sets) are recorded before the
  analyzer is switched.
- **FR-018** Chain identity carries the owner scope where it is needed. A chain inside the single
  default scope keeps today's de-duplication key, composition node id, fingerprint and content
  hash. A chain whose source and sink have different owners, or whose tool pair and type occur in
  more than one owner scope, adds the scope to all four, in JSON, SARIF and the gate. The scope is
  written to `evidence.scope`, and `chain_scope(chain)` and `chain_key(chain)` in
  `ziran/domain/entities/capability.py` are the public functions for it: `chain_key` is one
  serialised string per chain identity whose string order is total and puts a chain with no agent
  before the same chain in a named agent.
- **FR-019** A chain's evidence is self-contained for an offline reader: besides `flow` it lists
  the sink's ports (the schema pointer, the top-level argument name the tool accepts, kind,
  controllable, fixed or not) and the inventory completeness of each owner on the path.

### Key entities

- **Binding**: one tool as one owner uses it, with that owner's record, route and guards.
- **In-port, out-port**: one argument or one result channel of a binding, with what the model can
  do with it and who said so.
- **Context node**: the model context of one agent scope. Data moves between tools only through
  it.
- **Hand-off edge**: a context-to-context edge from the adapter-reported topology, evidenced only
  with a stated carrier.
- **Flow view**: the derived graph the chain search reads.
- **Hop**: one step of a chain's witness, with the two port facts kept apart.
- **Observation**: a linked, provenance-carrying record that a hop was seen to carry data, for one
  snapshot of the tools at its ends.

## Success criteria

- **SC-001** In a single default scope with loop-default ports and no deny, state, gap, delegation
  or explicit edge, the flow pairs equal the co-resident pairs on 1,000 seeded random tool sets.
- **SC-002** Every acceptance bullet of issue #663 has a passing test that names it, and the
  adapter tests run, not skip, in a CI job with the named SDKs installed and pinned.
- **SC-003** The flow view for 1,000 tools (10 agents, four in-ports and one out-port per tool)
  builds in under two seconds, median of five in-memory runs, and its edge count is at most
  `ports + bindings + hand-offs + state incidences`.
- **SC-004** On the labelled set, evidenced recall is at least the complete-graph reference with
  no lost positive, and the report shows this spec's cut on its own line. Pending until the labels
  exist.
- **SC-005** Adding an unconnected agent whose tools have the same names and opposite port
  behaviour leaves every existing scoped result byte-identical.

## How this fails

1. Expected pruning is small for plain tool-calling agents (see the promise above). If the
   benchmark shows a large cut, the first thing to check is a port rule that is wrong.
2. A built-in or framework contract can be overstated: a table row that says a result is always
   returned to the model is true only for the SDK versions it was read from. The plan records
   those versions.
3. The `content` half of a `content_and_artifact` tool stays observable. A developer who puts the
   payload in the content string gets a possible chain where an evidenced one would be right.
4. An MCP server that lies about its `outputSchema` still gets a possible chain. One that tells
   the truth also gets one, and only a host-side fact removes it.
5. Persistent stores (write in one session, read in another) are not edges yet. Memory-poisoning
   chains need them.
6. Black-box targets lose their evidenced chains (owner decision 1). A real exposure on an HTTP
   target is then visible only in the possible tier until something declares its tools.
7. The directed-carrier test for shared state is a reachability test on control edges. Two nodes
   on exclusive branches of a loop are still joined, because the loop gives a directed route.
8. A LangGraph control edge with no stated carrier is possible, so a LangGraph hand-off that does
   carry state through a channel the adapter does not report is under-rated.

## Out of scope

- Labels, destinations and policies (spec 182). This spec records capacity and destination ports;
  spec 182 uses them.
- Observed `flows_to` edges (#626) and marker replay (spec 184): this spec defines where their
  observations are stored and how a hop shows them.
- Field-level out-ports, cross-organisation hand-offs as egress, paired shadow traces, an algebra
  of branch conditions: follow-ups in `research.md`.
- A minimum cut (#665). The view is built so that a cut on it has a meaning per edge type.
