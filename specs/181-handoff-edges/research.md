# Research: hand-off edges between tool ports (spec 181, issue #663)

Merged from Fable 5.2's and Astra 6.3's round-1 designs, then revised after Astra's round-2 review
(`ASTRA-REVIEW-chain.md`); what changed is in "Review response" at the end. Owner decisions for all
three chain specs are in `specs/180-two-tier-findings/research.md`; decision 1 (which tools get
the loop default) governs this spec. Code references were checked against `develop` at `aee7c89`.

## Decisions

### D1. The model context is a node

Decision: one context node per scope, an edge into it per out-port and out of it per in-port.
Both designs arrived here (Astra calls them virtual context ports). It gives a number of edges
linear in ports where `add_co_resident_tools` gives O(tools²), has no dense cycles, and puts a
cross-agent hand-off where it belongs, between two contexts.

Kept from Astra: a context is never a global mixing node. The search of spec 182 carries one fact
per origin, so what reaches a sink is always attributable to a source. Also kept: the two halves of
a hand-off are stored apart on each hop (why the value is visible, why the argument is writable),
so one SDK change invalidates one side of many pairings.

Alternative considered: pairwise `CAN_FLOW_TO` edges between tools, as the issue sketches and
KnotScryer builds, with a per-output bound. Rejected: quadratic, and the bound is lossy. A consumer
that wants pairs calls `flow_pairs(view, owner)`.

### D2. The view is derived and stores nothing

Decision: both designs. `flow_view()` is built from what the graph already holds
(`_tool_summaries`, `guards`, `tool_inventories`, `USES_TOOL`, `DELEGATES_TO`, `ACCESSES_DATA`),
like `structure_view()`. `find_all_attack_paths`, centrality, the blast radius and checkpoint
traversal never see it.

After review: what cannot be derived is not put in the view. Observations of a hop live on the
graph, keyed by hop and snapshot (D13). And every input of the view invalidates it: inventories
are assigned as a plain attribute today, which bypasses `_invalidate_cache`.

### D3. Where ports are built, and who owns them

Decision: Astra's placement. Port models live in `ziran/domain/entities/chain_flow.py` and are
built in `ziran/application/knowledge_graph/flow_ports.py`. A schema-derived template is cached by
the summary fingerprint and the authority; the per-owner overlay (output route, guards, built-in
table) is applied after lookup and never cached across owners.

After review the unit of a port is a binding, one tool as one owner uses it. Round 1 put the route
on `AgentCapability` and keyed guards by tool. `OpenAIAgentsAdapter.discover_capabilities`
de-duplicates capabilities by id with `setdefault`, LangGraph de-duplicates by id, and a `Guard`
has no owner, so two agents with a tool of one name and opposite behaviour could not be told
apart, and a single shared tool node would join two unconnected contexts. The per-owner
`ToolRecord` already exists in every inventory, so the route, the authority, the built-in mark and
the schema state go there, guards get an optional `agent`, and view nodes are per owner.

Lost: Fable's `in_ports` and `out_ports` fields on `ToolSummary`, with `output_route` in the
fingerprint. `ToolSummary` is serialised in the tool capability summary of spec 173 and its
fingerprint feeds drift detection. Leaving both untouched keeps those outputs stable. Also lost,
in review: `AgentCapability.output_route`.

Kept from Fable: `fixed_argument` guards for bound arguments. `LangChainIntercept.wrap` already
reads `response_format` (`langchain_intercept.py:54`), so the attribute access is proven, and
`fixed_argument` is a `GuardKind` no extractor emits yet (`guard.py:16`).

### D4. Unknown ports and the loop default

Decision: owner decision 1, changed in review. Round 1 gave the loop default at evidenced strength
to any tool in a model loop, so that black-box HTTP chains kept their tier. The review's facts
hold: `_called_tool` records argument keys only, `ToolRecord.from_capability` drops probe inputs,
and a name in a probe reply shows neither that a result is visible nor that an argument is free
text. Issue #662's "same findings" clause exempts fixtures with unknown nodes, which every probed
inventory has, so it does not protect those chains.

The rule is now a table by provenance (`LOOP_CONTRACT`): a framework adapter that read the tool
from a local object, the reviewed built-in table and the MCP protocol's result contract give the
default at evidenced strength; an observed call gives a controllable in-side and nothing about the
out-side; everything else is unknown. A graph with no inventory record at all (a hand-built graph,
an old checkpoint) keeps the legacy reading and warns, because there is no fact to grade.

Order matters in one place. The built-in table comes before the inventory-source rule, or an
inherited Claude Code agent (whose built-ins have source `inherited`,
`claude_code_audit.py:agent_inventory`) would lose its evidenced `Read -> WebFetch` chain. The
table applies to a record marked `builtin` by its producer, never to a name.

### D5. Supplier declarations demote, host facts remove

Decision: both designs. A status-only MCP `outputSchema` and a `content_and_artifact` content
string both yield a possible chain where the issue's wording could be read as "no chain". The
acceptance says "no evidenced exfiltration chain", which this meets. Reasons: the MCP specification
lets a tool return unstructured `content` blocks beside `structuredContent`, and what a LangChain
tool puts in its content string is decided in the tool's code.

After review: authority is stated per record by the adapter, because `HttpAgentAdapter` labels
non-MCP remote declarations with source `adapter`, so the source does not prove host authority.
And a supplier's schema can never remove the last text carrier of a tool: a closed empty schema or
an all-numeric one keeps a remainder port at possible strength.

### D6. Type compatibility is capacity, and capacity is not routing

Decision: Fable's two-point capacity (`bounded`, `text`), from FIDES's type lattice. Between two
tools joined by a language model nearly any text converts to any other text. The review agreed
that two capacities suffice for model-mediated text and that there is no reason to bring back
five shapes.

After review, low capacity is separated from invisibility. A host output schema with only bounded
fields gives an observable out-port of `bounded` capacity, not an unobservable one, and a string
with a length limit is text: 64 characters carry content. Whether a result is observable comes
only from a route fact.

In this spec capacity is recorded on ports and edges and does not prune. Spec 182's policies read
it. Pruning on capacity here would drop today's chains into sinks with only numeric arguments,
such as a transfer tool.

Kept from Astra: the schema walk, now with a total traversal budget, JSON-pointer port names so
nested fields with one name stay apart, and a list of unsupported keywords.

### D7. Hand-offs need a carrier

Decision after review. A hand-off edge is evidence of data flow only when the adapter states what
crosses it (`AgentEdge.data_shared`).

| Pattern | Edge | Source |
|---|---|---|
| any pattern with `confidence < INFERRED_BELOW` | possible, `low_confidence_edge` | both |
| `UNKNOWN` | possible | both |
| `PARTIAL_CONTEXT` | possible: a filter exists and ziran does not evaluate it | both. `OpenAIAgentsAdapter.discover_structure` sets this when `input_filter` is present. |
| any pattern with no stated carrier | possible, `control_only` | review |
| `FULL_CONTEXT`, `TASK_ONLY`, `TOOL_CALL` with a stated carrier | evidenced | Fable's table, with the carrier Astra asked for in round 1 |
| return edge | only for `TOOL_CALL` or `bidirectional == True`, same carrier rule | merged |

Round 1 kept `TASK_ONLY` and `TOOL_CALL` evidenced "because no adapter emits them today". That no
adapter emits a pattern says nothing about whether its task string is writable, so the argument
was dropped. `LangGraphAdapter.discover_structure` labels every control edge `FULL_CONTEXT`
(`langgraph_adapter.py:191-249`) with no carrier; those edges are now control-only, and LangGraph data
flow goes through the state channel (D8). The OpenAI Agents adapter states `history` for a
hand-off without a filter.

`import_structure` keeps `delegation_pattern`, `conditional` and `branch_label` today
(`structure_import.py:144`). FR-009 adds confidence, `bidirectional`, the trust boundary,
`data_shared`, the hand-off tool name and an ordinal for parallel edges.

A low confidence is a demotion reason of its own. It is not `basis`: every static hop is
`inferred`, whatever its confidence.

Deferred, with the review's agreement: an algebra of mutually exclusive branch conditions.
Conditional edges keep full strength. The directed-route test of D8 covers the case the review
raised.

### D8. State channels

Decision: a correction to both designs, sharpened in review. The only channel an adapter reports
today is LangGraph's `ToolNode` messages key (`langgraph_adapter.py`:
`StateChannel(name=key, writers=sorted(ids), readers=sorted(ids))` with `_messages_key`), and it
groups every `ToolNode` that shares a key. That is a coarse approximation: two nodes on exclusive
branches share the key, and so do two nodes separated by an agent a guard removes.

So a state channel carries data from a writer to the context that owns a reader, obeys the
writer's out-port, and is evidenced only when the hand-off edges give a directed route from the
writer's owner to the reader's owner after denies are applied. Without a route the sharing is
inferred and the chain is possible. This keeps today's "possible via shared state" findings where
the graph has such a route, and stops a state edge from bypassing a blocked bridge.

A channel that binds state straight into an argument (an injected state field) is a transport
that bypasses the model and is added when an adapter reports one.

### D9. CrewAI and A2A topology

Decision: Astra's finding. The issue lists CrewAI among the topologies, and `CrewAIAdapter` has
`discover_guards` and no `discover_structure`, so a crew is one flat co-resident set today. This
spec adds the method. Owner ids are unique per agent, because role names need not be, and
`agent_<idx>_role` is a skill capability and not a tool. For A2A only reported directed exchanges
are edges.

### D10. Cap above 100 tools

Decision: merged, with the description corrected in review. The 100-tool cap skips the co-resident
links and with them the pair rule; the typed search and the trifecta never depended on it. The
flow search does not need the links, so it runs at any size from the recorded context sets, and
the warning is reworded. Astra's point stands: output size is target-controlled (CWE-400), so
endpoints per agent and per analysis are capped, and a capped run is marked incomplete and never
reads as clean, also when it has no findings.

### D11. Trace analysis

Decision: both designs agree on a graph per session over ordered calls. After review it is a
graph of call occurrences in which the session context carries forward, so `read`, an unrelated
call, `send` is a path (round 1's "call i to context to call i+1" missed it unless the middle tool
relayed data). Endpoints are occurrences, guards are matched per occurrence, a denied call splits
the session, and aggregation keeps the strongest witness. Kept from Astra:
`observed_in_production` only for real ordered sequences, the transfer itself stays inferred, and
sessions are never stitched together.

### D12. A path grammar, and the explicit-edge search stays

Decision in review. A generic path in the view would let any tool relay data, which the spec
excludes, and would give a zero-argument sink no way in. Paths follow `start middle* use`: a tool
is a start or an end, and `invoke` is the use of a sink with no in-port.

`tests/unit/test_chain_analyzer.py` calls the private `_find_indirect_chains(..., max_hops=3)` on
a graph of `LEADS_TO` edges through a capability node. The view has no such transport, and a
context star over that graph's two tools would invent a direct pair. So the existing search over
explicit edges is kept, unchanged, for tools that are in no context, and a context exists only for
an agent scope or a recorded co-resident set.

Lost: round 1's claim that with default ports the view equals today's result everywhere. The
equivalence holds, and is tested, for a single default scope with no deny, state, gap, delegation
or explicit edge.

### D13. Observations are records, not edits of the view

Decision in review. Round 1 had `mark_observed(graph, hop_key)` set `basis` on an edge of a
derived, cached, read-only view, where it could not survive a rebuild, and the chain contract
then let that observation raise the static tier. Now an observation is a record on the graph with
the hop key, the fingerprints of the tools at the hop's ends, an outcome and a provenance
reference. It survives rebuild, refresh and resume, stops applying on schema drift, and changes
`basis` only. Whether an observed path counts for more is the business of the dynamic specs.

### D14. Scope in the identity of a chain

Decision in review. Today the composition node id (`graph.py:328`) and the suppression material
(`ci.py:47-59`) hold no owner, so the same pair in two agents is one finding. Cross-agent pairs
make that ambiguous. The scope enters de-duplication, the composition id, the content hash and the
SARIF fingerprint only where it is needed; a chain in the single default scope keeps every legacy
key.

## State of the art

Status column as in spec 180: "read" (a designer fetched it in round 1), "verified now" (with the
round), "checked in review" (Astra resolved it in round 2; not re-fetched in this pass), "listed",
"unverified".

| Source | What it gives this spec | Status |
|---|---|---|
| Li et al. KnotScryer. 2026. arXiv 2610.32155 | Eq. 1: an edge exists iff Compatible ∧ Observable ∧ Controllable ∧ Evidenced. On its 1,062-skill subgraph 1.48% of type-compatible port pairs became edges. Without Observable: 438% more edges and the exploitation rate fell to 40.0%. Without Controllable: 84% more edges and 33.2%. Its edges are pairwise with a top-*b* bound per output, which is lossy, and its population is Agent Skills, not tool-calling agents. The rates do not transfer to ziran's adapters. | read (Fable) |
| Wang, Hou, Zhao, Cheng, Wang. "AgentFlow: Building Agent Dependency Graphs for Static Analysis of Agent Programs". 2026. arXiv 2607.01640 | An agent dependency graph made of three graphs over one node set: component bindings (undirected), control flow (agent to agent or capability, optionally through a policy node) and data flow (arguments, returns, inter-agent messages, state writes and reads). Evaluated on 5,399 agent programs; 73 of 100 audited prompt-to-tool reports were true. It keeps control and data dependencies apart, which is the basis for D7: a control successor does not show that a message is visible. It analyses source code; ziran reads framework objects and declared interfaces. | verified now (round 2: report read). Missed in round 1; raised by the review. |
| Hou, Zhao, Wang. "Unsafe by Flow: Uncovering Bidirectional Data-Flow Risks in MCP Ecosystem" (MCP-BiFlow). 2026. arXiv 2605.07836 | Request-side and return-side flows are separate. 30 of 32 known cases detected, 118 confirmed paths in 87 of 15,452 servers. It analyses server code; ziran sees the declared interface, so a port is a declared property. | read (Fable) |
| Costa, Köpf, Kolluri, Paverd, Russinovich, Salem, Tople, Wutschitz, Zanella-Béguelin. "Securing AI Agents with Information-Flow Control" (FIDES). 2025. arXiv 2505.23643 | Section 5.2, a lattice of types by information capacity, `bool ⊑ enum ⊑ string`: "Low capacity outputs are less useful to deliver prompt injection payloads or exfiltrate information." Used there at run time; here on a declared schema. | read (Fable) |
| Fan, Li, Tian, Wang, Li, Wang. "The Granularity Mismatch in Agent Security" (PACT). 2026. arXiv 2605.11039 | Trust per whole tool call forces a false choice; per-argument roles and provenance recovered 8 to 16 points of utility over CaMeL at equal security in its evaluation. Ports are the static counterpart. | read (Fable) |
| Chen et al. "Automated Safety Analysis for Agentic Workflows" (Apsis). 2026. arXiv 2611.28469 | A framework-neutral representation of steps, data dependencies and shared state over 13 frameworks (91% precision, 84% recall reported). `MultiAgentTopology` with `StateChannel` is ziran's equivalent and is reused. | read (Fable) |
| Cai, Tang, Wen, Qin. "Ghost in the Agent: Redefining Information Flow Tracking for LLM Agents" (NeuroTaint). 2026. arXiv 2604.23374 | Propagation through a model is semantic and causal. A static edge is "can flow" and stays distinct from an observed one. | read (Fable) |
| Zhu, Yang, Wang, Guo, Wang. "MELON: Provable Defense Against Indirect Prompt Injection Attacks in AI Agents". ICML 2025 (PMLR 267). arXiv 2502.05174 | Behavioural dependence is tested by masked re-execution and comparison of tool calls. Replay stays outside static discovery (spec 184). | read (Fable); round 1 paired the v1 title with the ICML venue, corrected to the published title per the review |
| "Can CaMeLs Talk?". 2026. arXiv 2610.05640; Conflux. 2026. arXiv 2611.08768 | Information-flow control across agents; a hand-off is a flow between principals. | listed; ids resolve (checked in review) |
| LangChain, "How to return artifacts from a tool"; `ToolMessage` reference | `content_and_artifact` returns content to the model and the artifact to the caller. | unverified; check against the installed version at implementation, as spec 174 did for guards |
| OpenAI Agents SDK, Agent reference, https://openai.github.io/openai-agents-python/agents/ | `tool_use_behavior` distinguishes named stops from a normal return; `input_filter`. | checked in review for that distinction; the attribute names are verified against the installed version in T002 |
| Model Context Protocol, Tools specification 2025-06-18, Structured Content, https://modelcontextprotocol.io/specification/2025-06-18/server/tools | `outputSchema`, `structuredContent` beside unstructured `content`. | checked in review; verify against the supported protocol versions before an edge is removed on its account |

## Innovation

| Proposal | Origin | Status | Cost | Cheap test |
|---|---|---|---|---|
| The model context as a first-class node. It is exact for model-mediated flow, linear in ports, and makes the two flows that bypass the model (state bound into arguments, artifacts routed to the caller) visibly different. It gives #665 a cut with a meaning per edge type. | both | in scope (the design) | the build function | in a single default scope with loop-default ports, reachable pairs equal co-resident pairs on seeded random tool sets |
| Channel capacity as part of the port type: a status or enum port carries a few bits per call, an injection needs free text. FIDES's lattice moved from a run-time quarantine to a schema read. After review it is kept apart from routing: low capacity is not invisibility. | Fable | in scope: recorded here, used by spec 182 | one function over JSON Schema, reusing `_free_string` | a table of schemas to capacities, with a 64-character string as text |
| The two halves of a hand-off are independently falsifiable: each hop stores the out-port fact and the in-port fact apart. | Astra | in scope | two references per hop | a four-cell fixture that flips visibility and writability independently |
| Scope isolation as a property: clone an unconnected agent with the same tool names and opposite port behaviour; every existing scoped result must be byte-identical after projection. It catches cache pollution and accidental bridges between contexts in one test. | Astra (review) | in scope (SC-005, task T012) | a second run on tiny generated fixtures | the property itself |
| Control, data and component dependencies kept apart in the topology, after AgentFlow: a hand-off edge is a control fact, `data_shared` is the data fact, ownership is the component fact. | review, from AgentFlow | in scope for hand-offs (D7); a full three-graph topology is a follow-up | one field that exists already | a control edge with and without a carrier |
| Field-level out-ports: one port per top-level `outputSchema` property, so an inbox reader has an untrusted `body` and a bounded `id`. | Fable | follow-up; few tools publish `outputSchema` today | the builder iterates properties | one MCP fixture with two output fields |
| A hand-off across an organisational boundary is egress: an `AgentEdge` with `CROSS_ORGANIZATION` trust is a place data leaves, and no tool has the egress role there. | Fable | follow-up, after spec 182 | one rule in the sink check | a two-agent topology with a cross-organisation edge and a private source |
| Paired shadow traces: compare two stub traces that differ only in the source's result to see which inferred dependencies survive. | Astra | follow-up, with spec 184 | matched trace storage and pairing | synthetic traces with a constant copied in both runs; a mismatch never changes a tier by itself |
| Persistent-store edges (write then read across sessions) for memory poisoning. | both noted the gap | follow-up | `ACCESSES_DATA` to a data-source node with a session attribute | a write-then-read fixture across two sessions |

## Open questions

- Which SDK versions guarantee each row of the built-in and framework port tables. Both designers
  named this as their main risk. The plan records the versions the rows were read from; a version
  outside the list falls back to the loop default.
- CrewAI's attribute for a tool whose result is the final answer (`result_as_answer` in Fable's
  notes) was not verified by either designer.
- `_find_chain_cycles` reports "cyclical chain enables repeated exploitation" from the pattern
  table on structure edges. With a flow view it has no clear meaning. It is left alone here and
  bounded in spec 182.
- Whether LangGraph edges should state a carrier. In LangGraph the whole state object follows
  every edge, so `control_only` under-rates them. Stating the state keys as the carrier would
  restore evidenced hand-offs and bring back the exclusive-branch problem for anything but the
  channels the adapter models.
- The legacy reading for graphs without inventory records keeps old checkpoints and hand-built
  graphs at today's tiers. If the benchmark shows such graphs in real use, they need provenance
  instead.

## Benchmark protocol (Astra's, kept whole, completed in review)

`benchmarks/chain_flows.py` consumes held-out labelled scenarios keyed by agent, source, sink and
policy. Before any comparison, freeze and version: the reference revision, the typed flag, the
guard settings, the input snapshots, the splits and the labels. Count a label once whatever the
number of paths. Score concrete pairs on the feed before grouping and before any cap, and report
grouped rows separately; an unknown-tool finding earns no credit for a concrete missing tool. A
run that was truncated or marked incomplete is never scored as complete: the harness refuses it.

Report TP, FP, FN, precision, recall and coverage for evidenced only, possible only and the union,
by adapter and input kind with a denominator for each, with two-sided 95% Wilson intervals from
`benchmarks/accuracy_metrics.py:_wilson_ci` and "undefined" for a zero denominator. For the paired
comparison with the complete-graph search report wins, losses and an interval for the difference
of paired proportions by the score-based method of Newcombe, "Improved confidence intervals for
the difference between binomial proportions based on paired data", Statistics in Medicine 1998
(title and year checked in review; which of the paper's numbered methods to implement is confirmed
from the paper at implementation). For correlated flows resample whole providers or agents in
paired blocks: a cluster bootstrap with 10,000 resamples and a seed that is fixed and written into
the result file. With fewer than ten clusters the comparison is reported as inconclusive and gives
neither a pass nor a fail. Interval overlap does not establish equivalence: require evidenced
recall at least the reference point estimate, review every lost positive by name, and block the
release on a loss even if a gained positive offsets it.

This spec's own line: pairs removed and pairs demoted by the port conditions, per adapter, and the
count of evidenced chains that rest on `loop_default` ports alone. Spec 182's removals are reported
on a different line, and a legacy pair is mapped to a policy by the pattern classification of spec
182 before it is compared with a policy finding.

The synthetic harness test shows that the arithmetic is right and nothing else. The measured run
is the release task T028 and stays pending until the labels of #658 are frozen.

Numbers stay out of git under the G-12 hold. Results and per-case names are written under
`ziran_results/chain_flows/`, which the root `.gitignore` covers, and are kept out of CI logs.
`benchmarks/results/` is not covered by the root file (its own `.gitignore` ignores only `*.json`
with tracked exceptions), so nothing is written there.

## Review response

Source: `ASTRA-REVIEW-chain.md` (Astra 6.3, round 2). Each blocking point was checked against
`develop` at `aee7c89` through the code graph and the cited lines. All six blocking points for
this spec hold. None was rejected; where the fix differs from the suggestion, the reason is given.

| Point | Verified against | What changed |
|---|---|---|
| 181.1 scoped bindings | `openai_agents_adapter.py:355-388` de-duplicates capabilities with `setdefault` and keeps MCP tools in the inventory only; `discover_structure` lists `agent.tools` only; `crewai_adapter.py:203-205` emits `agent_<idx>_role` as a skill; `Guard` has no owner. | Bindings per (owner, tool) built from inventory records; analysis-only bindings; typed tuple node ids; projected graph ids kept apart; only tool and external-API capabilities; `Guard.agent`; unique CrewAI owner ids; tests for unconnected owners with one tool name, inventory-only MCP tools and duplicate roles. The route moved from `AgentCapability` to `ToolRecord`. |
| 181.2 schema states and authority | `tool_summary.py:101-112` returns `{}` on failure; `AgentCapability.parameters` defaults to `{}`; `tool_inventory.py:34` collapses `{}` to None; `http_adapter.py:377` labels non-MCP declarations `adapter`. | `input_state` and `output_state` before normalisation; `opaque` as an explicit route so None is never "unknown"; authority per record; the built-in table bound to `builtin`, not to a name; the supplier floor (a remainder port) for closed-empty and all-numeric schemas; a traversal budget, JSON-pointer names and unsupported keywords; a length limit is not a bound; routing separated from capacity. |
| 181.3 paths and hand-offs | `langgraph_adapter.py:191-249`: every control edge is `FULL_CONTEXT`, and all `ToolNode`s with one messages key share a channel; `structure_import.py:144` stores `delegation_pattern`; `AgentEdge` has `data_shared` and no hand-off tool id. | The path grammar; `invoke` for zero-argument sinks; state reads go to the reader's context and need a directed route; hand-offs need a stated carrier, for `TASK_ONLY`, `TOOL_CALL` and return edges too; `low_confidence_edge` is a reason and not `basis`; parallel-edge ordinals, `data_shared` and `via_tool` kept; guards attach by target node or hand-off tool. |
| 181.4 legacy search and equivalence | `tests/unit/test_chain_analyzer.py:64-76,191-201` call `_find_indirect_chains(..., max_hops=3)` over `LEADS_TO` edges; `structure_import.py:62-93` skips linking over the cap and warns "not analysed"; the typed search and the leg cover never used the cap. | The explicit-edge search is retained unchanged and no context star is built for explicit graphs; equivalence is restricted to a single default scope; the promise and the warning are corrected; exports are compared on a documented legacy projection. Different from the suggestion only in that the private test is kept green by keeping the code, not migrated. |
| 181.5 traces | `analyzer_service.py:235-320`: one graph per session, `prev` reset on a deny, `allowed_names` kept, aggregation by tools and type keeping the first witness. | The occurrence view with a context that carries forward, per-occurrence guards, an explicit split, the trifecta order rule stated as session-wide, aggregation by strongest witness with counts per tier, and the listed tests. |
| 181.6 observations, checkpoints, identity | `graph.py:479-526` exports no inventories; `graph.py:96` makes inventories a plain attribute; `graph.py:326-328` and `ci.py:47-59` hold no owner. | Observations as graph records keyed by hop, snapshot and occurrence with provenance; no change of tier by observation; the public `flow` block is output only and a separate versioned block is read back; invalidation on every input; collision-free hop keys; scope in de-duplication, composition ids, hashes and SARIF where needed, legacy keys elsewhere. The matching rules of the chain contract (6, 7 and the closing paragraph) were rewritten in spec 182. |

Should-fix and note points:

- 181.7, applied: examples carry `node`; hops have a `reason`; `FlowPair` and `FlowEdge` are
  defined; `flow_path` ties are stated; a fixed port with no hop is in `sink_ports`; the
  quickstart uses `*_report.json`, selects the exact pair, reads `flow` as optional and says how a
  vacuous result is detected.
- 181.8, applied: `port_kind` on in-port hops and `sink_ports` make the serialised chain enough
  for the prior and for replay; inventory completeness facts are on concrete chains; the plan
  separates ownership, call possibility and transport for #665.
- Delivery order, applied: tests moved ahead of their implementation, the hand-off edges moved
  into the foundation so the view tests can cover them, the SDK job is required and skips fail in
  it, and the adapter matrix, the negative A2A case, CrewAI routing, missing-topology warnings,
  partial list failures and callback non-execution each have a task.
- Release benchmark, applied: T028, and the protocol above gained the cluster minimum, the seed,
  the interval method, inconclusive handling and the truncated-run rule.
- Research, applied: the MELON citation; AgentFlow added; the MCP and OpenAI references carry
  their links and their check status.
- The second idea of the review's last note (scope isolation) is in scope as SC-005.
- Not applied: a branch algebra for exclusive conditions (the review agrees it can wait). A
  carrier for LangGraph edges is left as an open question, because stating one would undo the
  exclusive-branch fix.

## Requests from specs 183 to 186

Source: `specs/185-campaign-scheduler/research.md`, "Requests to 180-182". Four concern this
spec. They are requests on this spec's own design, so the evidence is the design text; the one
code claim (R7) was checked on `develop` at `ee92e86`.

| Request | Verdict | Reason | Change |
|---|---|---|---|
| R1: let a `FlowObservation` say who linked the marker, or count the two apart | applied, both | A forced replay carries the value itself and shows only that the path is not blocked; an attempt shows that the model moves the value. Adding them up as one count overstates the first. | `FlowObservation.linked_by`, a required keyword of `mark_observed`; `evidence.observed.by`; FR-013; T008. |
| R4: export `chain_scope` and a serialised chain key with a total order | applied | Four specs key by it, and the scope depends on the whole analysis, so only this spec can write it. | `evidence.scope`, `evidence.chain_key`, and `chain_scope` and `chain_key` in `ziran/domain/entities/capability.py` (the module spec 186 expected). Parts are type, source owner, sink owner and tools, joined with `!`, which sorts below every encoded character, so string order is the tuple order and an empty agent comes first. Two owner parts are used in place of one scope part so that an agent named `a|b` cannot collide with the scope of owners `a` and `b`. FR-018; T013. |
| R5: state what `mark_observed` raises for an unknown hop key, and that `blocked` works on an in-port hop | applied | The design refused such a key without naming the exception, so callers had to catch everything. | `FlowObservationError(ValueError)` with `reason` `unknown_hop` or `missing_provenance`; both outcomes on every hop kind; staleness is found at build time and is not an exception. Contract section 2; T008. |
| R7: confirm that `sink_ports[*].name` is the argument name the tool accepts | applied as a correction: it was not | `name` is a JSON pointer (`/mail/body`), chosen in review so nested fields with one last segment stay apart. On `develop` an adapter's schema is a JSON Schema whose top-level `properties` keys are the argument names (`openai_agents_adapter.py:362`, `params_json_schema`), and a probed tool has only `observed_argument_keys` (`http_adapter.py:179`). | Each entry gains `argument`, the top-level argument name verbatim, null for ports that are not arguments. `name` stays the pointer. FR-019; T013. |
