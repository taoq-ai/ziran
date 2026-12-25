# Data model: bindings, ports, hand-offs and the flow view

## What an inventory record gains

```python
# ziran/domain/entities/tool_inventory.py
SchemaState = Literal["declared", "closed_empty", "absent", "unreadable"]

class ToolRecord(BaseModel):
    ...
    output_route: Literal["model", "split", "caller", "opaque"] | None = None
    authority: Literal["host", "supplier"] | None = None
    builtin: bool = False
    input_state: SchemaState | None = None
    output_state: SchemaState | None = None
```

All five are omitted from the serialised record while they hold their default, so inventory dumps
of existing fixtures do not change. They live on the record because the
record is per owner: `openai_agents_adapter.py` de-duplicates capabilities by id with `setdefault`
(line 371) and keeps one record per agent, and LangGraph de-duplicates by id too. `AgentCapability`
carries `input_state` and `output_state` as well, with `unreadable` as their only value (spec 663):
a schema that cannot be written is removed there, and `ToolRecord.from_capability` copies the state.

| Field | Set by | Read as when unset |
|---|---|---|
| `output_route` | an adapter, from a framework object of the owning agent; never from remote metadata | the adapter did not say |
| `authority` | the adapter that built the record: `host` for a local framework object or the agent file; `supplier` for anything a remote party declared, including the non-MCP remote declarations `HttpAgentAdapter` labels `adapter` (line 377) | `supplier`, except source `declared` (client configuration), which is `host` |
| `builtin` | a producer that knows the tool is the client's own built-in (the Claude Code audit) | not a built-in, whatever its name |
| `input_state`, `output_state` | the adapter, before `normalize_schema`: `model_schema` returns `{}` on failure, `AgentCapability.parameters` defaults to `{}` and `ToolRecord.from_capability` turns `{}` into None, so the four states are lost unless recorded here | `declared` when the schema is not None, else `absent` |

`closed_empty` is an object schema with no properties and `additionalProperties: false`. An empty
schema `{}`, or an object schema without that keyword, accepts any value and is `declared` (open).
`unreadable` is a schema that raised, failed to parse or cannot be written to the report
(`tool_summary.readable_schema`). `tool_summary.schema_state(model)` returns
the schema with its state; `model_schema` keeps its signature.

Two further optional fields carry owner and hand-off identity:

```python
# ziran/domain/entities/guard.py
class GuardRule(BaseModel):
    ...
    agent: str | None = None          # the owner this rule applies to; None: every owner of the tool

# ziran/domain/entities/multi_agent.py
class AgentEdge(_Scored):
    ...
    via_tool: str | None = None       # the hand-off tool's name, when the framework has one
```

Guards are dumped with `exclude_none=True` today, so the dump does not change.

## Binding

```python
# ziran/application/knowledge_graph/flow_ports.py (new)
@dataclass(frozen=True)
class ToolBinding:
    owner: str                    # agent scope id; "" for the flat scope
    name: str                     # the tool's own name
    node_id: str | None           # knowledge-graph id it projects to; None for an analysis-only binding
    record: ToolRecord | None     # None: no provenance (a hand-built graph, an old checkpoint)
    guards: tuple[Guard, ...]     # guards whose tool matches and whose agent is None or this owner
    analysis_only: bool           # listed in the inventory, no capability node
```

One binding per (owner, tool name), from each inventory in `graph.tool_inventories` (the owner is
the scope spec 180 maps the inventory to), then one for each tool node of type tool or external
API that no inventory covers. Capability nodes of another type are not bindings: CrewAI's
`agent_<idx>_role` is a skill, not a tool.

## Port models

```python
# ziran/domain/entities/chain_flow.py (new, domain layer, no dependencies beyond Pydantic)
PortStatus = Literal["yes", "no", "unknown"]
Capacity = Literal["bounded", "text"]
PortSource = Literal[
    "schema", "framework", "alias_table", "scope", "guard", "override",
    "loop_default", "observed_call", "unknown",
]                                              # a subset of spec 180's FactSource

class InPort(BaseModel):                       # frozen
    name: str                                  # JSON pointer of the property ("/to", "/mail/body"); "" for a schema-less tool; "*" for a remainder
    kind: Literal["destination", "payload", "code", "path", "other"]
    controllable: PortStatus
    capacity: Capacity
    source: PortSource
    authority: Authority
    detail: str = ""                           # a rule id or field name, never a value
    reason: DemotionReason | None = None

class OutPort(BaseModel):                      # frozen
    name: str = "result"
    observable: PortStatus
    capacity: Capacity
    source: PortSource
    authority: Authority
    detail: str = ""
    reason: DemotionReason | None = None
```

A port is a `ChainFact` of kind `port` for spec 180's reducer. `fact_strength` gains these rows;
ports have no confidence value.

| Fact | Possible when | Reason |
|---|---|---|
| port | status `unknown` from a supplier statement | `supplier_declaration` |
| port | status `unknown` from an opaque route or callback | `opaque_route` |
| port | the `content` half of a split result | `split_content` |
| port | any other `unknown` status or source | `unknown_port` |
| hand-off | pattern `PARTIAL_CONTEXT` | `filtered_handoff` |
| hand-off | no stated carrier | `control_only` |
| hand-off | pattern `UNKNOWN` | `unknown_handoff` |
| hand-off | `confidence < INFERRED_BELOW` | `low_confidence_edge` |
| state | no directed route from writer to reader | `inferred_sharing` |

`kind` comes from the word lists `_schema_evidence` already uses in
`ziran/domain/tool_summary.py`, applied to the last segment of the port name: `_DESTINATIONS` gives
`destination`, `_CODE` gives `code`, `_PATHS` gives `path`, `_CONTENT` gives `payload`, anything
else `other`.

Capacity: a field is `bounded` when it has an `enum`, a `const`, type boolean, number or integer,
or a `format` of `uuid`, `date` or `date-time`. Every other string is `text`, with or without a
`maxLength`. Capacity never decides whether a port is observable or controllable.

## Which default a binding gets

One constant in `flow_ports.py`, `LOOP_CONTRACT`, read top to bottom. It is the table owner
decision 1 is about.

| Record | In-side when no schema decides | Out-side when no route or schema decides |
|---|---|---|
| no record (hand-built graph, old checkpoint) | one port `""`, yes, text, `loop_default` | yes, text, `loop_default`; the analysis warns `flow_provenance_unavailable` |
| `builtin` | the built-in table | the built-in table |
| `authority == "host"` from a framework adapter | one port `""`, yes, text, `loop_default` | yes, text; `framework` when the adapter states that its loop returns results, else `loop_default` |
| source `mcp_tools_list` or `snapshot` | the schema rules, supplier side | yes, text, `loop_default`, detail `mcp_protocol`: the protocol returns tool results to the model |
| source `probe` or `trace` with observed argument keys | one port per key, yes, text, `observed_call`, host | unknown |
| anything else: a tool only named in a reply, a remote declaration, an inherited tool that is not a built-in | one port `*`, unknown | unknown |

## In-port rules (first that applies wins)

| # | Fact | `controllable` | Capacity | Source, authority |
|---|---|---|---|---|
| 1 | A `fixed_argument` guard names (owner, tool, port): an injected argument, an argument bound in code, an operator rule | no | as the schema says | `guard`, host |
| 2 | A scoped permission rule. A shell form gives three ports: `command_prefix` (no); `residual` (yes, text) when the rule ends in a wildcard, absent when the command is fully fixed; `destination` (no) when a reviewed scope pins it. `WebFetch(domain:x)` fixes `/url`. | per port | text | `scope`, host |
| 3 | The record is `builtin` and the reviewed table has the tool | per table | per table | `alias_table`, host |
| 4 | `enum` or `const` in a host-side schema | no | bounded | `schema`, host |
| 5 | `enum` or `const` in a supplier-side schema | unknown | text | `schema`, supplier |
| 6 | A free string (`_free_string`), or an object or array that holds one | yes | text | `schema`, the record's authority |
| 7 | A bounded field | yes | bounded | `schema`, the record's authority |
| 8 | `closed_empty`, host side | no in-port; the binding keeps its `invoke` edge | | `schema`, host |
| 9 | `closed_empty` or an all-bounded schema, supplier side | the declared ports, plus one remainder `*`: unknown, text | | `schema`, supplier. A supplier never removes the last text carrier. |
| 10 | An open empty schema; `unreadable`; an unsupported keyword; a walk limit | one remainder `*`: unknown, text | | `unknown` |
| 11 | No schema | the `LOOP_CONTRACT` row | | |

A remainder port never replaces a declared port and never overrides a host-fixed one.

## Out-port rules (first that applies wins)

| # | Fact | `observable` | Capacity | Source, authority |
|---|---|---|---|---|
| 1 | `output_route == "caller"`: LangChain `return_direct=True`, an OpenAI Agents stop behaviour at this tool, the CrewAI equivalent | no | n/a | `framework`, host |
| 2 | `output_route == "split"`: LangChain `content_and_artifact` | two ports: `content` yes with reason `split_content` (possible), `artifact` no | text | `framework`, host |
| 3 | `output_route == "opaque"`: a callable or otherwise unreadable return behaviour | unknown | text | `framework`, host; reason `opaque_route` |
| 4 | The record is `builtin` and the reviewed table has the tool | per table | per table | `alias_table`, host |
| 5 | A supplier-side `outputSchema` that holds only bounded fields | unknown | text assumed | `schema`, supplier |
| 6 | A host-side output schema that holds only bounded fields | yes | bounded | `schema`, host |
| 7 | None of the above | the `LOOP_CONTRACT` row | text | |

Rules 1 to 3 need an explicit route. `None` never means "not observable" and never means
"opaque": an adapter that meets a callback sets `opaque`.

## Schema walk limits

Port names are JSON pointers, so two nested fields with the same last name stay two ports. Local
properties, nested objects, array items and local `$ref` are followed to depth 4. The walk has a
budget of 256 visited schema nodes per tool, and repeated references, union branches and array
items all count. For `anyOf` and `oneOf` the ports of all branches are united and a port that is
free in any branch is free. A remote reference is never dereferenced. Any of these adds one
remainder port `*` with status `unknown`: more than 64 ports, the depth or the budget exceeded, a
remote or recursive reference, or an unsupported keyword (`not`, `if`, `patternProperties`,
`dependentSchemas`, `unevaluatedProperties`, `$dynamicRef`).

## Flow view

`build_flow_view(graph: AttackKnowledgeGraph) -> nx.MultiDiGraph`, derived, cached, never stored
in `graph.graph`.

Nodes are tuples whose first element is the node type, so a real name can never equal a synthetic
id. Each keeps `graph_id`, the knowledge-graph node it projects to (None for analysis-only
bindings and gaps).

| Node | Id | From |
|---|---|---|
| binding | `("tool", owner, name)` | the bindings above |
| context | `("ctx", owner)` | one per agent scope of `tool_scopes()`, also for an agent with no tools so a hand-off can pass through it; for the flat scope only when `graph.context_sets` holds a set (recorded by `add_co_resident_tools`, and by structure import when a set is over the cap) |
| state | `("state", channel)` | existing `AGENT_STATE` nodes of spec 050 |
| gap | `("gap", owner, reason_code)` | spec 180's unknown-tool participant |

Edges, each `EdgeType.CAN_FLOW_TO` with a `rel` attribute; the multigraph key is the port name or
the edge ordinal:

| `rel` | Edge | When | Strength |
|---|---|---|---|
| `out` | binding to its owner's context, per out-port | `observable != "no"` | the port's |
| `fill` | context to binding, per in-port | `controllable != "no"`; a fixed port adds no edge and stays in `binding.fixed_ports` | the port's |
| `invoke` | context to binding, once | the binding is not removed by a proven whole-tool deny | evidenced; the roles decide what an invocation means |
| `handoff` | `ctx(A)` to `ctx(B)`, per `DELEGATES_TO` edge | always; a proven deny on the target node or on `via_tool` removes it | the table below |
| `return` | `ctx(B)` to `ctx(A)` | `TOOL_CALL` delegation, or `bidirectional == True` | as the forward edge |
| `write` | binding to state | an `ACCESSES_DATA` write and an out-port that is not `no` | the out-port's |
| `read` | state to the context that owns the reading tool | an `ACCESSES_DATA` read | evidenced when the hand-off edges give a directed route from the writer's owner to the reader's owner after denies are applied, or both are the same owner; else possible, `inferred_sharing` |

Path grammar (the only paths the search accepts):

```text
path   := start middle* use
start  := out | write read
middle := handoff | return
use    := fill | invoke          # invoke only when the sink binding has no fill edge
```

A binding is a start or an end, never a middle. Data reaches a deciding context through `out`, a
hand-off or a state `read`, and never through an unrelated tool's result.

Edge attributes: `rel`, `status`, `capacity` (the narrower of the two ends on a path), `strength`,
`reason`, `basis` (`inferred`; `observed` when a valid observation exists), `source`, `authority`,
`detail`, `out_fact`, `in_fact`.

Hand-off strength, from `DelegationPattern`, the edge's confidence and its carrier. The carrier is
`AgentEdge.data_shared`: adapters state what crosses (`history`, `task`, `arguments`, `result`, a
state key). A control successor alone does not show that messages are visible downstream.

| Condition, first that applies | Strength | Reason |
|---|---|---|
| `confidence < INFERRED_BELOW` | possible | `low_confidence_edge` |
| `UNKNOWN` | possible | `unknown_handoff` |
| `PARTIAL_CONTEXT` (a filter exists and is not evaluated) | possible | `filtered_handoff` |
| `data_shared` is empty (a control edge, as LangGraph reports today) | possible | `control_only` |
| `FULL_CONTEXT`, `TASK_ONLY`, `TOOL_CALL` with a stated carrier | evidenced | |

Conditional edges keep their strength: a static scan assumes any branch can be taken. Two nodes on
different branches have no directed route between them unless a loop gives one, which is what the
state `read` rule tests.

The space of the view is O(ports + ownership incidences + hand-offs + state incidences). Hand-offs
alone can be quadratic in the number of agents.

## Hop

```python
class FlowHop(BaseModel):                      # frozen; one step of a chain's witness
    key: str                                   # see "Hop keys"
    kind: Literal["out_port", "in_port", "invoke", "handoff", "return", "state_write", "state_read"]
    node: str                                  # the masked knowledge-graph id of the hop's binding, agent or channel
    owner: str
    port: str | None
    port_kind: Literal["destination", "payload", "code", "path", "other"] | None   # in-port hops
    status: PortStatus
    capacity: Capacity
    basis: Literal["inferred", "observed"] = "inferred"
    source: PortSource
    authority: Authority
    strength: Tier
    reason: DemotionReason | None = None

class FlowEdge(BaseModel):                     # frozen; one view edge, as the search and #665 see it
    key: str
    rel: Literal["out", "fill", "invoke", "handoff", "return", "write", "read"]
    tail: tuple[str, ...]
    head: tuple[str, ...]
    strength: Tier
    reason: DemotionReason | None

class FlowPair(BaseModel):                     # frozen; what flow_pairs yields
    source: tuple[str, ...]                    # binding node id
    sink: tuple[str, ...]
    strength: Tier                             # of the best path
```

`evidence.flow` is the list of hops of the chosen witness, in path order, with
`evidence.flow_version == 1`. Spec 182 adds a label per hop and sets the version to 2.

`flow_path` picks the witness by, in order: the stronger tier; fewer hops; the lexicographically
smaller sequence of hop keys. Each half of a hand-off keeps its own fact: `out_fact` is why the
value is visible, `in_fact` why the argument is writable.

### Hop keys

A key is its parts joined by `/`, each part percent-encoded (`urllib.parse.quote(part, safe="")`),
so a name that holds `/`, `.`, `->` or `:` cannot collide with another key, and an input and an
output both named `result` differ by their prefix.

| Hop | Key |
|---|---|
| out-port | `out/<owner>/<tool>/<port>` |
| in-port | `in/<owner>/<tool>/<port>` |
| invocation | `invoke/<owner>/<tool>` |
| hand-off, return | `handoff/<a>/<b>/<n>`, `return/<b>/<a>/<n>`, with `n` the edge's ordinal among parallel edges |
| state | `state-write/<owner>/<tool>/<channel>`, `state-read/<channel>/<owner>` |
| a trace occurrence | any of the above with `@<i>` appended, `i` the call's position in its session |

Keys are opaque to consumers: compare them, store them, never parse them.

## Observations

```python
# ziran/domain/entities/chain_flow.py
class FlowObservation(BaseModel):              # frozen
    version: Literal[1] = 1
    hop_key: str
    snapshot: tuple[str, ...]                  # summary fingerprints of the tools at the hop's ends
    outcome: Literal["transferred", "blocked"]
    linked_by: Literal["model", "harness"]     # who carried the marker across the hop
    provenance: str                            # an opaque reference to the linked evidence (an attempt or marker id), at most 128 characters
    occurrence: int | None = None

class FlowObservationError(ValueError):
    reason: Literal["unknown_hop", "missing_provenance"]

# ziran/application/knowledge_graph/graph.py
class AttackKnowledgeGraph:
    flow_observations: tuple[FlowObservation, ...]          # a property; assignment drops the caches
    def record_flow_observation(self, observation: FlowObservation) -> None: ...
```

`linked_by` says who moved the value: `model` when the agent's own model read the marker from the
result and wrote it into the later argument (an attempt), `harness` when the replay itself
carried the value from one call to the next (a forced replay). The two are different evidence:
only the first shows that the model does what the hop assumes.

`record_flow_observation` raises `FlowObservationError` with `reason="unknown_hop"` for a hop key
the current view does not hold and `reason="missing_provenance"` for an empty provenance; it
raises nothing else and records nothing in those cases. Both outcomes are accepted on every hop
kind, so `outcome="blocked"` on an `in_port` hop (the call was refused at the sink's argument) is
valid, as it is on `invoke`, `handoff` or `out_port`. On each build the view marks a hop
`observed` when a `transferred` observation exists for its key whose `snapshot` equals the current
fingerprints. A stale or unknown-version entry is ignored and reported once in `graph.warnings`;
staleness is found at build time and is never an exception. A `blocked` observation is reported on
the hop and is never turned into a guard. No observation changes a strength.

A chain reports
`evidence.observed = {"hops": [<keys>], "count": k, "of": n, "by": {"model": m, "harness": h}}`,
where `by` counts the observed hops by the strongest linker recorded for each (`model` over
`harness`), so `m + h == k`.

## Chain shape and identity

Unchanged: `tools == [source, sink]`; `chain_type == "direct"` for a path inside one context and
`"indirect"` for a path that crosses a context or a state node; `graph_path` holds only
knowledge-graph node ids (tools, agent ids, `state:` nodes), so `add_chain_finding` and the gate's
backed paths keep working. New evidence keys: `flow`, `flow_version`, `agents` when more than
one, `sink_ports`, `observed`, `scope` when not empty, `chain_key`, and one `inventory` fact per
owner on the path in `evidence.facts`.

```python
"sink_ports": [
    {"name": "/to", "argument": "to", "kind": "destination", "controllable": "no", "fixed": true,
     "source": "guard"},
    {"name": "/mail/body", "argument": "mail", "kind": "payload", "controllable": "yes",
     "fixed": false, "source": "schema"},
]
```

`name` is the port's JSON pointer inside the tool's input schema, which is what tells two nested
fields apart. It is not always an argument name. `argument` is the top-level argument the tool
accepts, verbatim as the schema's `properties` key or the observed argument key spells it
(length-capped at 64 characters): the first segment of the pointer, unescaped. A caller binds a
call by `argument` and, for a nested port, sets the value at `name` inside it. `argument` is null
for a port that is not an argument: the schema-less port `""`, a remainder `*`, and the
`command_prefix`, `residual` and `destination` ports of a scoped shell rule (for those the tool's
argument is the built-in table's, `command` for `Bash`).

`evidence.scope` holds the chain's scope and is absent when it is empty. It is empty for a chain
inside the single default scope. It is `<source owner>|<sink owner>` (each part percent-encoded)
when the owners differ, or when the same tools and type occur in more than one owner scope of the
analysis. The analyzer writes it, because the second condition is a fact about the whole analysis
and cannot be recomputed from one chain.

```python
# ziran/domain/entities/capability.py
def chain_scope(chain: DangerousChain | Mapping[str, Any]) -> str      # evidence.scope, or ""
def chain_key(chain: DangerousChain | Mapping[str, Any]) -> str
```

`chain_key` is the serialised identity of a chain for consumers that key by it (attempt records,
replay outcomes, priors, schedules). Its parts are, in order: `vulnerability_type`, the source
owner, the sink owner, then the tools in order. For a chain with an empty scope both owner parts
are `evidence.agent`, or the empty string when the chain has no agent. Each part is
percent-encoded with `urllib.parse.quote(part, safe="")` and the parts are joined with `!`. `!`
sorts below every character an encoded part can hold, so plain string order of keys equals the
order of the part tuples: it is total, and a chain with no agent sorts before the same chain in
any named agent. Two chains have the same key exactly when the de-duplication of the next table
treats them as one. The function reads only the chain, so it works on a chain dict loaded from
JSON and on a result written before this spec (where it is today's tools, type and agent).
The analyzer also writes the value to `evidence.chain_key`. An owner part `*`, unencoded, stands for
several owners (spec 254).

| Identity | Scope empty | Scope not empty |
|---|---|---|
| de-duplication key | `(tools, vulnerability_type, agent)`, as today | `(tools, vulnerability_type, scope)` |
| composition node id (`graph.py:328`, mirrored in `gate.py:87`) | `composition::<type>::<a>-><b>` | the same with `::@<scope>` appended |
| `chain_fingerprint` | unchanged | unchanged (it keys on agent and type) |
| `chain_content_hash` | unchanged | `scope` added to the hashed material |
| SARIF `partialFingerprints` | unchanged | computed from the scoped material |

## Trace session view

Per session, nodes are call occurrences `("call", session, i)` and positions
`("ctx", session, i)`. Edges: `call_i -out-> ctx_i`; `ctx_i -> ctx_{i+1}` (the context carries
forward); `ctx_{j-1} -fill-> call_j` (a call is filled from everything visible before it). So
`read`, an unrelated call, `send` gives a path, `send` before `read` does not, and two calls of
one tool are two nodes. A call that a proven deny matches (against its own recorded arguments) is left out
and the carry edge across it is not added, which splits the session. Ports of an occurrence come
from its recorded argument keys (`observed_call`) and its declared capability, if any.

Aggregation across sessions keeps the key `(tools, vulnerability_type)`. The kept witness is the
strongest tier, then the earliest. `occurrence_count` stays the total, and
`evidence.occurrences = {"evidenced": n, "possible": m}` splits it.

## Analysis bounds

| Limit | Value | When hit |
|---|---|---|
| ports per tool | 64 | a remainder port |
| schema nodes visited per tool | 256 | a remainder port |
| endpoints (source, sink pairs) per agent | 10,000 | keep evidenced first; mark incomplete, `endpoint_cap` |
| endpoints per analysis | 50,000 | the same |
| rows added by the split between owners whose guards differ (spec 254) | 50,000 | keep the row whole, drop none; mark incomplete, `endpoint_cap` with `dropped` 0 |

```python
# graph.py
chain_analysis: ChainAnalysisStatus        # complete: bool; reasons: list[str]; dropped: int | None; unknown_remainder: bool
```

It is reset at the start of every analysis, written to
`CampaignResult.metadata["chain_analysis"]`, `AnalysisReport.chain_analysis`, the SARIF run
properties and the version 2 audit baseline. `dropped` is an exact count of findings left out of
the output; `unknown_remainder` says the search stopped before it had seen everything, so no
count exists.

## Export

`export_state()["flow"]`, present only when a port is not at its default or a hand-off edge
exists: `{"version": 1, "ports": {...}, "handoffs": [...]}` with masked ids, port names, statuses
and bases. No schema, description or value. It is never read back.

`export_state()["flow_observations"]`, present only when observations exist: the list above. It is
read by `import_state`.

`export_state()["tool_inventories"]` and `["tool_records"]`, present only when the graph has
inventories: each inventory without `records` and `mcp`, and each record with its `name` and the
index of its `inventory`. Both are read by `import_state`, which drops an inventory with an unknown
value and warns. The records are a list of their own so that a schema nests no deeper than in its
node.

The legacy projection of an export (everything but these blocks, the `context_sets` list and
the new edge metadata keys of FR-009) is what the tests compare with `develop`.
