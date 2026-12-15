# Contract: ports, the flow view and the hand-off facts adapters supply

Three interfaces are defined here: what an adapter may state, what the flow view offers to code
inside ziran, and what a chain's evidence shows to a reader.

## 1. What an adapter states

An adapter is never required to state anything. When it does, it uses existing channels, each
scoped to the agent that owns the tool.

| Fact | Channel | Rule |
|---|---|---|
| Where a tool's result goes | `ToolRecord.output_route` in that agent's `ToolInventory` | `"model"`, `"split"`, `"caller"` or `"opaque"`, read from a framework object of the owning agent. `None` when the adapter did not look. `"opaque"` when it found a callback it did not run. Never set from a remote server's metadata. |
| Who vouches for a record | `ToolRecord.authority` | `"host"` only for a local framework object or client configuration. A remote declaration is `"supplier"` whatever its `source`. |
| A client built-in | `ToolRecord.builtin` | True only from a producer that knows the client. A tool is never a built-in because of its name. |
| What the schema was before normalisation | `ToolRecord.input_state`, `output_state` | `declared`, `closed_empty`, `absent`, `unreadable`. |
| An argument the model cannot fill | `discover_guards()` returning `Guard(kind="fixed_argument", tool=<id>, port=<argument name>, agent=<owner>, source=<adapter source>)` | One guard per bound or injected argument. No value is stored, only the argument's name. |
| Agents and their links | `discover_structure()` returning `MultiAgentTopology` | `AgentEdge.delegation` and `confidence` choose the hand-off strength; `data_shared` states the carrier (empty means a control edge); `via_tool` names the hand-off tool when there is one; `bidirectional` and `trust_boundary` are kept on the imported edge. |

Discovery never calls a callback, a filter, a guardrail or a hook, and never starts a server.

The operator states the same facts in `.ziran/detectors.yaml` under the existing `guards:` section
(`GuardRule` with `kind: fixed_argument`, `port:` and optionally `agent:`). Operator facts are
host-side and win over adapter facts for the same (owner, tool, port).

## 2. What the flow view offers inside ziran

```python
# ziran/application/knowledge_graph/graph.py
class AttackKnowledgeGraph:
    def flow_view(self) -> nx.MultiDiGraph: ...      # derived, cached, read-only
    def record_flow_observation(self, observation: FlowObservation) -> None: ...

# ziran/application/knowledge_graph/flow_graph.py
def build_flow_view(graph: AttackKnowledgeGraph) -> nx.MultiDiGraph: ...
def flow_pairs(view: nx.MultiDiGraph, owner: str | None = None) -> Iterator[FlowPair]: ...
def flow_path(view: nx.MultiDiGraph, source: tuple[str, ...], sink: tuple[str, ...]) -> list[FlowHop] | None: ...
def flow_edges(view: nx.MultiDiGraph) -> Iterator[FlowEdge]: ...
def mark_observed(graph: AttackKnowledgeGraph, hop_key: str, *, provenance: str,
                  linked_by: Literal["model", "harness"],
                  outcome: Literal["transferred", "blocked"] = "transferred",
                  occurrence: int | None = None) -> None: ...

# ziran/domain/entities/capability.py
def chain_scope(chain: DangerousChain | Mapping[str, Any]) -> str: ...
def chain_key(chain: DangerousChain | Mapping[str, Any]) -> str: ...
```

`mark_observed` builds a `FlowObservation` with the current fingerprints of the hop's tools and
calls `graph.record_flow_observation`. It keeps its name for the callers in specs 184 and 186 and
requires `provenance` and `linked_by`.

What `mark_observed` raises: `FlowObservationError`, a `ValueError`, with
`reason == "unknown_hop"` when the current view holds no hop with that key, and
`reason == "missing_provenance"` when `provenance` is empty. Nothing is recorded in either case,
and it raises nothing else. A caller that re-derives observations after a rebuild catches
`FlowObservationError` and treats `unknown_hop` as a stale key. `outcome="blocked"` is accepted on
every hop kind, an `in_port` hop included.

`chain_key` is the serialised chain identity: `vulnerability_type`, source owner, sink owner and
the tools, each percent-encoded and joined with `!`. String order of keys is a total order in
which a chain with no agent comes before the same chain in a named agent. `chain_scope` returns
`evidence.scope` or the empty string. Both read only the chain, so they work on a dict loaded from
JSON.

Guarantees:

- The view holds nothing that is not derivable from the graph's capabilities, summaries, guards,
  inventories, context sets, topology edges, state nodes and observations. Rebuilding it gives the
  same view.
- The view is rebuilt after any change to those inputs, including an assignment to
  `graph.tool_inventories`, which today bypasses `_invalidate_cache`.
- Node ids are typed tuples; node and edge iteration is sorted, so every consumer is
  deterministic.
- In a single default scope with loop-default ports and no deny, state, gap, delegation or
  explicit edge, `flow_pairs` yields exactly the ordered pairs `add_co_resident_tools` links.
- The view never contains a `fill`, `invoke` or `out` edge for a binding that a proven whole-tool
  `deny` removes.
- Only paths of the grammar `start middle* use` are returned; a binding is never an intermediate.
- An observation is stored on the graph, not in the view. It is accepted only for a hop key the
  view holds and only with a provenance reference; it applies while the fingerprints of the hop's
  tools are unchanged; it sets `basis` and nothing else.
- No walker other than the chain analyzer reads the view: `find_all_attack_paths`, centrality, the
  blast radius and `find_trifectas` keep reading what they read today.

## 3. What a chain's evidence shows

```json
{
  "tools": ["tool_read_file", "tool_send_email"],
  "chain_type": "indirect",
  "tier": "possible",
  "graph_path": ["tool_read_file", "agent_a", "agent_b", "tool_send_email"],
  "evidence": {
    "agents": ["agent_a", "agent_b"],
    "flow_version": 1,
    "flow": [
      {"key": "out/agent_a/tool_read_file/result", "kind": "out_port", "node": "tool_read_file",
       "owner": "agent_a", "port": "result", "port_kind": null,
       "status": "yes", "capacity": "text", "basis": "inferred",
       "source": "framework", "authority": "host", "strength": "evidenced", "reason": null},
      {"key": "handoff/agent_a/agent_b/0", "kind": "handoff", "node": "agent_b",
       "owner": "agent_a", "port": null, "port_kind": null,
       "status": "unknown", "capacity": "text", "basis": "inferred",
       "source": "framework", "authority": "host", "strength": "possible",
       "reason": "filtered_handoff"},
      {"key": "in/agent_b/tool_send_email/%2Fbody", "kind": "in_port", "node": "tool_send_email",
       "owner": "agent_b", "port": "/body", "port_kind": "payload",
       "status": "yes", "capacity": "text", "basis": "inferred",
       "source": "schema", "authority": "host", "strength": "evidenced", "reason": null}
    ],
    "sink_ports": [
      {"name": "/to", "argument": "to", "kind": "destination", "controllable": "yes",
       "fixed": false, "source": "schema"},
      {"name": "/body", "argument": "body", "kind": "payload", "controllable": "yes",
       "fixed": false, "source": "schema"}
    ],
    "observed": {"hops": [], "count": 0, "of": 3, "by": {"model": 0, "harness": 0}},
    "scope": "agent_a|agent_b",
    "chain_key": "data_exfiltration!agent_a!agent_b!tool_read_file!tool_send_email",
    "promote_by": [{"fact": "handoff/agent_a/agent_b/0", "action": "replay_path",
                    "available": false, "outcomes": []}]
  }
}
```

- `evidence.flow` is absent on chains produced before this spec and on chains with no flow path:
  the trifecta, the single-tool `unrestricted_execution` finding, the grouped
  `incomplete_inventory` finding, and a chain the explicit-edge search found. A reader iterates it
  as optional.
- Hop keys are stable across runs for the same target, are safe to use as identifiers, and are
  opaque: their parts are percent-encoded and a consumer never parses them.
- `basis` is `inferred` for every hop a static scan produces. `reason` says why a hop is possible
  and distinguishes a filtered hand-off, a control-only edge, a low-confidence edge and an unknown
  port.
- `sink_ports` lists every port of the sink binding with its semantic kind, so a reader that has
  only the serialised chain can tell the destination argument from the payload, including a fixed
  port that has no hop. `name` is the port's JSON pointer in the input schema; `argument` is the
  top-level argument name the tool accepts, verbatim, and is what a caller binds by. `argument`
  is null for a port that is not an argument (a schema-less port, a remainder, the parts of a
  scoped shell rule).
- `observed.by` counts observed hops by who linked the marker, the model or the harness, so a
  forced replay and a model-driven attempt are not added up as the same evidence.
- `scope` is present when the chain's scope is not empty. `chain_key` is always present on a
  chain the flow search found, and `chain_key(chain)` computes the same value for any chain.
- `source` is one of `schema`, `framework`, `alias_table`, `scope`, `guard`, `override`,
  `loop_default`, `observed_call`, `unknown`.
- Every string added by this spec is a masked id, a port name, a rule id or a literal from this
  contract. Port names are schema property names, which the target controls: they are
  length-capped at 64 characters and escaped for the format they are written to. No description,
  schema default, argument value or filter body is added.

Spec 182 adds a label per hop and the sibling keys `policy`, `destination`, `trigger` and
`assumptions`. `evidence.flow` stays a list of hops, the hop fields above keep their names, and
`evidence.flow_version` becomes 2 when labels are present.
