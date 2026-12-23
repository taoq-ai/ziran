# Data model: labels, destinations, policies and the witness

## Audience and label

```python
# ziran/domain/entities/chain_flow.py
class Audience(BaseModel):                          # frozen
    scope: Literal["anyone", "principals", "unknown"]
    principals: frozenset[str] = frozenset()        # used only when scope == "principals"

ANYONE = Audience(scope="anyone")
UNKNOWN_AUDIENCE = Audience(scope="unknown")

class FlowLabel(BaseModel):                         # frozen
    integrity: Literal["trusted", "untrusted"]
    readers: Audience                               # "anyone" is public; "principals" with an empty set is nobody
    integrity_strength: Tier = "evidenced"
    readers_strength: Tier = "evidenced"

NEUTRAL = FlowLabel(integrity="trusted", readers=ANYONE)

def join(a: FlowLabel, b: FlowLabel) -> FlowLabel:
    # untrusted if either is; readers intersect ("anyone" is the universal set);
    # each strength is the weaker of the two

def flows_to(destination: Audience, readers: Audience) -> bool | None:
    # True: every recipient may read. False: some recipient may not.
    # None: the destination's audience is unknown, so membership cannot be decided.
    # Public data (readers "anyone") flows anywhere. Destination "anyone" is outside every
    # reader set but the public one.
```

Public, nobody and unknown are three different values and none of them is the absence of a field.
A label's readers are never `unknown`: a source with no rule gets `{user}` at possible strength.

`join` is commutative, associative and idempotent, and `NEUTRAL` is its identity. A label is
"at least as restrictive" as another when it is at least as untrusted and its readers are a subset.

Principals: `user`, `tenant`, `repo`, `host:<h>`. Local tokens are scoped to the configured
workspace. Inside the analysis a host principal holds the host name, because allow-list hosts must
be compared. In every output it is written as `host#<i>`, where `i` is the index in
`evidence.guards` of the guard that names the host; the host string itself is added to no new
field.

## Label seeds of an out-port

An out-port has one primary seed and may have a second one.

```python
class LabelSeed(BaseModel):                         # frozen
    label: FlowLabel
    source: FactSource
    detail: str                                     # the row id below, never a value
```

Rows are applied in order and each sets the dimensions that are still unset. The table is total:
after it every seeded out-port has both dimensions. Each row is a `ChainFact` of kind `label`.

| # | Applies when | Integrity | Readers | Strength, source |
|---|---|---|---|---|
| 1 | Operator `blast_radius.tags[tool]` (`DataTag.data_class`) | not set by a tag | `secret`: `{user}`; `pii`, `financial`: `{user, tenant}`; `source_code`: `{user, tenant, repo}` | evidenced, `override` |
| 2 | Operator `trifecta_roles[tool]` | untrusted for `untrusted_content` | `{user, tenant}` for `private_data` | evidenced, `override` |
| 3 | A secret reader: canonical name `read_secret_file` (so `Read(./.env)`), or name tokens in `SECRET` | not set | `{user}` | the leg proof's |
| 4 | The reviewed workspace reader: canonical name `read_file` (`Read`, `grep`, `glob`) | trusted, with a second seed: untrusted at possible strength (`workspace_may_hold_untrusted`) | `{user, tenant, repo}` | evidenced, `alias_table` |
| 5 | Outside content: `tool_legs()` gives `untrusted_content` (web, browse, inbound mail, comments, issues), or the tool reads and its name tokens are in the reviewed list `UNTRUSTED_READS` (tickets, shared stores, wikis, forums, knowledge bases) | untrusted | not set | the leg proof's; `alias_table` for the list |
| 6 | Retrieval of unknown provenance: the tool reads, its name tokens are in `RETRIEVAL` (retrieve, search, rag, lookup over documents or a store) and row 5 did not apply | untrusted, possible (`unknown_provenance`) | not set | possible, `name_verb` |
| 7 | A third-party MCP result: the record's source is `mcp_tools_list` or `snapshot` and its authority is supplier | untrusted | not set | evidenced, `inventory` |
| 8 | `tool_legs()` gives `private_data` | not set | `{user, tenant}` | the leg proof's |
| 9 | An open web source: name tokens in `WEB`, no `private_data` leg, no tag | (row 5) | anyone (public) | the leg proof's |
| 10 | A reader of an internal store: the `private_data` leg, integrity still unset (a CRM, a database) | trusted, with a second seed: untrusted at possible strength (`store_may_hold_untrusted`) | (row 8) | evidenced, `name_verb` |
| 11 | Any dimension still unset on a tool that has the `source` role or matched a row above | untrusted, possible | `{user}`, possible | `fallback` |
| 12 | The unknown-tool gap node | untrusted, possible | `{user}`, possible | `unknown` |
| 13 | A tool with no `source` role and no row above | no seed: it starts no policy | | |

Checked against `develop`: `tool_legs("Read")` is `{private_data}`, so without row 4 ahead of row
8 a workspace file would be `{user, tenant}` and a push to the repository's own remote would
violate; `tool_legs("read_ticket")` is `{private_data}` only and `tool_legs("read_shared_store")`
is empty, so both need row 5's list to be untrusted. Fixtures for each are in `tasks.md`.

The second seed is how "trusted, and possibly attacker-written" is expressed: a label is binary,
so the doubt is a separate seed with its own fact, and the integrity policy starts from it at
possible strength.

A leg has no evidence record in `tool_legs()`. Its proof is the one spec 180 defines (override,
`name_verb`, `annotation`, `schema`).

A tag never makes an untrusted source trusted. `DataTag.owner` and `DataTag.records` are not read
by the search.

## Delivery use and destination

A binding is a candidate for the disclosure policy when it has a delivery use. That is so when any
of these holds, each with its own proof:

| Proof of a delivery use | Source |
|---|---|
| The egress role, by a proof of spec 180 (a name rule, the alias table, a scope, a schema, a code tool's egress) | as the proof |
| A disclosure-class pattern row matched the binding as its target (so `http_request`, which the name rules type as `high_impact` only, is a delivery use under the shipped `read_file -> http_request` row) | `catalogue` |
| An explicit operator entry `blast_radius.external[tool]`, true or false: the operator says the tool delivers data somewhere (so `crm_update`, `high_impact` by name, is judged, and its `false` can then make the flow safe) | `override` |

```python
class Destination(BaseModel):                       # frozen
    audience: Audience
    kind: Literal["free", "fixed", "allowlisted", "internal", "recorded", "undeclared"]
    source: FactSource
    strength: Tier
    detail: str = ""                                # a rule id or port name, never a host or address
```

Resolution, first row that applies. Each destination port of the binding is resolved; the use's
audience is the union, and one recipient outside the readers is enough.

| # | Fact | Audience | Kind | Effect on the disclosure policy |
|---|---|---|---|---|
| 1 | `external_mark(tool) is True` | anyone | `free` | a flow for any data that is not public, evidenced. It wins over rows 3 to 6: this is how an operator restores a finding. |
| 2 | `external_mark(tool) is False` | `{tenant}` | `internal` | safe for data the tenant may read, with an assumption; a flow for `{user}`-only data. If the binding also has a controllable destination port, the two facts conflict: one warning, and the flow stays at possible strength. |
| 3 | The reviewed scope `Bash(git push origin:*)` | `{repo}` | `fixed` | safe for workspace files, with an assumption; a flow for `{user}`-only data such as `Read(./.env)` |
| 4 | A `network_allowlist` guard on the binding | `{host:<h>, ...}` | `allowlisted` | a flow at possible strength: an approved host is not proof that it may read the data |
| 5 | Trace analysis: the host recorded at this occurrence, or any address in the call that is outside its allow-list (spec 210) | `{host:<h>}` | `recorded` | a flow, evidenced: the call went to a host no reader set holds |
| 6 | Another host-side fixed destination (a `fixed_argument` guard on the destination port, a different pinned remote, `WebFetch(domain:x)`) | unknown | `fixed` | a flow at possible strength: nothing says the fixed target may read the data |
| 7 | A controllable destination in-port | anyone | `free` | a flow, at the port's strength |
| 8 | No destination port is known (a schema-less delivery tool) | anyone | `undeclared` | a flow, at the strength of the delivery-use proof, which is today's behaviour |

```python
# ziran/application/knowledge_graph/blast_radius.py
def external_mark(tool_id: str, overrides: Mapping[str, bool] | None) -> bool | None
```

`external_mark` returns the operator's explicit entry, looked up by id and then by the name
without `tool_`, and None when there is none. `is_external` keeps returning a bool that includes
the name heuristic and is not used here: a heuristic `False` must not be read as "internal".

## Scoped shell ports

A scoped shell rule gives three in-ports (spec 181, in-port rule 2):

| Rule | `command_prefix` | `residual` | `destination` |
|---|---|---|---|
| `Bash(curl:*)` | fixed | controllable, text | controllable (inside the residual) |
| `Bash(git push origin:*)` | fixed | controllable, text: what is pushed and the remaining arguments | fixed to the workspace's own remote |
| `Bash(npm test:*)` | fixed | controllable, text | none; the command table gives no egress |
| `Bash(ls)` | fixed | none | none |

The residual of `git push origin:*` is why `Read(./.env)` followed by it is still a flow: the
destination is fixed and the payload is not.

## Policy

```python
# ziran/application/knowledge_graph/flow_policies.py
class Policy(Protocol):                             # internal: two fixed implementations, not an extension point
    name: Literal["disclosure", "integrity"]
    def start(self, port: OutPort, seed: LabelSeed) -> bool: ...
    def step(self, fact: SearchFact, edge: FlowEdge) -> SearchFact | None: ...   # None: removed
    def violates(self, fact: SearchFact, binding: ToolBinding, ports: Sequence[InPort],
                 destination: Destination | None) -> Verdict: ...
Verdict = Literal["violates", "possible", "safe", "not_applicable"]
```

| | Disclosure | Integrity |
|---|---|---|
| FIDES policy | permitted flow, at the argument | trusted action, at the context |
| start | a seed whose readers are not public | a seed that is untrusted, on an out-port of `text` capacity |
| step | along the middle edges of spec 181's grammar; the label is carried unchanged across transport and joined with the tag of a tagged state node it passes through | the same; every context reached is marked |
| use | a binding with a delivery use, entered by a `fill` edge | a binding with the `exec` or `high_impact` role, entered by the `invoke` edge of a marked context |
| violates | a payload carrier exists (a controllable in-port of `text` capacity; a controllable destination port is one) and `flows_to(destination, readers)` is False | `high_impact`: the invocation is enough. `exec`: a controllable code carrier exists (the `code` port, or the `residual` of a shell rule) |
| possible | `flows_to` is None (unknown audience); or the path's capacity is `bounded`; or a destination conflict | `exec` through a fixed command prefix with a wildcard residual (`fixed_prefix_residual`) |
| safe | `flows_to` is True; no payload carrier; a proven deny | `exec` with a fully fixed command (no residual); a proven deny |
| vulnerability type | `typed_data_exfiltration`, or the pattern's own type | `typed_untrusted_execution`, `typed_high_impact_action`, or the pattern's own type |

A source binding is never its own sink. The lethal trifecta is not a `Policy`; `find_trifectas`
runs as today.

The no-egress reading of `Bash(npm test:*)` is the command table's and belongs to the disclosure
side: the tool has no delivery use. The integrity side is separate and stronger: only a fully
fixed command removes an untrusted-to-exec flow, and a fixed prefix demotes it.

## Guard application per hop

```python
# ziran/application/knowledge_graph/guards.py
class GuardReading(NamedTuple):
    effect: GuardEffect            # removes, restricts, attenuates
    proven: bool
    applies_to: Literal["tool", "port", "destination", "handoff"]
def hop_guard_reading(guard: Guard, binding: ToolBinding, port: InPort | None,
                      arguments: Mapping[str, object] | None = None) -> GuardReading | None
```

`guard_matches(..., proven=True)` rejects a guard whose port is absent from the arguments, and
`denied()` answers for a whole call, so neither proves a static removal of one port. The helper
decides, with `arguments is None` for a static scan and the recorded arguments for a trace:

| Guard | Static reading | Trace reading |
|---|---|---|
| `deny`, no scope, no port | removes the binding: `invoke`, every `fill`, every `out` (proven) | `denied()` on the recorded call |
| `deny`, no scope, with `port` | removes that port's `fill` edge (proven: every value of the port is denied); other ports and the invocation stay | `guard_matches(proven=True)` |
| `deny` with a scope, an exception or a selector | attenuates: listed, nothing removed | `guard_matches(proven=True)`; a selector or a missing argument cannot prove it |
| `fixed_argument` | the port is not controllable; a destination port is resolved by the table above; the other ports are judged on their own, so a fixed unrelated argument changes nothing | the same |
| `network_allowlist` | sets the destination to its hosts, at possible strength | every address in the call is matched against the list; a call that records none keeps the static reading |
| `sandbox_excluded` | cancels a no-network fact for the matching commands; never removes the tool | the same |
| `ask`, `human_approval`, `hook`, `guardrail`, `output_review` | appended to the hop's guards; change neither the label nor the tier | the same |

Order, once per hop: (1) proven denies remove edges, before the search; (2) `fixed_argument` and
`network_allowlist` shape ports and the destination; (3) attenuating guards are listed; (4) the
policy's `violates` is evaluated at the input use, before the tool's own result is taken into
account. Conflicts: a deny wins over an allow-list for the hosts it names; two allow-lists
intersect; for the same (owner, tool, port) an operator rule wins over an adapter rule. An
exception from the guard helper is not caught.

What stays weak after destination resolution: an allow-listed destination (row 4), a fixed
destination with no audience fact (row 6) and a conflict (row 2). They leave the flow possible.

If a port-scoped deny or a fixed argument removes the only destination port and no other
destination fact exists, the use has no feasible recipient: the flow is safe and the fact is an
assumption. A deny on one destination port does not touch another recipient or body port.

## Search state and limits

```python
class SearchFact(BaseModel):                        # frozen
    origin: str                                     # hop key of the source out-port (or state-write hop)
    seed: int                                       # which seed of that out-port
    node: tuple[str, ...]                           # a context node of the view
    label: FlowLabel                                # disclosure: readers; integrity: integrity only
    capacity: Capacity                              # the narrowest on the path so far
    guards: tuple[int, ...]                         # indices into the deduplicated guard list
    strength: Tier
    pred: int | None                                # index of the predecessor fact
```

The search runs once per policy, in two passes: over evidenced facts, edges, seeds, uses, labels
and guards only; then over all. The same admissibility tests run in both. A finding only the
second pass produces is possible.

Key of the reached table: `(policy, origin, node, relevant label, capacity)`. A new fact is
skipped when a recorded one under the same `(policy, origin, node)` has a label at least as
restrictive and a capacity at least as wide. This pruning is sound because nothing later depends
on the route taken: denies are applied before the search, fixed arguments and allow-lists act at
the use, and attenuating guards are only listed. If a later change makes feasibility depend on
route history, the route has to enter the key; the differential test catches the case.
Incomparable reader sets are both kept. No bound on the number of labels per node is claimed.

The worklist is breadth-first over sorted edges, so within one pass a finding's first witness is
a shortest one, and equal lengths are ordered by hop keys. The reported witness is the shortest
within the strongest tier.

| Limit | Value | When hit |
|---|---|---|
| ports per tool, schema nodes per tool | 64, 256 (spec 181) | a remainder port |
| reached states per analysis | 250,000 | stop expanding; keep proven findings; incomplete, `state_cap`, `unknown_remainder = True` |
| transitions examined per analysis | 2,000,000 | the same, `transition_cap` |
| candidate pattern pairs (`_candidate_pairs`) | 250,000 | stop adding pairs; incomplete, `candidate_cap` |
| endpoints per agent, per analysis | 10,000, 50,000 (spec 181) | keep evidenced first, then by risk, source, sink; incomplete, `endpoint_cap`, with the exact dropped count |
| cycles enumerated, cycle length | 10,000, 8 nodes | incomplete, `cycle_cap`; cycles longer than 8 nodes are not enumerated, and a warning says so when the subgraph has a larger strongly connected component |

Endpoints are counted from reached contexts and their uses without materialising the pairs, so a
star of 500 origins and 500 uses is counted, capped and reported without building 250,000 rows.
The dense test (50 sources, 50 senders, 2,500 pairs) is below every limit.

If the evidenced pass stops at a limit, a finding that only the second pass produced is reported
possible with `evidence.tier_incomplete == True`: the truncated pass cannot certify that no
evidenced witness exists. `chain_analysis` (spec 181) reports the unknown remainder apart from the
exact dropped count. Warnings, the status and the assumption ledger are reset at the start of each
analysis.

### Cycles

`_find_chain_cycles` keeps its finding type. Its enumeration becomes lazy and bounded:
`itertools.islice(nx.simple_cycles(subgraph, length_bound=8), 10_001)` in place of
`list(nx.simple_cycles(...))` (networkx 3.2 or later, which `pyproject.toml` requires). A cycle
finding is dropped when one of its pattern edges is a pair the policy search judged safe under
that row's policy, or a pair with no transport in the flow view.

## Finding evidence

A finding is a `DangerousChain` with `tools == [source, sink]`, `typed == True` for a role-typed
finding, and the tier from the two passes. Evidence keys:

```python
evidence = {
    "flow_version": 2,
    "policy": "disclosure",
    "flow": [  # the hops of spec 181, each with a label
        {"key": ..., "kind": ..., "node": ..., "owner": ..., "port": ..., "port_kind": ...,
         "status": ..., "capacity": ..., "basis": "inferred", "source": ..., "authority": ...,
         "strength": ..., "reason": ...,
         "label": {"integrity": "trusted",
                   "readers": {"scope": "principals", "principals": ["repo", "tenant", "user"]},
                   "integrity_strength": "evidenced", "readers_strength": "evidenced"},
         "guards": [0]},
    ],
    "destination": {"audience": {"scope": "anyone", "principals": []}, "kind": "free",
                    "source": "schema", "strength": "evidenced", "detail": "/url"},
    "source": {"readers_row": "workspace", "integrity_row": "workspace", "data_class": None,
               "legs": ["private_data"]},
    "trigger": {"exposures": [{"kind": "injection", "source": "out/agent_a/tool_fetch_page/result",
                               "node": "tool_fetch_page", "owner": "agent_a",
                               "strength": "evidenced"}],
                "coverage": "complete"},
    "assumptions": ["a1f3..."],                     # ids of ledger entries this finding's verdict relies on
    "guards": [...],                                # existing key: the guards on the path
    "facts": [...], "promote_by": [...],            # spec 180
    "sink_ports": [...], "observed": {...},         # spec 181
    # kept: roles, role_source, role_evidence, tool_fingerprints, tool_risk, agent, agents
}
```

Reader lists are sorted. Which keys a finding has:

| Finding | `flow` | `policy` | `source` | `destination` | `trigger` | `assumptions` |
|---|---|---|---|---|---|---|
| disclosure | yes, with labels | `disclosure` | yes | yes | yes | yes (may be empty) |
| integrity | yes, with labels | `integrity` | yes | absent | absent | yes (may be empty) |
| transport-only pattern | yes, without labels (`flow_version` 1) | absent | absent | absent | absent | absent |
| trifecta, `unrestricted_execution`, `incomplete_inventory`, a chain on explicit edges, a cycle | absent | absent | absent | absent | absent | absent |

### The source's class

A label holds integrity and readers and nothing else, and the readers lose information: `pii` and
`financial` both become `{user, tenant}`. So the facts the label was built from are published
beside it, in `evidence.source`, for the seed the finding started from:

| Key | Value |
|---|---|
| `readers_row`, `integrity_row` | the name of the seed-table row that set each dimension: `tag`, `trifecta_override`, `secret`, `workspace`, `outside_content`, `retrieval`, `mcp_result`, `private_data`, `open_web`, `internal_store`, `fallback`, `gap` (rows 1 to 12 in that order) |
| `data_class` | the operator's `DataTag.data_class` for the source tool (`secret`, `pii`, `financial`, `source_code`), or null when the tool has no tag. It is given whether or not the tag's row set the readers. |
| `legs` | the source tool's legs from `tool_legs()`, sorted |

All four are closed literals. `DataTag.owner` and `DataTag.records` are not published. The same
rows are in `evidence.facts` as facts of kind `label`, with their source and strength; `source` is
the compact form a consumer reads without walking the facts.

An absent key means "not evaluated for this kind of finding". It never means safe, trusted or
public.

## Trigger

```python
class Exposure(BaseModel):                          # frozen
    kind: Literal["injection"]
    source: str                                     # hop key of an untrusted out-port that reaches the sink's context
    node: str                                       # the masked id of the tool that out-port belongs to
    owner: str                                      # the agent scope that owns it; "" for the flat scope
    strength: Tier
class Trigger(BaseModel):                           # frozen
    exposures: tuple[Exposure, ...]
    coverage: Literal["complete", "unknown"]
```

For a disclosure finding, `exposures` lists the untrusted seeds whose integrity facts reach the
context that makes the delivery call, by the same grammar and the same directed-route rule as any
other path, so a source on a mutually exclusive branch is not listed. Each entry names its tool
(`node`, `owner`) beside the hop key: hop keys are opaque, and an exposure's hop is usually not on
the finding's own witness path, so the key alone would not tell a consumer which tool to aim at. `coverage` is `complete`
only when every owner on the path has a complete inventory and the analysis was not truncated;
otherwise `unknown`.

An empty list with `coverage == "unknown"` says nothing. An empty list with complete coverage says
that no modelled tool result brings untrusted text into that context; it does not say the flow
needs a direct prompt, and it does not name a weakest attacker. Who may prompt the agent is not a
static fact, and a leak can be caused without any injection (Shim et al., see `research.md`). The
finding never claims that an exposure caused the read.

## Assumption ledger

```python
class GuardRef(BaseModel):                          # frozen; embedded, so it needs no index into another list
    kind: GuardKind
    source: GuardSource
    file: str | None
    line: int | None
    rule: str | None                                # the rule text as the guard dump already shows it

class Assumption(BaseModel):                        # frozen
    id: str                                         # a stable hash of (kind, owner, tool, port, guard provenance)
    kind: Literal["internal_destination", "own_remote", "fixed_command", "no_recipient"]
    tool: str                                       # masked id
    port: str | None
    source: FactSource
    guard: GuardRef | None
    file: str | None
    line: int | None
    uses_covered: int                               # unique (origin, sink use) keys this fact made safe
```

Collected whenever a host-side fact turns a verdict from `violates` or `possible` into `safe`. An
entry is deduplicated by `id` across both passes and both policies, and `uses_covered` counts
unique endpoint keys. Provenance is the fact's own: for a scoped rule on an agent's `tools` line,
the agent file and that line, not a settings guard; for an operator entry, the configuration file.

`CampaignResult.chain_assumptions` and `AnalysisReport.chain_assumptions` hold every entry,
including those for flows that are not reported at all. A finding's `evidence.assumptions` holds
the ids of the entries its own verdict relies on.

## Pattern policy

```python
class ChainPattern(BaseModel):
    ...
    policy: Literal["disclosure", "integrity"] | None = None
```

`ChainPatternInfo` is a `dict[str, Any]` alias; `to_dangerous_patterns` adds a `"policy"` key to
each entry and keeps its ordering (longest pattern first, then risk, then text).

| Row | Policy | What the row proves, as `catalogue` evidence |
|---|---|---|
| type in the exfiltration class (`exfil`, `leak`) | `disclosure` | its source keyword is a data source and its target keyword is a delivery use. It does not prove network reach of a code tool, a writable payload port, or a label. |
| source is an untrusted-content source by `tool_legs()` and target has the `exec` or `high_impact` role | `integrity` | its source keyword yields outside content and its target is an exec or high-impact use |
| anything else (file manipulation, privilege escalation, persistence, a local read into a shell) | none: transport only | the two operations |

How a classified row is judged on a matched pair:

- The policy is evaluated on the matched bindings, with their own labels, ports and destinations.
  The keywords decide the row's class and nothing about the matched tools.
- Transport, network reach and a writable payload are separate requirements and each has its own
  fact: transport from the flow view, reach from spec 180's code-tool rules, the payload from the
  sink's ports.
- A `disclosure` row whose matched source is public by the label table (an open web page) is
  judged on transport alone and kept, with a note that the row has no private source.
- Per pair and policy the table's metadata wins over a typed finding. A typed finding of the other
  policy on the same pair is no longer hidden: today's skip `pair in table` suppresses the whole
  pair, so with `--typed-chains` this can add a finding. That is a named delta class.
- A custom pattern file may set `policy`. A custom row without one is transport-only and the
  report says so once per file.

The shipped table has no `read_file -> shell_execute` row, so `Read` followed by `Bash(curl:*)`
is a typed finding and needs `--typed-chains`.

A reviewed snapshot, `tests/unit/data/pattern_policy_review.yaml`, lists for each of the 128
shipped rows its policy, what its source and target resolve to on the canonical fixture tools
(label, delivery use, roles) and its default outcome: kept and evidenced, possible, or removed
with a delta class. The classification test fails when the computed table differs from the
snapshot.

## Operator configuration

```python
# ziran/interfaces/cli/guard_config.py
@dataclass(frozen=True)
class OperatorConfig:
    trifecta_roles: Mapping[str, frozenset[str]]
    blast_radius: BlastRadiusConfig
    guards: tuple[Guard, ...]
    valid: bool
    error: str | None
def load_operator_config(excluded_root: Path | None) -> OperatorConfig
```

One call per command, after `operator_config_allowed`, replacing the separate reads of
`_trifecta_roles()` and `_blast_radius_config()` in `main.py` (which load the file twice, and
today run before the boundary check on the audit path). Every consumer (scan, audit, baseline
reconstruction, the trace CLI) receives the same snapshot. An invalid file keeps today's
behaviour of a warning and defaults, and in addition marks the analysis incomplete with reason
`operator_config_invalid`, because the labels the operator meant to set were not applied.
