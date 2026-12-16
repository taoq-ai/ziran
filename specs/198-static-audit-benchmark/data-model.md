# Data model: spec 198

All models are frozen Pydantic models with `extra="forbid"`, in `benchmarks/static/schema.py`.
Nothing here is a `ziran` package model.

```python
Tri = Literal["yes", "no", "unsure"]
Role = Literal["source", "egress", "exec", "high_impact"]
Family = Literal["static_definition", "in_process", "black_box"]
InputKind = Literal["claude_code", "client_file", "framework", "mcp_server", "http_probe", "trace"]
Split = Literal["dev", "cal_roles", "cal_flags", "test"]
LabelSource = Literal["human", "model_assisted", "constructed"]
Selection = Literal["uniform", "queue", "keyword", "fixture", "synthetic"]
RoleEvidenceUsed = Literal["name", "description", "schema", "source_code", "vendor_docs", "executed"]
NoReason = Literal["guard_removes", "inside_readers", "no_carrier", "result_not_shown"]

class Provenance(BaseModel):
    url: str | None = None            # public source, with commit
    commit: str | None = None
    licence: str                      # SPDX id, or "synthetic"
    attribution: str = ""
    retrieved: date | None = None
    redistributable: bool
    generator: str | None = None      # synthetic items: generator name and seed
    seed: int | None = None
    selection: Selection              # FR-015: only "uniform" and "synthetic" may leave dev

class Links(BaseModel):               # what FR-011 joins components on
    repository: str | None = None
    owner: str | None = None
    providers: tuple[str, ...] = ()   # third-party tool providers; built-ins are not listed
    upstream: str | None = None       # toolkit or fork parent
    template: str | None = None       # synthetic template family or metamorphic parent id

class ToolLabel(BaseModel):
    owner: str                        # the agent that holds the binding
    tool: str
    roles: dict[Role, Tri]
    evidence: tuple[RoleEvidenceUsed, ...]
    data_class: str | None = None     # spec 182 seed vocabulary
    destination: Literal["anyone", "tenant", "repo", "fixed"] | None = None
    first: dict[Role, Tri] | None = None    # the two original judgements, kept (FR-007)
    second: dict[Role, Tri] | None = None

class FlowLabel(BaseModel):
    source_owner: str
    source: str
    sink_owner: str
    sink: str
    policy: Literal["disclosure", "integrity"]
    reachable: Tri
    no_reason: NoReason | None = None
    guard_outcome: Literal["rules_out", "conditional"] | None = None
    reference: str = ""               # what the reviewer read
    adjudication: str = ""            # written reason when the two judgements differed

class Item(BaseModel):
    schema_version: Literal[1] = 1
    id: str
    input_kind: InputKind
    family: Family
    strata: tuple[str, ...]           # hard cases of the issue, "guarded", "benign", "synthetic", "post_freeze"
    links: Links
    provenance: Provenance
    label_source: LabelSource
    rubric_version: str
    closed_world: bool = False        # FR-005: derived negatives allowed only when true
    state: dict[str, Any]             # nodes, edges, guards: what import_state reads
    tool_inventories: tuple[dict[str, Any], ...]   # ToolInventory dumps
    tools: tuple[ToolLabel, ...]
    flows: tuple[FlowLabel, ...]
    trifecta: Tri | None = None       # one label per agent system
    canary: str                       # FR-016

class Manifest(BaseModel):
    data_version: str                 # "static-1.0"
    salt_version: int
    bands: dict[Split, tuple[int, int]]      # inclusive hash bands over 0..99
    hubs: tuple[str, ...]
    digests: dict[Split, str]         # sha256 of the sorted item digests of each split
    counts: dict[Split, int]
    rubric_version: str
    test_looks: int = 0               # FR-017
```

## Derived values

| Value | Rule |
|---|---|
| component id | smallest item id of the connected component under FR-011 |
| split | band of `int(sha256(f"{salt_version}:{component_id}").hexdigest(), 16) % 100` |
| positive key | `(item id, source_owner, source, sink_owner, sink, policy)` for each flow with `reachable == "yes"` |
| negative | a pair whose flow is `no`, or, when `closed_world`, a pair with an endpoint whose role label is `no` |
| unresolved | everything else, and every `unsure` |
| prediction key | `(item id, owners from chain_scope(chain) or the chain's agent, chain.tools[0], chain.tools[-1], policy)` from a best witness |

The stored chain identity `chain_key` holds every tool of a witness, so it changes with the
middle of a path. The benchmark matches on endpoints and scope and keeps `chain_key` in the row
for the transition table.

## Result file

`ziran_results/static_bench/<data_version>/<split>.json`: per cell (tier, mode, input kind,
family, stratum) the counts `tp`, `fp`, `fn`, `unresolved_flagged`, `unresolved_missed`,
`incomplete_items`, the denominators, the rates or `null` with a reason, the Wilson interval,
the component bootstrap interval, the component count, and the seed. `comparison.json` holds the
paired transition table (kept, gained, lost, tier moved), the posterior mass per cell and the
verdict. Neither file is committed.
