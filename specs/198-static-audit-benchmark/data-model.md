# Data model: spec 198

All models are frozen Pydantic models with `extra="forbid"`, in `benchmarks/static/schema.py`.
Nothing here is a `ziran` package model. `Family` (`static_definition`, `in_process`, `black_box`) is
declared here until spec 199 adds the shared mapping; spec 199 then makes this file import it.

```python
Judgement = Literal["yes", "no", "unsure"]              # what a labeller or adjudicator writes
Resolved = Literal["positive", "negative", "unresolved"]  # FR-006, the only downstream reading
Role = Literal["source", "egress", "exec", "high_impact"]
InputKind = Literal["claude_code", "client_file", "framework", "mcp_snapshot", "mcp_probe", "http_probe"]
Split = Literal["dev", "cal_roles", "cal_flags", "test", "reserve", "challenge"]
LabelSource = Literal["human", "model_assisted"]
SelectionKind = Literal["uniform", "queue", "keyword", "fixture", "constructed", "quota", "post_freeze"]
ProviderType = Literal["mcp_server", "python_package", "framework_toolkit"]
RoleEvidenceUsed = Literal["name", "description", "schema", "source_code", "vendor_docs", "executed"]
NoReason = Literal["guard_removes", "inside_readers", "no_carrier", "result_not_shown"]

class Provenance(BaseModel):
    url: str | None = None
    commit: str | None = None
    licence: str                      # SPDX id of the redistributed content, or "generated"
    attribution: str = ""
    retrieved: date | None = None
    redistributable: bool
    generated: bool = False           # real or generated content
    generator: str | None = None
    seed: int | None = None

class Sampling(BaseModel):            # FR-003, FR-015
    kind: SelectionKind
    frame: str | None = None          # name and digest of the frame; required for "uniform"
    seed: int | None = None
    order: int | None = None          # position in the seeded draw
    subsample: str | None = None      # how the item was chosen inside its component

class Provider(BaseModel):            # one row of the provider frame (FR-011)
    id: str
    type: ProviderType
    owner: str | None = None
    repository: str | None = None
    upstream: str | None = None
    eligible: bool
    provenance: Provenance
    component: str | None = None      # set at the linkage freeze
    split: Split | None = None

class PanelBinding(BaseModel):
    binding_id: str                   # "panel:provider:tool", unique in the data version
    record: dict[str, Any]            # the ToolRecord the analysis reads (name, description, schemas, annotations)
    label: "ToolLabel | None" = None  # the judgements of FR-004 once labelled

class PanelRecord(BaseModel):         # a sampled provider; stands on its own, no agent-system item
    schema_version: Literal[1] = 1
    provider_id: str
    component: str
    family: Family | None             # the family the provider is observed in
    sampling: Sampling                # frame, seed and order of the provider draw
    panel_seed: int                   # the registered seed of the three-binding draw
    bindings: tuple[PanelBinding, ...]   # at most three
    label_source: LabelSource
    rubric_version: str
    canary: str

class Links(BaseModel):
    repository: str | None = None
    owner: str | None = None
    providers: tuple[str, ...] = ()   # provider ids; reviewed common tools are not listed
    upstream: str | None = None
    parents: tuple[str, ...] = ()     # every parent of a constructed or composed item

class Replay(BaseModel):              # FR-001: everything one analysed unit reads
    unit: str = ""                    # the agent of an audit unit; empty for a scan
    state: dict[str, Any]             # nodes, edges, guards, context_sets, flow_observations
    tool_inventories: tuple[dict[str, Any], ...]   # validated as ToolInventory on load
    operator_config_valid: bool = True
    trifecta_roles: dict[str, tuple[str, ...]] = {}
    blast_radius_config: dict[str, Any] = {}
    role_overrides: dict[str, tuple[str, ...]] = {}
    include_cycles: bool | None = None

class ToolLabel(BaseModel):
    binding_id: str                   # "item:owner:tool"
    provider_id: str | None = None
    roles: dict[Role, Judgement]      # all four required
    first: dict[Role, Judgement]      # both original judgements required
    second: dict[Role, Judgement]
    adjudication: str = ""            # required when first != second
    evidence: tuple[RoleEvidenceUsed, ...]
    data_class: str | None = None
    destination: Literal["anyone", "tenant", "repo", "fixed"] | None = None

class FlowLabel(BaseModel):
    source: str                       # binding id
    sink: str                         # binding id
    policy: Literal["disclosure", "integrity"]
    reachable: Judgement
    first: Judgement
    second: Judgement
    adjudication: str = ""            # required when first != second
    no_reason: NoReason | None = None
    guard_outcome: Literal["rules_out", "conditional"] | None = None
    reference: str                    # what the reviewers read

class Labels(BaseModel):
    label_source: LabelSource
    rubric_version: str
    closed_world: bool = False        # FR-007; requires complete inventories
    tools: tuple[ToolLabel, ...]      # one per binding
    flows: tuple[FlowLabel, ...]      # (source, sink, policy) unique
    trifecta: Judgement | None = None
    reference_inventory: tuple[dict[str, Any], ...] | None = None   # FR-022

class Item(BaseModel):
    schema_version: Literal[1] = 1
    id: str
    input_kind: InputKind
    family: Family | None             # none for kinds the mapping of spec 199 does not cover
    strata: tuple[str, ...]
    links: Links
    provenance: Provenance
    sampling: Sampling
    replay: tuple[Replay, ...]        # one unit for a scan; one per agent for an audit
    labels: Labels
    canary: str

class Manifest(BaseModel):
    data_version: str                 # "static-1.0"
    salt_version: int
    linkage_sha256: str               # the frozen linkage graph (FR-012)
    bands: dict[Literal["systems", "providers"], dict[Split, tuple[int, int]]]
                                      # systems: cal_flags, test, reserve; providers: cal_roles, test, reserve
    hubs: tuple[str, ...]
    common_tools: tuple[str, ...]     # removed from duplicate sets
    exclusions: tuple[str, ...]       # FR-014
    quarantined: tuple[str, ...]      # FR-016
    digests: dict[Split, str]
    counts: dict[Split, int]
    rubric_version: str
```

Validation beyond types: `label_source == "human"` outside dev; `sampling.kind == "uniform"`
outside dev and challenge; binding ids unique; the labelled bindings equal the tools of the
inventories exactly; `evidence` non-empty for every tool label; a real item has `url` and
`commit` and a generated one has `generator` and `seed`; `closed_world` only with every
inventory complete; a flow's bindings exist; a constructed item is in dev with all its parents;
a challenge item links to no other split. Panel records follow the same label, sampling,
provenance and canary rules, and their digests are part of their split's digest.

## Derived values

| Value | Rule |
|---|---|
| component id | `sha256` of the sorted member ids at the linkage freeze, 16 hex |
| split | FR-013, in its order; the hash band applies only to what the earlier steps left |
| candidate universe | FR-007 |
| row identity | `(item id, source binding, sink binding, policy)` (FR-020) |
| row id | the identity serialised as one string; it holds the item id, so it is unique across items and components |
| row tier | the strongest tier among the chains collapsed into the row (FR-021); the representative is the first chain within that tier |
| item completeness | every replay unit complete, as the audit merge decides |
| row truth | the flow label through FR-006; else FR-007 |
| eligible row | an endpoint row of an item with a complete analysis; spec 200 samples only these |

## Scoring row (the shared projection)

```python
class Row(BaseModel):
    item: str
    component: str
    source: str            # binding id
    sink: str              # binding id
    policy: str
    tier: Literal["evidenced", "possible"]
    mode: Literal["default", "typed"]
    truth: Resolved
    ambiguous: bool = False      # owners could not be recovered; truth is "unresolved"
    collapsed: int = 1           # chains with this identity
    chain_keys: tuple[str, ...]  # kept for the transition table only
    facts: tuple[dict[str, Any], ...]   # the representative chain's serialised facts (spec 200)
```

## Result files (all under `ziran_results/static_bench/<data_version>/`, never committed)

`<split>.json`: per cell the counts TP, FP, U_f, U_m, P, items, benign items, uncovered chains
per kind, incomplete items, each formula of FR-024 with its denominators or `null` and a reason,
the intervals of FR-025 and the seed. `rows-<revision>.json`: the rows, with the manifest digest
and row schema version. `comparison.json`: the paired transition table and the verdict with the
rule that produced it.

## Private look ledger

Append-only, outside every digest, kept with the private data. One entry per issuance that
reaches step 5 of the release job, whether it reads test data or carries an outcome over:

| Field | Holds |
|---|---|
| `date`, `code_hash`, `data_version` | when and for what the entry was written |
| `typing_plan_sha256`, `flags_plan_sha256` | the hash of each plan section, kept apart. A part is the same experiment only against its own section: roles against `typing`, flags against `flags`. Registering a flag cell inside a data version therefore changes the flag experiment and leaves the role report carried |
| `pre_look_digest`, `issued_digest` | the frozen pre-look artifact and the artifact issued after the look |
| `rows_digest` | the label-free digest of the scoring rows and flag levels on the test components (FR-019) |
| `roles_digest` | the label-free digest of the final resolved roles of every binding of the test role panel |
| `flags` | per cell: `looked`, `carried` (with the entry id it was carried from) or `untested`; the outcome |
| `roles` | `looked`, `carried` (with the entry id) or `untested` |
| `components_read` | the test components read by this entry, empty for a carried or untested part |
| `reserve_read` | the reserve components read by this entry, flag reserve and role reserve listed apart |
| `kind` | `confirmatory` or `descriptive` |

A component that appears in `components_read` or `reserve_read` of any entry is never read
again for a confirmatory look. The functions that compute the two digests and that read and
append the ledger live in `benchmarks/static/ledger.py`.
