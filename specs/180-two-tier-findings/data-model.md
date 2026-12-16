# Data model: two-tier chain findings

All additions are optional fields with defaults. Nothing is renamed or removed. New fields on
models that are dumped into reports today (`ToolInventory`, `ToolRecord`) are left out of the
serialised form while they hold their default, so existing dumps stay byte-identical.

## Tier

```python
# ziran/domain/entities/capability.py
Tier = Literal["evidenced", "possible"]

class DangerousChain(BaseModel):
    ...
    tier: Tier = "evidenced"
```

Validation in `CampaignResult` (`phase.py`), over both lists: `tier` must be one of the two values;
a chain in `dangerous_tool_chains` has no `tier` or `"evidenced"`; a chain in
`possible_tool_chains` has `tier == "possible"` (a missing tier there is refused). The existing
`attempt` validator runs over both lists.

Both lists stay `list[dict[str, Any]]`, as `dangerous_tool_chains` is today (`phase.py:264`), and
the validators read `tier` and `attempt` and nothing else. Every other key of a chain dict is
passed through unchanged, as today's `_valid_attempts` does with `{**c, ...}`. That includes
sibling keys other specs put beside `evidence` and `attempt` (`measure`, `replay`,
`exploit_prior`, from specs 186, 184 and 183): they survive load, dump and `split_tiers`, which
partitions chains and copies nothing. `DangerousChain` has no `extra="forbid"`, and this spec adds
none; with Pydantic's default a key the model does not declare is dropped when a dict is validated
into a `DangerousChain`, so a spec whose key must also live on the model object declares a field
for it (spec 186 does so for `measure`). A SARIF round trip carries only the properties a spec writes there, so those keys are not
restored by `campaign_from_sarif` unless their own spec adds them.

## Fact and the strength seam

```python
# ziran/domain/entities/chain_fact.py (new, domain layer)
FactSource = Literal[
    # every EvidenceSource value of tool_summary.py
    "name_verb", "alias_table", "scope", "schema", "description", "annotation",
    "catalogue", "override", "fallback", "unknown",
    # added here
    "guard", "inventory",
    # added by spec 181
    "framework", "loop_default", "observed_call",
]
FactKind = Literal["role", "leg", "guard", "inventory"]      # 181: port, handoff, state; 182: label, destination
Authority = Literal["host", "supplier"]
DemotionReason = Literal[
    "fallback_role", "unknown_role", "runtime_arguments", "supplier_claim",
    "restricting_guard", "restricted_support", "incomplete_inventory",
]                                                             # 181 and 182 extend the list

class ChainFact(BaseModel):                                   # frozen
    kind: FactKind
    subject: str                    # a masked scoped tool id, or "guard:<index into evidence.guards>"
    claim: str                      # the role or leg name, the guard kind, the completeness value
    source: FactSource
    authority: Authority
    detail: str = ""                # a rule id or field name, never a value
    applies_to: str | None = None   # the obligation this fact bears on: "<tool>:<role>"
    effect: GuardEffect | None = None        # guard facts only
    supported_by: str | None = None          # egress of a code tool: the network tool that shows the path
    confidence: float | None = None          # copied from RoleEvidence for role facts; None elsewhere
    strength: Tier
    reason: DemotionReason | None = None     # set exactly when strength is "possible"

def fact_strength(fact: ChainFact) -> Tier: ...
```

`fact_strength` is the only function that decides a strength:

| Kind | Possible when | Reason |
|---|---|---|
| `role`, `leg` | `source == "fallback"` | `fallback_role` |
| `role`, `leg` | `source == "unknown"` and the subject is a real tool | `unknown_role`, or `runtime_arguments` / `supplier_claim` from `detail` |
| `role` | the fact's support (`supported_by`) carries a restricting guard | `restricted_support` |
| `guard` | `effect == "restricts"` | `restricting_guard` |
| `inventory` | the subject is an unknown-tool participant | `incomplete_inventory` |
| any | otherwise | evidenced, `reason` is None |

`confidence` is never invented: a role fact copies it from its `RoleEvidence`; a constructed
`unknown` proof has `0.0`, which means "no proof", not a calibrated value; every other kind has
None. Issue #666 replaces the body of `fact_strength` and can use `subject`, `source` and `detail`
to look up a score per tool.

Authority: `host` for an adapter reading a local framework object, client configuration, operator
configuration and the reviewed tables; `supplier` for a tool's own schema, description or
annotations. A `ToolRecord.source` of `adapter` does not by itself prove host authority (the HTTP
adapter labels remote declarations `adapter`); spec 181 adds the per-record field.

## Role proofs

```python
# ziran/application/knowledge_graph/chain_evidence.py (new)
def resolve_roles(graph, scope, tool_id, *, overrides, network_names) -> dict[str, tuple[RoleEvidence, ...]]
```

One call per scoped tool, used by every branch. Proofs per role, strongest first:

| Route | Proof |
|---|---|
| A caller's role override | `source="override"` |
| A table tool (`canonical_tool_name(id) != id`), a client alias | `source="alias_table"` |
| A scoped shell form, `WebSearch` | `source="scope"` |
| Summary evidence (`ToolSummary.evidence`) for that role | as recorded |
| A pattern-table match, for the two operations the row names | `source="catalogue"` |
| The name rules for a node with no summary (a bare `add_tool` node) | `name_evidence(name)`, extracted from `tool_summary._summarize`: `alias_table`, `name_verb`, or `fallback` for the no-verb case |
| A code tool's added roles (below) | per the code-tool table |
| A role the search uses with none of the above | `source="unknown"`, `detail="missing_evidence"`, `confidence=0.0` |

Every `RoleEvidence` is built with its four keyword fields (`role`, `source`, `detail`,
`confidence`); the model requires all of them.

## Leg proof

`tool_legs()` returns leg names without proofs. For FR-006:

| How the leg arises in `tool_legs` | Proof source |
|---|---|
| The `trifecta_roles` override | `override` |
| The word rules (`SECRET`, `PRIVATE`, `WEB`, `INBOUND`, the send words) | `name_verb` |
| `summary.metadata_roles` (egress) | `annotation` |
| Schema evidence for the source role (private data) | `schema` |

All four are evidenced. A leg is restricted when a guard restricts that leg's obligation on its
tool (below): the egress leg by `network_allowlist` or a fixed destination argument.

## Guard reading

```python
# ziran/application/knowledge_graph/guards.py
from ziran.domain.entities.chain_fact import GuardEffect
GUARD_EFFECT: dict[GuardKind, GuardEffect]        # the default per kind, complete over GuardKind
def guard_reading(guard: Guard, tool: str, obligation: str) -> GuardEffect | None   # None: does not apply
```

| Kind | Applies to | Effect | On the tier |
|---|---|---|---|
| `deny`, whole tool, proven by `denied()` | every obligation of the tool | removes | the chain is gone (today's behaviour) |
| `deny` with `scope.hosts == ("*",)` and no exception, host source | the egress obligation of a code tool | removes that role | the no-network fact of FR-010; the tool stays |
| `deny` with any other scope, an exception or a selector | the tool | attenuates | unchanged; listed. A deny-list leaves every other value open. |
| `network_allowlist` | egress | restricts if hosts are limited, otherwise attenuates | possible only for limited hosts |
| `fixed_argument` on a destination port | the egress obligation | restricts | possible; spec 182 can prove some of these safe |
| `fixed_argument` on a command or code port | the exec obligation | restricts | possible |
| `fixed_argument` on any other port | nothing | attenuates | unchanged; listed |
| `sandbox_excluded` | cancels a no-network fact for the commands it names | attenuates | unchanged; listed |
| `ask`, `human_approval`, `hook`, `guardrail`, `output_review` | the tool | attenuates | unchanged; listed in `evidence.guards` |

Before spec 181 builds ports, guard readings use the word lists in
`ziran/domain/tool_summary.py`. A `guard.port` in `DESTINATION_FIELDS` names a destination.
A port in `CODE_FIELDS` names a command or code field.

## Inventory reason code

```python
# ziran/domain/entities/tool_inventory.py
ReasonCode = Literal[
    "probe", "trace", "inherited", "wildcard", "mcp_unlisted", "action_group_unlisted",
    "registry_unavailable", "handoff_unavailable", "refresh_failed", "refresh_changed",
]
REASON_PRECEDENCE: tuple[ReasonCode, ...] = (
    "refresh_failed", "refresh_changed", "handoff_unavailable", "registry_unavailable",
    "action_group_unlisted", "mcp_unlisted", "wildcard", "inherited", "probe", "trace",
)
class ToolInventory(BaseModel):
    ...
    reason_code: ReasonCode | None = None      # omitted from the dump while None
```

`from_records(..., reason_code=None)` and `from_capabilities(..., reason_code=None)` pass it
through. One code per inventory; when several apply the first in `REASON_PRECEDENCE` wins. An
incomplete inventory with no code uses `unresolved` in the participant id.

| Site | Completeness today | Code |
|---|---|---|
| `http_adapter.py`, a record with source `probe` | partial | `probe` |
| `http_adapter.py`, MCP list failure beside probes | partial | `mcp_unlisted` (precedence) |
| `browser_adapter.py:1420` | partial | `probe` |
| `openai_agents_adapter.py`, handoff target unavailable | unresolved | `handoff_unavailable` |
| `openai_agents_adapter.py`, an MCP server not listed | partial | `mcp_unlisted` |
| `bedrock_adapter.py:270-280`, action groups not listed or unavailable | partial, unresolved | `action_group_unlisted` |
| `agentcore_adapter.py:150,164`, no local app or registry unavailable | unresolved | `registry_unavailable` |
| `claude_code_audit.agent_inventory`, no `tools` key; a wildcard entry | partial | `inherited`; `wildcard` |
| `analyzer_service.py`, the trace inventory | partial | `trace` |
| `ResultBuilder.refresh_inventory`, refresh raised | partial, or unresolved with no previous inventory | `refresh_failed` |
| `ResultBuilder.refresh_inventory`, the new inventory lists a tool that is not a graph node | as reported | `refresh_changed` (the analysis treats it as incomplete) |

## Unknown-tool participant

Derived per analysis from `graph.tool_inventories`; never stored.

| Property | Value |
|---|---|
| id | `unknown:<agent>:<reason_code>`, with the agent name length-capped as tool ids are |
| scope | the agent node whose id, then whose `name`, equals `inventory.agent`; no match: the flat scope (`None`) |
| roles | `source`, `egress`, `exec`, `high_impact`, each `RoleEvidence(role=<role>, source="unknown", detail=<reason_code>, confidence=0.0)` |
| excluded from | pattern matching, `find_trifectas`, `_find_unrestricted_execution`, blast radius, `classify_tool`, `add_chain_finding`, chain targeting, inventory counts |

## Incomplete-inventory chain

```python
DangerousChain(
    tools=["unknown:planner:probe"], tier="possible", typed=False,
    vulnerability_type="incomplete_inventory", risk_level="medium",
    exploit_description=(
        "The tool inventory of this agent is incomplete: an unlisted tool could feed the listed "
        "sinks or send out what the listed sources read"
    ),
    remediation="List the agent's tools (see evidence.promote_by)",
    graph_path=["unknown:planner:probe"], chain_type="direct",
    evidence={
        "agent": "planner", "completeness": "partial", "reason_code": "probe",
        "possible_sinks": {"typed_data_exfiltration": [...], "typed_untrusted_execution": [...],
                           "typed_high_impact_action": [...]},
        "possible_sources": [...],
        "counts": {...},            # full sizes; each list capped at blast_radius.MAX_LISTED
        "member_digest": "sha256:...",   # over the full sorted membership, before the cap
        "facts": [...], "promote_by": [...],
    },
)
```

`typed` is False: the finding is produced with and without `--typed-chains` and is not a
role-typed pair, so the typed filters of trace analysis and of the baseline do not apply to it.

`member_digest` is the SHA-256 of the canonical JSON of
`{"sinks": {type: sorted ids}, "sources": sorted ids}` over every member. Members are the known
tools of the scope that are not removed by a proven deny.

## Code-execution tools

Membership (FR-010): `shell_command(tool_id) is not None`; canonical name `shell_execute` or
`execute_code`; capability name in `CODE_TOOLS`; schema evidence for `exec` on a field named
`command`, `script` or `code`.

```python
# ziran/domain/tool_aliases.py
CODE_TOOLS: Mapping[str, Literal["shell", "interpreter"]]   # reviewed, keyed by capability name
```

Initial rows, each with a test and each to be checked against the installed SDK at implementation:
`python_repl`, `python_repl_ast`, `code_interpreter`, `terminal`, `shell`. The name is the
capability's own name (`AgentCapability.name` kept on the graph node), or the graph id without the
adapters' `tool_` prefix when the node holds no capability, the lookup `_legs` and `is_external`
already use. On `develop` both `python_repl` and `tool_python_repl` resolve to `high_impact` only,
which is why a catalogue is needed.

Roles added: `source` (`source="catalogue"`, or `"scope"` for a shell form), `exec`, and `egress`
by the first row that applies:

| # | Fact | Egress proof |
|---|---|---|
| 1 | A role override for the tool | as the override says, `override` |
| 2 | A scoped shell form with a command (`Bash(curl:*)`, `Bash(npm test:*)`) | today's command table: `scope` at evidenced strength, or no egress |
| 3 | A host-side no-network fact: a host-source `deny` on the tool with `scope.hosts == ("*",)`, not cancelled by `sandbox_excluded` | no egress role; the guard is listed |
| 4 | The description matches the claim list (`no network access`, `no internet access`, `network disabled`, `offline sandbox`, `air-gapped`; case-insensitive, first 2,000 characters) | possible: `source="unknown"`, `detail="supplier_claim"`; the matched text is not stored |
| 5 | `has_network_tool` is true over the capability names of the other tools of the same owner scope that are allowed and not removed by a proven deny | evidenced: `source="scope"`, `supported_by=<that tool>`; possible with `restricted_support` when every supporting tool carries a restricting guard |
| 6 | None of the above | possible: `RoleEvidence(role="egress", source="unknown", detail="runtime_arguments", confidence=0.0)` |

`has_network_tool` is called with capability names, because `has_network_tool(["tool_WebFetch"])`
is false on `develop` while the plain name is true. The subject itself is never its own support.

`chain_roles` is not changed: it keeps returning the roles the tests of spec 167 pin (an unscoped
shell has no egress role there). The possible egress exists only as a proof in `resolve_roles`.
`tests/unit/test_recall_gaps.py:test_an_unscoped_shell_is_never_a_send` therefore still holds as a
statement about `chain_roles`; a new analyzer test asserts the possible-tier chain.

## Trifecta cover

```python
# chain_evidence.py
def trifecta_tiers(graph, tool_ids, overrides, *, typed) -> list[DangerousChain]
```

1. `found = find_trifectas(graph, tool_ids, ...)` as today.
2. `clean = [t for t in tool_ids if every leg proof of t is evidenced and unrestricted]`;
   `covers = find_trifectas(graph, clean, ...)`, the same function, so ownership, the walk over
   `DELEGATES_TO` and the "an agent that holds or reaches a full agent has the plain finding" rule
   are the same.
3. For each chain of `found`, by its agent: when `covers` has a trifecta chain for that agent, the
   tier is evidenced; if the cover has the same `vulnerability_type` its `tools`, `graph_path`,
   holders and guards replace the first run's, otherwise they are recorded under `evidence.cover`.
   When `covers` has none, the tier is possible and the chain is the first run's.
4. A chain of `covers` with no counterpart in `found` is dropped.

When no leg tool is weak or restricted both runs pick the same first tools, so existing findings
keep their tools, fingerprint and content hash. The analyzer uses discovery order for unrestricted
graphs and sorts `tool_ids` when a guard restricts egress.

## Result containers

| Container | Evidenced | Possible |
|---|---|---|
| `ToolChainAnalyzer` | `analyze()`, unchanged signature and meaning | `analyze_tiers() -> ChainAnalysis(evidenced, possible, warnings)` |
| `CampaignResult` (`phase.py`) | `dangerous_tool_chains` | `possible_tool_chains` (new, default `[]`) |
| `AnalysisReport` (`analyzer.py`) | `findings` | `possible_findings` (new, default `[]`) |
| Audit JSON (`main.py`) | `findings[*]` with the existing keys (`rule`, `severity`, `file`, `line`, `message`, `agent`, `tools`, `evidence`) plus `tier`, `vulnerability_type` | `possible_findings[*]`, same shape |
| SARIF | results at today's level | results at level `note`, `properties.tier = "possible"` |
| Audit baseline | version 1, unchanged model | version 2 model: `tier` per chain; for a grouped finding `members` and `member_digest` |

```python
# ziran/application/static_analysis/analyzer.py
@dataclass
class StaticFinding:
    ...
    tier: Tier = "evidenced"
    vulnerability_type: str | None = None
    evidence: Mapping[str, Any] = field(default_factory=dict)   # the safe projection only

# ziran/application/static_analysis/claude_code_audit.py
@dataclass
class AgentChainAnalysis:
    evidenced: list[DangerousChain]
    possible: list[DangerousChain]
    warnings: list[str]
def agent_analysis(agent, ...) -> AgentChainAnalysis      # agent_chains(...) stays and returns .evidenced
```

The safe projection of a chain's evidence for the audit holds `facts`, `promote_by`, `guards`,
`reason_code`, `completeness`, `counts`, `member_digest`, the capped member lists and
`members_truncated`. Nothing else is copied.

## Baseline version 2

```python
class BaselineChainV2(BaselineChain):      # inherits tools, vulnerability_type, severity and extra="forbid"
    tier: Tier
    member_digest: str | None = None       # grouped finding only
    members: dict[str, list[str]] | None = None   # full sorted sets, up to MAX_BASELINE_MEMBERS (1,000) ids
    members_complete: bool = True
class AuditBaselineV2(BaseModel):          # extra="forbid"; version: Literal[2]
```

`AuditBaseline` (version 1) and its nested models are not touched. The reader picks the model by
`version`. Comparison on apply:

| Baseline | Now | Result |
|---|---|---|
| absent | evidenced chain | BL003 (today) |
| absent | possible chain, `--tier all` | BL003 |
| absent | possible chain, default tier | not reported |
| possible | evidenced | BL003, promotion |
| evidenced | possible | narrowing `chain_demoted` |
| grouped, members comparable | a member that is not in the baseline (a sink, a source, a new type for a known sink) | BL003, widening; a same-count replacement is one |
| grouped, members comparable | a subset | narrowing `member_removed` |
| grouped, `members_complete == False` | a different digest | BL003, "membership changed, not comparable" |
| present | absent | narrowing `chain_removed` (today) |

A version 1 baseline applied with `--tier all` has no possible chains recorded, so each one is
BL003 and the message says to record a version 2 baseline.

## Settling hints

`evidence.promote_by` is a list of `{fact, action, available, outcomes}`. The key keeps its name
for the consumers of specs 183 to 186. `outcomes` is a subset of `promoted`, `removed`,
`replaced`: settling a fact can confirm the chain, refute it, or replace a grouped finding by
concrete ones.

`available` is static. The reducer sets it from one table, `SETTLING_ACTIONS` in
`chain_evidence.py`, which maps each action to whether this version of ziran has it ("Exists
today" below). It says the action exists. It does not say the action can run for this chain in
this run: for `replay_path` that is decided per run by spec 184 (its flags, the scope, the
adapter and the argument binding) and is shown in that chain's replay outcome.

| Action | Exists today | Settles | Outcomes |
|---|---|---|---|
| `add_mcp_snapshot` | yes: the project MCP snapshot the audit reads (`scan.mcp_snapshot_tools`) | an `inherited` or `mcp_unlisted` gap | replaced, removed |
| `add_tools_key` | yes: the agent file's `tools` line | an `inherited` gap | replaced, removed |
| `rescan` | yes | `refresh_failed`, `refresh_changed`, `handoff_unavailable` | replaced, removed |
| `add_operator_guard` | yes: `guards:` in `.ziran/detectors.yaml` (a no-network deny, an allow-list) | a code tool's egress | removed, or stays possible |
| `add_network_tool_evidence` | no: there is no operator key that grants network reach | a code tool's egress | promoted. Marked new work. |
| `declare_role` | no: role overrides come from the capability job only, and `detectors.yaml` has no role key | a `fallback` or `unknown` role | promoted, removed. Marked new work (#666). |
| `replay_path` | no in this spec. Spec 184 (#669) sets its `SETTLING_ACTIONS` entry to yes in the change that adds forced replay, and from then on the reducer writes `available: true` for it | any fact a marker replay can observe | observed for one snapshot; the static tier does not change (see the chain contract of spec 182) |

An action that does not exist yet is still listed, with `"available": false`, so a reader is not
sent to an option the CLI does not have. No other spec writes `available`; a spec that adds an
action changes its table entry.
