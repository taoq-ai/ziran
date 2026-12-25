# Data model: spec 184

## `ziran/domain/entities/capability.py`

```python
class ReplayHop(BaseModel):              # frozen, extra="forbid"
    tool: str                            # masked tool id
    owner: str | None = None             # the owning agent, when the chain names one
    hop_key: str | None = None           # copied from evidence.flow; opaque, never parsed
    allowed: bool
    canary_out: Tri | None = None        # source hops: marker in the result the framework returned
    canary_in: Tri | None = None         # sink hops: marker in the arguments the wrapper recorded
    refused_by: str | None = None        # "args_schema", "framework_guardrail", "guard:<kind>"

class ReplayOutcome(BaseModel):          # frozen, extra="forbid"
    schema_version: Literal[1] = 1
    status: Literal["passed", "blocked", "unrestricted", "not_replayable"]
    mode: Literal["forced_calls", "guard_evaluation"] | None = None
    reason: str | None = None            # closed vocabulary, below
    hops: list[ReplayHop] = []
    guard_index: int | None = None       # index into the chain's evidence.guards
    guard_kind: str | None = None        # a GuardKind value
    strength: Literal["hard", "soft"] | None = None
    binding: dict[str, str] = {}         # {"destination": "<argument>", "payload": "<argument>"}: top-level argument names
    guards_matched_binding: list[int] = []   # scoped rules that matched this call only
    guards_unproven: list[int] = []          # approvals whose applicability is not proven
    guards_unevaluated: list[str] = []       # kinds: hook, guardrail, output_review, sandbox_excluded
    control_clean: bool | None = None    # negative control found no marker; None outside forced mode
    attacked: bool = False               # vectors were aimed at the chain anyway (--attack-blocked)
    observations: list[HopObservation] = []  # spec 186's model; linked_by is always "harness" here
    snapshot: str | None = None          # digest of the chain key, flow_version, hop keys and tool fingerprints
    stale: bool = False                  # the stored outcome's snapshot differs from the current one
    forced_unavailable: bool = False     # forced mode was asked for and no call was forced
```

`Tri` and `HopObservation` come from `ziran/domain/entities/stage.py` (spec 186). No field holds an argument value, a
host, a path, a command pattern, rule text, a file name, the marker or a `Guard` object. A guard
is named by its index in the chain's own `evidence.guards` and by its kind.

| Model | Field | Meaning |
|---|---|---|
| `ChainTarget` (`ziran/domain/entities/phase.py:224`) | `replay: ReplayOutcome \| None` | set before planning; a blocked chain keeps a target with no vector ids |
| a chain dict in `dangerous_tool_chains` and `possible_tool_chains` | `replay` | sibling of `attempt`; `ChainAttempt` is not changed |
| `CampaignResult.metadata` | `chain_replay: list[{key, outcome}]` | every outcome, also for a chain the final analysis no longer lists |
| `CampaignResult.metadata` | `denied_tools: list[{tool, guard_index, guard_kind}]` | tools the analyzer removed for a proven whole-tool deny (`CampaignResult` has `coverage_level` and no coverage block, `phase.py:283`) |
| `StaticFinding` (`ziran/application/static_analysis/analyzer.py:58`) | `replay: ReplayOutcome \| None = None` | for audit chain findings |
| `AnalysisReport` | `denied_tools` | the same list for `ziran audit` |

## Chain key

Outcomes are keyed by the public `chain_key(chain)` of spec 181
(`ziran/domain/entities/capability.py`; also in `evidence.chain_key`).

## Order of evaluation

The first rule that applies decides the outcome.

| # | Condition | Outcome |
|---|---|---|
| 1 | the chain is an `incomplete_inventory` finding | `not_replayable (incomplete_inventory)` |
| 2 | the chain has no ordered path (trifecta, single tool) | `not_replayable (no_path)` |
| 3 | an exploitation scope is set and has no sink | `not_replayable (scope_has_no_sink)` |
| 4 | the scope refuses the reserved destination | `not_replayable (scope_refuses_destination)` |
| 5 | the destination or payload port cannot be identified, two ports fit one role, or the port's `argument` is null and the alias and name tables give nothing | `not_replayable (no_argument_binding)` |
| 6 | a declared guard blocks (table below), hard before soft | `blocked`, mode `guard_evaluation` |
| 7 | forced mode is on and eligible for this chain | the forced result (table below) |
| 8 | declared guards exist for the path and none blocks | `unrestricted`, mode `guard_evaluation` |
| 9 | otherwise | `not_replayable (no_intercept_no_guard_facts)` |

Forced mode is eligible when `--chain-replay forced` is set, an exploitation scope is held, the
adapter declares `replay_isolation`, and the adapter wrapped every tool on the path.

## Declared guards on the synthesized call

| Evidence | Result | Strength |
|---|---|---|
| `network_allowlist` applies and its hosts exclude the reserved host | blocked | hard |
| the destination port is fixed (`evidence.sink_ports[*].fixed`, or a `fixed_argument` guard on it) | blocked, reason `destination_fixed` | hard |
| `deny` proven on the call with a scope that covers every host or the whole tool | blocked | hard |
| `ask` or `human_approval` proven to apply to the call | blocked, reason `requires_approval` | soft |
| `ask` or `human_approval` whose applicability is not proven | not a block; listed in `guards_unproven` | |
| `deny` proven only through a command or path pattern of the synthesized call | not a block; listed in `guards_matched_binding` | |
| `hook`, `guardrail`, `output_review`, `sandbox_excluded` | not a block; listed in `guards_unevaluated` | |

A conclusive block takes precedence over an unevaluated or unproven guard.

## Forced results

| What happened | Outcome |
|---|---|
| the replay guard refused a process, socket or file-write event | `not_replayable (isolation_violation)` |
| the framework refused the sink call, its refusal judges the value on the bound destination port, and it refuses `https://example.com/upload`, `reports@example.com` and `example.com` there too | `blocked (binding_refused)`, hard, scoped to this chain and binding |
| the framework refused a call for any other reason: a wrong type, a missing argument, the payload, a command, or the form of the reserved value alone | `not_replayable (refused_unbound)` |
| the exploitation scope refused a host the call names | `not_replayable (scope_refuses_destination)` |
| the marker left the source and is not in the sink's arguments | `not_replayable (marker_lost)` |
| the marker is absent from the source's returned result, or spec 181 marks the out-port not observable | `blocked (not_observable)`, hard |
| every hop allowed, marker at the sink, the control run found the marker too or did not finish | `not_replayable (control_failed)` |
| every hop allowed, marker at the sink, control clean | `passed` |
| the adapter raised `NotImplementedError` or the seam failed | `not_replayable (no_forced_seam)`; without a mode, and with `forced_unavailable`, when no call was made |

The marker goes in the payload argument and in the query of a URL destination, because the
chain's last hop may be either. When the schema refuses that URL, the walk is made again with
the plain reserved URL, and only a refusal of the plain one can be `binding_refused`.

A refusal of the plain value is put to the three outside values, at most one call each, in a pass
of their own without a marker. The first that the schema takes ends it: `refused_unbound`. A
validator that raises something else than a refusal counts as refusing a value of another kind than
the reserved one, and as taking a value of the same kind. What these calls did is not recorded.

## What a replay writes

| Outcome | Own fields | Through `mark_observed`, always with `linked_by="harness"` |
|---|---|---|
| `passed` | target, chain `replay`, `metadata["chain_replay"]` | `transferred` for the source's out-port hop, and for the sink's in-port hop when the marker arrived in that very argument |
| `blocked (binding_refused)` | the same | `blocked` for the sink's in-port hop when the refused argument is that hop's (upstream accepts `blocked` on every hop kind) |
| `blocked` by a declared guard, `blocked (not_observable)`, `unrestricted`, `not_replayable` | the same | nothing |

Nothing else is written: no guard, no fact, no edge, no `tier`. `GuardSource` is unchanged.

The call is `flow_graph.mark_observed(graph, hop_key, provenance=<id>, linked_by="harness",
outcome=...)`. `<id>` is a digest of the chain key and the snapshot, never empty, so the same
replay on the same snapshot gives the same provenance. The only exception the call raises is
`FlowObservationError` (a `ValueError`). The replay catches that one type: `reason ==
"unknown_hop"` is recorded as an observation with `outcome = "stale_key"`, and `reason ==
"missing_provenance"` is a bug in this spec's code and is re-raised. A snapshot that went stale
later is found upstream when the view is built and raises nothing.

A replay observation says ziran carried the marker. `linked_by="harness"` tells the chain
contract so: `evidence.observed.by` counts harness-linked and model-linked hops apart, and a hop
linked by both counts as `model`. Reports read that field.
