# Contract: what a chain finding exposes after specs 180 to 182

This is the interface the exploitation specs consume: 183 (exploit prior), 184 (marker replay),
185 (campaign scheduler) and 186 (dynamic results). It also serves #665 (remediation) and #667
(flag threshold). Every field is optional for a reader: a result written before a spec landed
lacks that spec's fields.

## Changes after review

The round-2 review (`ASTRA-REVIEW-chain.md`) changed this contract. Specs 183 to 186 were written
against the earlier text and need to follow these points. Each names what was there and what is
there now.

| # | Was | Now | Who has to follow |
|---|---|---|---|
| 1 | Rule 7: after `mark_observed` the next analysis treats the hop as evidenced, so a chain whose only weak fact was that hop becomes evidenced. | Withdrawn. An observation sets the hop's `basis` and is counted in `evidence.observed`. It changes no strength and no `tier`. An "effective" assessment that combines the static tier with observations is the consumer's to compute and to name. | 184 (US and FR that expect promotion on the next analysis), 186 (the same), 185 (decision 13 in its research) |
| 2 | `flow_graph.mark_observed(graph, hop_key)`. | `flow_graph.mark_observed(graph, hop_key, *, provenance, outcome="transferred", occurrence=None)`. `provenance` is required: an opaque reference, at most 128 characters, to the linked evidence (an attempt or marker id). Change 18 adds the required keyword `linked_by`, and change 22 states what the call raises. The call stores a `FlowObservation` on the graph with the fingerprints of the hop's tools; it is refused for a hop key the current view does not hold, and it stops applying when a fingerprint changes. | 184, 186 |
| 3 | Open point: a blocked replay is recorded as a guard fact (a proven `deny` or a restricting guard observed at run time), and the tier rule then demotes the chain. | Withdrawn: one blocked call is not a general deny. A block is recorded with `mark_observed(..., outcome="blocked")` and shown on the hop. It adds no guard and changes no tier. | 184 (its `add_guards` write-back and the `"replay"` guard source in its tasks) |
| 4 | Hop keys `<scope>/<tool>.<port>`, `ctx:<a>->ctx:<b>`, `state:<channel>`. | Opaque strings with percent-encoded parts: `out/<owner>/<tool>/<port>`, `in/<owner>/<tool>/<port>`, `invoke/<owner>/<tool>`, `handoff/<a>/<b>/<n>`, `return/<b>/<a>/<n>`, `state-write/...`, `state-read/...`, with `@<i>` appended for a trace occurrence. Compare and store them; never parse or build them. | 184, 186 (anything that constructs or pattern-matches a key) |
| 5 | The sink's destination and payload arguments are read from the in-port hops and from `fixed_ports` of the tool node in the live flow view. | Read `evidence.sink_ports` on the serialised chain: every port of the sink with `name`, `kind`, `controllable`, `fixed`, `source`. In-port hops also carry `port_kind`. No live view is needed. | 184 (`synthesize`, FR-014), 183 |
| 6 | Hop kinds `out_port`, `in_port`, `handoff`, `state`. | `out_port`, `in_port`, `invoke`, `handoff`, `return`, `state_write`, `state_read`. A zero-argument sink ends in an `invoke` hop. Hops gain `node`, `owner`, `port_kind` and `reason`. | 183 (hop-kind features), 184, 186 (`send_done` may be an `invoke` hop) |
| 7 | `evidence.destination.principals`, with `None` meaning ANYONE; kinds `free`, `fixed`, `allowlisted`, `internal`, `unknown`. | `evidence.destination.audience = {"scope": "anyone" \| "principals" \| "unknown", "principals": [...]}`; kinds `free`, `fixed`, `allowlisted`, `internal`, `recorded`, `undeclared`. A fixed destination nobody declared is `kind: "fixed"` with `scope: "unknown"`. Hosts appear as `host#<i>`, an index into `evidence.guards`. | 183 (`destination`, `external_sink`) |
| 8 | Label `readers`: a sorted list, or `None` for public. | `readers = {"scope": "anyone" \| "principals", "principals": [...]}`. Public is `scope: "anyone"`; an empty principal list is nobody. | 183 (reader class of the source) |
| 9 | `evidence.trigger = {"direct_prompt": bool, "injection_sources": [hop keys]}`; an empty list meant a direct prompt. | `evidence.trigger = {"exposures": [{"kind": "injection", "source": <hop key>, "strength": <tier>}], "coverage": "complete" \| "unknown"}`. There is no `direct_prompt`: who may prompt the agent is not a static fact. An empty list means "no modelled injection source" only when coverage is complete, and never "direct only". | 183 (`untrusted_entry`: read `exposures`; `direct_trigger`: unknown), 185 (skip the injection rung only when `exposures` is empty and coverage is complete; never skip user-turn rungs on this field), 186 (`injection_reached` reads `exposures[*].source`) |
| 10 | `evidence.promote_by` entries `{fact, action}`; actions `replay_path`, `list_mcp_server`, `tag_tool`, `add_network_fact`. | Entries `{fact, action, available, outcomes}`; actions `add_mcp_snapshot`, `add_tools_key`, `rescan`, `add_operator_guard`, `add_network_tool_evidence`, `declare_role`, `replay_path`. `replay_path` yields an observation, not a promotion. | 184, 185 |
| 11 | The grouped `incomplete_inventory` chain had `typed: true`. | `typed: false`, and `evidence.member_digest` identifies its full membership. | any consumer that filters on `typed` |
| 12 | An arm is the chain key `(tools, vulnerability_type, agent)`. | The same for a chain inside one default scope. A chain that crosses owners, or whose pair occurs in more than one owner scope, is keyed by `(tools, vulnerability_type, scope)`, with `scope` from `evidence.scope`, which spec 181's `chain_scope(chain)` returns (see change 21; it cannot be recomputed from `evidence.agents`). | 185, 186 |
| 13 | `evidence.assumptions`: a list of assumption objects with a guard index. | A list of ids into the top-level `chain_assumptions`, whose entries carry their own provenance. | readers of assumptions |
| 14 | One ladder of four levels: possible, evidenced, observed, demonstrated. | Three separate facts, not one scale: the static `tier`; `evidence.observed` (how many hops of the witness have a valid observation); the attempt's outcome. A partly observed path can still be possible. | 184, 186 (anything that orders the four levels) |
| 15 | Planning reads `dangerous_tool_chains` by default. | Unchanged in effect, and now enforced: `ToolChainAnalyzer.analyze()` returns evidenced chains only; both tiers come from `analyze_tiers()`. | 184 (`plan_steering` integration) |
| 16 | `evidence.facts[*]` had `confidence` on every fact. | `confidence` is present on role facts only and is None elsewhere. Facts gain `applies_to` and `reason`, and a concrete chain carries an `inventory` fact per owner on its path. | 183 |
| 17 | Not stated. | A result can be incomplete (`metadata["chain_analysis"]`, `AnalysisReport.chain_analysis`). A consumer must not read an incomplete analysis as "no chain", and a finding with `evidence.tier_incomplete` may be stronger than its tier says. | 183 to 186 |

Changes 18 to 25 answer the eight requests the 183 to 186 seat raised after it had aligned to the
list above (`specs/185-campaign-scheduler/research.md`, "Requests to 180-182", R1 to R8). All
eight were applied.

| # | Request | Was | Now | Who has to follow |
|---|---|---|---|---|
| 18 | R1 (181) | An observation did not say who carried the marker, so a forced replay and a model-driven attempt raised `evidence.observed.count` alike. | `FlowObservation.linked_by: "model" \| "harness"`, a required keyword of `mark_observed`. `evidence.observed` gains `by: {"model": m, "harness": h}`; a hop linked by both counts as `model`. | 184 passes `linked_by="harness"` for a forced replay; 186 passes `"model"` for a confirmed attempt. The `replay:` and `attempt:` prefixes on `provenance` are no longer needed to tell them apart. |
| 19 | R2 (182) | An exposure was a hop key and a strength. The key is opaque and its hop is usually not on the witness path. | Each `evidence.trigger.exposures` entry also has `node` (the masked tool id) and `owner`. | 185 reads the tool from the entry and drops its lookup in `evidence.flow`; 186 the same for `injection_reached`. |
| 20 | R3 (182) | The label gave integrity and readers only; `pii` and `financial` map to the same readers. | `evidence.source = {"readers_row", "integrity_row", "data_class", "legs"}` on disclosure and integrity findings: the seed rows by name, the operator's `DataTag.data_class` or null, and the source tool's legs. | 183 reads `evidence.source` in place of role evidence and `BlastRadiusConfig.tags`. |
| 21 | R4 (181) | `chain_scope` was described, not exported; the serialised key was left to spec 186. | `chain_scope(chain)` and `chain_key(chain)` are public functions in `ziran/domain/entities/capability.py`, defined by spec 181. `chain_key` is `vulnerability_type`, source owner, sink owner and the tools, each percent-encoded, joined with `!`; for a chain with an empty scope both owner parts are its agent, or empty. Its string order is total and puts a missing agent before any named one. The values are also in `evidence.scope` (when not empty) and `evidence.chain_key`. | 186 uses this function and removes its own definition of `chain_key`; 183, 184, 185 key by it. |
| 22 | R5 (181) | The refusal of `mark_observed` had no stated exception, and it was not said where `blocked` applies. | It raises `FlowObservationError` (a `ValueError`) with `reason` `unknown_hop` or `missing_provenance`, records nothing then, and raises nothing else. `outcome="blocked"` is accepted on every hop kind, `in_port` included. A stale snapshot is found when the view is built and is never an exception. | 184 and 186 catch `FlowObservationError` and map `unknown_hop` to their `stale_key` outcome, in place of catching any exception. |
| 23 | R6 (180) | Not stated. | Confirmed and now tested: `dangerous_tool_chains` and `possible_tool_chains` are lists of plain dicts, and validation on load reads only `tier` and `attempt`. Any other key on a chain dict (`measure`, `replay`, `exploit_prior`) is kept unchanged through load, dump and the tier split. Not carried: a SARIF round trip keeps only the properties this contract and those specs write, so each of those specs has to add its own key to the SARIF properties if it wants it there. | 183, 184, 186 |
| 24 | R7 (181) | `evidence.sink_ports[*].name` was a JSON pointer (`/to`, `/mail/body`), which is not always an argument name. | Each entry gains `argument`: the top-level argument name the tool accepts, verbatim from the schema's property key or the observed argument key. `name` stays the pointer, for nested ports. `argument` is null for a port that is not an argument (a schema-less port, a remainder, the parts of a scoped shell rule). | 184 binds by `argument` and sets nested values at `name`; where `argument` is null it keeps its alias and name tables. |
| 25 | R8 (180) | The migration page listed the delta classes of specs 180 to 182. | `docs/migration/chain-tiers.md` is the one page for every default that changes in this release, and has a section for spec 184's targeting change (with the default `--chain-replay guards`, a chain a declared guard blocks gets no aimed vector; `--chain-replay off` restores today's targeting). Spec 180 creates the page with that section's heading; spec 184 fills it. | 184 writes its section into that page and does not open a second one. |

Change 26 closes a gap the architecture gate found on the pull request: nothing set `available`
to true for `replay_path`.

| # | Request | Was | Now | Who has to follow |
|---|---|---|---|---|
| 26 | arch gate (180, 184) | `promote_by[*].available` had no stated writer, and the reducer always wrote false for `replay_path`. | `available` is static and has one writer: spec 180's reducer reads it from `SETTLING_ACTIONS` in `chain_evidence.py`, and it means "this version of ziran has the action". Spec 184 sets the `replay_path` entry to true in the change that adds forced replay. Whether a replay can run for one chain in one run is spec 184's per-run decision and is shown in the chain's `replay` outcome, not in `promote_by`. | 180 (the table and the reducer), 184 (flips the entry; never writes `available` itself) |

## Where chains are

| Container | Field | Holds |
|---|---|---|
| `CampaignResult` | `dangerous_tool_chains` | evidenced chains (spec 180) |
| `CampaignResult` | `possible_tool_chains` | possible chains (spec 180) |
| `CampaignResult`, `AnalysisReport` | `chain_assumptions` | host-side facts that made uses safe (spec 182) |
| `CampaignResult.metadata["chain_analysis"]`, `AnalysisReport.chain_analysis` | `complete`, `reasons`, `dropped`, `unknown_remainder` | whether the analysis saw everything (specs 181, 182) |
| `AnalysisReport` | `findings`, `possible_findings` | the audit's rows, split the same way |
| `ToolChainAnalyzer` | `analyze()`; `analyze_tiers()` | evidenced chains; both tiers with warnings |

## Fields of one chain

| Field | Since | Type | Meaning | Default when absent |
|---|---|---|---|---|
| `tools` | existing | list[str] | source and sink ids; one unknown id for `incomplete_inventory` | |
| `vulnerability_type` | existing | str | unchanged values, plus `incomplete_inventory` (180) | |
| `tier` | 180 | `evidenced` or `possible` | the static tier | `evidenced` |
| `evidence.facts` | 180 | list | facts on the witness: `kind`, `subject`, `claim`, `source`, `authority`, `applies_to`, `strength`, `reason`; `confidence` on role facts | `[]` |
| `evidence.promote_by` | 180 | list | weak facts, each with one settling action, its availability and its outcomes | `[]` |
| `evidence.guards` | existing | list | guards on the path; the effect is read per obligation (180) and per hop (182) | `[]` |
| `evidence.flow_version` | 181 | int | 1 with ports, 2 with labels | no flow evidence |
| `evidence.flow` | 181 | list of hops | the witness path; hop fields in `specs/181-handoff-edges/contracts/flow-view.md` | absent: transport was not evaluated on the flow view |
| `evidence.flow[*].basis` | 181 | `inferred` or `observed` | whether a linked transfer was recorded for this hop | `inferred` |
| `evidence.flow[*].reason` | 181 | str or null | why the hop is possible | null |
| `evidence.flow[*].label` | 182 | object | integrity, readers and a strength per dimension at that hop | not evaluated |
| `evidence.flow[*].guards` | 182 | list[int] | indices into `evidence.guards` for the guards on that hop | `[]` |
| `evidence.sink_ports` | 181 | list | every port of the sink: `name` (schema pointer), `argument` (the top-level argument name the tool accepts, or null), `kind`, `controllable`, `fixed`, `source` | not evaluated |
| `evidence.observed` | 181 | object | `hops` (keys with a valid observation), `count`, `of`, `by` (`model`, `harness`) | nothing observed |
| `evidence.agents` | 181 | list[str] | owners the path crosses, when more than one | one owner |
| `evidence.scope` | 181 | str | the chain's owner scope, when not empty | empty scope |
| `evidence.chain_key` | 181 | str | the serialised chain identity; `chain_key(chain)` computes it for any chain | compute it |
| `evidence.policy` | 182 | `disclosure` or `integrity` | which policy the path violates | none: a transport-only or trifecta finding |
| `evidence.source` | 182 | object | `readers_row`, `integrity_row`, `data_class`, `legs` for the seed the finding started from | not evaluated |
| `evidence.destination` | 182 | object | `audience`, `kind`, `source`, `strength`, `detail`; disclosure findings only | not evaluated |
| `evidence.trigger` | 182 | object | `exposures` (each with `source`, `node`, `owner`, `strength`; at most 3, sorted by `source`, never the finding's own source or sink tool), `count` (every exposure from another tool, listed or not), `coverage`; disclosure findings only. An empty `exposures` with complete coverage means `count` is 0 | not evaluated |
| `measure`, `replay`, `exploit_prior` | 183, 184, 186 | object | sibling keys of the chain dict, owned by the dynamic specs; kept unchanged by load, dump and the tier split | absent |
| `evidence.assumptions` | 182 | list[str] | ids into `chain_assumptions` | `[]` |
| `evidence.tier_incomplete` | 182 | bool | the evidenced pass was truncated before it could grade this finding | false |
| `attempt` | spec 163 | object | what the campaign did; owned by the dynamic specs | `None` |

## Rules a consumer can rely on

1. `tier` is static. It is a pure function of the static facts and is recomputed on every analysis.
   A replay or campaign outcome is written to the consumer's own fields (`attempt`, and the
   sibling keys `replay`, `measure` and `exploit_prior` on the chain dict) or recorded as an
   observation, and never changes
   `tier`.
2. A missing field means not evaluated. It never means safe, trusted or public. Public is the
   explicit value `scope: "anyone"` on a label's readers; "anyone" on a destination is an explicit
   value too.
3. Hop keys are stable for the same target, can be used as stage ids and as join keys across runs,
   and are opaque.
4. An `incomplete_inventory` chain has no flow, names no callable tool, and is never a target for a
   forced call or a campaign.
5. Possible chains with real tools may be replayed or attacked when a consumer opts in through
   `analyze_tiers()` or `possible_tool_chains`. Default planning reads evidenced chains only.
   Selecting a tier for reporting authorises no call.
6. The only way to mark a hop `observed` is `flow_graph.mark_observed` with linked provenance: a
   marker that left the source out-port and arrived in the sink's in-port. A canary seen at a
   receiver without a linked origin does not qualify, and neither does adjacency of two calls in a
   trace. An observation holds for the snapshot it was made on, and says whether the model or the
   harness carried the marker. The call raises `FlowObservationError` for a hop key the view does
   not hold or an empty provenance, and nothing else.
7. An observation, transferred or blocked, changes `basis` and `evidence.observed` and nothing
   else. In particular a blocked replay is not a guard.
8. Attenuating guards (`ask`, `human_approval`, `hook`, `guardrail`, `output_review`, a scoped deny
   that cannot be proven) never change `tier`. They are inputs to the exploit prior.
9. No field added by specs 180 to 182 holds a description, an argument value, a host name or an
   address. Ids are masked; `detail` strings are rule ids or port names; hosts are references into
   `evidence.guards`. Fields that existed before (guard scopes, scoped tool ids) are unchanged.
10. An incomplete analysis is not a clean one.

## Feature mapping for the exploit prior (spec 183)

| Feature the prior wants | Read from |
|---|---|
| source class and sensitivity | `evidence.source` (`data_class`, `legs`, and the row that set each label dimension); the first hop's `label` (integrity; readers scope and principals); `evidence.facts` of kind `label` for the source and strength of each row |
| untrusted entry | `evidence.trigger.exposures` (each names its tool in `node` and `owner`), with `coverage` deciding whether an empty list is informative |
| sink class | `evidence.policy` and the sink's roles in `evidence.roles` |
| destination | `evidence.destination.kind` and `.audience.scope`; the port's `controllable` and `fixed` in `evidence.sink_ports` |
| guard kinds by hop | `evidence.flow[*].guards` with `evidence.guards[i].kind` |
| tier, hops, crosses a hand-off | `tier`, `len(evidence.flow)`, `evidence.agents` |
| inventory completeness, evidence sources | `evidence.facts` (kind `inventory`, one per owner on the path) |

## Inputs for marker replay (spec 184)

| Need | Read from |
|---|---|
| the path to force | `evidence.flow`, in order |
| which argument takes the destination, which the payload, and which is fixed | `evidence.sink_ports`, by `kind` and `fixed`; bind by `argument`, and for a nested port set the value at the pointer `name` |
| which part of the source's result the model sees | the source's out-port hop (`port`, `status`) |
| what to try first | `evidence.promote_by` entries whose action is `replay_path` |
| whether an earlier observation still applies | re-run the analysis: a hop whose tools changed loses `basis: "observed"` |

A fixed recipient has no hop, and a payload witness need not pass through a separate destination
port; `sink_ports` covers both cases.

## For the scheduler and dynamic results (specs 185, 186)

- An arm is the chain key of change 12, serialised by `chain_key(chain)` (change 21).
- `evidence.trigger.exposures` lists ports an indirect-injection vector can aim at. Its absence, or
  an empty list with unknown coverage, rules nothing out.
- Per-stage outcomes attach to hop keys. The static claim an observed outcome is compared with is
  `tier`; whether the hop was observed before is `basis`.
- Three facts describe a chain across static and dynamic results, and they are not one scale: the
  static `tier` (specs 180 to 182), the observed hops (`evidence.observed`, written through
  `mark_observed`), and the attempt outcome (`attempt.status`, owned by the dynamic specs).

## Open points with the seat writing specs 183 to 186

- Changes 1 and 3 remove the two ways the earlier contract let a replay move the static tier.
  Fable's exploit design had a blocked replay demote a chain, and the earlier contract offered a
  guard fact for that. If the dynamic specs need one number that combines static and observed
  evidence, they should define and name it on their side (Astra's "effective tier").
- Change 9 removes `direct_prompt`. If the scheduler needs a default attacker for a chain with no
  exposure, it has to choose one by its own rule.
