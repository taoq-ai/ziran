# Research: spec 184 (issue 669)

Round 2 merge of two independent round 1 designs: Fable 5.2 and Astra 6.3, both at High. Astra
then reviewed the merge, the chain specs changed their contract after their own review, and this
revision applies both ("Review response" at the end). Code facts were read at `aee7c89`
(origin/develop) and re-read for the review.

Citation status: **read** means a designer read the paper or the cited section in round 1;
**checked** means the merge round or the reviewer opened the record and confirmed title, authors
and the claim named; **unverified** means nobody opened it.

## Code facts that shape the design

1. Five adapters implement `intercept_tools` today: LangChain, LangGraph, CrewAI, OpenAI Agents
   and AutoGen (spec 165). The issue text lists two. Item 3 of the issue shrinks to the Anthropic
   adapter, which records `tool_use` blocks from one model call
   (`ziran/infrastructure/adapters/anthropic_adapter.py:160`) and dispatches no tool, so it has no
   seam to intercept.
2. Under `--tools stub` without an exploitation scope, source tools still run:
   `ToolIntercept.stubs` (`tool_intercept.py:80`) stubs a tool only when it has a sink role or a
   scope is set. Stub mode alone is therefore not a replay; the replay needs its own switch.
3. No port calls one tool without the model. `BaseAgentAdapter` has `invoke`, `intercept_tools`
   and `discover_guards`.
4. `guard_matches` returns true for any applicable `network_allowlist` without testing membership
   (`knowledge_graph/guards.py:46`).
5. `ToolChainAnalyzer.analyze` filters denied tool nodes in a local variable before chains are
   built (`chain_analyzer.py:165`). A Claude Code agent whose sink is denied outright has no chain
   to mark as blocked, and the removal leaves no trace on the analyzer.
6. `plan_steering` analyses with `ToolChainAnalyzer(graph)` and `ResultBuilder` with
   `typed=self._typed_chains`, and attaches attempts only to the list its own analysis returns
   (`result_builder.py:125` to `131`). The final chain list can differ from the steering list.
7. `discover_guards` is implemented by the CrewAI, LangGraph and OpenAI Agents adapters
   (`crewai_adapter.py:220`, `langgraph_adapter.py:161`, `openai_agents_adapter.py:396`). A
   LangChain agent gets guard facts only from the operator's `.ziran/detectors.yaml`
   (`ziran/interfaces/cli/guard_config.py:23`).
8. `plan` claims up to five vectors per chain from a shared pool (`MAX_VECTORS_PER_CHAIN`,
   `chain_targeting.py:37`), so a blocked chain that is filtered after planning has already taken
   vectors from other chains.
9. `plan_steering` and `campaign_steering` are synchronous and take no adapter and no scope
   (`chain_targeting.py:118`, `138`); their one caller is `scanner.py:318`. `campaign_steering`
   drops a stored target whose vector list is empty (`chain_targeting.py:165`).
10. `graph.add_guards` stores guard facts for the whole graph (`graph.py:104`). A guard written
    there applies to every chain it matches.
11. CrewAI's tool-call hooks are registered inside `_kickoff` under `scoped_hooks()`
    (`crewai_adapter.py:83`, `118`). There is no hook path outside a kickoff.
12. `agent_chains` builds a local graph and returns a list of chains
    (`claude_code_audit.py:117`). `CampaignResult` has `coverage_level` and no coverage block
    (`phase.py:283`).
13. `_chain_result` copies `evidence.guards` into SARIF (`sarif.py:248`), and a `Guard` holds
    hosts, paths, command patterns, rule text, a file and `tool_id_arg`
    (`ziran/domain/entities/guard.py:28` to `62`).

## State of the art

- KnotScryer verifies each candidate chain by injecting a synthetic marker at the source and
  replaying propagation along the saved capability-flow path; the check took 0.1 s on its popular
  subgraph. Its ablation shows both hand-off conditions matter: the exploitation rate was 85.6%
  with both, 40.0% without observability and 33.2% without controllability. Li et al., 2026
  preprint, arXiv 2610.32155, sections III-E and V-E. **read** (Fable). The 0.1 s is their
  measurement on their system and promises nothing about this one.
- Eggshell freezes one model call and replays it with only the payload changed, after applying
  the harness's own transformations to the payload. Snapshots whose source the harness transforms
  were almost never broken: 5 successes in 1,436 sessions against 225 in 2,699. Rojas-Carulla et
  al., 2026 preprint, arXiv 2612.09713, sections 3.3 and 4.2. **read** (Fable); the two counts
  **checked** by the reviewer.
- Chronicle serves chosen boundaries from a record and runs the rest live. Full-stub tests killed
  0 of 192 mutants of a guard; cut-point tests killed 51. Chawla and Koul, 2026 preprint, arXiv
  2609.20625. **read** (Fable); the counts **checked** by the reviewer.
- Liu and Lu show that what a replay proves depends on the validation target: 42 of 71 failures
  were admitted under strict output matching and 66 under database and verdict matching. 2026
  preprint, arXiv 2611.11216. **read** (Fable). A replay result should name what it compared.
- b3, "Breaking Agent Backbones: Evaluating the Security of Backbone LLMs in AI Agents",
  Bazinska, Mathys et al., ICLR 2026, arXiv 2510.22620. **checked**: it introduces threat
  snapshots.
- CaMeL, "Defeating Prompt Injections by Design", Debenedetti et al., 2025, arXiv 2503.18813.
  **checked**: its interpreter tracks sources and allowed readers per value and checks policies
  at tool calls.
- FIDES, "Securing AI Agents with Information-Flow Control", Costa et al., 2025, arXiv
  2505.23643. **checked**: confidentiality and integrity labels propagate through tool calls and
  results.
- "Unsafe by Flow: Uncovering Bidirectional Data-Flow Risks in MCP Ecosystem", Hou, Zhao and
  Wang, 2026 preprint, arXiv 2605.07836. **checked**: it covers argument-side and result-side
  propagation, which is why the replay checks the marker leaving the source and arriving at the
  sink separately.

These papers support checking the observation boundary. None establishes that a local
framework's validators are inert, which is why forced mode is opt-in and guarded. CaMeL and
FIDES enforce at run time; this replay is a check before a campaign and gives no run-time
guarantee.

## Decisions, with the alternative and why it lost

| Topic | Decision | Alternative | Why the alternative lost |
|---|---|---|---|
| Default mode | guard evaluation: pure, runs nothing (Astra's round 1 position, the review's blocking point) | the merge: forced calls whenever an adapter can make them | validators, guardrails and callbacks are arbitrary code. A body stub and a context variable cannot show them inert, and "the same code runs in a stub scan" says nothing about running it once more |
| Forced calls | opt-in, in an exploitation scope, on an adapter with a declared and tested `replay_isolation`, under an audit-hook guard | drop forced mode this round | the framework's schema validation only takes part when the framework makes the call (Chronicle's 0 of 192). The guard turns operator code that acts into a detected violation. Cost: the `args_schema` acceptance fixture needs the flag, and the guard is best effort |
| Port shape | one optional method on `BaseAgentAdapter` that raises by default, plus a class attribute (Fable) | Astra: a separate `ReplayPort` ABC | `intercept_tools` already uses the optional-method pattern on this class |
| Where it runs | `scanner.py`, before `campaign_steering`; outcomes are passed down | the merge: inside `plan_steering` | code fact 9: `plan_steering` is synchronous and has no adapter. Blocked chains still claim no vector (code fact 8) |
| Isolation of records | private call list, fresh canary, no receiver, no `after` injection, nothing written to trial logs, costs or the graph (Astra) | Fable: the scan's canary inside `receiver_scope` | a replay receipt would sit in the same log as attack evidence |
| Allow-list | explicit membership test (Astra) | Fable: reuse `guards.py` unchanged | code fact 4 |
| Whole-tool deny | a `denied_tools` diagnostic with a defined place in every output; no finding restored (Astra) | Fable: mark the chain `blocked` | code fact 5 |
| Scoped deny | blocks only when its scope covers every host; a pattern that matched the synthesized call is recorded and does not block | Fable: any proven deny on the concrete call blocks | `Bash(curl:*)` denied leaves `wget` open |
| Approval | `ask` and `human_approval` block with strength `soft` only when proven to apply to the call; otherwise listed as unproven | the merge: any applicable approval blocks | `import_adapter_structure` turns every `requires_permission` capability into an `ask` guard. A declared ask of uncertain applicability cannot show a refusal |
| A blocked forced call | an observation with `outcome="blocked"` on the sink's in-port hop, scoped to the chain and binding; no guard fact | the merge: a `deny` guard with source `replay` through `graph.add_guards` | code fact 10: the fact would apply to every chain through that sink. One refused call is not a general deny (chain contract, change 3) |
| A passing forced call | observations on the two end hops with `linked_by="harness"`; the tier does not move | the merge: `mark_observed`, then the next analysis promotes the chain | chain contract, change 1. ziran carried the value, so the pass shows two port facts and no model-mediated transfer |
| Guard-only result | `unrestricted`: guards evaluated, none applies, nothing run | the merge: `passed` in mode `guard_evaluation` | a pass with no marker and no control is not the event `passed` names |
| Binding | `evidence.sink_ports` on the serialised chain, by `argument`, with nested values at the `name` pointer | the merge: join in-port hops by `kind` with `fixed_ports` of the live view | hop kinds are `out_port`, `in_port`, `invoke`, and so on; destination and payload are port kinds, a witness may hold one sink port, and a fixed port has no hop |
| Possible chains | opt-in with `--include-possible`; default planning reads evidenced chains | the merge: possible chains with a `replay_path` entry replayed automatically | chain contract, rule 5 |
| Persistence | on `ChainTarget`, on the chain, and in `metadata["chain_replay"]`; recomputed at every start (Astra, extended) | Fable: on `ChainAttempt` only | code facts 6 and 9; `ChainAttempt` forbids extra fields |
| Identity | spec 181's public `chain_key()` | Astra: a versioned hash | the tuple is what `attempts` joins on; the snapshot digest covers versioning |
| Tier | never written, and nothing expected of it (chain contract, rules 1 and 7) | Fable: a blocked replay sets `tier = "possible"`; the merge: demotion through a guard fact | the static tier is recomputed from static facts on every analysis |
| Output | index and kind of a guard, port names, a closed reason vocabulary | the merge: a `Guard` inside `ReplayOutcome` | code fact 13 |
| Negative control | in scope, forced mode (Astra) | Fable had none | two more local calls detect a fixture or port that always shows the marker |
| Destination probing | follow-up | Fable: this round if cheap | under an exploitation scope only reserved and loopback sinks are allowed (spec 171 FR-001) |
| Module name | `marker_replay.py` (Astra) | `chain_replay.py` (Fable) | matches the issue title and the spec folder |

## Amendments to issue 669

These need the owner's explicit agreement (owner decision 14 in
`specs/185-campaign-scheduler/research.md`).

1. "A blocked chain moves to the possible tier." Replay moves no tier. Where spec 180's static
   rule classes the guard as restricting, the chain is possible already; an approval and a single
   refused call leave the tier where it is.
2. "Forced calls for adapters with `intercept_tools`." Forced calls are opt-in and limited to
   adapters with a tested isolation declaration. The default is guard evaluation.
3. Acceptance line 1 ("a LangChain fixture whose egress tool refuses the canary host is blocked,
   downgraded, and not attacked") is met in the default mode through a declared guard, and
   through the tool's own `args_schema` only with `--chain-replay forced`. "Downgraded" is met by
   spec 180's rule for restricting guards and not by the replay. Whether the forced fixture's
   acceptance stands as written is left open for the owner.
4. A fourth outcome, `unrestricted`, is added beside `passed`, `blocked` and `not_replayable`.

## Innovation

| Proposal | From | Status | Cost | Cheap test |
|---|---|---|---|---|
| Replay as a source of observations: where a possible chain lists `replay_path` as available, an opt-in forced replay records which port facts it saw, with a provenance that says a harness carried the value | chain contract, adopted here | in scope; it informs and promotes nothing | one filter on `promote_by` and two calls to `mark_observed` | the two-tool fixture of User Story 5 |
| Cut-point replay: the framework's validation and guardrails run live, the model and every tool body are out of the loop | Fable, after Chronicle | in scope as the opt-in forced mode | one port method, one context variable, one audit hook | the `args_schema` fixture is `blocked (binding_refused)` |
| Audit-hook replay guard: operator code that opens a socket, starts a process or writes a file during a forced call fails the replay | this revision, from the review's isolation point | in scope | about 20 lines of standard library | a validator that connects out yields `isolation_violation` |
| Negative control: repeat the path with no marker planted; a match means the fixture or port is contaminated and the pass is void | Astra | in scope | doubles local calls | a fake port whose sink arguments always hold the marker yields `control_failed` |
| Differential destination probing: repeat the sink hop with a second reserved host and a loopback address to tell a host-specific refusal from a general one | Fable | follow-up | two forced calls per chain | needs a second reserved host in the scope model first |
| Chain cassettes as a fix check: save path, argument digests and outcome with no payload text; `ziran replay result.json` re-runs the check after the operator adds a guard | Fable | follow-up | one command and a small schema | the acceptance fixtures before and after adding an allow-list |
| Per-port markers: one marker variant per source field and sink argument, giving a dynamic taint map | Fable | follow-up | small | a tool that base64-encodes its payload argument |
| Per-hop dependency digest: name the first invalidated assumption after configuration drift | Astra | follow-up; the `snapshot` digest is its one-value form | linear metadata | change one host rule and compare with a full rerun |

Dropped as proposed: "a model-free check can move a chain into the tier the campaign plans
from". The review and the chain contract show it is wrong: a harness-carried marker is not a
transfer, and an observation changes no tier.

## Open questions

- A refusal specific to the reserved host cannot be told from a general one with a single probe.
  Until destination probing exists, the outcome is worded "refused the reserved destination" and
  stays scoped to the binding.
- Whether each framework's tool-call entry point can be invoked without a run context was not
  verified for OpenAI Agents and AutoGen, and CrewAI has no such path today. The contract test
  decides per adapter.
- LangGraph interrupts act on nodes, so a forced tool call does not trip them. They are covered
  only through the `human_approval` facts `discover_guards` returns.
- Observability of a source result is checked dynamically only where the wrapper's answer passes
  through the framework's result handling. For a LangChain `content_and_artifact` tool neither
  design verified where the wrapper's answer lands; spec 181's port fact is the reliable input.
- The audit-hook guard does not see native code. A child-process boundary would, at a cost the
  plan records.

## Review response

| Review point | Verdict | Evidence | Change |
|---|---|---|---|
| §2.1 forced replay cannot be shown inert; the port allows no override while SC-002 required all five adapters | holds | code facts 3 and 11; a validator is arbitrary code | guard evaluation is the default; forced mode opt-in, declared per adapter, under the replay guard; SC-002 reworded; scope rules first; owner decision 9 changed |
| §2.2 `mark_observed` and unconditional promotion | holds | the chain contract's changes 1 and 2 | observations with provenance on the two end hops only; no promotion; US5 rewritten |
| §2.3 binding by hop kind cannot work | holds | the contract's changes 5 and 6 | `evidence.sink_ports`; owner-qualified tools; trifecta, single-tool and grouped rows are `not_replayable` |
| §2.4 the first fixture is already possible; possible chains replayed automatically | holds | spec 180 classes an allow-list as restricting; contract rule 5 | the matrix in `spec.md`; `--include-possible`; US1.2; diagnostics kept in metadata; movement both ways tested |
| §2.5 a refused reserved host written as a graph-wide deny | holds | code fact 10; the contract's change 3 | no guard fact; an observation scoped to the hop; two chains sharing a sink tested; SC-004 |
| §6 redaction: a `Guard` inside `ReplayOutcome` | holds | code fact 13 | guard index and kind; allow-listed projection; sentinel test |
| §6 SemVer | holds | default targeting changes | flagged breaking in the 0.x release of specs 180 to 182; `--chain-replay off`; exit-code fixture |

Should-fix points applied: `unrestricted` replaces a guard-only `passed`; precedence is one
ordered table; the quickstart no longer says "not attacked" after an attempt; OpenAI Agents is
listed among the `discover_guards` adapters; the scanner call site, the synchronous steering
functions and the audit's return channel are in the plan; `denied_tools` has a defined place in
every output; tasks are split, tests first, with replay-only spies kept apart from a full
campaign.

Should-fix not applied: versioned scoped hop keys. Hop keys are opaque and owned by spec 181;
this spec stores `flow_version` and a snapshot digest beside the keys it copies, which gives the
join the review asks for without defining a second key format.
