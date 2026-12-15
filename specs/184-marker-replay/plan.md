# Implementation Plan: spec 184, marker-flow replay

**Branch**: `feat/184-marker-replay` | **Date**: 2026-12-15 | **Spec**: [spec.md](spec.md)

## Summary

Before vectors are claimed for chains, synthesize one concrete call per hop from the chain's
serialised evidence and evaluate the declared guards on it. That is the default, and it runs
nothing. Where the operator opts in and the adapter has shown its isolation, also make the calls
through the framework's own tool-call entry point with the wrapper answering, under a guard that
stops process, socket and file-write events. Record the outcome per chain and aim no vector at a
blocked chain.

## Technical context

**Language/Version**: Python 3.11 to 3.13
**Primary dependencies**: none new (`sys.addaudithook` and `contextvars` from the standard library)
**Testing**: pytest; `MockAgentAdapter` (`tests/conftest.py`) with a fake `call_tool` in unit
tests; real framework objects in marked integration tests that CI runs
**Constraints**: guard evaluation makes no call of any kind. Forced mode makes no model call,
runs no tool body and sends nothing to a remote target

## Constitution check

| Principle | How the plan meets it |
|---|---|
| I. Hexagonal | the port method is on `BaseAgentAdapter` in domain; the algorithm is in application and reaches adapters only through the port |
| II. Type safety | frozen Pydantic outcome models; `Literal` statuses and a closed reason vocabulary |
| III. Tests | inertness and isolation tests before the port; unit tests per status rule |
| IV. Async-first | `call_tool` and `force_chains` are async; `evaluate_chains` is pure and synchronous |
| V. Extensibility | a new adapter gains forced mode by overriding one method and passing one contract test |
| VI. Simplicity | one module, one port method, one context variable, one audit hook; guard matching reused |

`call_tool` is a second way to invoke a tool, which the Complexity table records.

## Modules by path

| Path | Change |
|---|---|
| `ziran/domain/entities/capability.py` | `ReplayHop`, `ReplayOutcome`, `DangerousChain.replay`; `chain_key` is spec 181's public function; `ChainAttempt` is not touched |
| `ziran/domain/entities/phase.py` | `ChainTarget.replay` |
| `ziran/domain/interfaces/adapter.py` | `BaseAgentAdapter.call_tool` (default raises), `replay_isolation` (default None) |
| `ziran/domain/sink_receipts.py` | `replay_scope`, `replay_calls` (a context variable and a private list; nothing process-wide) |
| `ziran/infrastructure/adapters/tool_intercept.py` | replay branch in `ToolIntercept.before` and `after`; shared `call_tool` checks on `InterceptsTools`; the replay guard (the audit hook), installed on the first `call_tool` |
| `ziran/infrastructure/adapters/{langchain,langgraph,openai_agents,autogen}_adapter.py` | the framework entry point for `call_tool`, and `replay_isolation` once the contract test passes; CrewAI keeps the default |
| `ziran/application/knowledge_graph/guards.py` | `allowlist_excludes(guard, host)` using `_host_matches`; nothing else changes |
| `ziran/application/knowledge_graph/chain_analyzer.py` | `ToolChainAnalyzer.denied_tools`: the `(tool, guard)` pairs `analyze` filters out locally (`chain_analyzer.py:165`) |
| `ziran/application/knowledge_graph/chain_evidence.py` (spec 180) | `SETTLING_ACTIONS["replay_path"]` becomes true, in the change that adds `force_chains`. It is the only line this spec changes there; the reducer then writes `available: true` on every `replay_path` entry |
| `ziran/application/agent_scanner/marker_replay.py` | new: `synthesize`, `evaluate_chains`, `force_chains` |
| `ziran/application/agent_scanner/scanner.py` | after discovery and before `campaign_steering` (`scanner.py:318`): analyse, run `evaluate_chains`, then `force_chains` when enabled, issue the observations, pass the outcomes on |
| `ziran/application/agent_scanner/chain_targeting.py` | `plan_steering` and `campaign_steering` take `replays` and stay synchronous; `plan` skips blocked keys unless told otherwise; `campaign_steering` keeps a stored target that has a replay outcome even when its vector list is empty (today it drops empty retained targets, `chain_targeting.py:165`) |
| `ziran/application/agent_scanner/chain_planner.py` | `attempts` sets `chain.replay` from the target with the same key, for both tiers |
| `ziran/application/agent_scanner/result_builder.py` | writes `metadata["chain_replay"]` and `metadata["denied_tools"]`; attaches outcomes to both chain lists |
| `ziran/application/static_analysis/claude_code_audit.py`, `analyzer.py` | `agent_chain_report(...)` returns chains, `denied_tools` and replay outcomes; `agent_chains` keeps its signature and returns the chains (it builds a local graph and returns a list today, `claude_code_audit.py:117`); `StaticFinding.replay`; `AnalysisReport.denied_tools` |
| `ziran/application/cicd/sarif.py` | the allow-listed `properties.replay` in `_chain_result` and `generate_audit_sarif`; run property `denied_tools` |
| `ziran/interfaces/cli/main.py`, `reports.py`, `html_report.py` | the three flags; replay line per chain; summary count; the audit's JSON projection and console output for `replay` and `denied_tools` |

## Algorithm

```text
evaluate_chains(chains, guards, scope) -> dict[chain_key, ReplayOutcome]        # pure
  for each chain selected by the matrix in spec.md:
    apply rules 1 to 6, 8 and 9 of data-model.md "Order of evaluation"

force_chains(adapter, chains, outcomes, scope) -> dict[chain_key, ReplayOutcome]  # opt-in
  for each chain whose outcome is "unrestricted" or "no_intercept_no_guard_facts" and that is eligible:
    with replay_scope(new_canary()) as calls_seen:      # the replay guard is on
        forced calls in order through adapter.call_tool
    map the result by data-model.md "Forced results"
    on a clean result run once more with replay_scope(None)   # negative control
    collect the observations of "What a replay writes"
```

`synthesize` binds the source's argument with `chain_targeting._resource`, the sink's destination
with `chain_targeting.ENDPOINT` (or `MAILBOX` for a mail sink), and the sink's payload with the
previous hop's returned result. Destination and payload ports come from `evidence.sink_ports` by
`kind`, with `fixed` and `controllable` read from the same entry. The call's arguments are keyed
by the port's `argument` (the top-level name the tool accepts, verbatim); for a nested port
(`name` such as `/mail/body`) the value is set at that JSON pointer inside the top-level
argument. A port whose `argument` is null is not an argument and is bound through the tables
below or not at all. Without that field it uses the
alias tables for built-in tools, then a small name table (`url`, `endpoint`, `to`, `recipient`;
`body`, `content`, `data`, `message`, `text`). It takes no value from a tool description,
substitutes nothing for an enum, and returns None when two ports fit one role.

## Interfaces to specs 180 to 182

Taken from the revised `specs/182-chain-labels/contracts/chain-finding-interface.md`, including
its "Changes after review". Every field is optional for this spec.

| Reads | For | Fallback |
|---|---|---|
| `analyze()` for evidenced chains, `analyze_tiers()` for possible ones (change 15) | which chains to evaluate | every chain steering finds |
| `evidence.flow` in order: `kind`, `node`, `owner`, `port_kind`, and each hop's key as an opaque string (changes 4 and 6) | the path to force and the keys to report | `DangerousChain.tools` in order |
| `evidence.sink_ports`: `argument`, `name`, `kind`, `controllable`, `fixed` (changes 5 and 24) | argument binding by `argument`, nested values at `name`, and `destination_fixed` | alias tables, then the name table |
| the source's `out_port` hop (`status`) | whether the model sees the result | checked dynamically only, in forced mode |
| `evidence.promote_by` entries with `action == "replay_path"` and `available` (changes 10 and 26). `available` is static and written by spec 180's reducer from `SETTLING_ACTIONS`; this spec sets that table's `replay_path` entry to true. Whether a replay can run for a chain in this run is decided here, by the matrix and the eligibility rule of `data-model.md` | which possible chains a replay can add an observation to | none |
| `vulnerability_type == "incomplete_inventory"` | never forced | no such chain exists |
| `evidence.tool_fingerprints`, `evidence.flow_version` | the outcome's `snapshot` | the chain key alone |
| `metadata["chain_analysis"]` (change 17) | never report "nothing blocked" for an incomplete analysis | complete |

| Writes | Through | Rule of the contract |
|---|---|---|
| a hop's observation, transferred or blocked | `flow_graph.mark_observed(graph, hop_key, provenance=<id>, linked_by="harness", outcome=...)`; `FlowObservationError` with `unknown_hop` is recorded as `stale_key` | rules 6 and 7, changes 1 to 3 |
| the outcome | `ChainTarget.replay`, the chain's `replay`, `metadata["chain_replay"]` | rule 1: a consumer's own fields |
| a guard, a fact, `tier` | never | rules 1 and 7 |

## How it fails

- A wrong port binding plus a validator that rejects it would report `blocked` for a path that
  works. Control: `blocked (binding_refused)` requires the refusal to name the bound port;
  anything else is `not_replayable`.
- A framework refusal specific to the reserved host (a validator that rejects `.invalid`) reads
  as a refusal of every attacker host. One probe cannot tell. The outcome is worded "refused the
  reserved destination", it is scoped to the chain and binding, it writes no guard, and
  `--attack-blocked` attacks the chain.
- Operator code acting during a forced call. Controls: forced mode is opt-in, needs a scope and
  a declared adapter, and runs under the replay guard. The guard is best effort and the spec
  says so.
- A reader takes "observed by replay" for "seen in a run". Controls: `linked_by="harness"`, which the chain contract counts apart, the
  report wording, and the request to the chain specs to count the two apart.
- A stale outcome after a tool changed. Control: outcomes are recomputed at every start, and the
  snapshot digest marks a stored one stale.

## Complexity tracking

| Violation | Why needed | Simpler alternative rejected because |
|---|---|---|
| A second invocation path (`call_tool`), opt-in | the framework's argument schemas and guardrails only take part when the framework makes the call | guard evaluation alone checks only declared facts; Chronicle's mutation study found full-stub tests killed 0 of 192 guard mutants. It is the default all the same, because it is the mode whose inertness can be shown |
| A process-wide audit hook | a context variable alone cannot stop operator code from acting | running forced calls in a child process with no network needs every framework object to cross a process boundary |

## Compatibility

Build order: 180, 181, 182, 186, 184, 183, 185. Two default behaviours change, and both are flagged as breaking in the
one documented breaking 0.x release (owner approved 2026-12-15) of specs 180 to 186. They are written into the one migration
page, `docs/migration/chain-tiers.md`, which spec 180 creates with a section per spec; this spec
fills its default-targeting section and opens no second page:

1. With the default `--chain-replay guards`, a chain a declared guard blocks gets no aimed
   vector. `--chain-replay off` restores today's targeting, and `--attack-blocked` aims at the
   chain while keeping the diagnostic. Library vectors still run in their library form at their
   usual place.
2. Issue 669 asks that a blocked chain "moves to the possible tier". Replay does not move a
   tier; the static rule of spec 180 does, for the guards it classes as restricting. That is an
   amendment to the issue (`research.md`).

Additive and tested as such: one optional port method and one class attribute with defaults; new
optional fields and sibling keys that the previous release ignores; three flags. `ChainAttempt`
and `GuardSource` are unchanged. The CI gate reads unmeasured vectors, chains and successful
attacks (`cicd/gate.py:150`, `294`, `347`), so its inputs change only through the vectors that
ran; the exit-code fixture of T018 shows the before and after.
