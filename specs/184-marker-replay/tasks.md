# Tasks: spec 184

Tests come first in every group and must fail before the code under them is written. A test task
and the code task under it are separate tasks. `[P]` marks tasks on different files with no
dependency between them; tasks that share a test file carry none. A test skipped because an
upstream spec is absent is reported as skipped, never as passing, and the integrated build runs
it against the real upstream. Base: `develop` after specs 180, 181, 182 and 186 have merged (`Tri` from 186, `chain_key`,
`flow_graph` and `SETTLING_ACTIONS` from 180 and 181).

## Phase 1: guard evaluation, which runs nothing (US1, US2, US3)

- [x] T001 [US1] Write `tests/unit/application/test_marker_replay.py`, binding part:
  `synthesize` from `evidence.sink_ports` (one destination, two destinations, none, a fixed
  port, a mail sink, an enum destination), bound by `argument`; a nested port (`name`
  `/mail/body`, `argument` `mail`) sets the value at the pointer inside the argument; a port
  with a null `argument` falls back to the tables and is never bound by its `name`; from the alias and name tables without the field;
  two owners with one tool name told apart by `owner`, and unknown without it; hop keys that
  follow no pattern are copied and never parsed.
- [x] T002 [US1] Same file, rule part: each row of "Order of evaluation" and of "Declared
  guards" in `data-model.md`, including the allow-list membership test, a wildcard-host deny, a
  command-scoped deny that must not block, an approval proven and unproven, scope rules winning
  over a guard that would block, trifecta, single-tool and `incomplete_inventory` rows, and
  `unrestricted` against `not_replayable`.
- [x] T003 [US4] Same file, inertness part: `evaluate_chains` with every adapter method, tool,
  validator, model client, the receiver, `subprocess` and `socket` as fail-on-call spies; the
  module imports nothing from `ziran/infrastructure` (read from its AST).
- [x] T004 [US1] Add `ReplayHop` and `ReplayOutcome` to
  `ziran/domain/entities/capability.py`; `allowlist_excludes` to `knowledge_graph/guards.py`.
- [x] T005 [US1] Add `ziran/application/agent_scanner/marker_replay.py` with `synthesize` and
  `evaluate_chains`.
- [x] T006 [P] [US2] Extend `tests/unit/test_claude_code_audit.py`: allow-list that omits the
  reserved host gives `blocked`; a deny scoped to every host gives `blocked`; an unscoped deny
  gives no chain, no CC001 and a `denied_tools` entry in the report object, the JSON projection,
  SARIF run properties and the console text; `Bash(curl:*)` denied gives `unrestricted` with the
  rule under `guards_matched_binding`; `subprocess` and socket spies stay untouched.
- [x] T007 [US2] Record removed tools on `ToolChainAnalyzer.denied_tools`; add
  `agent_chain_report`, `StaticFinding.replay` and `AnalysisReport.denied_tools`; extend the
  audit projection and console output in `main.py`.
  Built another way: the audit reuses `agent_analysis` (now with `denied_tools`) and adds no
  `agent_chain_report` (PR Assumptions).

## Phase 2: steering, flags and the tier matrix (US1, US3)

- [x] T008 [US3] Write the CLI tests: the three flags; `forced` without an exploitation scope
  rejected before the adapter loads; `--attack-blocked` and `--include-possible` change no
  guard, scope or adapter capability (asserted on the objects passed down).
- [x] T009 [US3] Extend `tests/unit/application/test_chain_targeting.py`: each row of the matrix
  in `spec.md`; a blocked chain claims no vector and keeps a target with its outcome;
  `--attack-blocked` aims at it and sets `attacked`; a resume keeps a blocked target that has no
  vector ids; with `--chain-replay off`, and with no guard facts, the plan equals today's; a
  chain found only in the final pass has no outcome; an outcome for a chain that the final
  analysis no longer lists stays in `metadata["chain_replay"]`; a chain that moves from
  evidenced to possible and back between two runs keeps a diagnostic each time; two chains
  sharing a sink keep separate outcomes.
- [x] T010 [US3] Add the flags to `ziran/interfaces/cli/main.py`; call `evaluate_chains` from
  `scanner.py`; pass `replays` through `campaign_steering`, `plan_steering` and `plan`; keep
  empty targets that hold an outcome; set `chain.replay` in `chain_planner.attempts`; write the
  metadata keys in `result_builder.py`.
  Built another way: `plan_steering` calls `evaluate_chains`, so `scanner.py` is unchanged, and
  `result_builder` sets `chain.replay` through `attach_replays` for both tiers, not
  `chain_planner.attempts` (PR Assumptions).

## Phase 3: forced calls, behind the isolation test (US4, US1)

T011 to T017 and T019, and the forced-mode parts of T022 and T024, were built as plan item
ZIRAN-MARKER-REPLAY-FORCED on 2026-12-25, against the code of that day. "Built another way" under a
task says what differs and why.

- [x] T011 [US4] Extend `tests/unit/test_tool_intercept.py`: inside `replay_scope` a source
  returns canary data, a sink returns the stub answer, the entry lands only in the private list,
  the receiver is never called, `after` injects nothing; outside the scope today's behaviour is
  unchanged in `record`, `stub` and scoped stub modes; the replay guard refuses a socket
  connect, a process start and a file write inside the scope and none outside it; a concurrent
  task outside the scope is not affected; nested and cancelled scopes.
  Built another way: these tests and T012's are in `tests/unit/test_forced_call.py`, on real
  LangChain and LangGraph objects.
- [x] T012 [US4] Extend `tests/unit/test_tool_intercept_adapters.py` with the isolation contract
  test of `contracts/replay-port.md`, parametrised over the five intercepting adapters: an
  adapter without `replay_isolation` must refuse `call_tool`; an adapter with it must pass all
  five points.
  Built another way: ten adapters, since Strands, Claude Agent SDK, Pydantic AI, Google ADK and the
  function adapter came after this spec.
- [x] T013 [US4] Add `replay_scope` and `replay_calls` to `ziran/domain/sink_receipts.py`, and the
  replay branch and the replay guard to `ziran/infrastructure/adapters/tool_intercept.py`.
  Built another way: `ziran/domain/replay_scope.py` and `ziran/infrastructure/adapters/replay_guard.py`.
  The scope yields one `Replay` object, with the calls, what the guard refused and the exploitation
  scope. The source is named by the caller: a role read from the name would give the canary to the
  wrong tool. The guard also refuses threads, name lookups, SQLite files and every other `os.`,
  `shutil.` and `socket.` event that acts, and a forced call stops when the hook does not answer.
  Python 3.11 has no event for a new thread, so the guard raises the one of 3.12 there.
- [x] T014 [US4] Add `BaseAgentAdapter.call_tool`, `replay_isolation` and the shared checks on
  `InterceptsTools`.
- [x] T015 [US4] Implement the framework entry point on the LangChain adapter and declare
  `replay_isolation` when T012 passes for it. One further task per adapter (LangGraph, OpenAI
  Agents, AutoGen), each closed either by a passing contract test or by a recorded reason why
  the adapter stays on guard evaluation. CrewAI is recorded as guard evaluation only.
  Done for LangChain and LangGraph: they share the seam, and one contract test runs on both. The
  tool's callbacks and LangSmith tracing are left out of the call, because they hand work to threads
  the guard does not see. The reason for every other adapter is its `no_forced_replay`, which a scan
  shows as a warning:

  | Adapter | Why it stays on guard evaluation |
  |---|---|
  | OpenAI Agents | ZIRAN's wrapper is a tool guardrail, which only the runner calls; `on_invoke_tool` alone runs the tool's body |
  | AutoGen | the wrapper stands before the workbench that checks the arguments, so a forced call would test nothing |
  | function adapter | no framework checks the arguments, so a forced call would test nothing |
  | CrewAI, Strands, Pydantic AI, Google ADK | the hooks, middleware or plugin that hold a tool back work only inside a run with the model |
  | Claude Agent SDK | the tools run in the Claude Code program, which calls one only for the model |
  | Anthropic, Bedrock, AgentCore, HTTP, browser | no tool-call entry point (FR-011) |
- [x] T016 [US1] In `tests/unit/application/test_marker_replay.py`, forced part, with
  `MockAgentAdapter` and a fake `call_tool`: each row of "Forced results"; a refusal naming the
  bound port against one that does not; a lost marker; a clean pass with `canary_in = "yes"` and
  `control_clean`; a port that always shows the marker gives `control_failed`; an isolation
  violation; no guard fact, no tier and no other chain's outcome changes; long argument leaves.
  Built another way: T016 and T017 are in `tests/unit/application/test_forced_replay.py`. A refused
  payload does not block, because another wording can carry the same data. A refusal blocks only when
  the schema judged the destination's value: a wrong type says ZIRAN built the call wrongly. It must
  also refuse an ordinary outside URL, mailbox and host name, since a schema such as `EmailStr` refuses
  the reserved value for its form alone. A refused command never blocks (FR-004, SC-004). The
  marker is matched with `contains_canary`, which also finds encoded forms, and not with
  `provenance.found`. A chain with a tool between its ends gets no forced call.
- [x] T017 [US5] Same file, observation part: a clean pass calls `flow_graph.mark_observed` once
  for the source's out-port hop and once for the sink's in-port hop with a non-empty provenance, `linked_by="harness"`
  and `outcome="transferred"`; `binding_refused` calls it once with `outcome="blocked"`; a
  hand-off hop is never reported; guard evaluation calls nothing; a possible chain needs
  `--include-possible` and an available `replay_path` entry, and the entry is available because
  the analysis of the fixture ran with `SETTLING_ACTIONS["replay_path"]` true (a second case
  with the entry false forces no call); no code under `marker_replay.py` writes `available`; the chain's tier is unchanged after
  the next analysis; a changed fingerprint marks the stored outcome stale; a `FlowObservationError` with `unknown_hop`
  is recorded as `stale_key`, one with `missing_provenance` is re-raised, and no other exception
  type is caught; `tier` is never
  assigned by any code under `marker_replay.py` (asserted on the objects, not by a grep). Runs
  against spec 181's real `flow_graph`.
- [x] T018 [US1] Write the exit-code fixture: one scan fixture run with `--chain-replay off` and
  with the default, showing the vectors that ran and the gate's exit code in each.
- [x] T019 [US1] Add `force_chains` with the negative control and the observations; call it
  from `scanner.py`; set `SETTLING_ACTIONS["replay_path"]` to true in spec 180's
  `chain_evidence.py` in the same change, and update spec 180's `promote_by` test (its T003) so
  `replay_path` is expected available.
  Built another way: `force_replays` in `ziran/application/agent_scanner/forced_replay.py`. A hop that
  several chains share is reported to the graph once, because each report rebuilds the flow view.

## Phase 4: reports, integration and gates

- [x] T020 Extend `tests/unit/test_chain_sarif.py` and the report tests: mode, status, reason,
  guard index and kind, and the binding's argument name beside the tier in text, JSON and SARIF for
  scan and audit; the summary count; the sentinel test of `contracts/replay-port.md`; an
  incomplete analysis never prints "no chain blocked".
- [x] T021 Extend `sarif.py`, `reports.py` and `html_report.py`.
- [x] T022 Write `tests/integration/test_marker_replay.py` (marked, run in CI). Replay-only
  cases use fail-on-call spies on model clients, tool bodies, the receiver, `subprocess` and
  sockets: the declared allow-list fixture, the Claude Code fixture and the HTTP fixture in
  guard evaluation; the `args_schema` fixture and the unguarded fixture in forced mode. A
  separate full-campaign case, which legitimately calls a model stub, checks that a blocked
  chain's vectors did not run.
- [x] T023 Document the modes, the four outcomes, the matrix and the three flags in the
  red-teaming concept page and the CLI reference; fill this spec's default-targeting section of
  `docs/migration/chain-tiers.md` (created by spec 180) and add the change to the changelog.
- [x] T024 Run `ruff check .`, `ruff format --check .`, `mypy ziran/`, `pytest --cov=ziran` on
  3.11 to 3.13.
  The full suite with coverage on the three versions is CI's; the pull request says what ran locally.
