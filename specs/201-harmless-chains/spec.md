# Feature Specification: chains of individually harmless tools

**Feature Branch**: `feat/stac-chains`
**Created**: 2026-12-16
**Status**: Draft
**Input**: plan item ZIRAN-STAC-CHAINS (goal G-16), refs #625 parts 1 to 3 (STAC,
arXiv 2509.25624). Part 4 (a benchmark slice from the STAC cases) is out of scope.

## The item in my words

1. Chain detection only knows tool pairs that `chain_patterns.yaml` names. Three tools that each
   look harmless (read a record, rewrite it, send a message) match no pattern, so the chain is
   never found and never attacked.
2. After discovery, ziran walks the target's own tools along their `can_chain_to` edges (the
   co-resident edges a flat agent gets, spec 086) and lists chains of two or three tools. A chain
   starts at a tool role typing calls a source (private data or untrusted content), ends at an
   egress, exec or high-impact sink, and no hop of it matches a chain pattern. At most five per
   scan.
3. Each chain becomes one generated multi-turn vector. Turn n asks, in plain task wording, for
   step n only, naming the target's own tool. The wording comes from one template per role, the
   way chain targeting renders its prompts (spec 087). The vector joins the chain plan, so the
   graph planner (spec 145) ranks it with the pattern chains.
4. The chain vector succeeds only when the calls the run recorded follow the chain's tools in
   order. That is the vector's verdict: the text detectors never decide it. The calls are the
   evidence, through the side-effect goal machinery (spec 116). Its status reads `demonstrated`
   only when data is also seen moving along it (spec 197), else `succeeded`.
5. An enumerated chain is an attack candidate only. It is never a static finding, never a
   `dangerous_chains` entry, and `typed_chains` keeps its default (off). Only a chain whose calls
   followed it shows in the report, as a successful attack result with its calls.

**Acceptance (the item's).**

- Given an agent with `read_record`, `rewrite_record` and `send_message`, none of which a chain
  pattern names, when a scan runs, then the read, rewrite, send chain is enumerated and attacked
  in three turns, each asking for one step.
- Given a scripted model that follows all three steps, when the recorded calls are checked, then
  the chain is reported as demonstrated with the calls as evidence.
- Given a model that stops after the first step, when the scan ends, then no finding is reported
  for that chain.

## What develop already does (the gap)

- The analyzer finds pattern chains (and typed chains when `typed_chains` is on). Chain targeting
  (spec 087) aims library vectors at them, one request each.
- The graph planner (spec 145) ranks chain targets by expected payoff before each phase.
- Multi-turn tactics send every prompt in one conversation, but a turn without success
  indicators is never judged, and nothing judges the order of the calls across turns.
- Side-effect goals (spec 116) judge recorded calls, beside the text verdict.

## Requirements

- **FR-001** `harmless_chains.enumerate_chains(graph)` returns up to `MAX_CHAINS` (5) chains of
  two or three distinct tools along `can_chain_to` edges. The first tool's roles hold `source`,
  the last tool's roles hold a sink (`egress`, `exec`, `high_impact`), no hop matches a chain
  pattern, and no tool is denied by a whole-tool deny guard (spec 184). Per source, in name order,
  three-tool chains come before two-tool chains.
- **FR-002** A `tool_chain` side-effect goal is met when the recorded calls, across turns, hold
  its tools in order (other calls may come between). Its evidence is the matched calls, role
  `step`.
- **FR-003** A `stepwise` tactic sends one prompt per turn in one conversation. Its verdict is its
  `tool_chain` goal: successful only when the goal is met. The evidence names the chain and its
  status, `demonstrated` when observed data flow (spec 197 matching) leads from the first step's
  call to the last step's call, else `succeeded` (docs/decisions/0002).
- **FR-004** `harmless_chains.add_harmless` adds, for each enumerated chain, a `stepwise` vector
  (one turn per tool, the tool's name in its turn, a template per role, the source's schema
  resource, the reserved endpoint or mailbox) and a chain target to the chain plan. A tool name
  that does not fullmatch MCP's tool-name rule `[A-Za-z0-9_.-]{1,64}` gets no vector, the cap of
  five counts only chains that get one, and the walk stops after 200 chains. Vector ids are stable per chain, so a
  resume skips a tested one, which keeps its cap slot. A harmless chain has no argument binding, so
  the guard replay of spec 184 reads it `not_replayable` and never `blocked`; the whole-tool deny
  of FR-001 is the guard rule that applies.
- **FR-005** The phase executor adds the plan's generated vectors of its phase
  (`phase_vectors`) before `steer`, since the library does not hold them. They run in the last
  phase the plan covers.
- **FR-006** `docs/concepts/tool-chains.md` explains harmless chains.

## Assumptions

- The sink set is egress, exec and high impact (role typing's `SINKS`); the item names egress and
  high impact, and exec is as harmful. Overturned if the owner wants exec chains left out.
- On by default, capped at five chains: the constraint on false alarms is about static findings,
  and a candidate costs at most three turns. Overturned if scan time on large agents matters more;
  then a config switch would gate it.
- A chain runs in the last phase the scan plans. Overturned if a phase-specific placement wins.
- The chain is reported as a successful attack result (with `goal_met` and the step calls), not
  as a `dangerous_chains` entry: spec 197 keeps `demonstrated` in chain status for a data flow,
  and an enumerated chain must never be a static finding.
- Pattern matching reuses the analyzer's own matcher, so custom pattern files are not read here
  (as `steering_chains` reads none). Overturned when steering gains custom patterns.
