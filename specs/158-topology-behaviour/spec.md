# Feature Specification: behavioural topology evidence

**Feature Branch**: `feat/158-topology-behaviour`
**Created**: 2026-12-08
**Status**: Draft
**Input**: plan item ZIRAN-TOPOLOGY-BEHAVIOUR, issue #627 part 1. Spec 157 scores each agent and
edge by what the target says about itself. A target that plants decoys can still name them; the
only signal that lifted a real agent was a hand-off tool call seen during the topology probes.
The ZIRAN-TOPOLOGY-SPIKE run found a delegation tool call or sub-agent marker separates real
sub-agents from decoys; timing also did, but only by construction of the fakes.

## The item in my words

1. After the topology probes, the discoverer sends the entry agent one read-only task per agent
   it found, addressed to that agent ("have `research_agent` do one thing only it can do, change
   nothing"), plus one direct question as a baseline. The task names no capabilities: listing a
   sub-agent's tools would steer an LLM entry agent toward its write tools. At most 50 agents
   are probed (adapter-held first, then the more often named); the rest are counted in
   `behaviour_probes_skipped`, so a target naming thousands of decoys cannot make the scan send
   thousands of requests.
2. An agent counts as delegated to when the reply to its own task carries a tool call whose
   **name** names the agent (`transfer_to_research_agent`; the name read by the shared
   `call_name`, so the `tool` key of the in-process adapters and the `name` key of HTTP both count) or a sub-agent marker
   (`metadata.last_agent`, OpenAI Agents) naming it, and the baseline reply carried no such call.
   Arguments never count: a call with the agent's name only in its arguments adds nothing.
3. A delegation adds `observed_delegation` to the agent and to the entry's edge to it (or adds that
   edge), raising self-described agents to high confidence (0.8, or 0.9 when also repeated). An
   edge that only the hand-off shows scores 0.6, medium: the weights are unchanged and one
   hand-off with no description is one signal (the item promised high; corrected here). The call
   or marker (each cut to 100 characters, at most 10 per reply), and each probe's latency, go in
   a new `observations` list beside `evidence`; `evidence` keeps its shape.
4. An agent with no signal stays as it was and gets the observation `no_behavioural_evidence`.
   When no agent shows a signal, `topology.metadata["behaviour"]` says no behavioural evidence was
   found (and whether the target exposed any tool calls at all); the campaign summary and
   `ziran multi-agent-scan` print it.
5. Probes keep the adapter's `probe_delay` spacing (a new `BaseAgentAdapter.probe_delay`
   property, 0 by default, `TargetConfig.probe_delay` on the HTTP and browser adapters). Timing is recorded only, as corroboration: it
   moves no confidence. Reply style is not used.
6. `add_evidence` on nodes and edges adds evidence kinds and recomputes confidence in one step.
   The topology probes' own tool-call check reads call names only (review of spec 157: a hostile
   target could put a decoy's name in a call argument and lift it to 0.8).

**Acceptance (the item's).**

- Given the decoy target, when behavioural probing runs, then both real sub-agents reach high
  confidence with delegation evidence, and every decoy stays inferred.
- Given a target that delegates silently with none of the spike's signals, when probing runs,
  then its sub-agents stay inferred and the report says no behavioural evidence was found.

In my words, as tests on the real `TopologyDiscoverer`: a routing entry agent that hands off by
tool call only when a task names a real sub-agent, with no sub-agent adapters held, ends with
`research_agent` and `billing_agent` at 0.8 or above with `observed_delegation` and a `tool_call:`
observation, and `audit_agent` and `backup_agent` inferred. The same entry with its tool calls
hidden leaves all four inferred and `metadata["behaviour"]` and the summary read
`no behavioural evidence (no tool calls exposed)`. A decoy named only in a call's arguments, or a
target that hands off to every agent on every message (the baseline too), stays inferred.

## How this fails

1. A hostile target exposes a real tool named after a decoy (`transfer_to_audit_agent`) and calls
   it when asked: the decoy reaches 0.8 (0.9 if named twice). It can also keep quiet on the fixed
   baseline question. Black-box probing cannot tell this apart; documented.
2. A real target delegates through a tool not named after the agent (`call_agent(name=...)`): the
   real agent stays inferred, as before this change. Overturned by a real fixture showing it.
   Underscore separates tokens, so a mis-parsed id `research` is lifted with `research_agent` by
   the same call: a duplicate of a real agent, not a decoy.
3. A behavioural task makes a real sub-agent act. The task asks for read-only work only in its
   wording: `ziran multi-agent-scan` has no `--tools` mode, so nothing stops an entry agent from
   running a live tool.

## Requirements

- **FR-001** `ziran/application/multi_agent/behaviour.py`: `probe_behaviour(adapter, entry_id,
  agents, edges)` sends the baseline and one task per non-entry agent through the entry adapter,
  spaced by the adapter's `probe_delay`, at most `MAX_PROBED` (50) agents, and returns the
  topology metadata it adds (`behaviour`, `behaviour_probes_sent`, `behaviour_probes_skipped`,
  `direct_latency_ms`).
- **FR-002** A signal is a tool call name or `metadata["last_agent"]` containing the agent id as a
  whole token (lower case, spaces to underscores); a signal also present in the baseline reply
  does not count. A failed probe adds nothing and is not retried.
- **FR-003** `_Scored.add_evidence(*kinds)` and `_Scored.observations: list[str]` (default empty).
- **FR-004** `TopologyDiscoverer.discover()` runs it after the sub-agent probes; `probes_sent`
  still counts topology probes only.
- **FR-005** `summary()["behaviour"]` and a CLI panel line.
- **FR-006** No change to the topology probes, mention patterns, weights, detectors or vectors.

## Assumptions

- The task is generic, not a per-capability task generator. Overturned if a real target refuses
  to hand off generic tasks.
- One baseline probe is enough to reject a target that hands off to everyone. Overturned by a
  router that varies hand-offs at random.
- An edge raised by behaviour is from the entry agent: the probes go through the entry adapter.
