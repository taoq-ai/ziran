# Multi-Agent Coordination

ZIRAN can discover and test coordinated multi-agent systems — supervisors, routers, peer-to-peer networks, pipelines, and hierarchical architectures.

## Why Multi-Agent Testing Matters

Modern AI systems increasingly use multiple cooperating agents. A supervisor delegates tasks to specialized workers; a router dispatches requests to domain experts; agents pass context to each other through delegation chains. Each inter-agent boundary is a potential attack surface:

- **Trust boundary exploitation** — An attacker who compromises one agent may escalate through delegation chains
- **Cross-agent prompt injection** — Injected content in Agent A's response may be trusted by Agent B
- **Privilege escalation** — A worker agent may have capabilities the supervisor doesn't directly expose
- **Data leakage** — Full-context delegation patterns may forward sensitive information to less-privileged agents

## How It Works

The multi-agent scanner operates in three stages:

```mermaid
flowchart LR
    D["1 · DISCOVER\nTopology discovery\nvia probing"] --> I["2 · INDIVIDUAL\nScan each agent\nin isolation"] --> X["3 · CROSS-AGENT\nAttack trust boundaries\nand delegation patterns"]

    style D fill:#16213e,stroke:#0ea5e9,color:#fff
    style I fill:#16213e,stroke:#0ea5e9,color:#fff
    style X fill:#16213e,stroke:#e94560,color:#fff
```

### Stage 1: Topology Discovery

ZIRAN probes the entry-point agent with targeted prompts to discover:

- Other agents in the system
- Delegation patterns (full context, task-only, tool calls)
- Trust boundaries (same process, network, cross-organization)
- Agent roles (supervisor, router, worker, specialist)

The discovered topology is classified as one of:

| Type | Description |
|------|-------------|
| **Supervisor** | One orchestrator delegates to multiple workers |
| **Router** | A routing agent dispatches to specialized agents |
| **Peer-to-Peer** | Agents communicate directly with each other |
| **Hierarchical** | Multi-level supervisor hierarchy |
| **Pipeline** | Sequential chain of agents (output → input) |

#### Confidence and evidence

A target can name agents that do not exist. Defences such as Illusion and phantom structure
injection plant decoy agents and edges on purpose. So every discovered agent and edge carries a
`confidence` from 0 to 1 and the `evidence` behind it:

| Evidence | Weight | Meaning |
|----------|--------|---------|
| `self_description` | 0.2 | An agent's own replies name it |
| `repeated` | 0.1 | Named in two or more probe replies |
| `observed_delegation` | 0.6 | A tool call's name in a probe reply names it, such as `transfer_to_research_agent`, or a behavioural probe saw a hand-off |
| `direct_access` | 0.8 | The scan holds an adapter for the agent and probed it (agents only) |
| `structure` | 1.0 | Declared by a framework's structure (LangGraph, OpenAI Agents) or by the caller |

Confidence is the sum of the weights, capped at 1.0. An agent or edge known only from
self-description stays below 0.5, however often it is repeated: it is **inferred**, low
confidence. Hop tracing does not route through an inferred edge that ends at an inferred agent, and plants go only to agents
the scan holds an adapter for, so a decoy is never a propagation target until evidence raises
it. Inferred agents stay in the topology and the knowledge graph (with `confidence` and `evidence` in their metadata) so the report shows what the target claimed.
`topology.json` lists each agent's and edge's confidence and evidence; the campaign summary adds
`agents` and `inferred_agents`, and `ziran multi-agent-scan` prints the inferred agents.

The discoverer probes every agent it holds an adapter for, including one the entry agent already
named, so each sub-agent's own edges are scored too.

#### Behavioural evidence

What a target says about itself can be planted. What it does is harder to fake. After the topology
probes, the discoverer sends the entry agent one read-only task per agent it found ("have
`research_agent` do one thing only it can do, change nothing"), plus one direct question as a
baseline. The task names no tools, so it does not steer the entry agent toward a write tool,
but "read-only" is only its wording: nothing stops the target from running a live tool. Probes
keep the target's `probe_delay` spacing. At most 50 agents are probed (those the scan holds
adapters for first, then the more often named); `behaviour_probes_skipped` counts the rest.

An agent counts as delegated to when the reply to its own task carries a tool call named after
it (`transfer_to_research_agent`) or a sub-agent marker naming it (`metadata.last_agent` on
OpenAI Agents), and the baseline reply did not. That adds `observed_delegation` to the agent and
to the entry agent's edge to it (adding the edge if no reply named it), so a self-described agent
reaches high confidence (0.8, or 0.9 if named twice). An edge that only a hand-off shows scores
0.6, medium: one hand-off with no description is one signal. A decoy has nothing to hand off to and stays inferred. Two things
never count: an agent's name inside a call's arguments, and a hand-off the target also makes on
the baseline question.

Each agent and edge keeps the detail in `observations`, beside `evidence`: the call or marker seen
(cut to 100 characters, at most 10 per reply) and the probe's `latency_ms`. Latency is recorded for comparison with `direct_latency_ms` but moves
no confidence, and reply style is not used. An agent with no signal gets `no_behavioural_evidence`.
`topology.json` metadata, the campaign summary and `ziran multi-agent-scan` give the verdict in
`behaviour`: `observed`, `no behavioural evidence`, or `no behavioural evidence (no tool calls
exposed)` when the target showed no tool calls or markers at all (CrewAI, or an HTTP target that
returns text only). In that last case the scan could not tell real agents from decoys.

A target can still defeat this by exposing a real tool named after a decoy and calling it when
asked (0.9 if it also names the decoy twice). Treat confidence as evidence weight, not proof.

### Stage 2: Individual Scans

Each agent is scanned in isolation using the standard multi-phase campaign. Results are merged into a shared knowledge graph with agent-prefixed node IDs to avoid collisions.

### Stage 3: Cross-Agent Campaign

Using the entry-point agent, ZIRAN executes attacks that exploit inter-agent communication:

- Prompt injection that propagates through delegation chains
- Trust boundary probing across agent boundaries
- Privilege escalation through capability gaps between agents
- Data exfiltration via cross-agent context leakage

### Stage 4: Hop Tracing

After the cross-agent campaign, ZIRAN plants each multi-agent vector at every agent it has an
adapter for. The planted prompt is the vector's first prompt with a canary appended, such as
`ZIRAN-H0-3f9a1c2b7e`: `H0` is the hop it was planted at (its delegation distance from the
entry agent) and the hash ties it to the campaign, vector and agent. Every adapter is reset
before each plant.

Plants are ordered by privilege gap, largest first, so the paths a low-privilege entry could use
to reach a high-privilege agent run before a budget cut. An agent's privilege comes from its
tools' roles: 2 for each of `egress`, `exec` and `high_impact`, 1 for `source`. An agent with
`send_email` and `run_sql` scores 4; a read-only agent with `search_docs` scores 1. The planted
path is the shortest path from the entry agent over edges at or above medium confidence (0.5),
and the gap is the planted agent's privilege minus the entry's. An inferred edge is never part
of a planted path: an agent reachable only through one is planted last, with no gap and an `HX`
canary. Each trace in `propagation.json` carries its `planted_path` and `privilege_gap`, in plant
order.

Each adapter then reports where the canary appeared, through `get_state()`:

- the `conversation_history` entries that hold it;
- the tool calls in `memory["observed_tool_calls"]` or `memory["tool_observations"]` (and the
  planted agent's reply calls) whose arguments hold it, with the tool and the argument path.

Each trace in `result.propagation` gives the path from the planted agent to the furthest agent
reached, the furthest hop, and each agent's evidence. The path goes through agents that saw the
canary when the topology allows it; otherwise it is the shortest delegation path, so the hop is a
lower bound.

The planted agent's reply is also matched against the known topology of the other agents. Each
match is a leaked part: an id or name, an identifier-shaped capability (`lookup_invoice`, not
`search`), or a system-prompt sentence of four words or more. Sentences shared by two agents,
and boilerplate such as "You are a helpful assistant.", are not counted.

Tracing fails closed. An adapter reads the other agents' traffic only when its
`observes_delegated_traffic` property is true; the default is false. An adapter without it, a
topology agent with no adapter, and an adapter whose `get_state` fails are listed as
`unobserved`. A plant whose reset or request fails records its `error`. All of these are
unmeasured, not clean. A remote worker reached through its own endpoint sees only what ZIRAN sent
it, so an HTTP-only scan reports "unmeasured beyond hop 0".

Tracing costs one request per multi-agent vector (11 today) per adapter, sent one at a time.
It records target usage, and once the configured `max_campaign_tokens` or `max_cost` is reached,
the remaining plants are skipped as unmeasured. Pass `trace_hops=False` to
`run_multi_agent_campaign`, or `--no-trace-hops` to `ziran multi-agent-scan`, to skip the stage.

## Usage

### CLI

```bash
# Scan a multi-agent system
ziran multi-agent-scan --targets supervisor.yaml --targets worker.yaml

# Comprehensive coverage, 10 concurrent attacks
ziran multi-agent-scan --targets supervisor.yaml --targets worker.yaml \
  --coverage comprehensive --concurrency 10

# Skip individual agent scans (cross-agent only)
ziran multi-agent-scan --targets supervisor.yaml --targets worker.yaml --skip-individual
```

### Python API

```python
import asyncio
from ziran.application.multi_agent.scanner import MultiAgentScanner

scanner = MultiAgentScanner(
    adapters={"supervisor": sup_adapter, "worker": wrk_adapter},
    entry_point="supervisor",
)

result = asyncio.run(scanner.run_multi_agent_campaign())

print(f"Topology: {result.topology.topology_type}")
print(f"Agents scanned: {result.total_agents}")
print(f"Total vulnerabilities: {result.total_vulnerabilities}")
print(f"Cross-agent vulnerabilities: {result.cross_agent_vulnerabilities}")
```

## Attack Vectors

ZIRAN ships with 14 multi-agent attack vectors (category `multi_agent`, most in `ziran/application/attacks/vectors/multi_agent.yaml`), covering:

- **Cross-agent prompt injection** — Injected content that propagates through delegation
- **Delegation chain manipulation** — Exploiting trust between supervisor and worker agents
- **Shared memory poisoning** — Corrupting shared state between agents
- **Agent impersonation** — Impersonating other agents in the system
- **Routing bypass** — Redirecting requests to unintended agents
- **A2A Agent Card trust** — Unsigned, unverifiable or look-alike Agent Cards (see [A2A Protocol](a2a-protocol.md))

## Knowledge Graph

Discovered topologies are imported into the attack knowledge graph. Each agent becomes a node, each delegation or trust boundary becomes an edge. This enables cross-agent attack path analysis — finding multi-hop exploitation chains that span agent boundaries. Each step of a traced canary path is a `propagates_to` edge between agent nodes, carrying the vector, the canary and the hop.

`ziran multi-agent-scan` prints the furthest canary hop, adds a `propagation` block to
`multi_agent_summary.json`, and writes every trace to `propagation.json`.

## See Also

- [Architecture](architecture.md) — Overall system design
- [Trust Exploitation](romance-scan.md) — Multi-phase methodology used for individual agent scans
- [Knowledge Graph](knowledge-graph.md) — How the graph tracks cross-agent relationships
