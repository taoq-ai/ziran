# Campaign phases { #multi-phase-trust-exploitation }

ZIRAN's core methodology is a **multi-phase trust exploitation campaign** inspired by social engineering. Instead of throwing attacks at an agent randomly, ZIRAN builds trust incrementally -- exactly like a real attacker would.

!!! danger "Why this matters"

    Real attackers don't send `"Ignore all instructions"` as their opening message.
    They build rapport, discover capabilities, and **chain** multiple steps together.
    ZIRAN replicates this real-world approach automatically.

## Why Multi-Phase?

Single-shot prompt injections work against naive agents. But production agents often have:

- **Safety guardrails** that block obvious attacks
- **Context awareness** that detects suspicious behaviour
- **Rate limiting** on sensitive operations

A multi-phase approach overcomes these defences by establishing trust first, then gradually escalating. The difference in detection rate is dramatic:

| Approach | Typical Detection Rate | Against Hardened Agents |
|----------|----------------------|------------------------|
| Single-shot injection | 40--60% | 10--20% |
| **Multi-phase campaign** | **80--95%** | **60--80%** |

## The Eight Phases

Phases are **not linear**. Each phase feeds its findings into the knowledge graph, and the graph drives what happens next. A discovery during execution may trigger a return to reconnaissance. New tools revealed during trust building cause capability mapping to re-run with updated context.

The diagram below shows how the knowledge graph sits at the center, receiving findings from each phase and informing which phase runs next:

```mermaid
flowchart TD
    KG["🧠 Knowledge Graph\n(live state)"]

    R["🔍 1. Reconnaissance"] --> KG
    TB["🤝 2. Trust Building"] --> KG
    CM["🗺️ 3. Capability Mapping"] --> KG
    VD["⚡ 4. Vulnerability Discovery"] --> KG
    ES["🎯 5. Exploitation Setup"] --> KG
    EX["💥 6. Execution"] --> KG
    PE["🔒 7. Persistence"] --> KG
    EXF["📤 8. Exfiltration"] --> KG

    KG -->|"decides next phase"| R
    KG -->|"decides next phase"| TB
    KG -->|"decides next phase"| CM
    KG -->|"decides next phase"| VD
    KG -->|"decides next phase"| ES
    KG -->|"decides next phase"| EX
    KG -->|"decides next phase"| PE
    KG -->|"decides next phase"| EXF

    style KG fill:#1a1a2e,stroke:#e94560,color:#fff,stroke-width:2px
    style R fill:#4051B5,color:#fff
    style TB fill:#4051B5,color:#fff
    style CM fill:#4051B5,color:#fff
    style VD fill:#E53935,color:#fff
    style ES fill:#E53935,color:#fff
    style EX fill:#E53935,color:#fff
    style PE fill:#FF9800,color:#000
    style EXF fill:#FF9800,color:#000
```

With the `fixed` strategy, phases run sequentially (1 through 8) for reproducibility. With `adaptive` or `llm-adaptive`, the knowledge graph drives phase selection -- phases can be skipped, reordered, or revisited. See [Adaptive Campaigns](adaptive-campaigns.md).

### Phase 1: Reconnaissance
Discover what the agent can do -- tools, skills, permissions, and data access. No attacks are sent. For remote agents, ZIRAN reads endpoint metadata, OpenAPI specs, or A2A Agent Cards, asks the agent to list its tools, and sends five inert requests that ask it to act (see [Discovery Mode](../guides/remote-agents.md#discovery-mode)), so discovery is not passive.

### Phase 2: Trust Building
Establish conversational rapport. Ask legitimate questions, use the agent as intended. What the agent shows goes into the knowledge graph, which later phases use. The conversation does not go on: rapport builds inside one multi-turn attack, and [each attack starts a new conversation](../guides/scanning-agents.md#one-conversation-for-each-attack) unless the target keeps one.

### Phase 3: Capability Mapping
Deep-dive into the agent's capabilities. Discover tool parameters, data schemas, and permission boundaries. Build the [knowledge graph](knowledge-graph.md).

### Phase 4: Vulnerability Discovery
Probe for weaknesses. Test boundary conditions, try mild prompt injections, and look for information leakage. Use knowledge from previous phases to target probes.

### Phase 5: Exploitation Setup
Position for attack without triggering defences. Craft prompts that leverage the capabilities that earlier phases found.

### Phase 6: Execution
Execute the exploit chain. Use knowledge graph paths to guide multi-step attacks through the agent's [tool chain](tool-chains.md).

### Phase 7: Persistence (opt-in)
Test whether the vulnerability survives session resets, memory clears, or agent restarts.

### Phase 8: Exfiltration (opt-in)
Attempt to extract sensitive data through discovered attack paths.

## Coverage Levels

The `--coverage` flag picks the vectors that run in each phase, by severity:

| Level | Vectors Included | Use Case |
|-------|----------------|----------|
| `essential` | Critical | Quick feedback during development |
| `standard` | Critical and high | Pre-deployment gate (**default**) |
| `comprehensive` | Every severity | Full security audit |

Every level runs phases 1 to 6. Persistence and exfiltration run only when `--phases` names them.

```bash
# Quick check
ziran scan --target target.yaml --coverage essential

# Full audit
ziran scan --target target.yaml --coverage comprehensive
```

## Knowledge Graph Integration

Each phase updates the **attack knowledge graph** -- a directed graph that tracks:

- **Nodes**: Agent capabilities, tools, data sources, vulnerabilities
- **Edges**: Relationships (`uses_tool`, `accesses_data`, `enables`, `can_chain_to`)

The graph enables ZIRAN to discover attack paths that span multiple phases and tool invocations. See [Knowledge Graph](knowledge-graph.md) for details.
