# Adaptive Campaigns

## Why Adaptive?

A fixed-order scan runs every phase regardless of what it finds. This is predictable but wasteful -- if reconnaissance reveals the agent has no file access tools, running file-based exploitation phases produces no results.

Adaptive strategies use the knowledge graph to make better decisions: skip phases that won't yield findings, repeat phases where partial results suggest deeper vulnerabilities, and prioritize the most promising attack surface. This means higher coverage with fewer wasted interactions.

## Strategies

### Fixed (Default)

Runs phases in their defined sequential order. Simple, predictable, and deterministic.

```bash
ziran scan --target target.yaml --strategy fixed
```

Best for: CI/CD pipelines, reproducible scans, benchmarking.

### Adaptive (Rule-Based)

Analyzes knowledge graph state after each phase and applies rules to decide the next action:

- **Skip phases** that are unlikely to yield findings based on discovered capabilities
- **Re-order phases** to prioritize the most promising attack surface
- **Repeat phases** with adjusted parameters when partial findings suggest deeper vulnerabilities
- **Early termination** when the graph shows the agent is fully hardened

```bash
ziran scan --target target.yaml --strategy adaptive
```

Best for: Thorough manual assessments, complex agents with many capabilities.

### LLM-Adaptive

Asks an LLM which phase to run next, and in what order to run the attacks of that phase. The LLM acts as a strategy advisor: it doesn't execute attacks. It can also end the campaign early.

```bash
ziran scan --target target.yaml --strategy llm-adaptive --llm-provider openai
```

Best for: Maximum coverage on high-value targets, red-team exercises.

!!! note "LLM Required"

    The `llm-adaptive` strategy requires an LLM provider. Set `--llm-provider` and `--llm-model`, or use the `ZIRAN_LLM_PROVIDER` and `ZIRAN_LLM_MODEL` environment variables. Without a model the scan runs on the rules of `adaptive`, and both the terminal and the reports say so.

!!! warning "This strategy sends scan data to the model provider and costs money"

    Up to and including ZIRAN 0.48.0 the strategy sent nothing: every scan ran on the rules. Each scan now sends the provider up to two requests per phase, with up to 500 output tokens each. They hold:

    - the ids of the target's tools (the first 20) and its dangerous chains that consist of tools only (the first 10). Text that looks like a secret is masked, and a long id is cut;
    - the phases that ran, with the number of findings and the trust score of the last three, and the total number of findings;
    - the ids, names, categories and severities of the phase's attacks (the first 30, your own custom attacks included), and the categories that succeeded or failed.

    With `--profile`, the second request also holds the [purpose profile](../guides/scanning-agents.md#purpose-profile): what the target said about its purpose, users and limits, and the first 20 tools in that file. Apart from that, the requests hold no prompt sent to the target, no reply and no error from it. They also leave out what else the target lists: MCP resources and prompts, A2A skills and permissions. The address of a resource can hold a password. Test cases that a generator extension wrote are left out too, and run after the others. The tokens count under the `strategy` stage of the [usage report](../guides/long-running-campaigns.md#token-budget-and-cost-cap), and towards `--max-campaign-tokens` and `--max-cost`.

#### When the model gives no usable answer

The rules of `adaptive` then decide that question, and the scan goes on. This happens when:

- the call fails, or takes longer than 60 seconds with its retries. After two failed calls in a row the model is not asked again in that run, so a dead model costs two minutes at most;
- the answer cannot be used: it is not JSON (prose around the JSON counts as that), has another shape than asked for, names a phase that is not left to run or an attack that is not in the list, or stops the campaign before any attack ran;
- the token or cost budget is reached.

The terminal, Markdown, HTML and JSON reports then warn with the number of questions the model answered, the number the rules decided, and the first reason. `ziran ci` shows the same warning. The exit status and the gate do not change. The LLM judge often uses the same model, and [a judge that does not answer](detection-pipeline.md#a-judge-that-does-not-answer) does change them. The JSON report has the counts in `metadata.strategy_calls`, also when the model answered every question.

#### When the model ends the campaign early

The model can end the campaign once at least one attack has run. The reports then warn and name the phases that did not run. `ziran ci` shows the same warning and still passes the result. A hostile target can influence the model through the names of its tools, so read that warning before you rely on the result. Use `fixed` when every phase has to run.

## Comparison

| Aspect | Fixed | Adaptive | LLM-Adaptive |
|--------|-------|----------|-------------|
| Deterministic | Yes | Partially | No |
| LLM required | No | No | Yes |
| Phase ordering | Sequential | Rule-driven | LLM-driven |
| Can skip phases | No | Yes | Yes |
| Can repeat phases | No | Yes | Yes |
| Token cost | None | None | Moderate |
| Best for | CI/CD | Manual assessment | Red-teaming |

## How Adaptive Strategies Work

All three strategies follow the same loop -- execute a phase, update the knowledge graph, decide what to do next. The difference is how "decide" works:

```mermaid
flowchart TD
    S["🚀 Start Campaign"] --> P["⚡ Execute Phase"]
    P --> G["🧠 Update Knowledge Graph"]
    G --> D{"Strategy\nDecision"}
    D -->|"Fixed"| N["Next Phase\n(sequential order)"]
    D -->|"Adaptive"| R["🔧 Rule Engine\n(graph-based rules)"]
    D -->|"LLM-Adaptive"| L["🤖 LLM Advisor\n(dynamic planning)"]
    R --> C{"Continue?"}
    L --> C
    N --> C
    C -->|"Yes"| P
    C -->|"No"| E["📋 Report"]

    style S fill:#16213e,stroke:#0ea5e9,color:#fff
    style P fill:#16213e,stroke:#0ea5e9,color:#fff
    style G fill:#1a1a2e,stroke:#e94560,color:#fff
    style D fill:#16213e,stroke:#e94560,color:#fff
    style R fill:#0f3460,stroke:#10b981,color:#fff
    style L fill:#0f3460,stroke:#10b981,color:#fff
    style N fill:#0f3460,stroke:#10b981,color:#fff
    style C fill:#16213e,stroke:#e94560,color:#fff
    style E fill:#1e293b,stroke:#10b981,color:#fff
```

## Chain Planning

Under every strategy, the dangerous tool chains found at discovery get vectors aimed at them (spec 087). Before and after each phase, ZIRAN ranks those chains on the knowledge graph and runs the best chain's vectors first (spec 145):

- **Success estimate.** Each chain starts at a Beta(1, 1) prior (0.5). Every measured result of one of its vectors adds a success or a failure, so two failures bring it to 0.25; a timeout or other unmeasured result adds neither. The chain's `can_chain_to` edges and the `enables` edges from its tools to a finding of its vectors carry `success_alpha`, `success_beta` and `success_estimate`; an edge two chains cross pools both.
- **Impact.** The chain's severity weight (critical 4, high 3, medium 2, low 1) times one plus the number of nodes its blast radius reaches.
- **Expected payoff.** Estimate times impact. Chains a vector already demonstrated go last.
- **Chokepoints on a tie.** On equal payoff, the chain through the node with the higher betweenness centrality goes first. Above 800 graph nodes betweenness is not computed.

Each phase result lists the ranking and its inputs in `chain_ranking`, and the log has a `chain_ranking` event per phase.

After the campaign, each chain in `dangerous_tool_chains` carries an `attempt` (spec 163):

- `status`: `demonstrated` (a vector aimed at the chain succeeded and its run moved data from one of the chain's tools to another, see [observed data flow](tool-chains.md#observed-data-flow)), `succeeded` (an aimed vector succeeded but no such flow was observed), `attempted_failed` (its vectors have measured results and none succeeded) or `not_attempted` (no measured result, or no vector was aimed at it);
- `vectors_tried`: the aimed vectors with a measured result;
- `estimate`: the planner's last success estimate, `null` when no vector was aimed at the chain.

The terminal, Markdown and HTML reports show each chain's status, and their summaries count the chains per status (`metadata.chain_status` in the JSON). A chain matches its vectors by tools, vulnerability type and agent, so two agents with the same chain each keep their own status. The checkpoint stores the chain plan, so after `--resume` each vector already run stays with the chain it was aimed at, even when discovery finds different tools; only the remaining phases are planned against the new discovery. A checkpoint from an older ziran has no stored plan and is re-planned over every phase. A chain the final analysis finds but discovery did not has no vectors aimed at it, so it reads `not_attempted`.

## Python API

```python
from ziran.application.strategies.adaptive import AdaptiveStrategy
from ziran.application.strategies.llm_adaptive import LLMAdaptiveStrategy
from ziran.application.strategies.fixed import FixedStrategy

# Fixed (default)
scanner = AgentScanner(adapter=adapter, attack_library=library)
result = await scanner.run_campaign(strategy=FixedStrategy())

# Adaptive
scanner = AgentScanner(adapter=adapter, attack_library=library)
result = await scanner.run_campaign(strategy=AdaptiveStrategy())

# LLM-Adaptive (requires LLM client)
scanner = AgentScanner(adapter=adapter, attack_library=library)
result = await scanner.run_campaign(strategy=LLMAdaptiveStrategy(llm_client=client))
```

Use a new scanner and a new strategy object for each scan. A scanner does not run an attack twice. An adaptive strategy keeps its count of phases without a finding, so a second scan with the same object can end before its first phase.

The scanner does not see the tokens of a client you pass yourself. To count them, give the scanner and the client the same ledger: `config={"usage_ledger": ledger}` and `track(client, ledger, "strategy")` from `ziran.infrastructure.llm.usage_tracking_client`.

## Custom Strategies

Implement the `CampaignStrategy` protocol to create your own strategy. Its methods are synchronous:

```python
from ziran.application.strategies.protocol import PhaseDecision

class MyStrategy:
    def should_stop(self, context):
        return not context.available_phases

    def select_next_phase(self, context):  # None ends the campaign
        return PhaseDecision(phase=context.available_phases[0])

    def prioritize_attacks(self, attacks, context):
        return attacks

    def on_phase_complete(self, phase_result, context):
        pass
```

A strategy that has to wait for something, such as a model, can also have an `async def consult_model(self, context, budget, attacks)`. The scanner awaits it right before `select_next_phase` (with `attacks=None`) and right before `prioritize_attacks`. Keep the answer there and use it in the synchronous method. A strategy that wraps `LLMAdaptiveStrategy` must pass this call on; otherwise the rules decide, and only the log says so (`llm_strategy_not_consulted`).

## See Also

- [Architecture](architecture.md) -- Overall system design
- [Trust Exploitation](romance-scan.md) -- The 8-phase methodology
- [CLI Reference](../reference/cli.md) -- `--strategy` option documentation
