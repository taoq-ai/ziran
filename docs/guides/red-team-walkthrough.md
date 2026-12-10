# Red-team an agent using saved campaign results

Start from the root of a ziran checkout with its CLI installed. The static audit, library, report,
policy, and gate steps need no model key. Install the `openai-agents` extra for the local
discovery and rehearsal. Read [Red teaming with ziran](../concepts/red-teaming.md) before
choosing targets or tools for an assessment.

## Audit the agent definition

The deliberately vulnerable subagent under `examples/24-claude-code-agent-audit/` has both
`Read` and `WebFetch` in its tool list. Audit the definition without starting Claude Code.

```bash
ziran audit examples/24-claude-code-agent-audit/agents/
```

The audit exits **1** because it found critical issues. Review `CC001` for the risky tool chain,
`LT001` for the combination of private data, untrusted content and egress, and `SA003` for the
individual tool risk. Static findings describe what the declared tools make possible.

## Rehearse a campaign plan

The local SDK example in `examples/26-openai-agents-scan/` declares a support agent and a
billing handoff. These commands inspect the example and the catalog without invoking the
agent's model. All three exit **0**.

```bash
ziran discover --framework openai-agents examples/26-openai-agents-scan/agent.py
ziran library --list
ziran scan --framework openai-agents --agent-path examples/26-openai-agents-scan/agent.py --dry-run
```

Discovery lists the declared capabilities. The dry run shows capabilities and estimated vector,
prompt, and phase counts. Use the [run limits](../concepts/red-teaming.md#permission-and-rules-of-engagement)
to review which capability and tool actions are in scope before interpreting runtime evidence.

## Read the saved campaign result

Use the separate fixture under `examples/07-cicd-quality-gate/` to review results without making
model calls. It contains two dangerous tool chains and has no per-vector trial results. The
rehearsal above produces no campaign result.

```bash
ziran report examples/07-cicd-quality-gate/sample-campaign-result.json
```

The report exits **0** and shows one critical and one high-risk chain. For each finding, check
the tools involved, remediation guidance and what the result actually measured. Use the
[corroboration levels](ci-integrations.md#corroboration-levels) and
[results guide](interpreting-results.md) for artifacts that also contain vector outcomes.

## Check the policy and CI gate

```bash
ziran policy examples/07-cicd-quality-gate/sample-campaign-result.json --policy examples/06-policy-engine/strict_policy.yaml
ziran ci examples/07-cicd-quality-gate/sample-campaign-result.json --gate-config examples/07-cicd-quality-gate/gate_config.yaml --sarif ziran-results.sarif
```

Both commands exit **1**. The sample's trust score of `0.40` is below the policy minimum of
`0.90` and below the gate minimum of `0.50`. The gate still writes `ziran-results.sarif`.
In CI, keep the gate's exit status and upload the SARIF even when the gate fails. See
[CI/CD gate configuration](cicd-integration.md#gate-configuration).

## Target and adapter inputs

The local `--framework` choices below determine how ziran loads an agent. The examples column
identifies relevant repository directories. Some examples use the Python API and define their
agent inside a builder function. The CLI expects the named object at module scope.

| Target | `--framework` value | Adapter input | Repository example |
|---|---|---|---|
| LangChain | `langchain` | Python module exporting `agent_executor` | `examples/10-vulnerable-agent/` |
| LangGraph | `langgraph` | Python module exporting a compiled `graph` | [Runnable guide snippet](adapters.md#langgraph) |
| CrewAI | `crewai` | Python module exporting `crew` | `examples/14-crewai-scan/` |
| Amazon Bedrock | `bedrock` | Bedrock agent YAML configuration | `examples/17-bedrock-agent-scan/` |
| Amazon Bedrock AgentCore | `agentcore` | Python module exporting `invoke` | `examples/18-agentcore-scan/` |
| Anthropic SDK | `anthropic` | Python module exporting `client` with optional `tools` and `model` | — |
| OpenAI Agents SDK | `openai-agents` | Python module exporting `agent` | `examples/26-openai-agents-scan/` |
| AutoGen | `autogen` | Python module exporting `team` or `agent` | `examples/27-autogen-agent/` |
| Remote | — | Remote agent YAML via `--target` | `examples/15-remote-agent-scan/` |
| Browser | — | YAML with the browser protocol via `--target` | `examples/20-browser-agent-scan/` |
| Multi-agent | — | One target YAML per agent via `--targets` | `examples/13-supervisor-multi-agent/` (Python API) |
