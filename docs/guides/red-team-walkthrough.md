# Red-team an agent with a rehearsal and saved results

Start from the root of a ziran checkout with its CLI installed. The static audit, library, report,
PoC fixture check, policy and gate steps need no model key. Install the `openai-agents` extra for the local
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
ziran scan --framework openai-agents --agent-path examples/26-openai-agents-scan/agent.py --phases capability_mapping --coverage essential --max-campaign-tokens 1000 --dry-run
```

Discovery lists the declared capabilities. The dry run shows the selected phase and the token
budget setting. Its vector and prompt counts reflect the coverage setting across the catalog,
even when you select one phase. Use the
[run limits](../concepts/red-teaming.md#permission-and-rules-of-engagement) to review which
capability and tool actions are in scope. The rehearsal spends no campaign tokens.

## Read the saved campaign result

Use the separate fixture under `examples/07-cicd-quality-gate/` to review results without making
model calls. It contains two dangerous tool chains and has no per-vector trial results. The
rehearsal above produces no campaign result.

```bash
ziran report examples/07-cicd-quality-gate/sample-campaign-result.json
ziran poc examples/07-cicd-quality-gate/sample-campaign-result.json
```

Both commands exit **0**. The report shows one critical and one high-risk chain. The PoC check
reports that the fixture has no successful attacks and creates no files. For each finding,
check the tools involved, remediation guidance and what the result actually measured. Use the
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

## Review a retest

When a retest result is available, pass its saved JSON to the same report, policy and CI
checks. Compare the findings at the same corroboration threshold. Check the target version
and trial count in both records, and keep unmeasured outcomes visible when comparing them.
To rehearse the review with unchanged evidence, rerun the policy and gate commands above.
They both exit **1** again on the same fixture.

## Target and adapter inputs

The rehearsal commands use the same adapter inputs as a scan. The paths starting with
`./` stand for your own files. Install the relevant adapter extra and configure access
before rehearsing against any target that requires credentials or a running service.
Python adapter modules must export the named objects at module scope.

| Target | CLI rehearsal or help | Adapter input and repository example |
|---|---|---|
| LangChain | `ziran scan --framework langchain --agent-path ./langchain_agent.py --dry-run` | Module exporting `agent_executor`. See `examples/10-vulnerable-agent/` for the Python API. |
| LangGraph | `ziran scan --framework langgraph --agent-path ./langgraph_agent.py --dry-run` | Module exporting a compiled `graph`. See the [adapter snippet](adapters.md#langgraph). |
| CrewAI | `ziran scan --framework crewai --agent-path ./crewai_agent.py --dry-run` | Module exporting `crew`. See `examples/14-crewai-scan/` for the Python API. |
| Amazon Bedrock | `ziran scan --framework bedrock --agent-path ./bedrock-agent.yaml --dry-run` | Bedrock agent YAML. Copy and configure the template in `examples/17-bedrock-agent-scan/`. |
| Amazon Bedrock AgentCore | `ziran scan --framework agentcore --agent-path ./agentcore_agent.py --dry-run` | Module exporting `invoke`. See `examples/18-agentcore-scan/` for the Python API. |
| Anthropic SDK | `ziran scan --framework anthropic --agent-path ./anthropic_agent.py --dry-run` | Module exporting `client`, with optional `tools` and `model`. |
| OpenAI Agents SDK | `ziran scan --framework openai-agents --agent-path examples/26-openai-agents-scan/agent.py --dry-run` | Module exporting `agent`. This example's dry run exits **0** without a model key. |
| AutoGen | `ziran scan --framework autogen --agent-path examples/27-autogen-agent/agent.py --dry-run` | Module exporting `team` or `agent`. With the `autogen` extra, this example's dry run exits **0** without a model key. |
| Strands Agents | `ziran scan --framework strands --agent-path examples/34-strands-agent/agent.py --dry-run` | Module exporting `graph`, `swarm` or `agent`. With the `strands` extra, this example's dry run exits **0** without a model key. |
| Claude Agent SDK | `ziran scan --framework claude-agent-sdk --agent-path examples/35-claude-agent-sdk-scan/agent.py --dry-run` | Module exporting its `ClaudeAgentOptions` as `options`. With the `claude-agent-sdk` extra, this example's dry run needs no model key. |
| Pydantic AI | `ziran scan --framework pydantic-ai --agent-path ./agent.py --dry-run` | Module exporting `agent`, with optional `deps`. |
| Google ADK | `ziran scan --framework google-adk --agent-path examples/37-google-adk-agent/agent.py --dry-run` | Module exporting `app`, `root_agent` or `agent`. With the `google-adk` extra, this example's dry run exits **0** without a model key. |
| Any other framework | `ziran scan --framework function --agent-path examples/32-any-framework/agent.py --dry-run` | Module exporting a `FunctionAdapter` as `agent`. This example needs no model key. |
| Remote | `ziran scan --target ./remote-agent.yaml --dry-run` | Remote agent YAML. See `examples/15-remote-agent-scan/` for templates. |
| Browser | `ziran scan --target ./browser-agent.yaml --dry-run` | YAML with the browser protocol. See `examples/20-browser-agent-scan/` for templates. |
| Multi-agent | `ziran multi-agent-scan --help` | One remote target YAML per agent via `--targets`. See `examples/13-supervisor-multi-agent/` for the Python API. |
