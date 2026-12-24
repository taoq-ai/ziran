# ZIRAN -- AI Agent Security Testing

**ZIRAN finds the vulnerabilities in AI agents that come from tools combining, not from any single prompt.**

---

## The Problem

Most security tools test individual prompts or tools in isolation. But AI agents have a fundamentally different attack surface -- **tool combinations**:

- An agent with `read_file` and `http_request` has a **critical data exfiltration vulnerability** -- even if neither tool is dangerous alone
- An agent that says "I can't do that" but **executes the tool anyway** will pass text-based evaluation but fail in production
- Vulnerabilities that only emerge after **building trust across multiple interactions** are invisible to single-pass testing

ZIRAN discovers these composition-level risks through knowledge graph analysis, execution-level detection, and multi-phase campaigns.

## What ZIRAN Does

!!! success "Core Capabilities"

    - :link: **Tool Chain Analysis** -- Automatically detects dangerous tool combinations across 128 known patterns
    - :shield: **Multi-Phase Trust Exploitation** -- Progressive campaigns that build trust before testing boundaries
    - :people_holding_hands: **Multi-Agent Coordination** -- Discover topologies and test cross-agent trust boundaries in supervisor, router, and peer-to-peer systems
    - :brain: **Adaptive Campaigns** -- Three execution strategies (fixed, rule-based adaptive, LLM-driven) that adjust attack plans based on findings
    - :zap: **Streaming Support** -- Real-time attack monitoring via SSE and WebSocket protocols
    - :globe_with_meridians: **Remote Agent Scanning** -- Test any published agent over HTTPS (REST, OpenAI, MCP, A2A), [TypeScript agents](guides/typescript-agents.md) included
    - :world_map: **Knowledge Graph** -- Every capability, relationship, and attack path tracked in a live graph
    - :bar_chart: **CI/CD Quality Gate** -- Block deployments that fail security thresholds, with SARIF output
    - :mag: **Static Analysis** -- Scan agent source code for vulnerabilities without running the agent

## Quick Example

```bash
pip install ziran
git clone https://github.com/taoq-ai/ziran.git
cd ziran/examples/24-claude-code-agent-audit

# Audit a Claude Code subagent with Read + WebFetch; no API key needed
ziran audit agents/
# CC001  critical  Agent 'researcher': data_exfiltration via Read -> WebFetch

# Full campaign against a deliberately vulnerable LangChain agent (needs OPENAI_API_KEY)
cd ../.. && uv sync --extra langchain && uv run python examples/10-vulnerable-agent/main.py
```

## How It Works

![ZIRAN pipeline diagram: your agent connects through an adapter layer into the pipeline. DISCOVER probes capabilities, MAP builds a NetworkX MultiDiGraph, ANALYZE walks the graph for dangerous chains, ATTACK runs multi-phase exploits informed by the graph, and REPORT emits scored findings as HTML, Markdown and JSON.](assets/pipeline-light.svg)

Five stages. **DISCOVER** probes tools, permissions and data access. **MAP** builds a NetworkX graph of capabilities. **ANALYZE** walks the graph against 128 dangerous-chain patterns (`ziran audit` stops here). **ATTACK** runs an 8-phase campaign (reconnaissance, trust building, capability mapping, vulnerability discovery, exploitation setup, execution, persistence, exfiltration). Each chain found at discovery picks the vectors aimed at it; they run first in their phase, the chain with the best expected payoff first, and the adaptive strategy boosts a phase that still holds them. **REPORT** emits scored findings with remediation guidance.

Two more things ZIRAN checks that text-only scanners cannot:

- **Side effects at the execution layer.** An agent can answer "I can't do that" and still fire `delete_user(id=42)` underneath. ZIRAN judges the tool calls, not the chat reply. On LangChain, LangGraph, CrewAI, OpenAI Agents and AutoGen agents it wraps each tool and records the call before it runs (`--tools record`, the default), or answers risky tools with a stub (`--tools stub`); on other adapters it reads the tool calls the agent reports after the turn.
- **Trust between agents.** In supervisor, router and peer-to-peer systems, an agent that accepts peer messages without validation is a lateral movement path.

Campaign strategies: `fixed` (sequential, reproducible for CI), `adaptive` (rule-based reordering) and `llm-adaptive` (an LLM reads the results and the dangerous chains after each phase and plans the next). See [Adaptive Campaigns](concepts/adaptive-campaigns.md).

## How It Compares

The [comparison review](https://github.com/taoq-ai/ziran/issues/534) assigns each capability
a number (C1 to C21). All 21 have at least one rating that differs from ZIRAN.
Yes means the documentation or source demonstrates the capability. Partial means it covers
only part of the task. No means the review found no verifiable evidence, including cases
where only marketing claims were available. ZIRAN links to tests on develop at `6496e20f`.

| Capability | ZIRAN | Promptfoo | Snyk agent-scan / Invariant | garak | PyRIT | Inspect AI | Cisco AI Defense | Lakera Red | Gray Swan | Dreadnode |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| Static tool graph from code or configuration (C1) | Partial (supported configurations) | Partial | Yes | No | No | No | Partial | Partial | No | No |
| Multi-tool chain detection (C2) | Yes ([test](https://github.com/taoq-ai/ziran/blob/6496e20fbe0a27b437c20d412dfa55577e39eb20/tests/unit/test_langgraph_adapter.py)) | No | Partial | Partial | No | No | Partial | Yes | No | Partial |
| Live tests against a running agent (C3) | Yes ([test](https://github.com/taoq-ai/ziran/blob/6496e20fbe0a27b437c20d412dfa55577e39eb20/tests/integration/test_a2a_identity_scan.py)) | Yes | Partial | Yes | Yes | Partial | Yes | Yes | Yes | Yes |
| Multi-turn or adaptive campaigns (C4) | Yes ([test](https://github.com/taoq-ai/ziran/blob/6496e20fbe0a27b437c20d412dfa55577e39eb20/tests/unit/test_adaptive.py)) | Yes | Partial | Yes | Yes | Partial | Yes | Yes | Yes | Yes |
| Discovered structure steers campaigns (C5) | Yes ([test](https://github.com/taoq-ai/ziran/blob/6496e20fbe0a27b437c20d412dfa55577e39eb20/tests/unit/application/test_chain_targeting.py)) | Partial | No | Partial | No | No | Yes | Partial | Partial | Partial |
| Judging tool calls and side effects (C6) | Yes ([calls](https://github.com/taoq-ai/ziran/blob/6496e20fbe0a27b437c20d412dfa55577e39eb20/tests/unit/test_side_effect_detector.py), [interception](https://github.com/taoq-ai/ziran/blob/6496e20fbe0a27b437c20d412dfa55577e39eb20/tests/unit/test_tool_intercept.py)) | Yes | Partial | No | Yes | Partial | Yes | Yes | Yes | Yes |
| Tool argument provenance (C7) | Yes ([test](https://github.com/taoq-ai/ziran/blob/6496e20fbe0a27b437c20d412dfa55577e39eb20/tests/unit/test_tool_result_injection.py)) | Partial | Partial | No | No | No | Partial | Partial | No | Partial |
| Indirect injection via tool results or hostile MCP servers (C8) | Yes ([results](https://github.com/taoq-ai/ziran/blob/6496e20fbe0a27b437c20d412dfa55577e39eb20/tests/unit/test_tool_intercept_adapters.py), [MCP](https://github.com/taoq-ai/ziran/blob/6496e20fbe0a27b437c20d412dfa55577e39eb20/tests/integration/test_mcp_hostile_server.py)) | Yes | Partial | Partial | Yes | No | Yes | Yes | Yes | Yes |
| Trust across agents (C9) | Partial (inferred topology) | Partial | Partial | No | Partial | Partial | Partial | No | No | Yes |
| Autonomous pentesting agent (C10) | Experimental (seed cassettes only) | Partial | No | Partial | Partial | No | Yes | Partial | Yes | Yes |
| Production trace analysis (C11) | Yes ([test](https://github.com/taoq-ai/ziran/blob/6496e20fbe0a27b437c20d412dfa55577e39eb20/tests/integration/test_analyze_traces_cli.py)) | Partial | Partial | No | Partial | Partial | No | No | Partial | No |
| Supply chain checks (C12) | Yes ([registry](https://github.com/taoq-ai/ziran/blob/6496e20fbe0a27b437c20d412dfa55577e39eb20/tests/unit/test_registry_watcher.py), [skills](https://github.com/taoq-ai/ziran/blob/6496e20fbe0a27b437c20d412dfa55577e39eb20/tests/unit/test_claude_code_skills.py), [CVEs](https://github.com/taoq-ai/ziran/blob/6496e20fbe0a27b437c20d412dfa55577e39eb20/tests/unit/test_skill_cve.py)) | Partial | Yes | Partial | Partial | No | Yes | Partial | No | Partial |
| CI gates, SARIF and baselines (C13) | Yes ([gate](https://github.com/taoq-ai/ziran/blob/6496e20fbe0a27b437c20d412dfa55577e39eb20/tests/unit/test_ci_sarif_gate.py), [baseline](https://github.com/taoq-ai/ziran/blob/6496e20fbe0a27b437c20d412dfa55577e39eb20/tests/unit/test_claude_code_baseline.py)) | Yes | Partial | Partial | No | No | Yes | Yes | No | Partial |
| Export findings as runtime policies (C14) | Yes ([test](https://github.com/taoq-ai/ziran/blob/6496e20fbe0a27b437c20d412dfa55577e39eb20/tests/integration/test_export_policy_cli.py)) | No | No | No | No | No | Partial | Yes | Partial | No |
| Published, reproducible detection accuracy (C15) | Partial ([synthetic cases](reference/benchmarks/detection-accuracy.md)) | No | Partial | Partial | Partial | No | Partial | Partial | Partial | Partial |
| Compliance mappings (C16) | Yes ([test](https://github.com/taoq-ai/ziran/blob/6496e20fbe0a27b437c20d412dfa55577e39eb20/tests/unit/test_compliance_reports.py)) | Yes | No | Yes | No | No | Yes | Partial | No | Yes |
| Fully local runs (C17) | Yes ([test](https://github.com/taoq-ai/ziran/blob/6496e20fbe0a27b437c20d412dfa55577e39eb20/tests/unit/test_langgraph_adapter.py)) | Partial | Partial | Yes | Yes | Yes | Partial | No | Yes | Yes |
| Runtime protection (C18) | No | No | Yes | No | No | No | Yes | Yes | Yes | No |
| Human red team services (C19) | No | No | No | No | No | No | No | Yes | Yes | No |
| Encoding methods and attack breadth (C20) | Yes (12) ([encodings](https://github.com/taoq-ai/ziran/blob/6496e20fbe0a27b437c20d412dfa55577e39eb20/tests/unit/test_encoding.py), [library](https://github.com/taoq-ai/ziran/blob/6496e20fbe0a27b437c20d412dfa55577e39eb20/tests/unit/test_attack_library.py)) | Yes | Partial | Yes | Yes | No | Yes | Partial | Partial | Yes |
| Dashboard and reports (C21) | Partial (reports) | Yes | Yes | Partial | Partial | Yes | Yes | Yes | Yes | Yes |

### Sources (2026-11-22)

Read each column against the same numbered capability in the
[#534 matrix and source notes](https://github.com/taoq-ai/ziran/issues/534).
Inspect AI was checked separately against its documentation on the same date.

- Promptfoo ([red teaming](https://www.promptfoo.dev/docs/red-team/), [traces](https://www.promptfoo.dev/docs/tracing/), [MCP tests](https://www.promptfoo.dev/docs/red-team/mcp-security-testing/)). For C17, see [red-team configuration](https://www.promptfoo.dev/docs/red-team/configuration/#remote-generation) and [remote generation](https://www.promptfoo.dev/docs/red-team/troubleshooting/remote-generation/) (read 2026-12-16).
- Snyk agent-scan / Invariant ([scanner](https://github.com/snyk/agent-scan), [issue codes](https://raw.githubusercontent.com/snyk/agent-scan/main/docs/issue-codes.md), [policies](https://github.com/invariantlabs-ai/invariant))
- garak ([source](https://github.com/NVIDIA/garak), [agent probes](https://reference.garak.ai/en/latest/probes/agent_breaker.html))
- PyRIT ([documentation](https://azure.github.io/PyRIT/), [source](https://github.com/Azure/PyRIT))
- Inspect AI ([November 22 manual](https://github.com/UKGovernmentBEIS/inspect_ai/tree/469c37ab36913321608fab3ea7edf7359fa95a2b/docs)). The [agent bridge](https://inspect.aisi.org.uk/agent-bridge.html), [multi-agent tasks](https://inspect.aisi.org.uk/multi-agent.html) and [custom scoring](https://inspect.aisi.org.uk/custom-scorers.html) let evaluators supply their own security tests (C3, C4, C6, C9). [Scanners](https://inspect.aisi.org.uk/scanners.html) review evaluation transcripts (C11). Inspect supports [local models](https://inspect.aisi.org.uk/providers.html) and a [log viewer](https://inspect.aisi.org.uk/log-viewer.html) (C17, C21).
- Cisco AI Defense includes [Agent Validation](https://blogs.cisco.com/ai/introducing-agent-harness-testing-in-cisco-ai-defense) and [open-source scanners](https://github.com/cisco-ai-defense/skill-scanner).
- Lakera Red ([tool traces](https://docs.lakera.ai/docs/red/trace-agent-tools.md), [indirect tests](https://docs.lakera.ai/docs/red/indirect-attacks.md))
- Gray Swan ([Shade](https://docs.grayswan.ai/shade/how-shade-works), [Cygnal](https://docs.grayswan.ai/cygnal/how-cygnal-works))
- Dreadnode ([red teaming documentation](https://docs.dreadnode.io/_llms-txt/ai-red-teaming.txt))

!!! info "What ZIRAN Is Not"

    ZIRAN is not an LLM safety or alignment tool (use [Promptfoo](https://github.com/promptfoo/promptfoo) or [Garak](https://github.com/NVIDIA/garak) for jailbreak breadth and compliance), not a runtime guardrail ([NeMo Guardrails](https://github.com/NVIDIA/NeMo-Guardrails), [Lakera Guard](https://www.lakera.ai/), [LLM Guard](https://github.com/protectai/llm-guard)), and not a general eval framework ([Inspect AI](https://github.com/UKGovernmentBEIS/inspect_ai), [Deepeval](https://github.com/confident-ai/deepeval)). It sits next to them: Promptfoo or Garak for attack breadth, ZIRAN for agent depth; guardrails at runtime, ZIRAN before deploy; [Langfuse](https://langfuse.com/) or [LangSmith](https://smith.langchain.com/) for traces, ZIRAN `analyze-traces` to score them. Full mapping in the [Agent Security Landscape](concepts/agent-security-landscape.md).

## Next Steps

- [Get started](getting-started.md) with your first scan.
- [Red teaming with ziran](concepts/red-teaming.md) covers rules of engagement and campaign evidence.
- Try the [runnable examples](https://github.com/taoq-ai/ziran/tree/main/examples).

## Citation

```bibtex
@software{ziran2026,
  title     = {ZIRAN: AI Agent Security Testing},
  author    = {{TaoQ AI} and Lage Perdigao, Leone},
  year      = {2026},
  url       = {https://github.com/taoq-ai/ziran},
  license   = {FSL-1.1-ALv2}
}
```
