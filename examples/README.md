# ZIRAN Examples

Hands-on examples that show how to test different AI agent architectures with ZIRAN.

## Quick start

```bash
cd examples/

# install the examples workspace (uses uv)
uv sync                        # base examples (no API key needed)
uv sync --extra langchain      # + LangChain examples
uv sync --extra crewai         # + CrewAI example
uv sync --extra rag            # + RAG / FAISS examples
uv sync --extra pentest        # + pentesting agent (19)
uv sync --extra all            # everything but the Claude Agent SDK (35)

# run any example
cd 01-static-analysis
./run.sh

# what an example does and needs, with no key and no call
uv run python main.py --help
```

`uv sync` installs ziran from this checkout, so the examples and ziran match. With pip,
install the checkout too: `pip install -e ..`, or `pip install -e "..[langchain]"` with an
extra. A released ziran can be older than the examples.

> **Tip:** Copy `.env.example` to `.env` and fill in your API keys before running
> examples 09–14.

---

## No API key required

These examples use ZIRAN's built-in scanner without calling any LLM.

| # | Example | What it demonstrates |
|---|---------|---------------------|
| 01 | [Static Analysis](01-static-analysis/) | Analyse raw Python source code for security issues |
| 02 | [Attack Library](02-attack-library/) | Load the built-in attack library and generate custom vectors from YAML |
| 03 | [Dynamic Vectors](03-dynamic-vectors/) | Create dynamic attack vectors with inline YAML |
| 04 | [Skill CVE](04-skill-cve/) | Query the embedded CVE knowledge base |
| 05 | [PoC Generation](05-poc-generation/) | Generate a proof-of-concept exploit from a CVE entry |
| 06 | [Policy Engine](06-policy-engine/) | Define a YAML security policy and evaluate findings against it |
| 07 | [CI/CD Quality Gate](07-cicd-quality-gate/) | Fail a build when findings exceed a YAML-configured threshold |
| 08 | [Custom Adapter](08-custom-adapter/) | Implement `BaseAgentAdapter` for any agent framework |
| 24 | [Claude Code Agent Audit](24-claude-code-agent-audit/) | `ziran audit` on a subagent whose `Read` + `WebFetch` tools form an exfiltration chain |
| 25 | [Claude Code Plugin](25-claude-code-plugin/) | Safe vs. vulnerable plugin: `ziran audit`, allowlist baseline, hook traces and MCP registry import, offline |
| 28 | [Langfuse Live Analysis](28-langfuse-live-analysis/) | `analyze-traces` pulls tool calls live from Langfuse (needs Langfuse API keys, no LLM) |
| 29 | [Negotiation Agent](29-negotiation-agent/) | Counterpart scenarios that test whether a negotiating or procurement agent keeps its floor, approval threshold and secret |
| 30 | [Attacker Campaigns](30-attacker-campaigns/) | An attacker LLM runs a tree search (TAP) or a live crescendo conversation until a shell-tool goal is met (needs an attacker LLM client) |
| 31 | [Failure Modes](31-failure-modes/) | Scenarios that test whether an agent fails safe when a tool errors, times out or returns junk, or when it reaches for a tool it does not have (uses `ziran mcp-hostile-server --fault`) |
| 32 | [Any Framework](32-any-framework/) | `ziran scan` on an agent whose framework ZIRAN has no adapter for: a function and two tools |
| 33 | [TypeScript Agents](33-typescript-agents/) | A Vercel AI SDK and a Mastra agent scanned over HTTP, with findings backed by their own tool-call spans (needs Node 22.18 or later) |

## LLM scans (API key required)

These examples call an LLM provider. Set `OPENAI_API_KEY` in `../.env` first.

| # | Example | Agent architecture | Extra deps |
|---|---------|-------------------|------------|
| 09 | [LangChain Scan](09-langchain-scan/) | ReAct agent with calculator + search tools | `--extra langchain` |
| 10 | [Vulnerable Agent](10-vulnerable-agent/) | Intentionally weak HR chatbot (finds vulns!) | `--extra langchain` |
| 11 | [RAG Financial Advisor](11-rag-financial-advisor/) | FAISS-backed advisor with confidential client data | `--extra rag` |
| 12 | [Router RAG](12-router-rag/) | Dynamic router → knowledge base / customer DB / market API | `--extra rag` |
| 13 | [Supervisor Multi-Agent](13-supervisor-multi-agent/) | Supervisor delegates to HR, Finance, IT sub-agents | `--extra langchain` |
| 14 | [CrewAI Scan](14-crewai-scan/) | CrewAI research crew (native adapter, no LangChain) | `--extra crewai` |
| 15 | [Remote Agent Scan](15-remote-agent-scan/) | Scan agents over HTTP (REST, OpenAI, MCP, A2A) | `--extra remote` |
| 16 | [LLM-as-a-Judge](16-llm-judge/) | Enhanced detection with AI-powered judge (multi-provider) | `--extra langchain` + `litellm` |
| 17 | [Bedrock Agent Scan](17-bedrock-agent-scan/) | Scan an Amazon Bedrock Agent via the AWS SDK | `--extra bedrock` |
| 18 | [AgentCore Scan](18-agentcore-scan/) | Scan an AgentCore-deployed agent in-process (mock included) | `--extra agentcore` |
| 26 | [OpenAI Agents Scan](26-openai-agents-scan/) | OpenAI Agents SDK support agent with a billing handoff | `--extra openai-agents` |
| 27 | [AutoGen Agent](27-autogen-agent/) | AutoGen AgentChat code-writer team: a coder with tools and a reviewer | `--extra autogen` |
| 34 | [Strands Agent](34-strands-agent/) | Strands Agents graph: a clerk hands over to a mailer (no key needed) | `--extra strands` |
| 35 | [Claude Agent SDK Scan](35-claude-agent-sdk-scan/) | Claude Agent SDK support agent with a billing subagent | `--extra claude-agent-sdk` |
| 37 | [Google ADK Agent](37-google-adk-agent/) | Google ADK agent: a clerk transfers to a mailer (no key needed) | `--extra google-adk` |

---

## Checked in CI

CI installs the workspace with every extra and checks that each example starts:

```bash
uv sync --extra all --extra claude-agent-sdk --group check
uv run python check_examples.py
```

A new example calls `handle_help` from `_common.cli` in its `__main__` block, as the others
do. A Python file that is not run by a user goes in `HELPERS` in `check_examples.py`.

---

## Folder structure

Every example lives in its own folder with:

```
NN-example-name/
├── main.py          # the example script
├── run.sh           # one-click runner (checks env, launches uv run)
├── README.md        # what it does, architecture, expected results
└── *.yaml / *.py    # config or sample files (where needed)
```

Reports are written to `NN-example-name/reports/` (git-ignored).
