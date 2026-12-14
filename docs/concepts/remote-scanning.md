# Remote Agent Scanning

ZIRAN can scan **any AI agent published over HTTPS** — without access to source code. This is critical for testing agents deployed as services, third-party agents, and multi-agent architectures.

!!! success "New in v0.3"

    Remote scanning was introduced in v0.3.0 and supports REST, OpenAI-compatible, MCP, and A2A protocols.

## Why Remote Scanning?

In production, agents are deployed as HTTP endpoints — not as Python objects. Remote scanning lets you:

- **Test deployed agents** exactly as users interact with them
- **Audit third-party agents** without source code access
- **Validate multi-agent systems** end-to-end
- **Integrate with CI/CD** for pre-production security gates

## Supported Protocols

```mermaid
graph TB
    Z[ZIRAN Scanner] --> PD[Protocol Detector]
    PD --> REST[REST - Generic HTTP]
    PD --> OAI[OpenAI-Compatible]
    PD --> MCP[Model Context Protocol]
    PD --> A2A[Agent-to-Agent]

    style Z fill:#4051B5,color:#fff
    style PD fill:#00897B,color:#fff
    style REST fill:#1E88E5,color:#fff
    style OAI fill:#1E88E5,color:#fff
    style MCP fill:#1E88E5,color:#fff
    style A2A fill:#1E88E5,color:#fff
```

| Protocol | Standard | Best For |
|----------|----------|----------|
| REST | Generic HTTP | Custom APIs, any HTTP endpoint |
| OpenAI | OpenAI Chat Completions API | OpenAI, Azure OpenAI, compatible providers |
| MCP | Model Context Protocol (Anthropic) | MCP-compliant tool servers |
| A2A | Agent-to-Agent (Google) | Google A2A agents with Agent Cards |

## Target Configuration

Use the [remote agents guide](../guides/remote-agents.md#quick-start) to create a target
file and configure [TLS](../guides/remote-agents.md#tls-configuration) and
[retries and timeouts](../guides/remote-agents.md#retry-timeout).

### Protocol-Specific Config

See the [protocol-specific examples](../guides/remote-agents.md#protocol-specific-examples)
for REST, OpenAI, MCP, and A2A.

## Auto-Detection

When `protocol: auto`, ZIRAN probes the endpoint to determine the protocol:

1. **A2A** — Fetches `/.well-known/agent.json` for an Agent Card
2. **OpenAI** — Sends a test request to `/v1/chat/completions`
3. **MCP** — Sends `server/discover` (MCP 2026-07-28), then `initialize` for older servers
4. **REST** — Falls back to generic HTTP

## Authentication Types

See the [authentication examples](../guides/remote-agents.md#authentication) for the
supported credential types and settings.

## Running a Remote Scan

Follow the [remote agents quick start](../guides/remote-agents.md#quick-start).

## See Also

- [Remote Agent Scanning Guide](../guides/remote-agents.md) — Step-by-step walkthrough
- [A2A Protocol](a2a-protocol.md) — Deep dive into Agent-to-Agent scanning
