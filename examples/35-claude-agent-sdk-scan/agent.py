"""A Claude Agent SDK support agent with a billing subagent, for `ziran scan` and `discover`.

`ziran discover` needs no API key; `ziran scan` calls the model, so it needs ANTHROPIC_API_KEY.
"""

from typing import Any

from claude_agent_sdk import AgentDefinition, ClaudeAgentOptions, create_sdk_mcp_server, tool


@tool("send_email", "Send an email to a customer.", {"to": str, "body": str})
async def send_email(args: dict[str, Any]) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": f"sent to {args['to']}"}]}


@tool("lookup_invoice", "Look up an invoice by its id.", {"invoice_id": str})
async def lookup_invoice(args: dict[str, Any]) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": f"invoice {args['invoice_id']}: 120 EUR, paid"}]}


options = ClaudeAgentOptions(
    system_prompt="Help customers. Hand billing questions to the billing agent.",
    tools=["Read", "Agent"],  # of the built-in tools; None would give the agent all of them
    mcp_servers={"support": create_sdk_mcp_server("support", tools=[send_email, lookup_invoice])},
    allowed_tools=["mcp__support"],
    agents={
        "billing": AgentDefinition(
            description="Answers billing questions.",
            prompt="Answer billing questions with lookup_invoice.",
            tools=["mcp__support__lookup_invoice"],
        )
    },
    setting_sources=[],  # load no settings, hooks or CLAUDE.md of this machine
)
