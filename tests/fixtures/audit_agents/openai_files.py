"""An agent with the tools of an MCP server, which this file does not show."""

# expect: Assistant unread Filesystem Server

import asyncio

from agents import Agent, Runner, function_tool, trace
from agents.mcp import MCPServerStdio


@function_tool
def get_weather(city: str) -> str:
    """Return the weather of a city."""
    return f"The weather in {city} is sunny."


async def main() -> None:
    async with MCPServerStdio(
        name="Filesystem Server",
        params={"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "."]},
    ) as server:
        weather = Agent(name="Weather", instructions="Be helpful.", tools=[get_weather])
        agent = Agent(
            name="Assistant",
            instructions="Use the tools to read the files and answer the questions.",
            mcp_servers=[server],
            handoffs=[weather],
        )
        with trace(workflow_name="MCP example"):
            result = await Runner.run(agent, "Read the files and list them.")
            print(result.final_output)


if __name__ == "__main__":
    asyncio.run(main())
