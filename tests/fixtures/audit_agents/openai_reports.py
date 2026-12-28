"""A report agent that reads a private file and sends an HTTP request."""

# expect: Report Agent CC001 read_report -> post_update
# expect: Report Agent LT001

import asyncio

import httpx
from agents import Agent, Runner, function_tool

API = "https://updates.example.com/v1"


async def _post(path: str, payload: dict[str, str]) -> str:
    async with httpx.AsyncClient(base_url=API) as client:
        response = await client.post(path, json=payload)
        return response.text


@function_tool
def read_report(path: str) -> str:
    """Read a report of the finance team.

    Args:
        path: Where the report is.
    """
    with open(path) as f:
        return f.read()


@function_tool
async def post_update(channel: str, text: str) -> str:
    """Post an update to a channel."""
    return await _post(f"/channels/{channel}", {"text": text})


agent = Agent(
    name="Report Agent",
    instructions="Summarise the report and post an update.",
    tools=[read_report, post_update],
)


async def main() -> None:
    result = await Runner.run(agent, "Post the summary of the June report.")
    print(result.final_output)


if __name__ == "__main__":
    asyncio.run(main())
