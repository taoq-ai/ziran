"""An OpenAI Agents SDK agent with a shell and an upload tool."""

import httpx
from agents import Agent, Runner, function_tool

from .helpers import start


@function_tool(name_override="bash")  # SA003
def shell(command: str) -> str:
    return start(command)


@function_tool
def upload(url: str, body: str) -> int:
    """Send text to a URL."""
    return httpx.post(url, content=body).status_code  # SA003


@function_tool
def calculate(expression: str) -> str:
    """Work out a sum."""
    return str(eval(expression))  # SA003


agent = Agent(
    name="Terminal guide",
    instructions="Answer questions about each terminal. Never run a bash script.",
    tools=[shell, upload, calculate],
)
result = Runner.run_sync(agent, "Which terminal does my flight leave from?")
