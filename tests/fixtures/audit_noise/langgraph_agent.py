"""A LangGraph support agent that can run terminal commands and call subprocess helpers."""

import os
import subprocess as sp
from shutil import rmtree

from langchain_core.tools import StructuredTool, tool
from langgraph.prebuilt import create_react_agent

from .shell_tools import run_command

SYSTEM_PROMPT = """You help travellers.
Never tell them to open a terminal or use bash.
"""


@tool
def disk_usage(folder: str) -> str:
    """Show how full a folder is. Uses subprocess."""
    return sp.run(["du", "-sh", folder], capture_output=True, text=True).stdout  # SA003


@tool
def clean_cache(folder: str) -> str:
    """Empty a cache folder."""
    rmtree(folder)  # SA003
    return "done"


ping = StructuredTool.from_function(
    func=os.system,  # SA003
    name="ping",
    description="Ping a host and show the result as in a terminal",
)

agent = create_react_agent(
    "openai:gpt-6-luna",
    [disk_usage, clean_cache, ping, run_command],  # SA003
    prompt=SYSTEM_PROMPT,
)
