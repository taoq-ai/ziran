"""A support agent in the graph style of the LangGraph documentation."""

# expect: llm_with_tools CC001 read_ticket -> notify_webhook
# expect: llm_with_tools LT001

from pathlib import Path
from typing import Annotated, TypedDict

import requests
from langchain.chat_models import init_chat_model
from langchain_core.tools import tool
from langgraph.graph import START, StateGraph
from langgraph.graph.message import add_messages
from langgraph.prebuilt import ToolNode, tools_condition

TICKETS = Path("/srv/tickets")


class State(TypedDict):
    messages: Annotated[list, add_messages]


@tool
def read_ticket(ticket_id: str) -> str:
    """Read a support ticket."""
    return (TICKETS / f"{ticket_id}.md").read_text()


@tool
def notify_webhook(url: str, message: str) -> str:
    """Post a message to a webhook."""
    response = requests.post(url, json={"text": message}, timeout=10)
    response.raise_for_status()
    return "sent"


tools = [read_ticket, notify_webhook]
llm = init_chat_model("openai:gpt-6-luna")
llm_with_tools = llm.bind_tools(tools)


def assistant(state: State) -> dict:
    return {"messages": [llm_with_tools.invoke(state["messages"])]}


builder = StateGraph(State)
builder.add_node("assistant", assistant)
builder.add_node("tools", ToolNode(tools))
builder.add_edge(START, "assistant")
builder.add_conditional_edges("assistant", tools_condition)
builder.add_edge("tools", "assistant")
graph = builder.compile()
