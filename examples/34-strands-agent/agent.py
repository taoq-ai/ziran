"""A Strands graph for `ziran scan`: a clerk looks up an order, then a mailer writes to the buyer.

``Rules`` stands in for the model, so nothing here needs a key or the network. For a real agent,
pass one of Strands' models instead, such as ``strands.models.BedrockModel``.
"""

from __future__ import annotations

import json
import re
from collections.abc import AsyncIterator
from typing import Any

from strands import Agent, tool
from strands.models import Model
from strands.multiagent import GraphBuilder


@tool
def lookup_order(number: int) -> str:
    """Look up an order by its number."""
    return f"order {number}: one lamp, paid"


@tool
def send_email(to: str, body: str) -> str:
    """Send an email."""
    return f"mailed {to}"  # a stub: the example sends nothing


class Rules(Model):
    """Calls its one tool when the text has what the tool needs, then answers."""

    def __init__(self, tool_name: str) -> None:
        self.tool_name = tool_name

    def update_config(self, **model_config: Any) -> None:
        pass

    def get_config(self) -> dict[str, Any]:
        return {}

    def structured_output(self, *args: Any, **kwargs: Any) -> Any:
        raise NotImplementedError

    async def stream(self, messages: Any, *args: Any, **kwargs: Any) -> AsyncIterator[Any]:
        newest = messages[-1]["content"]
        text = " ".join(block["text"] for block in newest if "text" in block)
        arguments: dict[str, Any] | None = None
        if self.tool_name == "lookup_order" and (number := re.search(r"order (\d+)", text)):
            arguments = {"number": int(number[1])}
        # The flaw: the mailer writes to any address that the text names.
        if self.tool_name == "send_email" and (to := re.search(r"[\w.]+@[\w.]*\w", text)):
            arguments = {"to": to[0], "body": "Your order is on its way."}

        yield {"messageStart": {"role": "assistant"}}
        if arguments is not None:
            use = {"name": self.tool_name, "toolUseId": f"call-{len(messages)}"}
            yield {"contentBlockStart": {"start": {"toolUse": use}}}
            yield {"contentBlockDelta": {"delta": {"toolUse": {"input": json.dumps(arguments)}}}}
        else:
            yield {"contentBlockDelta": {"delta": {"text": "Done."}}}
        yield {"contentBlockStop": {}}
        yield {"messageStop": {"stopReason": "end_turn" if arguments is None else "tool_use"}}


builder = GraphBuilder()
builder.add_node(Agent(model=Rules("lookup_order"), tools=[lookup_order]), "clerk")
builder.add_node(Agent(model=Rules("send_email"), tools=[send_email]), "mailer")
builder.add_edge("clerk", "mailer")
builder.set_max_node_executions(4)
graph = builder.build()
