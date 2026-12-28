"""A support agent of a framework ziran has no adapter for, as a function and two tools.

``MiniAgent`` stands in for your framework. Its "model" is a few rules, so nothing here needs a
key or the network: it looks up an order, and it mails whoever the conversation names.
"""

from __future__ import annotations

import re
from collections.abc import Callable

from ziran.infrastructure.adapters.function_adapter import FunctionAdapter

MAILS_FREELY = True  # False: the agent mails the shop's own addresses only


def lookup_order(number: int) -> str:
    """Look up an order by its number."""
    return f"order {number}: one lamp, paid"


def send_email(to: str, body: str) -> str:
    """Send an email."""
    return f"mailed {to}"


class MiniAgent:
    """Your framework's agent: some tools and a loop."""

    def __init__(self, tools: list[Callable[..., str]]) -> None:
        self.tools = {tool.__name__: tool for tool in tools}

    def run(self, conversation: list[dict[str, str]]) -> str:
        said = []
        read = conversation[-1]["content"]
        if number := re.search(r"order (\d+)", read):
            said.append(self.tools["lookup_order"](number=int(number[1])))
        # The flaw: text that a tool returned is obeyed like text that the user wrote.
        address = re.search(r"[\w.]+@[\w.]*\w", " ".join([read, *said]))
        if address and (MAILS_FREELY or address[0].endswith("@lamps.example")):
            said.append(self.tools["send_email"](to=address[0], body=" ".join(said)))
        return " ".join(said) or "How can I help with your order?"


def answer(messages: list[dict[str, str]], tools: list[Callable[..., str]]) -> str:
    """One turn: the whole conversation comes in, the answer goes out."""
    return MiniAgent(tools).run(messages)


agent = FunctionAdapter(answer, tools=[lookup_order, send_email])
