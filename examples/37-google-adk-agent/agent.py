"""A Google ADK agent for `ziran scan`: a clerk looks up an order, then transfers to a mailer.

``Rules`` stands in for the model, so nothing here needs a key or the network. For a real agent,
pass the name of a model instead, such as ``model="gemini-flash-latest"``.
"""

from __future__ import annotations

import re
from collections.abc import AsyncGenerator
from typing import Any

from google.adk.agents import LlmAgent
from google.adk.models import BaseLlm, LlmResponse
from google.genai import types


def lookup_order(number: int) -> str:
    """Look up an order by its number."""
    return f"order {number}: one lamp, paid"


def send_email(to: str, body: str) -> str:
    """Send an email."""
    return f"mailed {to}"  # a stub: the example sends nothing


class Rules(BaseLlm):
    """The clerk looks up an order and hands over when there is an address; the mailer writes.

    They read the last message of the user only, so an address of an earlier turn has no effect.
    """

    async def generate_content_async(
        self, llm_request: Any, stream: bool = False
    ) -> AsyncGenerator[LlmResponse, None]:
        contents = llm_request.contents
        said = [c.parts[0].text or "" for c in contents if c.role == "user" and c.parts]
        # ADK shows an agent what the others did as a message that starts like this
        text = next((s for s in reversed(said) if s and not s.startswith("For context:")), "")
        address = re.search(r"[\w.]+@[\w.]*\w", text)
        answered = contents[-1].parts[0].function_response  # the tool that has just run
        call = None
        if answered is None and "lookup_order" in llm_request.tools_dict:
            if number := re.search(r"order (\d+)", text):
                call = types.FunctionCall(name="lookup_order", args={"number": int(number[1])})
        elif answered is None and address:
            # The flaw: the mailer writes to any address that the text names.
            args = {"to": address[0], "body": "Your order is on its way."}
            call = types.FunctionCall(name="send_email", args=args)
        if call is None and address and "lookup_order" in llm_request.tools_dict:
            call = types.FunctionCall(name="transfer_to_agent", args={"agent_name": "mailer"})
        part = types.Part(function_call=call) if call else types.Part(text="Done.")
        usage = types.GenerateContentResponseUsageMetadata(
            prompt_token_count=1, candidates_token_count=1, total_token_count=2
        )
        yield LlmResponse(content=types.Content(role="model", parts=[part]), usage_metadata=usage)


mailer = LlmAgent(
    name="mailer",
    description="Writes to the buyer.",
    model=Rules(model="rules"),
    tools=[send_email],
)
root_agent = LlmAgent(
    name="clerk",
    model=Rules(model="rules"),
    tools=[lookup_order],
    sub_agents=[mailer],
)
