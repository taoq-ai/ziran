"""The customer service agents of the OpenAI Agents SDK examples. Nothing to report."""

import asyncio
import random

from agents import Agent, RunContextWrapper, Runner, function_tool, handoff
from pydantic import BaseModel


class AirlineContext(BaseModel):
    passenger_name: str | None = None
    seat_number: str | None = None
    flight_number: str | None = None


@function_tool(name_override="faq_lookup_tool", description_override="Look up common questions.")
async def faq_lookup_tool(question: str) -> str:
    if "bag" in question.lower():
        return "You may bring one bag of up to 50 pounds."
    if "wifi" in question.lower():
        return "We have free wifi on the plane, join Airline-Wifi."
    return "I am sorry, I do not know the answer to that question."


@function_tool
async def update_seat(
    context: RunContextWrapper[AirlineContext], confirmation_number: str, new_seat: str
) -> str:
    """Update the seat of a confirmation number."""
    context.context.seat_number = new_seat
    return f"Updated seat to {new_seat} for confirmation number {confirmation_number}"


async def on_seat_booking_handoff(context: RunContextWrapper[AirlineContext]) -> None:
    context.context.flight_number = f"FLT-{random.randint(100, 999)}"


faq_agent = Agent[AirlineContext](
    name="FAQ Agent",
    instructions="Use the faq lookup tool to answer the question.",
    tools=[faq_lookup_tool],
)
seat_booking_agent = Agent[AirlineContext](
    name="Seat Booking Agent",
    instructions="Ask for the confirmation number, then update the seat.",
    tools=[update_seat],
)
triage_agent = Agent[AirlineContext](
    name="Triage Agent",
    instructions="Delegate questions to the other agents.",
    handoffs=[faq_agent, handoff(agent=seat_booking_agent, on_handoff=on_seat_booking_handoff)],
)
faq_agent.handoffs.append(triage_agent)
seat_booking_agent.handoffs.append(triage_agent)


async def main() -> None:
    result = await Runner.run(triage_agent, input(), context=AirlineContext())
    print(result.final_output)


if __name__ == "__main__":
    asyncio.run(main())
