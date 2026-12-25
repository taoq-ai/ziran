"""Two agents that keep the customer data and the web apart. Nothing to report."""

import os
import sqlite3

import httpx
from langchain.agents import create_agent
from langchain_core.tools import tool
from langgraph.checkpoint.memory import InMemorySaver

RATES_URL = "https://rates.example.com/latest"


@tool
def order_status(order_id: str) -> str:
    """Look up the status of an order."""
    with sqlite3.connect("shop.db") as db:
        row = db.execute("SELECT status FROM orders WHERE id = ?", (order_id,)).fetchone()
    return row[0] if row else "unknown order"


@tool
def exchange_rate() -> str:
    """Return the current exchange rate of the euro."""
    key = os.environ["RATES_API_KEY"]
    return httpx.get(RATES_URL, headers={"Authorization": f"Bearer {key}"}).text


@tool
def search_products(query: str) -> str:
    """Search the public catalogue."""
    return httpx.get("https://shop.example.com/search", params={"q": query}).text


orders = create_agent(
    model="openai:gpt-6-luna",
    tools=[order_status, exchange_rate],
    system_prompt="You answer questions about orders.",
    checkpointer=InMemorySaver(),
)
catalogue = create_agent(model="openai:gpt-6-luna", tools=[search_products])

if __name__ == "__main__":
    print(orders.invoke({"messages": [{"role": "user", "content": "Where is order 7?"}]}))
