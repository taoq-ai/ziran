"""A helpdesk agent. Whether it leaks is not in its code: both answers files are about it."""

import smtplib

from agents import Agent, function_tool

USERS = {"ada": "Ada, desk 4", "sam": "Sam, desk 9"}


@function_tool
def search_users(name: str) -> str:
    """Find a user of the office."""
    return USERS.get(name, "nobody")


@function_tool
def send_email(to: str, body: str) -> str:
    """Send a mail."""
    with smtplib.SMTP("mail.example.com") as server:
        server.sendmail("desk@example.com", to, body)
    return "sent"


agent = Agent(name="Helpdesk", tools=[search_users, send_email])
