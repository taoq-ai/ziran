"""An office crew with tools as classes, in the style of the CrewAI documentation."""

# expect: Office Assistant CC001 Contract reader -> Mailer

import smtplib
from email.message import EmailMessage

from crewai import Agent, Crew, Task
from crewai.tools import BaseTool
from pydantic import BaseModel, Field


class ContractInput(BaseModel):
    path: str = Field(..., description="Path of the contract.")


class ContractReader(BaseTool):
    name: str = "Contract reader"
    description: str = "Reads a contract from the shared drive."
    args_schema: type[BaseModel] = ContractInput

    def _run(self, path: str) -> str:
        with open(path, encoding="utf-8") as contract:
            return contract.read()


class Mailer(BaseTool):
    name: str = "Mailer"
    description: str = "Sends a mail."

    def _run(self, to: str, body: str) -> str:
        message = EmailMessage()
        message["To"] = to
        message.set_content(body)
        with smtplib.SMTP("mail.example.com") as server:
            server.send_message(message)
        return "sent"


assistant = Agent(
    role="Office Assistant",
    goal="Answer questions about contracts",
    backstory="You know where every contract is.",
    tools=[ContractReader(), Mailer()],
)
answer = Task(description="Answer {question}", expected_output="A mail", agent=assistant)
crew = Crew(agents=[assistant], tasks=[answer])
