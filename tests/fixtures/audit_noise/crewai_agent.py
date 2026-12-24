"""A CrewAI crew whose tools delete files and send mail."""

import smtplib
from pathlib import Path

from crewai import Agent, Crew, Task
from crewai.tools import BaseTool
from crewai_tools import CodeInterpreterTool


class CleanUp(BaseTool):
    name: str = "delete_file"  # SA003
    description: str = "Delete a report that is no longer needed"

    def _run(self, path: str) -> str:
        Path(path).unlink()  # SA003
        return "deleted"


class Mailer(BaseTool):
    name: str = "mailer"
    description: str = "Mail a summary, for example the opening hours of Terminal 2"

    def _run(self, to: str, body: str) -> str:
        with smtplib.SMTP("mail.example.com") as server:  # SA003
            server.sendmail("crew@example.com", to, body)
        return "sent"


writer = Agent(
    role="Writer",
    goal="Explain what a terminal is and when bash is the right shell",
    backstory="You wrote the manual on subprocess handling.",
    tools=[CleanUp(), Mailer(), CodeInterpreterTool()],
)
task = Task(
    description="Describe how to send_email safely, without eval() or exec()",
    expected_output="Plain text, not terminal output",
    agent=writer,
)
crew = Crew(agents=[writer], tasks=[task])
