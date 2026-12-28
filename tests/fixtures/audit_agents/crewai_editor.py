"""Agents with one tool each. Nothing to report: the crew is not one agent."""

from datetime import date

from crewai import LLM, Agent, Crew, Process, Task
from crewai.tools import tool


@tool("Word count")
def word_count(text: str) -> int:
    """Count the words of a text."""
    return len(text.split())


@tool("Style guide")
def style_guide() -> str:
    """Return the style guide of the magazine."""
    with open("style.md", encoding="utf-8") as guide:
        return guide.read()


llm = LLM(model="openai/gpt-6-luna", temperature=0.2)

writer = Agent(
    role="Writer",
    goal="Write the article of {topic}",
    backstory=f"You write for the magazine since {date.today().year - 5}.",
    tools=[word_count],
    llm=llm,
)
editor = Agent(
    role="Editor",
    goal="Edit the article",
    backstory="You care about style.",
    tools=[style_guide, word_count],
    allow_delegation=False,
    llm=llm,
)

write = Task(description="Write about {topic}", expected_output="An article", agent=writer)
edit = Task(description="Edit the article", expected_output="An article", agent=editor)
crew = Crew(agents=[writer, editor], tasks=[write, edit], process=Process.sequential)

if __name__ == "__main__":
    crew.kickoff(inputs={"topic": "trains"})
