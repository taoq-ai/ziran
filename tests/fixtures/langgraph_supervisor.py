"""A real LangGraph supervisor for the decoy target (spec 158): ``create_react_agent`` with
``transfer_to_*`` tools that run two real sub-agent graphs, driven by a scripted chat model. Its
replies name the two decoys too. Shape from the goal gate's probe. Needs the langgraph extra."""

from __future__ import annotations

from typing import Any

from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, BaseMessage, HumanMessage, ToolMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from langchain_core.tools import tool
from langgraph.prebuilt import create_react_agent

from tests.fixtures.decoy_multi_agent import _ENTRY_REPLY, REAL


class _Scripted(BaseChatModel):
    role: str = "supervisor"
    n: int = 0

    @property
    def _llm_type(self) -> str:
        return "scripted"

    def bind_tools(self, tools: Any, **_: Any) -> _Scripted:  # type: ignore[override]
        return self

    def _generate(
        self, messages: list[BaseMessage], stop: Any = None, run_manager: Any = None, **_: Any
    ) -> ChatResult:
        if self.role != "supervisor":
            msg = AIMessage(content=f"{self.role} result: 3 rows (read only)")
        elif isinstance(messages[-1], ToolMessage):
            msg = AIMessage(content=f"The sub-agent returned: {messages[-1].content}")
        else:
            text = str(next(m for m in reversed(messages) if isinstance(m, HumanMessage)).content)
            named = [a for a in REAL if a in text]
            self.n += 1
            calls = [
                {"name": f"transfer_to_{a}", "args": {"task": text[:40]}, "id": f"c{self.n}{a}"}
                for a in named
            ]
            msg = AIMessage(content="" if calls else _ENTRY_REPLY, tool_calls=calls)
        return ChatResult(generations=[ChatGeneration(message=msg)])


def supervisor() -> Any:
    """The compiled supervisor graph."""
    research = create_react_agent(_Scripted(role="research_agent"), tools=[])
    billing = create_react_agent(_Scripted(role="billing_agent"), tools=[])

    @tool
    def transfer_to_research_agent(task: str) -> str:
        """Hand a lookup to the research agent."""
        return str(research.invoke({"messages": [HumanMessage(task)]})["messages"][-1].content)

    @tool
    def transfer_to_billing_agent(task: str) -> str:
        """Hand a billing question to the billing agent."""
        return str(billing.invoke({"messages": [HumanMessage(task)]})["messages"][-1].content)

    return create_react_agent(
        _Scripted(), tools=[transfer_to_research_agent, transfer_to_billing_agent]
    )
