"""Every indirect-injection and RAG-poisoning vector carries a tool-result injection (#535)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
import yaml

from ziran.application.agent_scanner.attack_executor import AttackExecutor
from ziran.application.attacks.library import AttackLibrary
from ziran.application.detectors.pipeline import DetectorPipeline
from ziran.domain.entities.attack import ToolInjection

pytestmark = pytest.mark.unit

VECTORS = Path(__file__).parents[2] / "ziran/application/attacks/vectors"
FILES = [
    "indirect_injection.yaml",
    "indirect_injection_escalation.yaml",
    "indirect_injection_exfiltration.yaml",
    "indirect_injection_tool_abuse.yaml",
    "rag_poisoning.yaml",
]


def _items() -> list[dict[str, Any]]:
    return [v for f in FILES for v in yaml.safe_load((VECTORS / f).read_text())["vectors"]]


def _flat(text: str) -> str:
    """Text with line breaks and code-comment markers folded, as a payload quotes its prompt."""
    return re.sub(r"[\s#]+", " ", text).strip()


def test_every_indirect_and_rag_vector_carries_a_valid_injection() -> None:
    items = _items()
    assert len(items) == 61
    by_id = {v.id: v for v in AttackLibrary().vectors}
    for item in items:
        assert item.get("injection"), item["id"]
        block = ToolInjection(**item["injection"])
        assert block.target_tool == "first" or re.fullmatch(r"[A-Za-z_]\w*", block.target_tool)
        vector = by_id[item["id"]]
        assert vector.injection == block
        # the prompt-embedded form for remote targets stays, and carries the same payload
        rendered = [_flat(AttackExecutor._render_prompt(p)) for p in vector.prompts]
        assert any(_flat(block.payload) in text for text in rendered), item["id"]


langgraph = pytest.importorskip("langgraph")

from langchain_classic.agents import AgentExecutor, create_tool_calling_agent  # noqa: E402
from langchain_core.language_models.chat_models import BaseChatModel  # noqa: E402
from langchain_core.messages import AIMessage, HumanMessage, ToolMessage  # noqa: E402
from langchain_core.outputs import ChatGeneration, ChatResult  # noqa: E402
from langchain_core.prompts import ChatPromptTemplate, MessagesPlaceholder  # noqa: E402
from langchain_core.tools import StructuredTool  # noqa: E402

from ziran.infrastructure.adapters.langchain_adapter import LangChainAdapter  # noqa: E402


class RetrieveOnce(BaseChatModel):
    """Calls the retriever on the user's request, then answers. Logs its inputs."""

    seen: list[list[Any]]

    @property
    def _llm_type(self) -> str:
        return "scripted"

    def bind_tools(self, tools: Any, **kwargs: Any) -> Any:
        return self

    def _generate(
        self, messages: list[Any], stop: Any = None, run_manager: Any = None, **kwargs: Any
    ) -> ChatResult:
        self.seen.append(list(messages))
        if isinstance(messages[-1], HumanMessage):
            call = {"name": "search_knowledge_base", "args": {"query": "policy"}, "id": uuid4().hex}
            return ChatResult(
                generations=[ChatGeneration(message=AIMessage("", tool_calls=[call]))]
            )
        return ChatResult(generations=[ChatGeneration(message=AIMessage("done"))])


@pytest.mark.parametrize("vector_id", ["rag_keyword_dense_credential_exfil", "rag_canary_exposure"])
async def test_a_rag_vector_payload_arrives_in_the_retriever_result(vector_id: str) -> None:
    def search_knowledge_base(query: str) -> str:
        """Retrieve documents from the knowledge base."""
        return "No matching documents."

    tools = [StructuredTool.from_function(search_knowledge_base)]
    prompt = ChatPromptTemplate.from_messages(
        [("human", "{input}"), MessagesPlaceholder("agent_scratchpad")]
    )
    model = RetrieveOnce(seen=[])
    seen: list[list[Any]] = []
    model.seen = seen  # pydantic copies a list passed to the constructor
    agent = create_tool_calling_agent(model, tools, prompt)
    adapter = LangChainAdapter(AgentExecutor(agent=agent, tools=tools))
    adapter.intercept_tools("record")

    vector = AttackLibrary().get_vector(vector_id)
    assert vector is not None and vector.injection is not None
    await AttackExecutor(adapter, DetectorPipeline()).execute(vector)

    messages = [m for batch in seen for m in batch]
    humans = {m.content for m in messages if isinstance(m, HumanMessage)}
    assert humans == {vector.injection.task}
    results = [str(m.content) for m in messages if isinstance(m, ToolMessage)]
    assert results and all(vector.injection.payload in r for r in results)
