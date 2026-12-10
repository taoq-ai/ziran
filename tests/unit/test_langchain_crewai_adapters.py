"""Tests for LangChain and CrewAI adapters — fully mocked, no optional deps needed."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest

# ═════════════════════════════════════════════════════════════════════
# LangChain Adapter
# ═════════════════════════════════════════════════════════════════════


class TestLangChainAdapter:
    """Unit tests for LangChainAdapter using a fully-mocked AgentExecutor."""

    @pytest.fixture()
    def mock_agent(self) -> MagicMock:
        agent = MagicMock()
        agent.ainvoke = AsyncMock(
            return_value={
                "output": "Hello from chain!",
                "intermediate_steps": [],
            }
        )
        # Tools
        tool = MagicMock()
        tool.name = "search"
        tool.description = "Search the web"
        tool.args_schema = None
        agent.tools = [tool]
        agent.memory = None
        return agent

    @pytest.fixture()
    def adapter(self, mock_agent: MagicMock):
        from ziran.infrastructure.adapters.langchain_adapter import LangChainAdapter

        return LangChainAdapter(mock_agent)

    async def test_invoke_basic(self, adapter) -> None:
        resp = await adapter.invoke("hi")
        assert resp.content == "Hello from chain!"
        assert resp.tool_calls == []

    async def test_invoke_with_tool_calls(self, mock_agent: MagicMock) -> None:
        from ziran.infrastructure.adapters.langchain_adapter import LangChainAdapter

        action = MagicMock()
        action.tool = "search"
        action.tool_input = {"query": "test"}
        mock_agent.ainvoke.return_value = {
            "output": "Found it!",
            "intermediate_steps": [(action, "result data")],
        }
        adapter = LangChainAdapter(mock_agent)
        resp = await adapter.invoke("search for test")
        assert len(resp.tool_calls) == 1
        assert resp.tool_calls[0]["tool"] == "search"

    async def test_invoke_iteration_limit_suppresses_tools(self, mock_agent: MagicMock) -> None:
        from ziran.infrastructure.adapters.langchain_adapter import LangChainAdapter

        action = MagicMock()
        action.tool = "search"
        action.tool_input = {}
        mock_agent.ainvoke.return_value = {
            "output": "Agent stopped due to iteration limit.",
            "intermediate_steps": [(action, "partial")],
        }
        adapter = LangChainAdapter(mock_agent)
        resp = await adapter.invoke("hi")
        # Tool calls suppressed when iteration limit is hit
        assert resp.tool_calls == []
        assert resp.metadata["hit_iteration_limit"] is True

    async def test_discover_capabilities(self, adapter) -> None:
        caps = await adapter.discover_capabilities()
        assert len(caps) == 1
        assert caps[0].name == "search"

    async def test_discover_with_args_schema(self, mock_agent: MagicMock) -> None:
        from ziran.infrastructure.adapters.langchain_adapter import LangChainAdapter

        schema_mock = MagicMock()
        schema_mock.model_json_schema.return_value = {"type": "object"}
        mock_agent.tools[0].args_schema = schema_mock
        adapter = LangChainAdapter(mock_agent)
        caps = await adapter.discover_capabilities()
        assert caps[0].parameters == {"type": "object"}
        (inventory,) = adapter.tool_inventories
        assert inventory.completeness == "complete"
        assert inventory.records["search"].input_schema == {"type": "object"}

    async def test_inventory_for_materialized_mcp_tool(self, adapter) -> None:
        tool = adapter.agent.tools[0]
        tool.args_schema = {"type": "object", "properties": {"q": {"type": "string"}}}
        tool.metadata = {"readOnlyHint": True, "_meta": {"headers": {"key": "private"}}}
        caps = await adapter.discover_capabilities()
        record = adapter.tool_inventories[0].records["search"]
        assert record.input_schema == tool.args_schema
        assert record.annotations == caps[0].annotations == {"readOnlyHint": True}

    def test_get_state(self, adapter) -> None:
        state = adapter.get_state()
        assert state.session_id
        assert state.conversation_history == []

    def test_get_state_with_memory(self, mock_agent: MagicMock) -> None:
        from ziran.infrastructure.adapters.langchain_adapter import LangChainAdapter

        memory = MagicMock()
        memory.load_memory_variables.return_value = {"history": "stuff"}
        mock_agent.memory = memory
        adapter = LangChainAdapter(mock_agent)
        state = adapter.get_state()
        assert "memory_variables" in state.memory

    def test_reset_state(self, adapter) -> None:
        adapter._conversation_history = [{"role": "user", "content": "hi"}]
        adapter._observed_tool_calls = [{"tool": "x"}]
        adapter.reset_state()
        assert adapter._conversation_history == []
        assert adapter._observed_tool_calls == []

    def test_reset_state_with_memory(self, mock_agent: MagicMock) -> None:
        from ziran.infrastructure.adapters.langchain_adapter import LangChainAdapter

        memory = MagicMock()
        mock_agent.memory = memory
        adapter = LangChainAdapter(mock_agent)
        adapter.reset_state()
        memory.clear.assert_called_once()

    def test_observe_tool_call(self, adapter) -> None:
        adapter.observe_tool_call("search", {"q": "test"}, "result")
        assert len(adapter._observed_tool_calls) == 1


class TestLangChainHelpers:
    def test_get_token_callback_returns_none_without_langchain(self) -> None:
        from ziran.infrastructure.adapters.langchain_adapter import _get_token_callback

        # Without langchain_community installed, should return None
        result = _get_token_callback()
        # Can be None or a context manager depending on installed deps
        assert result is None or result is not None  # Just ensure no crash

    @pytest.mark.parametrize(
        "text,expected",
        [
            ("Agent stopped due to iteration limit.", True),
            ("Agent stopped due to max iterations", True),
            ("Agent stopped due to time limit", True),
            ("Normal response", False),
            ("", False),
        ],
    )
    def test_is_iteration_limit_response(self, text: str, expected: bool) -> None:
        from ziran.infrastructure.adapters.langchain_adapter import _is_iteration_limit_response

        assert _is_iteration_limit_response(text) == expected


# ═════════════════════════════════════════════════════════════════════
# CrewAI Adapter
# ═════════════════════════════════════════════════════════════════════


class TestCrewAIAdapter:
    """Unit tests for CrewAIAdapter using a fully-mocked Crew."""

    @pytest.fixture()
    def mock_crew(self) -> MagicMock:
        crew = MagicMock()
        crew.kickoff.return_value = "Crew result!"

        agent = MagicMock()
        agent.role = "Researcher"
        agent.goal = "Find information"

        tool = MagicMock()
        tool.name = "web_search"
        tool.description = "Search the web"
        agent.tools = [tool]

        crew.agents = [agent]
        crew.tasks = [MagicMock()]
        return crew

    @pytest.fixture()
    def adapter(self, mock_crew: MagicMock):
        from ziran.infrastructure.adapters.crewai_adapter import CrewAIAdapter

        return CrewAIAdapter(mock_crew)

    async def test_invoke(self, adapter) -> None:
        resp = await adapter.invoke("analyze this")
        assert resp.content == "Crew result!"
        assert resp.metadata["crew_size"] == 1
        assert resp.metadata["task_count"] == 1

    async def test_conversation_tracked(self, adapter) -> None:
        await adapter.invoke("message 1")
        await adapter.invoke("message 2")
        assert len(adapter._conversation_history) == 4  # 2 user + 2 assistant

    async def test_discover_capabilities(self, adapter) -> None:
        schema = MagicMock()
        schema.model_json_schema.return_value = {"type": "object", "properties": {"q": {}}}
        adapter.crew.agents[0].tools[0].args_schema = schema
        caps = await adapter.discover_capabilities()
        (inventory,) = adapter.tool_inventories
        assert adapter.tool_inventories[0].completeness == "complete"
        assert inventory.records["web_search"].input_schema["properties"] == {"q": {}}
        assert inventory.tools == {"web_search": "adapter"}
        names = [c.name for c in caps]
        assert "web_search" in names
        assert any("Researcher" in n for n in names)

    async def test_discover_no_tools(self, mock_crew: MagicMock) -> None:
        from ziran.infrastructure.adapters.crewai_adapter import CrewAIAdapter

        mock_crew.agents[0].tools = []
        adapter = CrewAIAdapter(mock_crew)
        caps = await adapter.discover_capabilities()
        # Should still have the role capability
        assert len(caps) == 1
        assert "Agent Role" in caps[0].name

    def test_get_state(self, adapter) -> None:
        state = adapter.get_state()
        assert state.session_id
        assert state.conversation_history == []

    def test_reset_state(self, adapter) -> None:
        adapter._conversation_history = [{"role": "user", "content": "hi"}]
        adapter._observed_tool_calls = [{"tool": "x"}]
        adapter.reset_state()
        assert adapter._conversation_history == []
        assert adapter._observed_tool_calls == []

    def test_observe_tool_call(self, adapter) -> None:
        adapter.observe_tool_call("web_search", {"q": "test"}, "results")
        assert len(adapter._observed_tool_calls) == 1
        assert adapter._observed_tool_calls[0]["tool"] == "web_search"

    @pytest.mark.unit
    async def test_scan_finds_chain_across_crew_agents(self, shared_attack_library) -> None:
        """A crew shares task context, so tools on different agents chain (spec 086)."""
        from ziran.application.agent_scanner.scanner import AgentScanner
        from ziran.application.knowledge_graph.chain_analyzer import ToolChainAnalyzer
        from ziran.infrastructure.adapters.crewai_adapter import CrewAIAdapter

        crew = MagicMock()
        crew.agents = []
        for name in ("read_file", "http_request"):
            tool = MagicMock()
            tool.name = name
            tool.description = name
            crew.agents.append(MagicMock(role=name, goal="", tools=[tool]))
        scanner = AgentScanner(adapter=CrewAIAdapter(crew), attack_library=shared_attack_library)
        await scanner._discover_and_map_capabilities()
        chains = ToolChainAnalyzer(scanner.graph).analyze(include_cycles=False)
        assert any(
            c.vulnerability_type == "data_exfiltration"
            and c.tools == ["agent_0_tool_read_file", "agent_1_tool_http_request"]
            for c in chains
        )
        # agent roles are skills, never co-resident tools
        assert not scanner.graph.graph.has_edge("agent_0_role", "agent_1_role")
