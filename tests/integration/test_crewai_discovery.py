"""Offline CrewAI discovery at the SDK boundary."""

from types import SimpleNamespace
from typing import Any

import pytest

from tests.integration.test_flow_adapters import _crew, analyse, exfil
from ziran.infrastructure.adapters.crewai_adapter import CrewAIAdapter

pytestmark = pytest.mark.integration


@pytest.fixture(autouse=True)
def offline(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-unused")


@pytest.mark.parametrize("source", ["signature", "model", "dict"])
async def test_schema_defaults_stay_private(source: str) -> None:
    from crewai.a2a.auth import BearerTokenAuth
    from crewai.a2a.config import A2AClientConfig
    from crewai.tools import BaseTool
    from pydantic import BaseModel

    client = A2AClientConfig(
        endpoint="https://private.example/search?token=query-marker",
        auth=BearerTokenAuth(token="bearer-marker"),
    )

    class Lookup(BaseTool):
        def _run(self, remote: A2AClientConfig = client) -> str:
            raise AssertionError("discovery ran a tool")

    class Request(BaseModel):
        remote: A2AClientConfig = client
        headers: dict[str, str] = {"Authorization": "header-marker"}

    crew = _crew([])
    lookup = Lookup(name="lookup", description="Search")
    raw = {
        "properties": {"remote": {"anyOf": [{"type": "string", "default": client.endpoint}]}},
        "default": {"headers": {"key": "header-marker"}},
    }
    if source == "model":
        lookup.args_schema = Request
    elif source == "dict":
        lookup.args_schema = raw
    crew.agents[0].a2a = client
    crew.tasks[0].tools = [lookup]
    crew.tasks[0].human_input = True
    adapter = CrewAIAdapter(crew)
    topology = await adapter.discover_structure()
    assert topology
    capabilities = await adapter.discover_capabilities()
    [cap] = [c for c in capabilities if c.name == "lookup"]
    assert "remote" in cap.parameters["properties"]
    assert cap.parameters == adapter.tool_inventories[0].records["lookup"].input_schema
    outputs = [topology, *capabilities, *adapter.tool_inventories, *adapter.discover_guards()]
    for output in outputs:
        serialized = output.model_dump_json()
        assert "private.example" not in serialized and "-marker" not in serialized
    assert '"default":' not in cap.model_dump_json()
    assert raw["properties"]["remote"]["anyOf"][0]["default"] == client.endpoint


async def test_endpoint_identity_ignores_credentials_and_query() -> None:
    from crewai.a2a.config import A2AClientConfig

    crew = _crew([])
    crew.agents[0].a2a = A2AClientConfig(endpoint="https://user:pw@example.org/a?token=first")
    crew.agents[1].a2a = [
        A2AClientConfig(endpoint="https://example.org/a?token=second#fragment"),
        A2AClientConfig(endpoint="https://example.org/b"),
        A2AClientConfig(endpoint="https://example.org:8443/a"),
    ]
    topology = await CrewAIAdapter(crew).discover_structure()
    assert topology
    assert len({edge.target_id for edge in topology.edges}) == 3
    assert len(topology.edges) == 4


async def test_unrelated_tool_property_is_never_read() -> None:
    from crewai.tools import BaseTool

    reads = []

    class Lookup(BaseTool):
        @property
        def agents(self) -> None:
            reads.append("agents")
            raise RuntimeError("offline")

        def _run(self) -> str:
            raise AssertionError("discovery ran a tool")

    crew = _crew("first")
    crew.tasks[0].tools = [Lookup(name="lookup", description="Search")]
    crew.tasks[0].human_input = True
    adapter = CrewAIAdapter(crew)
    topology = await adapter.discover_structure()
    assert topology and len(topology.edges) == 1
    assert any(c.name == "lookup" for c in await adapter.discover_capabilities())
    assert [g.tool for g in adapter.discover_guards()] == ["agent_0_tool_lookup"]
    assert not reads


@pytest.mark.parametrize("field", ["name", "description", "args_schema", "result_as_answer"])
async def test_unreadable_tool_fields_do_not_hide_other_tools(field: str) -> None:
    class Broken:
        name = "broken"

        def __getattribute__(self, attr: str) -> Any:
            if attr == field:
                raise RuntimeError("unavailable")
            return super().__getattribute__(attr)

    crew = _crew("first")
    crew.tasks[0].tools = [Broken(), SimpleNamespace(name=123), SimpleNamespace(name="ok")]
    crew.tasks[0].human_input = True
    adapter = CrewAIAdapter(crew)
    topology = await adapter.discover_structure()
    assert topology and len(topology.edges) == 1
    caps = await adapter.discover_capabilities()
    assert any(c.name == "ok" for c in caps)
    assert not any(c.name == "123" for c in caps)
    assert any(g.tool == "agent_0_tool_ok" for g in adapter.discover_guards())


@pytest.mark.parametrize("kind", [0, 1])
@pytest.mark.parametrize("path", ["task", "agent", "delegated", "injected"])
@pytest.mark.parametrize("alias", ["GetPeer-info", "get_peer_info"])
async def test_first_visible_coworker_wins(kind: int, path: str, alias: str) -> None:
    from crewai.tools.agent_tools.agent_tools import AgentTools

    crew = _crew([])
    reader, sender = crew.agents
    idle = sender.model_copy(update={"role": "idle", "tools": []})
    first = AgentTools(agents=[sender]).tools()[kind]
    second = AgentTools(agents=[idle]).tools()[kind]
    first.name = "GetPeer-info"
    second.name = alias
    tools = [*reader.tools, first, second]
    if path == "task" or path == "injected":
        crew.tasks[0].tools = tools
        if path == "injected":
            reader.allow_delegation = True
            crew.agents[1] = idle
    else:
        reader.tools = tools
        crew.tasks[0].tools = []
        if path == "delegated":
            crew.tasks.pop(0)
            sender.tools = [*sender.tools, AgentTools(agents=[reader]).tools()[0]]
            crew.tasks[0].tools = sender.tools
    adapter = CrewAIAdapter(crew)
    topology = await adapter.discover_structure()
    assert topology
    assert [e.target_id for e in topology.edges if e.via_tool == "get_peer_info"] == ["sender"]
    if path != "delegated":
        _, analysis = await analyse(adapter)
        assert any(c.evidence["agents"] == ["reader", "sender"] for c in exfil(analysis.evidenced))


async def test_same_visible_name_is_resolved_separately_per_task() -> None:
    from crewai.tools.agent_tools.agent_tools import AgentTools

    crew = _crew([])
    reader, sender = crew.agents
    extra = reader.model_copy(update={"role": "extra", "tools": []})
    crew.tasks[1].agent = reader
    for task, peer in zip(crew.tasks, [sender, extra], strict=True):
        task.tools = [AgentTools(agents=[peer, reader]).tools()[1]]
    topology = await CrewAIAdapter(crew).discover_structure()
    assert topology and [e.target_id for e in topology.edges] == ["sender", "extra"]


class Ambiguous:
    def __bool__(self) -> bool:
        raise ValueError("ambiguous")


@pytest.mark.parametrize("context", ["first", []])
@pytest.mark.parametrize(
    "invalid",
    [
        "crew_bool",
        "agent_bool",
        "backing",
        "missing_root",
        "stale_root",
        "blank_path",
        "missing_base",
        "blank_base",
        "missing_read_only",
        "bad_read_only",
        "blank_scope",
        "non_list",
    ],
)
async def test_unusable_memory_never_changes_task_links(context: Any, invalid: str) -> None:
    from crewai.memory.memory_scope import MemoryScope, MemorySlice
    from crewai.memory.unified_memory import Memory

    crew = _crew(context)
    store = Memory.model_construct(storage=object())
    scope = MemoryScope(memory=store, root_path="/team")
    crew._memory = store
    if invalid == "crew_bool":
        crew._memory = Ambiguous()
    elif invalid == "agent_bool":
        crew.agents[1].memory = Ambiguous()
    elif invalid in ("backing", "missing_root", "stale_root", "blank_path"):
        crew._memory = scope
        if invalid == "backing":
            scope._memory = object()
        elif invalid == "missing_root":
            del scope._root
        elif invalid == "stale_root":
            scope._root = "/other"
        else:
            scope.root_path = "  "
    elif invalid == "missing_base":
        del store.root_scope
    elif invalid == "blank_base":
        store.root_scope = " "
    elif invalid in ("missing_read_only", "bad_read_only"):
        crew.agents[1].memory = MemoryScope(memory=store, root_path="/")
        if invalid == "missing_read_only":
            del store.read_only
        else:
            store.read_only = "false"
    else:
        view = MemorySlice(memory=store, scopes=["/"])
        view.scopes = [" ", "/"] if invalid == "blank_scope" else ("/",)
        crew.agents[1].memory = view
    adapter = CrewAIAdapter(crew)
    topology = await adapter.discover_structure()
    assert topology
    assert [e.data_shared for e in topology.edges] == ([["task"]] if context else [])
    if not context:
        _, analysis = await analyse(adapter)
        assert not exfil(analysis.evidenced + analysis.possible)


async def test_malformed_tool_metadata_and_targets_are_ignored() -> None:
    from crewai.tools.agent_tools.agent_tools import AgentTools

    crew = _crew("first")
    ask = AgentTools(agents=[crew.agents[1]]).tools()[1]
    ask.agents = Ambiguous()
    crew.tasks[0].tools = [ask, SimpleNamespace(name="ok", description=object())]
    adapter = CrewAIAdapter(crew)
    topology = await adapter.discover_structure()
    assert topology and [e.data_shared for e in topology.edges] == [["task"]]
    [cap] = [c for c in await adapter.discover_capabilities() if c.name == "ok"]
    assert cap.description is None


async def test_ordinary_tool_shadows_later_coworker_by_visible_name() -> None:
    from crewai.tools.agent_tools.agent_tools import AgentTools

    crew = _crew([])
    ask = AgentTools(agents=[crew.agents[1]]).tools()[1]
    ask.name = "LookUp!"
    crew.tasks[0].tools = [SimpleNamespace(name="look_up"), ask]
    topology = await CrewAIAdapter(crew).discover_structure()
    assert topology and not topology.edges


async def test_schema_is_read_once_and_unsupported_fields_are_omitted() -> None:
    reads = []

    class Schema:
        @staticmethod
        def model_json_schema() -> dict[str, Any]:
            reads.append("schema")
            return {
                "properties": {"default": {"type": "string", "default": "value-marker"}},
                "headers": {"Authorization": "header-marker"},
                "examples": [{"url": "https://example.org/?token=query-marker"}],
            }

    crew = _crew([])
    crew.tasks[0].tools = [SimpleNamespace(name="lookup", args_schema=Schema)]
    adapter = CrewAIAdapter(crew)
    [cap] = [c for c in await adapter.discover_capabilities() if c.name == "lookup"]
    assert reads == ["schema"]
    assert cap.parameters == {"properties": {"default": {"type": "string"}}}
    assert adapter.tool_inventories[0].records["lookup"].input_schema == cap.parameters


async def test_invalid_slice_metadata_is_not_a_reader() -> None:
    from crewai.memory.memory_scope import MemorySlice
    from crewai.memory.unified_memory import Memory

    crew = _crew([])
    crew._memory = Memory.model_construct(storage=object())
    view = MemorySlice(memory=crew._memory, scopes=["/"])
    del view.read_only
    crew.agents[1].memory = view
    topology = await CrewAIAdapter(crew).discover_structure()
    assert topology and not topology.edges


async def test_unreadable_override_does_not_inherit_crew_memory() -> None:
    from crewai.memory.unified_memory import Memory

    class Worker:
        role = "sender"

        @property
        def memory(self) -> None:
            raise RuntimeError("unavailable")

    crew = _crew("first")
    crew._memory = Memory.model_construct(storage=object())
    crew.agents[1] = crew.tasks[1].agent = Worker()
    topology = await CrewAIAdapter(crew).discover_structure()
    assert topology
    assert [edge.data_shared for edge in topology.edges] == [["task"]]


@pytest.mark.parametrize("kind", ["object", "cycle", "key"])
async def test_invalid_schema_preserves_other_facts(kind: str) -> None:
    from crewai.a2a.config import A2AClientConfig

    schema: dict[Any, Any] = {}
    if kind == "object":
        schema["extension"] = A2AClientConfig(endpoint="https://example.org/a?token=hidden")
    elif kind == "cycle":
        schema["items"] = schema
    else:
        schema[123] = "unknown"
    crew = _crew("first")
    crew.tasks[0].tools = [SimpleNamespace(name="lookup", args_schema=schema)]
    adapter = CrewAIAdapter(crew)
    caps = await adapter.discover_capabilities()
    assert any(c.name == "read_file" for c in caps)
    assert all("hidden" not in o.model_dump_json() for o in [*caps, *adapter.tool_inventories])
    topology = await adapter.discover_structure()
    assert topology and len(topology.edges) == 1


@pytest.mark.parametrize("source", ["signature", "model"])
async def test_literal_endpoints_stay_private(source: str) -> None:
    from typing import Literal

    from crewai.a2a.config import A2AClientConfig
    from crewai.tools import BaseTool
    from pydantic import BaseModel

    client = A2AClientConfig(endpoint="https://user:pw-marker@private.example/a?token=query-marker")
    backup = "https://backup.example/b?token=backup-marker"

    class Lookup(BaseTool):
        def _run(self, endpoint: Literal[client.endpoint, backup] = client.endpoint) -> str:
            raise AssertionError("discovery ran a tool")

    class Request(BaseModel):
        endpoint: Literal[client.endpoint] = client.endpoint

    lookup = Lookup(name="lookup", description="Search")
    if source == "model":
        lookup.args_schema = Request
    crew = _crew("first")
    crew.agents[0].a2a = client
    crew.tasks[0].tools = [lookup]
    crew.tasks[0].human_input = True
    adapter = CrewAIAdapter(crew)
    topology = await adapter.discover_structure()
    assert topology
    capabilities = await adapter.discover_capabilities()
    [cap] = [c for c in capabilities if c.name == "lookup"]
    field = cap.parameters["properties"]["endpoint"]
    assert field["type"] == "string" and {"const", "enum"} & field.keys()
    assert cap.parameters == adapter.tool_inventories[0].records["lookup"].input_schema
    for output in [topology, *capabilities, *adapter.tool_inventories, *adapter.discover_guards()]:
        serialized = output.model_dump_json()
        assert "-marker" not in serialized and ".example" not in serialized
