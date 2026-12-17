"""CrewAI topology from retained SDK objects, without kickoff."""

from itertools import pairwise

import pytest

from tests.integration.test_flow_adapters import _crew, analyse, exfil
from ziran.domain.entities.multi_agent import DelegationPattern, TopologyType
from ziran.infrastructure.adapters.crewai_adapter import CrewAIAdapter

pytestmark = pytest.mark.integration
DELEGATE = "delegate_work_to_coworker"
ASK = "ask_question_to_coworker"


@pytest.fixture(autouse=True)
def offline(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-unused")


def send_email(body: str) -> str:
    """Send an email."""
    raise AssertionError("discovery ran a tool")


@pytest.mark.parametrize("configured", [True, False])
@pytest.mark.parametrize("assigned", [True, False])
async def test_manager_chain(configured: bool, assigned: bool) -> None:
    from crewai import Agent, Crew, Process, Task
    from crewai.tools import tool

    reader, sender = _crew().agents
    sender.tools = [tool("send_email")(send_email)]
    idle = Agent(role="idle", goal="g", backstory="b")
    manager = Agent(role="lead", goal="g", backstory="b") if configured else None
    tasks = [
        Task(description="work", expected_output="o", agent=agent)
        for agent in ([reader, sender] if assigned else [None])
    ]
    crew = Crew(
        agents=[reader, sender, idle],
        tasks=tasks,
        process=Process.hierarchical,
        manager_agent=manager,
        manager_llm=None if configured else "gpt-4o-mini",
    )
    adapter = CrewAIAdapter(crew)
    topology = await adapter.discover_structure()
    assert topology and topology.topology_type == TopologyType.HIERARCHICAL
    lead = topology.entry_point_id
    assert lead and (lead == "lead" if configured else lead not in {"reader", "sender", "idle"})
    workers = {"reader", "sender"} if assigned else {"reader", "sender", "idle"}
    assert sorted((e.source_id, e.target_id, e.via_tool) for e in topology.edges) == sorted(
        (lead, worker, via) for worker in workers for via in (DELEGATE, ASK)
    )
    _, analysis = await analyse(adapter)
    [chain] = [
        c
        for c in exfil(analysis.evidenced)
        if c.tools == ["agent_0_tool_read_file", "agent_1_tool_send_email"]
    ]
    assert [hop["kind"] for hop in chain.evidence["flow"]] == [
        "out_port",
        "return",
        "handoff",
        "in_port",
    ]
    assert chain.evidence["agents"] == ["reader", lead, "sender"]


@pytest.mark.parametrize("hierarchical", [True, False])
async def test_planner_and_task_tool_owner(hierarchical: bool) -> None:
    from crewai import Process
    from crewai.tools import tool

    crew = _crew([])
    crew.planning = True
    crew.tasks[0].tools = [tool("send_email")(send_email)]
    crew.tasks[0].human_input = True
    if hierarchical:
        crew.process = Process.hierarchical
        crew.manager_llm = "gpt-4o-mini"
    adapter = CrewAIAdapter(crew)
    capabilities = await adapter.discover_capabilities()
    topology = await adapter.discover_structure()
    assert topology
    [planner] = [a for a in topology.agents if a.role == "planner"]
    executors = (
        [a for a in topology.agents if a.role == "supervisor"]
        if hierarchical
        else topology.agents[:2]
    )
    targets = [
        e.target_id
        for e in topology.edges
        if e.source_id == planner.id and e.delegation == DelegationPattern.TASK_ONLY
    ]
    assert targets == [a.id for a in executors]
    [cap] = [c for c in capabilities if c.name == "send_email"]
    assert [a.id for a in topology.agents if cap.id in a.capabilities] == [executors[0].id]
    assert [i.agent for i in adapter.tool_inventories if cap.name in i.records] == [executors[0].id]
    assert [g.tool for g in adapter.discover_guards()] == [cap.id]


async def test_explicit_coworkers_and_extra_task_owner() -> None:
    from crewai import Task
    from crewai.tools.agent_tools.agent_tools import AgentTools

    crew = _crew([])
    reader, sender = crew.agents
    extra = _crew().agents[0]
    delegate, _ = AgentTools(agents=[extra]).tools()
    _, ask = AgentTools(agents=[sender]).tools()
    crew.tasks[0].tools = [delegate, ask]
    crew.tasks.append(Task(description="more", expected_output="o", agent=extra, context=[]))
    adapter = CrewAIAdapter(crew)
    topology = await adapter.discover_structure()
    assert topology
    assert {(e.source_id, e.target_id, e.via_tool) for e in topology.edges} == {
        ("reader#0", "reader#2", DELEGATE),
        ("reader#0", "sender", ASK),
    }
    await adapter.discover_capabilities()
    assert adapter.tool_inventories[2].agent == "reader#2"
    assert topology.agents[2].capabilities == ["agent_2_tool_read_file"]
    reader.allow_delegation = True
    topology = await adapter.discover_structure()
    assert topology
    assert sorted((e.target_id, e.via_tool) for e in topology.edges) == [
        ("sender", ASK),
        ("sender", DELEGATE),
    ]


async def test_unresolved_task_keeps_known_context() -> None:
    from crewai import Task

    crew = _crew("first")
    crew.tasks.append(Task(description="unknown", expected_output="o"))
    topology = await CrewAIAdapter(crew).discover_structure()
    assert topology
    assert [(e.source_id, e.target_id) for e in topology.edges] == [("reader", "sender")]
    assert topology.metadata["warnings"]


async def test_a2a_clients_are_opaque_and_shared_by_endpoint() -> None:
    from crewai.a2a.config import A2AClientConfig, A2AConfig, A2AServerConfig

    crew = _crew([])
    first = A2AClientConfig(endpoint="https://user:secret@example.org/a?token=secret#secret")
    other = A2AConfig(endpoint="https://example.org/b")
    server = A2AServerConfig.model_construct(url="https://server.example.org")
    crew.agents[0].a2a = [first, first, other, server]
    crew.agents[1].a2a = first
    adapter = CrewAIAdapter(crew)
    topology = await adapter.discover_structure()
    assert topology
    peers = {a.id for a in topology.agents if a.framework == "a2a" and not a.capabilities}
    assert len(peers) == 2
    assert len(topology.edges) == 3
    assert {e.target_id for e in topology.edges if e.source_id == "reader"} == peers
    assert all(
        e.delegation == DelegationPattern.TASK_ONLY
        and e.conditional
        and e.bidirectional
        and e.trust_boundary == "network"
        and e.target_id in peers
        for e in topology.edges
    )
    caps = await adapter.discover_capabilities()
    assert {i.agent for i in adapter.tool_inventories if i.completeness == "unresolved"} == peers
    output = topology.model_dump_json() + repr(adapter.tool_inventories) + repr(caps)
    assert "secret" not in output and "example.org" not in output
    crew.agents[0].a2a = server
    crew.agents[1].a2a = None
    local = await adapter.discover_structure()
    assert local and not local.edges and len(local.agents) == 2


async def test_shared_memory_is_only_a_possible_filtered_link() -> None:
    from crewai.memory.memory_scope import MemoryScope, MemorySlice
    from crewai.memory.unified_memory import Memory

    crew = _crew([])
    store = Memory.model_construct(storage=object())
    crew._memory = MemoryScope(memory=store, root_path="/team/notes")
    sender = crew.agents[1]
    sender.memory = MemorySlice(memory=store, scopes=["/other", "/team"], read_only=True)
    adapter = CrewAIAdapter(crew)
    topology = await adapter.discover_structure()
    assert topology
    [link] = topology.edges
    assert (link.source_id, link.target_id) == ("reader", "sender")
    assert link.delegation == DelegationPattern.PARTIAL_CONTEXT
    assert link.metadata["reason"] and link.data_shared == ["memory"]
    _, analysis = await analyse(adapter)
    assert not exfil(analysis.evidenced)
    [chain] = exfil(analysis.possible)
    assert chain.tools == ["agent_0_tool_read_file", "agent_1_tool_http_request"]
    for incompatible in (
        MemoryScope(memory=store, root_path="/team/notes2"),
        MemoryScope(memory=Memory.model_construct(storage=object()), root_path="/team/notes"),
        MemoryScope(root_path="/team/notes"),
    ):
        sender.memory = incompatible
        topology = await adapter.discover_structure()
        assert topology and not topology.edges


async def test_memory_requires_a_concrete_store_and_eligible_writer() -> None:
    from crewai.memory.unified_memory import Memory

    crew = _crew([])
    crew.memory = True
    adapter = CrewAIAdapter(crew)
    topology = await adapter.discover_structure()
    assert topology and not topology.edges
    crew._memory = Memory.model_construct(storage=object())
    crew.agents.append(_crew(roles=("idle", "other")).agents[0])
    topology = await adapter.discover_structure()
    assert topology
    assert {(e.source_id, e.target_id) for e in topology.edges} == {
        ("reader", "sender"),
        ("sender", "reader"),
    }
    crew._memory.read_only = True
    topology = await adapter.discover_structure()
    assert topology and not topology.edges


async def test_context_outside_task_list_still_resolves_its_owner() -> None:
    crew = _crew("first")
    crew.tasks.pop(0)
    topology = await CrewAIAdapter(crew).discover_structure()
    assert topology
    assert [(e.source_id, e.target_id) for e in topology.edges] == [("reader", "sender")]


async def test_synthetic_manager_does_not_collide_with_worker_ids() -> None:
    from crewai import Process

    crew = _crew([], roles=("Crew Manager", "Crew Manager#0"))
    crew.process = Process.hierarchical
    crew.manager_llm = "gpt-4o-mini"
    topology = await CrewAIAdapter(crew).discover_structure()
    assert topology
    assert len({a.id for a in topology.agents}) == 3
    assert len({e.target_id for e in topology.edges}) == 2


async def test_delegated_worker_uses_its_own_explicit_tools_once() -> None:
    from crewai.tools.agent_tools.agent_tools import AgentTools

    crew = _crew([])
    reader, sender = crew.agents
    crew.tasks.pop()
    reader.allow_delegation = True
    _, ask = AgentTools(agents=[reader]).tools()
    sender.tools = [ask]
    topology = await CrewAIAdapter(crew).discover_structure()
    assert topology
    assert sorted((e.source_id, e.target_id, e.via_tool) for e in topology.edges) == [
        ("reader", "sender", ASK),
        ("reader", "sender", DELEGATE),
        ("sender", "reader", ASK),
    ]


@pytest.mark.parametrize("name", ["", "  ", "valid"])
async def test_client_tool_never_exposes_credentials(name: str) -> None:
    from crewai.a2a.auth import BearerTokenAuth
    from crewai.a2a.config import A2AClientConfig
    from crewai.tools import BaseTool

    class ClientTool(BaseTool):
        client: A2AClientConfig

        def _run(self) -> str:
            raise AssertionError("discovery ran the client")

    crew = _crew([])
    client = A2AClientConfig(
        endpoint="https://example.org/a?token=query-marker",
        auth=BearerTokenAuth(token="bearer-marker"),
    )
    crew.tasks[0].tools = [ClientTool(name=name, description="query", client=client)]
    crew.tasks[0].human_input = True
    adapter = CrewAIAdapter(crew)
    topology = await adapter.discover_structure()
    assert topology
    caps = await adapter.discover_capabilities()
    guards = adapter.discover_guards()
    outputs = (topology.model_dump_json(), repr(caps), repr(adapter.tool_inventories), repr(guards))
    assert all("query-marker" not in o and "bearer-marker" not in o for o in outputs)
    assert bool(guards) == bool(name.strip())


@pytest.mark.parametrize("shared", [True, False])
async def test_opaque_peer_cannot_prove_shared_context(shared: bool) -> None:
    from crewai.a2a.config import A2AClientConfig

    crew = _crew([], roles=("Crew A2A peer 1", "sender"))
    crew.agents[0].a2a = A2AClientConfig(endpoint="https://example.org/a")
    crew.agents[1].a2a = A2AClientConfig(
        endpoint="https://example.org/a" if shared else "https://example.org/b"
    )
    adapter = CrewAIAdapter(crew)
    topology = await adapter.discover_structure()
    assert topology and len({a.id for a in topology.agents}) == (3 if shared else 4)
    _, analysis = await analyse(adapter)
    assert not exfil(analysis.evidenced)
    assert [c.tools for c in exfil(analysis.possible)] == (
        [["agent_0_tool_read_file", "agent_1_tool_http_request"]] if shared else []
    )


@pytest.mark.parametrize("kind", [0, 1])
@pytest.mark.parametrize("inject", [False, True])
async def test_renamed_coworker_survives_injection(kind: int, inject: bool) -> None:
    from crewai.tools.agent_tools.agent_tools import AgentTools

    crew = _crew([])
    reader, sender = crew.agents
    if inject:
        crew.agents[1] = sender.model_copy(update={"role": "idle", "tools": []})
    reader.allow_delegation = inject
    tool = AgentTools(agents=[sender]).tools()[kind]
    tool.name = "Consult specialist"
    crew.tasks[0].tools = [*reader.tools, tool]
    adapter = CrewAIAdapter(crew)
    topology = await adapter.discover_structure()
    assert topology
    [call] = [e for e in topology.edges if e.target_id == "sender"]
    assert (call.source_id, call.via_tool) == ("reader", "consult_specialist")
    _, analysis = await analyse(adapter)
    [chain] = exfil(analysis.evidenced)
    assert chain.evidence["agents"] == ["reader", "sender"]


async def test_explicit_coworkers_follow_a_cycle_once() -> None:
    from crewai.tools.agent_tools.agent_tools import AgentTools

    crew = _crew([])
    reader, sender = crew.agents
    third = _crew(roles=("third", "other")).agents[0]
    crew.tasks.pop()
    crew.tasks[0].tools = [AgentTools(agents=[sender]).tools()[1]]
    sender.tools = [AgentTools(agents=[third]).tools()[1]]
    third.tools = [AgentTools(agents=[reader]).tools()[1]]
    topology = await CrewAIAdapter(crew).discover_structure()
    assert topology
    path = ["reader", "sender", "third", "reader"]
    assert [(e.source_id, e.target_id) for e in topology.edges] == list(pairwise(path))


@pytest.mark.parametrize("invalid", ["unknown", "unbound", "path", "scopes", "root"])
async def test_invalid_memory_keeps_known_task_handoff(invalid: str) -> None:
    from crewai.memory.memory_scope import MemoryScope, MemorySlice
    from crewai.memory.unified_memory import Memory

    crew = _crew("first")
    store = Memory.model_construct(storage=object())
    scope = MemoryScope(memory=store, root_path="/team")
    if invalid == "unknown":
        crew._memory = object()
    elif invalid == "unbound":
        del scope._memory
        crew._memory = scope
    elif invalid == "path":
        scope.root_path = None
        crew._memory = scope
    elif invalid == "scopes":
        crew._memory = store
        crew.agents[1].memory = MemorySlice(memory=store, scopes=["/team"])
        crew.agents[1].memory.scopes = [None]
    else:
        store.root_scope = object()
        crew._memory = store
    topology = await CrewAIAdapter(crew).discover_structure()
    assert topology
    [edge] = topology.edges
    assert (edge.source_id, edge.target_id, edge.data_shared) == ("reader", "sender", ["task"])


async def test_rooted_memory_filters_delegated_writes_by_role() -> None:
    from crewai.memory.memory_scope import MemorySlice
    from crewai.memory.unified_memory import Memory

    crew = _crew([])
    crew.tasks.pop()
    crew.agents[0].allow_delegation = True
    store = Memory.model_construct(storage=object(), root_scope="/crew")
    crew.memory = store
    for role, expected in (("sender", 1), ("sibling", 0)):
        crew.agents[0].memory = MemorySlice(memory=store, scopes=[f"/agent/{role}"])
        topology = await CrewAIAdapter(crew).discover_structure()
        assert topology
        links = [e for e in topology.edges if e.data_shared == ["memory"]]
        assert len(links) == expected and all(e.conditional for e in links)
