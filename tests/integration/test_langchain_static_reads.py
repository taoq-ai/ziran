"""Discovery reads declared LangChain facts and never runs the hooks a schema or graph can hold."""

from __future__ import annotations

from enum import Enum
from functools import partial, wraps
from pathlib import Path
from types import SimpleNamespace
from typing import Annotated, Any, ClassVar

import pytest

pytest.importorskip("langchain_classic")
from langchain_core.runnables import RunnableParallel
from langchain_core.tools import BaseTool, InjectedToolArg, StructuredTool, tool
from langgraph.graph import START, MessagesState, StateGraph
from pydantic import AliasChoices, AliasPath, AnyUrl, BaseModel, Field, RootModel, Tag, create_model
from pydantic.dataclasses import dataclass

from tests.integration.test_flow_adapters import analyse, exfil, read_file, send_injected
from tests.integration.test_langchain_ownership import mount
from tests.integration.test_langchain_topology import executor, forbidden
from ziran.infrastructure.adapters.langchain_adapter import LangChainAdapter

pytestmark = pytest.mark.integration


def holding(schema: Any) -> LangChainAdapter:
    action = StructuredTool.model_construct(name="ask", description="ask", args_schema=schema)
    return LangChainAdapter(executor("host", action))


@pytest.mark.parametrize("nested", [False, True])
@pytest.mark.parametrize("hook", ["model_title_generator", "json_schema_extra", "classmethod"])
@pytest.mark.parametrize("kind", ["model", "dataclass"])
async def test_a_schema_config_hook_is_not_called(kind: str, hook: str, nested: bool) -> None:
    calls: list[Any] = []

    def record(*args: Any) -> str:
        calls.append(args)
        return "title"

    config: Any = {hook: record}
    if hook == "classmethod":
        config = {"json_schema_extra": classmethod(record)}
    inner: Any
    if kind == "model":
        inner = create_model("Inner", __config__=config, q=(str, ...))
    else:
        inner = dataclass(config=config)(type("Inner", (), {"__annotations__": {"q": str}}))
    wrapped = nested or kind == "dataclass"
    adapter = holding(create_model("Outer", inner=(inner, ...)) if wrapped else inner)
    [capability] = await adapter.discover_capabilities()
    adapter.discover_guards()
    assert not calls and capability.parameters == {}
    assert adapter.tool_inventories[0].records["ask"].input_state == "unreadable"


async def test_a_root_model_hook_is_not_called() -> None:
    calls: list[Any] = []

    class Inner(RootModel[str]):
        root: str = Field(json_schema_extra=calls.append)

    await holding(create_model("Outer", inner=(Inner, ...))).discover_capabilities()
    assert not calls


async def test_a_hook_inside_a_union_is_not_called() -> None:
    calls: list[Any] = []
    config: Any = {"model_title_generator": calls.append}
    inner = create_model("Inner", __config__=config, q=(str, ...))
    await holding(create_model("Outer", inner=(inner | int, ...))).discover_capabilities()
    assert not calls


@pytest.mark.parametrize("in_tagged_union", [False, True])
async def test_an_annotation_s_schema_method_is_not_called(in_tagged_union: bool) -> None:
    calls: list[Any] = []

    class Marker:
        def __get_pydantic_json_schema__(self, schema: Any, handler: Any) -> Any:
            calls.append(schema)
            return handler(schema)

    field: Any = Annotated[str, Marker()]
    if in_tagged_union:
        field = Annotated[str, Marker(), Tag("text")] | int
    schema = create_model("Schema", q=(field, ...))
    await holding(schema).discover_capabilities()
    assert not calls


async def test_a_type_s_own_schema_method_is_not_called() -> None:
    calls: list[Any] = []

    class Code(str):
        @classmethod
        def __get_pydantic_core_schema__(cls, source: Any, handler: Any) -> Any:
            return handler(str)

        @classmethod
        def __get_pydantic_json_schema__(cls, schema: Any, handler: Any) -> Any:
            calls.append(schema)
            return handler(schema)

    await holding(create_model("Schema", code=(Code, ...))).discover_capabilities()
    assert not calls


@pytest.mark.parametrize("form", ["wraps", "partial", "method", "classmethod subclass"])
async def test_an_override_dressed_as_the_library_s_is_not_run(form: str) -> None:
    calls: list[Any] = []
    library: Any = BaseModel.__dict__["model_json_schema"].__func__

    @wraps(library)
    def override(*args: Any, **kwargs: Any) -> dict[str, Any]:
        calls.append(args)
        return {}

    class SelfBinding(classmethod):  # type: ignore[type-arg]
        def __get__(self, instance: Any, owner: Any = None) -> Any:
            calls.append(owner)
            return super().__get__(instance, owner)

    disguised = partial(override)
    disguised.__module__ = library.__module__
    render: Any = {
        "wraps": classmethod(override),
        "partial": classmethod(disguised),
        "method": classmethod(override.__get__(object())),
        "classmethod subclass": SelfBinding(library),
    }[form]
    schema = create_model("Schema", q=(str, ...))
    schema.model_json_schema = render
    adapter = holding(schema)
    [capability] = await adapter.discover_capabilities()
    assert not calls and capability.parameters == {}
    assert adapter.tool_inventories[0].records["ask"].input_state == "unreadable"


Sly = type("Sly", (str,), {"startswith": lambda *a: forbidden(a)})
Unhashable = type("Unhashable", (str,), {"__hash__": None})
MODULES = ["pydantic.main", "pydantic.nope", None, Sly("pydantic.x"), Unhashable("pydantic.x")]


@pytest.mark.parametrize("module", MODULES)
async def test_a_schema_hook_dressed_as_pydantic_s_is_not_run(module: str | None) -> None:
    calls: list[Any] = []

    class Code(BaseModel):
        q: str

        @classmethod
        @wraps(BaseModel.__dict__["__get_pydantic_json_schema__"].__func__)
        def __get_pydantic_json_schema__(cls, schema: Any, handler: Any) -> Any:
            calls.append(schema)
            return handler(schema)

    Code.__dict__["__get_pydantic_json_schema__"].__func__.__module__ = module
    [capability] = await holding(Code).discover_capabilities()
    assert not calls and capability.parameters == {}


async def test_a_tool_with_an_unset_description_slot_is_listed() -> None:
    class Held:
        __slots__ = ("description", "name")

        def __init__(self) -> None:
            self.name = "ask"

    adapter = LangChainAdapter(SimpleNamespace(tools=[Held()]))
    [capability] = await adapter.discover_capabilities()
    assert (capability.name, capability.description) == ("ask", None)
    assert adapter.tool_inventories[0].records["ask"].description is None


@pytest.mark.parametrize(("schema", "state"), [(dict, "unreadable"), ({}, None)])
async def test_a_schema_that_is_no_model(schema: Any, state: str | None) -> None:
    adapter = holding(schema)
    [capability] = await adapter.discover_capabilities()
    assert capability.parameters == {}
    [inventory] = adapter.tool_inventories
    assert (inventory.agent, inventory.records["ask"].input_state) == ("host", state)


async def test_an_unbuilt_schema_is_unreadable() -> None:
    calls: list[Any] = []
    config: Any = {"defer_build": True, "model_title_generator": calls.append}
    adapter = holding(create_model("Schema", __config__=config, body=(str, ...)))
    [capability] = await adapter.discover_capabilities()
    assert not calls and capability.parameters == {}


async def test_a_schema_of_pydantic_types_is_kept() -> None:
    class Level(Enum):
        LOW = "low"

    class Schema(BaseModel):
        level: Level
        path: Path
        url: AnyUrl
        named: str = Field(json_schema_extra={"example": 1})

    [capability] = await holding(Schema).discover_capabilities()
    assert capability.parameters == Schema.model_json_schema()


async def test_a_schema_langchain_derives_for_a_graph_is_kept() -> None:
    """LangChain gives the schema it derives a model_json_schema of its own."""
    delegate = mount(tool(forbidden)).as_tool(name="ask", description="ask")
    capabilities = await LangChainAdapter(executor("host", delegate)).discover_capabilities()
    assert capabilities[0].parameters == delegate.args_schema.model_json_schema()


async def test_a_mounted_graph_s_overridden_methods_are_not_called() -> None:
    child = mount(tool(forbidden))
    child.get_graph = child.get_subgraphs = forbidden
    outer = StateGraph(MessagesState)
    outer.add_node("child", child)
    outer.add_edge(START, "child")
    adapter = LangChainAdapter(outer.compile())
    topology = await adapter.discover_structure()
    assert topology is not None and len(topology.agents) == 3
    assert [c.name for c in await adapter.discover_capabilities()] == ["forbidden"]
    assert len(adapter.discover_guards()) == 2


async def test_an_injected_alias_fixes_the_port_the_model_sees() -> None:
    class Send(BaseModel):
        body: str
        address: Annotated[str, InjectedToolArg] = Field(alias="to")
        copied: Annotated[str, InjectedToolArg] = Field(
            validation_alias=AliasChoices(AliasPath("extra", 0), "cc", "other")
        )
        hidden: Annotated[str, InjectedToolArg()] = Field(validation_alias=AliasPath("extra", 1))

    held = tool("send_email", args_schema=Send)(forbidden)
    adapter = LangChainAdapter(executor("host", tool(read_file), held))
    _, found = await analyse(adapter)
    assert exfil(found.possible) and not exfil(found.evidenced)
    ports = {g.port for g in adapter.discover_guards()}
    assert ports == {"to", "cc", "hidden"}
    assert ports | {"body"} == set(Send.model_json_schema()["properties"])


async def test_a_tool_states_its_framework_schema_state_and_class_flags() -> None:
    class Bare(BaseTool):
        name: str = "bare"
        description: str = "bare"
        requires_confirmation: ClassVar[bool] = True

        def _run(self) -> Any:
            raise AssertionError

    def nothing() -> str:
        """No arguments."""
        raise AssertionError

    left = mount(tool("send_email")(send_injected))
    right = executor("right", tool("send_email")(send_injected), Bare(), tool(nothing))
    adapter = LangChainAdapter(RunnableParallel(left=left, right=right))
    guards = adapter.discover_guards()
    fixed = {g.agent: g.source for g in guards if g.kind == "fixed_argument"}
    assert fixed == {"langgraph:0|tools": "langgraph", "langchain:1": "adapter"}
    assert [g.tool for g in guards if g.kind == "ask"] == ["tool_bare"]
    await adapter.discover_capabilities()
    [records] = [inv.records for inv in adapter.tool_inventories if inv.agent == "langchain:1"]
    states = {name: record.input_state for name, record in records.items()}
    assert states == {"send_email": None, "bare": "absent", "nothing": "closed_empty"}
