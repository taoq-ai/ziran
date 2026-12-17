"""Static discovery on duck-typed crews without a running client."""

import sys
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest

from ziran.infrastructure.adapters.crewai_adapter import CrewAIAdapter


def _adapter(*tools: object) -> CrewAIAdapter:
    reader = SimpleNamespace(role="reader", tools=list(tools))
    sender = SimpleNamespace(role="sender")
    first = SimpleNamespace(agent=reader, human_input=True)
    second = SimpleNamespace(agent=sender, context=[first])
    return CrewAIAdapter(
        SimpleNamespace(agents=[reader, sender], tasks=[first, second], process="sequential")
    )


async def test_only_schema_shape_is_public() -> None:
    secret = "https://private.example/a?token=query-marker"
    field = {
        "type": ["string", "null"],
        "pattern": secret,
        "description": secret,
        "example": secret,
        "maxLength": 12345,
        "x-client": {"endpoint": secret, "headers": {"Authorization": secret}},
    }
    schema = {
        "properties": {
            "headers": {"type": "array", "items": {"anyOf": [field, {"type": secret}]}},
            "other": {"$ref": secret},
        },
        "required": [secret],
        "x-client": {"properties": {"endpoint": secret}},
    }
    adapter = _adapter(SimpleNamespace(name="lookup", args_schema=schema))
    [cap] = [c for c in await adapter.discover_capabilities() if c.name == "lookup"]
    assert cap.parameters == adapter.tool_inventories[0].records["lookup"].input_schema
    assert cap.parameters == {
        "properties": {
            "headers": {"type": "array", "items": {"anyOf": [{"type": ["string", "null"]}, {}]}},
            "other": {},
        }
    }
    assert field["pattern"] == secret


async def test_discovery_keeps_credentials_out_of_url_cache() -> None:
    adapter = _adapter()
    await adapter.discover_structure()  # Finish lazy imports before inspecting the shared cache.
    adapter.crew.agents[0].a2a = [
        SimpleNamespace(endpoint=url)
        for url in (
            "https://user:password-marker@one.example/a?token=query-marker",
            "https://two.example/a",
            "http://one.example/a",
            "https://one.example:invalid/a",
        )
    ]
    urlsplit("https://unrelated.example/")
    before = urlsplit.cache_info()
    topology = await adapter.discover_structure()
    assert topology
    assert [edge.target_id for edge in topology.edges] == [
        "sender",
        "Crew A2A peer 1",
        "Crew A2A peer 2",
        "Crew A2A peer 3",
    ]
    assert urlsplit.cache_info() == before


@pytest.mark.parametrize("with_tool", [True, False])
async def test_discovery_without_crewai(monkeypatch: pytest.MonkeyPatch, with_tool: bool) -> None:
    for module in list(sys.modules):
        if module.startswith("crewai."):
            monkeypatch.delitem(sys.modules, module)
    monkeypatch.setitem(sys.modules, "crewai", None)
    adapter = _adapter("lookup") if with_tool else _adapter()
    caps = await adapter.discover_capabilities()
    assert any(c.name == "lookup" for c in caps) is with_tool
    assert len(adapter.tool_inventories) == 2
    assert len(adapter.discover_guards()) == int(with_tool)
    topology = await adapter.discover_structure()
    assert topology
    assert [(e.source_id, e.target_id) for e in topology.edges] == [("reader", "sender")]
