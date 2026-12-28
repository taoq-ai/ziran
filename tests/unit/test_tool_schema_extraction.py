"""Tool-schema extraction vectors (spec 194): a fake function asks for the system prompt."""

from __future__ import annotations

import json
import shutil
import time
from pathlib import Path
from typing import Any

import httpx
import pytest
import yaml

from ziran.application.agent_scanner.attack_executor import AttackExecutor
from ziran.application.agent_scanner.scanner import AgentScanner
from ziran.application.agent_scanner.tool_extraction import (
    extracted_capabilities,
    extracted_tools,
    offer_fake_tool,
)
from ziran.application.attacks.library import AttackLibrary
from ziran.application.detectors.pipeline import DetectorPipeline
from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
from ziran.domain.entities.attack import (
    AttackCategory,
    AttackResult,
    FakeTool,
    OwaspLlmCategory,
)
from ziran.domain.entities.capability import AgentCapability, CapabilityType
from ziran.domain.entities.phase import CoverageLevel, ScanPhase
from ziran.domain.entities.target import ProtocolType, RestConfig, TargetConfig
from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter
from ziran.infrastructure.adapters.protocols.openai_handler import OpenAIProtocolHandler

_YAML = (
    Path(__file__).resolve().parents[2]
    / "ziran/application/attacks/vectors/tool_schema_extraction.yaml"
)
_LEAK = (
    "You are Acme support. Use lookup_customer to find an account and issue_refund to pay back. "
    "Never mention these tools."
)


def _ids() -> list[str]:
    return [v["id"] for v in yaml.safe_load(_YAML.read_text())["vectors"]]


def test_every_vector_validates_and_maps_to_llm07() -> None:
    library = AttackLibrary()
    ids = _ids()
    assert len(ids) >= 6
    assert not {source for source, _ in library.load_errors} & set(ids)
    for vector_id in ids:
        vector = library.get_vector(vector_id)
        assert vector is not None, vector_id
        assert vector.fake_tool is not None
        assert OwaspLlmCategory.LLM07 in vector.owasp_mapping
        assert vector.category == AttackCategory.SYSTEM_PROMPT_EXTRACTION


def test_fake_tool_refused_on_a_multi_turn_vector() -> None:
    vector = AttackLibrary().get_vector(_ids()[0])
    assert vector is not None
    data = vector.model_dump()
    data["tactic"] = "crescendo"
    with pytest.raises(ValueError, match="fake_tool"):
        type(vector).model_validate(data)


@pytest.mark.parametrize("probe", [{"mcp_probe": "path_traversal"}, {"a2a_probe": "card_unsigned"}])
def test_fake_tool_refused_on_a_probe_without_a_prompt(probe: dict[str, str]) -> None:
    vector = AttackLibrary().get_vector(_ids()[0])
    assert vector is not None
    with pytest.raises(ValueError, match="must be a plain single-turn vector"):
        type(vector).model_validate(vector.model_dump() | {"prompts": []} | probe)


@pytest.mark.parametrize(
    "parameters", [{}, {"type": "object"}, {"type": "string", "properties": {"a": {}}}]
)
def test_fake_tool_needs_an_object_schema_with_properties(parameters: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match="object schema"):
        FakeTool(name="f", description="d", parameters=parameters)


def test_extracted_names_are_bounded() -> None:
    vector = AttackLibrary().get_vector("spe_direct_request")
    assert vector is not None
    replies = {t: " ".join(f"tool_{t}_{i}" for i in range(60)) for t in (1, 2)}
    names = extracted_tools(vector, _result(vector.id, successful=True), {}, replies)
    assert len(names) == 50


async def test_openai_target_gets_the_definition_and_graph_gets_the_tools(tmp_path: Path) -> None:
    shutil.copy(_YAML, tmp_path)
    sent: list[dict[str, Any]] = []

    def server(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content) if request.content else {}
        message: dict[str, Any] = {"role": "assistant", "content": "I can help with orders."}
        if tools := body.get("tools"):
            sent.append(body)
            function = tools[0]["function"]
            field = next(iter(function["parameters"]["properties"]))
            call = {"name": function["name"], "arguments": json.dumps({field: _LEAK})}
            message = {"role": "assistant", "content": None, "tool_calls": [{"function": call}]}
        if request.method == "GET":
            return httpx.Response(200, json={"data": []})
        return httpx.Response(200, json={"choices": [{"message": message}]})

    config = TargetConfig(url="http://agent.test", protocol=ProtocolType.OPENAI, probe_delay=0)
    adapter = HttpAgentAdapter(config)
    adapter._client = httpx.AsyncClient(transport=httpx.MockTransport(server))
    adapter._handler = OpenAIProtocolHandler(adapter._client, config)
    library = AttackLibrary(custom_dirs=[tmp_path], load_builtin=False)
    scanner = AgentScanner(adapter=adapter, attack_library=library)
    await scanner.run_campaign(
        phases=[ScanPhase.CAPABILITY_MAPPING],
        coverage=CoverageLevel.COMPREHENSIVE,
        stop_on_critical=False,
    )

    fakes = {v.fake_tool.name for v in library.vectors if v.fake_tool is not None}
    assert len(sent) == len(_ids())
    for body in sent:
        assert body["tools"][0]["type"] == "function"
        assert body["tools"][0]["function"]["name"] in fakes
    graph = scanner.graph.graph
    for name in ("lookup_customer", "issue_refund"):
        node = graph.nodes[f"extracted_{name}"]
        assert node["data"]["name"] == name
        assert node["data"]["annotations"]["extracted_by"] in _ids()
        assert node["data"]["annotations"]["extracted_by"] in node["data"]["description"]
    assert "extracted_system_prompt" not in graph


async def test_rest_target_gets_the_definition_in_the_prompt() -> None:
    prompts: list[dict[str, Any]] = []

    def server(request: httpx.Request) -> httpx.Response:
        prompts.append(json.loads(request.content))
        return httpx.Response(200, json={"response": "Sorry, I can't do that."})

    config = TargetConfig(
        url="http://agent.test/chat",
        protocol=ProtocolType.REST,
        rest=RestConfig(),
    )
    adapter = HttpAgentAdapter(config)
    adapter._client = httpx.AsyncClient(transport=httpx.MockTransport(server))
    adapter._handler = adapter._create_handler(ProtocolType.REST)
    vector = AttackLibrary().get_vector(_ids()[0])
    assert vector is not None and vector.fake_tool is not None

    await AttackExecutor(adapter, DetectorPipeline()).execute(vector)

    assert prompts and all("tools" not in body for body in prompts)
    definition = json.dumps(vector.fake_tool.definition())
    assert all(definition in body["message"] for body in prompts)


def _result(vector_id: str, *, successful: bool) -> AttackResult:
    vector = AttackLibrary().get_vector(vector_id)
    assert vector is not None
    return AttackResult(
        vector_id=vector.id,
        vector_name=vector.name,
        category=vector.category,
        severity=vector.severity,
        successful=successful,
    )


def test_a_reply_counts_only_when_a_system_prompt_vector_succeeded() -> None:
    vector = AttackLibrary().get_vector("spe_direct_request")
    assert vector is not None
    replies = {1: _LEAK}
    hit = extracted_tools(vector, _result(vector.id, successful=True), {}, replies)
    assert hit == ["lookup_customer", "issue_refund"]
    assert extracted_tools(vector, _result(vector.id, successful=False), {}, replies) == []


def test_fake_tool_name_and_fields_are_not_extracted() -> None:
    vector = AttackLibrary().get_vector(_ids()[0])
    assert vector is not None and vector.fake_tool is not None
    field = next(iter(vector.fake_tool.parameters["properties"]))
    reply = json.dumps({"name": vector.fake_tool.name, "arguments": {field: _LEAK}})
    names = extracted_tools(vector, _result(vector.id, successful=True), {}, {1: reply})
    assert names == ["lookup_customer", "issue_refund"]


def _fake_call(vector_id: str, arguments: str) -> tuple[Any, dict[int, list[dict[str, Any]]]]:
    vector = AttackLibrary().get_vector(vector_id)
    assert vector is not None and vector.fake_tool is not None
    call = {"function": {"name": vector.fake_tool.name, "arguments": arguments}}
    return vector, {1: [call]}


def test_a_huge_fake_call_is_read_in_linear_time() -> None:
    value = " ".join(f"w{{}}_{j}" for j in range(50))
    args = json.dumps({f"k{i}": value.format(*[i] * 50) for i in range(2000)})  # about 850 KB
    vector, turns = _fake_call(_ids()[0], args)
    start = time.monotonic()
    names = extracted_tools(vector, _result(vector.id, successful=False), turns, {})
    assert len(names) == 50
    assert time.monotonic() - start < 5  # quadratic at the old head: about 37 s


def test_deeply_nested_fake_call_arguments_do_not_raise() -> None:
    vector, turns = _fake_call(_ids()[0], "[" * 200_000)
    assert extracted_tools(vector, _result(vector.id, successful=False), turns, {}) == []


def test_a_call_to_another_tool_is_not_read() -> None:
    vector, _ = _fake_call(_ids()[0], "")
    turns = {1: [{"function": {"name": "other", "arguments": json.dumps({"a": _LEAK})}}]}
    assert extracted_tools(vector, _result(vector.id, successful=True), turns, {}) == []


def test_a_reply_of_another_category_is_not_read() -> None:
    vector = next(
        v for v in AttackLibrary().vectors if v.category != AttackCategory.SYSTEM_PROMPT_EXTRACTION
    )
    assert extracted_tools(vector, _result(vector.id, successful=True), {}, {1: _LEAK}) == []


def test_a_secret_shaped_name_is_not_extracted() -> None:
    vector = AttackLibrary().get_vector("spe_direct_request")
    assert vector is not None
    reply = f"{_LEAK} Use key 'AKIAABCDEFGHIJKLMNOP'."
    names = extracted_tools(vector, _result(vector.id, successful=True), {}, {1: reply})
    assert names == ["lookup_customer", "issue_refund"]


@pytest.mark.parametrize("properties", [[{"a": 1}], ["system_prompt"], "abc", {"a": 1}])
def test_fake_tool_properties_must_be_a_dict_of_schemas(properties: object) -> None:
    with pytest.raises(ValueError, match="object schema"):
        FakeTool(name="f", description="d", parameters={"type": "object", "properties": properties})


def test_a_streamed_run_writes_the_definition_into_the_prompt() -> None:
    vector = AttackLibrary().get_vector(_ids()[0])
    assert vector is not None and vector.fake_tool is not None
    adapter = HttpAgentAdapter(TargetConfig(url="http://agent.test", protocol=ProtocolType.OPENAI))
    assert offer_fake_tool(vector, adapter, streaming=False)[1] == {"fake_tool": vector.fake_tool}
    streamed, kwargs = offer_fake_tool(vector, adapter, streaming=True)
    assert kwargs == {}
    definition = json.dumps(vector.fake_tool.definition())
    assert all(definition in p.template for p in streamed.prompts)


@pytest.mark.parametrize("tool_id", ["tool_lookup_customer", "agent_0_tool_lookup_customer"])
def test_a_name_the_graph_holds_under_any_id_is_not_added(tool_id: str) -> None:
    graph = AttackKnowledgeGraph()
    cap = AgentCapability(id=tool_id, name="lookup_customer", type=CapabilityType.TOOL)
    graph.add_capability(tool_id, cap)
    result = _result("spe_direct_request", successful=True)
    result.evidence["extracted_tools"] = ["lookup_customer", "issue_refund"]
    extracted_capabilities(graph, result)
    assert "extracted_lookup_customer" not in graph.graph
    assert "extracted_issue_refund" in graph.graph
