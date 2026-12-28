"""CrewAI tools keep their declared schema, and the chain search reads its facts (ADR 0005)."""

import json
from copy import deepcopy
from enum import StrEnum
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Literal
from uuid import UUID

import pytest
from pydantic import BaseModel, ConfigDict, create_model

from tests.integration.test_flow_adapters import _crew, analyse, exfil
from tests.unit.test_cicd_suppressions import _campaign
from ziran.application.cicd.sarif import generate_sarif
from ziran.infrastructure.adapters.crewai_adapter import CrewAIAdapter
from ziran.interfaces.cli.html_report import build_html_report
from ziran.interfaces.cli.reports import ReportGenerator

pytestmark = pytest.mark.integration


@pytest.fixture(autouse=True)
def offline(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-unused")


class Destination(StrEnum):
    FIRST = "https://one.example/"
    SECOND = "https://two.example/"


class Counted(BaseModel):
    count: int


class Extended(Counted):
    model_config = ConfigDict(
        json_schema_extra={"patternProperties": {"^x-": {"type": "string"}}},
    )


@pytest.mark.parametrize(
    ("schema", "tiers"),
    [
        (create_model("Free", url=(str, ...)), ["evidenced"]),
        (create_model("Enum", url=(Destination, ...)), []),
        (
            create_model(
                "Fixed", url=(Literal["https://one.example/"], ...), request_id=(UUID, ...)
            ),
            [],
        ),
        (Counted, []),
        (Extended, ["possible"]),
    ],
    ids=["free", "enum", "literal_and_uuid", "integer", "integer_and_pattern"],
)
async def test_declared_constraints_decide_the_sequential_chain(
    schema: type[BaseModel], tiers: list[str]
) -> None:
    from crewai.tools import BaseTool

    class Request(BaseTool):
        def _run(self, **_: Any) -> str:
            raise AssertionError("discovery ran a tool")

    crew = _crew("first")
    crew.agents[1].tools = crew.tasks[1].tools = [
        Request(name="http_request", description="Fetch a URL.", args_schema=schema)
    ]
    _, analysis = await analyse(CrewAIAdapter(crew))
    assert [c.tier for c in exfil([*analysis.evidenced, *analysis.possible])] == tiers


async def test_reports_hold_no_schema_literal_and_no_output_holds_a_client_credential(
    tmp_path: Path, capfd: pytest.CaptureFixture[str], caplog: pytest.LogCaptureFixture
) -> None:
    from crewai.a2a.auth import BearerTokenAuth
    from crewai.a2a.config import A2AClientConfig
    from crewai.tools import tool

    def http_request(
        url: str = "default-canary", mode: Literal["enum-canary"] = "enum-canary"
    ) -> str:
        """Fetch a URL."""
        raise AssertionError("discovery ran a tool")

    crew = _crew("first")
    crew.agents[1].tools = crew.tasks[1].tools = [tool("http_request")(http_request)]
    crew.tasks[1].human_input = True
    crew.agents[0].a2a = A2AClientConfig(
        endpoint="https://user:client-canary@private.example/a?token=client-canary",
        auth=BearerTokenAuth(token="client-canary"),
    )
    adapter = CrewAIAdapter(crew)
    graph, analysis = await analyse(adapter)
    topology = await adapter.discover_structure()
    guards = adapter.discover_guards()
    result = _campaign()
    result.dangerous_tool_chains = [c.model_dump(mode="json") for c in exfil(analysis.evidenced)]
    assert topology and guards and result.dangerous_tool_chains
    for text in (
        str(result.dangerous_tool_chains),
        ReportGenerator(tmp_path)._format_markdown(result),
        build_html_report(result.model_dump(), {"nodes": [], "edges": []}),
        json.dumps(generate_sarif(result)),
        *capfd.readouterr(),
        caplog.text,
    ):
        assert "canary" not in text and "private.example" not in text
    machine = str([graph.export_state(), topology, adapter.tool_inventories, guards])
    assert "default-canary" in machine and "enum-canary" in machine
    assert "client-canary" not in machine and "private.example" not in machine


async def test_declared_schema_is_read_once_and_kept_as_it_is() -> None:
    reads = []
    declared = {
        "properties": {"mode": {"type": "string", "enum": ["a", "b"], "default": "a"}},
        "examples": [{"mode": "b"}],
        "x-extension": {"kept": True},
    }

    class Schema:
        @staticmethod
        def model_json_schema() -> dict[str, Any]:
            reads.append("schema")
            return deepcopy(declared)

    crew = _crew([])
    crew.tasks[0].tools = [SimpleNamespace(name="lookup", args_schema=Schema)]
    adapter = CrewAIAdapter(crew)
    [cap] = [c for c in await adapter.discover_capabilities() if c.name == "lookup"]
    assert reads == ["schema"]
    assert cap.parameters == declared
    assert adapter.tool_inventories[0].records["lookup"].input_schema == declared
