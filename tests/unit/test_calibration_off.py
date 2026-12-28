import json

import pytest

from tests.unit.chain_search_oracle import flat_graph, tool_sets
from tests.unit.test_calibration_entities import example
from ziran.application.calibration.artifact import block, code_hash, load_artifact
from ziran.application.knowledge_graph.chain_analyzer import ToolChainAnalyzer
from ziran.application.knowledge_graph.chain_evidence import resolve_roles
from ziran.domain.entities.capability import AgentCapability

pytestmark = pytest.mark.unit


@pytest.mark.parametrize("typed", [True, False])
def test_reporting_preserves_roles_and_tiers(tmp_path, typed):
    raw = example()
    raw["code_hash"] = code_hash(["static_definition"])
    path = tmp_path / "artifact"
    path.write_text(json.dumps(raw))
    for tools in [*tool_sets(8, seed=1181), ["opaque", "read_notes", "Bash", "bare"]]:
        graph = flat_graph(tools)
        graph.add_capability("opaque", AgentCapability(id="opaque", name="read_notes", type="tool"))
        overrides = {"read_notes": frozenset()} if typed else {}

        def snapshot(graph=graph, overrides=overrides, tools=tools):
            roles = [
                resolve_roles(graph, None, t, overrides=overrides, network_names={}) for t in tools
            ]
            tiers = ToolChainAnalyzer(
                graph, typed=typed, role_overrides=overrides or None
            ).analyze_tiers()
            return roles, tiers

        before = snapshot()
        assert (
            block(load_artifact(path, None), "static_definition", typed).role_typing.status
            == "applied"
        )
        assert before == snapshot()
