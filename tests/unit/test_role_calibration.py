import pytest

from ziran.application.knowledge_graph.chain_evidence import resolve_roles
from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
from ziran.domain.entities.capability import AgentCapability
from ziran.domain.role_calibration import role_scores
from ziran.domain.tool_summary import RoleEvidence

pytestmark = pytest.mark.unit


def test_final_proofs_only():
    graph = AttackKnowledgeGraph()
    for tool, name in [
        ("opaque", "read_notes"),
        ("read_notes", "read_notes"),
        ("Bash", "send_email"),
        ("read_page", "read_page"),
        ("send_email", None),
    ]:
        if name:
            graph.add_capability(tool, AgentCapability(id=tool, name=name, type="tool"))
        proofs = resolve_roles(
            graph, None, tool, overrides={"read_notes": frozenset()}, network_names={}
        )
        scores = role_scores(proofs)
        assert {k for k, v in scores.items() if v > 0} <= proofs.keys()
        if tool in {"opaque", "read_notes"}:
            assert scores["source"] == 0
        if tool == "Bash":
            assert scores["egress"] == 0
        if tool == "read_page":
            assert scores["source"] > 0


def test_max_and_monotonicity():
    def item(source):
        return RoleEvidence(role="source", source=source, confidence=0.5, detail="")

    table = {"source": {"unknown": 1, "annotation": 0.7, "schema": 0.9, "description": 0.3}}
    for first in table["source"]:
        for second in table["source"]:
            before = role_scores({"source": (item(first),)}, table)
            after = role_scores({"source": (item(first), item(second))}, table)
            assert after["source"] >= before["source"]
            assert after["source"] == max(
                [0] + [table["source"][s] for s in (first, second) if s != "unknown"]
            )
