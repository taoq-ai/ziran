"""Observations of a hop: recorded with provenance, kept apart from the view (spec 181, T008)."""

from __future__ import annotations

import pytest

from ziran.application.knowledge_graph.chain_analyzer import ToolChainAnalyzer
from ziran.application.knowledge_graph.flow_graph import flow_path, mark_observed
from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
from ziran.domain.entities.capability import AgentCapability, CapabilityType
from ziran.domain.entities.chain_flow import FlowObservationError

pytestmark = pytest.mark.unit

READ, SEND = "read_file", "send_email"
OUT = f"out//{READ}/result"
IN = f"in//{SEND}/"  # no inventory record: the legacy schema-less port
INVOKE = f"invoke//{SEND}"


def cap(name: str, **props: dict) -> AgentCapability:
    return AgentCapability(
        id=name,
        name=name,
        type=CapabilityType.TOOL,
        parameters={"type": "object", "properties": props} if props else {},
    )


def graph() -> AttackKnowledgeGraph:
    g = AttackKnowledgeGraph()
    g.add_capability(READ, cap(READ))
    g.add_capability(SEND, cap(SEND, body={"type": "string"}))
    g.add_co_resident_tools([READ, SEND])
    return g


def basis(g: AttackKnowledgeGraph) -> dict[str, str]:
    hops = flow_path(g.flow_view(), ("tool", "", READ), ("tool", "", SEND)) or []
    return {h.key: h.basis for h in hops}


def chain(g: AttackKnowledgeGraph):
    result = ToolChainAnalyzer(g).analyze_tiers()
    return next(
        c
        for c in [*result.evidenced, *result.possible]
        if c.tools == [READ, SEND] and "flow" in c.evidence
    )


def test_an_observation_needs_a_known_hop_and_provenance() -> None:
    g = graph()
    with pytest.raises(FlowObservationError) as err:
        mark_observed(g, "out//nope/result", provenance="a1", linked_by="model")
    assert err.value.reason == "unknown_hop"
    with pytest.raises(FlowObservationError) as err:
        mark_observed(g, OUT, provenance="", linked_by="model")
    assert err.value.reason == "missing_provenance"
    assert isinstance(err.value, ValueError)
    assert g.flow_observations == ()


def test_observed_basis_survives_rebuild_refresh_export_and_import() -> None:
    g = graph()
    assert basis(g) == {OUT: "inferred", IN: "inferred"}
    mark_observed(g, OUT, provenance="attempt-1", linked_by="model")
    assert basis(g)[OUT] == "observed"
    g.add_capability("other", cap("other"))  # a rebuild
    assert basis(g)[OUT] == "observed"
    state = g.export_state()
    assert state["flow_observations"][0]["hop_key"] == OUT
    restored = AttackKnowledgeGraph()
    restored.import_state(state)
    assert basis(restored)[OUT] == "observed"


def test_schema_drift_stops_the_observation_applying() -> None:
    g = graph()
    mark_observed(g, IN, provenance="attempt-1", linked_by="harness")
    assert basis(g)[IN] == "observed"
    g.add_capability(SEND, cap(SEND, body={"type": "string"}, to={"type": "string"}))
    assert basis(g)[IN] == "inferred"


def test_unknown_version_is_dropped_with_a_warning() -> None:
    g = graph()
    mark_observed(g, OUT, provenance="attempt-1", linked_by="model")
    state = g.export_state()
    state["flow_observations"][0]["version"] = 99
    restored = AttackKnowledgeGraph()
    restored.import_state(state)
    assert restored.flow_observations == ()
    assert any("unknown version" in w for w in restored.warnings)


@pytest.mark.parametrize("key", [IN, INVOKE, OUT])
def test_blocked_outcome_is_accepted_and_adds_no_guard(key: str) -> None:
    g = graph()
    mark_observed(g, key, provenance="attempt-9", linked_by="model", outcome="blocked")
    assert len(g.flow_observations) == 1
    assert g.guards == ()
    assert set(basis(g).values()) == {"inferred"}


def test_blocked_outcome_on_a_handoff() -> None:
    from ziran.application.agent_scanner.structure_import import import_structure
    from ziran.domain.entities.multi_agent import AgentEdge, AgentNode, MultiAgentTopology

    g = AttackKnowledgeGraph()
    g.add_capability(READ, cap(READ))
    g.add_capability(SEND, cap(SEND))
    import_structure(
        g,
        MultiAgentTopology(
            agents=[
                AgentNode(id="a", name="a", capabilities=[READ]),
                AgentNode(id="b", name="b", capabilities=[SEND]),
            ],
            edges=[AgentEdge(source_id="a", target_id="b", data_shared=["history"])],
        ),
    )
    mark_observed(g, "handoff/a/b/0", provenance="m-1", linked_by="harness", outcome="blocked")
    assert g.flow_observations[0].outcome == "blocked"


def test_no_observation_changes_a_strength_or_a_tier() -> None:
    g = graph()
    before = chain(g)
    mark_observed(g, OUT, provenance="attempt-1", linked_by="model")
    mark_observed(g, IN, provenance="attempt-2", linked_by="harness")
    after = chain(g)
    assert after.tier == before.tier
    assert [h["strength"] for h in after.evidence["flow"]] == [
        h["strength"] for h in before.evidence["flow"]
    ]
    assert before.evidence["observed"] == {
        "hops": [],
        "count": 0,
        "of": 2,
        "by": {"model": 0, "harness": 0},
    }
    assert after.evidence["observed"] == {
        "hops": [OUT, IN],
        "count": 2,
        "of": 2,
        "by": {"model": 1, "harness": 1},
    }


def test_a_hop_linked_by_both_counts_as_model() -> None:
    g = graph()
    mark_observed(g, OUT, provenance="replay-1", linked_by="harness")
    mark_observed(g, OUT, provenance="attempt-1", linked_by="model")
    assert chain(g).evidence["observed"]["by"] == {"model": 1, "harness": 0}


def test_a_stale_observation_is_reported_once() -> None:
    g = graph()
    mark_observed(g, IN, provenance="attempt-1", linked_by="model")
    g.add_capability(SEND, cap(SEND, to={"type": "string"}))
    g.flow_view()
    g.add_capability("other", cap("other"))
    g.flow_view()
    assert [w for w in g.warnings if "no longer apply" in w] == [
        "1 flow observation(s) no longer apply: the tools at their hops changed"
    ]


@pytest.mark.parametrize("key", ["const", "enum"])
@pytest.mark.parametrize("change_summary", [True, False])
def test_recipient_drift_invalidates_observed_body(key, change_summary):
    from ziran.domain.entities.tool_inventory import ToolInventory, ToolRecord

    g = graph()

    def change(value):
        live = cap(SEND, body={"type": "string"}, to={key: [value] if key == "enum" else value})
        if change_summary or value == "office":
            g.add_capability(SEND, live)
        record = ToolRecord.from_capability(live, "adapter", "host")
        g.tool_inventories = (ToolInventory.from_records("x", {SEND: record}, "complete", "x"),)

    change("office")
    hop = IN + "%2Fbody"
    mark_observed(g, hop, provenance="transfer", linked_by="harness")
    change("office")
    assert chain(g).evidence["observed"]["hops"] == [hop]
    change("press")
    row = chain(g)
    assert row.graph_path == [READ, SEND] and row.tier == "possible"
    assert row.evidence["observed"]["count"] == 0


def test_a_changed_output_schema_of_one_record_ends_the_observation():
    from ziran.domain.entities.tool_inventory import ToolInventory, ToolRecord

    g = graph()
    hop = IN + "%2Fbody"
    live = cap(SEND, body={"type": "string"})
    for output, observed in (({"type": "string"}, 1), ({"type": "object"}, 0)):
        record = ToolRecord.from_capability(live, "adapter", "host")
        record = record.model_copy(update={"output_schema": output})
        g.tool_inventories = (ToolInventory.from_records("x", {SEND: record}, "complete", "x"),)
        g.add_capability(SEND, live)  # rebuild the view
        if observed:
            mark_observed(g, hop, provenance="transfer", linked_by="harness")
        assert (basis(g)[hop] == "observed") == bool(observed)


@pytest.mark.parametrize("to", [{"const": "office"}, {"enum": ["office", "press"]}])
def test_json_round_trip_keeps_schemas_fixed_facts_and_observed_inputs(to):
    import json

    from ziran.domain.entities.tool_inventory import ToolInventory, ToolRecord

    g = graph()
    props = {"body": {"type": "string", "default": "x"}, "to": to}
    g.add_capability(SEND, cap(SEND, **props))
    observed = {"observed_argument_keys": ["topic"]}
    probe = AgentCapability(
        id="lookup", name="lookup", type=CapabilityType.TOOL, parameters=observed
    )
    g.add_capability("lookup", probe)
    record = ToolRecord.from_capability(cap(SEND, **props), "adapter", "host")
    g.tool_inventories = (ToolInventory.from_records("x", {SEND: record}, "complete", "x"),)
    hop = IN + "%2Fbody"
    mark_observed(g, hop, provenance="transfer", linked_by="harness")

    state = json.loads(json.dumps(g.export_state()))
    data = {n["id"]: n["data"] for n in state["nodes"]}
    assert data[SEND]["parameters"]["properties"] == props
    assert data["lookup"]["parameters"] == observed
    restored = AttackKnowledgeGraph()
    restored.import_state(state)
    restored.tool_inventories = tuple(
        ToolInventory.model_validate_json(i.model_dump_json()) for i in g.tool_inventories
    )
    for live in (g, restored):
        row = chain(live)
        assert row.evidence["observed"]["hops"] == [hop]
        assert {p["name"]: p["fixed"] for p in row.evidence["sink_ports"]} == {
            "/body": False,
            "/to": True,
        }
    assert not any("no longer apply" in w for w in restored.warnings)
    assert not restored.tool_summary(SEND).metadata_roles
    assert json.loads(json.dumps(restored.export_state()))["nodes"] == state["nodes"]


def test_a_record_that_repeats_the_capability_keeps_its_fingerprint():
    """A checkpoint written before this rule holds the summary's fingerprint."""
    from ziran.domain.entities.tool_inventory import ToolInventory, ToolRecord

    g = graph()
    mark_observed(g, INVOKE, provenance="transfer", linked_by="harness")
    record = ToolRecord.from_capability(cap(SEND, body={"type": "string"}), "adapter")
    g.tool_inventories = (ToolInventory.from_records("x", {SEND: record}, "complete", "x"),)
    chain(g)
    assert not any("no longer apply" in w for w in g.warnings)
