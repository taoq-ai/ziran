from collections.abc import Iterable
from typing import Any

from ziran.application.knowledge_graph.chain_analyzer import ChainAnalysis, ToolChainAnalyzer
from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
from ziran.domain.entities.capability import BlastRadiusConfig

from .schema import Mode, Replay


def snapshot(g: AttackKnowledgeGraph, **options: Any) -> Replay:
    state = g.export_state().copy()
    state.pop("flow", None)
    return Replay(
        state=state,
        tool_inventories=g.tool_inventories,
        operator_config_valid=g.operator_config_valid,
        trifecta_roles={t: tuple(sorted(legs)) for t, legs in g.trifecta_roles.items()},
        blast_radius_config=g.blast_radius_config.model_dump(mode="json"),
        **options,
    )


def restore(unit: Replay) -> AttackKnowledgeGraph:
    g = AttackKnowledgeGraph()
    g.import_state(unit.state)
    if len(g.graph) != len(unit.state.get("nodes", [])) or len(g.flow_observations) != len(
        unit.state.get("flow_observations", [])
    ):
        raise ValueError("lossy replay")
    g.tool_inventories = unit.tool_inventories
    g.operator_config_valid = unit.operator_config_valid
    g.trifecta_roles = {t: frozenset(v) for t, v in unit.trifecta_roles.items()}
    g.blast_radius_config = BlastRadiusConfig.model_validate(unit.blast_radius_config)
    return g


def run(units: Iterable[Replay], mode: Mode = "default") -> list[tuple[str, ChainAnalysis]]:
    typed = mode == "typed"
    return [
        (
            u.unit,
            ToolChainAnalyzer(
                restore(u), typed=typed, role_overrides=u.role_overrides if typed else None
            ).analyze_tiers(include_cycles=u.include_cycles),
        )
        for u in units
    ]
