"""Seeded tool sets and the chain search output recorded on them (specs 181 and 182, T001).

``python -m tests.unit.chain_search_oracle`` rewrites ``data/chain_search_oracle.json`` from
the search as it is at the time of the run. It was recorded before the flow view replaced the
co-resident pair rule, so the file is the reference the new search is compared with.
"""

import json
import random
from pathlib import Path

from ziran.application.knowledge_graph.chain_analyzer import ToolChainAnalyzer
from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph

ORACLE = Path(__file__).parent / "data" / "chain_search_oracle.json"
_STUDY = json.loads(Path("tests/fixtures/chains/study_v1_chains.json").read_text())
VOCABULARY = sorted(
    {t for v in [*_STUDY["agents"].values(), *_STUDY["patterns"]] for t in v["tools"]}
)


def tool_sets(count: int, seed: int = 181) -> list[list[str]]:
    rng = random.Random(seed)
    return [rng.sample(VOCABULARY, rng.randint(2, 12)) for _ in range(count)]


def flat_graph(tools: list[str]) -> AttackKnowledgeGraph:
    graph = AttackKnowledgeGraph()
    for tool in tools:
        graph.add_tool(tool)
    graph.add_co_resident_tools(tools)
    return graph


def search(tools: list[str], *, typed: bool) -> list[list[object]]:
    result = ToolChainAnalyzer(flat_graph(tools), typed=typed).analyze_tiers(include_cycles=False)
    return sorted(
        [c.tools, c.vulnerability_type, c.chain_type, c.typed, c.tier]
        for c in [*result.evidenced, *result.possible]
    )


def record(count: int = 200) -> dict[str, object]:
    sets = tool_sets(count)
    return {
        "seed": 181,
        "sets": sets,
        "untyped": [search(s, typed=False) for s in sets],
        "typed": [search(s, typed=True) for s in sets],
    }


if __name__ == "__main__":
    ORACLE.write_text(json.dumps(record(), sort_keys=True, indent=0) + "\n")
