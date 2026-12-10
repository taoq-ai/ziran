"""Hand-written live counts in the docs match the attack library (spec 115)."""

from __future__ import annotations

import re
from collections import Counter
from pathlib import Path

import pytest

from ziran.application.attacks.library import AttackLibrary
from ziran.domain.entities.attack import AtlasTechnique, AttackCategory

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[2]
ROADMAP = "docs/community/roadmap.md"
LIBRARY = "docs/reference/attack-library.md"
ATLAS = "docs/reference/benchmarks/atlas-mapping.md"
MULTI_AGENT = "docs/concepts/multi-agent.md"


def _lines(doc: str) -> list[str]:
    return (ROOT / doc).read_text(encoding="utf-8").splitlines()


def _find(doc: str, pattern: str) -> list[tuple[int, tuple[str, ...]]]:
    """Return (line number, groups) for each match of an anchored phrase."""
    rx = re.compile(pattern)
    return [(i, m.groups()) for i, line in enumerate(_lines(doc), 1) if (m := rx.search(line))]


def test_doc_counts_match_library() -> None:
    lib = AttackLibrary()
    vectors = lib.vectors
    live = Counter(t for v in vectors for t in v.atlas_mapping)
    files = len(list((ROOT / "ziran/application/attacks/vectors").glob("*.yaml")))
    n, cats = len(vectors), len(lib.categories)
    enum = len(AtlasTechnique)
    multi_agent = len(lib.get_attacks_by_category(AttackCategory.MULTI_AGENT))

    # (doc, anchored phrase, expected tuple of numbers)
    expected = [
        (
            LIBRARY,
            r"\*\*(\d+) attack vectors\*\* across \*\*(\d+) YAML files\*\* and \*\*(\d+) categories",
            (n, files, cats),
        ),
        (ATLAS, r"the enum holds (\d+) techniques", (enum,)),
        (ATLAS, r"for a (\d+)-vector library", (n,)),
        (MULTI_AGENT, r"ships with (\d+) multi-agent attack vectors", (multi_agent,)),
    ]
    problems = []
    for doc, pattern, want in expected:
        hits = _find(doc, pattern)
        if not hits:
            problems.append(f"{doc}: phrase /{pattern}/ not found")
        for line, groups in hits:
            if tuple(map(int, groups)) != want:
                problems.append(f"{doc}:{line}: says {groups}, library has {want}")

    # per-technique rows of the agent-technique table, under its own heading
    start = _find(ATLAS, r"^## Agent techniques")[0][0]
    rows = _find(ATLAS, r"^\| `(AML\.T\d+(?:\.\d+)?)` [^|]+\| (\d+) \|")
    agent = [r for r in rows if r[0] > start]
    assert len(agent) == 11, "agent-technique table rows not found"
    for line, (tech, count) in agent:
        if int(count) != live[tech]:
            problems.append(f"{ATLAS}:{line}: {tech} says {count}, library has {live[tech]}")

    # historical roadmap milestones carry no live count
    stale = r"\d+\+? (?:[\w-]+ )*?(?:vectors|patterns)|\d+/\d+ techniques"
    for line, _ in _find(ROADMAP, stale):
        problems.append(f"{ROADMAP}:{line}: historical entry carries a count")

    assert not problems, "\n".join(problems)
