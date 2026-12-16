"""README and docs claims: counts come from the YAML, each claim links a test (spec 169, #536)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from ziran.application.attacks.encoding import EncodingType
from ziran.application.knowledge_graph.chain_patterns import ChainPatternRegistry
from ziran.domain.entities.attack import AtlasTechnique, OwaspLlmCategory

if TYPE_CHECKING:
    from ziran.application.attacks.library import AttackLibrary

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[2]
README = "README.md"
INDEX = "docs/index.md"
# a link to a test file: relative in the README, a GitHub URL on the docs site
TEST_LINK = re.compile(
    r"\]\((?:https://github\.com/taoq-ai/ziran/blob/(?:main|[0-9a-f]{40})/)?(tests/[\w/.-]+\.py)\)"
)


def _text(doc: str) -> str:
    return (ROOT / doc).read_text(encoding="utf-8")


def _section(doc: str, heading: str) -> str:
    """The lines under ``heading`` up to the next heading of the same level."""
    text = _text(doc)
    start = text.index(f"{heading}\n")
    level = heading.split(" ")[0]
    end = text.find(f"\n{level} ", start + len(heading))
    return text[start : end if end != -1 else None]


def _what_it_finds() -> list[str]:
    """Each README "What it finds" bullet with its wrapped lines joined."""
    body = _section(README, "## What it finds")
    return [" ".join(b.split()) for b in re.split(r"\n- ", body)[1:]]


def _comparison_rows() -> list[list[str]]:
    """The cells of each body row of the docs/index.md comparison table."""
    lines = _section(INDEX, "## How It Compares").splitlines()
    rows = [
        [c.strip() for c in line.strip("|").split("|")] for line in lines if line.startswith("|")
    ]
    return rows[2:]  # header and separator


def _live_counts(library: AttackLibrary) -> dict[str, int]:
    vectors = library.vectors
    return {
        "patterns": len(ChainPatternRegistry.default().patterns),
        "vectors": len(vectors),
        "owasp": sum(1 for c in OwaspLlmCategory if library.get_attacks_by_owasp(c)),
        "owasp_total": len(OwaspLlmCategory),
        "atlas": len({t for v in vectors for t in v.atlas_mapping}),
        "atlas_total": len(AtlasTechnique),
        "encodings": len(EncodingType),
    }


def _count_problems(live: dict[str, int]) -> list[str]:
    """Each printed count that differs from ``live``, or whose phrase is gone."""
    finds = "\n".join(_what_it_finds())
    encoding = next(r[1] for r in _comparison_rows() if r[0].startswith("Encoding"))
    # (where, text, anchored phrase, keys of the expected numbers)
    checks = [
        (README, finds, r"Dangerous tool chains: (\d+) patterns", ("patterns",)),
        (README, finds, r"Attack coverage: (\d+) vectors", ("vectors",)),
        (README, finds, r"(\d+)/(\d+) OWASP LLM Top 10", ("owasp", "owasp_total")),
        (README, finds, r"(\d+)/(\d+) MITRE ATLAS", ("atlas", "atlas_total")),
        ("SKILL.md", _text("SKILL.md"), r"chain analyzer \((\d+) patterns\)", ("patterns",)),
        (INDEX, _text(INDEX), r"across (\d+) known patterns", ("patterns",)),
        (INDEX, _text(INDEX), r"against (\d+) dangerous-chain patterns", ("patterns",)),
        (INDEX, encoding, r"^Yes \((\d+)\)", ("encodings",)),
        (
            "docs/concepts/tool-chains.md",
            _text("docs/concepts/tool-chains.md"),
            r"ships with (\d+) dangerous tool chain patterns",
            ("patterns",),
        ),
    ]
    problems = []
    for doc, text, pattern, keys in checks:
        found = re.search(pattern, text)
        want = tuple(live[k] for k in keys)
        if not found:
            problems.append(f"{doc}: phrase /{pattern}/ not found")
        elif tuple(map(int, found.groups())) != want:
            problems.append(f"{doc}: /{pattern}/ says {found.groups()}, the YAML gives {want}")
    return problems


def test_printed_counts_match_the_yaml(shared_attack_library: AttackLibrary) -> None:
    assert _count_problems(_live_counts(shared_attack_library)) == []


@pytest.mark.parametrize("key", ["patterns", "vectors", "owasp", "atlas", "encodings"])
def test_a_drifted_count_fails(shared_attack_library: AttackLibrary, key: str) -> None:
    live = _live_counts(shared_attack_library)
    live[key] += 1
    assert _count_problems(live), f"a changed {key} count went unnoticed"


def _missing_tests(claim: str) -> list[str]:
    paths = TEST_LINK.findall(claim)
    return ["no test link"] if not paths else [p for p in paths if not (ROOT / p).is_file()]


def test_each_what_it_finds_line_links_a_test() -> None:
    bullets = _what_it_finds()
    assert len(bullets) >= 5, "README 'What it finds' bullets not found"
    problems = {b[:40]: m for b in bullets if (m := _missing_tests(b))}
    assert problems == {}


def test_comparison_has_dated_sources_and_distinct_ratings() -> None:
    products = [
        "Promptfoo",
        "Snyk agent-scan / Invariant",
        "garak",
        "PyRIT",
        "Inspect AI",
        "Cisco AI Defense",
        "Lakera Red",
        "Gray Swan",
        "Dreadnode",
    ]
    section = _section(INDEX, "## How It Compares")
    header = next(line for line in section.splitlines() if line.startswith("|"))
    assert header == "| Capability | ZIRAN | " + " | ".join(products) + " |"
    rows = _comparison_rows()
    assert len(rows) == 21
    for number, (label, ziran, *ratings) in enumerate(rows, 1):
        assert label.endswith(f"(C{number})")
        assert len(ratings) == len(products)
        assert set(ratings) <= {"Yes", "Partial", "No"}
        assert any(rating != ziran.split()[0] for rating in ratings), label

    sources = section.split("Sources (2026-11-22)", 1)[1]
    for product in products:
        assert re.search(rf"^- {re.escape(product)} .*\]\(https://", sources, re.MULTILINE), product


def test_each_yes_in_the_comparison_links_a_test() -> None:
    rows = _comparison_rows()
    yes = [r for r in rows if r[1].startswith("Yes")]
    assert len(yes) >= 10, "comparison table rows not found"
    problems = {r[0][:40]: m for r in yes if (m := _missing_tests(r[1]))}
    assert problems == {}


def test_pentest_agent_is_experimental() -> None:
    """Experimental until its evaluation has recorded runs, not only seed cassettes."""
    row = next(r for r in _comparison_rows() if r[0].startswith("Autonomous pentesting"))
    assert row[1].startswith("Experimental")
    docs = ["SKILL.md", "mkdocs.yml", "docs/getting-started.md"]
    for doc in [*docs, "docs/concepts/agent-security-landscape.md"]:
        lines = [x for x in _text(doc).lower().splitlines() if "autonomous pentesting" in x]
        assert lines and all("experimental" in x for x in lines), doc
    assert '!!! warning "Experimental"' in _text("docs/concepts/pentesting-agent.md")


def test_no_approximate_pattern_count() -> None:
    """A "30+ patterns" style count cannot come back, in prose or in the pipeline diagrams."""
    files = [ROOT / "README.md", ROOT / "SKILL.md", *(ROOT / "docs").rglob("*.md")]
    files += (ROOT / "docs/assets").glob("*.svg")
    stale = re.compile(r"\d+\+ (?:[\w-]+ )*?patterns")
    hits = [f"{p.relative_to(ROOT)}: {m[0]}" for p in files if (m := stale.search(p.read_text()))]
    assert hits == []
