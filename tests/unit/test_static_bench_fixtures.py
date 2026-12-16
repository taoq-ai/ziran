from pathlib import Path

import pytest

from benchmarks.static.mutants import MUTANTS, mutation
from benchmarks.static.replay import run
from benchmarks.static.rows import scoring_rows
from benchmarks.static.splits import load

pytestmark = pytest.mark.unit
ROOT = Path("benchmarks/static")


def test_converted() -> None:
    items, _ = load(ROOT, "dev")
    assert {p.stem for p in Path("benchmarks/ground_truth/agents").glob("*.yaml")} <= items.keys()
    if (ROOT / "items/challenge").exists():
        load(ROOT, "challenge")


@pytest.mark.parametrize("name", ["wget", "curl", "schema", "deny", "allowlist"])
def test_real_mutation(name: str) -> None:
    items, _ = load(ROOT, "dev")
    item = items[name]
    mode = MUTANTS[name]

    def tiers() -> dict:
        return {r.id: r.tier for r in scoring_rows(run(item.replay, mode), item, mode).rows}

    original = tiers()
    with mutation(name):
        assert tiers() != original, (name, mode)
    assert tiers() == original
