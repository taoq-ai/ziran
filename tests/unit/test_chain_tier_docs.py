from pathlib import Path

import pytest


@pytest.mark.unit
def test_single_migration():
    root = Path("docs/migration")
    page = root / "chain-tiers.md"
    for spec in range(180, 187):
        assert [p for p in root.glob("*.md") if f"(spec {spec})" in p.read_text()] == [page]
