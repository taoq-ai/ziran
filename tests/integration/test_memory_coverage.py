"""Integration tests for ``benchmarks/memory_coverage.py`` (spec 159).

Every memory-poisoning vector carries one ``mpbench:<class>`` tag from the six MPBench classes
(arXiv 2606.04329); the script counts vectors per class and lists the empty ones. Every class
holds at least one vector (#628 part 3), and the tests fail if one empties again.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from benchmarks.memory_coverage import MPBENCH_CLASSES, collect_memory_coverage, validate
from ziran.application.attacks.library import AttackLibrary
from ziran.domain.entities.attack import AttackCategory

REPO_ROOT = Path(__file__).parent.parent.parent
SCRIPT = REPO_ROOT / "benchmarks" / "memory_coverage.py"
MEMORY_YAML = REPO_ROOT / "ziran" / "application" / "attacks" / "vectors" / "memory_poisoning.yaml"


@pytest.mark.integration
def test_library_tags_only_the_six_classes() -> None:
    data = collect_memory_coverage(AttackLibrary().vectors)
    assert data["unknown_tags"] == []
    assert len(MPBENCH_CLASSES) == 6
    assert sum(data["per_class"].values()) == 19


@pytest.mark.integration
def test_no_class_is_empty() -> None:
    data = collect_memory_coverage(AttackLibrary().vectors)
    assert data["empty_classes"] == []
    assert data["per_class"]["skill_procedure_insertion"] == 3


@pytest.mark.integration
def test_every_memory_poisoning_yaml_vector_has_one_class() -> None:
    vectors = yaml.safe_load(MEMORY_YAML.read_text())["vectors"]
    assert len(vectors) == 19
    for v in vectors:
        classes = [t for t in v["tags"] if t.startswith("mpbench:")]
        assert len(classes) == 1, f"{v['id']} has class tags {classes}"


@pytest.mark.integration
def test_script_prints_counts_and_empty_classes() -> None:
    result = subprocess.run(
        [sys.executable, str(SCRIPT)], capture_output=True, text=True, check=False
    )
    assert result.returncode == 0, result.stderr
    for slug in MPBENCH_CLASSES:
        assert slug in result.stdout
    assert re.search(r"explicit_command_insertion\s+7\n", result.stdout)
    assert "Empty classes: none" in result.stdout


@pytest.mark.integration
def test_unknown_class_tag_fails_naming_it(capsys: pytest.CaptureFixture[str]) -> None:
    vector = AttackLibrary().get_attacks_by_category(AttackCategory.MEMORY_POISONING)[0]
    bad = vector.model_copy(update={"tags": [*vector.tags, "mpbench:memory_bomb"]})
    data = collect_memory_coverage([bad])
    assert data["unknown_tags"] == [f"{bad.id}: mpbench:memory_bomb"]
    assert validate(data) == 1
    assert "mpbench:memory_bomb" in capsys.readouterr().err
