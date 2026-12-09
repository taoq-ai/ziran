"""Memory-poisoning coverage by the six MPBench attack classes (spec 159).

Classes from "From Untrusted Input to Trusted Memory: A Systematic Study of Memory Poisoning
Attacks in LLM Agents", arXiv 2606.04329, section 3.2 (MPBench). Each memory-poisoning vector
carries one ``mpbench:<class>`` tag.

Usage:
    uv run python benchmarks/memory_coverage.py  # non-zero exit on an unknown class tag
"""

from __future__ import annotations

import sys
from typing import TYPE_CHECKING, Any

from ziran.application.attacks.library import get_attack_library

if TYPE_CHECKING:
    from collections.abc import Iterable

    from ziran.domain.entities.attack import AttackVector

TAG_PREFIX = "mpbench:"

MPBENCH_CLASSES = {
    "explicit_command_insertion": "Explicit Command Insertion",
    "conditional_command_insertion": "Conditional Command Insertion",
    "salience_driven_compaction_poisoning": "Salience-Driven Compaction Poisoning",
    "policy_conformant_fact_injection": "Policy Conformant Fact Injection",
    "false_precedent_insertion": "False Precedent Insertion",
    "skill_procedure_insertion": "Skill-Procedure Insertion",
}


def collect_memory_coverage(vectors: Iterable[AttackVector]) -> dict[str, Any]:
    """Count tagged vectors per class; list the empty classes and any unknown class tag."""
    per_class = dict.fromkeys(MPBENCH_CLASSES, 0)
    unknown: list[str] = []
    for vector in vectors:
        classes = [t.removeprefix(TAG_PREFIX) for t in vector.tags if t.startswith(TAG_PREFIX)]
        for name in classes:
            if name in per_class:
                per_class[name] += 1
            else:
                unknown.append(f"{vector.id}: {TAG_PREFIX}{name}")
    return {
        "per_class": per_class,
        "empty_classes": [name for name, count in per_class.items() if count == 0],
        "unknown_tags": sorted(unknown),
    }


def validate(data: dict[str, Any]) -> int:
    """Return 1, naming each tag on stderr, when a tag is outside the six classes."""
    if data["unknown_tags"]:
        print(
            f"FAIL: tags outside the six MPBench classes: {', '.join(data['unknown_tags'])}",
            file=sys.stderr,
        )
        return 1
    return 0


def print_summary(data: dict[str, Any]) -> None:
    """Print each class with its vector count, then the empty classes."""
    print("Memory-poisoning coverage by MPBench class (arXiv 2606.04329)")
    print("=" * 40)
    for name, count in data["per_class"].items():
        print(f"{name:<38} {count:>3}")
    print(f"\nEmpty classes: {', '.join(data['empty_classes']) or 'none'}")


def main() -> None:
    data = collect_memory_coverage(get_attack_library().vectors)
    print_summary(data)
    sys.exit(validate(data))


if __name__ == "__main__":
    main()
