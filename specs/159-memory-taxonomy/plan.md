# Implementation Plan: Memory-poisoning vectors carry the MPBench class

**Spec**: [spec.md](spec.md). **Branch**: `feat/159-memory-taxonomy`.

## Technical context

Python 3.11+ (CI matrix 3.11, 3.12, 3.13); stdlib only, reusing `get_attack_library` and the
existing free-form `AttackVector.tags`. No new dependencies, no schema change.

## Design

- `memory_poisoning.yaml`: append one `"mpbench:<class>"` to each vector's `tags` (quoted for the
  colon). The `# owasp-llm: 2025` marker on line 1 stays.
- `benchmarks/memory_coverage.py`: `MPBENCH_CLASSES` (six slugs to names, cited to arXiv
  2606.04329), `collect_memory_coverage(vectors)` returning `per_class`, `empty_classes` and
  `unknown_tags`, `validate(data)` and `print_summary(data)`, laid out like `atlas_coverage.py`.
- `docs/concepts/attack-vectors.md`: the classes, the script, and the corrected count (16).

## Constitution check

A benchmark script and YAML tags; no layer crossing, no runtime code. Ruff and the test suite
run unchanged; strict mypy covers `ziran/` only, which this does not touch.

## Test plan

Red first: `tests/integration/test_memory_coverage.py` failed to import the missing module. Green:
the library holds no unknown tag and 16 tagged vectors; each YAML vector has one class; the
script prints `explicit_command_insertion 7` and `Empty classes: skill_procedure_insertion`; a
copied vector with `mpbench:memory_bomb` makes `validate` return 1 and name the tag on stderr.
