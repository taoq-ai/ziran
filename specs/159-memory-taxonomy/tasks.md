# Tasks: Memory-poisoning vectors carry the MPBench class

Base: `origin/develop` @ 200086ed. Branch `feat/159-memory-taxonomy`. Test first: T001 runs red
before T002.

## Phase 1 - Tests

- [x] T001 `tests/integration/test_memory_coverage.py`: known tags only, one class per YAML
      vector, script output, unknown tag named.

## Phase 2 - Tags and script (FR-001 to FR-003)

- [x] T002 `benchmarks/memory_coverage.py`.
- [x] T003 Tag the 16 vectors in `memory_poisoning.yaml`.

## Phase 3 - Docs

- [x] T004 `docs/concepts/attack-vectors.md`: classes, script, count.
