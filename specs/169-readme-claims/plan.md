# Implementation Plan: README and docs claims backed by tests

**Spec**: [spec.md](spec.md) | **Tasks**: [tasks.md](tasks.md)

## Technical context

Python 3.11+ (CI matrix 3.11, 3.12, 3.13); stdlib `re` and `pathlib`, no new dependencies. No
source under `ziran/` changes.

## Design

One test file, `tests/unit/test_readme_claims.py`, in the style of `test_doc_counts.py`
(spec 115): anchored phrases per doc, compared with live counts.

- `_live_counts` reads the pattern count from `ChainPatternRegistry.default()`, the vector,
  OWASP and ATLAS counts from the session `AttackLibrary`, the enum sizes, and `EncodingType`.
- `_count_problems(live)` lists each phrase that is missing or disagrees. Taking the counts as an
  argument lets `test_a_drifted_count_fails` raise each by one and see a failure.
- `_what_it_finds` and `_comparison_rows` cut the README section and the comparison table;
  `_missing_tests` requires at least one test link per claim and that each linked file exists.

## Docs

README.md (count, test links), SKILL.md (count, campaign wording, experimental agent),
docs/index.md (counts, how-it-works wording, interception sentence, table links and rows),
docs/concepts/tool-chains.md (count and a link to the YAML), docs/community/roadmap.md (no count
on the v0.1 milestone), docs/concepts/agent-security-landscape.md (experimental agent).

## Constitution check

Tests and docs only; no layer, type or dependency changes.
