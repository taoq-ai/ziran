# Implementation Plan: compliance crosswalk with a coverage gate

**Spec**: [spec.md](spec.md). **Branch**: `feat/166-compliance-mapping`.

## Technical context

Python 3.11+ (CI matrix 3.11, 3.12, 3.13); Pydantic v2 and the stdlib. No new dependencies.

## Design

- `ziran/domain/entities/compliance.py` (domain, imports only `attack.py` and Pydantic):
  `ComplianceFramework` (StrEnum), `ComplianceRow` (frozen Pydantic model: `ids`, `source`),
  `FRAMEWORK_SOURCES`, `FRAMEWORK_IDS` (NIST ids built from the per-category subcategory counts
  plus `GAI: <risk>`; `EU_AI_ACT_PROVISIONS`; `ISO_42001_CONTROLS`), `COMPLIANCE_CROSSWALK` keyed by
  OWASP id string. Rows that share a basis (LLM01 and ASI01; LLM03 and ASI04) share one dict.
- `crosswalk_problems(crosswalk=None)` and `compliance_ids(owasp_ids)` read the module global at call
  time, so a test can swap the crosswalk.
- `benchmarks/compliance_coverage.py`: `collect_compliance_coverage(vectors=None)` and
  `validate(data, strict)`, same shape and CLI as `atlas_coverage.py`.
- Docs: `docs/reference/benchmarks/compliance-mapping.md`, nav entry beside ATLAS.

## Constitution check

New domain module with no outward dependency; the benchmark script reads the application library as
`atlas_coverage.py` does. Strict mypy, ruff and coverage run unchanged.

## Test plan

Red first: `tests/unit/test_compliance_crosswalk.py` (shipped crosswalk clean, every OWASP id keyed,
dated sources, id list sizes, each failure named by row, LLM01 and ASI01 lookup, unknown id, docs
table equal to the code) and `tests/integration/test_compliance_coverage.py` (`--strict` on the
library, deterministic JSON, an orphan vector named and strict exit 1, a bad key named).
