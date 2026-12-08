# Implementation Plan: OWASP LLM ids follow the 2025 list

**Spec**: [spec.md](spec.md). **Branch**: `feat/581-owasp-2025`.

## Technical context

Python 3.11+ (CI matrix 3.11, 3.12, 3.13); PyYAML and the stdlib `re`. No new dependencies.

## Design

- `ziran/domain/entities/attack.py`: same ten enum members, new docstrings and names. Keeping the
  member names keeps every import and serialized value valid; only the meaning moves.
- `scripts/owasp_2025_remap.py`: parse each vector file with `yaml.safe_load` for the expected
  mapping (crosswalk, plus LLM07 by category and LLM08 by tag), then rewrite the text line by line
  so comments and layout stay, then reload and compare. Run once; the result is committed.
- Consumers found by `grep -rE 'LLM0[0-9]|LLM10'`: SARIF and Markdown already read
  `OWASP_LLM_DESCRIPTIONS`; the HTML report drops its private 2023 table and reads it too. The
  default policy, dynamic vector config and generator, skill CVE notes, pentest-eval ground truth
  and type map, examples 05 to 07 and docs are remapped with the same crosswalk.
- Coverage figures regenerate with `benchmarks/generate_all.py`.
- Release note: `docs/migration/owasp-2025.md` and the commit's BREAKING CHANGE footer.

## Constitution check

Domain entity change with no new layer crossing (the HTML report already imports domain
entities). Strict mypy, ruff and the coverage gate run unchanged.

## Test plan

Red first: `tests/unit/test_owasp_mapping.py` (2025 names, LLM07 and LLM08 sets, YAML id range and
uniqueness, SARIF and HTML labels), `tests/unit/test_reports.py` (Markdown label),
`tests/integration/test_owasp_full_coverage.py` and `tests/unit/test_model_dos.py` (moved ids).
Then the enum change, the script run and the consumers (green). A script test runs `rewrite` on an
inline, a block and a commented list. `python -m benchmarks.pentest_regression` stays at 3 caught.
