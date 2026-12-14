# Implementation Plan: compliance ids in the reports

**Spec**: [spec.md](spec.md). **Branch**: `feat/167-compliance-reports`.

## Technical context

Python 3.11+ (CI matrix 3.11, 3.12, 3.13); Pydantic v2 `computed_field`, stdlib `re`. No new
dependencies.

## Design

- `ziran/domain/entities/compliance.py`: `framework_ids(owasp_ids)` (per framework key, the union
  of row ids in natural order), `checked_ids(value)` (validates a stored value, `ValueError`
  otherwise), `natural_key`.
- `ziran/domain/entities/attack.py`: `AttackResult.compliance` computed field; imports
  `framework_ids` inside the property, since `compliance.py` imports `attack.py`.
- Every place a result is merged, rebuilt or re-rendered:
  - `ResultBuilder`, `combine` (trials), `CacheEntry`, the checkpoint and MCP scoring dump or copy
    an `AttackResult`, so the computed field covers them.
  - `sarif._build_result` writes the stored value; `campaign_from_sarif` ignores it (no caller
    writes SARIF from it, and the gate reads no compliance id).
  - `reports.compliance_tables` (shared by Markdown and HTML) uses the stored value, else derives
    and counts the result as older.
- Markdown: the tables follow the OWASP table under the same heading; the heading shows when
  either has rows. HTML: `_build_compliance_html` appends to the OWASP section.
- Docs: `docs/guides/interpreting-results.md#compliance-ids`, the stale line in
  `compliance-mapping.md`, the `docs/index.md` comparison row.

## Constitution check

The domain helpers have no I/O. Application and interface code import the domain only. Strict
mypy, ruff and the coverage floor run unchanged.

## Test plan

Red first: `tests/unit/test_compliance_reports.py` (JSON ids, natural order, old result load,
cache and trials, ResultBuilder and MCP scoring, `checked_ids` refusals, SARIF write for a finding
and a review note, old SARIF unchanged, the reader ignoring the ids, forged and unknown values
rendered unmapped, table counts and order, unmeasured skipped, Markdown and
HTML tables, old result marked, Markdown OWASP from dicts and deduplicated, no conformity words).
`test_trials.py::test_one_trial_is_todays_output` updated for the new SARIF property.
