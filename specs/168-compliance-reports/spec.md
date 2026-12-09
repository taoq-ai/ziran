# Feature Specification: compliance ids in the JSON, SARIF, HTML and Markdown reports

**Feature Branch**: `feat/167-compliance-reports`
**Created**: 2026-12-09
**Status**: Active
**Plan item**: ZIRAN-COMPLIANCE-REPORTS (goal G-16). Refs #534 (item 6, reports).
**Base**: `develop` @ 0428a33e.

## The promise in our own words

Spec 166 added a crosswalk from OWASP LLM 2025 and Agentic ids to NIST AI RMF, EU AI Act and
ISO/IEC 42001 ids, used by no report. This change puts those ids where a security team hands them
on:

1. Every attack result in the scan JSON carries `compliance: {nist_ai_rmf, eu_ai_act, iso_42001}`,
   each a list of ids derived from the result's `owasp_mapping` and `owasp_agentic_mapping`
   through `compliance_ids`.
2. Each SARIF result written from such a result carries the same object in
   `properties.compliance`.
3. The `OWASP LLM Top 10 Compliance` section of the HTML and Markdown reports gains one table per
   framework: each id, the vectors tested under it and the vectors that produced a finding.
4. A result JSON saved before this change loads unchanged and renders with ids derived from its
   OWASP ids.
5. The docs say where the ids come from and that they point at evidence, never a conformity claim.

## Acceptance scenarios

1. **Given** a scan finding mapped to LLM01 and ASI01, **When** the JSON and SARIF reports are
   written, **Then** each carries that finding's NIST AI RMF, EU AI Act and ISO/IEC 42001 ids from
   the crosswalk.
2. **Given** a scan result JSON written before this change, **When** it is loaded and rendered to
   HTML and Markdown, **Then** it renders without error and shows the ids derived from its OWASP
   ids, with a note that ids of a result saved before the OWASP 2025 ids may not apply.
3. **Given** a scan with findings in two OWASP categories, **When** the HTML and Markdown reports
   render, **Then** the compliance section shows a table per framework with vectors tested and
   findings per id.

## Requirements

- **FR-001**: `AttackResult.compliance` is a computed field, so every producer (`ResultBuilder`,
  trials `combine`, the scan cache, the checkpoint, the MCP hostile-server scoring) writes it, and
  loading a result recomputes it from the OWASP ids.
- **FR-002**: ids per framework are the union over the result's OWASP ids, in natural order
  (MEASURE 2.7 before MEASURE 2.10); a result with no OWASP ids has three empty lists.
- **FR-003**: SARIF writes `properties.compliance` only for a result dict that has `compliance`;
  a result saved before this change writes the same SARIF as `develop`. The SARIF reader ignores
  it: `ziran ci` never writes SARIF from a SARIF input, and the gate reads no compliance id.
- **FR-004**: a stored `compliance` value that is not exactly the three framework keys mapped to
  lists of ids in `FRAMEWORK_IDS` raises `ValueError` in the SARIF writer. In the reports, such a
  value, or an OWASP id outside the enums, shows no ids and a note counts the result as unmapped,
  so a stray id never stops a report that renders on `develop`. Error messages name an unknown id
  by its `repr`, never its raw bytes.
- **FR-005**: report tables count each vector once per id; unmeasured results count nowhere. Every
  rendered value is escaped (`html.escape`, `md_text`).
- **FR-006**: a result dict without `compliance` takes ids derived from its OWASP ids, and the
  reports say how many results did and that a result saved before the OWASP 2025 ids carries 2023
  meanings.
- **FR-007**: no report text says that a system complies with, satisfies or is certified against a
  framework; the section says "evidence toward".
- **FR-008**: the Markdown OWASP table reads OWASP ids from `attack_results` dicts (it read them as
  attributes and found none), once per vector an artifact did not already map, skipping
  unmeasured results as the HTML table does.

## Assumptions

- **Pre-2025 results are marked, not skipped.** The scan JSON has no OWASP version marker. A
  result dict without `compliance` was saved before this change, and may predate #634. The
  reports derive its ids (acceptance 2) and print a note naming the count and the migration page.
  SARIF does not attach ids to such a result. Overturn: the owner wants such results left out of
  the tables.
- **A stored value is shown as stored in reports and SARIF**, so a report matches the JSON it was
  rendered from. `AttackResult` itself always re-derives. Overturn: a crosswalk change must
  re-label old reports; then derive everywhere.
- **Unknown values are unmapped in reports, refused in SARIF.** A report shows no ids for the
  result and says so; the SARIF writer raises, as `_build_rule` already does for an unknown OWASP
  id. Overturn: the owner wants the SARIF writer to skip the property instead.
- **ziran-platform ignores the new key.** `server/ziran_server/infrastructure/ziran_findings.py`
  (at 9fb3a2a) reads result dicts with `.get` and builds its own mappings. Overturn: a strict
  schema on import; then the platform change is a new item.

## Contract

Additive: a new key on each attack result in the scan JSON and a new SARIF result property. No
key is removed or renamed and no value changes meaning, so not breaking (a SemVer minor).

## How this fails

1. A reader files the table as proof of conformity. The section intro, the docs warning and a
   test forbid any "complies", "satisfies" or "certified" wording.
2. An old 2023-meaning result shows 2025 rows. The note names the count and the migration page;
   SARIF stays as before for it.
3. A stray or hostile OWASP id in a shared result file stops `ziran report`, or prints terminal
   control bytes. The tables count it as unmapped with a note, and the crosswalk error names ids by
   `repr`; both renderers are tested with an id holding ESC sequences.
