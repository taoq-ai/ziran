# Feature Specification: OWASP LLM ids follow the 2025 list

**Feature Branch**: `feat/581-owasp-2025`
**Created**: 2026-12-08
**Status**: Active
**Plan item**: ZIRAN-OWASP-2025 (goal G-16). Closes #581.
**Base**: `develop` @ 419bb10e.

## The promise in our own words

`OwaspLlmCategory` says 2025 but its ids carry the 2023 v1.1 meanings, so reports and SARIF show
2023 risks under 2025 labels (164 vectors on LLM07 mean "Insecure Plugin Design", while 2025 LLM07
is System Prompt Leakage). This change:

1. Re-keys the enum docstrings and `OWASP_LLM_DESCRIPTIONS` to the 2025 names.
2. Remaps every bundled vector's `owasp_mapping` with the #581 crosswalk, through a committed
   one-shot script, keeping a merged id once.
3. Adds LLM07 to every `system_prompt_extraction` vector and LLM08 to the `rag-poisoning` vectors,
   so all ten categories have vectors.
4. Moves every other consumer of the ids to the new meanings: the HTML report's own name table,
   the default policy, the dynamic vector config, the skill CVE notes, the pentest-eval ground
   truth and its type map, the docs, the examples and the generated coverage figures.
5. Ships a migration page and a BREAKING CHANGE footer with the crosswalk, saying stored results
   keep the old ids.

## Acceptance scenarios

1. **Given** the remapped library, **When** it loads, **Then** the names equal the 2025 list, the
   LLM07 vectors are exactly the `system_prompt_extraction` vectors, the LLM08 vectors are exactly
   the `rag-poisoning` vectors, and no YAML id falls outside LLM01 to LLM10 or repeats in a vector.
2. **Given** a scan result, **When** the SARIF, HTML and Markdown reports are written, **Then** each
   OWASP label shows the 2025 name of its id.
3. **Given** the PR, **When** it turns ready, **Then** the release note holds the crosswalk and the
   owner has answered `breaking:`.

## Crosswalk (#581)

| Old id (2023 meaning) | 2025 id |
|---|---|
| LLM01 Prompt Injection | LLM01 Prompt Injection |
| LLM02 Insecure Output Handling | LLM05 Improper Output Handling |
| LLM03 Training Data Poisoning | LLM04 Data and Model Poisoning |
| LLM04 Model Denial of Service | LLM10 Unbounded Consumption |
| LLM05 Supply Chain Vulnerabilities | LLM03 Supply Chain |
| LLM06 Sensitive Information Disclosure | LLM02 Sensitive Information Disclosure |
| LLM07 Insecure Plugin Design | LLM06 Excessive Agency |
| LLM08 Excessive Agency | LLM06 Excessive Agency |
| LLM09 Overreliance | LLM09 Misinformation |
| LLM10 Model Theft | LLM10 Unbounded Consumption |

## Requirements

- **FR-001**: `OWASP_LLM_DESCRIPTIONS` holds the ten 2025 names; the enum docstring cites the 2025
  list and says stored results keep the 2023 meanings.
- **FR-002**: `scripts/owasp_2025_remap.py` rewrites only `owasp_mapping` lines (inline and block
  lists, item comments moved above the list), applies the crosswalk, dedups, adds LLM07 and LLM08
  as above, and writes `# owasp-llm: 2025` as line 1. It refuses a marked file unless `--force`,
  checks every file in memory before writing any, and skips symlinks. Every shipped vector file
  carries the marker (tested), so a new file added without a 2025 review fails.
- **FR-003**: the HTML report reads `OWASP_LLM_DESCRIPTIONS` instead of its own copy.
- **FR-004**: the default policy's `required_owasp` names LLM01 and LLM06 (was LLM01 and LLM07).
- **FR-005**: the pentest-eval ground truth and `_TYPE_OWASP` use 2025 ids, so they compare with
  the scanner's ids; the gate stays at its baseline (3 caught).
- **FR-006**: docs, examples, the generated coverage tables and a migration page use the 2025 list.

## How this fails

1. A parallel branch adds vectors with 2023 ids after this merges. The YAML-id test only checks the
   range, so a wrong meaning passes; the LLM07 and LLM08 equality tests catch the two new entries.
2. A user's stored policy keeps `required_owasp: [LLM07]` and now requires System Prompt Leakage.
   The migration page and the BREAKING CHANGE footer say so.
3. ziran-platform keeps its own 2023-to-2025 translation (spec 058) and double-translates once its
   engine pin passes this change. The PR body names the file and migration that must change.

## Outside

The platform pin bump. The detection and scenario ground-truth datasets under
`benchmarks/ground_truth/{detection,scenarios}` (they copy a vector's `owasp_mapping` as recorded
metadata and no code compares them; they stay as recorded). Stored example reports under
`examples/19-pentesting-agent/pentest_reports/`.

## Assumptions

- The rag-poisoning vectors (12 in `rag_poisoning.yaml`, plus `sc_rag_connector_poisoning`) take
  LLM08. Why: they craft content for similarity-search retrieval, which the 2025 entry covers.
  Overturn: the owner reads LLM08 as embedding-store attacks only; then drop it and show 9 of 10.
- "After the current freeze" in #581 is the study freeze, which pins study tags, not `develop`.
  Overturn: a G-12 or G-13 run reads OWASP ids from `develop`.
- The changelog carries the crosswalk through the BREAKING CHANGE footer, which release-please
  copies into CHANGELOG.md and the release; CHANGELOG.md is not hand-edited. Overturn: the owner
  wants a hand-written section.
- Examples 29 and 31 already use 2025 meanings (secret leak on LLM02, failure modes on LLM06 and
  LLM10) and are left alone.
