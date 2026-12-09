# Feature Specification: NIST AI RMF, EU AI Act and ISO/IEC 42001 crosswalk with a coverage gate

**Feature Branch**: `feat/166-compliance-mapping`
**Created**: 2026-12-09
**Status**: Active
**Plan item**: ZIRAN-COMPLIANCE-MAP (goal G-16). Refs #534 (item 6, mappings).
**Base**: `develop` @ 61d7ecdb.

## The promise in our own words

Every vector already carries OWASP LLM 2025 ids (#634) and OWASP Agentic ids (#538). This change
adds a crosswalk keyed by those 20 ids that lists, per framework, the NIST AI RMF, EU AI Act and
ISO/IEC 42001 ids a finding is evidence toward, each with the quoted passage it rests on. So a
security team can file a scan result against a named control without any vector YAML change.

1. `ziran/domain/entities/compliance.py`: Python dicts like `ATLAS_TECHNIQUE_TO_TACTIC`. Per OWASP
   id and framework, a `ComplianceRow(ids, source)`. The valid ids per framework, the sources with
   retrieval dates, `compliance_ids()` and `crosswalk_problems()`.
2. `benchmarks/compliance_coverage.py`, modelled on `atlas_coverage.py`: per-framework vector
   coverage, cited ids, per-ASI vector counts; `--json` and `--strict`.
3. A docs page with the crosswalk and sources, saying a mapping points at evidence for a control,
   never a conformity claim.

Outside: report and SARIF output (ZIRAN-COMPLIANCE-REPORTS); per-vector overrides.

## Acceptance scenarios

1. **Given** the built-in library, **When** `benchmarks/compliance_coverage.py --strict` runs,
   **Then** it exits 0, every vector maps to at least one id in each framework, and every ASI id
   has a vector.
2. **Given** a test vector whose OWASP ids have no crosswalk row, **When** the coverage test runs,
   **Then** it names that vector and `--strict` exits non-zero.
3. **Given** a crosswalk row whose target id is not in its framework's id list, or that has no
   source, **When** the unit test loads the crosswalk, **Then** it fails naming the row.
4. **Given** LLM01 and ASI01, **When** `compliance_ids` runs, **Then** it returns the ids their rows
   list in each framework, with each row's source.

## Requirements

- **FR-001**: every OWASP LLM 2025 and Agentic id has a row in all three frameworks, with at least
  one id and a non-blank source; every key is a valid OWASP id; every id is in `FRAMEWORK_IDS`.
- **FR-002**: `FRAMEWORK_IDS` holds the 72 AI RMF 1.0 subcategories and the 12 NIST AI 600-1 risks,
  the four EU AI Act provisions checked against EUR-Lex, and the 38 ISO/IEC 42001 Annex A controls.
- **FR-003**: `compliance_ids` raises `ValueError` naming an id outside the OWASP lists.
- **FR-004**: the coverage script's JSON is byte-identical across runs; without `--strict` it
  reports gaps on stderr and exits 0; with `--strict` it exits 1 on any gap.
- **FR-005**: ISO entries carry the control id and a title in our own words, never the standard's
  text. No row says a vector satisfies or complies with a framework.
- **FR-006**: every quoted passage in a row source appears in `tests/fixtures/compliance_excerpts.json`, which stores only the surrounding sentences per source with its URL, sha256, retrieval date and reuse terms (NIST: US government work; EUR-Lex: Decision 2011/833/EU). The framework key for ISO is `iso_42001`, the name ZIRAN-COMPLIANCE-REPORTS uses.

## Sources

| Framework | Source | Retrieved | sha256 of the copy read |
|---|---|---|---|
| NIST AI RMF | NIST AI 100-1, AI RMF 1.0, January 2023, https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.100-1.pdf | 2026-12-09 | 7576edb531d9848825814ee88e28b1795d3a84b435b4b797d3670eafdc4a89f1 |
| NIST GAI profile | NIST AI 600-1, July 2024, https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.600-1.pdf | 2026-12-09 | 6e73620ab6b64e90ef2c04bf0e0d6246185a2f4b1b13cab0df494496cff89b6a |
| EU AI Act | Regulation (EU) 2024/1689, OJ L 12.7.2024, CELEX 32024R1689, read through the Publications Office (cellar dc8116a1-3fe6-11ef-865a-01aa75ed71a1) | 2026-12-09 | 8f0b656302f9864cc87e040c371f209a9d65ae1a6cecc25ca5eb737e872d721a (XHTML) |
| EU AI Act amendment | Regulation (EU) 2026/1744 (Digital Omnibus on AI), OJ L 24.7.2026, CELEX 32026R1744 (cellar b459c07f-86fb-11f1-bf5e-01aa75ed71a1). Amends neither Article 14 nor Article 15; adds Article 42(3) on Regulation (EU) 2024/2847. | 2026-12-09 | 9d754652b867722807e4219c85912ce354233e58a1b4eb8c7752b4d1922993db (XHTML) |
| ISO/IEC 42001 | NIST, AI RMF to ISO/IEC FDIS 42001 crosswalk, https://airc.nist.gov/docs/NIST_AI_RMF_to_ISO_IEC_42001_Crosswalk.pdf, lists all 38 Annex B guidance clauses B.2.2 to B.10.4 (one per Annex A control). The standard itself is paid and was not read. | 2026-12-09 | 170efdf7be08a988213b54fb8293f3ea67f0627aff6f0541052dfbb0744afed3 |

Every quoted passage in `compliance.py` was copied from these texts; the 72 subcategory ids were
counted from NIST AI 100-1 (`grep -oE '(GOVERN|MAP|MEASURE|MANAGE) [0-9]+\.[0-9]+' | sort -u`).

## Considered and left unmapped

- EU AI Act Art. 55(1)(a) and (d): bind providers of general-purpose AI models with systemic risk,
  not the deployed systems ziran tests.
- EU AI Act Art. 14(4)(e) and Art. 12: no vector tests a stop procedure or logging.
- NIST GOVERN 6.1, MAP 4.1, MANAGE 3.1 for supply chain: policy and monitoring subcategories a scan
  result does not measure.

## How this fails

1. A row reads as a compliance claim. A reader files a passing scan as proof of Art. 15(5). The
   docs warning, the module docstring and the coverage summary title say evidence, not conformity.
2. The FDIS numbering differs from the published ISO/IEC 42001:2023 for a cited control (A.6.2.4,
   A.6.2.6, A.7.5, A.8.2, A.9.4, A.10.3). The row then points at the wrong control. Listed as an
   assumption; the owner's copy of the standard settles it.
3. A new OWASP id or a new framework id lands without a row. `crosswalk_problems` and the strict
   gate fail CI, naming the key or vector.

## Assumptions

- A crosswalk at OWASP-id level is precise enough, since the frameworks do not name attack
  techniques. Overturn: the owner wants per-vector overrides like `AGENTIC_DEFAULTS` (a later item).
- Annex A control ids equal the FDIS crosswalk's Annex B clause numbers (B.x for A.x). Why: Annex B
  is the guidance for each Annex A control, numbered the same, and all 38 ids appear. Overturn: the
  published standard numbers a cited control differently.
- The crosswalk lives in Python dicts, as the item and the ATLAS tables do, not in a YAML data file.
  Why: the item names `compliance.py` and the pattern it follows; no loader would be reused. Overturn:
  the owner wants operator-editable crosswalk files.
- The EU AI Act rows cite Article 14 and 15 obligations of high-risk systems. Whether a target is
  high-risk is not ziran's call; the docs say so.
