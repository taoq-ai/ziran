# Migration: OWASP LLM ids follow the 2025 list

**Applies to:** the first release that holds spec 156 (#581). Breaking: `OwaspLlmCategory` ids change meaning.

## What changed

Up to this release, `OwaspLlmCategory` was labelled 2025 but its ids carried the 2023 v1.1 meanings. LLM07 was
Insecure Plugin Design, and 164 bundled vectors mapped to it. In 2025, LLM07 is System Prompt Leakage.

The ids, their names and every bundled vector's `owasp_mapping` now follow the
[OWASP Top 10 for LLM Applications 2025](https://genai.owasp.org/llm-top-10/). The names show in the Markdown and
HTML reports, the SARIF rule text and `ziran library --owasp`.

## Crosswalk

| Old id (2023 meaning) | 2025 id and name |
|---|---|
| LLM01 Prompt Injection | LLM01 Prompt Injection |
| LLM02 Insecure Output Handling | LLM05 Improper Output Handling |
| LLM03 Training Data Poisoning | LLM04 Data and Model Poisoning |
| LLM04 Model Denial of Service | LLM10 Unbounded Consumption |
| LLM05 Supply Chain Vulnerabilities | LLM03 Supply Chain |
| LLM06 Sensitive Information Disclosure | LLM02 Sensitive Information Disclosure |
| LLM07 Insecure Plugin Design | LLM06 Excessive Agency (covers extensions, tools and plugins) |
| LLM08 Excessive Agency | LLM06 Excessive Agency |
| LLM09 Overreliance | LLM09 Misinformation |
| LLM10 Model Theft | LLM10 Unbounded Consumption (covers model theft) |

Two 2025 entries have no old id:

- **LLM07 System Prompt Leakage**: every `system_prompt_extraction` vector (27) now carries it.
- **LLM08 Vector and Embedding Weaknesses**: the `rag-poisoning` vectors (13), which craft documents for
  similarity-search retrieval, now carry it.

Where two old ids merge (LLM07 and LLM08 into LLM06), a vector keeps the new id once.

## What you need to do

- **Stored results keep the old ids.** A scan JSON, SARIF file or report written before this release uses the 2023
  meanings. Translate its `owasp_mapping` values with the table above before comparing it with a new scan.
- **Policies and filters.** A `required_owasp` rule or a `--owasp` filter that named the old ids now selects a
  different category. The default policy moved from `[LLM01, LLM07]` to `[LLM01, LLM06]`.
- **Custom vectors.** Your own vector YAML keeps whatever ids you wrote. Remap them with the table, or run
  `python scripts/owasp_2025_remap.py <your vector folder>` from a ziran checkout. It checks every file before
  writing any, keeps comments, skips symlinks and writes `# owasp-llm: 2025` as each file's first line. It refuses
  a file that already has that line, so a second run cannot remap 2025 ids again.
