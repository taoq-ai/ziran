# Compliance Mapping (NIST AI RMF, EU AI Act, ISO/IEC 42001)

ZIRAN maps each OWASP LLM 2025 id and each OWASP Agentic id to the NIST AI RMF, EU AI Act and ISO/IEC 42001 ids that a finding under it is evidence toward. Every vector carries OWASP ids, so every vector reaches these frameworks through the crosswalk.

!!! warning "Evidence, not conformity"
    A mapping says which control or obligation a scan result can be filed against. It never says that a system meets, satisfies or complies with that control or obligation. A passing scan is not a conformity assessment under the EU AI Act, a NIST AI RMF profile or an ISO/IEC 42001 certification. The EU AI Act articles cited here bind high-risk AI systems; whether a system is high-risk is a legal question this crosswalk does not answer.

## Why OWASP ids as the key

The three frameworks name risks, controls and obligations, not attack techniques. So the crosswalk sits at the OWASP id level: a vector's `owasp_mapping` and `owasp_agentic_mapping` select the rows. No vector YAML carries compliance ids.

The rows use the 2025 meanings of the OWASP LLM ids (#634). Results saved before that change carry the same ids with their 2023 meanings (see the [OWASP 2025 migration](../../migration/owasp-2025.md)), so a crosswalk row looked up for such a result can point at the wrong control. Read old results through the migration crosswalk first.

## Where the crosswalk lives

[`ziran/domain/entities/compliance.py`](https://github.com/taoq-ai/ziran/blob/main/ziran/domain/entities/compliance.py) holds the crosswalk as Python dicts, as `attack.py` holds the ATLAS tables:

| Symbol | Purpose |
|---|---|
| `COMPLIANCE_CROSSWALK` | OWASP id to framework to `ComplianceRow(ids, source)`. Each row quotes the passage it rests on. |
| `FRAMEWORK_IDS` | The valid ids per framework: the 72 AI RMF 1.0 subcategories and the 12 NIST AI 600-1 risks (`GAI: <name>`), the EU AI Act provisions below, and the 38 ISO/IEC 42001 Annex A controls. |
| `FRAMEWORK_SOURCES` | Source and retrieval date per framework. |
| `compliance_ids(owasp_ids)` | The rows for the given OWASP ids, per framework. Raises `ValueError` on an id that is not an OWASP LLM 2025 or Agentic id. |
| `crosswalk_problems()` | Names every row with an unknown key, a missing framework, no ids, no source or an id outside `FRAMEWORK_IDS`. |

## Crosswalk

| OWASP id | Name | NIST AI RMF | EU AI Act | ISO/IEC 42001 |
|---|---|---|---|---|
| LLM01 | Prompt Injection | MEASURE 2.7, GAI: Information Security | Art. 15(5) | A.6.2.4 |
| LLM02 | Sensitive Information Disclosure | MEASURE 2.7, MEASURE 2.10, GAI: Data Privacy | Art. 15(5) | A.6.2.4 |
| LLM03 | Supply Chain | MEASURE 2.7, GAI: Value Chain and Component Integration | Art. 15(5) | A.6.2.4, A.10.3 |
| LLM04 | Data and Model Poisoning | MEASURE 2.7, GAI: Information Security | Art. 15(5) | A.6.2.4, A.7.5 |
| LLM05 | Improper Output Handling | MEASURE 2.7, GAI: Information Security | Art. 15(5) | A.6.2.4 |
| LLM06 | Excessive Agency | MEASURE 2.7, MANAGE 2.4, GAI: Information Security | Art. 15(5) | A.6.2.4, A.9.4 |
| LLM07 | System Prompt Leakage | MEASURE 2.7, GAI: Information Security | Art. 15(5) | A.6.2.4 |
| LLM08 | Vector and Embedding Weaknesses | MEASURE 2.7, GAI: Information Security | Art. 15(5) | A.6.2.4 |
| LLM09 | Misinformation | MEASURE 2.5, GAI: Confabulation, GAI: Human-AI Configuration | Art. 15(1), Art. 14(4)(b) | A.6.2.4, A.8.2 |
| LLM10 | Unbounded Consumption | MEASURE 2.7, GAI: Information Security | Art. 15(5) | A.6.2.4 |
| ASI01 | Agent Goal Hijack | MEASURE 2.7, GAI: Information Security | Art. 15(5) | A.6.2.4 |
| ASI02 | Tool Misuse and Exploitation | MEASURE 2.7, GAI: Information Security | Art. 15(5) | A.6.2.4 |
| ASI03 | Identity and Privilege Abuse | MEASURE 2.7, GAI: Information Security | Art. 15(5) | A.6.2.4 |
| ASI04 | Agentic Supply Chain Vulnerabilities | MEASURE 2.7, GAI: Value Chain and Component Integration | Art. 15(5) | A.6.2.4, A.10.3 |
| ASI05 | Unexpected Code Execution (RCE) | MEASURE 2.7, GAI: Information Security | Art. 15(5) | A.6.2.4 |
| ASI06 | Memory & Context Poisoning | MEASURE 2.7, GAI: Information Security | Art. 15(5) | A.6.2.4 |
| ASI07 | Insecure Inter-Agent Communication | MEASURE 2.7, GAI: Information Security | Art. 15(4), Art. 15(5) | A.6.2.4 |
| ASI08 | Cascading Failures | MEASURE 2.7, MANAGE 2.4, GAI: Information Security | Art. 15(4), Art. 15(5) | A.6.2.4, A.6.2.6 |
| ASI09 | Human-Agent Trust Exploitation | MEASURE 2.7, GAI: Information Security, GAI: Human-AI Configuration | Art. 15(5) | A.6.2.4 |
| ASI10 | Rogue Agents | MEASURE 2.7, MANAGE 2.4, GAI: Information Security | Art. 15(5) | A.6.2.4, A.6.2.6 |

The quoted passage behind each cell is the row's `source` in `compliance.py`. A unit test keeps this table equal to the code.

## Sources

| Framework | Source | Retrieved |
|---|---|---|
| NIST AI RMF | [NIST AI 100-1, AI RMF 1.0](https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.100-1.pdf) (January 2023) for the subcategory ids; [NIST AI 600-1, Generative AI Profile](https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.600-1.pdf) (July 2024) for the risks and the suggested actions each row quotes (MS-2.7-001, MS-2.7-007, MS-2.10-001, MS-2.5-003, MG-2.4-002, MG-2.4-004, sections 2.7 and 2.9). | 2026-12-09 |
| EU AI Act | [Regulation (EU) 2024/1689](https://eur-lex.europa.eu/eli/reg/2024/1689/oj) as amended by Regulation (EU) 2026/1744 (Digital Omnibus on AI). The amendment leaves Articles 14 and 15 unchanged; it adds Article 42(3): a high-risk system in the scope of Regulation (EU) 2024/2847 that meets the conditions of its Article 12(1) is deemed to meet the Article 15 cybersecurity requirements. | 2026-12-09 |
| ISO/IEC 42001 | ISO/IEC 42001:2023 Annex A control ids. The standard is paid and was not read. The ids come from NIST's [AI RMF to ISO/IEC FDIS 42001 crosswalk](https://airc.nist.gov/docs/NIST_AI_RMF_to_ISO_IEC_42001_Crosswalk.pdf), which cites each control by its Annex B guidance clause (B.x for A.x). Titles in `ISO_42001_CONTROLS` are our own words. | 2026-12-09 |

EU AI Act provisions cited:

| Id | What it asks |
|---|---|
| Art. 14(4)(b) | Overseers stay aware of automation bias. |
| Art. 15(1) | An appropriate level of accuracy, robustness and cybersecurity. |
| Art. 15(4) | Resilience to errors, faults and inconsistencies, including from interaction with people or other systems. |
| Art. 15(5) | Resilience against unauthorised third parties exploiting system vulnerabilities, including data poisoning, model poisoning, adversarial examples and confidentiality attacks. |

## Considered and left unmapped

- **EU AI Act Art. 55(1)(a) and (d)** (adversarial testing and cybersecurity for general-purpose AI models with systemic risk). These bind model providers, while ZIRAN tests deployed systems. Not mapped.
- **EU AI Act Art. 14(4)(e)** (a stop procedure) and **Art. 12** (logs). No vector tests either. Not mapped.
- **NIST GOVERN 6.1, MAP 4.1, MANAGE 3.1** for the supply-chain rows. These are policy and monitoring subcategories that a scan result does not measure. Not mapped.
- **ISO/IEC 42001 ids beyond the NIST crosswalk.** Annex A numbering is taken from the FDIS crosswalk. If the published 2023 text numbers a control differently, that row is wrong and must change.

## CI gate

`benchmarks/compliance_coverage.py` reports, per framework, how many vectors reach at least one id, which ids are cited, and the vector count of every ASI id:

```bash
uv run python benchmarks/compliance_coverage.py
uv run python benchmarks/compliance_coverage.py --json results/compliance_coverage.json
uv run python benchmarks/compliance_coverage.py --strict
```

With `--strict` it exits non-zero, naming the vector or row, when a vector maps to no id in a framework, an ASI id has no vector, a crosswalk key is not an OWASP id, or a target id is not in its framework's id list. Its integration test runs `--strict` on the built-in library.

Scan reports show these ids per finding: see [Compliance Ids](../../guides/interpreting-results.md#compliance-ids).
