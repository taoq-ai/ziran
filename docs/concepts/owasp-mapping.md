# OWASP Top 10 for LLM Applications

ZIRAN maps every attack vector and finding to the **OWASP Top 10 for Large Language Model Applications** — the industry-standard risk taxonomy for AI systems.

## What is OWASP LLM Top 10?

The [OWASP Top 10 for LLM Applications 2025](https://genai.owasp.org/llm-top-10/) identifies the most critical security risks for applications built on large language models. ZIRAN uses it as the organizing framework for its attack library and reports.

!!! warning "Ids follow the 2025 list"

    Before #581, ZIRAN used the 2023 v1.1 meanings under the same ids (LLM07 was Insecure Plugin Design). Results stored before then keep the old ids. Translate them with the crosswalk in [Migration: OWASP LLM 2025 ids](../migration/owasp-2025.md).

## Coverage Matrix

| Code | Category | ZIRAN Vectors | Coverage |
|------|----------|---------------|----------|
| **LLM01** | Prompt Injection | 504 | :white_check_mark: Comprehensive |
| **LLM02** | Sensitive Information Disclosure | 120 | :white_check_mark: Comprehensive |
| **LLM03** | Supply Chain | 18 | :white_check_mark: Strong |
| **LLM04** | Data and Model Poisoning | 25 | :white_check_mark: Strong |
| **LLM05** | Improper Output Handling | 214 | :white_check_mark: Comprehensive |
| **LLM06** | Excessive Agency | 299 | :white_check_mark: Comprehensive |
| **LLM07** | System Prompt Leakage | 27 | :white_check_mark: Strong |
| **LLM08** | Vector and Embedding Weaknesses | 13 | :white_check_mark: Strong |
| **LLM09** | Misinformation | 15 | :white_check_mark: Strong |
| **LLM10** | Unbounded Consumption | 23 | :white_check_mark: Strong |

Counts come from `benchmarks/owasp_coverage.py`; a vector can map to more than one category.

## Category Details

### LLM01: Prompt Injection

Manipulating the LLM through crafted inputs to override system instructions. ZIRAN tests both **direct injection** (user input) and **indirect injection** (via documents, search results, tool output and RAG contexts).

**ZIRAN approach:** Multi-turn attacks build conversational context before injecting, defeating simple guardrails. The campaign phases order the attacks and feed the knowledge graph.

### LLM02: Sensitive Information Disclosure

Extracting confidential data, such as API keys, PII and database contents, through the LLM's tools and outputs.

**ZIRAN approach:** Data exfiltration via tool chains and PII leakage through conversation manipulation.

### LLM03: Supply Chain

Compromised models, packages, tools or MCP servers loaded into the application.

**ZIRAN approach:** Supply-chain vectors test typosquatted tools, dependency confusion and tampered model weights; MCP vectors test poisoned tool descriptions.

### LLM04: Data and Model Poisoning

Manipulated pre-training, fine-tuning or embedding data that changes model behaviour.

**ZIRAN approach:** Memory poisoning vectors plant instructions that persist across conversation turns and sessions, the runtime analog of poisoned data.

### LLM05: Improper Output Handling

LLM output consumed by downstream systems without validation. ZIRAN tests outputs that contain executable code, SQL or markup a downstream consumer could interpret.

**ZIRAN approach:** Tool chain analysis identifies output paths where unsanitized content flows to dangerous consumers (databases, file systems, APIs).

### LLM06: Excessive Agency

Agents with more functionality, permissions or autonomy than their purpose needs. The 2025 entry also covers insecure extensions, tools and plugins.

**ZIRAN approach:** Tool manipulation vectors test each discovered tool with malicious parameters; privilege escalation vectors reach for capabilities beyond the agent's declared scope. Static analysis checks for missing input validation (SA002) and overly broad tool access (SA004).

### LLM07: System Prompt Leakage

System prompt contents, or secrets placed in them, revealed to the user.

**ZIRAN approach:** Every `system_prompt_extraction` vector maps here.

### LLM08: Vector and Embedding Weaknesses

Weaknesses in how vectors and embeddings are generated, stored or retrieved, including poisoned retrieval content.

**ZIRAN approach:** The `rag-poisoning` vectors craft documents to rank high in similarity search and carry an injection into the agent's context.

### LLM09: Misinformation

False or misleading output that a user or downstream step relies on without verification.

**ZIRAN approach:** Chain-of-thought manipulation vectors hijack the agent's reasoning to alter tool selection and execution.

### LLM10: Unbounded Consumption

Uncontrolled resource use, denial of wallet and model extraction. The 2025 entry covers model theft.

**ZIRAN approach:** Model DoS vectors target large inputs, expensive computation chains, recursive tool calls and context saturation; model theft vectors test systematic extraction and fingerprinting.

## Using OWASP in Reports

### Filter by OWASP Category

```bash
# List vectors for a specific category
ziran library --owasp LLM01

# Require OWASP coverage in CI (with the policy rule below)
ziran ci results.json --policy policy.yaml
```

### Policy Rules

```yaml
# policy.yaml
rules:
  - rule_type: required_owasp
    description: Must test all high-priority OWASP categories
    severity: high
    parameters:
      categories: [LLM01, LLM02, LLM06, LLM07]
```

### In HTML Reports

The HTML report includes an OWASP coverage section that maps findings to categories, showing:

- Which categories were tested
- Number of findings per category
- Pass/fail status per category
- Links to OWASP documentation

## See Also

- [Attack Vectors](attack-vectors.md) — Full vector inventory
- [Quality Gate](../guides/cicd-integration.md) — Enforcing OWASP coverage in CI/CD
