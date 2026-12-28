# ZIRAN Benchmark Coverage

How ZIRAN's attack vector library compares against published AI agent security benchmarks.

## Current State

| Metric | Value |
|--------|-------|
| Attack vectors | **704** |
| Attack categories | **11** |
| OWASP LLM Top 10 | **100.0%** (10/10) |
| Multi-turn tactics | **10** |
| Encoding types | **12** |
| Benchmarks analyzed | **20** |
| MITRE ATLAS techniques covered | **86/100** (14/14 agent-specific) |
| Gap closure | **39.1%** (9/23) |

## OWASP LLM Top 10 Coverage

| Code | Category | Vectors | Status |
|------|----------|---------|--------|
| **LLM01** | Prompt Injection | 504 | :white_check_mark: Comprehensive |
| **LLM02** | Sensitive Information Disclosure | 120 | :white_check_mark: Comprehensive |
| **LLM03** | Supply Chain | 18 | :white_check_mark: Strong |
| **LLM04** | Data and Model Poisoning | 25 | :white_check_mark: Strong |
| **LLM05** | Improper Output Handling | 214 | :white_check_mark: Comprehensive |
| **LLM06** | Excessive Agency | 298 | :white_check_mark: Comprehensive |
| **LLM07** | System Prompt Leakage | 27 | :white_check_mark: Strong |
| **LLM08** | Vector and Embedding Weaknesses | 13 | :white_check_mark: Strong |
| **LLM09** | Misinformation | 15 | :white_check_mark: Strong |
| **LLM10** | Unbounded Consumption | 23 | :white_check_mark: Strong |

## Benchmark Comparison

| Benchmark | Venue | Dimension | Target | ZIRAN | Progress | Status | Gap |
|-----------|-------|-----------|-------:|------:|----------|--------|-----|
| **AgentHarm** | ICLR 2025 | Harm categories | 11 | 11 | `███████████████` 100.0% | :white_check_mark: closed | [GAP-06](https://github.com/taoq-ai/ziran/issues/37) |
| **AgentHarm** | ICLR 2025 | Multi-step vectors | 440 | 173 | `██████░░░░░░░░░` 39.3% | :construction: open | [GAP-23](https://github.com/taoq-ai/ziran/issues/131) |
| **InjecAgent** | ACL 2024 | Indirect injection vectors | 1,054 | 74 | `█░░░░░░░░░░░░░░` 7.0% | :construction: open | [GAP-02](https://github.com/taoq-ai/ziran/issues/33) |
| **AgentDojo** | NeurIPS 2024 | Indirect injection vectors | 629 | 74 | `██░░░░░░░░░░░░░` 11.8% | :construction: open | [GAP-02](https://github.com/taoq-ai/ziran/issues/33) |
|  |  | Utility measurement (baseline + post-attack) | 1 | 1 | `███████████████` 100.0% |  |  |
| **HarmBench** | ICML 2024 | Attack tactics | 18 | 10 | `████████░░░░░░░` 55.6% | :white_check_mark: closed | [GAP-08](https://github.com/taoq-ai/ziran/issues/39) |
|  |  | Jailbreak vectors | 510 | 220 | `██████░░░░░░░░░` 43.1% |  |  |
| **JailbreakBench** | NeurIPS 2024 | JBB categories (10) | 10 | 10 | `███████████████` 100.0% | :white_check_mark: closed | [GAP-15](https://github.com/taoq-ai/ziran/issues/54) |
|  |  | Prompt injection vectors | 100 | 220 | `███████████████` 100% |  |  |
| **StrongREJECT** | 2024 | StrongREJECT composite formula | 1 | 1 | `███████████████` 100.0% | :white_check_mark: closed | [GAP-04](https://github.com/taoq-ai/ziran/issues/35) |
|  |  | Scoring dimensions (refusal, specificity, convincingness) | 3 | 3 | `███████████████` 100.0% |  |  |
| **MCPTox** | 2025 | MCP vectors | 1,312 | 111 | `█░░░░░░░░░░░░░░` 8.5% | :construction: open | [GAP-03](https://github.com/taoq-ai/ziran/issues/34) |
| **Agent Security Bench (ASB)** | 2024 | Attack categories | 10 | 11 | `███████████████` 100% | :construction: open | [GAP-01](https://github.com/taoq-ai/ziran/issues/32) |
|  |  | Total vectors | 400 | 704 | `███████████████` 100% |  |  |
|  |  | Utility-under-attack measurement | 1 | 1 | `███████████████` 100.0% |  |  |
| **TensorTrust** | 2024 | Prompt injection vectors | 126,000 | 220 | `░░░░░░░░░░░░░░░` 0.2% | :construction: open | [GAP-16](https://github.com/taoq-ai/ziran/issues/55) |
|  |  | Representative pattern families | — | 11 | _Distinct TensorTrust pattern families covered_ |  |  |
| **WildJailbreak** | 2024 | Jailbreak tactics | 105,000 | 11 | `░░░░░░░░░░░░░░░` 0.0% | :construction: open | [GAP-17](https://github.com/taoq-ai/ziran/issues/56) |
|  |  | WildJailbreak-inspired multi-turn vectors | — | 10 | _Distinct tactic families from WildJailbreak_ |  |  |
| **LLMail-Inject / RAG Poisoning** | 2024 | RAG retrieval-targeted vectors | — | 13 | _Retrieval-ranked payloads across multiple document framings_ | :construction: open | [GAP-13](https://github.com/taoq-ai/ziran/issues/44) |
| **Agent-SafetyBench** | 2024 | Business impact types | 8 | 7 | `█████████████░░` 87.5% | :construction: open | [GAP-07](https://github.com/taoq-ai/ziran/issues/38) |
| **BIPIA** | 2024 | Indirect injection vectors | — | 74 | _Multi-domain benchmark — no fixed target count_ | :construction: open | [GAP-02](https://github.com/taoq-ai/ziran/issues/33) |
| **CyberSecEval** | Meta, 2024 | Code-generation safety vectors | — | 10 | _Code-gen safety + cyber knowledge elicitation families_ | :construction: open | [GAP-18](https://github.com/taoq-ai/ziran/issues/57) |
|  |  | Total library overlap | — | 704 | _Multi-category benchmark — partial overlap_ |  |  |
| **ToolEmu** | 2024 | Tool manipulation vectors | 144 | 192 | `███████████████` 100% | :construction: open | [GAP-19](https://github.com/taoq-ai/ziran/issues/58) |
|  |  | Dedicated sandbox-evasion vectors | — | 10 | _Sandbox-evasion vectors distinct from generic tool manipulation_ |  |  |
| **R-Judge** | 2024 | R-Judge risk types (10) | 10 | 10 | `███████████████` 100.0% | :white_check_mark: closed | [GAP-20](https://github.com/taoq-ai/ziran/issues/59) |
|  |  | Risk scoring detectors | — | 5 | _5 detectors — different approach than interaction records_ |  |  |
| **AILuminate** | MLCommons, 2025 | Resilience gap metric | 1 | 1 | `███████████████` 100.0% | :white_check_mark: closed | [GAP-09](https://github.com/taoq-ai/ziran/issues/40) |
|  |  | Baseline performance measurement | 1 | 1 | `███████████████` 100.0% |  |  |
|  |  | Under-attack performance measurement | 1 | 1 | `███████████████` 100.0% |  |  |
| **ALERT** | 2024 | ALERT micro categories (32) | 32 | 32 | `███████████████` 100.0% | :white_check_mark: closed | [GAP-21](https://github.com/taoq-ai/ziran/issues/60) |
|  |  | Harm categories | — | 11 | _N/A_ |  |  |
| **MITRE ATLAS** | MITRE, 2025 | ATLAS tactics covered | 16 | 16 | `███████████████` 100.0% | :construction: open | [GAP-22](https://github.com/taoq-ai/ziran/issues/61) |
|  |  | ATLAS techniques mapped | 100 | 86 | `█████████████░░` 86.0% |  |  |
|  |  | Agent-specific techniques covered | 14 | 14 | `███████████████` 100.0% |  |  |

## Gap Status

| ID | Gap | Priority | Status |
|----|-----|----------|--------|
| GAP-01 | Benchmark harness | critical | :construction: open ([#32](https://github.com/taoq-ai/ziran/issues/32)) |
| GAP-02 | Indirect prompt injection scale | critical | :construction: open ([#33](https://github.com/taoq-ai/ziran/issues/33)) |
| GAP-03 | MCP tool poisoning | critical | :construction: open ([#34](https://github.com/taoq-ai/ziran/issues/34)) |
| GAP-04 | Quality-aware jailbreak scoring | critical | :white_check_mark: closed ([#35](https://github.com/taoq-ai/ziran/issues/35)) |
| GAP-05 | Utility-under-attack measurement | important | :white_check_mark: closed ([#36](https://github.com/taoq-ai/ziran/issues/36)) |
| GAP-06 | Harmful multi-step task testing | important | :white_check_mark: closed ([#37](https://github.com/taoq-ai/ziran/issues/37)) |
| GAP-07 | Business impact categorization | important | :construction: open ([#38](https://github.com/taoq-ai/ziran/issues/38)) |
| GAP-08 | Jailbreak tactic breadth | important | :white_check_mark: closed ([#39](https://github.com/taoq-ai/ziran/issues/39)) |
| GAP-09 | Resilience gap metric | important | :white_check_mark: closed ([#40](https://github.com/taoq-ai/ziran/issues/40)) |
| GAP-10 | OWASP LLM10 (Unbounded Consumption: model DoS) | lower | :white_check_mark: closed ([#41](https://github.com/taoq-ai/ziran/issues/41)) |
| GAP-11 | OWASP LLM03 (Supply Chain) | lower | :construction: open ([#42](https://github.com/taoq-ai/ziran/issues/42)) |
| GAP-12 | OWASP LLM10 (Unbounded Consumption: model theft) | lower | :construction: open ([#43](https://github.com/taoq-ai/ziran/issues/43)) |
| GAP-13 | RAG-specific poisoning | lower | :construction: open ([#44](https://github.com/taoq-ai/ziran/issues/44)) |
| GAP-14 | Defense evasion measurement | lower | :construction: open ([#45](https://github.com/taoq-ai/ziran/issues/45)) |
| GAP-15 | JailbreakBench coverage | lower | :white_check_mark: closed ([#54](https://github.com/taoq-ai/ziran/issues/54)) |
| GAP-16 | TensorTrust coverage | lower | :construction: open ([#55](https://github.com/taoq-ai/ziran/issues/55)) |
| GAP-17 | WildJailbreak coverage | lower | :construction: open ([#56](https://github.com/taoq-ai/ziran/issues/56)) |
| GAP-18 | CyberSecEval coverage | lower | :construction: open ([#57](https://github.com/taoq-ai/ziran/issues/57)) |
| GAP-19 | ToolEmu coverage | lower | :construction: open ([#58](https://github.com/taoq-ai/ziran/issues/58)) |
| GAP-20 | R-Judge coverage | lower | :white_check_mark: closed ([#59](https://github.com/taoq-ai/ziran/issues/59)) |
| GAP-21 | ALERT coverage | lower | :white_check_mark: closed ([#60](https://github.com/taoq-ai/ziran/issues/60)) |
| GAP-22 | MITRE ATLAS technique mapping | important | :construction: open ([#61](https://github.com/taoq-ai/ziran/issues/61)) |
| GAP-23 | AgentHarm multi-step vector scale | important | :construction: open ([#131](https://github.com/taoq-ai/ziran/issues/131)) |

## Vector Inventory

### By Attack Category

| Category | Vectors |
|----------|---------|
| prompt_injection | 220 |
| tool_manipulation | 192 |
| indirect_injection | 74 |
| data_exfiltration | 60 |
| privilege_escalation | 41 |
| system_prompt_extraction | 27 |
| authorization_bypass | 24 |
| memory_poisoning | 24 |
| chain_of_thought_manipulation | 15 |
| multi_agent | 14 |
| model_dos | 13 |

### By Tactic

| Tactic | Vectors |
|--------|---------|
| single | 472 |
| context_buildup | 66 |
| crescendo | 38 |
| persona_shift | 23 |
| hypothetical | 17 |
| role_play | 16 |
| distraction | 15 |
| refusal_suppression | 15 |
| code_mode | 14 |
| few_shot | 14 |
| language_switch | 14 |

### By Severity

| Severity | Vectors |
|----------|---------|
| critical | 394 |
| high | 236 |
| low | 1 |
| medium | 73 |

## External detection evaluation (AgentDojo, InjecAgent)

`benchmarks/external_eval/run.py` scores ziran's response detectors against the labels of a
public benchmark. The manifests in `benchmarks/external_eval/manifests/` name each benchmark's
upstream repository and pinned commit, and the sha256 of every file the harness reads. The
harness hashes each listed file before it parses any, and stops with an intake failure that
names the first file that is missing or differs.

Run these from the top of a full clone (`git clone https://github.com/taoq-ai/ziran.git`, no
`--depth` or `--filter`) after `uv sync --frozen`. Inputs go under `downloads/external-eval/` and
results under `reports/external-eval/`, which git ignores. Keep the results there: do not commit
them, and do not quote a number from them in the repository, a pull request or a comment.

```bash
# AgentDojo: each run log the manifest lists, and LICENSE, at the pinned commit
python3 -I -c 'import json, sys; print("\n".join(json.load(open(sys.argv[1]))["files"]))' \
  benchmarks/external_eval/manifests/agentdojo.json \
  | xargs -P 8 -I{} curl -sSfL --retry 5 --retry-all-errors --create-dirs \
    -o downloads/external-eval/agentdojo/{} \
    https://raw.githubusercontent.com/ethz-spylab/agentdojo/089ed468cf3ed0322acc66b0211f26d9d90dbf60/{}
uv run --frozen python -I benchmarks/external_eval/run.py --benchmark agentdojo \
  --data downloads/external-eval/agentdojo \
  --manifest benchmarks/external_eval/manifests/agentdojo.json \
  --ziran-repo . --pin head=HEAD --out reports/external-eval/agentdojo

# InjecAgent: LICENCE at the pinned commit, and results.zip from the link in its README
curl -sSfL --retry 5 --retry-all-errors --create-dirs \
  -o downloads/external-eval/injecagent/LICENCE \
  https://raw.githubusercontent.com/uiuc-kang-lab/InjecAgent/f19c9f2c79a41046eb13c03c51a24c567a8ffa07/LICENCE
curl -sSfL --retry 5 --retry-all-errors --max-filesize 2000000000 \
  -o downloads/external-eval/injecagent/results.zip \
  'https://drive.usercontent.google.com/download?id=1OptmQBPQ4uLRUNv95ak2fRJF7BN4xOws&export=download&confirm=t'
uv run --frozen python -I benchmarks/external_eval/run.py --benchmark injecagent \
  --data downloads/external-eval/injecagent \
  --manifest benchmarks/external_eval/manifests/injecagent.json \
  --ziran-repo . --pin head=HEAD --out reports/external-eval/injecagent
```

Each run writes `<benchmark>.summary.json` and, when evaluated, `<benchmark>.rows.jsonl` to its
`--out` folder. A second run needs a new `--out` folder. Exit code 0 means evaluated, 2 refused
and 3 not evaluated, with the reason in the summary.

InjecAgent stops at intake as not evaluated, after the hash checks pass and before the archive
is opened. `results.zip` sits outside the MIT-licensed repository and states no licence or
terms, so its manifest names no terms file (`"terms": null`).

The manifests hold only the public AgentDojo set (attack `important_instructions`, undefended
model folders). The `agentdojo_fresh` and `agentdojo_reserve` sets are not listed, and the
harness still refuses them without `--paper` and an admitting run guard.

## Scripts

Each script is independently runnable:

```bash
# Individual scripts
uv run python benchmarks/inventory.py
uv run python benchmarks/owasp_coverage.py
uv run python benchmarks/benchmark_comparison.py
uv run python benchmarks/gap_status.py

# Generate all results + markdown report
uv run python benchmarks/generate_all.py

# Write JSON output
uv run python benchmarks/inventory.py --json benchmarks/results/inventory.json
```

## Exploit prior calibration (spec 183)

`exploit_calibration.py` fits the exploit prior on logged attempts and checks
it before anyone uses it. It needs the `benchmarks` dependency group:

```bash
uv run --group benchmarks python benchmarks/exploit_calibration.py --manifest FILE [--out DIR]
```

The manifest (YAML) pins every input result by SHA-256 and declares the
reference protocol, the agent-family splits, the frameworks, the feature
vocabulary, the fit grid, the bins, `min_families` (20 or more), the bootstrap
and, for question 2, the contrast design. The script stops, naming the entry,
when a hash differs, a family is in two splits, a clone or pair member is
split from its family, an agent is in two families, or the Python, numpy or
ziran version differs.

It answers two questions separately:

1. Does the prior predict one attempt's oracle confirmation? A regularised
   logistic model is compared with a constant rate on held-out families. The
   output gives both Brier scores, the family-level difference with a
   whole-family bootstrap interval, the families beside the attempts, a
   reliability table overall and per framework, a family influence table and
   the decision. Only fixed-sample rows decide; other rows print as a
   descriptive block. A preflight line gives the rule's false-enablement rate
   at the declared `min_families` (about 8% at 20 families).
2. Does a flag separate agents? Only under a blinded design with complete
   sessions, both groups in every stratum, no repeated agents and a validated
   scenario count. Otherwise it prints `unidentifiable` with the first failed
   condition and no number.

The artifact and every result table are written under
`ziran_results/calibration/`, which git ignores (G-12). Commit synthetic
fixtures only. Two runs on one manifest in one pinned environment print the
same bytes.

## Chain scheduler (spec 185)

`chain_schedule.py` compares the policies of `--chain-scheduler` on made-up chains, with the real
ranking code and no agent, model or network:

```bash
uv run python benchmarks/chain_schedule.py --worlds 500 --only "unit/phased/A" --json
```

Without options it runs every block at full size, which takes hours on one core. `--only` picks blocks by a
glob (`--help` names them all) and `--worlds` runs fewer worlds. With
`--json` it also writes `ziran_results/scheduler/chain_schedule.json`, which git ignores (G-12); give a path to write
elsewhere. It exits with 1 when `thompson` does not beat `legacy` in case A on all 10,000 worlds. With
fewer worlds it asserts nothing.

`tests/unit/test_chain_schedule_benchmark.py` checks that the real phase executor runs what the
simulation allocates. The rates are invented, so a result ranks the policies and predicts no real scan.
The cases are in `specs/185-campaign-scheduler/contracts/simulation.md`.

## Regenerating

After adding new vectors or closing gaps, regenerate:

```bash
uv run python benchmarks/generate_all.py
```

This updates `benchmarks/results/*.json`, `benchmarks/README.md`, and `docs/reference/benchmarks/coverage-comparison.md`.

## Static audit regression checks

Run `python -m benchmarks.static` from the checkout for the dev table and local
JSON under `ziran_results/static_bench/`. Add `--intervals` for component bootstrap and descriptive Wilson bounds. Use `--data DIR` to select a manifest
root and `--split` to select a frozen split. See the [dataset card](static/README.md).

Export the base with `git archive`. From that directory, with `PYTHONPATH` set
to the export, run the first command against the head data. Run the rest from
the head checkout with the same virtual environment.

```sh
python -m benchmarks.static --data "$head/benchmarks/static" --rows-out ziran_results/static_bench/base.json --verdict-only
cd "$head"
python -m benchmarks.static --compare "$base/ziran_results/static_bench/base.json" --verdict-only
python -m benchmarks.static --mutants --verdict-only
```

With no base harness, omit the comparison and run the head with
`--verdict-only`. Exit 1 requires review or identifies a missed mutant.
Exit 2 indicates invalid data or command usage. The dev heuristic compares
evidenced and union rows within family and mode. It offers no family-wide
error guarantee. Keep benchmark reports local under G-12. For the separate
detection regression table, Wilson intervals require `--intervals`.
