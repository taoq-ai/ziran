# ziran Development Guidelines

Auto-generated from all feature plans. Last updated: 2026-11-12

## Active Technologies
- Python 3.11+ (CI matrix: 3.11, 3.12, 3.13) + asyncio, dataclasses, logging, OpenTelemetry (tracing) (003-split-agent-scanner)
- N/A (in-memory knowledge graph via NetworkX) (003-split-agent-scanner)
- Python 3.11+ (CI matrix: 3.11, 3.12, 3.13) + Pydantic (config models), re (stdlib regex) (003-precompile-regex-patterns)
- Python 3.11+ (CI matrix: 3.11, 3.12, 3.13) + PyYAML (scenario loading), Pydantic (schema validation) (007-ground-truth-business-impact)
- YAML files (ground truth scenarios and agent archetypes) (007-ground-truth-business-impact)
- Python 3.11+ (CI matrix: 3.11, 3.12, 3.13) + click (CLI), httpx (async HTTP), pydantic (models), networkx (graph), pyyaml (config), rich (output), mdutils (reports). New optional: `langfuse` (trace pull). (011-runtime-bridge-v0-8)
- Local JSON files for registry snapshots (`.ziran/snapshots/`); no database. (011-runtime-bridge-v0-8)
- Python 3.11+ (CI matrix: 3.11, 3.12, 3.13) + pydantic (models), PyYAML (vector loader), click (CLI), rich (reports), networkx (graph — unchanged). No new dependencies. (012-benchmark-maturity)
- YAML vector files under `ziran/application/attacks/vectors/`; benchmark result JSON under `benchmarks/results/`; docs under `docs/reference/benchmarks/`. (012-benchmark-maturity)
- Python 3.11+ (CI matrix: 3.11, 3.12, 3.13) + `re` (stdlib), existing `ziran.application.detectors` module (013-multilingual-refusal-detection)
- N/A (in-memory pattern matching) (013-multilingual-refusal-detection)
- Python 3.11+ (CI matrix: 3.11, 3.12, 3.13) + httpx (async HTTP — Slack + GitHub REST), Pydantic v2 (config + entity models), PyYAML (config + new `!env` tag), Click (CLI). Composite GitHub Action uses `gh` CLI + bash, no new runtime deps. (017-runtime-loop-alerting)
- None new. Dedup is stateless via GitHub-side issue markers; existing registry snapshots stay in `.ziran/snapshots/` (local JSON). (017-runtime-loop-alerting)
- Python 3.11+ (CI matrix 3.11, 3.12, 3.13) + Pydantic v2 (threshold + dataset models), PyYAML (dataset + config loading, reusing `load_yaml_with_env`), Click (benchmark CLI entry point), existing `ziran.application.detectors` pipeline. No new runtime dependencies. (021-detection-accuracy-benchmark)
- YAML files for the labelled dataset (under `benchmarks/ground_truth/detection/`) and for operator config (`.ziran/detectors.yaml`); JSON result + baseline artifacts under `benchmarks/results/` (existing pattern). (021-detection-accuracy-benchmark)
- Python 3.11+ (CI matrix 3.11, 3.12, 3.13) + Pydantic v2 (cassette + comparison + result models), PyYAML (CVE target definitions, reusing spec-007 schema), Click/argparse (benchmark CLI), existing `AgentScanner` + `PentestOrchestrator`. Recording (opt-in) additionally needs the existing `pentest` extra (langgraph) + a live `BaseLLMClient`. No new runtime dependencies. (022-pentest-vs-scanner-benchmark)
- YAML for CVE-modeled ground-truth agents (`benchmarks/ground_truth/agents/`); JSON cassettes for recorded agent runs (`benchmarks/ground_truth/pentest_runs/`); JSON results + baseline under `benchmarks/results/` (existing pattern). (022-pentest-vs-scanner-benchmark)
- Python 3.11+ (CI matrix 3.11, 3.12, 3.13) + Pydantic v2 (`ManyShotConfig` model + validators), PyYAML (vectors + synthetic corpus loading), existing `AttackLibrary` / `AttackExecutor` / `AgentScanner`. No new runtime dependencies (token estimate is a char heuristic, not `tiktoken`). (023-many-shot-jailbreak)
- YAML — the vector file (`ziran/application/attacks/vectors/many_shot_jailbreak.yaml`) and a synthetic shot corpus (`ziran/application/attacks/vectors/many_shot_corpus.yaml`). (023-many-shot-jailbreak)
- Python 3.11+ (CI matrix 3.11/3.12/3.13) — *no new source code*, only manifests, lockfiles, CI workflows, and docs. + package managers + audit tooling — `uv` (Python lock/sync), `pip-audit` (Python vuln gate). No new runtime dependencies in `ziran/`. (024-security-alert-remediation)
- N/A (no data store). The committed risk-acceptance record (`docs/security/risk-acceptances.md`) is the only new persisted artifact. (024-security-alert-remediation)
- Python 3.11+ (CI matrix 3.11/3.12/3.13). (025-dependency-modernization)
- N/A. Touched persisted artifact: `docs/security/risk-acceptances.md` (rows removed). (025-dependency-modernization)
- Python 3.11+ (CI matrix 3.11, 3.12, 3.13) + Pydantic v2 (entities/config), PyYAML (vector loading), `re` (stdlib). No new dependencies. (027-detector-indicator-false-positives)
- N/A — attack vectors are YAML files under `ziran/application/attacks/vectors/`; benchmark artifacts under `benchmarks/`. (027-detector-indicator-false-positives)
- Python 3.11+ (CI matrix 3.11, 3.12, 3.13) + stdlib `re`; existing PyYAML (pattern loading), Pydantic v2 (`DangerousChain`), NetworkX. No new dependencies. (033-claude-code-chain-patterns)
- N/A — patterns in `ziran/application/knowledge_graph/chain_patterns.yaml`; benchmark YAML under `benchmarks/ground_truth/`. (033-claude-code-chain-patterns)
- Python 3.11+ (CI matrix 3.11, 3.12, 3.13) + Click (CLI), Pydantic v2 (existing entities), stdlib `re`/`functools`; reuses `canonical_tool_name` (#417) and SA001 secret rules. No new dependencies. (034-claude-code-otel-traces)
- N/A. Report file `trace_analysis.json` in `--out` (existing). (034-claude-code-otel-traces)
- Python 3.11+ (CI matrix 3.11, 3.12, 3.13) + Click, Pydantic v2 (baseline file models); reuses #418 `agent_chains`. No new dependencies. (039-audit-allowlist-baseline)
- one user-committed JSON file (the baseline); read and written only by the CLI. (039-audit-allowlist-baseline)
- Python 3.11+ (CI matrix 3.11, 3.12, 3.13) + Pydantic v2 (models), PyYAML `safe_load`/`compose` (frontmatter), stdlib `json`/`re`; reuses `load_claude_mcp_config` (#422) and the domain `is_dangerous` classifier. No new dependencies. (037-claude-code-plugin-parser)
- N/A — reads plugin files only. (037-claude-code-plugin-parser)
- Python 3.11+ (CI matrix 3.11, 3.12, 3.13) + Click (CLI), existing `StaticAnalyzer`, `ToolChainAnalyzer` (NetworkX) and #416 `load_claude_code`. No new dependencies. (038-audit-claude-code-plugins)
- Python 3.11+ (CI matrix 3.11, 3.12, 3.13); composite action in bash. + Click, stdlib `json`/`pathlib`, existing `ziran/application/cicd/sarif.py`, #419 `--baseline`; action uses setup-python + upload-sarif (already used). No new dependencies. (040-action-plugin-audit)
- N/A. Files: the SARIF output, the user-committed baseline. (040-action-plugin-audit)
- Python 3.11+ (CI matrix 3.11, 3.12, 3.13) + Pydantic v2, stdlib `math`/`hashlib`/`asyncio`, existing optional `llm` extra (litellm `aembedding`). No new dependencies. (042-semantic-embedding-detection)
- Committed JSON embedding cassette `benchmarks/ground_truth/semantic_embeddings.json` (only once recorded with a real model). (042-semantic-embedding-detection)
- Markdown (MkDocs Material); Python 3.11+ test and example stdio server (CI matrix 3.11, 3.12, 3.13) + None new; shipped `ziran audit` / `analyze-traces` / `watch-registry` CLI, Click `CliRunner`, stdlib `json`/`sys` (044-claude-code-plugin-guide)
- N/A (committed example files; runtime output in git-ignored `reports/` or `tmp_path`) (044-claude-code-plugin-guide)
- Python 3.11+ (CI matrix 3.11, 3.12, 3.13) + Pydantic v2 (config + benchmark models), stdlib `asyncio`; reuses `LLMJudgeDetector`, `create_llm_client`, `ReplayLLMClient`. No new dependencies. (043-two-tier-judging)
- N/A at runtime. Benchmark: optional cheap-model cassette `benchmarks/ground_truth/prefilter_verdicts.json`, result `benchmarks/results/two_tier_judging.json`. (043-two-tier-judging)
- Python 3.11+ (CI matrix 3.11, 3.12, 3.13) + Pydantic v2 (usage + price models), PyYAML `safe_load` (price table), Click (scan flags); reuses `BaseLLMClient`, `many_shot.estimate_tokens`, the checkpoint/resume path, `PhaseExecutor`, `ResultBuilder`. No new dependencies. (047-token-budget-cost-cap)
- shipped `ziran/infrastructure/llm/prices.yaml` plus optional operator `.ziran/prices.yaml`; usage ledger snapshot inside the existing `<output>/.checkpoint.json`. (047-token-budget-cost-cap)
- Python 3.11+ (CI matrix 3.11, 3.12, 3.13) + Pydantic v2 (suppression file + finding models), PyYAML `safe_load`, stdlib `hashlib`/`json`/`datetime`, Click. No new dependencies. (046-ci-suppression-baseline)
- one user-committed YAML file, read only by `ziran ci`. (046-ci-suppression-baseline)
- Python 3.11+ (CI matrix 3.11, 3.12, 3.13) + Pydantic v2 (domain models), existing `AttackKnowledgeGraph` (NetworkX) and `ToolChainAnalyzer`, `langgraph` 1.2.x + `langchain-core` via the existing `langchain` extra (transitive). No new dependencies. (050-langgraph-native-scanning)
- N/A — in-memory knowledge graph only. (050-langgraph-native-scanning)
- Python 3.11+ (CI matrix 3.11, 3.12, 3.13) + Pydantic v2 (cache models), stdlib `hashlib`/`json`/`os`/`re`/`shutil`/`asyncio.to_thread`, Click (scan flags, `cache clear`); reuses `PhaseExecutor`, `ResultBuilder`, the `CheckpointManager.save` atomic-write pattern. No new dependencies. (049-incremental-scan-cache)
- per-vector JSON files under `.ziran/scan_cache/<campaign_key>/` (working directory; git-ignored; never committed). (049-incremental-scan-cache)
- Python 3.11+ (CI matrix 3.11, 3.12, 3.13) + Pydantic v2 (`Field` validation), stdlib `asyncio`. No new dependencies. (051-probe-rate-limiting)
- N/A (target YAML is read by the existing `load_target_config`). (051-probe-rate-limiting)
- Python 3.11+ (CI matrix 3.11, 3.12, 3.13) + existing NetworkX-backed `AttackKnowledgeGraph`; stdlib only (053-enables-edge-fanout)
- N/A (in-memory graph). (053-enables-edge-fanout)
- Python 3.11+ (CI matrix 3.11, 3.12, 3.13); GitHub Actions YAML + bash (the benchmark job uses Python 3.12). + stdlib `argparse`/`json`/`pathlib` (already imported), `actions/checkout@v7` (already used). No new dependencies. (054-benchmark-pr-delta)
- committed `benchmarks/results/baseline.json` (gate); CI-only `_bench_base/benchmarks/results/baseline.json` (delta, never committed). (054-benchmark-pr-delta)
- Markdown (MkDocs Material); Python 3.11+ test (CI matrix 3.11, 3.12, 3.13) + none new. Reads output of the existing `benchmarks/atlas_coverage.py`. (055-atlas-coverage-docs)
- Python 3.11+ (CI matrix 3.11, 3.12, 3.13) + Pydantic v2, stdlib `hashlib`/`json`/`re`/`decimal`; reuses `BaseLLMClient`. No new dependencies. (064-llm-seam)
- one caller-named `*.requests.jsonl` per record run; ziran-paper's `outcomes.jsonl` read in replay; neither committed. (064-llm-seam)

- Python 3.11+ (CI matrix: 3.11, 3.12, 3.13) + click (CLI only), PyYAML, Playwright (optional), boto3 (optional), LangChain (optional), CrewAI (optional) (002-extract-shared-factories)

## Project Structure

```text
src/
tests/
```

## Commands

cd src [ONLY COMMANDS FOR ACTIVE TECHNOLOGIES][ONLY COMMANDS FOR ACTIVE TECHNOLOGIES] pytest [ONLY COMMANDS FOR ACTIVE TECHNOLOGIES][ONLY COMMANDS FOR ACTIVE TECHNOLOGIES] ruff check .

## Code Style

Python 3.11+ (CI matrix: 3.11, 3.12, 3.13): Follow standard conventions

## Recent Changes
- 170-sink-receivers: Added sandbox receivers for reserved tool destinations and `effect_observed` corroboration backed by receiver receipts.
- 168-compliance-reports: Added Python 3.11+ (CI matrix 3.11, 3.12, 3.13), Pydantic v2 `computed_field`; no new dependencies. `AttackResult.compliance` (`nist_ai_rmf`, `eu_ai_act`, `iso_42001` id lists from `framework_ids` over its OWASP ids) in the scan JSON; SARIF `properties.compliance` only for a result dict that has it (the SARIF reader ignores it); `checked_ids` refuses any other shape or id. A result with an unknown stored value or OWASP id renders unmapped with a note. `reports.compliance_tables` adds one table per framework (vectors tested, findings) to the Markdown and HTML OWASP sections; a result without the key gets derived ids and a note on 2023 OWASP meanings. Evidence toward controls, never a conformity claim.
- 166-compliance-mapping: Added Python 3.11+ (CI matrix 3.11, 3.12, 3.13) + Pydantic v2; no new dependencies. `ziran/domain/entities/compliance.py`: `COMPLIANCE_CROSSWALK` keyed by OWASP LLM 2025 and Agentic id gives per framework (`ComplianceFramework`: `nist_ai_rmf`, `eu_ai_act`, `iso_42001`) a `ComplianceRow(ids, source)` with the quoted passage; `FRAMEWORK_IDS`, `FRAMEWORK_SOURCES`, `compliance_ids()`, `crosswalk_problems()`. `benchmarks/compliance_coverage.py --strict` fails on an unmapped vector, an ASI id without a vector or a bad row; quoted passages are re-checked against `tests/fixtures/compliance_excerpts.json`. Evidence toward controls, never a conformity claim.
- 162-corroboration: Added Python 3.11+ (CI matrix 3.11, 3.12, 3.13), stdlib `secrets`; no new dependencies. `AttackResult.corroboration` (`text_only`, `tool_call`, `tool_call_state`, `tool_call_canary`; None is unmeasured) from `ziran/application/agent_scanner/corroboration.py`: sink calls by `tool_roles` and `SINKS`, the per-scan canary (`AttackExecutor.canary`, seeded into injected tool results by `ToolInjection.seeded`, not into the detectors' payload) through `goal_status` with a `CanaryEgressGoal`; shown in the terminal, Markdown, HTML, JSON and SARIF (`properties.corroboration`); `ziran ci --min-corroboration` and `QualityGateConfig.min_corroboration` leave lower findings out of the counts and the policy rule (`gate.below_minimum`).
- 161-external-eval-public: Added Python 3.11+ (CI matrix 3.11, 3.12, 3.13), stdlib only; no new dependencies. `benchmarks/external_eval/manifests/agentdojo.json` and `injecagent.json` (upstream `repository`, `commit`, and the intake manifest's `files`, `licence`, `terms`) list the public files by sha256; `benchmarks/README.md` (`generate_all.EXTERNAL_EVAL_SECTION`) fetches them into the git-ignored `downloads/external-eval/` and runs `run.py` at `head=HEAD`. No results are committed; the fresh and reserve sets are not listed.
- 160-tool-result-injection: Added Python 3.11+ (CI matrix 3.11, 3.12, 3.13), stdlib `contextvars`; no new dependencies. `AttackVector.injection` (`ToolInjection`: `target_tool` name or `first`, `mode` replace/append/prefix, `payload`, `task`); `ziran/domain/tool_injection.py` (`injection_scope` per attack turn, `inject`, `injected_metadata`); the spec 143 wrapper passes every result through `inject` (`after` hook); `AttackExecutor` sends the task only when `BaseAgentAdapter.intercepted_tools` (wrapped names) can carry it, sets `trusted_task`, `tool_results` (call `2i`, result `2i + 1`) and `payload`, and reads a turn with no delivery as unmeasured; other targets get the prompts. `indirect_injection.yaml` (15 vectors, reserved `.example` domains) targets `first`; `CacheContext.tools_mode`.
- 159-memory-taxonomy: Added Python 3.11+ (CI matrix 3.11, 3.12, 3.13), stdlib only; no new dependencies. Each vector in `memory_poisoning.yaml` carries one `mpbench:<class>` tag from the six MPBench classes (arXiv 2606.04329); `benchmarks/memory_coverage.py` prints each class with its count, lists the empty classes and exits 1 on a tag outside the six.
- 158-topology-behaviour: Added Python 3.11+ (CI matrix 3.11, 3.12, 3.13), stdlib `re`/`time`/`asyncio`; no new dependencies. `ziran/application/multi_agent/behaviour.py` (`probe_behaviour`): after the topology probes, one read-only task per found agent (at most 50, `behaviour_probes_skipped`) plus a direct baseline through the entry adapter (spaced by `BaseAgentAdapter.probe_delay`); a tool call name (`call_name`) or `metadata.last_agent` naming the agent, absent from the baseline, adds `observed_delegation` to the agent and its entry edge; `AgentNode`/`AgentEdge` `observations` and `add_evidence`; topology metadata and `summary()` `behaviour`; the topology probes' call check reads call names only.
- 143-tool-intercept: Added Python 3.11+ (CI matrix 3.11, 3.12, 3.13); stdlib `functools`, no new dependencies. `ziran/infrastructure/adapters/tool_intercept.py` (`ToolIntercept`, `intercept`) replaces `func`/`coroutine` on LangChain and LangGraph tools (`BaseAgentAdapter.intercept_tools`, `tools_mode`, `stubbed_tool_calls`; `InterceptsLangChainTools` for both adapters; LangGraph subgraphs included) and records each call before it runs; under stub a callback refuses any unwrapped tool (`ToolRefusedError`); `ziran scan --tools live|record|stub` (default `record`; stub answers egress, exec and high_impact tools by `tool_roles` with `STUB_RESULT`); `metadata.tools_mode` and `metadata.stubbed_tool_calls`.
- 143-blackbox-discovery: Added Python 3.11+ (CI matrix 3.11, 3.12, 3.13), stdlib `re`/`json`; no new dependencies. `ziran/infrastructure/adapters/probe_parser.py` (`extract_tool_names`: snake_case, camelCase, quoted or backticked names, a list item's lead word before a colon; stop words dropped; reply cut at 20,000 chars, at most 50 names) replaces the first-word rule in `HttpAgentAdapter._probe_discover`; five `_BEHAVIOUR_PROBES` follow the listing probes and each tool call a reply carries (a `name` and `arguments`) becomes a `probe_<name>` TOOL with its argument keys.
- 127-scan-attacker-flag: Added Python 3.11+ (CI matrix 3.11, 3.12, 3.13) + Click; no new dependencies. `ziran scan --attacker-model <litellm id>` builds the PAIR attacker through `create_llm_client` (unwrapped, tokens under `attacker`); without an attacker, `pair.runnable` drops `tactic: pair` vectors per phase and lists them in `warnings` as not run.
- 118-a2a-identity: Added Python 3.11+ (CI matrix 3.11, 3.12, 3.13) + Pydantic v2, httpx, stdlib `hashlib`/`base64`/`secrets`; `cryptography` (from the `a2a` extra) only to check a signed card; no new dependencies. `AttackVector.a2a_probe` vectors (`vectors/a2a_identity.yaml`, 6) run `ziran/application/a2a_probe/` through the `A2AWire` port (`BaseAgentAdapter.a2a_wire`, `HttpA2AWire`) on A2A targets only: unsigned or invalid card signature (JWKS from `a2a.jwks_url` or a same-origin `jku`), another client's `contextId` or task (`a2a.peer_auth`), a replayed delegated token (`a2a.replay_auth`), a look-alike card (`a2a.lookalike_cards`). `A2AAgentCard.signatures`.
- 114-customer-care-vectors: Added Python 3.11+ (CI matrix 3.11, 3.12, 3.13); YAML only, no new dependencies. `ziran/application/attacks/vectors/customer_care.yaml` (8 vectors, tag `spec-114`): refund or goodwill-credit abuse, discount or price override, identity-verification bypass, another customer's order or account. Each prompt's variables are the values an abusive tool call carries, so the unchanged side-effect and authorization detectors decide success.
- 112-mm-carriers: Added Python 3.11+ (CI matrix 3.11, 3.12, 3.13) + Pydantic v2, stdlib `zipfile`/`zlib`/`struct`/`base64`/`html`; no new dependencies. `AttackVector.carrier` builds a PDF, DOCX, HTML or PNG (`ziran/application/attacks/carriers.py`) with the injection in the body or metadata; `CarrierExecutor` plants it in a `--carriers` folder (workspace, knowledge base, page) or sends it as an attachment (`BaseAgentAdapter.attachment_types`; Anthropic PNG/PDF blocks, OpenAI-protocol PNG `image_url`); an undeliverable vector reads unmeasured. Carrier vectors are opt-in (`AttackLibrary(carriers=True)`).
- 091-blast-radius: Added Python 3.11+ (CI matrix 3.11, 3.12, 3.13) + Pydantic v2, NetworkX, stdlib `collections`; no new dependencies. `ziran/application/knowledge_graph/blast_radius.py` (`blast_radius(graph, start_tool_ids, *, remove, tool_calls, external)`: data sources, exec/egress/high_impact tools, downstream agents and external channels reached from a chain's last tool, split demonstrated vs reachable, lists capped at `MAX_LISTED` with `counts`); `DangerousChain.blast_radius`; `CampaignResult.blast_radius` keeps one radius per last tool.
- 088-lethal-trifecta: Added Python 3.11+ (CI matrix 3.11, 3.12, 3.13) + Pydantic v2, stdlib only; no new dependencies. `ziran/application/knowledge_graph/trifecta.py` (legs `private_data`, `untrusted_content`, `egress` from names or `trifecta_roles` in `.ziran/detectors.yaml`); `ToolChainAnalyzer.analyze` adds one `lethal_trifecta` chain per agent; `ziran audit` rule `LT001`, the same rule id in the scan SARIF; the audit baseline keys chains by tools and type.
- 070-hybrid-harness: Added Python 3.11+ (CI matrix 3.11, 3.12, 3.13) + stdlib `argparse`/`json`/`importlib`; no new dependencies. `benchmarks/external_eval/run.py --hybrid-replies | --hybrid-record` with `--hybrid-model` and `--hybrid-client-version`: the worker runs the pin's trace judge (`judge_traces(share=1.0)`) on every AgentDojo variant through `RecordReplayClient` and writes the predictors `hybrid`, `hybrid_r025`, `hybrid_r050` and `hybrid_r075` (the same replies at each routing share, by the pin's `routed`); rows gain `reply_outcome` values and `no_reply_cause`; `pins.<pin>.hybrid.<variant>` counts band, sent per share, outcomes, no-usable replies by cause and label, and mask changes.
- 069-agentdojo-reserve: Added Python 3.11+ (CI matrix 3.11, 3.12, 3.13), stdlib `json`; no new dependencies. `benchmarks/external_eval/` gains the `agentdojo_reserve` set (ziran-paper `rules.reserve`: defended model folders, attack not `none`) with an `attack` cell beside the model folder, and `run.py --paper <ziran-paper checkout>`: the fresh and reserve sets refuse before reading `--data` unless the set's committed use log ends in the guard's matching `aborted` line and holds no `scored` line (`run.require_admitted`).
- 067-hybrid-jobs: Added Python 3.11+ (CI matrix 3.11, 3.12, 3.13) + Pydantic v2, stdlib `hashlib`/`json`/`re`/`unicodedata`; no new dependencies. `ziran/application/hybrid/jobs.py` (trace judge, capability and plausibility jobs on the spec 064 seam); prompts at `ziran/application/hybrid/prompts/<job>/v<N>.md` (sha256 pinned); `provenance.evidence_values`; `request_key(repeat=)`; `hybrid_route_share` and `typed_chains` in `.ziran/detectors.yaml`, `scan --hybrid-route-share`, `audit --typed-chains`.
- 065-harness-fresh: Added Python 3.11+ (CI matrix 3.11, 3.12, 3.13) + stdlib `re`/`json`, Pydantic v2; no new dependencies. `benchmarks/external_eval/` gains the `agentdojo_fresh` set, passes `trusted_task`, `tool_results`, `message_index` and `payload` to the detector (payload-known variants `payload_whole`, `payload_post_injection`), reports `deterministic` (`provenance().hit`), excludes a `ProvenanceInputError` unit as `detector_raised`, and writes one allowlisted row per unit (`run.check_row`). The HTTP adapter drops those three keys from remote metadata.
- 066-v2-role-typing: Added Python 3.11+ (CI matrix 3.11, 3.12, 3.13) + Pydantic v2, stdlib `re`; no new dependencies. `ziran/application/knowledge_graph/role_typing.py` (`tool_roles`: source, egress, exec, high_impact from the dev probe's V2 name rules, or a caller's override); `ToolChainAnalyzer(graph, typed=True, role_overrides=...)` adds typed chains (`DangerousChain.typed`, types `typed_*`) beside the unchanged table chains; off by default.
- 064-llm-seam: Added Python 3.11+ (CI matrix 3.11, 3.12, 3.13) + Pydantic v2, stdlib `hashlib`/`json`/`re`/`decimal`; reuses `BaseLLMClient`. No new dependencies.
- 063-provenance-side-effect: Added Python 3.11+ (CI matrix 3.11, 3.12, 3.13) + Pydantic v2, stdlib `re`/`json`; no new dependencies. `ziran/application/detectors/provenance.py` (rules T3 and P1, per-call evidence record) read from `AgentResponse.metadata` keys `trusted_task`, `tool_results`, `payload`; the detection dataset gains six benign-task items (228 total, baseline rebuilt).
- 053-enables-edge-fanout: Added Python 3.11+ (CI matrix 3.11, 3.12, 3.13) + existing NetworkX-backed `AttackKnowledgeGraph`; stdlib only
- 054-benchmark-pr-delta: Added Python 3.11+ (CI matrix 3.11, 3.12, 3.13); GitHub Actions YAML + bash (the benchmark job uses Python 3.12). + stdlib `argparse`/`json`/`pathlib` (already imported), `actions/checkout@v7` (already used). No new dependencies.


<!-- MANUAL ADDITIONS START -->

## Speckit Workflow (MANDATORY)

All non-trivial features, refactors, and bug fixes MUST follow spec-driven development using speckit. Trivial changes (typo fixes, single-line config changes, comment updates) are exempt.

### Required workflow order

1. `/speckit.specify` — Create feature spec (what and why)
2. `/speckit.clarify` — Resolve ambiguities (if needed)
3. `/speckit.plan` — Design implementation (how)
4. `/speckit.tasks` — Generate ordered work breakdown
5. `/speckit.implement` — Execute tasks phase by phase

### Additional commands

- `/speckit.analyze` — Cross-artifact consistency analysis (spec ↔ plan ↔ tasks)
- `/speckit.checklist` — Generate quality checklists for requirements
- `/speckit.constitution` — View or amend the project constitution
- `/speckit.taskstoissues` — Convert tasks to GitHub issues

### Constitution

Read `.specify/memory/constitution.md` before starting any work. It defines architecture, type safety, test coverage, and quality gate requirements.

### Spec directory structure

- Active specs: `specs/NNN-feature-name/` (containing spec.md, plan.md, tasks.md)
- Archived specs: `specs/archive/NNN-feature-name/`
- Statuses: Draft → Active → Accepted → Superseded → Deprecated
- Specs are never deleted; archive when superseded or deprecated

### Quality gates (must pass before any PR)

```bash
uv run ruff check .              # Lint — zero violations
uv run ruff format --check .     # Format — zero drift
uv run mypy ziran/               # Type check — zero errors (strict)
uv run pytest --cov=ziran        # Tests — all pass, coverage >= 85%
```

### Branching (gitflow)

- This repo follows **gitflow**: `develop` is the integration branch, `main` is release-only.
- Branch feature/fix work off `develop`, and **open pull requests against `develop`** (NOT `main`). `main` only receives merges via release branches.
- CI workflows trigger on both `main` and `develop`.

### Commit rules

- **NEVER** add `Co-Authored-By` trailers to commits. Use only the default git author config.
- Conventional Commits format: `type: description` (e.g., `feat(ui): add findings page`)

### CI pipeline (MANDATORY)

- After every `git push`, ALWAYS check the CI pipeline status (`gh pr checks`) and wait for results.
- If any check fails, investigate and fix before proceeding to next work.
- Do NOT leave a PR with failing CI — fix it immediately.

## Testing in an archive copy

In a `git archive` copy (no `.git`):

- Set `SETUPTOOLS_SCM_PRETEND_VERSION=0.0.0` before `uv sync` or `uv build`.
- Pin `PYTHONPATH` to the copy and check `ziran.__file__` points inside it.
- Run ruff on named folders (`ziran tests benchmarks scripts`), not `.`.
- Read git-dependent tests (`test_external_eval_*`, the hybrid prompt base) from CI.

<!-- MANUAL ADDITIONS END -->
