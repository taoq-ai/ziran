# Research: two-tier chain findings (spec 180, issue #662)

Two designers worked independently in round 1: Fable 5.2 (`DESIGN-fable-chain.md`) and Astra 6.3
(`DESIGN-astra-chain.md`). Decisions below name which design each choice came from and what lost.
In round 2 Astra reviewed the merged specs (`ASTRA-REVIEW-chain.md`); what changed is in "Review
response" at the end. Code references were checked against `develop` at `aee7c89`.

## Owner decisions

These six need the owner. The specs are written to the recommendation column. Where the review
disagreed, both sides are given, one line each. Decisions 1 and 5 concern specs 181 and 182 and
are listed here so all of them sit in one place.

| # | Decision | Recommendation (after review) | The other side | Review vote | Owner |
|---|---|---|---|---|---|
| 1 | Issue #663 says a port with an unknown side makes a chain possible. A tool known only from an HTTP probe or a trace has no port declaration: `http_adapter.py:_called_tool` records argument keys only, and `ToolRecord.from_capability` drops probe inputs. | **Changed.** The evidenced loop default applies only where a host-side loop contract was read: an adapter that took the tool from a local framework object, or the reviewed built-in table. A tool known only from a probe or a trace gets a controllable in-side when a call with arguments was observed, and an `unknown` out-side, so its chains are possible. Cost: black-box `ziran scan` and `ziran analyze-traces` stop failing on such chains by default. Issue #662's "same exit codes" clause already exempts fixtures with unknown nodes, which every probed inventory has. The delta is listed per adapter and ships under decision 5. | Round-1 recommendation: give every tool in a model loop the evidenced default, probes and traces included, recorded as a named exception to #663 and counted on its own benchmark line. Cost: for the targets ziran knows least about, "evidenced" rests on no fact. One table in `flow_ports.py` switches between the two. | Astra: blocking, disagrees with round 1. | Owner approved 2026-12-15 |
| 2 | Issue #660 says `ask`, `human_approval` and `hook` keep the chain. Issue #662 says a chain is possible when a guard restricts it without removing it. Does an `ask` guard demote? | No. `ask`, `human_approval`, `hook`, `guardrail` and `output_review` attenuate: the chain keeps its tier and lists the guard with its timing, and the exploit prior (#668) reads it. An approval is recorded as configured, never as observed enforcement. | Demote on any guard (Astra, round 1). `import_adapter_structure` turns every `requires_permission` capability into an `ask` guard, so chains kept today would leave the default gate. | Astra: agrees. | Owner approved 2026-12-15 |
| 3 | A restricting guard demotes under the tier rule, and #662's "same findings" clause does not list that exception. | Apply the rule now, only to the obligation a guard affects: `network_allowlist` and a fixed destination demote the egress obligation; a fixed command demotes exec; a fixed unrelated argument demotes nothing. **Changed in one detail:** a scoped `deny` that cannot be proven attenuates, because a deny-list leaves every other destination open, so `test_unproven_claude_deny_keeps_chains` stays green. The remaining deltas (the allow-list cases of `tests/unit/test_guard_facts.py`) are measured after the output split and need sign-off as exceptions to #662's acceptance. | Astra's reading: an unproven scoped deny also restricts, and the two cases of `test_unproven_claude_deny_keeps_chains` (exit 1, `Read -> WebFetch` in the findings) become a further signed-off exception. Or keep restricted chains evidenced until spec 182, at the price of a tier that means two things in two releases. | Astra: agrees, with conditional sign-off. | Owner approved 2026-12-15 |
| 4 | The issue implies one list with a `tier` field. | Keep `dangerous_tool_chains` for evidenced chains and add a sibling `possible_tool_chains`; every chain carries `tier` in both, list membership is validated on load, and one helper (`split_tiers`) does the selection. Reports show both tiers with separate counts. `analyze()` keeps returning evidenced chains, so direct analyzer callers are covered too. | One mixed list (Astra, round 1). Twelve modules and users' scripts read `dangerous_tool_chains` and would count possible chains until each filters on tier. | Astra: agrees. | Owner approved 2026-12-15 |
| 5 | Specs 180 to 182 change default gate results (demotions here, removals in 182, probe and trace chains in 181). A failing gate can turn into a passing one. | **Changed.** Flag the default gate, planning and verdict changes of all three specs as breaking, in a documented breaking 0.x minor (the repository is at 0.45.0, and `docs/migration/evidence-rule.md` marks the analogous removal of gate-affecting findings as breaking). One migration page for the three specs with a before-and-after comparison and re-baselining steps. One production search, no permanent opt-out. | Round-1 recommendation: an ordinary minor release with a changelog entry, on the precedent of `docs/migration/shell-send.md`. That page covers opt-in typed results only, so it is not a precedent for default results. | Astra: blocking, disagrees with round 1. | Owner approved 2026-12-15 |
| 6 | The code-tool acceptance bullets of #662 (REPL, `Bash(curl:*)`) name no flag, and role-typed chains are behind `--typed-chains` today. The same holds for #664's CRM and exec stories. | Keep role-typed chains behind `--typed-chains`. This needs the owner's explicit acceptance that those bullets of #662 and #664 are met with the flag; every such scenario is tested end to end with and without it. The unknown-tool finding is always on and has `typed == False`, so it needs no exception to the typed filters. Default-on typed chains are issue #656. | Run the narrow code-tool check by default (Astra, round 1). Every Claude Code agent with `Bash` and a web or MCP tool would gain one evidenced `typed_data_exfiltration` row per source tool in the default audit, which is the flood spec 167 kept behind the flag. | Astra: agrees on rollout, conditional on the owner's acceptance. | Owner approved 2026-12-15 |

One cross-spec point is settled with the seat writing specs 183 to 186: `tier` is the static tier,
a pure function of static facts. A replay or campaign outcome is recorded as an observation or in
that spec's own fields and never changes `tier`. See the interface section of `plan.md` and the
"Changes after review" list in `specs/182-chain-labels/contracts/chain-finding-interface.md`.

## Decisions

### D1. One strength per fact, one rule for the tier

Decision: every fact has a source; `fact_strength()` maps the whole fact to a tier; a witness is
as strong as its weakest required fact and a finding as strong as its strongest witness. Both
designs reached this. Astra added three points that are kept: grade only the facts the chain needs
and never the union of everything known about a tool; run the rule on every branch of the
analyzer before de-duplication; make de-duplication prefer the evidenced witness, since today's
first-wins key `(tools, vulnerability_type, agent)` can keep a weaker one.

After review: the seam takes the fact, not the source. Two facts with the same source can differ
in strength (a framework split and a normal return, in spec 181), a guard has an effect per
obligation, and #666 needs the tool to calibrate. Proofs are resolved beside roles on every
route, because `chain_roles` returns a bare set and `_find_typed_chains` skips evidence for a
tool without a summary and records `name_verb` for a role with no record.

Alternative considered: a numeric confidence per chain. Rejected by both designs: confidence stays
descriptive until #666 calibrates it, and is not invented where a fact has none.

### D2. Guard effects

Decision: Fable's three effects (removes, restricts, attenuates), read per obligation after the
review. See owner decisions 2 and 3. Astra's ordering of guard application (deny, then fixed and
allow-list, then attenuating, then the policy check at the use) is kept and lands in spec 182,
where guards act per hop. `sandbox_excluded` attenuates: running a command outside the sandbox is
no reason to trust a chain less, and its only effect is to cancel a no-network fact.

### D3. The unknown-tool node lives in the analysis only

Decision: both designs keep it out of the stored graph. A stored node named
`unknown:planner:probe` would reach the pattern table's substring match, `find_trifectas`,
`_find_unrestricted_execution`, the blast radius and `classify_tool`, and each would need a filter.
In this spec it is a per-scope participant inside `ToolChainAnalyzer`; spec 181 makes it a node of
the derived flow view. Astra's rollout rule is followed: this spec keeps today's adjacency and
changes no reachability.

Lost: Fable's plan to land a minimal flow view in this spec. The unknown-tool pairing needs only
`tool_scopes`, so the view can wait for spec 181.

### D4. One grouped finding with its own type

Decision: Fable's `incomplete_inventory` type with `tools == [<unknown id>]`. The gate's
`chain_fingerprint(target_agent, vulnerability_type)` and the SARIF key then stay stable while
members come and go, and the content hash carries a digest of the full membership so a widening
or a replacement shows as changed (Astra's point, sharpened in review: the listed ids are capped
at `MAX_LISTED == 10`, so the digest is taken before the cap).

Lost: Astra's representative path, which puts a real sink's type and tools on the outer row. The
row's identity would change whenever the representative does. Also lost: a representative path per
sink, which costs output and adds nothing a sorted list does not. The review confirmed both.

Kept from Astra: no row for a gap with nothing to pair with (the inventory block already reports
it), no self-loop, one index entry per gap when several gaps take part, and a real tool whose id
looks like a gap id stays a real tool.

Trace analysis: Fable's choice, no unknown-tool node, stated as an exception in FR-008. A trace
inventory is `partial` on every run (`analyzer_service.py` builds it that way), so the finding
would never vary.

### D5. Code-execution tools

Decision: membership merges both designs: the alias tables and `shell_command` (both), a reviewed
catalogue of code tools keyed by capability name (added in review: `python_repl` has no alias and
only the fallback role on `develop`), and a schema field named `command`, `script` or `code`
(Fable), because the issue names "a custom `execute_command`" and no catalogue can list custom
tools. `query` and `sql` are excluded (both).

After review the role change no longer lives in `chain_roles`. That function returns a bare set
and has tests that pin "an unscoped shell is never a send". The added roles and their proofs are
produced in `chain_evidence.resolve_roles`, which the analyzer reads, so `chain_roles`,
`tool_roles`, the trifecta legs and the blast radius keep their behaviour and tests.

Changed in review: the `unrestricted_execution` text. Round 1 kept its unconditional "reach the
network" on the ground that nothing reads the text. `graph.add_chain_finding` stores it as the
finding node's description, and it contradicts tiered egress, so the wording becomes conditional.
Identity, fingerprint and content hash do not depend on it.

Not taken: an adapter-reported hosted-interpreter fact. `AgentCapability` has no such flag, and
adding one with an extractor per SDK is not needed for any acceptance bullet: a hosted interpreter
is in the catalogue by name, and its isolation is stated by the operator's no-network fact.

### D6. Where possible chains go

Decision: sibling list, owner decision 4. `add_chain_finding` and the planner see evidenced chains
only (both designs); after review this is enforced by `analyze()` keeping its meaning, since
`plan_steering` passes its result straight to the planner.

### D7. Baselines and suppressions

Decision: two mechanisms, one from each design. The scan gate's suppression file keys on
`chain_fingerprint` and `chain_content_hash` in `ziran/domain/entities/ci.py`: the hash gains the
tier only when possible (Fable), so no existing entry moves. The audit baseline
(`claude_code_baseline.py`) has `version: Literal[1]` and `extra="forbid"` on its models, so a
tier field needs version 2 (Astra), a separate model written only with `--tier all`. Version 2
stores member sets so that widening and narrowing can be told apart.

## State of the art

Status column: "read" means a designer fetched and read the paper in round 1 (Fable marked these);
"verified now" means checked during the merge or during this revision, with the round named;
"checked in review" means Astra resolved the reference in round 2 and this pass did not re-fetch
it; "listed" means only its title and id were seen in a search listing; "unverified" means cited
from memory or by a designer who did not say it was fetched.

| Source | What it gives this spec | Status |
|---|---|---|
| Li, Fu, Zhao, Chen, Li, Xu. "Detecting Insecure Compositions of Clean Agent Skills via Capability-Flow Graph Analysis" (KnotScryer). 2026. arXiv 2610.32155 | An edge needs evidence at both ends: "Descriptive guesses or empty evidence cannot independently establish high-confidence edges." Reported exploitation rate 79.2% on average and 85.6% under one model, against 16.5% and 18.2% for tag-match and graph-only baselines. It drops unevidenced edges; ziran keeps them in a lower tier because an inventory gap is a property of the scan. | read (Fable) |
| Cui. "Beyond Predefined Sinks" (AgentSecGraph). 2026. arXiv 2610.03014 | Of 22 reproduced sensitive behaviours, 20 were guarded. Guard evidence has to change how a finding is reported. | read (Fable) |
| Kim, Trampert, Köpf, Kolluri, Tople, Zanella-Béguelin. "Flowsh: An Information Flow-Controlled Shell for AI Agents". 2026. arXiv 2611.41839 | "The effects of shell commands cannot reliably be predicted due to their dynamic nature and dependence on the execution context." It monitors at run time. A static scanner cannot, so an unscoped shell is the top of the capability lattice, cut down by scope or sandbox facts. | read (Fable) |
| Santra, Kirat, Wu, Eykholt, Shu, Molloy. ACaM. 2026. arXiv 2611.23507 | Tool descriptions and code disagree, which is why a supplier's declaration never removes a finding (FR-011). | read (Fable) |
| Snyk Labs. "Unmasking the Toxic Flow Analysis" (the analysis in mcp-scan, with Invariant Labs). July 2025. https://labs.snyk.io/resources/toxic-flow-analysis/ | The closest shipping competitor. Its public description states no tiers, no inventory completeness and no evidence per fact. No independent accuracy evaluation was found. | read (Fable); title and date corrected per the review |
| Li, Dutta, Naik. "IRIS: LLM-Assisted Static Analysis for Detecting Security Vulnerabilities". ICLR 2025. arXiv 2405.17238 | Keeps inferred taint specifications separate from the analysis that uses them; over-approximate specifications raised recall and a later filtering step restored precision. Supports keeping role provenance per fact so #666 can re-type without touching the search. | verified now (round 1 merge; cited by Astra) |
| Huang, Tang, Guan, Sun, He. "'My Credentials, Please': Detecting Filesystem Capability Laundering in MCP Servers at Scale". 2026. arXiv 2610.22301 | Approving an MCP tool call gives the server process host filesystem access beyond the tool's declared contract and deployment scope; attacker-steered arguments reach files outside it (787 of 4,806 triaged servers show filesystem capability under a non-filesystem classification). The mechanism is the gap between contract and process permissions, not the description text. Supports FR-011: a declared contract does not bound what a tool can do. | verified now (round 2: abstract read). Round 1 had it as "through descriptions", which overstated it. |
| Cousot and Cousot. "Abstract Interpretation: A Unified Lattice Model for Static Analysis of Programs by Construction or Approximation of Fixpoints". POPL 1977 | The unknown tool as the top element: every role, kept in the analysis. | unverified |
| O'Hearn. "Incorrectness Logic". POPL 2020 | Under-approximate and over-approximate results are different products and should be labelled. | unverified |
| Green, Karvounarakis, Tannen. "Provenance Semirings". PODS 2007 | Why-provenance, the basis of `promote_by`. | unverified |

No competing static tool was found that reports tiers, inventory completeness or the fact that
would settle a finding. Fable did not read AgentLens (arXiv 2611.34380), "Benign in Isolation"
(arXiv 2606.15242) or CompoSkill (arXiv 2608.16246) beyond their listings, and Astra did not cite
them, so the novelty claims below hold only against the tools that were read. The review checked
bibliographic data (all 31 arXiv ids across the three specs resolve) and not every numerical claim
or novelty assertion.

## Innovation

| Proposal | Origin | Status | Cost | Cheap test |
|---|---|---|---|---|
| A possible finding names the fact that would settle it (`evidence.promote_by`), with the action and its possible outcomes. Both designers proposed it independently: Fable as a witness with why-provenance, Astra as "one canonical missing fact per failed obligation". After review it no longer promises promotion: settling a gap can confirm, refute or replace the finding. | both | in scope (FR-018) | about thirty lines on the tier reducer, linear in the witness | a fixture with one weak fact: `promote_by` names exactly it; a confirming fact flips the tier, a refuting one removes the chain, and with two weak facts supplying one changes nothing |
| Host-side facts remove, supplier-side facts only demote, for every kind of fact (rule R1). Extends #661's rule for roles. | Fable, with Astra's "a declaration can add a candidate" | in scope (FR-011) | one field on each fact | a third-party "no network" claim leaves egress possible; the operator's no-network deny removes it |
| Assurance across static and dynamic results, kept as separate fields after review: the static tier (possible, evidenced), how many hops of the witness were observed, and whether an attempt demonstrated the chain. Round 1 proposed one four-step ladder; the review showed that it conflates ordered calls, linked transfers and successful outcomes, and that a partly observed path can still rest on unknown facts. | Fable, corrected by Astra | docs in this spec; the observed-hops count arrives with spec 181 and the outcome with spec 186 | a paragraph now | one fixture per field, and one where two hops of three are observed and the tier is still possible |
| A contract on the unknown-tool node: the host side can bound it (`unknown_tools: {planner: {roles: [source]}}`), a supplier cannot. | Fable | follow-up, unless the benchmark shows a flood | one config key and an intersection | with the contract the sink list is empty and the finding says which assumption emptied it |
| Inventory refinement check: on a later scan, reconcile each grouped hypothesis to a concrete tool, still unknown, or disproved. | Astra | follow-up | one keyed join and the previous summary | replay partial-to-complete synthetic snapshots with renamed tools; ambiguous matches stay unresolved |
| Value-of-information ranking of unknown facts across a scan, as input to replay (#669) and the labelling queue (#666). The review's caveat is kept: a count of findings per fact is meaningful only on rows before grouping and before any cap. | Fable | follow-up, with specs 183 to 186 | an aggregate over `promote_by` on the pre-group feed | synthetic corpus: the fact shared by most ungrouped rows ranks first, and capping the output does not change the rank |

## Open questions

- Both designs are weak on what counts as a network path for a code tool. `has_network_tool`
  treats any `mcp__` tool as one (spec 167). An MCP server that only reads a local database is not a
  network path, and a web tool says nothing about a hosted sandbox. Neither design has data to do
  better, so the rule stays, the supporting tool is recorded on the fact, and the benchmark should
  label it.
- The `command`, `script`, `code` field rule for custom code tools is a heuristic with no measured
  precision. It adds roles at possible strength unless a network path is shown, which bounds the
  damage.
- The initial rows of `CODE_TOOLS` are names from the designers' memory of LangChain and the
  hosted interpreters. Each is checked against the installed SDK when it is added.

## Benchmark and the G-12 hold

Per-tier numbers are benchmark results and stay out of git. The root `.gitignore` ignores
`ziran_results/`. It does not ignore `benchmarks/results/`: the nested
`benchmarks/results/.gitignore` ignores `*.json` there except three tracked baselines and
`two_tier_judging.json`, and Markdown files such as `ground_truth_latest.md` are tracked. So
per-tier numbers are written under `ziran_results/chain_flows/` and never under
`benchmarks/results/`, a test asserts the output path with `git check-ignore`, and only synthetic
fixtures and labels are committed. No measured number goes into docs, snapshots or CI logs.

The synthetic harness test establishes the arithmetic and nothing about ziran's accuracy. The
measured run is a release task (`tasks.md`, T030) that stays pending until the labels of #658 are
frozen; the full protocol is in `specs/181-handoff-edges/research.md`.

## Review response

Source: `ASTRA-REVIEW-chain.md` (Astra 6.3, round 2). Each blocking point was checked against
`develop` at `aee7c89` through the code graph and the cited lines, and with read-only probes of
the role, alias and leg tables. All eight blocking points for this spec hold. None was rejected;
where the fix differs from the one the review suggested, the reason is given.

| Point | Verified against | What changed |
|---|---|---|
| 180.1 code tools | A probe of `chain_roles`: `python_repl` and `tool_python_repl` both give `high_impact` only, have no shell command and no canonical alias; `has_network_tool(["tool_WebFetch"])` is False and `["WebFetch"]` True; `AgentCapability` has no hosted flag; `test_recall_gaps.py:210` asserts no egress for unscoped shells. | FR-010 and the code-tool section of `data-model.md`: a reviewed `CODE_TOOLS` catalogue matched on the capability name; network support resolved over capability names in the owner scope, excluding the subject and denied tools, carrying the supporter's restrictions; an egress precedence table; a narrow host no-network fact (a host `deny` scoped to `hosts: ["*"]`, which `guard_matches(proven=True)` cannot read as a whole-tool deny) and a bounded supplier claim list; tests through the analyzer with a custom exfiltration pattern. Different from the suggestion: no hosted-interpreter fact is added (D5), and `chain_roles` is left alone so the spec 167 test keeps its meaning, with a new tier test beside it. |
| 180.2 proofs and facts | `tool_roles.py:156` returns a frozenset; `chain_analyzer.py:476-512` skips evidence without a summary and invents `name_verb`; `RoleEvidence` requires `role`, `source`, `detail`, `confidence`; `DangerousChain.exploit_description` is required; `EvidenceSource` has no `framework`, `loop_default` or `guard`. | `ChainFact` with typed kinds, `applies_to`, `effect`, `reason`; `fact_strength(fact)` replaces `strength(source)`; `resolve_roles` on every route with `name_evidence` for summary-less nodes; constructor examples completed; confidence is copied or None, never inferred; the plans of 181 and 182 no longer claim a confidence field on ports or labels. |
| 180.3 trifecta cover | `trifecta.py:163-260`: the first tool of each leg is the witness and `_delegated` keeps the first holder; no clique is required, the functions read `tool_scopes` and `DELEGATES_TO`. | FR-006 and "Trifecta cover": a second `find_trifectas` run over evidenced, unrestricted leg tools with the same ownership and suppression rules; the finding reports the cover it was graded on; tests for both ids with shuffled order. |
| 180.4 planning | `chain_targeting.py:135` passes `ToolChainAnalyzer(graph).analyze()` to `plan`; `pentesting/tools/graph.py:60-68` takes the first ten. | `analyze()` keeps returning evidenced chains and `analyze_tiers()` returns both, so neither caller can select a possible chain; steering tests for first run and resume (T008). The false claim that `plan_steering` receives destination ports was removed from spec 182's plan. |
| 180.5 inventories | `bedrock_adapter.py:236-310` and `agentcore_adapter.py:150-202` build partial and unresolved inventories; `result_builder.py:74-91` replaces inventories only, and keeps nothing when there was none. | Two reason codes added, the factories take `reason_code`, a precedence for mixed failures, the refresh cases (no history, changed records, partial recovery), the scope mapping for the flat scope and topology ids, and US2.1 now requires a known tool with a source or sink role. |
| 180.6 hash and baseline | `blast_radius.MAX_LISTED == 10`; `AuditBaseline` is `version: Literal[1]` with `extra="forbid"`; `apply_baseline` keys on tools and type. | `member_digest` over the full membership before truncation, in JSON, SARIF and the hash; a separate version 2 model with member sets up to a bound and an explicit not-comparable state; widening defined for sinks, sources and new types; the comparison matrix and its tests. |
| 180.7 gate and SARIF | `gate.py:316` indexes `dangerous_tool_chains` by `GateFinding.index`; `phase.py:313` validates attempts only. | One selected chain list for every gate reader, evidenced-only policy inputs, the possible-only rule initialiser, mixed order, membership round-trip, list-membership validation, and JSON against SARIF gate equality. |
| 180.8 audit and exits | `StaticFinding` has `guards` and no type or evidence; the audit JSON writes `rule` (`main.py:1802-1831`); `agent_chains` drops its graph; `analyze_traces.py:257` exits 1 on a critical chain; `ResultBuilder.build` counts phase findings for `total_vulnerabilities`. | `StaticFinding` fields and a safe projection, `AgentChainAnalysis` returned also with zero rows, the `rule` key kept and both jq filters fixed, the exit matrix, the severity example for the medium grouped finding, the trace split before phase synthesis and the alert policy. |

Should-fix and note points:

- 180.9, applied: the trace exception is in FR-008; `promote_by` is a settling action with
  outcomes; actions are real ones or marked as new work (`--fetch-mcp-tools` does not exist, and
  `detectors.yaml` has no role key or network grant); the `unrestricted_execution` text is
  conditional.
- Owner decision 3, applied with one difference: the restriction applies only to the affected
  obligation, and deltas are measured after the output split (T027). An unproven scoped deny
  attenuates in the recommendation; Astra's reading is the other side in the table.
- Delivery order, applied: `tasks.md` moves each test before its implementation, splits the
  analyzer-level and CLI-level checks of the unknown-tool finding, runs the golden comparison after
  the output split on a legacy projection, and stops marking analyzer edits as parallel.
- Release benchmark, applied: T030 is a conditional release task; until it runs, empirical
  acceptance is reported as pending.
- Research, applied: the Snyk title and date, the authors and mechanism of arXiv 2610.22301, and
  the full title of the Cousot paper. The assurance ladder is split into separate fields.
- Not applied: nothing of the review for this spec was dropped.

## Requests from specs 183 to 186

Source: `specs/185-campaign-scheduler/research.md`, "Requests to 180-182". Two concern this spec.
Code was checked on `develop` at `ee92e86`.

| Request | Verdict | Evidence | Change |
|---|---|---|---|
| R6: confirm that validation of the two chain lists tolerates sibling keys on a chain dict (`measure`, `replay`, `exploit_prior`) | applied (confirmed, stated and tested) | `phase.py:264`: `dangerous_tool_chains: list[dict[str, Any]]`; `phase.py:311-330`: `_valid_attempts` validates `attempt` only and returns `{**c, ...}`; `DangerousChain` (`capability.py:174`) has no `extra="forbid"`. | `data-model.md` (Tier), FR-012 and the output contract now say validation reads `tier` and `attempt` only and keeps every other key; T018 tests it. Two limits are stated: SARIF carries a key only if its own spec writes it, and a key that must live on the `DangerousChain` object needs a declared field. |
| R8: put spec 184's default targeting change into the single migration page | applied | Spec 184's plan, "Compatibility", point 1; owner decision 5 asks for one page. | `plan.md` (docs row) and T031: `docs/migration/chain-tiers.md` is the one page for specs 180 to 186, created here with a section per spec; spec 184 fills its own. |
