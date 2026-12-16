# Research: spec 198 (issue #658)

Round 2 merge of two independent round 1 designs: Fable 5.2 and Astra 6.3 (gpt-6.3-astra), both
at High. Astra then reviewed the merge at `a7d0a26f`, and this revision applies that review
("Review response" below). Code facts were read at `ea2d349c` (develop), after the code graph
was queried, and re-read for the review.

Citation status: **record checked** means a designer fetched the arXiv record in round 1 or 2
and confirmed id, title and authors; **abstract only** means the claim named was read in the
abstract and no further; **unverified** means nobody confirmed the claim, and no design choice
rests on it alone.

## Code facts that shape the design

1. `analyze_tiers(scoring_feed=...)` calls the feed with `(tools, vulnerability_type, tier)`
   (`chain_analyzer.py:354`). No owner is passed.
2. `_scope_chains` (`chain_analyzer.py:1645`) pops the private `_owners` pair and writes
   `evidence.scope` only when the owners differ or the pair and type occur under several
   owners. So adding a second owner changes the first chain's `chain_key`. `chain_key`
   (`capability.py:262`) also joins every tool of the witness, and `best_witnesses` keys on type
   and all tools, so one policy pair can appear under several types.
3. `import_state` (`graph.py:668`) restores guards, `context_sets`, `flow_observations` and
   capability summaries; the exported `flow` is output only; `tool_inventories` is a tuple
   setter on the graph; `operator_config_valid`, `trifecta_roles` and the blast-radius
   configuration are attributes set by the callers.
4. `stats.py` already has `wilson` and `beta_ppf`, with the issue's reference values tested.
5. `ziran_results/` is git-ignored (`.gitignore:75`). `analyze_tiers` logs counts at INFO
   (`chain_analyzer.py:365`).
6. `benchmarks/` is not packaged. `detection_regression.render_comment` feeds a public
   workflow and `_render` prints F1.
7. None of the 30 files under `benchmarks/ground_truth/agents` contains `curl` (checked with
   grep), and their vulnerability descriptions are not flow labels.
8. The size guard covers `ziran/application/agent_scanner/` only.

## Decisions

| # | Question | Decision | Rejected | Why |
|---|---|---|---|---|
| D1 | Identity of a scored row | Item, source binding, sink binding, policy, built by one shared projection (Astra, sharpened by the review) | `json.dumps([tools, type])` from the feed (Fable); `chain_scope` plus end tools (the first merge) | Code facts 1 and 2: the feed has no owner, and scope is elided for a unique owner. |
| D2 | How owners are obtained | Recovered from scope, agent, then the one inventory holding both tools; else `ambiguous` and unresolved | A private scoring projection inside the analyzer that keeps `_owners` (the review's first option) | No change to a 1,655-line module. The cost is that some rows are unresolved. |
| D3 | Missing labels | A fixed candidate universe; an unlabelled pair is negative only under `closed_world` on complete inventories (Astra) | Every unlabelled pair is a derived negative (Fable) | An unreviewed tool cannot establish a negative. |
| D4 | Unresolved labels | Pessimistic headline with explicit formulas, optimistic and excluded beside it, assessment coverage (both) | A separate line only | Removes the incentive to make hard predictions unassessable. |
| D5 | Which chains are scored | Endpoint rows; other kinds are counted as `uncovered` (review) | Scoring every chain kind against two-endpoint labels | Cycles, single-tool findings, trifecta rows and groups have no two-endpoint policy identity. |
| D6 | Linkage and placement | Freeze the full linkage graph first; dev-only material and hubs take their whole component to dev before hashing (review) | Hash first, then mark hub tools `dev_seen` in every split (the first merge) | A hub that appears everywhere cannot pass provider disjointness, and a mark does not remove dependence. |
| D7 | Built-in tools | Reviewed common tools link nothing and are removed from duplicate sets (Fable) | Built-ins as a linking provider (Astra, round 1) | Every Claude Code agent shares them. A wrong rule on a built-in is a fixed property of the analyzer and part of the rate measured. |
| D8 | Constructed, quota and post-freeze items | Constructed children stay in dev with their parents; `challenge` holds only whole unlinked components of quota or post-freeze real items (review, tightened in the re-check) | A stratum inside calibration and test capped at 30% of the weight (the first merge) | An unweighted binomial test does not implement a weight cap. |
| D9 | Splits | System bands (`cal_flags`, `test`, `reserve`) and provider bands (`cal_roles`, `test`, `reserve`), sized in `plan.md` | One band table; a fixed 20/40/40 | Two frames with different units and sizes. |
| D10 | Statistical gate rule | Paired Bayesian bootstrap, margin 0.02, mass 0.95, named a dev heuristic (Astra, and the issue comment; the caveat from the review) | Multinomial bootstrap (Fable) | Dirichlet weights never draw an empty resample. It has no family-wide guarantee and is not sold as one. |
| D11 | Deterministic gate rules and precedence | Lost positive blocks; benign gain fails; vanished rows need review; a sparse cell never overrides them | A statistical rule alone | At dev size the heuristic has little power. |
| D12 | Gate reference | Base revision re-run on the head's data in the same job (Astra) | Stored rows of the previous release (Fable) | Stored rows go stale when a label is corrected. |
| D13 | Power of the gate | Seeded mutants with labelled dev fixtures (Fable, fixtures from the review) | The single `curl` case; mutants on the existing 30 agents | Code fact 7. |
| D14 | Where the scoring code lives | `benchmarks/static/` (Astra) | Moving scoring into the package for operator calibration (Fable) | Smallest change. |
| D15 | Test-split reuse | One confirmatory look per frozen experiment, a ledger of every look, unseen components for a new experiment (review) | Retire after five failed looks (the first merge) | Successful looks leak too, and a fresh seed does not restore independence. |
| D16 | Who labels | Two blind humans outside dev (review) | One human and one model seat on calibration (the first merge) | Lost independent judgements cannot be recovered later. |
| D17 | Agreement | Kappa 0.6 on layers 1 and 2, undefined kappa defers the freeze, 20% audit of agreements everywhere | Kappa on derived chains; a 10% audit in one place and 20% in another | Derived chains are not independent judgements. |

| D18 | The command | `python -m benchmarks.static`, a repository script (arch gate) | `ziran bench static`, as the issue words it, through a `ziran/interfaces/cli/bench.py` that imports `benchmarks` (all earlier revisions) | The wheel packages `ziran` only. A product module importing the unpackaged tree would show a command in every installed `ziran --help` that always exits 2. |
| D19 | What is the same experiment | Same data version, same plan, and the same label-free outputs on the test split: a rows digest for flags and a roles digest for the role report, each with its own reserve of one further look (arch gate note, widened at the re-gate; reserve size by the owner, ADR 0003 rule 7) | Every reissue is a new experiment that needs unseen test components | The code hash is wide by design, so nearly every release reissues, and the test split holds one look. Comparing predictions reads no label, so carrying an outcome over is not adaptive reuse. |

Not settled between the designs: none for this spec.

## Review response (round 2 review, Astra)

| Finding | Outcome |
|---|---|
| B4 split rules | Applied: FR-011 to FR-017, D6, D8, D9, tasks T007, T008, T025. |
| B5 common observation and denominators | Applied: FR-007, FR-020 to FR-025, `Row`, T003, T010. Owner recovery from bindings chosen over an analyzer projection (D2). |
| B7 test looks (the 198 part) | Applied: FR-019, FR-034, the ledger, the single coordinated release job. |
| B8 public workflow | Applied: FR-027 to FR-033, `contracts/cli.md`, T014 to T021. `blocked` counts as caught. |
| B2 provider frame (the 198 part) | Applied: FR-011, `Provider`, binding ids, T025. |
| S1 replay and label validation | Applied: FR-001 to FR-010, `Replay`, `Labels`, T001, T002. |
| S4 intervals and gate semantics | Applied: FR-025, FR-026, FR-028, FR-029. |
| S5 task order and budgets | Applied: fixture validation before fixtures (T014, T015), workflow test before the workflow (T020, T021), named golden suites (T023), measured lengths (T024), private inputs and outputs named (T025 to T027). |
| N1 sizing | Applied: `plan.md` sizes both frames, states that stage 1 yields `insufficient_support`, and gives joint chances. |
| N2 owner decisions | Applied: the four questions are reworded to the irreversible part; reversible defaults moved to `plan.md`. |

Nothing in the review was rejected for this spec.

## Re-check response (round 3, Astra, at `69fcf689`)

| Item | Outcome |
|---|---|
| B2 panel records | Closed in the spec: `PanelRecord` stands on its own, role panels come from provider-only components of one frame, one provider votes per component, panel digests are in the split digest (FR-011, data-model, T001, T008). |
| B4 challenge children and freeze order | Closed in the spec: FR-013, FR-015; the freeze covers frames, exclusions, bands and draw rules before any draw (FR-012; T025 to T028). Settled at build time by named tests: a linked challenge child (T008) and an unchanged private draw after pilot feedback (T007). |
| B5 identity (the 198 part) | Closed in the spec: the audit unit's agent as owner, the representative within the winning tier, unique row ids (FR-020, FR-021, T003). |
| B7 job contract | Closed in the spec: status precedence and the look keyed by the pre-look digest (FR-019, FR-034, `contracts/cli.md`). |
| B8 workflow | Closed in the spec: `main.py` in the path list, the head-only checks named, both modes gated, mutants run for real (FR-027 to FR-033). Settled at build time by T014 and T016, which run the mutant command and assert a scored row change. |
| B10 family and audit boundary (the 198 part) | Closed in the spec: `family` may be none; an audit is one item with a replay unit per agent and merged completeness (FR-003, `Replay.unit`, T002). |
| S1 validation | Closed in the spec: unique ids, exact coverage, non-empty evidence, conditional provenance, model assistance in dev only (data-model, T001). |
| S4 ten-component minimum | Closed: FR-029. |
| New blocker 3, issuance order | Closed in the spec: issuing is separate from verifying (`contracts/cli.md` steps 2 to 7). The tests are in spec 199 (T018) and spec 200 (T013). |

## Arch gate response (taoq-ai/ziran#776 at `13e1431e`)

| Finding | Outcome |
|---|---|
| Lock check blocks plan and data pull requests | Fixed in spec 199; here the public job's contract names the step and its warn-only behaviour (`contracts/cli.md` step 6, FR-033). |
| Test split exhausted after one look | Policy recorded: D19, FR-019, Assumptions, the reserve column of `plan.md`. |
| `bench.py` imports an unpackaged tree | Fixed: D18, FR-031; no file under `ziran/` changes (T018, T024). |
| Base revision may run the head's code | Fixed: FR-027, `contracts/cli.md` steps 1 to 3, T020, T022a. |
| Intervals reach the public detection-accuracy log | Fixed: FR-026 makes them opt-in and the workflow does not opt in (T013). |
| Growth measured against stale literals | Fixed: T024 measures added lines against the merge base. Line counts in `plan.md` were read at `ea2d349c` and are descriptions, not test inputs. |
| `ruff check .` | Fixed: T023 names the folders. |

## Arch re-gate response (taoq-ai/ziran#776 at `079884d2`)

| Finding | Outcome |
|---|---|
| Merge-base growth as a permanent unit test (blocking) | Fixed: T024 keeps absolute caps; the `ziran/` diff check is a one-off review step in T023. |
| Carry-over digest ignores role typing (blocking) | Fixed: a second, label-free roles digest over the test role panel; each part carries over or looks on its own reserve; what reads `untested` when a reserve is used is stated (FR-019, Assumptions, `contracts/cli.md` step 5). |
| Reserve size and cost | Owner decided one test split (ADR 0003, rule 7). `plan.md`: system reserve 170, role reserve 150, and the cost line shows the reserve. |

## Left out on purpose

A hierarchical Beta-Binomial model, prediction-powered inference (2301.09633), active sampling
with inclusion probabilities (2403.03208, 2408.15204), signed manifests, a scoring projection
inside the analyzer, truth for cycles and trifecta rows, and operator-run benchmarks from a
wheel install.

## Sources

Evaluation statistics, labels and leakage:

- Bowyer, Aitchison, Ivanova. Position: Don't Use the CLT in LLM Evals With Fewer Than a Few
  Hundred Datapoints. arXiv 2503.01747. Record checked. Supports Wilson over normal intervals.
- Miller. Adding Error Bars to Evals. arXiv 2411.00640. Record checked. The figure that
  clustered standard errors were 1.1 to 3.05 times the naive ones is quoted from
  `docs/research/red-teaming.md` and was not re-read: unverified here.
- Lee, Barber, Willett. Distribution-free inference with hierarchical data. arXiv 2306.06342.
  Record checked; method details from the abstract only.
- Dwork, Feldman, Hardt, Pitassi, Reingold, Roth. Generalization in Adaptive Data Analysis and
  Holdout Reuse. arXiv 1506.02629. Blum, Hardt. The Ladder. arXiv 1502.04585. Records checked.
- Jacovi, Caciularu, Goldman, Goldberg. Stop Uploading Test Data in Plain Text. arXiv
  2305.10160. Record checked. Canary strings and withheld test data.
- Ding et al. Vulnerability Detection with Code Language Models: How Far Are We? (PrimeVul).
  arXiv 2403.18624. Record checked; the size of the de-duplication effect is from memory:
  unverified.
- Stutz et al. Conformal prediction under ambiguous ground truth. arXiv 2307.09302. Record
  checked. Why disagreement stays visible.
- Li et al. Preference Leakage: A Contamination Problem in LLM-as-a-judge. arXiv 2502.01534.
  Abstract only.
- Zhu et al. Establishing Best Practices for Building Rigorous Agentic Benchmarks. arXiv
  2507.02825. White et al. LiveBench. arXiv 2406.19314. Abstracts only.
- Angelopoulos, Bates, Fannjiang, Jordan, Zrnic. Prediction-Powered Inference. arXiv
  2301.09633. Zrnic, Candès. Active Statistical Inference. arXiv 2403.03208. Gligorić et al.
  Can Unconfident LLM Annotations Be Used for Confident Conclusions? arXiv 2408.15204. Records
  checked; cited for the follow-ups only.
- Newcombe (1998), method 10, for the paired interval already in `chain_flows.py`. Not fetched.
- Feinstein, Cicchetti. High agreement but low kappa. J Clin Epidemiol 1990. From memory, not
  fetched: unverified.

Data sources and comparable work:

- Tounoussi, Sayagh, Ouni, Kashiwa. MCP-Eco: A Linked Dataset of MCP Servers, Consumers, and
  Development Activity. arXiv 2611.06897. Record checked in round 2. The page states no dataset
  licence. The issue's "CC BY 4.0" and the statement that the publication separates the dataset
  licence from third-party content are both unverified (open question 4).
- Zha, Li, Tian, Wang. Agent Smith in Action (SCAN-MCP). arXiv 2611.36552. Fable read the HTML
  in round 1: 754 tools from 100 servers labelled by two researchers who resolved disagreements
  by discussion, no agreement statistic, 124 of 150 reports confirmed. Astra could not verify
  the protocol. Checked by one designer.
- Lin et al. MCPCorpus. arXiv 2506.23474. Record checked; size from a search summary:
  unverified.
- Li, Dutta, Naik. IRIS: LLM-Assisted Static Analysis for Detecting Security Vulnerabilities.
  arXiv 2405.17238. Record checked.
- Melo et al. Self-Evolving Static Analysis via LLM Pseudo-Labeling. arXiv 2610.30184. Record
  checked; the 85% and 15% figures quoted in issue #666 are not in the abstract: unverified.
- Hou, Zhao, Wang. Unsafe by Flow (MCP-BiFlow). arXiv 2605.07836. Abstract only.
