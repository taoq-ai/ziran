# Research: spec 198 (issue #658)

Round 2 merge of two independent round 1 designs: Fable 5.2 and Astra 6.3 (gpt-6.3-astra), both
at High. Code facts were read at `ea2d349c` (develop), after the code graph was queried.

Citation status: **record checked** means a designer fetched the arXiv record in round 1 or 2
and confirmed id, title and authors; **abstract only** means the claim named was read in the
abstract and no further; **unverified** means nobody confirmed the claim, and no design choice
rests on it alone.

## Code facts that shape the design

1. `analyze_tiers(scoring_feed=...)` calls the feed with `(tools, vulnerability_type, tier)`
   (`chain_analyzer.py:354`). The owner scope is not passed, so
   `benchmarks/chain_flows.py:scoring_rows` gives two owners with the same pair one id. The
   benchmark therefore reads the best witnesses the analysis returns and builds its own key from
   `chain_scope` and the end tools.
2. `chain_key` (`ziran/domain/entities/capability.py:262`) joins type, both owners and every
   tool of the witness. A changed middle tool changes the key, so it cannot be the label key.
3. `import_state` restores guards (`graph.py:679`); `tool_inventories` is a graph property set
   beside it. T007 pins the round trip.
4. `ziran/application/stats.py` already has `wilson` and `beta_ppf`; the reference values the
   issue comment asks for are in `specs/186-dynamic-results/contracts/stats.md` and tested.
5. `ziran_results/` is git-ignored (`.gitignore:75`), and `tests/unit/test_chain_flows.py`
   already asserts that a comparison prints no case names.
6. `benchmarks/` is not packaged (`packages = ["ziran"]`). `benchmarks.detection_regression`
   renders a PR comment with measurements, so it is not reused for this gate.
7. The size guard (`tests/unit/application/test_scanner_size.py`) covers
   `ziran/application/agent_scanner/` only: `scanner.py` at 750 and every other module there at
   400. This spec touches none of them.

## Decisions

Each row names the choice, where it came from and what was rejected.

| # | Question | Decision | Rejected | Why |
|---|---|---|---|---|
| D1 | Identity of a scored row | Item id, owner scope, end tools, policy (Astra) | `json.dumps([tools, type])` from the scoring feed (Fable) | Code fact 1: the feed drops the owner, so distinct findings collapse. |
| D2 | Missing labels | `unresolved` unless the item declares `closed_world` (Astra); under that declaration negatives are derived from tool labels (Fable's mechanism) | Every unlabelled pair is a derived negative (Fable) | An incomplete inventory or an unreviewed tool cannot establish a negative. |
| D3 | Unresolved labels in the headline | Counted against ziran on both sides (Fable), with the optimistic number, the number without them and assessment coverage beside it (Astra) | Reporting them only on a separate line | A benchmark can look better when hard predictions become unassessable; the pessimistic headline removes the incentive. |
| D4 | What links components | The union of both lists: repository, owner, provider, upstream toolkit, fork lineage, template family, near-duplicates | Either list alone | Forks and template families were missing from Fable's list, owners and duplicates from Astra's. |
| D5 | Built-in toolkits | They do not link agent systems (Fable). In spec 199 a framework's uncatalogued built-in toolkit is one provider (Astra) | Built-ins as a linking provider for systems (Astra) | Every Claude Code agent shares the built-ins; linking on them makes one component of the whole kind. A wrong rule on a built-in is a fixed property of the analyzer and part of the rate being measured, not a dependence between samples. |
| D6 | Calibration splits | Four bands: `dev`, `cal_roles`, `cal_flags`, `test`, widths set from the bounds before a freeze (both; Astra's sizing rule, Fable's stable hash) | A fixed 20/40/40 | The flag levels must not be fitted on components that fitted the role thresholds, and the widths depend on the target. |
| D7 | Statistical gate rule | Paired Bayesian bootstrap over components with a 0.02 margin and a 0.95 mass (Astra, and the issue comment) | Multinomial component bootstrap with "interval wholly below zero" (Fable) | Dirichlet weights never draw a resample with an empty denominator, which matters at 30 to 60 dev components. Fable's objection to a second model is met by adding no hierarchical model. |
| D8 | Deterministic gate rules | Kept from Fable and spec 181: a lost positive blocks unless listed in `accepted_changes.json`; a benign item gaining an evidenced chain fails. Astra's `review` on vanished predictions is added | A statistical rule alone | At dev size the statistical rule has little power; the named rules catch single losses. |
| D9 | Gate reference | Base revision re-run on the same data version in the same job (Astra) | Stored rows of the previous release (Fable) | Stored rows go stale when a label is corrected. |
| D10 | Power of the gate | Seeded mutants, each required to fail (Fable), plus synthetic confusion tables (Astra) | The single `curl` case of the issue | One mutant measures one stratum. |
| D11 | Where the scoring code lives | `benchmarks/static/`, with a thin `ziran bench static` that needs a source checkout (Astra) | Moving `metrics`, `score` and `compare` into the package so operators can calibrate (Fable) | Smallest change; `chain_flows.py` is not touched. Operator calibration is a follow-up, not needed for a first bound. |
| D12 | Interval for the count rate | Component bootstrap for false flags per 100 agents; Wilson only for proportions (Astra) | Wilson for all three metrics (issue text) | The count rate can exceed 100. |
| D13 | Test-split reuse | Gate on dev; test once per release candidate; log each look; retire after five failed looks (Fable); keep a reserve of unseen providers (Astra) | Gating pull requests on test | A gate on the test split turns it into a tuning signal (Dwork et al.; Blum and Hardt). |
| D14 | Label location | Calibration and test labels outside this repository, manifest hashes inside (both) | All labels public | Open question 1; builder seats grep the repository. |
| D15 | Agreement threshold | Kappa of at least 0.6 per layer with prevalence shown (Fable), plus an audit of a sample of agreements (Astra) | Second reviewer on a sample only (issue text) | A shared misunderstanding survives adjudication of disagreements alone. |

Not settled between the designs: none for this spec.

## Left out on purpose

A hierarchical Beta-Binomial model (the issue comment offers it as an alternative to the
bootstrap), prediction-powered inference (2301.09633), active sampling with inclusion
probabilities so queue items can enter calibration (2403.03208, 2408.15204), signed manifests,
and operator-run benchmarks from a wheel install.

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
  checked. Why disagreement stays visible to calibration.
- Li et al. Preference Leakage: A Contamination Problem in LLM-as-a-judge. arXiv 2502.01534.
  Abstract only. Why a model labeller comes from another family than a typing model.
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
  licence. The issue's "CC BY 4.0" and Astra's statement that the publication separates the
  dataset licence from third-party content are both unverified (open question 4).
- Zha, Li, Tian, Wang. Agent Smith in Action (SCAN-MCP). arXiv 2611.36552. Fable read the HTML
  in round 1: 754 tools from 100 servers labelled by two researchers who resolved disagreements
  by discussion, no agreement statistic, 124 of 150 reports confirmed. Astra could not verify
  the protocol. Treated as checked by one designer.
- Lin et al. MCPCorpus. arXiv 2506.23474. Record checked; size from a search summary:
  unverified.
- Li, Dutta, Naik. IRIS: LLM-Assisted Static Analysis for Detecting Security Vulnerabilities.
  arXiv 2405.17238. Record checked.
- Melo et al. Self-Evolving Static Analysis via LLM Pseudo-Labeling. arXiv 2610.30184. Record
  checked; the 85% and 15% figures quoted in issue #666 are not in the abstract: unverified.
  The rule that pseudo-labels only rank does not depend on them.
- Hou, Zhao, Wang. Unsafe by Flow (MCP-BiFlow). arXiv 2605.07836. Abstract only.
