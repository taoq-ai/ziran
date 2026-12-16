# Research: spec 200 (issue #667)

Round 2 merge of two independent round 1 designs: Fable 5.2 and Astra 6.3 (gpt-6.3-astra), both
at High. Code facts were read at `ea2d349c` (develop), after the code graph was queried.
Citation status words are those of `specs/198-static-audit-benchmark/research.md`.

## Code facts that shape the design

1. `analyze_tiers()` is called for reports at two places: `result_builder.py:158` (scan) and
   `claude_code_audit.py:197` (audit). Both hold the finished `ChainAnalysis` and know the kind
   of input. The analyzer itself does not.
2. `ChainFact` carries `strength`, `reason`, `confidence`, `kind` and, for guards, `effect`
   (`chain_fact.py`). Role facts take their confidence from `RoleEvidence`; other kinds carry
   none. The score in FR-001 therefore reads confidence from role facts only.
3. `ChainAnalysis.status` says whether the search saw every endpoint (spec 181, FR-016). It is
   the input of the `incomplete_analysis` status.
4. `stats.beta_ppf` gives the exact one-sided bound of FR-014 with no new code. `binom_cdf`
   comes from spec 199.
5. `result_builder.py` has 354 lines against a 400 budget; `gate.py` (468) and
   `chain_analyzer.py` (1,655) are already over and are not touched.

## Decisions

| # | Question | Decision | Rejected | Why |
|---|---|---|---|---|
| D1 | The test statistic | Exact binomial on one seeded chain per component (both designs) | A binomial over chain rows (the issue text) | One wrong role makes every chain through the tool wrong at once, so rows are not independent and the row-level test certifies too often. SC-001 keeps the demonstration. |
| D2 | What the certified precision is called | Cluster-balanced precision among sources that produce a flagged chain (Astra's name) | "The per-report share of false flags" (Fable) | A component can hold up to three systems, so the sampled quantity is per component, not per report. The name must match the sampling. |
| D3 | The score | Lexicographic and table-free: demoted facts, weakest role confidence, guard indicator (Astra's shape, with the count of demoted facts from Fable's reason table) | Fitted fact-score and guard-factor tables (Fable); `2 × confidence + guard` with missing confidence as zero for every fact kind (Astra) | No fitted table to store or invalidate. Astra's rule alone gives most chains a zero, because only role facts carry a confidence (code fact 2). |
| D4 | Error budget | Family-wide δ over the cells registered before calibration; unregistered cells get no test (Astra's family-wide control, restricted to registered cells) | δ per cell with a note (Fable); an equal split over all six tier and family cells (Astra) | Per-cell δ lets the chance of some wrong certificate grow with the number of cells. An equal split over cells that have no data wastes the budget of the one cell that has. |
| D5 | The test split | Confirmation is required for a claim: exact lower bound at least 1 − α (Astra, and the issue's acceptance). Fable's contradiction test is the withdrawal rule, and `pending` is the state in between | Amending the acceptance so the test split only checks for contradiction (Fable) | The stronger standard for a public claim. Fable's power numbers stay in `plan.md` so the cost is visible: a true certificate can stay pending. |
| D6 | Where the sequence starts | At the strictest level with enough components to reject, chosen from scores alone (Fable), then no skipping after a failure (Astra) | Starting at level 1 regardless (a literal reading of the issue), which stops at once when level 1 is sparse | The start depends on no label, so the family-wise error is unchanged. |
| D7 | Gate options | None in this release: no `--flagged-only`, no `--precision-target` grid (Astra's compatibility position) | Both options with a refusal on uncertified cells (Fable) | No confirmed cell exists yet, so both would refuse on every input. A selectable grid also costs data (each target takes a share of δ). Open question 4. |
| D8 | Operator calibration | Not in this release | `issued_by: operator` artifacts fitted from a wheel install (Fable) | The fit lives in `benchmarks/` (spec 198, D11). Every artifact is a file the operator passes; the digest in each report identifies it. |
| D9 | Statuses | Astra's names plus `unpinned_model` (Fable) and the confirmation state | Fable's shorter list | `incomplete_analysis` and `unsupported_population` were missing from it. |
| D10 | Filtered reports | The certificate describes the set before user filters; the block says so (Astra) | Unstated (Fable) | A suppressed or severity-filtered subset has a different precision. |
| D11 | Where flags are applied | At the two report boundaries (Astra) | At the end of `analyze_tiers()` (Fable) | Code fact 1, and the analyzer's size. |
| D12 | Measurements in reports | None while the hold stands (Astra) | n, errors, recall and flag rate in the block (Fable) | The brief's G-12 constraint. The level is an ordinal. |
| D13 | Staleness | The code hash of spec 199 | A separate analysis-semantics hash | One hash already covers `ziran/application/knowledge_graph`. |
| D14 | Method | Learn-then-Test, not conformal risk control (both) | Reusing spec 199's threshold rule | Precision is not monotone in the threshold. |
| D15 | Possible tier | Not registered in stage 1 | α = 0.50 for possible chains (Fable) | No data plan supports a second cell yet; it can be registered later without code. |

Not settled between the designs: none. D5 is the choice most likely to be revisited: if the test
split stays small, most certificates will read `pending`, and the owner may prefer Fable's
weaker acceptance. The code supports either reading without change, since both tests are
computed.

## The joint statement

Typing (spec 199) and flags are separate claims with separate registered budgets. Both hold
together with confidence at least 1 − δ_typing − δ_flags, by the union bound. They are not
multiplied, role coverage is not chain recall, and chain precision says nothing about chains
that were not found. A chain whose two end roles are calibrated can be lost to typing with
probability at most α_source + α_sink, and only for tools inside the typing population.

## Left out on purpose

Hoeffding-Bentkus or betting p-values that use every chain of a component (2101.02703,
2010.09686), a joint test over role thresholds and flag levels on one split (2210.07913),
false-discovery-rate control per batch (2210.01408, 2405.10301), a bounded cluster-level ratio
procedure for a pooled guarantee, risk allocation across releases, and the two gate options of
D7.

## Sources

- Angelopoulos, Bates, Candès, Jordan, Lei. Learn then Test: Calibrating Predictive Algorithms
  to Achieve Risk Control. arXiv 2110.01052. Record checked. Fixed-sequence testing is
  described from memory of the paper by both designers.
- Bates, Angelopoulos, Lei, Malik, Jordan. Distribution-Free, Risk-Controlling Prediction Sets.
  arXiv 2101.02703. Record checked.
- Angelopoulos, Bates, Fisch, Lei, Schuster. Conformal Risk Control. arXiv 2208.02814. Record
  checked.
- Aldirawi, Li, Guo. Conformal Risk Control under Non-Monotone Losses: Theory and Finite-Sample
  Guarantees. arXiv 2604.01502. Record checked in round 2 (title, authors, 2 April 2026); the
  two round 1 designs gave different titles and Fable's was right. Abstract only for content.
- Angelopoulos. Conformal Risk Control for Non-Monotonic Losses. arXiv 2602.20151. Record
  checked in round 1; abstract only.
- Laufer-Goldshtein, Fisch, Barzilay, Jaakkola. Efficiently Controlling Multiple Risks with
  Pareto Testing. arXiv 2210.07913. Record checked.
- Waudby-Smith, Ramdas. Estimating means of bounded random variables by betting. arXiv
  2010.09686. Record checked.
- Jin, Candès. Selection by Prediction with Conformal p-values. arXiv 2210.01408. Gui, Jin,
  Ren. Conformal Alignment. arXiv 2405.10301. Records checked.
- Fisch, Schuster, Jaakkola, Barzilay. Conformal Prediction Sets with Limited False Positives.
  arXiv 2202.07650. Record checked.
- Lee, Barber, Willett. Distribution-free inference with hierarchical data. arXiv 2306.06342.
  Record checked; abstract only.
- Miller. Adding Error Bars to Evals. arXiv 2411.00640. Record checked; the clustered
  standard-error figure is unverified here (see spec 198).
- Liu. Evaluating System One Models for Agent Security Decisions. arXiv 2609.33401. Record
  checked. The issue's sentence that 1% limits cannot be tested with few positives is not in
  the abstract: unverified. The counts in `plan.md` show the same thing by calculation.
- Bista et al. ConformalGuard. arXiv 2610.14365. Abstract only.
- Zha, Li, Tian, Wang. SCAN-MCP. arXiv 2611.36552. Reports sampled precision with a bootstrap
  interval (124 of 150 confirmed), read by Fable in round 1. The statement that no comparable
  tool states a distribution-free bound rests on abstracts and needs a fuller check before it
  is used in public: unverified.

All counts in this spec are calculations. No benchmark was run and no measurement is recorded
here.
