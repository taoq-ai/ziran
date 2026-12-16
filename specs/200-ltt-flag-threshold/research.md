# Research: spec 200 (issue #667)

Round 2 merge of two independent round 1 designs: Fable 5.2 and Astra 6.3 (gpt-6.3-astra), both
at High. Astra then reviewed the merge at `a7d0a26f`, and this revision applies that review
("Review response" below). Code facts were read at `ea2d349c` (develop), after the code graph
was queried, and re-read for the review. Citation status words are those of
`specs/198-static-audit-benchmark/research.md`.

## Code facts that shape the design

1. The scan analyses tiers at `result_builder.py:158` and again at `:166` when observations
   were issued; the second result is the one reported. Flags are applied after it.
2. The audit analyses per agent (`claude_code_audit.py:197`), copies chain evidence through an
   allowlist (`:275` to `:298`) and merges the per-agent status at the end. A key that is not in
   the allowlist never reaches the audit JSON.
3. Scan SARIF copies the keys in `CHAIN_KEYS` (`sarif.py:276`), and `campaign_from_sarif`
   rebuilds evidence from them (`sarif.py:630`).
4. `ChainFact` carries `strength`, `reason`, `confidence`, `kind` and, for guards, `effect`.
   Only role facts carry a confidence, and it is the proof's own value. No serialised fact
   states that a guard is known to be absent or that an inventory on the path is complete;
   `_flow_witness` writes known inventory entries only, and `ChainAnalysis.status` describes the
   search.
5. `stats.beta_ppf` gives the exact lower bound and rejects a zero shape, so c = 0 is handled
   before the call. `binom_cdf` and `binom_sf` come from spec 199.
6. `result_builder.py` has 354 lines against a 400 budget.

## Decisions

| # | Question | Decision | Rejected | Why |
|---|---|---|---|---|
| D1 | The test statistic | Exact binomial on one seeded row per component (both designs) | A binomial over chain rows (the issue text) | One wrong role makes every chain through the tool wrong at once. |
| D2 | The name of what is certified | Component-balanced precision among sources that produce a flagged row (Astra) | "The per-report share of false flags" (Fable) | A component can hold three systems; the name must match the sampling. Open question 1 asks the owner to accept the estimand. |
| D3 | The score | Demoted-fact count, then the weakest serialised role confidence (review) | Fitted fact and guard tables (Fable); a guard indicator g (Astra's round 1, kept in the first merge); the calibrated role score of spec 199 (the first merge) | Code fact 4: guard and inventory coverage are not serialised, so g would be 0 everywhere or unreconstructable, and the calibrated score of an existing role is not in the report. The key must be recomputable from the report alone. |
| D4 | Error budget | Family-wide over the cells registered before calibration (Astra, restricted to registered cells) | δ per cell (Fable); an equal split over all six cells (Astra, round 1) | Per-cell δ lets the chance of some wrong certificate grow; an equal split wastes the budget of the one cell with data. |
| D5 | The test split | One confirmatory look on unseen components is required for a claim; the upper tail is a separate contradiction diagnostic; `untested`, `empty` and `pending` make no claim (Astra, and the issue's acceptance; transitions from the review) | Amending the acceptance to a contradiction check only (Fable) | The stronger standard for a public sentence. The reviewer asked to keep D5. |
| D6 | Where the walk starts | At level 1, always; insufficient support there ends the walk (review) | Starting at the first level with enough components (Fable, kept in the first merge) | The reviewer's example shows the count-chosen start is invalid: the count reveals the error mix of the later level, and the chance of a false certificate is 0.1021 against a budget of 0.10. I recomputed it in this round. With the fixed start the same example gives 0.018. |
| D7 | Gate options | None in this release (Astra) | `--flagged-only` and a target grid (Fable) | No confirmed cell exists yet. A default in `plan.md`. |
| D8 | Which chains | Endpoint rows only, through one `row_identity` shared with spec 198 (review) | Every chain of the tier (the first merge) | Other kinds have no two-endpoint truth to be tested against. |
| D9 | Statuses | Astra's names, plus `withdrawn` and four confirmation states | Fable's shorter list; `unpinned_model` (dropped with the model profile) | The transitions must be explicit. |
| D10 | Filtered reports | The certificate describes the set before filters; the block says so (Astra) | Unstated (Fable) | A filtered subset has another precision. |
| D11 | Where flags are applied | After the last analysis of a scan; after the audit's merge (review) | At the end of `analyze_tiers()` (Fable); after each per-agent analysis (the first merge) | Code facts 1 and 2. |
| D12 | Measurements in reports | None while the hold stands; a whitelist (Astra) | n, errors and recall in the block (Fable) | The brief's G-12 constraint. |
| D13 | Withdrawal scope | Per cell; other cells and the role part stand; superseded digests are listed in the lock | Blocking the whole artifact | Cells are separate registered tests. |
| D14 | Method | Learn-then-Test, not conformal risk control (both) | Reusing spec 199's index | Precision is not monotone in the threshold. |
| D15 | Possible tier | Not registered in stage 1 | α = 0.50 for possible chains (Fable) | No data plan supports a second cell. |

Not settled between the designs: none. D5 remains the choice most likely to be revisited if the
test split stays small.

## Review response (round 2 review, Astra)

| Finding | Outcome |
|---|---|
| B1 start of the walk | Applied: FR-011, FR-012, D6, SC-001, the example in T010. |
| B3 joint statement (the 200 part) | Applied: the α_source + α_sink sentence is deleted; the 80% joint figure is stated below and in spec 199. |
| B5 common observation (the 200 part) | Applied: FR-001, FR-002, FR-009, `row_identity`, T002, T004, T007. Incomplete items are excluded from fitting and confirmation. |
| B6 score reconstruction | Applied: FR-003 to FR-006, D3. The guard indicator is dropped rather than defaulted to 0, since a constant adds nothing. Monotonicity is narrowed to FR-006. |
| B7 confirmation and withdrawal | Applied: FR-016 to FR-020, the pending sentence, D13, T011. |
| B10 report boundaries (the 200 part) | Applied: FR-022, the audit allowlist, `CHAIN_KEYS`, `ci` preservation, merged-status suppression, T006, T009. |
| S3 artifact validity (the 200 part) | Applied: budget, separate population, plan section hash and validators on `FlagCalibration`; the lock is written by the release job, not edited (T014). |
| S5 task order and budgets | Applied: the record-leak test precedes the report wiring (T005 before T009); exceptions and sizes (T017); private inputs and outputs named (T018, T019). |
| S6 numerical and simulation acceptance | Applied: exact boundaries and enumeration, `binom_sf` for the tail, a declared tolerance, false certificates over all draws. |
| N1 sizing | Applied: `plan.md` notes that each tested level needs its own count and that stage 1 may read `insufficient_support`. |
| N2 owner decisions | Applied: two questions remain (the estimand; what stage 2 is sized for, including the shared-budget option); the rest moved to `plan.md`. |

Partly rejected, with the reason:

- B6 offers serialising a dedicated score input for existing roles on the opted-in path.
  Rejected for this release in favour of its other option, the serialised confidences alone:
  it needs a new evidence key and has no consumer until a profile produces better scores.

## Re-check response (round 3, Astra, at `69fcf689`)

| Item | Outcome |
|---|---|
| B5 identity, multiplicity and tier | Closed in the spec: `row_identity` takes the inventories and the caller's owner and resolves as spec 198 does; a row has one tier and the flag goes on the winning tier's copies (FR-001, FR-002, data-model). Build-time tests: T002 and T007, which compare identity, multiplicity, tier and flag under different multi-level ladders. |
| New blocker 2, repeated priorities | Closed in the spec: priorities hash the item-qualified row id, with separately registered seeds per split (FR-009). Build-time test: T010, the 22-component repeated-key case. |
| B7 job contract | Closed in the spec: `contradicted` outranks `unconfirmed`, both rank below a stale binding and a failed gate; the look is keyed by the pre-look digest and linked to the issued digest (FR-019, FR-020, `contracts/report.md`). Build-time tests: T011 (retry without rereading test) and T013 (status precedence). |
| B10 audit owner and run boundary | Closed in the spec: the audit passes each finding's agent and the merged completeness to `apply_flags` (FR-001, FR-022, data-model). Build-time test: T007, two agents with identical end tools, then one marked incomplete. |
| New blocker 3, issuance order | Closed: the issuance step fits, looks, writes artifact and lock, and the job then verifies (FR-020; spec 199, FR-025). Build-time test: T013. |
| S5 dependencies and budgets | Closed: the base names spec 199 phases 1 to 5; allowances are cumulative (T017). |

## Arch gate response (taoq-ai/ziran#776 at `13e1431e`)

| Finding | Outcome |
|---|---|
| Test split exhausted after one look | Policy recorded: an unchanged digest of test rows and levels carries the confirmation over; a changed one needs reserve components, else `untested` (FR-019, Assumptions, T011; spec 198, D19 and the reserve sizing). |
| Growth measured against stale literals | Fixed: T017. |
| `ruff check .` | Fixed: T016. |

The gate's residual risk was that widening the code hash would consume the test split faster.
The answer is that a new look depends on the rows changing, not on the hash changing. After the
re-gate the hash covers the import closure of the command modules and moves with most releases
(spec 199, FR-022); the rows digest decides whether test data is read, and the reserve is one
test split (ADR 0003, rule 7).

Re-gate at `079884d2`: the size test keeps absolute caps only and the growth check is a one-off
step in T016.

## The joint statement

Typing (spec 199) and flags are separate claims with separate registered budgets. At the
defaults (0.10 each) both hold together with confidence at least 80%, by the union bound. They
are not multiplied. Role coverage is not chain recall, and chain precision says nothing about
chains that were not found. No statement is made about the roles of the tools at the ends of a
reported chain: tools selected by appearing in a chain are not a random draw of holders.

## Left out on purpose

Hoeffding-Bentkus or betting p-values that use every row of a component (2101.02703,
2010.09686), a joint test over role thresholds and flag levels (2210.07913),
false-discovery-rate control per batch (2210.01408, 2405.10301), a pooled guarantee by a bounded
cluster-level ratio, risk allocation across releases, serialised guard coverage, flags for
cycles and trifecta rows, and the two gate options of D7.

## Sources

- Angelopoulos, Bates, Candès, Jordan, Lei. Learn then Test: Calibrating Predictive Algorithms
  to Achieve Risk Control. arXiv 2110.01052. Record checked. Fixed-sequence testing is
  described from memory of the paper by both designers; the reviewer's point that its proof
  bounds rejection of a fixed first true null is what D6 now follows.
- Bates, Angelopoulos, Lei, Malik, Jordan. Distribution-Free, Risk-Controlling Prediction Sets.
  arXiv 2101.02703. Record checked.
- Angelopoulos, Bates, Fisch, Lei, Schuster. Conformal Risk Control. arXiv 2208.02814. Record
  checked.
- Aldirawi, Li, Guo. Conformal Risk Control under Non-Monotone Losses: Theory and Finite-Sample
  Guarantees. arXiv 2604.01502. Record checked in round 2 (title, authors, 2 April 2026).
  Abstract only for content.
- Angelopoulos. Conformal Risk Control for Non-Monotonic Losses. arXiv 2602.20151. Record
  checked in round 1; abstract only.
- Laufer-Goldshtein, Fisch, Barzilay, Jaakkola. Efficiently Controlling Multiple Risks with
  Pareto Testing. arXiv 2210.07913. Record checked.
- Waudby-Smith, Ramdas. Estimating means of bounded random variables by betting. arXiv
  2010.09686. Record checked.
- Jin, Candès. Selection by Prediction with Conformal p-values. arXiv 2210.01408. Gui, Jin,
  Ren. Conformal Alignment. arXiv 2405.10301. Records checked.
- Dwork et al. Generalization in Adaptive Data Analysis and Holdout Reuse. arXiv 1506.02629.
  Record checked. Why a look is single and logged.
- Lee, Barber, Willett. Distribution-free inference with hierarchical data. arXiv 2306.06342.
  Record checked; abstract only.
- Liu. Evaluating System One Models for Agent Security Decisions. arXiv 2609.33401. Record
  checked. The issue's sentence that 1% limits cannot be tested with few positives is not in
  the abstract: unverified. The counts in `plan.md` show the same by calculation.
- Bista et al. ConformalGuard. arXiv 2610.14365. Abstract only.
- Zha, Li, Tian, Wang. SCAN-MCP. arXiv 2611.36552. Reports sampled precision with a bootstrap
  interval, read by Fable in round 1. That no comparable tool states a distribution-free bound
  rests on abstracts: unverified, and not to be used in public without a fuller check.

All counts and probabilities in this spec are calculations. No benchmark was run and no
measurement is recorded here.
