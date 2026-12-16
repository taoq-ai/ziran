# Research: spec 199 (issue #666)

Round 2 merge of two independent round 1 designs: Fable 5.2 and Astra 6.3 (gpt-6.3-astra), both
at High. Astra then reviewed the merge at `a7d0a26f`, and this revision applies that review
("Review response" below). Code facts were read at `ea2d349c` (develop), after the code graph
was queried, and re-read for the review. Citation status words are those of
`specs/198-static-audit-benchmark/research.md`.

## Code facts that shape the design

1. `tool_roles(tool_id, summary=...)` returns `summary.roles` when `summary.name == tool_id`
   and no toolkit is given. Otherwise it recomputes the name roles from the id and unites them
   with `summary.metadata_roles` (`tool_roles.py:130` to `:133`), and `metadata_roles` holds
   only schema, annotation and description evidence (`tool_summary.py:83` to `:89`). So an
   opaque graph id whose differently named summary has name-verb evidence for a role is not
   typed with that role, although the summary has evidence for it. The revision after the
   round 2 review said the opposite here, and the re-check corrected it. A score read from the
   summary could therefore certify a role the tool does not get. FR-002 now scores the final
   resolved proofs, so a positive score implies membership.
2. `resolve_roles` (`chain_evidence.py:167`) also applies overrides and removes `egress` from
   code tools in some cases. A role with a positive summary score can therefore be absent from
   the final proofs on purpose. Its callers are `chain_analyzer.py:318` and `:1311`, and the
   scopes they build feed the pattern, policy and inventory logic as well as the typed search.
3. `_reason` and `fact_strength` (`chain_fact.py:84` and `:105`) decide the tier from the
   source. A new source needs one branch there.
4. `decide` is imported from `ziran/application/hybrid/__init__.py`; `repeat` is an index for
   one send per routed unit, and `HybridResult` keeps merged verdicts, not per-sample replies.
   `_tool_roles` folds two fields into `source` and drops the difference between unknown and
   no. `main.py:583` and `_no_hybrid_client` (`main.py:2542`) refuse a hybrid client, and the
   audit has no hybrid opt-in. Per the review; the lines were confirmed by grep in this round.
5. `ziran ci` builds its result from saved JSON or SARIF (`main.py:2331`). It has no graph and
   no scanned root.
6. `_IN_PROCESS_FRAMEWORKS` (`main.py:1112`) is the only existing notion of an in-process
   target; `main.py:1082` combines it with `has_remote`. No shared family exists.
7. `phase.py:269` shows the `exclude_if` pattern for fields that must not be dumped when empty.

## Decisions

| # | Question | Decision | Rejected | Why |
|---|---|---|---|---|
| D1 | The guarantee | Per role, on true holders, one binding per provider, with the binomial index of FR-006 (Fable) | One threshold by conformal risk control on the expected missed-role fraction (the issue; Astra's round 1 primary) | Bindings with no true role add zero loss and common roles outvote rare ones. The issue's quantity is still reported on the test panel (FR-012). |
| D2 | What the probability covers | The chance of issuing a false threshold over the calibration draw is at most δ_r; no claim conditional on issuance (review) | "Training-conditional validity" stated without that caveat (the first merge) | Abstention depends on the data, so conditioning on issuance is a different event. |
| D3 | The sampled population | Providers from a registered frame, a random three-binding panel each, a uniform `yes` in the panel, priorities over binding ids frozen before labels; the claim is limited to that sampling (review) | "A new provider and one of its true holders" (the first merge), which the three-tool cap does not sample; enumerating every holder of every provider | Enumeration multiplies labelling. The limited claim is honest about what was drawn. |
| D4 | `unsure` bindings | Not sampled; a sensitivity fit adds them (review) | Counting `unsure` as a holder (the first merge) | Easily typed `unsure` tools can dilute the misses of confirmed holders. |
| D5 | Strata | One pooled threshold per role; strata are descriptions (review) | Stratum thresholds when a count is reached, pooled otherwise (the first merge) | Extra thresholds are extra tests the budget did not pay for, and a borrowed pooled threshold carries no local claim. |
| D6 | Too few positives | `insufficient_support`, no statement, typed as today (Fable) | The full-set fallback (Astra, round 1) | The full set floods the possible tier. |
| D7 | A cutoff of zero | `no_informative_threshold`, never deployed, with a fixed-rule bound in the private record (review wording) | "Vacuous: the profile cannot meet the target"; reporting the smallest α that works (Fable) | Picking α after the data is a search the index does not pay for, and the bound on a fixed rule needs none. |
| D8 | The score | Largest per-source table value, 0 with no evidence (Astra) | A signature table with smoothing and back-off (Fable) | Simpler, and monotone in added support by construction. |
| D9 | Scoring profile | `rules` only; any other profile is `unsupported_profile` (review) | A `hybrid` phase with vote shares (the first merge) | Code fact 4: there is no CLI client, no stored votes and no audit opt-in. Shipping it needs consent, configuration, parsing and cache design that belong in their own spec. |
| D10 | How sets feed the search | A hook in the typed search only, fed by an explicit score map, as possible-strength `calibrated` proofs; removed roles stay removed; shared scopes untouched (Fable's seam, narrowed by the review) | Appending in `resolve_roles` (the first merge), which could reinstate a removed role and leak into pattern and policy logic; no seam until a profile needs it | The brief and issue item 5 ask how sets feed the search. The hook is about 30 lines and is exercised by injected scores. It has no producer in this release, and the spec says so. |
| D11 | Input family | One tested mapping in this spec, shared with 198 and 200; unlisted kinds have no family (review) | A family decided separately at each call site (the first merge) | Code fact 6. |
| D12 | `ziran ci` | No option; it only preserves an existing block (review) | `--calibration` on `ci` (the first merge) | Code fact 5: a saved result cannot be re-analysed. |
| D13 | Staleness | A stated rule (anything that can change the rows or family of a run in a registered family), with the covered files derived as the static import closure of each family's command modules, an add-list for dynamic imports only, and an execution-trace test for completeness (arch re-gate) | A hand-kept list of typing files (Fable); directory lists (the earlier revisions); a per-family path table (the first arch-gate revision). Each missed real inputs: the plugin loader, then the guards, MCP config and operator config loaders | Any hand-kept table drifts as the audit gains inputs. The closure is near the whole package today, so most releases reissue; that is cheap because a look depends on the rows, not on the hash. |
| D14 | The lock | Binds data, plan sections, code, profile and artifact digest at issuance; optional on pull requests, required at release; verifies the private file (review) | A lock that passes when absent and checks the prompt hash only (the first merge) | It could not detect a swapped artifact or a changed plan. |
| D15 | Measurements in reports | None while the hold stands; the block is whitelisted (Astra) | Thresholds and counts in the block (Fable) | The brief's G-12 constraint. |
| D16 | Queue | Near-threshold roles and strata, a random fifth, picks kept in dev | Rules-against-model disagreement (the issue), deferred with the model profile; draw probabilities (Fable) | No model score exists in this release. |
| D17 | Where the fit lives | `benchmarks/static/role_calibration.py` (Astra) | A package module for operator calibration (Fable) | As spec 198, D14. |

| D18 | What the score is read from | The final resolved proofs (re-check) | The summary's evidence (both designs and the first two revisions) | Code fact 1: summary evidence and final roles can differ, and the statement is about the roles a tool actually gets. |
| D20 | The lock on pull requests | Warn only; fail only at a release candidate (arch gate) | Exit 1 on a plan or manifest difference without `--release` (the round 3 revision) | Only the private job can rewrite the lock, and only at a tag that contains the change, so a failing pull-request check made such a change unmergeable. |
| D21 | Where the in-process framework set lives | `family.py`, imported by `main.py` (arch gate) | Reading it from `main.py` (an inward-dependency violation) or copying it | One list, hashed, in the right layer. |
| D19 | Issuing against verifying | A separate issuance step is the only writer of the lock; verification is fail-closed and never writes (re-check) | One `check_lock --release` that both gates the fit and is satisfied only by its output | The first issuance and every refit were blocked. |

Not settled between the designs: none.

## Review response (round 2 review, Astra)

| Finding | Outcome |
|---|---|
| B2 role sample and population | Applied: FR-001, FR-005, FR-007, FR-010, D3, D4, T014. The panel design with the limited claim was chosen over enumerating holders. Missing-reply encoding is moot with `rules` only (D9). |
| B3 typing budget and strata | Applied: FR-006, FR-007, D2, D5; the 80% joint figure is in Assumptions; the endpoint sentence is deleted from spec 200. |
| B9 hybrid path | Applied: rules-only, `unsupported_profile`, the seam tested with injected scores, no model call (FR-004, FR-015, phase 3). |
| B10 CLI and report boundaries (the 199 part) | Applied: FR-019 mapping, FR-021 for `ci`, the audit's report calls, `exclude_if`, family, mode and profile persisted in the block. |
| S2 role insertion and small samples | Applied: FR-014 identity, FR-016, call sites corrected to 318 and 1311, FR-009 edge cases, the wording of FR-008, the provider-resampling interval of FR-012. |
| S3 artifact validity and release order | Applied: FR-022, FR-025, separate populations and plan sections, validators, whitelist, lock writer after confirmation, negative tests in T018. |
| S5 task order and budgets | Applied: entity and loader checks split (T003, T007), FR-012 and sequencing tests before the fit (T015, T016), lock writer named, exceptions listed with line counts, sizes asserted (T022). |
| S6 numerical acceptance | Applied: `binom_cdf` and `binom_sf` on the incomplete beta, large-n and boundary tests, a declared Monte Carlo tolerance, false issuances over all draws, a heterogeneous case. |
| N2 owner decisions | Applied: no one-way question remains here; defaults moved to `plan.md`. |

Partly rejected, with the reason:

- B2 offers enumerating all holders to keep the broader claim. Rejected in favour of the panel
  claim (D3): the cost is several times the labelling for a statement nobody has asked for yet.
- B9 offers shipping hybrid with full consent and client design as an alternative. Rejected for
  this spec (D9); it is a spec of its own.

## Re-check response (round 3, Astra, at `69fcf689`)

| Item | Outcome |
|---|---|
| B2 panel and population | Closed in the spec: the fit reads stand-alone panel records, one provider votes per provider-only component, and the population sentence carries the whole condition (FR-001, FR-005, FR-007, FR-013). Build-time tests: T014. |
| S2 and new blocker 1, rules can certify a missing role | Closed in the spec: FR-002 scores final resolved proofs; FR-014 adds the implication test. Build-time tests: T004 (score above 0 implies membership, for differing ids and removals) and T014 (all holders untyped can never read `calibrated`). |
| S3 hash coverage | Closed in the spec: FR-022 adds `static_analysis`, `result_builder.py` and the CLI routing. Build-time test: T007 (a changed merge with an unchanged scorer is stale). |
| New blocker 3, first issuance and refits | Closed in the spec: FR-025, D19, `contracts/artifact.md`, `issue.py`. Build-time tests: T018 (first issuance, reissue after a code change, swapped private file). |
| S5 dependencies | Closed: the base is spec 198 phases 1 to 3; spec 200 states its dependence on this spec's phase 4 and makes the size allowances cumulative. |

## Arch gate response (taoq-ai/ziran#776 at `13e1431e`)

| Finding | Outcome |
|---|---|
| Lock check blocks plan and data pull requests (blocking) | Fixed: FR-025, D20, the release-check table and its note in `contracts/artifact.md`, T018; spec 198's contract names the step. |
| Code hash misses row-producing inputs (blocking) | Fixed: FR-022 states the rule and derives the paths in `hashed_paths`; the plugin loader and the family mapping are covered; D13, T002, T007. |
| Family mapping imports from the CLI layer | Fixed: FR-019, D21, T002. |
| `exclude_if` on a dataclass | Fixed: FR-023, data-model, plan. |
| Growth measured against stale literals | Fixed: T022 measures added lines against the merge base. |
| `ruff check .` | Fixed: T021 names the folders. |

## Arch re-gate response (taoq-ai/ziran#776 at `079884d2`)

| Finding | Outcome |
|---|---|
| Hash table still hand-kept; guards, MCP config and operator config loaders uncovered (blocking) | Fixed for the class: FR-022 derives the covered files from the import closure and tests it three ways (named files, one-byte change, execution trace). D13, T002, T007. The earlier claim that an adapter change leaves a static-definition hash alone is withdrawn. |
| Merge-base growth as a permanent unit test (blocking) | Fixed: T022 keeps absolute caps only; the growth check is a one-off review step in T021. |
| `load_artifact` and `block` location | Fixed in data-model. |
| `_IN_PROCESS_FRAMEWORKS` in the FR-019 table | Fixed. |

Last gate round (at `cf4c9609`): the roles digest and its carry-over now have a test and a
build task (T016, T017); data files are hashed recursively beneath closure modules, which covers
`attacks/vectors/*.yaml` before any scan cell is registered; `tasks.md` gains a requirement
coverage table.

## What an attacker or a careless operator can do

| Actor | Move | Control |
|---|---|---|
| Hostile supplier | Neutral name and bland description | In scope with score 0; it lowers what can be certified; evasion after calibration is named as not covered |
| Actor who knows the frame | Publishes many servers with misleading metadata | Owners and duplicates are resolved in the frame; one vote per provider; labels come from reading code |
| Scanned repository | Ships its own artifact | Explicit path only, refused inside the scanned root |
| Operator | Old or swapped artifact | Code hash at load; the digest in every report; the lock at release |
| Maintainer | Pre-screens a rare role, or enlarges a panel after labels | Uniform frame draws only (spec 198, FR-015); priorities frozen before labels |

## Left out on purpose

A model-scored profile and everything it needs; hierarchical or weighted conformal that uses
every tool of a provider (1809.07441, 2306.06342); stratum thresholds with registered shares;
poisoning-robust calibration (2410.09878); calibrated trifecta legs; operator-issued artifacts;
promotion to evidenced by calibration.

## Sources

- Vovk. Conditional validity of inductive conformal predictors. arXiv 1209.2673. Record
  checked. The binomial form of the index in FR-006 is Fable's derivation from the Beta
  distribution of order statistics; the reviewer confirmed the index with inclusive ties is
  sound for independent, identically sampled representatives.
- Angelopoulos, Bates, Fisch, Lei, Schuster. Conformal Risk Control. arXiv 2208.02814. Record
  checked. The rejected primary guarantee (D1).
- Ding, Angelopoulos, Bates, Jordan, Tibshirani. Class-Conditional Conformal Prediction with
  Many Classes. arXiv 2306.09335. Record checked.
- Angelopoulos, Bates. A Gentle Introduction to Conformal Prediction. arXiv 2107.07511.
  Angelopoulos, Barber, Bates. Theoretical Foundations of Conformal Prediction. arXiv
  2411.11824. Records checked.
- Dunn, Wasserman, Ramdas. Distribution-Free Prediction Sets for Two-Layer Hierarchical Models.
  arXiv 1809.07441. Lee, Barber, Willett. Distribution-free inference with hierarchical data.
  arXiv 2306.06342. Records checked; method details from abstracts only.
- Tibshirani, Barber, Candès, Ramdas. Conformal Prediction Under Covariate Shift. arXiv
  1904.06019. Barber, Candès, Ramdas, Tibshirani. Conformal prediction beyond exchangeability.
  arXiv 2202.13415. Records checked.
- Stutz et al. Conformal prediction under ambiguous ground truth. arXiv 2307.09302. Record
  checked.
- Scholten, Günnemann. Provably Reliable Conformal Prediction Sets in the Presence of Data
  Poisoning. arXiv 2410.09878. Record checked.
- Bista et al. ConformalGuard. arXiv 2610.14365. Abstract only: zero-shot scores take 10 to 11
  distinct values. The issue's sentence that its false-positive rate rose under a source shift
  is not in the abstract: unverified.
- Liu. Passing the Test You Trained On. arXiv 2610.03448. Abstract only.
- Melo et al. Self-Evolving Static Analysis via LLM Pseudo-Labeling. arXiv 2610.30184. Record
  checked; the 85% and 15% figures of the issue are unverified.
- Li, Dutta, Naik. IRIS. arXiv 2405.17238. Record checked.
- Zha, Li, Tian, Wang. SCAN-MCP. arXiv 2611.36552. As in spec 198's research.
- Model Context Protocol blog, "Tool annotations", 2026-03-16,
  https://blog.modelcontextprotocol.io/posts/2026-03-16-tool-annotations/ . From a search
  summary: annotations are untrusted hints. Unverified.
