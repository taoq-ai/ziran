# Research: spec 199 (issue #666)

Round 2 merge of two independent round 1 designs: Fable 5.2 and Astra 6.3 (gpt-6.3-astra), both
at High. Code facts were read at `ea2d349c` (develop), after the code graph was queried.
Citation status words are those of `specs/198-static-audit-benchmark/research.md`.

## Code facts that shape the design

1. `tool_roles(tool_id, summary=...)` returns `summary.roles`, the roles of every evidence
   record (`ziran/domain/tool_roles.py:130`). So a score built only from existing evidence can
   never reach a role the rules do not already give. This is why the `rules` profile states a
   miss rate and adds no role (spec, Assumptions).
2. `resolve_roles` (`chain_evidence.py:167`) builds the proof list per role and has two callers,
   both in `chain_analyzer.py` (lines 280 and 735). The typed search `_find_typed_chains`
   iterates the resolved scopes, so a role added there reaches the typed and policy searches.
3. `_reason` and `fact_strength` (`chain_fact.py:84` and `:105`) decide the tier from the
   source. A new source needs one branch there and nowhere else.
4. A hybrid override is a proof with source `override`, which is evidenced today. Calibration
   leaves that alone: it only adds roles.
5. The operator snapshot reaches the graph at three places: `main.py:983` (scan),
   `claude_code_audit.py:191` (audit) and `analyzer_service.py:307` (traces). None is in
   `scanner.py`.
6. `classify_tools` takes `repeat` and returns merged overrides. Whether each sample's reply is
   kept was not read in either round: task T018.
7. `Prompt` already carries the SHA-256 of its file (`hybrid/prompts.py`), so the prompt hash
   of FR-020 needs no new code.

## Decisions

| # | Question | Decision | Rejected | Why |
|---|---|---|---|---|
| D1 | The guarantee | Per role, on true holders only, one vote per provider, with a training-conditional index (α_r, δ_r) (Fable) | One threshold by conformal risk control on the expected missed-role fraction, as the issue proposes and Astra made primary | Tools with no true role add zero loss and common roles outvote rare ones, so a 5% average can hide a large miss rate on `egress`. An artifact is fitted once and shipped, and a statement in expectation over calibration sets that are never redrawn does not describe it. The issue's quantity is still reported on test (FR-011), with Astra's provider-level averaging. |
| D2 | Marginal class-conditional split conformal as a second procedure | Not shipped | Astra's union of the risk-control set and the class-conditional set | One procedure, one statement. The marginal rank is the δ-free case of FR-006 and needs fewer positives (19 at α = 0.05), but its statement is weaker for a shipped artifact. |
| D3 | Too few positives | `insufficient_support`: no statement, the role typed as today (Fable) | The full-set fallback, the role in every tool's set (Astra) | The full set is the honest conformal answer and floods the possible tier with every tool. Saying "no statement" is as honest and does no harm. |
| D4 | What the statement is about | A new provider and one true holder drawn at random in it; nothing about a chosen tool; no joint statement over four roles (Astra's wording, on Fable's procedure) | A tool-pooled reading | The sample is one tool per provider, so the claim is provider-balanced. |
| D5 | The rules score | Largest per-source table value, 0 with no evidence (Astra) | A table keyed by evidence signature with smoothing and back-off (Fable) | Simpler, and monotone in supplier evidence by construction, which is the property Fable's design had to enforce separately. |
| D6 | Supplier text | Can raise a score, never lower one (Fable), tested as a property | Unstated | A supplier writes its own description. Spec 180 FR-011 applied to scores. |
| D7 | Pooling strata | Strata and minimum counts are registered in the plan; the choice between a stratum threshold and the pooled one depends on counts only (merge) | Pooling when a stratum looks short after its errors are seen (the risk Astra named in Fable's rule) | Counts of positives do not depend on scores, so the choice does not bias the threshold. |
| D8 | How sets feed the search | Through `resolve_roles`, as possible-strength proofs with source `calibrated`, in typed mode only (Fable's seam, Astra's switch) | Offline evaluation only in the first release (Astra); feeding the default search (a reading of Fable's round 1) | Issue item 5 and the round-2 brief ask for the feed. The typed search is the one roles drive, and it is already opt-in, so defaults do not move. |
| D9 | The vacuous case | A status with no statement, and in the private record the exact upper bound on the miss rate of today's typing (merge) | Reporting "the smallest α that is not vacuous" (Fable) | Picking α after seeing the calibration data is a search the index does not pay for. The Clopper-Pearson bound on a fixed rule is valid without one. |
| D10 | Staleness | One hash over every source file of `ziran/domain` and `ziran/application/knowledge_graph` (merge) | A hand-kept list of four typing files (Fable); a prose list of what invalidates a record (Astra) | A list can miss a file. The broad hash is conservative: recalibrating with the `rules` profile takes seconds. |
| D11 | Measurements in reports | None while the hold stands: status, targets and hashes only (Astra) | Thresholds, counts and bounds in the block (Fable) | The brief's G-12 constraint. |
| D12 | Missing model replies | The tool is `unscored` and outside the statement; in calibration it counts as a miss (Astra) | Falling back silently to the rules score | A substituted profile is a different scoring function from the calibrated one. |
| D13 | Queue | Ambiguity, disagreement and strata, with a random fifth (Astra) and picks kept in dev (both) | Recording draw probabilities for later weighted use (Fable) | The random sample finds confident mistakes. The weights have no consumer yet. |
| D14 | `outside_set` mark on weak rule roles | Dropped | Fable's mark, read by the flag score | Spec 200 reads the score itself. |
| D15 | Where the fit lives | `benchmarks/static/role_calibration.py` (Astra) | A package module so operators can calibrate (Fable) | Same reason as spec 198, D11. |

Not settled between the designs: none. One item is open by lack of reading, not by
disagreement: code fact 6.

## What an attacker or a careless operator can do

| Actor | Move | Control |
|---|---|---|
| Hostile supplier | Neutral name and bland description, so no evidence | Outside the stated population; the report says so; spec 192 covers hostile servers |
| Hostile supplier | Trigger words to gain roles | Added roles are possible only; endpoint caps |
| Actor who knows the sampling frame | Publishes many servers with misleading metadata | One vote per provider and owner; labels come from reading code |
| Scanned repository | Ships its own artifact | FR-019: explicit path only, refused inside the scanned root |
| Operator | Old artifact, or one for another model | FR-020; the digest is in every report |
| Maintainer | Pre-screens a rare role by keyword | Spec 198 FR-015 and the fit's own check (T014) |

## Left out on purpose

Hierarchical or weighted conformal that uses every tool of a provider (1809.07441,
2306.06342), poisoning-robust calibration (2410.09878), calibrated trifecta legs, a grouped
finding for vacuous roles, operator-issued artifacts as a product feature, promotion to
evidenced by calibration.

## Sources

- Vovk. Conditional validity of inductive conformal predictors. arXiv 1209.2673. Record
  checked. The binomial form of the index in FR-006 is Fable's derivation from the Beta
  distribution of order statistics, checked numerically in round 1 and re-derived in round 2.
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
  checked. Why `unresolved` counts as a holder.
- Scholten, Günnemann. Provably Reliable Conformal Prediction Sets in the Presence of Data
  Poisoning. arXiv 2410.09878. Record checked.
- Bista et al. ConformalGuard. arXiv 2610.14365. Abstract only: zero-shot scores take 10 to 11
  distinct values; averaging three runs raised recall at a fixed false-positive rate;
  robustness to shift is empirical. The issue's sentence that its false-positive rate rose
  under a source shift is not in the abstract: unverified.
- Liu. Passing the Test You Trained On. arXiv 2610.03448. Abstract only. The 0% to over 90%
  false-positive range quoted in round 1 came from a search summary: unverified.
- Melo et al. Self-Evolving Static Analysis via LLM Pseudo-Labeling. arXiv 2610.30184. Record
  checked; the 85% and 15% figures of the issue are unverified.
- Li, Dutta, Naik. IRIS. arXiv 2405.17238. Record checked.
- Zha, Li, Tian, Wang. SCAN-MCP. arXiv 2611.36552. As in spec 198's research.
- Opoku, Banahene. ToolChain-CRC. arXiv 2606.18467. Record checked; method unverified.
- Model Context Protocol blog, "Tool annotations", 2026-03-16,
  https://blog.modelcontextprotocol.io/posts/2026-03-16-tool-annotations/ . From a search
  summary: annotations are untrusted hints. Unverified.
