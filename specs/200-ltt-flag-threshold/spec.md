# Feature Specification: chain flag threshold by Learn-then-Test

**Feature Branch**: `feat/200-ltt-flag-threshold`
**Created**: 2026-12-16
**Status**: Draft, revised after the round 2 review
**Input**: issue #667; design rounds 1 (Fable 5.2 and Astra 6.3, independent) and 2 (the merge),
then Astra's review of the merge. Builds on spec 198 (the shared rows, `cal_flags`, `test`, the
look ledger) and spec 199 (the artifact, the input family, `binom_cdf`). Decisions, rejected
alternatives and the review response are in [research.md](research.md).

## The item in my words

1. Each eligible chain gets a deterministic flag score, read only from the facts its report
   already serialises. The score orders chains inside a tier. It changes neither the tier nor
   the chain.
2. Per registered cell (a tier, an input family and a mode), a fixed sequence of exact tests on
   `cal_flags` walks a ladder of score levels that was frozen on dev, from its first level
   toward looser ones, and keeps the last level certified before the first failure.
3. What is certified is component-balanced precision: pick a source component that has a
   flagged row, pick one of its flagged rows at random, and it is real with probability at
   least 1 − α. Pooled precision is printed beside it as a description.
4. A certificate is worded as a claim only after one look at untouched test components confirms
   it. A look that contradicts it withdraws the cell.
5. When the data cannot support a certificate the cell says so with a named status, reporting
   stays as today, and nothing reads as a clean result.
6. A flag is one more field on a chain and one part of the calibration block. No chain is
   dropped, the gate ignores flags, and no default output or exit code changes.

## What develop already does (the gap)

- Inside a tier every chain is reported alike. `risk_score` ranks by severity and graph
  position and says nothing about how likely a chain is real.
- Role facts carry a serialised `confidence`. Other fact kinds carry none. No serialised fact
  says that a guard is known to be absent or that an inventory on the path is complete:
  `ChainAnalysis.status` describes the search, not guard coverage.
- The scan analyses tiers at `result_builder.py:158` and may analyse again at `:166` after
  observations. The audit analyses per agent (`claude_code_audit.py:197`), filters chain
  evidence through an allowlist (`:275` to `:298`) and merges the status at the end.
- Scan SARIF copies only the keys in `CHAIN_KEYS` (`sarif.py:276`).
- ziran states no precision for its chain findings.

## User stories

**US1, maintainer (P1).** I run the fit on `cal_flags` and get, per registered cell, a certified
level or a named reason why there is none, with recall and yield at every level in the private
record.

**US2, user with an artifact (P2).** My report marks which eligible chains are flagged and says
in one sentence what was certified, for which population, and whether it was confirmed.

**US3, release owner (P1).** Each release candidate is re-checked in one coordinated job: stale
bindings fail, the frozen level gets its single look at test components, and a contradicted
cell is withdrawn.

## Requirements

### Eligible rows

- **FR-001** Flags apply to endpoint rows only: chains with a source, a sink and a policy, as
  spec 198 defines them (its FR-020 to FR-022). One function,
  `row_identity(chain, inventories, owner)`, returns the chain-side identity (owner pair, first
  tool, last tool, policy), or none for a chain that is not an endpoint row, or `ambiguous`.
  It resolves owners exactly as spec 198's FR-020 does, with the same inputs: the scope, then
  `evidence.agent`, then the owner the caller passes (the audit passes the finding's agent,
  which is not in the evidence), then the one inventory that holds both end tools. Spec 198's
  `scoring_rows` calls this function, so a run and its replay give the same identity, and
  sampling, matching, reporting and runtime flags use one. An ambiguous chain gets no flag. Cycles, single-tool findings, trifecta rows, transport-only paths and inventory
  groups get no flag and are named as not covered.
- **FR-002** Chains that share an identity in one report are one row. The row's tier is the
  strongest among them and its representative is the first chain of that tier in the analysis's
  order. The row is judged by that tier's cell and ladder. The flag is written on the displayed
  copies in the winning tier, all with the representative's level; copies in the weaker tier get
  no flag, because they are not the row. The claim and every count are about distinct rows.

### The score

- **FR-003** The flag key of a row is read from the serialised `evidence.facts` of its
  representative chain and from nothing else: d, the number of facts with strength `possible`;
  c, the smallest `confidence` over facts of kind `role`, with a missing confidence read as 0
  and a chain with no role fact read as 0. Facts of kind `leg` are not read. Severity,
  `risk_score` and guard or inventory coverage are not part of the key.
- **FR-004** A level is a pair (max_demoted, min_confidence). A row meets it when d is below
  max_demoted, or d equals max_demoted and c is at least min_confidence. Equality meets the
  level. A row that meets no level has the level number one past the last.
- **FR-005** A ladder is at most eight strictly nested levels per tier, frozen on dev and
  registered in the `flags` section of the plan before `cal_flags` labels are read. Level 1 is
  where the walk starts. With no discrimination on dev the ladder is one level that every
  eligible row meets, which is also the default.
- **FR-006** The key is a pure function of the serialised facts: the level computed offline
  from a row equals the level computed in a scan and in an audit of the same input. No
  monotonicity in supplier evidence is claimed beyond this: the key reads only the chosen
  witness, so evidence that is not chosen does not move it.

### Cells and budget

- **FR-007** A cell is a tier, an input family (spec 199, FR-019) and a mode. The plan registers
  each cell to be tested with its α and its share δ_j of the flag budget. The shares sum to at
  most the budget, which the artifact carries and validates. A cell that is not registered gets
  no test and reads `unsupported_population`. Tiers, families and modes are never pooled.
- **FR-008** Stage 1 registers one cell: evidenced, `static_definition`, default mode,
  α = 0.10, δ_j = 0.10 (the whole default flag budget of 0.10).

### The test

- **FR-009** The independent unit is the component of spec 198. Items with an incomplete
  analysis are excluded from fitting and from confirmation, as incomplete runs get no flag at
  runtime. Before labels are read each row gets a priority `sha256(seed, row id)`, where the
  row id is spec 198's item-qualified id (item, source binding, sink binding, policy), so two
  items or components that hold the same tools get unrelated priorities. Calibration and the
  confirmatory look use two seeds that are registered independently.
  At level j each component with at least one eligible row meeting the level contributes the
  one with the smallest priority. n_j counts those components and e_j the contributed rows that
  are not positive; an unresolved or ambiguous row counts as an error.
- **FR-010** The p-value for the null "the component-balanced error at level j is at least α"
  is `binom_cdf(e_j, n_j, α)`.
- **FR-011** The walk starts at level 1, always. When n_1 is below
  `ceil(ln δ_j / ln(1 − α))`, including 0, the cell is `insufficient_support` and nothing later
  is tried. Otherwise levels are tested in ladder order; a level is certified when its p-value
  is at most δ_j; the walk stops at the first level that is not; no level is skipped on counts
  or for any other reason. The cell's threshold is the last level certified before the stop.
- **FR-012** With a fixed order, a valid test at each level and registered shares, the chance
  that any registered cell certifies a level whose true error is at least α is at most the flag
  budget, whatever the dependence between levels and cells.
- **FR-013** For every level the private record holds n_j, e_j, the p-value, recall under the
  formulas of spec 198 with a component bootstrap interval, the share of eligible rows flagged
  and pooled precision with a component bootstrap interval. These are descriptions.

### Statuses

- **FR-014** Each registered cell has one status: `certified`; `insufficient_support`;
  `no_threshold_passed` (level 1 had support and failed); `withdrawn` (a look contradicted it);
  `stale_calibration`; `unsupported_population`; `incomplete_analysis` (this run's merged chain
  analysis is incomplete, so no chain of the run is flagged); `disabled`. Only `certified` flags
  chains.
- **FR-015** No point estimate stands in for a bound, and no bound is borrowed from another
  cell.

### Confirmation and release

- **FR-016** Code, role part, ladder, certified level, target, share and sampling seed are
  frozen and bound in the artifact before any test component is read. Each certified cell then
  gets one confirmatory look at test components that no earlier experiment has read, with
  priorities drawn from a seed that was registered before the look and is not the calibration
  seed. The look is appended to the ledger of spec 198.
- **FR-017** Outcome of the look, with n contributed rows and c positive, the empty case
  checked first:

  | Case | Confirmation | Status |
  |---|---|---|
  | no look yet | `untested` | `certified` |
  | n = 0 | `empty` | `certified` |
  | `beta_ppf(δ_j, c, n − c + 1)` is at least 1 − α (taken as 0 when c = 0) | `confirmed` | `certified` |
  | else `binom_sf(n − c, n, α)` is below 0.05 | none | `withdrawn` |
  | else | `pending` | `certified` |

  Failing to contradict is not confirmation. The 0.05 contradiction check is a per-cell
  diagnostic outside the budget.
- **FR-018** Only `confirmed` may be worded as a precision claim. `untested`, `empty` and
  `pending` show flags with the sentence "Flags shown. Independent confirmation pending. No
  precision claim." A withdrawn cell shows no flags. Cells are independent: a withdrawal does
  not block other cells or the role part.
- **FR-019** A rerun with the same frozen pre-look artifact digest and the same test components
  returns the ledger's cached outcome without reading test data; the ledger links that digest
  to the digest of the artifact issued after the look, since confirmation changes the file.
  A reissue after a code change is the same experiment when the data version and plan are
  unchanged and the rows and flag levels on the test components are the same, by the rows
  digest spec 198 defines (its FR-019), which is computed without reading a label. Its confirmation
  state is then carried over and no look is taken. A reissue that changes that digest is a
  new experiment. After any change informed by a look, a new experiment uses unseen test
  components, and fresh calibration components when the feedback informed tuning. Without them
  the result is descriptive and no confirmation state changes.
- **FR-020** The release job runs in the order of spec 198's contract: the issuance step
  writes the artifact and the lock after the look, lists the digests of superseded and
  withdrawn artifacts in the lock, and the job then verifies the issued pair, so
  `check_lock --artifact` rejects a copy issued earlier. In the job's one commit status
  `contradicted` takes precedence over `unconfirmed`, and both rank below a stale binding and a
  failed benchmark gate (spec 198, FR-034). Each release experiment has its own
  budget. Nothing is claimed across releases.

### Output

- **FR-021** In a `certified` cell each eligible chain of the tier gets
  `evidence.flag = {"level": n, "flagged": bool}`. No other chain gets the field.
- **FR-022** Scan: flags are applied once, after the last `analyze_tiers()` of the result
  builder. Audit: after the per-agent results are merged; `flag` joins the audit's evidence
  allowlist, and a merged status that is incomplete suppresses flags for the whole run. Scan
  SARIF: `flag` joins `CHAIN_KEYS`. `ziran ci` preserves flags and the block and adds none.
- **FR-023** The `calibration` block of spec 199 gains `flags`: its own status and population
  sentence, the plan section hash, and per tier the family, mode, status, α, δ_j, level and
  confirmation. With the artifact digest and data version already in the block, this is the
  calibration version of the issue's acceptance. It is written for an empty result too. It is
  built from a whitelist and holds no count, rate, interval or bound while the G-12 hold stands.
- **FR-024** The certificate describes the eligible flagged rows before any user filter. When a
  severity filter, suppression or baseline removed chains, the block says
  `scope: before_filters` and the text says the bound does not transfer to the subset.
- **FR-025** The text report prints one sentence per registered tier when an artifact is given
  (`contracts/report.md`), and that a report with no flagged chain says nothing about missed
  chains.
- **FR-026** The gate ignores flags. `--tier`, baselines, suppression and every exit code
  behave as today.

## Success criteria

- **SC-001** On the reviewer's two-level example (38 components, α = δ_j = 0.10, both levels
  unsafe) the exact chance that the walk of FR-011 certifies anything is at most 0.10, and the
  variant that picks its start from counts gives 0.1021; the test keeps both numbers.
- **SC-002** A later level that would pass after an earlier failure is never certified, and an
  empty or sparse first level ends the walk.
- **SC-003** Audit JSON and scan JSON record the artifact digest, data version and the flags
  part of the block.
- **SC-004** A changed plan, code or artifact fails the release check (spec 199, SC-004).
- **SC-005** Without `--calibration`, output and exit codes are byte-identical to today's.
- **SC-006** On test components, each cell worded as a claim has a lower bound of at least
  1 − α (the issue's acceptance, kept as written).
- **SC-007** Under a test artifact with different multi-level ladders for the two tiers, the
  row identities, their multiplicities, tiers and flags computed offline from dev rows equal
  those in the scan and audit JSON of the same inputs.

## Breaking

Nothing by default. With an artifact, eligible chains in a certified cell gain `evidence.flag`
and the block gains `flags`: additive fields in JSON and SARIF, including the audit's evidence
allowlist and the scan's SARIF chain keys. No gate input changes. Migration note:
`docs/migration/chain-tiers.md` gains a section naming the two fields.

## Assumptions

- The binomial test needs components drawn independently from the stated population with the
  same selection rule. Challenge items do not meet that, and results on them are descriptions.
- Precision depends on the share of benign systems in the population. The statement holds for
  the calibration population and is not extended to another deployment.
- Precision is not safety. Recall is measured and is not guaranteed.
- At stage 1 sizes the first cell is expected to read `insufficient_support` (spec 198,
  `plan.md`).
- The test split holds one look. A release that changes the rows or levels on the test
  components needs unseen components from the reserve, which is one test split (ADR 0003,
  rule 7). From the second such release the cell reads `untested`, with flags shown and no
  claim, until a new data version.

## Open questions for the owner

Irreversible wording and expensive collection only. Reversible defaults are in `plan.md`.

1. The estimand. The issue asks for a precision bound over chains. Both designs certify
   component-balanced precision among sources that produce a flagged row, because chains of one
   source fail together, and report pooled precision as a description. This changes what the
   issue's sentence means, it fixes the sampling design before collection, and every later
   published sentence follows from it. Recommendation: accept the component-balanced estimand
   explicitly before any private item is collected.
2. What the stage 2 collection is sized for. Recommendation: one cell (evidenced, static
   definitions, default mode) at 90% with separate budgets of 0.10 for typing and 0.10 for
   flags, about 170 components each in `cal_flags` and `test` (spec 198, `plan.md`). Separate
   budgets give 80% simultaneous confidence for the two claims. If 90% simultaneous confidence
   is wanted, say so before collection: a shared allocation (0.05 each) raises the starting
   count of the cell from 22 to 29 flagged components and of each role from 72 to 86 providers.

Moved to `plan.md` as reversible defaults: the first cell and its target, and that flags stay
out of gates and defaults (`--flagged-only` and a selectable target are deferred). Settled and
dropped: whether the test split must confirm (yes, research.md D5); whether δ is per cell or
family-wide (family-wide over registered cells, D4); whether the hold covers bounds (yes).

## Clarifications

### Session 2026-12-16

The owner approved every recommended answer to the open questions above (taoq-ai/ziran#776). They are recorded in `docs/decisions/0003-precision-benchmark-ground-rules.md`: private labels in a private taoq-ai data repository; a real chain is reviewer-confirmed reachability; a funded pilot of 50 systems and 100 providers first; public items only from permissive, attributed sources; component-balanced precision as the guarantee; stage 2 sized for one cell at 90% with separate 0.10 budgets (80% simultaneous confidence).
