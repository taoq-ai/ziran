# Feature Specification: chain flag threshold by Learn-then-Test

**Feature Branch**: `feat/200-ltt-flag-threshold`
**Created**: 2026-12-16
**Status**: Draft
**Input**: issue #667; design rounds 1 (Fable 5.2 and Astra 6.3, independent) and 2 (this merge).
Builds on spec 198 (the `cal_flags` and `test` splits) and spec 199 (the artifact and the role
scores). Decisions and rejected alternatives are in [research.md](research.md).

## The item in my words

1. Each chain gets a deterministic flag score from its own evidence. The score orders chains
   inside a tier; it changes neither the tier nor the chain.
2. Per registered cell (a tier and an input family), a fixed sequence of exact tests on the
   `cal_flags` split walks the score levels from strict to loose and keeps the loosest level
   whose flagged chains are certified to be at least 1 − α precise, with a family-wide chance of
   a wrong certificate of at most δ.
3. The precision that is certified is cluster-balanced: pick a source cluster that has a flagged
   chain, pick one of its flagged chains at random, and it is real with probability at least
   1 − α. Pooled chain precision is printed beside it as a description.
4. A certificate becomes a claim only after the untouched test split confirms it. A test split
   that contradicts it withdraws it.
5. When the data cannot support a certificate the cell says so with a named status, reporting
   stays as today, and nothing reads as a clean result.
6. A flag is one more field on a chain and one block in the report. No chain is dropped, and
   no default output or exit code changes.

## What develop already does (the gap)

- Whether a chain is evidenced or possible follows the deterministic evidence rule
  (`fact_strength`). Inside a tier every chain is reported alike.
- `DangerousChain.risk_score` ranks by severity and graph position. It says nothing about how
  likely the chain is real.
- ziran states no precision for its chain findings.

## User stories

**US1, maintainer (P1).** I run the fit on `cal_flags` and get, per registered cell, a certified
level or a named reason why there is none, with recall and yield at every level in the private
record.

**US2, user with an artifact (P2).** My report marks which chains are flagged and states, in
one sentence with its population, what was certified and whether the test split confirmed it.

**US3, release owner (P1).** Each release candidate is re-checked: stale hashes fail, the fixed
level is re-scored on the test split, and a contradicted certificate is withdrawn.

## Requirements

### The score

- **FR-001** The flag score of a chain is read from its chosen witness: d, the number of
  possible-strength facts (0 in the evidenced tier); c, the smallest confidence among its role
  facts, using the calibrated score of spec 199 where a role calibration applies and 0 for a
  role fact with no confidence; g, 1 when every inventory on the path is complete and no
  restricting or attenuating guard fact applies, else 0. Unknown guard information is 0, never
  a confirmed absence.
- **FR-002** Chains are ordered inside a tier by fewer d, then larger c, then larger g. Severity
  and `risk_score` are not part of the score.
- **FR-003** A ladder of at most eight nested levels is frozen on dev and registered in
  `benchmarks/static/calibration_plan.json` before `cal_flags` labels are read. Level 1 is the
  strictest. When the order shows no discrimination on dev the ladder has one level that holds
  every chain of the tier.
- **FR-004** The score is a pure function of the chain's serialised evidence. The same chain
  JSON gives the same level on any machine. A supplier-side fact can raise c and never lowers
  the level a chain would have without it.

### Cells and budget

- **FR-005** A cell is a tier (`evidenced`, `possible`) with an input family
  (`static_definition`, `in_process`, `black_box`) and an analysis mode (default or typed). The
  plan registers each cell that is to be tested with its α and its share δ_j of the flag budget
  δ. The shares sum to at most δ. A cell that is not registered gets no test and reads
  `unsupported_population`. Tiers and families are never pooled to reach a sample size.
- **FR-006** Defaults: flag budget δ = 0.10 per release experiment. Stage 1 registers one cell:
  evidenced, `static_definition`, default mode, α = 0.10, δ_j = 0.10. A 0.05 target is
  registered once that cell holds about 190 flagged calibration clusters (spec 198, `plan.md`).

### The test

- **FR-007** The independent unit is the component of spec 198. Before labels are read, each
  scoped chain row gets a priority `sha256(seed, item id, chain key)`. At level j, each
  component with at least one chain at or above the level contributes the one with the smallest
  priority. n_j is the number of such components and e_j the number of contributed chains that
  are false. An `unresolved` chain counts as false.
- **FR-008** The p-value for the null "the cluster-balanced error at level j is at least α" is
  `binom_cdf(e_j, n_j, α)`, exact.
- **FR-009** The sequence starts at the strictest level whose n_j reaches the smallest count
  that can reject, `ceil(ln δ_j / ln(1 − α))`. That start depends on scores only. From there
  the levels are tested in order toward looser ones; a level is certified when its p-value is
  at most δ_j; the walk stops at the first level that is not, and no later level is tried. The
  cell's threshold is the last certified level.
- **FR-010** The flag levels are fitted on `cal_flags` with the role part of the artifact
  already fixed, and never on a component that is in `cal_roles`.
- **FR-011** For every level of the ladder the private record holds n_j, e_j, the recall with
  its Wilson interval and component bootstrap interval, the share of chains flagged and the
  pooled chain precision with a component bootstrap interval. These are descriptions. No
  interval picked after the walk is shown as a bound.

### Statuses

- **FR-012** Each registered cell has exactly one status: `certified`; `insufficient_support`
  (no level reaches the starting count); `no_threshold_passed` (the first tested level failed);
  `stale_calibration`; `unpinned_model`; `unsupported_population`; `incomplete_analysis` (this
  run's chain analysis is incomplete, so the certificate does not describe it); `disabled`. Only
  `certified` flags chains. Every other status leaves reporting as today and prints its reason.
- **FR-013** No point estimate stands in for a bound and no bound is borrowed from another cell.

### Confirmation and release check

- **FR-014** The certified level is applied once to the untouched test split with fresh
  randomness. With c correct among n contributed chains, the exact lower bound is
  `beta_ppf(δ_j, c, n − c + 1)`, 0 when c is 0 and null when n is 0. The certificate is
  `confirmed` when the bound is at least 1 − α. It is `contradicted`, and withdrawn, when
  P(Bin(n, α) ≥ n − c) is below 0.05. Otherwise it stays `pending`.
- **FR-015** Only a `confirmed` certificate may be worded as a precision claim. A `pending` one
  flags chains and says that confirmation is pending. A failed or contradicted test never
  starts a new threshold search on the same test data (spec 198, FR-017).
- **FR-016** Per release candidate the release job: fails with `stale-calibration` when the
  lock's code hash, prompt hash or model differs from the code and no new artifact was issued;
  refits roles then flags on the calibration splits when the code hash changed; re-scores the
  fixed level on the test split; and reports `unconfirmed` or `contradicted` when FR-014 says
  so. Each release experiment has its own δ. Nothing is claimed across releases.

### Output

- **FR-017** In a `certified` cell every chain of the tier gets
  `evidence.flag = {"level": n, "flagged": bool}`. In any other status no chain gets the field.
- **FR-018** The `calibration` block of spec 199 gains `flags`: per tier the family, mode,
  status, α, δ_j, the certified level and the confirmation state. `ziran audit --format json`
  and the scan JSON carry it with the artifact digest and data version, which is the
  calibration version of the issue's acceptance. SARIF run properties carry the block and each
  chain result its level. The block is written for an empty result too.
- **FR-019** The block holds no count, rate, interval or bound while the G-12 hold stands. The
  level is an ordinal.
- **FR-020** The certificate describes the full set of flagged chains before any user filter.
  When a severity filter, suppression or baseline removed chains, the block says
  `scope: before_filters` and the text line says the bound does not transfer to the subset.
- **FR-021** The text report prints one sentence per registered tier when an artifact is given.
  Certified and confirmed: the target, the confidence, the population, that precision is
  cluster-balanced, and that real means reviewer-confirmed reachable and not a demonstrated
  exploit. Other statuses: the status and its reason. It also prints that a report with no
  flagged chain says nothing about missed chains.
- **FR-022** The gate ignores flags. `--tier` and every exit code behave as today.

## Success criteria

- **SC-001** In a seeded simulation of 5,000 draws on clustered nulls, the fixed sequence
  certifies a level whose true error is at least α in at most a δ_j share of draws. On the same
  data a binomial over chain rows exceeds δ_j, and the test keeps that as the recorded reason
  for the cluster design.
- **SC-002** A later level that would pass after an earlier failure is never certified.
- **SC-003** Audit JSON and scan JSON record the artifact digest and data version.
- **SC-004** A changed prompt hash without a new artifact fails the release check.
- **SC-005** Without `--calibration`, output and exit codes are byte-identical to today's.
- **SC-006** On the test split, each cell worded as a claim has a lower bound of at least 1 − α
  (the issue's acceptance, kept as written).

## Breaking

Nothing by default. With an artifact, chains in a certified cell gain `evidence.flag` and the
`calibration` block gains `flags`: additive fields in JSON and SARIF. No gate input changes.
Migration note: `docs/migration/chain-tiers.md` gains a section naming the two fields.

## Assumptions

- The binomial test needs components drawn independently from the stated population with the
  same selection rule. A curated challenge set does not meet that, and results on one are
  descriptions.
- Precision depends on the share of benign systems in the population. The statement holds for
  the calibration population and is not extended to another deployment.
- Precision is not safety. Recall is measured on the test split and is not guaranteed.

## Open questions for the owner

One-way decisions only.

1. Which precision does ziran state? Cluster-balanced precision among sources that produce a
   flagged chain (both designs), or pooled chain precision (the issue text). The sampling
   design and the wording of every later claim follow from it. Recommendation:
   cluster-balanced as the guarantee, pooled as a description with a cluster interval.
2. What is the first cell and target? Recommendation: evidenced chains of static definitions in
   default mode, 90% at 90% confidence, internal only. No 95% target until about 190 flagged
   calibration clusters exist in that cell, and no possible-tier cell in stage 1.
3. The error budget, for this spec and spec 199. Recommendation: one registered budget per
   claim and per release experiment, 0.10 for typing split over the four roles and 0.10 for
   flags split over the registered cells only, fixed in the plan before calibration labels are
   read; move both to 0.05 at stage 2. At α = 0.10 a single cell needs at least 22 flagged
   clusters at 0.10 and 29 at 0.05; six cells sharing 0.05 need 46 each.
4. May calibration change a default or a gate decision? Recommendation: not in this release. A
   flag marks; `--flagged-only` and a selectable precision target wait until one cell is
   confirmed, and arrive with a migration plan because they change what a gate counts.

Settled by the merge and dropped:

- Whether the test split must re-certify (Fable proposed amending the issue's acceptance): it
  must, for a claim (FR-014, FR-015). The contradiction check is kept as the withdrawal rule.
  See research.md, D5.
- Whether δ is per cell or family-wide: family-wide over registered cells (research.md, D4).
  The number is question 3.
- Whether the hold covers reported bounds: yes (FR-019).
