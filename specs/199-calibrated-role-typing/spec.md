# Feature Specification: calibrated role typing

**Feature Branch**: `feat/199-calibrated-role-typing`
**Created**: 2026-12-16
**Status**: Draft
**Input**: issue #666; design rounds 1 (Fable 5.2 and Astra 6.3, independent) and 2 (this merge).
Builds on spec 198 (the labelled tools and the `cal_roles` split). Decisions and rejected
alternatives are in [research.md](research.md).

## The item in my words

1. Each tool that no reviewed table types gets a score per role from the evidence ziran already
   collects. A score is fixed before any calibration label is read.
2. Per role, a threshold is chosen on the `cal_roles` split so that a tool that truly holds the
   role is typed with it at least 1 − α of the time, with confidence 1 − δ. One tool per
   provider votes, because tools of one server are written by one author.
3. A tool's role set is the roles it has today plus every role whose score reaches the
   threshold. Nothing the rules give today is removed.
4. A role that only the set adds enters the typed chain search as a possible-strength fact. It
   never makes a chain evidenced.
5. The result carries a calibration block that says, per role, whether a miss rate is stated,
   at which target and for which population.
6. A labelling queue ranks unlabelled tools for review. Its picks go to dev only.

With no artifact, every command behaves as today. While the G-12 hold stands no artifact ships
in the package, so only runs that pass `--calibration FILE` see any of this.

## What develop already does (the gap)

- `resolve_roles` (`chain_evidence.py:167`) is the one place roles and their proofs are
  resolved. `fact_strength` (`chain_fact.py:105`) is the one place a fact becomes a tier, and
  its docstring names it the calibration seam.
- `ToolSummary.evidence` holds one `RoleEvidence` per role and source with a `confidence` of
  1.0, 0.7 or 0.5. Those values are constants, not measured rates.
- The typed search (`--typed-chains`) is the search roles drive. The default search is driven
  by the pattern table.
- The capability job (`classify_tools`) sends names only and returns hard overrides.
- Nobody knows how often a true role is missed.

## User stories

**US1, maintainer (P1).** I fit a role calibration on `cal_roles` and get, per role, a threshold
with a stated miss rate, or a plain statement that the data or the score cannot support one.

**US2, user with an artifact (P2).** I run `ziran audit --typed-chains --calibration FILE` and
see possible chains that rest on a calibrated role, each naming the tool, the role and the
score, with the calibration block in JSON and SARIF.

**US3, labeller (P2).** I run `benchmarks/label_queue.py --top 50` and get 50 tools with their
masked evidence, ranked by how much a label would help, with a random sample mixed in.

**US4, release owner (P1).** The release check fails when the code, the prompt or the model the
artifact was fitted for has changed and no new artifact was issued.

## Requirements

### Scores

- **FR-001** Calibration covers uncatalogued tools: tools outside the alias tables,
  `CLIENT_ALIASES`, `CODE_TOOLS`, the scoped-shell rules and operator overrides. Catalogued
  tools keep their roles and evidence and are outside every statement below.
- **FR-002** The rules score of a tool for role r is the largest table value among the evidence
  sources that support r, and 0 when none does. The table maps (role, source) to a value in
  [0, 1]. It is data in the artifact, fitted on dev. With no table the values are the existing
  `RoleEvidence.confidence` constants.
- **FR-003** A supplier-side source (description, annotation, third-party schema) can raise a
  score and never lowers one. The maximum in FR-002 gives this by construction, and a test pins
  it.
- **FR-004** The scoring profile is `rules` by default. The `hybrid` profile exists only under
  the existing hybrid opt-in with a pinned model id: a new capability prompt version shows the
  name, the masked description and the schema, is sampled at least three times, and gives per
  role the share of `yes` votes with `unknown` as one half. The score is the larger of the
  rules score and the vote share. A tool with fewer usable replies than the profile registers
  is `unscored`: it is typed as today and is outside the statement. In calibration an unscored
  true holder counts as a miss.

### Calibration

- **FR-005** Per role, the calibration sample is one tool per provider cluster of `cal_roles`
  among the tools whose adjudicated label for the role is `yes` or `unresolved`: the one with
  the smallest `sha256(seed, fingerprint)`. The seed is registered before labels are read.
- **FR-006** With n sampled scores sorted ascending, k is the largest integer with
  P(Bin(n, α_r) ≤ k) ≤ δ_r, and the threshold λ_r is the (k + 1)-th smallest score. Ties are
  kept: a tool is in the set when its score is at least λ_r.
- **FR-007** The statement: with probability at least 1 − δ_r over the calibration draw, for a
  new provider from the same population and one of its true holders of r drawn at random, r is
  in the tool's role set with probability at least 1 − α_r. It is a statement about a
  population. It says nothing about one chosen tool, and four role statements are not one joint
  coverage statement.
- **FR-008** Each role has one status. `calibrated`: λ_r is above 0. `insufficient_support`: no
  k exists, which happens when (1 − α_r)^n > δ_r. `vacuous`: λ_r is 0, so the set would hold
  the role for every tool; no statement is made, the role is typed as today, and the private
  record holds the exact upper bound on the miss rate of today's typing,
  `beta_ppf(1 − δ_r, m + 1, n − m)` for m misses. No role is added to every tool in any status.
- **FR-009** Targets, budget, seed, strata and the minimum counts are registered in
  `benchmarks/static/calibration_plan.json` before `cal_roles` labels are read, and the
  artifact carries the plan's hash. Defaults: α_r = 0.05, a typing budget δ of 0.10 split
  equally over the four roles.
- **FR-010** Strata (input family and provider type) are named in the plan. A stratum gets its
  own threshold when its count of positive clusters reaches the registered minimum; otherwise
  the pooled threshold is used and the record says `pooled`. The choice depends on counts only.
  A family with no calibration data is `unsupported_population`.
- **FR-011** On the test split the release job reports, per role and stratum, the miss rate of
  one representative per provider with a Wilson interval and the provider count; the expected
  missed-role loss of the issue (tool losses averaged inside a provider, providers averaged
  equally, with the count of tools that hold no role and the figure on tools that hold one);
  the mean set size; the share of tools holding all four roles; and the false-role rate. An
  interval that contains the target is not reported as meeting it.
- **FR-012** No pseudo-labelled or queue-picked item is in `cal_roles` or `test` (spec 198,
  FR-009 and FR-015). A test asserts it for this fit.

### Sets in the chain search

- **FR-013** The role set of an uncatalogued tool is its roles today united with every role
  whose score is at least λ_r, for roles with status `calibrated`.
- **FR-014** A role the rules give keeps its proofs and its strength. Calibration never removes
  a role and never promotes a fact to evidenced.
- **FR-015** In typed mode with an artifact loaded, a role that is in the set and that the
  rules do not give is added in `resolve_roles` as a proof with source `calibrated`, the score
  as its confidence and the artifact digest as its detail. `fact_strength` returns possible for
  it, with the new reason `calibrated_role`. A chain that needs it is possible and gets the
  existing `declare_role` promotion hint.
- **FR-016** A tool whose set holds both `source` and a sink role acts as a source toward other
  sinks and as a sink for other sources. It never chains with itself (spec 182). A singleton
  set behaves as a single role does today.
- **FR-017** Without typed mode, an artifact adds no role to any scope: the chain lists are
  identical with and without it, and only the calibration block is added.
- **FR-018** A calibrated role cannot establish a missing fact of another kind, create a
  hand-off, override a guard or widen an inventory. Endpoint caps of spec 182 apply unchanged.
  Trifecta legs and the blast radius do not read calibrated roles.

### Artifact, output and release check

- **FR-019** The artifact is one bounded JSON file read by a pure function: no pickle, no
  download, no fitting inside a scan. It is read only from the path given to
  `--calibration FILE` on `scan`, `audit` and `ci`. A path inside the scanned root is a usage
  error: a scanned repository does not calibrate its own tools.
- **FR-020** An artifact applies only when its `code_hash` equals the running code's: the
  SHA-256 over the bytes of every `.py` and `.yaml` file under `ziran/domain` and
  `ziran/application/knowledge_graph`, sorted by path. Under the `hybrid` profile the prompt
  hash, the model id and the sample count must match too. Otherwise the status is
  `stale_calibration`, the run behaves as with no artifact and says why. A model addressed
  through a moving alias gives `unpinned_model`.
- **FR-021** `CampaignResult` and `AnalysisReport` gain an optional `calibration` block,
  omitted when no artifact was given: artifact digest, data version, plan hash, code hash,
  profile, population, and per role the status, α_r and δ_r. It holds no threshold, count, rate
  or bound while the G-12 hold stands. SARIF run properties carry the same block. Each chain
  fact from FR-015 carries its source and score.
- **FR-022** The text report prints one line per role state when an artifact was given, naming
  the target, the confidence, the data version and the population, and that tools written to
  evade typing are not covered.
- **FR-023** `benchmarks/static/calibration.lock` holds hashes only (code hash, artifact
  digest, data version, plan hash, and for `hybrid` the prompt hash and model id).
  `benchmarks/static/check_lock.py` fails when the prompt hash or model id in the lock differs
  from the code; it warns on a pull request and fails on a release candidate when the code hash
  differs. With no lock it passes.

### Labelling queue

- **FR-024** `benchmarks/label_queue.py --top N --pool DIR` writes N distinct unlabelled tools
  as JSONL under `ziran_results/label_queue/`, or fewer with a stated shortfall. Each row holds
  the masked evidence, the component id, the ranking reasons and the provenance.
- **FR-025** The rank is: the number of roles within a fixed margin of their threshold (or of
  the dev margin when no artifact exists), disagreement between the rules score and the vote
  share when both exist, and under-represented strata. At most three tools per provider. One
  fifth of N is a uniform random sample, because confident mistakes are never near a
  threshold. Ties break on a stable id.
- **FR-026** Reviewer decisions are stored apart from generated suggestions. Every row is
  marked `selection: queue`, so spec 198 keeps it in dev.

## Success criteria

- **SC-001** With no artifact, and with an artifact outside typed mode, roles and chain lists
  equal today's on the existing parity suites (the issue's "switched off" acceptance).
- **SC-002** In a seeded simulation of 2,000 calibration draws with clustered scores and ties,
  the miss rate exceeds α in at most a δ share of draws.
- **SC-003** `benchmarks/label_queue.py --top 50` writes 50 rows, each with its evidence.
- **SC-004** A changed prompt hash with an unchanged lock fails `check_lock.py`.
- **SC-005** On the test split the release job reports the issue's missed-role rate with its
  interval, overall and per family with enough providers.

## Breaking

Nothing by default: without `--calibration` no output and no exit code changes. With an
artifact and `--typed-chains`, the possible tier can grow, so a gate run with `--tier all` can
report new findings. JSON and SARIF gain optional fields (`calibration`, fact source
`calibrated`, reason `calibrated_role`). Migration note: `docs/migration/chain-tiers.md` gains
a section; consumers that reject unknown fields update their schema before passing
`--calibration`.

## Assumptions

- With the `rules` profile the set cannot add a role, because every role with rules evidence is
  already a rule role. The rules artifact therefore states the miss rate of today's typing, or
  reports `vacuous`. Roles are added only under the `hybrid` profile. The internal evaluation
  that motivated the issue suggests `vacuous` is the likely first result for some roles.
- A hostile supplier can show no evidence at all. Such a tool is outside the population the
  statement describes; spec 192 is the tool for it.
- A statement holds per artifact. Nothing is claimed across releases.

## Open questions for the owner

One-way decisions only.

1. Rules-only miss rate default. May a stated miss rate depend on a model call, and what is
   said when the rules cannot meet the target? Recommendation: the `rules` profile is the
   default and reports `vacuous` where it cannot meet α_r = 0.05; no looser target is picked
   after the data is seen. The `hybrid` profile stays behind the existing hybrid opt-in with a
   pinned model. This is one-way because the first published statement fixes what "calibrated"
   means to users.
2. Does an artifact change results by default once artifacts ship? Recommendation: no. A
   calibrated role enters the search only in typed mode and only as possible. Changing what the
   default search reports is a later, measured release with its own migration.

Settled by the merge and dropped:

- Which role guarantee is primary (Astra's question 3): the per-role, provider-balanced
  statement of FR-007, with the issue's expected missed-role loss reported on test (FR-011).
  Both use the same sampling frame, so the choice does not constrain labelling and can be
  revisited; see research.md, D1.
- Whether the hold covers the artifact (Fable's question 2): yes, by the round-2 brief. FR-021
  keeps measurements out of reports.
- The error budget is one question for specs 199 and 200 and is asked in spec 200.
