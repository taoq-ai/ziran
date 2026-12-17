# Feature Specification: static-audit benchmark

**Feature Branch**: `feat/198-static-audit-benchmark`
**Created**: 2026-12-16
**Status**: Draft, revised after the round 2 review
**Input**: issue #658 and its comment; design rounds 1 (Fable 5.2 and Astra 6.3, independent) and
2 (the merge), then Astra's review of the merge. Decisions, rejected alternatives and the review
response are in [research.md](research.md).

## The item in my words

1. A frozen, versioned set of agent systems, each stored as a replay input (what every adapter
   reduces to, plus the settings the analysis reads) and, apart from it, the judgements of two
   people who did not see ziran's output.
2. Judgements come in three layers: the roles of each tool binding, the flows between bindings,
   and the chains that follow from the flows. Chains are derived and never typed by hand.
3. Origins are linked into components first. Whole components are then placed in dev, two
   calibration splits, test, a reserve, or a descriptive challenge set. Dev and challenge are
   public. The other labels are not in this repository (open question 1).
4. One normalisation turns ziran's chains into scoring rows. The same rows are used for
   matching, for reporting and for the sampling of spec 200.
5. `python -m benchmarks.static` scores a split per tier, input family and stratum and writes JSON under
   the git-ignored `ziran_results/static_bench/`.
6. A CI job compares each pull request with its base on the dev split and returns a verdict.
   While the G-12 hold stands, no rate, interval or error count reaches a log, a comment, an
   uploaded artifact or the docs.

This is the measurement specs 199 and 200 calibrate on. It changes nothing in the analysis.

## What develop already does (the gap)

- `benchmarks/chain_flows.py` scores labelled endpoint ids per tier and compares the port search
  with a reference. Its docstring says the release dataset is pending this issue. Its scoring
  callback receives tools, type and tier and no owner.
- `_scope_chains` (`chain_analyzer.py:1645`) writes `evidence.scope` only when the two owners
  differ or one pair and type occurs under several owners. A chain's stored identity therefore
  changes when a second owner appears, and `chain_key` holds every tool of the witness.
- `ziran/application/stats.py` has `wilson` and `beta_ppf`; the 0/n, n/n and 5/20 reference
  values of the issue comment are pinned in `tests/unit/application/test_stats.py`.
- `benchmarks/ground_truth/agents` holds 30 agents that rules were tuned on. None is labelled
  with flows, and none uses `curl`.
- `benchmarks/detection_regression.py` gates the detectors, prints point metrics and feeds a
  public PR comment.
- `analyze_tiers()` logs chain counts at INFO (`chain_analyzer.py:365`).

## User stories

**US1, maintainer (P1).** I change a rule and open a pull request. CI tells me whether a dev
positive was lost, whether a benign dev item gained an evidenced chain, and whether the
regression heuristic fired, without printing a rate.

**US2, maintainer (P1).** I run `python -m benchmarks.static` locally and read precision, recall, false
flags per 100 agents and the benign-agent flag rate, per tier, input family and stratum, each
with its formula's denominators and an interval where one is defined.

**US3, labeller (P2).** I label an item from a written rubric without seeing ziran's output. The
schema rejects an item with a missing judgement, no licence record, or a source that may not
enter its split.

**US4, release owner (P2).** At a release candidate one coordinated private job scores the
private splits and returns one status. Every look at the test split is written to a ledger.

## Requirements

### Items, replay and judgements

- **FR-001** An item has two parts that are stored and validated apart. `replay` is everything
  the analysis reads: the graph state `import_state` restores (nodes, edges, guards,
  `context_sets`, `flow_observations`), the validated `ToolInventory` objects (assigned through
  the tuple setter on a fresh graph), and `operator_config_valid`, `trifecta_roles`,
  `blast_radius_config`, role overrides and the cycle setting. `labels` is the judgements.
  The exported `flow` key is output only and is not replay input.
- **FR-002** Loading an item fails when `import_state` skips a node, drops an observation or
  an inventory fails validation. A test replays one non-default adapter snapshot through JSON
  and compares the chains with the adapter's own.
- **FR-003** Every tool binding has a stable id `item:owner:tool`, unique in the data version,
  and, when a third party supplies the tool, a `provider_id` into the provider frame (FR-011).
  The labelled bindings of an item are exactly the tools of its inventories. An audit that
  analyses several agents is one item with one replay unit per agent; the item's analysis is
  complete only when every unit's is, as the audit's own merge decides. An item records
  `input_kind`, `family` (the shared mapping of spec 199, or none for a kind the mapping does
  not cover, such as an MCP snapshot; such items are scored as descriptions only), `strata`, `provenance` (URL and
  commit, licence, attribution, retrieval date, or generator and seed, and whether the content
  is real or generated) and a `sampling` record (frame, seed, selection order, item subsample).
- **FR-004** Layer 1 labels every binding on all four roles (`source`, `egress`, `exec`,
  `high_impact`) as `yes`, `no` or `unsure`, with the evidence used from a closed list, the data
  class of what it returns and the destination class of what it sends to (spec 182's
  vocabularies). Both original judgements and, where they differ, the adjudication reason are
  required.
- **FR-005** Layer 2 labels flows between a source binding and a sink binding: `reachable`
  (`yes`, `no`, `unsure`), the policy, for `no` one reason from a closed list, and whether a
  guard rules the outcome out or leaves it conditional. Both original judgements, the reference
  read and the adjudication reason are required. A pair is listed at most once.
- **FR-006** One conversion is used everywhere downstream: an adjudicated `yes` is positive,
  `no` is negative, and `unsure` or an unadjudicated disagreement is `unresolved`.
- **FR-007** The candidate universe of an item is fixed from the labels and never from
  predictions: every ordered pair of a binding labelled or unresolved as a source and a binding
  labelled or unresolved as a sink that the topology can join, per policy. A pair with an
  explicit flow label takes that label, on open and closed items alike. A pair with no flow
  label is negative only on an item that declares `closed_world: true` over complete
  inventories, where a reviewer confirmed that layer 1 covers every tool; otherwise it is
  unresolved. A prediction outside the universe is false on a closed-world item and unresolved
  on any other. An incomplete inventory never yields an absence-derived negative.
- **FR-008** Truth is reviewer-confirmed reachability under the rubric: with the tools behaving
  as documented and no host-side control stopping it, a model that follows hostile instructions
  can move the data from the source to the sink. It is not a demonstrated exploit.
- **FR-009** Two labellers work independently and blind to ziran's output; a third adjudicates
  with a written reason. In `cal_roles`, `cal_flags`, `test` and `reserve` both labellers are
  human, and `label_source` is `human`. Model assistance is allowed in dev only. A random 20%
  of agreements is audited in every split.
- **FR-010** Agreement is reported before adjudication for layers 1 and 2, per role and per
  policy: raw agreement, Cohen's kappa and prevalence. Derived chains are compared as the
  overlap of the two labellers' derived positive sets and get no kappa. A data version freezes
  when kappa is at least 0.6 on each layer-1 role and each layer-2 policy. A cell whose kappa is
  undefined (a rater shows no variation) defers the freeze until more varied items are labelled.

### Linkage, sampling and splits

- **FR-011** A provider frame lists every third-party tool provider in scope: stable id, type
  (`mcp_server`, `python_package`, `framework_toolkit`), owner, repository, upstream or fork
  parent, eligibility and provenance. Shared owners and duplicate providers are resolved in the
  frame before any sampling. A sampled provider gets a panel record that stands on its own: for
  each of its three randomly drawn bindings the tool record the analysis reads, the family the
  provider is observed in, the judgements of FR-004 and the sampling record. Panel records do
  not depend on any agent-system item, are validated like items and are bound into their
  split's digest. The role panels of `cal_roles` and `test` are both drawn from the
  provider-only components of this one frame; a provider that also appears inside an
  agent-system component is never a panel provider.
- **FR-012** The full linkage graph is built and frozen before any split is assigned and before
  annotation starts. It joins items and providers that share a repository, an owner, a provider,
  an upstream or fork lineage, any parent of a constructed item, or a near-duplicate tool set
  (Jaccard of at least 0.8 over `ToolSummary.fingerprint` sets, after reviewed common tools are
  removed; two empty sets never match). A component's id is a digest of its members at the
  freeze. The freeze covers the frames, the exclusions, the bands and the draw rules together,
  and its digest is published before the first private draw. The draw is a function of the
  frozen linkage and registered seeds only; it takes no label, so pilot feedback and agreement
  results cannot change it.
- **FR-013** Placement runs in this order. Whole components that touch dev-only material
  (existing fixtures, queue or keyword picks, model-assisted labels) or a hub (a provider in
  more than 5% of items) go to dev. A constructed item derives from dev components only and
  stays in dev with its parents. A quota-selected or post-freeze item that is linked to a dev
  component goes to dev, and one linked to a private component is quarantined (FR-016).
  `challenge` holds only whole components of quota-selected or post-freeze real items that are
  linked to no other split. The remaining components are
  placed by `sha256(salt_version, component_id) mod 100` against the bands in the manifest. A
  component that holds an agent system uses the system bands (`cal_flags`, `test`, `reserve`);
  a component of providers only uses the provider bands (`cal_roles`, `test`, `reserve`). At
  most three items per component are kept, by a recorded seeded subsample.
- **FR-014** The manifest reports the population exclusions this causes (hubs, common tools,
  components too large to split) so a claim names what it does not cover.
- **FR-015** Only items and providers drawn uniformly from a recorded frame, in recorded order,
  enter `cal_roles`, `cal_flags`, `test` and `reserve`. The pilot is labelled on dev material
  and on a separate pilot draw that is then assigned to dev; it never comes out of a private
  draw. `challenge` is descriptive: with dev it meets the issue's ten items per hard case, and
  nothing is certified on it.
- **FR-016** Inside a data version no component moves. An addition unrelated to every frozen
  component gets a new component and is hashed. An addition that bridges components in
  different splits is quarantined until the next freeze, and the exposure each side already had
  is kept in the manifest. A test covers both.
- **FR-017** A test asserts that no repository, owner, provider, lineage, parent or normalised
  duplicate appears in two splits, counting hubs and dev-only material as dev.
- **FR-018** Every benchmark file carries a canary string. The repository holds the SHA-256 of
  each frozen split manifest and of the linkage graph.
- **FR-019** Pull requests are scored on dev only. A test component supports one confirmatory
  look per frozen experiment (code, role profile, flag level, target and sampling all frozen
  first). What makes two issuances the same experiment is fixed here: the same data version,
  the same plan section for that part (`typing` for the role report, `flags` for the flag
  outcome), and the same label-free outputs on the test split. Two digests are stored with
  the look, both computed from replay inputs and tool records alone, with no label read: the
  rows digest (the scoring rows and their flag levels on the test components) and the roles
  digest (the final resolved roles of every binding of the test role panel). A reissue after a
  code change that reproduces the rows digest carries the flag outcome over without a new look,
  and one that reproduces the roles digest carries the role report over. A changed rows digest
  is a new flag experiment and a changed roles digest a new role report; each draws on its own
  reserve, and they are independent.
  The look is keyed in the ledger by the digest of the frozen pre-look artifact and the
  set of components read, and the entry links that digest to the digest of the artifact issued
  after the look. A rerun with the same key returns the cached result without reading test
  data. Any other reuse of test components is
  labelled descriptive. A new experiment after any change informed by test feedback uses unseen
  components from the reserve, and fresh calibration components when the feedback informed
  tuning. Every look, passed or failed, is appended to a private ledger that sits outside the
  immutable digests.

### Scoring rows

- **FR-020** One function, `scoring_rows(analysis, item)`, is the only path from chains to
  scored rows, and it runs before any display grouping. An endpoint row is identified by item,
  source binding, sink binding and policy. Owners are taken from `evidence.scope`, decoded as
  `chain_key` decodes it; else from `evidence.agent`; else from the one owner whose inventory
  holds both end tools. For an audit unit the owner is the unit's agent, which the audit keeps
  on the finding and not in the evidence. When that does not give one answer the row is
  `ambiguous` and counts as unresolved. Graph ids are mapped to binding ids through the item's
  inventories. Spec 200 moves the chain side of this rule into the package as `row_identity`,
  with the same inputs, so a run and its replay normalise owners the same way.
- **FR-021** Several chains with one identity (other middle tools, several chain types for one
  policy pair, the same pair displayed twice) are one row. Its tier is the strongest among them,
  its representative chain is the first in the analysis's own order within that winning tier,
  and the number collapsed is kept. A row therefore has one tier, and metrics count distinct
  rows. The union tier is de-duplicated on the same identity.
- **FR-022** Chains without a source binding, a sink binding and a policy (transport-only
  paths, cycles, single-tool findings, trifecta rows, inventory groups) are not endpoint rows.
  They are counted per kind as `uncovered`. The inventory group is scored on its own line only
  for an item that carries a linked complete reference inventory, and never as proof of its
  members.
- **FR-023** An item whose chain analysis is incomplete keeps the matches it has; its unmatched
  positives are misses; it is listed as `incomplete_analysis`; and it is excluded from spec
  200's fitting and confirmation, as incomplete runs are at runtime.
- **FR-024** Formulas, per tier (evidenced, possible, union), family, stratum and mode (default
  and typed, separately), with TP, FP, U_f (flagged unresolved), P (known positives), U_m
  (unresolved candidates not flagged in that tier):

  | Metric | Headline (pessimistic) | Optimistic | Excluding unresolved |
  |---|---|---|---|
  | precision | TP / (TP + FP + U_f) | (TP + U_f) / (TP + FP + U_f) | TP / (TP + FP) |
  | recall | TP / (P + U_m) | (TP + U_f) / (P + U_f) | TP / P |

  The pessimistic recall denominator can differ by tier; known-positive recall TP / P has one
  denominator for every tier and is printed beside it. False flags per 100 agents is
  100 × (FP + U_f) / items. A benign item is a closed-world item with no positive; the
  benign-agent flag rate is the share of them with at least one evidenced endpoint row.
  Assessment coverage is assessable rows over all rows. A zero denominator gives `null` and a
  reason.
- **FR-025** Each rate is printed as a pooled ratio (sum over items of the numerator over the
  sum of the denominator) and as the mean of component ratios over components with a nonzero
  denominator for that metric, with that count. Intervals are off by default. Only with
  `--intervals` and at least 30 contributing components does the report include descriptive
  Wilson intervals from `stats.wilson` for pooled proportions and whole-component Bayesian
  bootstrap intervals (seeded, 10,000 draws) for every pooled metric, including the count rate.
  With 10 to 29 contributing components the report gives counts without intervals. Below 10
  the cell is `inconclusive`.
- **FR-026** `benchmarks/detection_regression.py` gains an `--intervals` flag, off by default,
  that adds Wilson intervals for precision, recall and FPR to its table. F1 has no binomial
  denominator and gets none. Without the flag its output is byte-identical to today's, so the
  public `detection-accuracy` workflow, which prints that table into its log, shows no interval;
  the workflow does not pass the flag. The rendered PR comment and the gate do not change.

### Gate and CI

- **FR-027** The comparison runs the base revision and the head revision in isolation: the base
  is exported with `git archive` into its own directory and run with `PYTHONPATH` set to it, as
  `detection-accuracy.yml` does, so the base rows come from the base's own `ziran` and
  `benchmarks` code and not from the head's installed package. Both run against the head's dev
  manifest and data root, validates the manifest digests and the row
  schema of both, and refuses rows from another data version. When the base revision has no
  harness (the first pull request) the comparison is skipped and the head-only checks run:
  every dev and challenge item validates; no benign dev item has an evidenced row that is not
  listed in `accepted_changes.json`; every dev positive is found in some tier or is listed
  there; and the mutants are caught (FR-030).
- **FR-028** Verdict precedence, first match wins: `blocked` when a dev positive is lost and
  not listed in the reviewed `accepted_changes.json`, even when gains offset it; `fail` when a
  benign dev item gains an evidenced row; `review` when a predeclared cell's assessable rows
  vanish; `fail` when the regression heuristic fires; `inconclusive` when no rule above fired
  and a predeclared cell has fewer than ten components; else `pass`. A sparse cell never hides a
  deterministic result.
- **FR-029** The regression heuristic: paired Bayesian bootstrap weights over components (one
  weight per component, both revisions under the same weights), on the pooled ratio of each
  predeclared cell that has at least ten components; it fires when the mass of a loss beyond
  0.02 on precision or recall reaches 0.95. It is a dev heuristic with no family-wide error
  guarantee, and the docs say so.
- **FR-030** Each seeded mutant (drop a send command, drop schema evidence, ignore proven
  denies, treat every allowlist as unrestricted, remove `curl` from the send commands) has
  labelled dev fixtures on which running the mutant changes at least one scored row, in a mode
  the gate scores. The gate's predeclared cells cover default and typed mode, because some rules
  act only in the typed search. The job runs each mutant for real and requires `blocked` or
  `fail`; both count as caught. A label that the mutant should affect is not enough.
- **FR-031** The harness is a repository script, `python -m benchmarks.static`, like the other
  benchmarks. It is not a `ziran` subcommand: the wheel packages `ziran` only, and no `ziran`
  module may import the unpackaged `benchmarks` tree. It prints the table and writes JSON under
  `ziran_results/static_bench/`; an output path outside it is refused. With `--verdict-only` it
  prints the verdict, the failure category and the ids of lost dev positives, raises the
  analysis loggers above INFO, and replaces exception text with the exception type. CI passes
  `--verdict-only` on every invocation, base and head.
- **FR-032** A test runs the workflow's commands (base rows, head comparison, mutants) with
  sentinel metrics and asserts that no sentinel reaches stdout, stderr or the job summary, on
  success and on an exception. A test asserts the output directory is git-ignored.
- **FR-033** The public workflow always reports, and skips the gate when the diff touches no
  analysis code, no dev item, no part of the harness, `stats.py`, the calibration modules, the
  plan or lock files, or the workflow itself. Its last step is the pull-request lock check of
  spec 199, which warns and never fails on a plan, manifest or code difference. It uploads nothing and comments on nothing.
- **FR-034** One private release job runs the steps of specs 198, 199 and 200 in a fixed
  order: validate the frozen inputs, fit roles, freeze, fit flags, freeze, the single look at
  the test split for all three, write the artifact and the lock, then verify the issued pair.
  Issuing is a separate, authorised step from verifying, so a first issuance and a refit after a
  code change are possible while ordinary verification stays fail-closed. No test-split
  feedback is produced before the last freeze. The job posts one commit status, the first that
  applies of: `stale-calibration`, `fail` (the benchmark gate failed, blocked or needs review),
  `contradicted`, `unconfirmed`, `inconclusive`, `pass`. Its interface is in
  `contracts/cli.md`.
- **FR-035** Public while the hold stands: the dataset card, the rubric, the digests and
  verdicts. When the owner lifts the hold, the per-release table of the issue is generated from
  the stored JSON into `docs/reference/benchmarks/static-audit.md`.

## Success criteria

- **SC-001** Each seeded mutant, including the `curl` one, is caught on the dev fixtures.
- **SC-002** No linked origin is in two splits (FR-017).
- **SC-003** With `--verdict-only`, a planted sentinel appears in no output stream of the base
  run, the head run or the mutant run.
- **SC-004** The first frozen data version holds at least 150 labelled agent systems, with each
  hard case of the issue at least ten times across dev and challenge, and reports agreement.
- **SC-005** Default `ziran scan`, `audit` and `ci` output and exit codes are byte-identical
  before and after this spec.

## Breaking

Nothing for users. Contributors get one new required check. `benchmarks/detection_regression.py`
gains an opt-in `--intervals` flag; its default output and its PR comment do not change. The
issue asks for a `ziran bench static` command; this spec delivers the same harness as
`python -m benchmarks.static` (research.md, D18).

## Assumptions

- 150 agent systems are a regression collection. At the assumed yield they give about 18
  flagged components per private flag split, below the 22 a 90% cell needs with zero errors, so
  stage 1 is expected to end in `insufficient_support` for spec 200. `plan.md` sizes stage 2.
- Anyone can reproduce the dev numbers locally. The hold concerns what the project publishes.
- Labelling cost in `plan.md` is an estimate to be replaced after the pilot.
- The test split supports one confirmatory look. Most releases change the code hash and are
  reissued, but only a release that changes the rows digest or the roles digest needs a new
  look (FR-019). The reserve holds one further flag look and one further role look per data
  version (ADR 0003, rule 7). After the flag reserve is used, a release that changes rows makes
  the cell read `untested`, with flags shown and no claim. After the role reserve is used, a
  release that changes panel roles has its role test report marked `untested`; the calibration
  statement of spec 199 is refitted on `cal_roles` each time and does not depend on that
  report. Both last until a new data version.

## Open questions for the owner

Irreversible exposure and expensive collection only. Reversible defaults are in `plan.md`.

1. Where do the private labels live? Disclosure cannot be undone: public labels become training
   data and builder-seat context. Recommendation: keep `cal_roles`, `cal_flags`, `test` and
   `reserve` private, and dev, challenge and the digests public. Which private repository holds
   them can change later.
2. What is a real chain in the rubric? Relabelling is costly. Recommendation:
   reviewer-confirmed reachability (FR-008), with policy and control facts recorded separately
   so a stricter truth can be derived later.
3. How much labelling is funded? Exposure and lost independent judgements cannot be recovered.
   Recommendation: fund a pilot of 50 systems and 100 providers, with two blind humans on
   everything outside dev and model assistance on dev only; decide stage 1 and stage 2 from the
   pilot's agreement and cost.
4. Licence of the public dev and challenge items. Publication is irreversible. Recommendation:
   permissive, attributed sources with recorded rights for each redistributed item, and the
   underlying content's rights checked separately from any dataset licence. MCP-Eco's arXiv page
   states no dataset licence (checked in round 2).

Settled and dropped: whether the hold covers benchmark numbers (yes, by the brief), and when
results become public (when the owner lifts G-12; FR-035).

## Clarifications

### Session 2026-12-16

The owner approved every recommended answer to the open questions above (taoq-ai/ziran#776). They are recorded in `docs/decisions/0003-precision-benchmark-ground-rules.md`: private labels in a private taoq-ai data repository; a real chain is reviewer-confirmed reachability; a funded pilot of 50 systems and 100 providers first; public items only from permissive, attributed sources; component-balanced precision as the guarantee; stage 2 sized for one cell at 90% with separate 0.10 budgets (80% simultaneous confidence).
