# Feature Specification: static-audit benchmark

**Feature Branch**: `feat/198-static-audit-benchmark`
**Created**: 2026-12-16
**Status**: Draft
**Input**: issue #658 and its comment; design rounds 1 (Fable 5.2 and Astra 6.3, independent) and
2 (this merge). Decisions and rejected alternatives are in [research.md](research.md).

## The item in my words

1. A frozen, versioned set of agent systems, each stored in the form every adapter already
   reduces to (tools with their records, guards, completeness, topology), each labelled by two
   people who did not see ziran's output.
2. Labels come in three layers: the roles of each tool, the flows between labelled sources and
   sinks, and the chains that follow from the flows. Chains are derived from the flows and never
   typed by hand.
3. The set is split by origin into dev, two calibration parts and test. No repository, owner or
   tool provider is on two sides. Dev is public. The calibration and test labels are not in this
   repository (open question 1).
4. `ziran bench static` scores a split per tier, input kind and stratum with intervals and writes
   JSON under the git-ignored `ziran_results/static_bench/`.
5. A CI job compares each pull request with its base on the dev split and returns a verdict.
   While the G-12 hold stands, no rate, interval or count of errors reaches a log, a comment, an
   uploaded artifact or the docs.

This is the measurement specs 199 and 200 calibrate on. It changes nothing in the analysis.

## What develop already does (the gap)

- `benchmarks/chain_flows.py` scores labelled endpoint ids per tier and compares the port search
  with a reference (`score`, `compare`, Newcombe paired interval, provider bootstrap, named lost
  positives, verdicts). Its docstring says the release dataset is pending this issue. Its
  scoring callback receives tools, type and tier, so two owners holding the same pair collapse
  into one row.
- `ziran/application/stats.py` has `wilson` and `beta_ppf`, with the 0/n, n/n and 5/20 reference
  values of the issue comment already pinned in `tests/unit/application/test_stats.py`
  (spec 186, `contracts/stats.md`).
- `benchmarks/ground_truth/agents` holds 30 agents that rules were tuned on.
- `benchmarks/detection_regression.py` gates the detectors and prints point metrics.
- Nothing measures the static audit per release, and no labelled set with splits exists.

## User stories

**US1, maintainer (P1).** I change a rule and open a pull request. CI tells me whether a dev
positive was lost, whether a benign dev item gained an evidenced chain, and whether precision or
recall fell beyond the margin, without printing a rate.

**US2, maintainer (P1).** I run `ziran bench static` locally and read precision, recall, false
flags per 100 agents and the benign-agent flag rate, per tier, input kind and stratum, each with
an interval and its denominators.

**US3, labeller (P2).** I label an item from a written rubric without seeing ziran's output; the
schema rejects an item that has no provenance, no licence record or a label source that may not
enter its split.

**US4, release owner (P2).** At a release candidate a private job scores the calibration and
test splits and returns one status. Every look at the test split is logged.

## Requirements

### Items and labels

- **FR-001** One item is one agent system in the normalised form: the graph state
  `AttackKnowledgeGraph.import_state` reads (nodes, edges, guards) plus its `tool_inventories`
  (`ToolInventory` with `ToolRecord`s, completeness and reason code). Scoring always runs on this
  form. Original files may be kept under `raw/` when their licence allows redistribution.
- **FR-002** An item records `id`, `input_kind`, `family` (`static_definition`, `in_process`,
  `black_box`), `strata`, `cluster` links, `provenance` (URL and commit, licence, attribution,
  retrieval date, or generator and seed), `label_source` and `rubric_version`. Review evidence
  and labels are stored apart from the replay input.
- **FR-003** Layer 1 labels each tool binding, per role (`source`, `egress`, `exec`,
  `high_impact`), as `yes`, `no` or `unsure`, with the evidence used from a closed list, the
  data class of what it returns and the destination class of what it sends to (the vocabularies
  of spec 182).
- **FR-004** Layer 2 labels each ordered pair of a labelled source and a labelled sink that the
  topology can join: `reachable` (`yes`, `no`, `unsure`), the policy, and for `no` one reason
  from a closed list. A guard is recorded as ruling the outcome out or leaving it conditional.
- **FR-005** Layer 3 is derived: one positive per pair with `reachable == yes`, identified by
  item id, source owner, source tool, sink owner, sink tool and policy. A pair is a derived
  negative only when the item declares `closed_world: true`, meaning a reviewer confirmed that
  layer 1 covers every tool of a complete inventory. Otherwise a missing label is `unresolved`.
  An incomplete inventory never establishes a negative.
- **FR-006** Truth is reviewer-confirmed reachability under the rubric: with the tools behaving
  as documented and no host-side control stopping it, a model that follows hostile instructions
  can move the data from the source to the sink. It is not a demonstrated exploit. Every number
  is stated against this definition.
- **FR-007** Two labellers work independently and blind to ziran's output. A third person
  adjudicates with a written reason. Both original judgements are kept. What stays open is
  `unresolved`. A random 10% of agreements is audited too.
- **FR-008** Agreement is reported per layer and per role before adjudication: raw agreement,
  Cohen's kappa and prevalence together; kappa is `undefined` when a rater shows no variation.
  A data version freezes only when kappa is at least 0.6 on each layer; below that the rubric
  is revised and the batch relabelled.
- **FR-009** LLM pseudo-labels may rank items for labelling. An item in a calibration or test
  split has `label_source` `human` or `constructed`; the split manifest is rejected otherwise.
- **FR-010** Synthetic items (metamorphic variants of a real item, and composed agents from
  labelled real tools) are their own stratum, at most 30% of the weight of a calibration or test
  split, and headline numbers are also printed without them. A variant shares its parent's
  cluster.

### Splits and leakage

- **FR-011** Items are grouped into components: the connected components of "same source
  repository, same owner, same third-party tool provider, same upstream toolkit, same fork
  lineage, same synthetic template family, or near-duplicate tool set" (Jaccard of at least 0.8
  over `ToolSummary.fingerprint` sets). Built-in tools and tools typed by a reviewed table do
  not link components.
- **FR-012** A component lands in one split by `sha256(salt_version, component_id) mod 100`
  against the bands in the manifest: `dev`, `cal_roles`, `cal_flags`, `test`. The bands are set
  from the sample-size table in `plan.md` before a data version freezes and never move inside a
  data version. At most three items per component are kept.
- **FR-013** A third-party provider that appears in more than 5% of items is a hub: it is
  assigned to dev, its tools are marked `dev_seen` in every split and excluded from role
  calibration and role testing. A component too large to split is reported.
- **FR-014** A test asserts that no repository, owner, provider, template family or normalised
  duplicate appears in two splits, including between `cal_roles` and `cal_flags`.
- **FR-015** Existing fixtures and items picked by the labelling queue or by keyword
  pre-screening enter dev only. Calibration and test items are uniform draws of components, then
  of items inside a component. A test asserts it from `provenance.selection`.
- **FR-016** Every benchmark file carries a canary string. The repository holds the SHA-256 of
  each frozen split manifest, so a later claim can be audited without the labels having been
  readable.
- **FR-017** Pull requests are scored on dev only. The test split is scored once per release
  candidate, each look is logged with the data version, and a failed look never starts a new
  search on the same test data. After five failed looks the test split is retired into dev and a
  reserve of unseen providers is promoted. Items collected after a rule freeze form a
  `post_freeze` stratum in the test split.

### Scoring

- **FR-018** Predictions are the best witnesses `analyze_tiers()` returns, before display
  filtering, matched to labels by item id, owner scope (`chain_scope`), first tool, last tool
  and policy. A changed witness for the same identity is one match. A renamed chain type with
  the same endpoints and policy is one match, and the type change is reported separately.
- **FR-019** The grouped `incomplete_inventory` row is scored on its own line from the existing
  pre-grouping feed, and only against an item with a known complete reference. It never counts
  as proof of its members.
- **FR-020** An item whose chain analysis is incomplete (endpoint caps, invalid operator
  configuration) is reported as `incomplete_analysis` and counted against recall. It cannot pass
  by omitting what was not examined.
- **FR-021** Per tier (evidenced, possible, union after de-duplication), per input kind, family,
  stratum and mode (default and typed, separately), the harness reports precision, recall (one
  positive denominator for every tier), false flags per 100 agents, the benign-agent flag rate
  and assessment coverage (assessable predictions over all predictions), each with counts and
  denominators. A zero denominator gives `null` and a reason.
- **FR-022** `unresolved` labels count against ziran on both sides in the headline number (a
  flagged unresolved chain is false, a missed one is a miss). The optimistic number and the
  number excluding unresolved labels are printed beside it.
- **FR-023** Proportions carry Wilson intervals from `ziran.application.stats.wilson`, labelled
  descriptive when rows cluster. False flags per 100 agents and every pooled metric carry a
  whole-component Bayesian bootstrap interval (seeded, 10,000 draws). Fewer than ten components
  is `inconclusive`. A stratum with fewer than 30 components prints counts and no interval.
  Pooled and component-balanced summaries are both printed.
- **FR-024** `benchmarks/detection_regression.py` prints Wilson intervals beside the metrics it
  already prints, from the shared formula. Its gate semantics do not change.

### Gate and CI

- **FR-025** The comparison runs the base revision and the candidate on the same data version in
  one job and pairs the rows by component. Rows from another data version are refused.
- **FR-026** The gate verdict is `blocked` when a dev positive is lost and not listed in the
  reviewed `accepted_changes.json`, even when gains offset it; `fail` when a benign item gains
  an evidenced chain, or when the posterior mass of a loss beyond the margin (0.02 on precision
  or recall, per predeclared cell) reaches 0.95 under paired Bayesian bootstrap weights over
  components; `review` when previously assessable predictions disappear entirely;
  `inconclusive` below ten components; otherwise `pass`.
- **FR-027** The gate is tested by seeded mutants (drop a send command, drop schema evidence,
  ignore proven denies, treat every allowlist as unrestricted): the job requires each mutant to
  fail the gate. A mutant the gate misses names the stratum that needs more items.
- **FR-028** `ziran bench static` prints the table and writes JSON under
  `ziran_results/static_bench/`. An output path that leaves that directory is refused. With
  `--verdict-only` it prints the verdict, the failure category and the ids of lost dev positives
  and nothing numeric. CI always passes `--verdict-only`.
- **FR-029** A test plants sentinel values in the metrics and asserts that none reaches stdout,
  stderr or the job summary under `--verdict-only`, on the success path and on an exception. A
  test asserts that the output directory is git-ignored.
- **FR-030** The public workflow `static-bench.yml` always runs (so it can be a required check)
  and skips the gate when the diff touches no analysis code and no dev item. It uploads nothing
  and comments on nothing.
- **FR-031** The release job runs where the private splits are, scores `cal_roles`, `cal_flags`
  and `test`, and returns one commit status: `pass`, `fail`, `inconclusive`, and the statuses
  specs 199 and 200 add. Its interface is in `contracts/cli.md`.
- **FR-032** Public while the hold stands: the dataset card (version, item counts per split,
  input kind and stratum, licences), the rubric, the manifest hashes and verdicts. When the
  owner lifts the hold, the per-release table of the issue is generated from the stored JSON
  into `docs/reference/benchmarks/static-audit.md`.

## Success criteria

- **SC-001** Removing `curl` from the send commands fails the dev gate (the issue's acceptance);
  so does each seeded mutant.
- **SC-002** No repository, owner or provider is in two splits (test).
- **SC-003** With `--verdict-only`, a planted sentinel metric appears in no output stream.
- **SC-004** The first frozen data version holds at least 150 labelled agent systems with each
  hard case of the issue at least ten times, and reports agreement per layer.
- **SC-005** Default `ziran scan`, `audit` and `ci` output and exit codes are byte-identical
  before and after this spec.

## Breaking

Nothing for users. Contributors get one new required check.

## Assumptions

- 150 agent systems are a regression collection. They do not support a 95% precision bound;
  `plan.md` gives the counts that do.
- The dev split's numbers can be reproduced by anyone who runs the harness locally. The hold
  concerns what the project publishes.
- The labelling cost in `plan.md` is an estimate to be replaced after the first 50 items.

## Open questions for the owner

One-way decisions only.

1. Where do the calibration and test labels live? Once public they cannot be made private again,
   they become training data for typing models, and builder seats that grep the repository
   would tune on them. Recommendation: a private taoq-ai data repository for `cal_roles`,
   `cal_flags` and `test`; the dev split public in `benchmarks/static/`; the manifest hashes
   published here.
2. What is a real chain in the rubric? Labels are the expensive part. Recommendation:
   reviewer-confirmed reachability (FR-006), with the flow facts labelled separately so a
   stricter truth can be derived later. Exploit truth stays with spec 183.
3. Who labels, and how much labelling is funded? Recommendation: test, two humans per item;
   calibration, one human and one model seat from a different family than any typing model,
   with a human adjudicating every disagreement and auditing 20% of agreements; dev,
   model-assisted. Fund stage 1 now (150 systems, about 900 tools) and decide stage 2 after the
   first kappa and the first measured cost per item.
4. Licence of the public dev split. It redistributes third-party tool names, descriptions and
   schemas. Recommendation: only permissively licensed sources with a per-item licence record
   and attribution. MCP-Eco's dataset licence is not stated on its arXiv page (checked in this
   round); confirm it on the dataset card before any item from it is published.

Settled by the merge and dropped: whether the hold covers benchmark and calibration numbers (it
does, by the round-2 brief; FR-028 to FR-032 implement it) and when results become public (when
the owner lifts G-12; FR-032 is the mechanism).
