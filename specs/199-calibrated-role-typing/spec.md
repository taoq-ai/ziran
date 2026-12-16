# Feature Specification: calibrated role typing

**Feature Branch**: `feat/199-calibrated-role-typing`
**Created**: 2026-12-16
**Status**: Draft, revised after the round 2 review
**Input**: issue #666; design rounds 1 (Fable 5.2 and Astra 6.3, independent) and 2 (the merge),
then Astra's review of the merge. Builds on spec 198 (the provider frame, the `cal_roles` panel
and the shared rows). Decisions, rejected alternatives and the review response are in
[research.md](research.md).

## The item in my words

1. Each tool that no reviewed table types gets a score per role from the evidence ziran already
   collects. The score is fixed before any calibration label is read.
2. Per role, one threshold is chosen on the `cal_roles` provider panel so that a true holder of
   the role is typed with it at least 1 − α of the time, with a chance of at most δ of issuing a
   threshold for which that is false. One binding per provider votes.
3. This release ships the `rules` profile only. With it a tool's role set equals its roles
   today, so the result is a stated miss rate for today's typing, or a plain statement that no
   informative threshold could be certified. No role is added and no chain changes.
4. The seam that lets a later scoring profile add a role is built and tested with injected
   scores: such a role enters the typed chain search only, as a possible-strength fact, and
   never makes a chain evidenced.
5. One shared mapping says which input family a run belongs to. Specs 198 and 200 use it too.
6. A labelling queue ranks unlabelled tools for review. Its picks go to dev only.

With no artifact every command behaves as today. While the G-12 hold stands no artifact ships in
the package, so only runs that pass `--calibration FILE` see any of this.

## What develop already does (the gap)

- `resolve_roles` (`chain_evidence.py:167`) builds the final role proofs, including operator
  overrides and the removals for code tools. Its two callers are `chain_analyzer.py:318` and
  `:1311`, and the resolved scopes also feed the pattern, policy and inventory logic.
- `tool_roles` returns `summary.roles` only when the summary's name is the tool id and no
  toolkit is given (`tool_roles.py:130`); otherwise it recomputes the name roles from the id
  and unites them with `metadata_roles`, which leave out name-verb evidence. A summary can
  therefore hold evidence for a role that the final resolved roles do not hold.
- `fact_strength` (`chain_fact.py:105`) is the one place a fact becomes a tier.
- `RoleEvidence.confidence` is 1.0, 0.7 or 0.5 by source. These are constants, not rates.
- The capability job sends names only, keeps merged verdicts and not per-sample replies, and
  the CLI refuses a hybrid client today (`main.py:583`, `_no_hybrid_client`). The audit has no
  hybrid opt-in at all.
- `ziran ci` reads a saved campaign JSON or SARIF (`main.py:2331`). It has no graph and runs no
  analysis.
- Nobody knows how often a true role is missed.

## User stories

**US1, maintainer (P1).** I fit the role calibration on the `cal_roles` panel and get, per role,
a certified statement about today's typing or a named reason why there is none.

**US2, user with an artifact (P2).** My `scan` or `audit` report carries a calibration block
that names the family, the mode, the profile, the population and, per role, the status and
targets. Nothing else in the report changes.

**US3, labeller (P2).** I run `benchmarks/label_queue.py --top 50` and get 50 tools with masked
evidence, ranked by how much a label would help, with a random sample mixed in.

**US4, release owner (P1).** The release check fails when the code, plan or data the artifact
was issued for has changed, or when the private artifact is not the one the lock names.

## Requirements

### Population and scores

- **FR-001** The typing population is registered before sampling: the provider-only components
  of the frame of spec 198, one provider drawn per component, and its random three-binding
  panel record. Catalogued tools (alias
  tables, `CLIENT_ALIASES`, `CODE_TOOLS`, scoped-shell rules, operator overrides) are excluded;
  that exclusion can be observed without a label. Tools with no evidence at all are in scope and
  score 0.
- **FR-002** The rules score of a binding for role r is read from the final resolved proofs,
  the output of `resolve_roles` for that binding: the largest table value among the sources of
  the proofs for r, and 0 when the final roles do not hold r, whatever evidence the summary
  carries. A positive score therefore implies that the tool is typed with the role. The table
  maps (role, source) to a value in (0, 1] for evidence sources and 0 for `unknown`, is fitted
  on dev, and is data in the artifact. With no table the values are the existing
  `RoleEvidence.confidence` constants. A true holder that scores 0 stays in the sample and
  counts toward n.
- **FR-003** With the other inputs held fixed, adding a supplier-side evidence record
  (description, annotation, third-party schema) for a role never lowers that role's score. A
  property test pins it.
- **FR-004** The only supported profile is `rules`. An artifact that names another profile
  gives `unsupported_profile` and is not applied. No command sends tool text to a model because
  of this spec.

### Calibration

- **FR-005** Before labels are read, each provider id and each panel binding id gets a
  priority `sha256(seed, id)`, with a seed registered independently of the ids and the scores.
  The provider of a component is the eligible one with the smallest priority, so providers
  joined by owner or lineage cast one vote. Per role, the sample is one binding per `cal_roles`
  component: among that provider's panel bindings adjudicated `yes` for the role, the one with
  the smallest priority. A component with no `yes` in the panel contributes nothing. `unsure`
  bindings are not sampled.
- **FR-006** With n sampled scores sorted ascending, k is the largest integer with
  P(Bin(n, α_r) ≤ k) ≤ δ_r, and the threshold λ_r is the (k + 1)-th smallest score. Ties are
  inclusive: a binding is covered when its score is at least λ_r. One pooled threshold per role
  is fitted on the whole registered mixture. Strata are reported and never get their own
  threshold or claim.
- **FR-007** The statement. Take a provider-only component drawn from the frame population,
  its drawn provider, and that provider's random three-binding panel; given that the panel
  holds a true holder of r, take one such holder drawn uniformly from the panel. The artifact's
  population sentence states this whole condition. The probability that r is in its role set is at least 1 − α_r, unless the calibration
  draw was one of the at most δ_r share of draws that issue a false threshold. It is a statement
  about that sampling. It says nothing about one chosen tool, about providers with no holder in
  a panel of three, about a stratum, or about the tools at the ends of a reported chain, and
  four role statements are not one joint coverage statement. It is not claimed to hold
  conditionally on a threshold having been issued.
- **FR-008** Each role has one status. `calibrated`: λ_r is above 0. `insufficient_support`: no
  k exists, which happens when (1 − α_r)^n > δ_r. `no_informative_threshold`: λ_r is 0 or
  below, which would put the role in every tool's set; that cutoff is never deployed, no
  statement is made, and the role stays typed as today. No status adds a role to every tool.
- **FR-009** For a role with `no_informative_threshold` the private record holds the exact
  upper bound on the miss rate of today's typing from m misses among n sampled holders:
  `beta_ppf(1 − δ_r, m + 1, n − m)` for m below n, 1 for m = n > 0, null for n = 0.
- **FR-010** The private record also holds a sensitivity fit in which `unsure` panel bindings
  are added as holders, and says whether any status changes.
- **FR-011** Targets, budget, seed and the population sentence are registered in the `typing`
  section of `benchmarks/static/calibration_plan.json` before `cal_roles` labels are read. That
  section has its own hash, which the artifact carries. Defaults: α_r = 0.05 and a typing budget
  of 0.10 split equally over the four roles.
- **FR-012** On the provider test panel, sampled by the same design, the release job reports per
  role the miss rate of the representatives with a Wilson interval and the provider count; the
  issue's expected missed-role loss (binding losses averaged inside a provider, providers
  averaged equally) with a whole-provider resampling interval, with the count of bindings that
  hold no role and the figure on bindings that hold one; the same figures per family and
  provider type as descriptions; the mean set size; the share of bindings holding all four
  roles; and the false-role rate. An interval that contains the target is not reported as
  meeting it.
- **FR-013** The fit reads panel records only. It refuses a record that is not human-labelled,
  not uniformly sampled, not in a provider-only component of its split, or whose digest is not
  in the split digest (spec 198, FR-009, FR-011 and FR-015).

### The seam for added roles

- **FR-014** Under the `rules` profile the final resolved roles of every tool are identical with
  and without an artifact, in both modes, for tools whose summary name differs from their id,
  tools with no summary, overridden tools and code tools. This is tested as an identity. A
  second test checks the other direction, which the identity cannot show: for every such tool
  and role, a score at or above any positive cutoff implies the role is in the final resolved
  roles.
- **FR-015** An added role is one that an explicit binding-indexed score map puts at or above a
  `calibrated` threshold and that the final resolved roles do not hold. No profile in this
  release produces such a map; tests inject one.
- **FR-016** An added role is never one that an override or a code-specific rule removed. It is
  given to the typed search only, as a proof with source `calibrated`, the score as its
  confidence and the artifact digest as its detail. It does not enter the scopes that the
  pattern, policy, inventory, trifecta and blast-radius logic read.
- **FR-017** `fact_strength` returns possible for a `calibrated` fact, with the reason
  `calibrated_role`. A chain that needs it is possible and gets the existing `declare_role`
  hint. An evidenced witness of the same chain still wins. Endpoint caps and grouped rows behave
  as with any other typed chain.
- **FR-018** A tool whose added roles make it both a source and a sink chains with other tools
  and never with itself (spec 182).

### Input family

- **FR-019** `input_family(run)` in `ziran/application/calibration/family.py` is the one mapping,
  used by this spec, by spec 198's items and by spec 200. The set of in-process frameworks
  moves from `ziran/interfaces/cli/main.py` into this module, and `main.py` imports it from
  there, so the routing has one list, sits in the application layer and is hashed:

  | Run | Family |
  |---|---|
  | `ziran audit` over Claude Code definitions (agents, plugins, settings) | `static_definition` |
  | `ziran scan` of a local agent whose framework is in `IN_PROCESS_FRAMEWORKS` | `in_process` |
  | `ziran scan` of a remote target (HTTP, A2A, an MCP server probed live) | `black_box` |
  | an audit with Python sources only, or mixed with Claude Code definitions | none |
  | Bedrock, an MCP `tools/list` snapshot file, traces, anything else | none |

  A run with no family reads `unsupported_population`. The rows marked none can be registered
  later, once they are sampled.

### Artifact, output and release check

- **FR-020** The artifact is one JSON file of at most 1 MiB, read by a pure function: no pickle,
  no download, no fitting inside a run. It is read only from the path given to
  `--calibration FILE` on `scan` and `audit`. A path inside the scanned root is a usage error.
  The private record of the fit (counts, bounds, the sensitivity fit, the test-panel report) is
  a separate file that no run loads; an artifact file that carries it is rejected.
- **FR-021** `ziran ci` takes no calibration option. It preserves a `calibration` block that its
  input already carries, through `campaign_from_sarif` and back out, and adds nothing. A saved
  result without a block cannot acquire one.
- **FR-022** An artifact applies only when its `code_hash` equals the running code's. The rule:
  a file is covered when a change to it can change the tools, inventories, graph, chains, rows
  or family of a run in a family the artifact registers. No path is listed by hand.
  `hashed_paths(families)` in `family.py` derives the covered files:

  1. Each family names its entry points, the modules that define the command that produces its
     runs: `ziran.interfaces.cli.main` for the `audit` command (`static_definition`) and for the
     `scan` command (`in_process`, `black_box`), plus `ziran.interfaces.cli.calibration_options`.
  2. The covered Python files are the static import closure of those modules inside the `ziran`
     package, read from the ASTs, with imports inside functions and under `TYPE_CHECKING`
     included.
  3. The covered data files are every `.yaml`, `.yml` and `.json` file in the directory of a
     closure module or anywhere beneath it. The walk is recursive because a module can load
     data from a subdirectory that holds no module, as `ziran/application/attacks/library.py`
     does with `attacks/vectors/*.yaml`.
  4. An explicit add-list, empty at first, names any module that is loaded dynamically
     (`importlib`, entry points) and so cannot be seen by step 2.

  Because the command modules import nearly everything, the closure is close to the whole
  package today, and most releases change the hash. That is accepted: a reissue under the
  `rules` profile takes seconds, and a new look at test data depends on the rows changing, not
  on the hash (spec 198, FR-019). The Python closure narrows by itself if a command is later moved
  out of `main.py`. Data files do not narrow: the package root is in the closure, so step 3
  covers every data file under `ziran/`, which is conservative and intended. The hash is the SHA-256 over the bytes of the covered files, sorted by path.
  Three tests hold the rule: the closure for `static_definition` contains
  `ziran/infrastructure/config/claude_code_guards.py`,
  `ziran/infrastructure/config/claude_mcp_config.py`,
  `ziran/infrastructure/config/claude_code_plugin.py` and `ziran/interfaces/cli/guard_config.py`;
  a one-byte change to any covered file stales the lock; and every `ziran` file whose code
  executes during an audit and a scan of the dev fixtures (recorded with `sys.setprofile`) is a
  covered file, which is what catches a dynamic import missing from the add-list.
  Otherwise the status is `stale_calibration`, the run behaves as with no artifact and says why.
  Roles and flags are checked independently: an unsupported or stale role part does not apply a
  flag part silently, and the reverse.
- **FR-023** `CampaignResult` and `AnalysisReport` gain an optional `calibration` block that
  never appears as `null`. `CampaignResult` is a Pydantic model and uses the `exclude_if`
  pattern of `phase.py`. `AnalysisReport` is a dataclass, so the audit's JSON writer adds the
  key only when the block is set. It is built from a
  whitelist: artifact digest, data version, plan section hashes, code hash, status, family,
  mode, profile, the typing population sentence, and per role the status, α_r and δ_r. It holds
  no threshold, count, rate or bound while the G-12 hold stands. SARIF run properties carry the
  same block.
- **FR-024** The text report prints one line per role when an artifact was given, naming the
  status, the target, the confidence, the data version and the population, and that tools
  written to evade typing are not covered.
- **FR-025** The lock `benchmarks/static/calibration.lock` binds, at issuance, the data version
  and manifest digest, the plan section hashes, the code hash, the profile and the artifact
  digest. Hashes only. On a pull request (no `--release`) the check never fails on a
  difference in the code hash, a plan section hash, the manifest digest or the profile: it
  prints a warning that the next release candidate must be reissued, and exits 0. That lets a
  pull request register a cell or publish a data version; the private job reissues at the tag.
  A missing lock passes there too.
  With `--release`, `--artifact FILE` is required, a missing lock fails when the plan registers
  anything, any bound value that differs fails, and the file must match the artifact digest.
  Verification never writes. The lock is created or replaced only by the issuance step of the
  release job (`benchmarks/static/issue.py`), which validates the frozen inputs, fits, takes
  the look of spec 200 when a flag part exists, writes the artifact and then the lock from it.
  A first issuance and a reissue after a code change therefore need no earlier lock, and the
  job ends by verifying the issued pair.

### Labelling queue

- **FR-026** `benchmarks/label_queue.py --top N --pool DIR` writes N distinct unlabelled tools
  as JSONL under `ziran_results/label_queue/`, or fewer with a stated shortfall. Each row holds
  the masked evidence, the component id, the ranking reasons and the provenance.
- **FR-027** The rank is: the number of roles within a fixed margin of their threshold (or of
  the dev margin when no artifact exists), then under-represented strata. At most three tools
  per provider. One fifth of N is a uniform random sample. Ties break on a stable id.
- **FR-028** Reviewer decisions are stored apart from generated suggestions. Every row is
  marked with `queue` sampling, so spec 198 keeps it in dev.

## Success criteria

- **SC-001** With no artifact, and with a `rules` artifact in either mode, roles and both chain
  lists equal today's on the existing parity suites (the issue's "switched off" acceptance, and
  FR-014).
- **SC-002** On the exact boundaries of the index and on a heterogeneous clustered simulation,
  the share of all draws that issue a threshold whose true miss rate exceeds α is at most δ
  within a predeclared Monte Carlo tolerance; abstentions are counted separately.
- **SC-003** `benchmarks/label_queue.py --top 50` writes 50 rows, each with its evidence.
- **SC-004** A changed plan, scorer, code or audit merge, or a private artifact other than the
  locked one, fails `check_lock.py --release --artifact FILE`; a first issuance with no lock and
  a reissue after a code change both succeed and then verify.
- **SC-005** On the test panel the release job reports the issue's missed-role loss with its
  whole-provider interval, overall and per family as a description.

## Breaking

Nothing in this release: without `--calibration` no output and no exit code changes, and with a
`rules` artifact only the optional `calibration` block is added to JSON and SARIF. Consumers
that reject unknown fields update their schema before passing the option. The types gain the
fact source `calibrated` and the reason `calibrated_role`, which no shipped profile emits.

A later profile that adds roles will change results for runs that pass both `--typed-chains`
and an artifact: more possible-tier chains, so a gate run with `--tier all` and the audit's exit
status under that tier can change. That profile will also send tool names, masked descriptions
and schemas to a model, with its own consent, latency and cost. Both belong to that profile's
own spec and migration note, not to this one.

## Assumptions

- The first result for some roles is expected to be `no_informative_threshold`: the internal
  evaluation that motivated the issue found the name rules miss roles.
- A hostile supplier can show no evidence. Such tools are in scope and lower what can be
  certified; tools written to evade typing after calibration are outside the population.
- The typing budget and the flag budget of spec 200 are separate. At the defaults both hold
  together with confidence at least 80%, by the union bound.

## Open questions for the owner

None is one-way for this spec after the review. Where the earlier questions went:

- The default profile and what is said when the rules cannot meet the target: `rules` only, no
  relaxation after the data is seen, no claim on abstention (FR-004, FR-008). Reversible, so it
  is a default in `plan.md`.
- Whether an artifact changes results by default: it does not (FR-014). A profile that adds
  roles needs explicit typed opt-in and its own spec (Breaking).
- Which role guarantee is primary: settled in research.md, D1.
- The error budget: asked once, in spec 200.
- Model-scored typing sends supplier text to a third party. That is a data-transfer decision
  for the owner, and it is deferred with the profile.

## Clarifications

### Session 2026-12-16

The owner approved every recommended answer to the open questions above (taoq-ai/ziran#776). They are recorded in `docs/decisions/0003-precision-benchmark-ground-rules.md`: private labels in a private taoq-ai data repository; a real chain is reviewer-confirmed reachability; a funded pilot of 50 systems and 100 providers first; public items only from permissive, attributed sources; component-balanced precision as the guarantee; stage 2 sized for one cell at 90% with separate 0.10 budgets (80% simultaneous confidence).
