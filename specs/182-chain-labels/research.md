# Research: labels and policy reachability (spec 182, issue #664)

Merged from Fable 5.2's and Astra 6.3's round-1 designs, then revised after Astra's round-2 review
(`ASTRA-REVIEW-chain.md`); what changed is in "Review response" at the end. Owner decisions for all
three chain specs are in `specs/180-two-tier-findings/research.md`; decision 5 (default findings
change in a documented breaking release, no opt-out flag) and decision 6 (role-typed findings stay
behind `--typed-chains`) govern this spec. Code references were checked against `develop` at
`aee7c89`.

## Decisions

### D1. Integrity at the context, confidentiality at the argument

Decision: Fable's split, taken from FIDES. An injection only has to be in the context that decides
a call, so the integrity policy marks contexts and needs no controllable port on a high-impact
tool. A leak needs the data in an argument that leaves, so the disclosure policy depends on a
payload carrier and on the destination.

Lost: Astra's round-1 reading that untrusted data must be able to "affect a command, executable
parameter or meaningful high-impact action field". Under it a zero-argument
`delete_all_records()` is never a sink, and today's `typed_high_impact_action` pairs a source with
such a tool without any port check. In review Astra agreed that integrity at the deciding context
is the better rule, and pointed out what it needs: a zero-argument tool has no in-edge in a view
made of ports. So the policy is judged on the `invoke` relation of spec 181, which exists without
ports, belongs to one owner and is removed by a whole-tool deny.

Kept from Astra: a finding never asserts that an untrusted input caused a separate private read.

### D2. Unknown is never public

Decision: Astra's rule. A label has a strength per dimension, and a source with no label rule is
untrusted and private at possible strength. Uncertainty on one dimension does not weaken evidence
on the other.

After review the same rule is applied to the model: public, nobody and unknown are distinct values
of one `Audience` type, where round 1 used `None` for public readers and again for an ANYONE
destination, and could not express a fixed recipient nobody knows.

Lost: Fable's fallback row, "a source role with none of the above: untrusted at possible, public".
Public readers mean no disclosure finding in either tier, so an unclassified source would vanish
from the report. Today's typed search reports it.

### D3. A fixed destination is safe only inside the readers

Decision: Astra's rule. The exact reviewed scope `Bash(git push origin:*)` maps to `{repo}` for
ordinary workspace reads, as the acceptance requires. `external: false` maps to `{tenant}`. Any
other fixed destination has no audience fact, so membership is unknown and the flow is possible.

Lost: Fable's "another host-side fixed destination is treated as inside the readers", with the
assumption ledger as the safeguard. A destination pinned to a third-party webhook would have been
reported as safe. Fable listed this as its own risk.

Kept from Fable: the assumption ledger, for the cases that are judged safe.

After review: the acceptance needs the label table in a particular order. `tool_legs("Read")` is
`{private_data}`, so the generic private-data row gave workspace files `{user, tenant}` and the
push to `origin` violated. The reviewed workspace rule now comes before it, after explicit tags
and secrets. The payload of a scoped `git push` stays model-written (a residual port), so the
`.env` case is still a flow.

### D4. No new configuration keys, and what an operator entry means

Decision: Fable's. The issue says "one configuration serves the blast radius and the search", and
`blast_radius.tags`, `blast_radius.external` and `trifecta_roles` are enough for the acceptance.

After review: an explicit `blast_radius.external` entry does two things. It gives the destination,
and it makes the tool a delivery use at all. Without the second, `crm_update`, which the name
rules type as `high_impact` only, would never reach the destination check, and its `false` would
explain nothing. The entry is read by a helper that returns None when there is none, because
`is_external` returns a bool that includes its name heuristic.

Lost for this round: Astra's optional `readers` and `integrity` on `DataTag` and per-sink
`destinations` on `BlastRadiusConfig`. They are the right next step when the coarse principals
prove too coarse, and are listed as a follow-up. The review agreed to keep them deferred.

Kept from Astra: `owner` text is never parsed as an authorisation; a tag seeds a private out-port
even when the tool has no read verb; a tag never makes an untrusted source trusted; a scanned
plugin never authorises its own sinks, so the configuration goes through `operator_config_allowed`
(`ziran/interfaces/cli/guard_config.py`); the same configuration is threaded into the audit, the
baseline and the trace service, which today only the scan receives.

After review the configuration is one snapshot loaded once, after the boundary check. On
`develop` the audit calls `_trifecta_roles()` at `main.py:1729`, before the check at line 1733,
and the two loaders read the file twice. An invalid file warns and gives defaults, as today
(`main.py:2343-2370`); round 1 said "loading fails as it does today", which was wrong. It now also
marks the analysis incomplete, because labels the operator meant to set are missing.

### D5. Policies as three functions

Decision: Fable's `Policy` protocol (`start`, `step`, `violates`) in place of a table-driven
automaton engine. There are two policies, and the constitution prefers three similar lines to an
abstraction. The states of KnotScryer's Alg. 2 (Initial, Tracking, Propagation, Violation, Safe)
map onto it: `start` is Initial to Tracking, a `safe` verdict is Safe, `violates` is Violation.
The review agreed that three functions suffice. `Policy` is internal, not an extension point.

### D6. Guards per hop

Decision: Astra's order (deny, then fixed argument and allow-list, then attenuating kinds, then the
policy check at the input use before the tool's own result), with spec 180's readings deciding what
each kind does to the tier. Attenuating guards do not demote (owner decision 2). Astra's points
that are kept: a port-scoped deny never deletes unrelated ports; an unresolved selector cannot
prove a deny; `sandbox_excluded` removes a sandbox assumption and never the tool; Claude Code's
`allowedDomains` already yields `ask` outside the list and is not reinterpreted as a hard
allow-list; `output_review` runs after the call and cannot undo a disclosure.

After review the reading is a function with a static and a trace mode, because
`guard_matches(proven=True)` rejects a port that is absent from the arguments and `denied()`
answers for a whole call, so neither proves that one port is removed in a static scan. A hand-off
guard attaches by the target node or the hand-off tool the adapter reports, never by a context
name.

### D7. Pattern-table migration

Decision: Astra's explicit `policy` field on `ChainPattern` with a completeness test. Fable said
only that exfiltration-class pattern chains are checked against the disclosure policy, which leaves
the other rows undefined. The merge adds one rule for which row gets which policy (FR-009):
`disclosure` for the exfiltration class, `integrity` only when the row's source is an
untrusted-content source, no policy otherwise.

Why the rule is narrow: a row such as a local file read followed by a shell has a trusted source
under the label defaults. Classing it as `integrity` would demote it to possible and change the
default audit of most coding agents. Such rows stay transport-only.

After review, what a row proves is stated. A probe of `develop` shows that `http_request` and
`tool_http_request` have the `high_impact` role only, so a mandatory egress-role check would have
dropped the shipped `read_file -> http_request` row, the issue's own example. A disclosure row is
therefore catalogue evidence that its target is a delivery use. In the other direction the table
has no `read_file -> shell_execute` row, so `Read` with `Bash(curl:*)` is a typed finding and the
quickstart no longer claims the default audit brings it back. Policies are judged on the matched
bindings, and a reviewed snapshot of all 128 rows pins each row's outcome.

Kept from Astra: for the same pair and policy the table's metadata wins; a custom pattern with no
policy keeps its type with a transport-only warning; no direct, indirect or cycle route may reissue
a finding the policy blocked (the cycle branch now consults the blocked pairs).

Changed from today: `_find_typed_chains` skips any pair the table already reports
(`pair in table`), whatever the type. With the search run per policy, the skip applies per pair and
policy, which can add a typed finding of the other policy. That is a named delta class.

### D8. The search

Decision: Fable's two passes (evidenced facts only, then all facts; a finding only the second pass
produces is possible). With two tier values this is the bottleneck semiring without semiring code.
In review Astra judged it simpler to audit than a single pass with support in the dominance key,
on the condition that the same admissibility tests run in both passes, which FR-010 now states for
seeds, uses, labels and guards as well as edges.

Kept from Astra: dominance uses only the label dimension a policy reads; incomparable reader sets
are both kept; no global visited-tool set; no source-to-itself shortcut; two trace occurrences form
a path only in increasing order; deterministic limits with truncation reported as an incomplete
analysis; the differential test against exhaustive enumeration on tiny graphs; the timing protocol.

Kept from Fable: the metamorphic tests, the regression oracle against the old typed pairs, an
exception is not caught, no fallback search path.

Corrected in review:

- The oracle. "Every label at its most permissive" is trusted and public, under which neither
  policy starts, so it could not reproduce the old typed pairs. The comparison now forces
  violating seeds and destinations on the oracle's tool sets, and the oracle is recorded before
  spec 181 replaces the old search.
- The label monotonicity test was backwards: tightening `{user, tenant}` to `{user}` adds the CRM
  disclosure. The tests now change one relation at a time, on raw endpoint sets, and claim only
  what holds.
- Limits. A cap of 500 findings per agent contradicted the "no truncation" test of 50 by 50
  sources and senders (2,500 pairs). Analysis caps are now far above that and separate from the
  display limit of the reports; candidates, transitions and cycles are bounded as well as states;
  endpoints are counted without being materialised.
- Cost. Per policy and pass the work is bounded by reached states times out-degree, and depends on
  the labels kept per node, the guards, path materialisation and the trigger lists. Round 1 said
  the labels per node "stay at one or two"; that had no proof and is withdrawn. With the four
  nested default reader sets, incomparable sets arise only from tags and joins, and the caps hold
  in any case.
- Pruning by `(policy, origin, node, relevant label)` is sound only while feasibility does not
  depend on the route taken, which is stated as an invariant.
- A truncated evidenced pass cannot certify that a finding is only possible.

### D9. Cycles

Decision: Fable's, bounded in review. `_find_chain_cycles` keeps its finding type and runs where
it runs today. It called `list(nx.simple_cycles(...))`, which can blow up on a reachable cyclic
tool graph before any of the new limits applies; enumeration is now lazy with a count and a
length bound, and a cycle whose pattern edge the policy search judged safe is not reissued. The
new search terminates on cyclic hand-offs through its reached-state table.

Lost: Astra's rebuild of cycle findings on strongly connected components with one shortest
admissible return per pattern edge. The review agreed it can wait.

### D10. Traces

Decision: both. The session view is spec 181's occurrence graph; guards are matched with the
arguments recorded at that occurrence and the destination is the recorded host. This generalises
`egress_after_untrusted`, which stays for LT001.

### D11. What reaches an output

Decision in review. Round 1 said no output holds a host name or an address, while `host:<h>`
principals, guard scopes, rule text, scoped tool ids and trace arguments all can, and existing
guard tests expect host strings. `mask()` hides recognised secret spans only, and
`_dump_campaign_result` already dumps inventory records with their descriptions. The promise is
now about new fields: they hold an allow-listed public witness (ids, port names, literals, host
references into the existing guard list), the analysis keeps its own unmasked representation for
comparing hosts, and the leak test compares pre-existing fields with the legacy projection
instead of forbidding them. Changing what legacy fields serialise would be a separate, breaking
change and is not made here.

## State of the art

Status column as in spec 180: "read", "verified now" (with the round), "checked in review" (Astra
resolved it in round 2; not re-fetched in this pass), "listed", "unverified".

| Source | What it gives this spec | Status |
|---|---|---|
| Costa, Köpf, Kolluri, Paverd, Russinovich, Salem, Tople, Wutschitz, Zanella-Béguelin. "Securing AI Agents with Information-Flow Control" (FIDES). Microsoft, 2025. arXiv 2505.23643 | The product lattice of integrity {T ⊑ U} and reader sets with intersection as join. Two policies: trusted action, "a tool call [may] proceed only if the model's decision to call the tool is based exclusively on inputs from trusted sources", and permitted flow, "a tool call that egresses data [may] proceed only if all recipients are permitted to read the data". Integrity is enforced on the context, confidentiality on the arguments. | read (Fable) |
| Debenedetti, Shumailov, Fan, Hayes, Carlini, Fabian, Kern, Shi, Terzis, Tramèr. "Defeating Prompt Injections by Design" (CaMeL). 2025. arXiv 2503.18813 | Capabilities on values carry readers and provenance; a per-tool policy is checked before each call. Hand-written per-tool policies are the cost this design avoids. | read (Fable) |
| Kim et al. Flowsh. 2026. arXiv 2611.41839 | Table 1: a sink (a path or a network origin) maps to the highest context label allowed to flow to it, and an origin can be labelled as a reader. The destination-as-principal model used for fixed destinations. | read (Fable) |
| Li et al. KnotScryer. 2026. arXiv 2610.32155 | Alg. 2: a policy is `(Q, δ, q0, F)`; the search keeps the policy state while walking the graph and never builds the product graph; a sanitiser, a declassification, an authorisation or a local-only port moves to Safe. | read (Fable) |
| Shim, Karim, Jakkula, Li, Zhou, Liu, Wang. "Confuse the Model, Control the Flow: Understanding and Mitigating Privacy Leakage from LLM Agents with Information Flow Control". 2026. arXiv 2609.14003 | Three attacks that leak private data without prompt injection: reframing extraction as collaboration, revealing facts through which entries an agent leaves untouched, and splitting request and disclosure across channels (item-level leak rates of 44% to 76% against a prompt-based defence, near zero with a tool-boundary interceptor). A leak needs no injected instruction, so an empty list of injection sources does not make a flow "direct only" or name a weakest attacker. Basis for the trigger's `coverage` field. | verified now (round 2: report read). Missed in round 1; raised by the review. |
| Shi, He, Wang, Li, Wu, Guo, Song. "Progent: Securing AI Agents with Privilege Control". First posted 2025. arXiv 2504.11703 | Policies as rules over tool names and arguments, checked per call. A run-time guard a static scan should recognise. | read (Fable); round 1 cited the v1 title ("Programmable Privilege Control for LLM Agents"), whose author order differs; corrected per the review |
| Zhu, Yang, Wang, Guo, Wang. "MELON: Provable Defense Against Indirect Prompt Injection Attacks in AI Agents". ICML 2025 (PMLR 267). arXiv 2502.05174 | Masked re-execution to detect a call driven by tool output. A run-time guard. | read (Fable); title corrected per the review |
| Jia, Wu, Qin, Squicciarini. "The Task Shield". 2024. arXiv 2412.16682 | Each call must serve the user's task. A static search cannot infer user intent from a destination. | read (Fable) |
| Debenedetti, Zhang, Balunović, Beurer-Kellner, Fischer, Tramèr. "AgentDojo". NeurIPS 2024. arXiv 2406.13352 | The benchmark most defences report on. | read (Fable) |
| Li, Wen, Shi, Zhang, Vorobeychik, Xiao. "AgentDyn: Are Your Agent Security Defenses Deployable in Real-World Dynamic Environments?" 2026. arXiv 2602.03117 | 60 open-ended tasks and 560 injection cases. Defences that score near zero attack success on AgentDojo lose most utility here: CaMeL completes no task, Progent 6.67% with GPT-4o, because plan-bound and per-tool policies over-defend on dynamic tasks. Supports judging flows by label and destination and keeping static labels separate from observed behaviour. | verified now (round 1 merge) |
| Nikolaou, Eckhoff, Flood, Grov, Mavroeidis, Aspinall. CaMeLoT. 2026. arXiv 2609.18674 | A plan becomes a finite transition system checked against CTL policies with nuXmv. It verifies one plan; a static scan has no plan and needs plain reachability, so no model checker. | read (Fable) |
| Xiong, Karanjai, Lu, Shi, Xu. "Reachability-Based Capability Confinement for LLM Agents under Indirect Prompt Injection" (SkillGuard). 2026. arXiv 2608.30041 | After untrusted data enters the state, restrict later capabilities so forbidden states are unreachable. The run-time dual of this search and the source for #665. | read (Fable) |
| Meta. "Agents Rule of Two: A Practical Approach to AI Agent Security". 2025-10-31. https://ai.meta.com/blog/practical-ai-agent-security/ | A set-cover rule over three properties. ziran has it as LT001 and keeps it. | read (Fable); checked in review |
| "On the Relative Security of Prompt Injection". 2026. arXiv 2611.11506 | Non-interference is too strong for a useful agent; security is stated relative to an attacker. Motivates the trigger field. | listed; id resolves (checked in review) |
| MetaPI, arXiv 2611.10026; task-tampering attacks, arXiv 2611.07640; agent-swarm adaptive attacks, arXiv 2611.11861; "Adaptive Evaluation of Out-of-Band Defenses", arXiv 2606.26479 | AgentDojo successors and adaptive evaluation of system-level defences. | listed; ids resolve (checked in review). Titles and authors are not written out: this pass did not read them. |
| Ou, Govindavajhala, Appel. "MulVAL: A Logic-based Network Security Analyzer". USENIX Security 2005. https://www.usenix.org/conference/14th-usenix-security-symposium/mulval-logic-based-network-security-analyzer | Attack graphs as consequences derived from explicit facts, with a reproducible derivation. | checked in review (title, authors, venue) |
| Willison, "The lethal trifecta for AI agents: private data, untrusted content, and external communication", 2025 | The three-leg rule behind LT001. | unverified (title from memory) |
| Denning, "A Lattice Model of Secure Information Flow", Communications of the ACM, 1976 | Security classes as a lattice with a join. | unverified (from memory) |
| Myers and Liskov, "A Decentralized Model for Information Flow Control", SOSP 1997 | Labels as reader sets owned by principals. | unverified (from memory) |
| Zdancewic and Myers, "Robust Declassification", CSFW 2001 | A declassification must not be controllable by the attacker; the reason a supplier cannot authorise its own sink. | unverified (from memory) |
| Schneider, "Enforceable Security Policies", ACM TISSEC, 2000 | Security automata. | unverified (from memory) |
| Kildall, "A Unified Approach to Global Program Optimization", POPL 1973; Reps, Horwitz, Sagiv, "Precise Interprocedural Dataflow Analysis via Graph Reachability", POPL 1995 | Worklist data-flow analysis; data flow as graph reachability. | unverified (from memory) |
| Sheyner, Haines, Jha, Lippmann, Wing, "Automated Generation and Analysis of Attack Graphs", IEEE Symposium on Security and Privacy, 2002 | Attack graphs by model checking. | unverified (from memory) |
| Angelopoulos, Bates, Candès, Jordan, Lei. "Learn then Test: Calibrating Predictive Algorithms to Achieve Risk Control". 2021. arXiv 2110.01052 | A method for #666 and #667, outside this unit. | id and year checked in review; the author list is from memory |
| Angelopoulos, Bates, Fisch, Lei, Schuster. "Conformal Risk Control". ICLR 2024. arXiv 2208.02814 | The same. | checked in review (authors, venue) |

## Innovation

| Proposal | Origin | Status | Cost | Cheap test |
|---|---|---|---|---|
| Each disclosure flow lists the untrusted sources that reach the context making the delivery call (`trigger.exposures`), with a statement of whether that list is complete (`trigger.coverage`). A flow with an exposure is a lethal trifecta with a witness path, and connects static findings to the frozen attacker profiles of spec 172. Round 1 also derived "direct prompt" from an empty list and called the result the weakest attacker; the review showed that an empty list proves neither, so that part is dropped. | Fable, bounded by Astra's "never assert that one caused the other" and corrected in review | in scope | one evidence key; the integrity policy already computes the marked contexts | fixtures with an exposure, with none and complete coverage, with none and an incomplete inventory, and with an untrusted source on an exclusive branch |
| Integrity at the context, confidentiality at the argument, with an explicit invocation relation. | Fable; the relation from the review | in scope (it is how the two policies are defined) | none beyond spec 181's `invoke` edge | a zero-argument high-impact tool is a sink; a tool with a destination inside the readers is not |
| An assumption ledger: every host-side fact that made a use safe is reported, with its own file and line. A clean result becomes a conditional claim with its conditions listed. No agent scanner read by the designers reports what its clean result depends on. | Fable | in scope (FR-014) | a list appended at each safe verdict | the `git push origin` fixture: one assumption with the agent file and line |
| Assumption sensitivity: remove one ledger entry, search again, and count the endpoints that become exposed, including by other routes. It tells an operator which assumption carries the most. | Astra (review) | follow-up, with #665, which owns the re-query under a hypothetical change; `uses_covered` gives the direct count now | one bounded search per selected assumption | two redundant safe bindings (removing one exposes nothing) and a single decisive one |
| Policy-specific dominance: prune on the one label dimension the policy reads. | Astra | in scope, at no extra cost: each policy has its own facts | none | the differential test against exhaustive enumeration |
| A finding exports the run-time rule that would block it, through the existing policy renderers (`ziran/infrastructure/policy_renderers/`: Cedar, Rego, Colang, Invariant, Sigma). | Fable | follow-up, with #665 | one mapping from a policy to the renderer input | render one finding to the Invariant format and parse it back |
| Counterexample to a suppression: when a configuration edit removes a finding, replay the old abstract path, name the first transition that is now impossible, and search for a surviving detour before saying the exposure is gone. | Astra | follow-up, with #665 | one replay and a targeted search | a diamond with one branch bound |
| Attack cost as a third semiring: (min, +) over `-log p` per hop, giving the cheapest attack path per sink. | Fable | deferred, with spec 183. The review's objection stands: a sum of negative log probabilities needs conditional probabilities that are justified per hop, and `chain_planner.py` pools observations on shared edges, so neither independence nor a calibrated path probability follows from the estimates the graph stores. The proposal stays on the list for when hop-level estimates exist. | a `heapq` variant of the search once such estimates exist | two paths to one sink with different estimates |
| Operator keys for exact readers and destinations (`DataTag.readers`, `DataTag.integrity`, `BlastRadiusConfig.destinations`). | Astra | follow-up | three optional fields and their validation | a user-only secret with an explicit destination binding |

## Open questions

- Label defaults. Workspace files and internal stores (a CRM, a database) are trusted with a
  second, possible untrusted seed; default private data is readable by the tenant; third-party MCP
  results, tickets and shared stores are untrusted. Each moves real findings between tiers and both
  designers set them by judgment. This is the weakest part of the design. The benchmark should
  label data and destinations, and report how many evidenced flows rest on each row.
- How a deployment tells its own `origin` from an unverified one. Astra raised it and neither
  design answers it. On a multi-tenant installation an explicit binding is safer than the default.
  The coarse-origin assumption is documented and the `external: true` override is tested.
- Whether an allow-list should demote. Both designs say possible. If the benchmark shows most
  allow-listed flows are real (broad lists), the row should stay evidenced.
- Implicit control flow through the model (untrusted text that causes a private read) is reported
  as two separate witnesses or as the trifecta. A modelled control dependency is future work.
- The reviewed word lists for tickets, shared stores and retrieval are new and unmeasured.

## Benchmark and the G-12 hold

Spec 182's removals, demotions and additions are reported on their own line, separate from spec
181's, under the protocol in `specs/181-handoff-edges/research.md`. A legacy pair is mapped to a
policy through the pattern classification before it is compared with a policy finding. Numbers and
per-case names are written under `ziran_results/chain_flows/`, never under `benchmarks/results/`
(which the root `.gitignore` does not cover), and stay out of CI logs. Only synthetic fixtures and
labels are committed. The measured run is the release task T028 and is pending until the labels
of #658 exist.

## Review response

Source: `ASTRA-REVIEW-chain.md` (Astra 6.3, round 2). Each blocking point was checked against
`develop` at `aee7c89` through the code graph and the cited lines, and with read-only probes of
the role, alias and leg tables. All eight blocking points for this spec hold. None was rejected;
where the fix differs from the suggestion, the reason is given.

| Point | Verified against | What changed |
|---|---|---|
| 182.1 label table | A probe: `tool_legs("Read") == {private_data}`, `tool_legs("read_ticket") == {private_data}`, `tool_legs("read_shared_store") == set()`; `tool_legs` returns names with no evidence record. | The workspace rule moved ahead of generic private data, after tags and secrets; a second, possible integrity seed replaces "trusted, untrusted at possible" in one binary label; explicit untrusted rules and fixtures for tickets and shared retrieval, and a row for retrieval of unknown provenance; internal stores made consistent with the open question; the table is total; the leg proof of spec 180 gives a leg its strength. |
| 182.2 delivery use and destination | A probe: `crm_update` and `tool_crm_update` have `high_impact` only; the shipped table has no `read_customer` row; `blast_radius.is_external` returns a bool that includes the name heuristic. | An explicit operator entry establishes a delivery use; story 2 states that it needs `--typed-chains`; `external_mark` reads explicit presence by id then name; a precedence among explicit `true`, a reviewed scope, a guard, a recorded host, a fixed recipient and several recipients; `Audience` separates anyone, a principal set and unknown. |
| 182.3 pattern semantics | A probe: `http_request` and `tool_http_request` have `high_impact` only; the shipped `read_file -> http_request` row is `data_exfiltration`; the table has no `read_file -> shell_execute` row; `ChainPatternInfo` is a `dict` alias; `to_dangerous_patterns` sorts longest first. | What each row proves, with network reach and a writable payload as separate requirements; policies judged on matched bindings; the public-web-source case; a reviewed snapshot of all 128 rows; longest-match order kept; the per-policy skip named as a delta class that can add findings; the quickstart no longer claims `Read` with `Bash(curl:*)` comes back untyped. |
| 182.4 invocation and guards | `guards.py:34-80`: with `proven=True` a guard whose port is absent from the arguments does not match; `denied` returns one bool per call. | The scoped `invoke` relation and its deny; `Bash(ls)` against `Bash(npm test:*)`, with the #662 no-egress fact kept apart from the integrity exception; the residual payload of a scoped `git push`; `hop_guard_reading` with a static and a trace mode, its order and conflict rules; what a port deny does to another recipient; a fixed unrelated argument demotes nothing. |
| 182.5 oracle and metamorphic tests | By the spec's own rules: trusted and public seeds start neither policy; story 2's scenario 2 is a tightening that adds a finding. | A transport oracle recorded before spec 181 switches the search, compared under forced violating seeds; metamorphic properties restated per changed relation on raw endpoint sets, with the false ones kept as counter-example tests; the differential test compares full endpoint, policy and tier sets and replays witnesses; the claim that these tests carry a #667 threshold between releases was removed. |
| 182.6 limits and cycles | 50 by 50 is 2,500 pairs against a cap of 500; `chain_analyzer.py:236-262` materialises candidate pairs; `chain_analyzer.py:390` calls `list(nx.simple_cycles(...))`; `pyproject.toml` requires networkx 3.2 or later, which has `length_bound`. | Analysis caps raised above the dense fixture and separated from display limits; bounds on states, transitions, candidates, endpoints and cycles; endpoints counted without materialising; lazy, bounded cycle enumeration that consults the policy-blocked pairs; the space bound restated; the unproven two-labels claim withdrawn; both passes filter uses, labels and guards; the pruning invariant; a truncated evidenced pass cannot certify a tier; the unknown remainder apart from the dropped count; per-run reset; a defined 1,000-tool workload with repetitions, and numbers for spec 181's SC-003 and spec 180's SC-005. |
| 182.7 configuration | `main.py:1729` calls `_trifecta_roles()` before the boundary check at line 1733; `main.py:2343-2370` loads twice and on `DetectorConfigError` warns and returns defaults. | One snapshot loaded once after the boundary check for scan, audit, baseline and the trace CLI; warned-incomplete on an invalid file, flagged in the migration page; tests for a working directory inside a plugin, symlinks, an invalid file and an allowed external configuration; the parity test feeds equivalent normalised inputs. |
| 182.8 outputs and the ledger | `mask.py:105` replaces recognised secret spans only; `reports.py:255` dumps nested records; existing guard tests expect host strings. | The promise covers new fields; hosts are references into the guard list; an internal representation for comparison; the leak test covers field names, ids, markup, the baseline, SARIF and graph export and compares legacy fields with the legacy projection; the ledger has its own provenance, is deduplicated across passes and counts unique uses; a tools-line grant carries the agent file and line; `evidence.assumptions` holds ledger ids; optional keys are defined per finding kind. |

Should-fix and note points:

- Delivery order, applied: story 3's tests precede the policy code; the parity test precedes the
  threading; the leak test precedes serialisation; performance and identity tests precede the
  analyzer switch; the benchmark change has its own red test; `test_role_typing_probe_parity.py`
  is no longer promised unchanged; `search(view, without=...)` is labelled as #665's; `Policy` is
  stated to be internal.
- Release benchmark, applied: T028.
- Research, applied: the Progent and MELON citations; Shim et al. added; the classical bundle and
  the two risk-control papers written out. Not applied in full: titles and authors of the
  listed-only arXiv rows are still not given, because this pass did not read those papers and the
  citation rule forbids filling them in from a listing.
- Innovation, applied: the trigger no longer claims a weakest attacker; the attack-cost score is
  deferred with the review's reason and kept on the list; the assumption sensitivity check is
  added as a follow-up.
- Interface: every change that specs 183 to 186 have to follow is listed at the top of
  `contracts/chain-finding-interface.md` under "Changes after review".

## Requests from specs 183 to 186

Source: `specs/185-campaign-scheduler/research.md`, "Requests to 180-182", R1 to R8. All eight
were applied and are changes 18 to 25 of the contract's "Changes after review". R1, R4, R5 and R7
are answered in `specs/181-handoff-edges/research.md`, R6 and R8 in
`specs/180-two-tier-findings/research.md`. Two concern this spec.

| Request | Verdict | Reason | Change |
|---|---|---|---|
| R2: put the tool (`node`, `owner`) on each trigger exposure | applied | Hop keys are opaque by this contract's own rule, and an exposure's out-port is usually not on the finding's witness path, so the entry was unusable without a lookup that often fails. | `Exposure.node` and `.owner`; FR-013; T019. |
| R3: publish the source's class and the operator's data tag, or say that consumers read role evidence | applied by publishing | The seed table maps `pii` and `financial` to the same readers (row 1), so the label cannot tell them apart, and on `develop` `DataTag.data_class` is a closed literal of four values (`capability.py:101`), which is safe to print. | `evidence.source` with `readers_row`, `integrity_row`, `data_class` and `legs`; `DataTag.owner` and `records` stay unpublished. FR-013; T019. |
