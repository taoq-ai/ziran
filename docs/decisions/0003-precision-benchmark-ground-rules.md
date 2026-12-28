# 0003: Ground rules for the precision benchmark and its calibration

## Context

Specs 198 (static-audit benchmark, #658), 199 (calibrated role typing, #666)
and 200 (Learn-then-Test flag threshold, #667) rest on a labelled set of agent
configurations. Six choices about that set cannot be changed once labels are
collected or disclosed: where private labels live, what a label means, how
much labelling is funded, which public items may be redistributed, which
precision the guarantee states, and the confidence the collection is sized
for.

A seventh came up at the architecture gate. A confirmation is carried over to
a later release only while the label-free outputs on the test split are
unchanged; a release that changes them needs test components no earlier look
has read. Those come from the reserve, every one labelled by two blind
humans, so the reserve size is a funding decision.

A fitted role threshold can take only a few values. With the other artifact
fields public, comparing guesses to the unsalted digest could disclose the
threshold during the G-12 publication hold.

## Decision

1. Private label splits (`cal_roles`, `cal_flags`, `test`, `reserve`) live in
   a private taoq-ai data repository. The `dev` and `challenge` splits and
   the manifest digests are public in ziran.
2. A real chain is reviewer-confirmed reachability: a source can reach a sink
   through the agent's tools as configured. Policy and control facts are
   recorded separately from the chain label.
3. Labelling starts with a funded pilot of 50 agent systems and 100
   providers. Outside `dev`, two blind human labellers label every item;
   model assistance is allowed on `dev` only. Stage 1 and stage 2 are sized
   from the pilot's agreement and cost per item.
4. Public `dev` and `challenge` items come only from permissive, attributed
   sources, each with a per-item rights record. The rights of the underlying
   content are checked separately, and nothing with unclear rights is
   published. MCP-Eco states no dataset licence, so it is not assumed to be
   CC BY 4.0.
5. The flag guarantee states component-balanced precision: each linked
   component weighs the same. Pooled chain precision is reported as a
   description, never as the guarantee.
6. Stage 2 is sized for one cell (evidenced chains, static definitions,
   default mode) at a 90% precision target, with separate 0.10 error budgets
   for role typing and for flags, giving 80% simultaneous confidence. That
   needs about 170 components each in `cal_flags` and `test`.
7. The stage 2 reserve is one test split: about 170 flag components, and a
   role reserve of one test role panel (150 provider-only components). Both
   are re-sized after the pilot.
8. G-12 covers the fitted threshold. Include a fresh, cryptographically random
   32-byte nonce in every private calibration artifact before hashing it. Keep
   the nonce private and publish only the digest of the complete file.

## Consequences

- No calibration, test or reserve label is ever committed to ziran. CI reads
  them from the private repository and publishes status and digests only,
  which also keeps the G-12 publication hold.
- A precision claim names the component-balanced estimand and the 80%
  simultaneous confidence. A move to 90% simultaneous confidence needs 0.05
  budgets and larger starting counts, so it has to be decided before stage 2
  collection starts.
- A demonstrated exploit is not part of the label. Whether a chain is
  exploitable stays a separate, dynamic measure (specs 186 and 197).
- The reserve funds one further flag look and one further role test report
  per data version. From the second release that changes the rows on the
  test components, the flag cell reads `untested`: flags are shown and no
  precision claim is made. From the second release that changes the roles of
  the test panel, the role test report reads `untested`; the typing
  calibration is refitted each release and does not depend on it. Both last
  until a new data version is collected. The reserve is about a third of the
  private labelling of stage 2.
- Identical fits now produce different artifact digests. Verify a release with
  the exact issued file. A fresh nonce does not authorize another test or
  reserve look. Keep the nonce out of reports, locks and logs.
- Rollback: before collection, each rule can be changed by amending this
  record. After collection, changing rule 2, 5 or 6 means relabelling or
  recollecting, and labels already disclosed under rule 1 or 4 cannot be
  withdrawn.

## Owner's answer

Asked on 2026-12-16 as six one-way questions on taoq-ai/ziran#776. The owner
answered "Approve (Recommended)" to each recommendation above.

Rule 7 was asked on 2026-12-16 on taoq-ai/ziran#776. The owner answered
"Approve (Recommended)" for a reserve of one test split.

Rule 8 was asked on 2026-12-16 on taoq-ai/ziran#784. Does G-12 cover a
threshold recoverable from the unsalted digest? The owner answered
"Approve (Recommended)" to adding a private random nonce to each issuance.
