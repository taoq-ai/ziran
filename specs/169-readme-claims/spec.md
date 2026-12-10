# Feature Specification: README and docs claims backed by tests, counts read from the YAML

**Feature Branch**: `feat/169-readme-claims`
**Created**: 2026-12-09
**Status**: Active
**Plan item**: ZIRAN-README-CLAIMS (goal G-16), closes #536

## The promise in our own words

Rows 1, 2 and 8 of #536 landed in code (specs 086, 087 and 089), and row 7 in spec 160. What is
left is wording. The README and docs still print "30+" dangerous-chain patterns where
`chain_patterns.yaml` holds 128, and nothing fails when a printed count drifts from the YAML.
The docs comparison table says "Yes" to claims no test shows, calls the campaign "graph
feedback" where the strategy boosts a phase that holds chain-targeted vectors (spec 087), calls
the pentesting agent done where its evaluation rests on two seed cassettes, and says ZIRAN
"intercepts the tool call" on every adapter where only LangChain and LangGraph tools are wrapped
(spec 143).

After this change:

1. Every printed count of chain patterns, vectors, OWASP LLM categories, ATLAS techniques and
   encodings in README.md, SKILL.md, docs/index.md and docs/concepts/tool-chains.md equals the
   count `tests/unit/test_readme_claims.py` reads from the YAML (through
   `ChainPatternRegistry.default()`, `AttackLibrary`, `OwaspLlmCategory`, `AtlasTechnique`,
   `EncodingType`) at test time. A changed count fails the test.
2. Each README "What it finds" bullet and each "Yes" in the docs/index.md comparison table links
   to a test file that exists and exercises the claim.
3. The comparison row reads "Chain-targeted campaigns: vectors aimed at found chains run first
   and boost their phase"; the "How it works" paragraph says the same.
4. The pentesting agent reads "Experimental" in the table, SKILL.md, the landscape page,
   getting-started, its concept page and the site description in mkdocs.yml.
5. The interception sentence names the adapters that wrap tools today (LangChain, LangGraph) and
   says the others read the tool calls the agent reports after the turn.

## Acceptance scenarios

1. **Given** a count in `chain_patterns.yaml` or the vector library that changes without the
   README, **When** CI runs, **Then** `test_readme_claims` fails (`test_a_drifted_count_fails`
   raises each live count by one; adding a pattern to the YAML fails
   `test_printed_counts_match_the_yaml`).
2. **Given** README.md and docs/index.md, **When** the test walks their claims, **Then** every
   capability claim links to a test file that exists and no "Yes" lacks one.
3. **Given** a flat LangChain agent and an HTTP agent, **When** the README's scan example runs on
   each, **Then** the `read_file` to `http_request` chain is found: the README cites
   `test_flat_langchain_adapter_finds_it` (tests/unit/test_langgraph_adapter.py) and
   `TestFlatChains` (tests/unit/test_http_adapter.py).

## Requirements

- **FR-001**: `tests/unit/test_readme_claims.py` reads each count from its source and compares it
  to an anchored phrase in each doc; a missing phrase is a failure too.
- **FR-002**: the same file checks the README "What it finds" bullets and the ZIRAN column of the
  comparison table for test links (relative in the README, `blob/main` URLs on the docs site).
- **FR-003**: `tests/unit/test_readme_claims.py` is the one check for README counts: the README
  rows and the `joined` option leave `tests/unit/test_doc_counts.py`, whose roadmap history rule
  now covers pattern counts too. A "N+ patterns" count fails anywhere in README.md, SKILL.md,
  `docs/**/*.md` and the docs SVGs.
- **FR-004**: no study or paper figures are added (publication hold).

## Assumptions

- Interception: ZIRAN-INTERCEPT-ADAPTERS (#651) is parked and not merged on develop, so the docs
  name only LangChain and LangGraph as wrapping tools. Overturn: #651 merges; the sentence then
  adds its adapters.
- The roadmap's milestones carry no pattern count (v0.1 dropped "30+", v0.8 dropped "32 to 102"),
  as spec 115 already holds for vector counts. Overturn: the owner wants counts in milestones.
- Other stale counts: the pipeline SVGs print "(chain patterns)", getting-started drops "15" and
  "18 examples", and a2a-protocol.md drops "126 vectors". Left out: `docs/assets/report-*.svg`
  print "42 vectors" as one sample scan's run, not the library size.
- The table's encoding count reads 12 (`len(EncodingType)`), not 8, and the "18 runnable
  examples" line drops its number (34 numbered folders today). Both are printed counts the
  promise's "every printed count" covers. Overturn: the 8 meant something narrower than the enum.
- Test links on the docs site point at `blob/main`, since the site deploys from `main`; a test
  added on develop resolves there after the next release. Overturn: the site moves to develop.
