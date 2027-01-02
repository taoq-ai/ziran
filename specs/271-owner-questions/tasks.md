# Tasks

Estimates count changed lines, tests and fixtures included. A pull request that passes 400 stops and
proposes a split.

## This pull request: the decision (ZIRAN-ASK-ADR)

- [x] T001 Compare three homes for the answers and three rules in ADR 0011, and take one of each.
- [x] T002 Write the contract `contracts/answers.schema.json` and a test that checks it.
- [x] T003 Split the build into the three pull requests below.

## ZIRAN-ASK-ANSWERS: ask, and read the answers

Estimate: about 390 lines (190 source, 160 tests, 40 docs). Over 400, the loader goes first on its own.
Verdicts do not change in this pull request.

Files: `ziran/domain/entities/answers.py` (new), `ziran/infrastructure/config/answers.py` (new),
`ziran/application/knowledge_graph/chain_evidence.py`, `ziran/application/static_analysis/python_agent_audit.py`,
`ziran/application/cicd/sarif.py`, `ziran/interfaces/cli/main.py`, `tests/unit/test_audit_answers.py` (new),
`docs/guides/static-analysis.md`, `docs/reference/cli.md`.

- [x] T101 Write the failing loader tests: a valid file, each refused value with its line and the allowed
  values, a place named twice, a tag, no file. Validate each file against the contract.
- [x] T102 Write the failing question tests: a fixture team with a possible read-to-send chain lists each fact
  once with place, fact and allowed answers; a chain already critical from tool names asks its source and
  send questions, and T201 removes it with the line that question prints; more than 8 questions are
  ordered; a name over 500 characters prints as the spec's rule says and loads back. The question about
  the answer of a run (FR-010) moved to T201, with the reader of the calls that run a team.
- [x] T103 Add the model and the loader, and `--answers` (FR-001 to FR-003).
- [x] T104 Build the questions and the unused answers in JSON, SARIF and the terminal, also for a team with
  no finding (FR-004, FR-005).
- [x] T105 Run the audit suite at the head: no expected finding or tier changes. Update the docs.

## ZIRAN-ASK-DECIDE: decide from the answers

Estimate: about 325 lines (135 source, 150 tests, 40 fixtures). After ZIRAN-ASK-ANSWERS.

Files: `ziran/application/knowledge_graph/chain_evidence.py`, `ziran/application/knowledge_graph/trifecta.py`,
`ziran/application/static_analysis/python_agent_audit.py`, `ziran/application/static_analysis/analyzer.py`,
`ziran/application/cicd/sarif.py`, `ziran/interfaces/cli/main.py`, `tests/unit/test_audit_answers_decide.py` (new),
`tests/fixtures/audit_agents/` (one twin pair, new).

- [x] T201 Write the failing tests: the twin pair, one critical and one not; a finding critical from tool
  names alone, removed by `private: false` with that answer as its reason; SARIF level `error` with the
  deciding answers.
- [x] T202 Apply the answers to the places of each finding with the rule of FR-006 and FR-007.
- [x] T203 Put the deciding answers in `evidence.answers` and the SARIF properties, and list removed rows in
  the CLI's JSON and terminal output (FR-007, FR-009).
- [x] T204 Run the audit suite without answers: every expected finding and tier equals develop's (FR-008).

In a pull request of its own, since the four tasks above take about 400 lines:

- [ ] T205 A private tool asks about the answer of its run, and that answer read by outsiders gives `CC001`
  (FR-010): read `Runner.run`, `invoke` and `kickoff`, with the failing tests first.

## ZIRAN-ASK-CODE-PLACES: places of plain code

Estimate: about 390 lines (200 source, 110 tests, 80 fixtures). After ZIRAN-ASK-DECIDE. Over 400, sends go in
a pull request of their own.

Files: `ziran/application/static_analysis/python_places.py` (new),
`ziran/application/static_analysis/python_agent_audit.py`, `tests/unit/test_audit_code_places.py` (new),
`tests/fixtures/audit_agents/` (three fixtures, one per framework, new).

- [ ] T301 Write the failing tests: per framework, plain code fetches a record with `requests`, `httpx` or
  `sqlite3` into a prompt and the call is a place with its method and address or table; a post of the
  output with `smtplib` or `requests.post` is a send; with answers each team is critical; a team that
  calls no outside service has no code place.
- [ ] T302 Read the calls and name them as in the spec's place names, with `*` and `[field]` (FR-011).
- [ ] T303 Join the code places to the questions and the rule.
- [ ] T304 Run the audit suite: findings change only by added places and questions, each listed in the pull
  request body.
