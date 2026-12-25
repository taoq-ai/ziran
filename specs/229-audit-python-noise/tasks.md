# Tasks

## Part 1: SA003 reads names

- [x] Find every caller of the analyzer and what a baseline holds.
- [x] Write the fixtures and mark the lines that must stay findings.
- [x] Test each acceptance line, and see it fail on `develop`.
- [x] Take away what the tree shows to be harmless, and search the rest.
- [x] Fall back to the text for a file that is not parsed, and measure hostile files.
- [x] Report test code as `low`.
- [x] Run the lines of the reviews on `develop` and on the branch.
- [x] Reverse each guard once and see a test fail.
- [x] Update the guide and the changelog.
- [x] Run the tests and the repository checks.

## Part 2: combinations per agent

- [x] Find the agents of the three SDKs in the tree, with their names and tools.
- [x] Tell from the body of a tool what it reads and sends.
- [x] Report the combinations with the existing chain analysis and the agent's name.
- [x] Say so when an agent was not read in full or an analysis was cut short.
- [x] Decide what a dangerous function that no agent reaches is reported as.
- [x] Write three agents for each SDK, honest ones among them, and one table of shapes.
- [x] Test the acceptance line, and see it fail on `develop`.
- [x] Measure hostile files, and run the reader over the source of the SDKs.
- [x] Reverse each guard once and see a test fail.
- [x] Update the guide, the command reference and the changelog.
- [x] Bound each name and text where it enters the reader, and name what a limit cut.
- [x] Build the three rules of the spec, each in one place, and take the single checks out.
- [x] Rewrite the shapes by machine, and test a long name in each place against a short one.
- [x] List what stays silent by choice in the spec and in the guide.
- [x] Compare the rows of `SA001` to `SA010` with `develop`.
- [x] Turn the last branch of the follower around: what no table calls harmless is a gap.
- [x] Never add up the lists of a ternary, of several returns or of a dict with roles.
- [x] Limit the time for one file.
- [x] Say in the text output that a clean result is best effort.
- [x] Read clients made later, untyped containers, methods that become tools, and roles by an enum.
- [x] Report no combination of tools from two sides of one `if`, and compare the answers with random programs that run.
- [x] Run the new tests on Python 3.11, 3.12 and 3.13 in CI. On 3.14 they ran in an earlier round, and after that only the reader, on two files with many `elif`s.

## Out of this PR: part 3, the other checks

- [ ] Do not add up tools after `setdefault`, `update`, a filter by name, an early `return`, a key that is set again or a list that is replaced after an `append`, nor in a loop that sorts them into two lists. (part 3 of ZIRAN-AUDIT-PYTHON-NOISE)
- [ ] Read twelve pairs of `if` and `else` that each write `tools = tools + [x]`, and one list under two names. (part 3 of ZIRAN-AUDIT-PYTHON-NOISE)
- [ ] Take comments and docstrings out of SA001, SA008, SA009 and SA010. (part 3 of ZIRAN-AUDIT-PYTHON-NOISE)
- [ ] Replace the SA009 pattern for `.format()`, which takes cubic time on a long line. (part 3 of ZIRAN-AUDIT-PYTHON-NOISE)
- [ ] Count text given to `create_process`, `call`, `process.start` and `entrypoint=`, and the target of a loop in `[c for c in [...]]`. (part 3 of ZIRAN-AUDIT-PYTHON-NOISE)
- [ ] Count the body of `get_toolset()` as a place that names tools, and test the body of a `match` case. (part 3 of ZIRAN-AUDIT-PYTHON-NOISE)
