# Tasks — Stub identifies wrapped tools by object

- [x] Add the same-named tool test (with and without a scope) and the pipe test; show both
      failing on develop aee7c89.
- [x] Tag wrapped LangChain tools per intercept and require the tag and a wrapped name in
      `_StubGuard`; test a renamed copy (sync and async), a second intercept and untagged tools.
- [x] Escape `|` in the Markdown attacker-budget table.
- [x] Check the CrewAI, OpenAI Agents, AutoGen and Anthropic binders for a name-only match.
- [x] Correct the `--exploit-scope` and `--include-payloads` help and the red-teaming,
      interpreting-results and adapters docs.
- [x] Move `test_package_version` to the integration suite with a skip when `uv` is missing.
- [x] Run a mutant of the guard against the new test, then the repository's quality gates.
